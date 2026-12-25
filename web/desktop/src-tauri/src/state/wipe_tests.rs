//! "Lock all devices" and remote wipe (ADR 0008) through `AppState`: two throwaway devices of one
//! vault, each in its own folder, talking through an in-memory Keylet Sync server. The removed
//! device's eraser runs for real; only Windows Hello is a fake that records what it was asked to
//! delete.

use super::*;
use crate::shell::NullShell;
use crate::wipe::fake::FakeHello;
use keylet_ffi::{HttpRequestRecord, HttpResponseRecord};
use keylet_sync::mailbox::{decode_ack_body, decode_upload_body, encode_download_body};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex as StdMutex;

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {what}");
}

pub(super) const PW: &str = "correct horse";
const URL: &str = "https://sync.test";

struct Seg {
    id: u64,
    readers: BTreeSet<[u8; 16]>,
    writer: [u8; 16],
    bytes: Vec<u8>,
}

/// A stateful fake of the server API (ADR 0003 section 14): no proof of work.
#[derive(Default)]
struct Server {
    boxes: BTreeMap<String, Vec<Seg>>,
    next: u64,
}

fn hex16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

impl Server {
    fn answer(&mut self, q: &HttpRequestRecord) -> HttpResponseRecord {
        let path = q.url.strip_prefix(URL).unwrap();
        let mbid = path.split('/').nth(3).unwrap_or_default().to_string();
        let (status, body) = if q.method == "GET" {
            let query = path.split('?').nth(1).unwrap();
            let (mut rid, mut after) = ([0u8; 16], 0u64);
            for kv in query.split('&') {
                let (k, v) = kv.split_once('=').unwrap();
                match k {
                    "rid" => rid = hex16(v),
                    "after" => after = v.parse().unwrap(),
                    _ => {}
                }
            }
            let segs = self.boxes.get(&mbid).map(Vec::as_slice).unwrap_or(&[]);
            let held: Vec<u64> = segs
                .iter()
                .filter(|s| s.writer == rid)
                .map(|s| s.id)
                .collect();
            let mine: Vec<(u64, &[u8])> = segs
                .iter()
                .filter(|s| s.id > after && s.readers.contains(&rid))
                .map(|s| (s.id, s.bytes.as_slice()))
                .collect();
            (200, encode_download_body(&held, &mine))
        } else if path.ends_with("/ack") {
            let (rid, upto) = decode_ack_body(&q.body).unwrap();
            if let Some(segs) = self.boxes.get_mut(&mbid) {
                for s in segs.iter_mut().filter(|s| s.id <= upto) {
                    s.readers.remove(&rid);
                }
                segs.retain(|s| !s.readers.is_empty());
            }
            (204, Vec::new())
        } else {
            let (readers, writer, bytes) = decode_upload_body(&q.body).unwrap();
            self.next += 1;
            self.boxes.entry(mbid).or_default().push(Seg {
                id: self.next,
                readers: readers.into_iter().collect(),
                writer,
                bytes,
            });
            (200, self.next.to_be_bytes().to_vec())
        };
        HttpResponseRecord {
            status,
            headers: Vec::new(),
            body,
        }
    }
}

#[derive(Default)]
pub(super) struct Mail(StdMutex<Server>);

impl Transport for Mail {
    fn send(&self, q: &HttpRequestRecord) -> Result<HttpResponseRecord, ApiError> {
        Ok(self.0.lock().unwrap().answer(q))
    }
}

pub(super) struct Device {
    _dir: tempfile::TempDir,
    pub(super) app: AppState,
    hello: Arc<FakeHello>,
    /// Hex id of the vault.
    pub(super) vault_id: String,
}

impl Device {
    pub(super) fn files(&self) -> PathBuf {
        self.app.0.paths.dir.clone()
    }
}

/// Device A creates the vault; device B joins it (the pairing's result, without the network).
pub(super) fn pair() -> (Device, Device, Arc<Mail>) {
    let mail = Arc::new(Mail::default());
    let make = || {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(
            dir.path().join("vault").join("v.keyletdb"),
            &dir.path().join("cfg"),
        )
        .with_icons_dir(dir.path().join("cache").join("site-icons"));
        std::fs::create_dir_all(&paths.dir).unwrap();
        let hello = Arc::new(FakeHello::default());
        let app = AppState::with_hello(paths, Arc::new(NullShell), hello.clone());
        app.start_sync(
            mail.clone(),
            Duration::from_secs(3600),
            Duration::from_secs(3600),
        );
        (dir, app, hello)
    };
    let (dir_a, a, hello_a) = make();
    a.create_vault(PW.into()).unwrap();
    let av = a.0.slot.handle().unwrap();
    let vault_id = av.vault_id().unwrap();

    let (dir_b, b, hello_b) = make();
    let keys = core::generate_device_keys().unwrap();
    let record = core::joiner_record(
        keys.clone(),
        KdfClass::Constrained,
        Some(DeviceMetaRecord {
            name: "Old laptop".into(),
            platform: "Windows".into(),
            model: "PC".into(),
        }),
    )
    .unwrap();
    let bundle = av.sponsor(PW.into(), record).unwrap();
    keylet_platform::devkeys::save(&b.0.paths.dir, &vault_id, &keys).unwrap();
    let joined = KeyletVault::join(
        b.0.paths.vault_file.to_string_lossy().into_owned(),
        bundle.welcome,
        PW.into(),
        KdfClass::Constrained,
        keys,
        bundle.export,
    )
    .unwrap();
    b.install(joined);
    for (app, _) in [(&a, 0), (&b, 1)] {
        app.sync_set_server(Some(URL.into())).unwrap();
    }
    let da = Device {
        _dir: dir_a,
        app: a,
        hello: hello_a,
        vault_id: vault_id.clone(),
    };
    let db = Device {
        _dir: dir_b,
        app: b,
        hello: hello_b,
        vault_id,
    };
    (da, db, mail)
}

fn round(d: &Device) -> SyncStatus {
    let st = d.app.sync_now().unwrap();
    assert_eq!(st.last_error, None);
    st
}

pub(super) fn settle(a: &Device, b: &Device) {
    for _ in 0..3 {
        round(a);
        round(b);
    }
}

fn row(d: &Device, name: &str) -> DeviceInfo {
    d.app
        .devices()
        .unwrap()
        .into_iter()
        .find(|r| r.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no device called {name}"))
}

fn own_name(d: &Device) -> String {
    d.app
        .devices()
        .unwrap()
        .into_iter()
        .find(|r| r.this_device)
        .and_then(|r| r.name)
        .unwrap()
}

#[test]
fn lock_all_locks_the_other_device_and_says_who_and_when() {
    let (a, b, _mail) = pair();
    settle(&a, &b);
    assert!(row(&a, "Old laptop").receives_lock_all);

    // Something B copied: a remote lock clears it (where the test machine has a clipboard).
    let secret = "remote-lock-test-secret-9f3a";
    b.app.copy_secret(secret).unwrap();

    let before = now_ms();
    let out = a.app.lock_all_devices(false).unwrap();
    assert_eq!((out.recipients, out.unconfirmed, out.sent), (1, 0, true));
    assert!(!out.locked_self && a.app.is_unlocked());
    assert!(out.message.starts_with("Lock sent."), "{}", out.message);
    // Not twice in 30 seconds.
    let again = a.app.lock_all_devices(false).unwrap();
    assert!(
        again
            .message
            .starts_with("You just locked all devices. Try again in"),
        "{}",
        again.message
    );

    assert!(b.app.is_unlocked(), "B has not synced yet");
    round(&b);
    assert!(!b.app.is_unlocked(), "B locked itself");
    let st = b.app.status().unwrap();
    assert_eq!(st.state, VaultState::Locked);
    let notice = st.remote_lock.expect("the unlock screen says who");
    assert_eq!(notice.device_name.as_deref(), Some(own_name(&a).as_str()));
    assert!(notice.at_ms >= before && notice.at_ms <= now_ms() + 1000);
    // The clipboard no longer holds the secret.
    if let Ok(mut cb) = keylet_platform::clipboard::SystemClipboard::new() {
        use keylet_platform::clipboard::Backend;
        assert_ne!(
            cb.get_text().map(|t| t.to_string()).as_deref(),
            Some(secret)
        );
    }

    // The next unlock clears the notice.
    b.app.unlock(PW.into()).unwrap();
    assert!(b.app.status().unwrap().remote_lock.is_none());
}

#[test]
fn lock_all_with_this_device_too_locks_after_the_round() {
    let (a, b, _mail) = pair();
    settle(&a, &b);
    let out = a.app.lock_all_devices(true).unwrap();
    assert!(out.locked_self && out.sent);
    assert!(!a.app.is_unlocked());
    assert!(b.app.is_unlocked(), "B is unlocked until it syncs");
    round(&b);
    assert_eq!(b.app.status().unwrap().state, VaultState::Locked);
}

#[test]
fn a_remote_lock_waits_while_an_admin_sheet_is_open() {
    let (a, b, _mail) = pair();
    settle(&a, &b);
    b.app.admin_sheet(true).unwrap();
    a.app.lock_all_devices(false).unwrap();
    round(&b);
    assert!(
        b.app.is_unlocked(),
        "B is removing a device or changing its password: the lock waits"
    );
    assert!(b.app.status().unwrap().remote_lock.is_none());
    b.app.admin_sheet(false).unwrap();
    assert!(!b.app.is_unlocked(), "the sheet closed: the lock applies");
    let notice = b.app.status().unwrap().remote_lock.unwrap();
    assert_eq!(notice.device_name.as_deref(), Some(own_name(&a).as_str()));
}

#[test]
fn a_lock_that_waited_still_says_who_when_this_device_locks_itself() {
    let (a, b, _mail) = pair();
    settle(&a, &b);
    b.app.admin_sheet(true).unwrap();
    a.app.lock_all_devices(false).unwrap();
    round(&b);
    assert!(b.app.is_unlocked());
    // The person locks by hand with the sheet still open: the sheet goes with the lock, and the
    // lock screen says another device had asked for it.
    b.app.lock().unwrap();
    let notice = b.app.status().unwrap().remote_lock.unwrap();
    assert_eq!(notice.device_name.as_deref(), Some(own_name(&a).as_str()));
    b.app.unlock(PW.into()).unwrap();
    assert!(b.app.status().unwrap().remote_lock.is_none());
}

/// Everything a device leaves in its folders that the eraser must delete.
fn plant(d: &Device) -> Vec<PathBuf> {
    let dir = d.files();
    let id = &d.vault_id;
    let icons = d.app.icons_dir().to_path_buf();
    std::fs::create_dir_all(&icons).unwrap();
    let mut files = vec![
        dir.join(format!(".keylet-quick-hello-{id}.bin")),
        dir.join(format!(".keylet-quick-state-{id}.json")),
        dir.join("ext-paired.json"),
        dir.join("ext-key.bin"),
        dir.join("ext-usage.json"),
        icons.join("0011.icon"),
    ];
    for f in &files {
        std::fs::write(f, b"secret").unwrap();
    }
    // The real quick-unlock blob (DPAPI), where this system has one.
    if quick::offered().contains(&QuickMethodId::Session) {
        d.app
            .quick_enable(QuickMethodId::Session, PW.into())
            .unwrap();
        let blob =
            keylet_platform::quick::blob_path(&dir, keylet_platform::quick::Method::Session, id)
                .unwrap();
        // Linux keeps it in the login keyring.
        if blob.exists() {
            files.push(blob);
        }
    }
    // Linux with a login keyring keeps the device keys there, and has no file.
    assert!(has_device_keys(d));
    let keys = keylet_platform::devkeys::file_path(&dir, id).unwrap();
    if keys.exists() {
        files.push(keys);
    }
    // An unlock writes this one only when the OS reports a boot time (see `boot.rs`).
    files::set_password_boot(&dir, id, 1).unwrap();
    files.push(dir.join(format!(".keylet-pw-boot-{id}.json")));
    files
}

/// Wherever this system keeps them (a file, or the login keyring on Linux).
fn has_device_keys(d: &Device) -> bool {
    keylet_platform::devkeys::load(&d.files(), &d.vault_id)
        .unwrap()
        .is_some()
}

struct Windows(StdMutex<Vec<usize>>);
impl crate::plugin::PluginRegistry for Windows {
    fn set_registered(&self, _on: bool) -> ApiResult<()> {
        Ok(())
    }
    fn sync(&self, items: &[keylet_platform::win_passkey::ctap::CredentialMeta]) -> ApiResult<()> {
        self.0.lock().unwrap().push(items.len());
        Ok(())
    }
}

#[test]
fn removing_and_wiping_a_device_erases_everything_on_it() {
    let (a, b, _mail) = pair();
    // Something to lose on B: generator history (in the database), quick unlock, icons, pairing.
    b.app
        .generator_record("only-on-b-pw", GeneratorKind::Password)
        .unwrap();
    let windows = Arc::new(Windows(StdMutex::new(Vec::new())));
    b.app.set_plugin_registry(windows.clone());
    b.app.0.settings.lock().unwrap().windows_passkeys = true;
    let planted = plant(&b);
    let vault_file = b.app.0.paths.vault_file.clone();
    assert!(vault_file.exists());
    for p in &planted {
        assert!(p.exists(), "{} should exist before the wipe", p.display());
    }
    // An agent is connected to B (ADR 0009). Its record is a local-only record inside the vault
    // database, so the eraser takes it with the file; the connection and what the app holds in
    // memory are dropped by the wipe itself.
    let agent = b
        .app
        .agents()
        .connect("Claude Code", "claude_code")
        .unwrap()
        .agent
        .id;
    let (conn, mut agent_rx) = b.app.agents().open_for_test().unwrap();
    let hello = serde_json::json!({"op": "hello", "v": 1, "agent": agent, "client": "t", "id": 1});
    b.app
        .agents()
        .receive_for_test(conn, hello.to_string().as_bytes());
    wait_for("the agent's hello to be answered", || {
        agent_rx.try_recv().is_ok()
    });
    assert_eq!(b.app.agents().overview().unwrap().agents.len(), 1);
    settle(&a, &b);

    // What the sheet asks.
    let b_id = row(&a, "Old laptop").id;
    let this_id = a
        .app
        .devices()
        .unwrap()
        .into_iter()
        .find(|d| d.this_device)
        .unwrap()
        .id;
    assert_eq!(
        a.app.device_wipe(vec![], PW.into()).unwrap_err().code,
        "bad_request"
    );
    assert_eq!(
        a.app
            .device_wipe(vec![this_id], PW.into())
            .unwrap_err()
            .code,
        "bad_request",
        "this device can't be targeted"
    );
    assert_eq!(
        a.app
            .device_wipe(vec![b_id.clone()], "wrong".into())
            .unwrap_err()
            .code,
        "wrong_password"
    );
    a.app.device_wipe(vec![b_id.clone()], PW.into()).unwrap();

    // A's list: removed, wipe pending.
    let r = row(&a, "Old laptop");
    assert_eq!(r.status, dto::DeviceStatus::Removed);
    assert!(
        matches!(r.wipe, dto::WipeInfo::Pending { .. }),
        "{:?}",
        r.wipe
    );
    assert!(b.app.is_unlocked(), "B hasn't heard yet");
    round(&a);

    // B's next round, online and unlocked: it finds the order and erases itself.
    round(&b);
    assert_eq!(b.app.status().unwrap().state, VaultState::Removed);
    assert!(!b.app.is_unlocked());
    for p in &planted {
        assert!(!p.exists(), "{} is still there after the wipe", p.display());
    }
    assert!(!vault_file.exists(), "the vault database is gone");
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut p = vault_file.clone().into_os_string();
        p.push(suffix);
        assert!(!std::path::Path::new(&p).exists());
    }
    assert!(!b.app.icons_dir().exists(), "the favicon cache is gone");
    wait_for("the agent connection to be closed", || {
        matches!(
            agent_rx.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
        )
    });
    assert_eq!(
        b.app.agents().overview().unwrap_err().code,
        "locked",
        "no agent, grant or connection of the erased vault is left to show"
    );
    assert_eq!(
        *b.hello.asked.lock().unwrap(),
        vec![format!("Keylet-{}", b.vault_id)],
        "the Windows Hello key credential was deleted, by this vault's name"
    );
    wait_for("Windows' passkey list to be emptied", || {
        windows.0.lock().unwrap().contains(&0)
    });

    // It stays gone: no unlock, no new keys made by a try.
    assert_eq!(b.app.unlock(PW.into()).unwrap_err().code, "device_removed");
    assert_eq!(
        b.app.unlock_quick(QuickMethodId::Session).unwrap_err().code,
        "device_removed"
    );
    let keys = keylet_platform::devkeys::file_path(&b.files(), &b.vault_id).unwrap();
    assert!(
        !keys.exists(),
        "a failed unlock did not make new device keys"
    );
    assert!(!has_device_keys(&b), "nor in the login keyring");

    // A shows "wipe pending" until B's signed report arrives, then "reported".
    wait_for("B's report", || {
        round(&a);
        matches!(row(&a, "Old laptop").wipe, dto::WipeInfo::Reported { .. })
    });
    // A still has everything.
    assert!(a.app.is_unlocked());
    assert!(a.app.status().unwrap().vault_id.is_some());

    // "Set up Keylet again".
    b.app.removal_ack().unwrap();
    assert_eq!(b.app.status().unwrap().state, VaultState::None);
    // A new vault on this PC starts with no agents: the old ones are gone with the old file.
    b.app.create_vault("another pass".into()).unwrap();
    assert!(b.app.agents().overview().unwrap().agents.is_empty());
}

#[test]
fn a_wipe_that_could_not_finish_runs_again() {
    // The Hello key can't be deleted the first time: the rest is still erased, and the core's
    // retry finishes the job.
    let (a, b, _mail) = pair();
    let planted = plant(&b);
    settle(&a, &b);
    let b_id = row(&a, "Old laptop").id;
    a.app.device_wipe(vec![b_id], PW.into()).unwrap();
    round(&a);
    // A hello that fails once.
    let failing = Arc::new(FakeHello {
        fail: true,
        ..FakeHello::default()
    });
    let eraser =
        crate::wipe::Eraser::new(b.files(), b.app.icons_dir().to_path_buf(), failing.clone());
    let v = b.app.0.slot.handle().unwrap();
    let exec: Arc<dyn core::WipeExecutor> = Arc::new(eraser);
    v.set_wipe_executor(exec).unwrap();
    // The round's error is the executor's; the device is wiped all the same and the files are gone.
    let st = b.app.sync_now().unwrap();
    assert!(st.last_error.is_some(), "the failed delete is reported");
    assert!(v.is_wiped());
    for p in &planted {
        assert!(!p.exists(), "{} survived", p.display());
    }
    assert_eq!(b.app.status().unwrap().state, VaultState::Removed);
    assert_eq!(
        failing.asked.lock().unwrap().len(),
        2,
        "the retry asked again"
    );
    let marker = core::wipe_marker(&b.files(), &b.vault_id);
    assert!(marker.exists(), "the wipe is still marked as unfinished");

    // The app starts again, and Hello answers now.
    let (again, hello) = restart(&b);
    again.resume_wipes();
    assert_eq!(
        *hello.asked.lock().unwrap(),
        vec![format!("Keylet-{}", b.vault_id)]
    );
    assert!(!marker.exists(), "finished: nothing is left to do");
    // The start after that has nothing to do.
    again.resume_wipes();
    assert_eq!(hello.asked.lock().unwrap().len(), 1);
}

/// Keylet starting again on the same folders.
fn restart(d: &Device) -> (AppState, Arc<FakeHello>) {
    let hello = Arc::new(FakeHello::default());
    let app = AppState::with_hello(d.app.0.paths.clone(), Arc::new(NullShell), hello.clone());
    (app, hello)
}

/// A vault that is not in the folder any more.
const GONE: &str = "ffeeddccbbaa99887766554433221100";

/// What an unfinished wipe of `GONE` left: its marker and one file.
fn leftovers(d: &Device) -> (PathBuf, PathBuf) {
    let marker = core::wipe_marker(&d.files(), GONE);
    let blob = d.files().join(format!(".keylet-quick-hello-{GONE}.bin"));
    std::fs::write(&marker, b"").unwrap();
    std::fs::write(&blob, b"secret").unwrap();
    (marker, blob)
}

#[test]
fn finishing_an_old_wipe_leaves_the_vault_that_is_there_now_alone() {
    let (a, _b, _mail) = pair();
    let planted = plant(&a);
    let (marker, blob) = leftovers(&a);
    let (again, hello) = restart(&a);
    again.resume_wipes();
    assert!(!blob.exists() && !marker.exists(), "the old wipe finished");
    assert_eq!(*hello.asked.lock().unwrap(), vec![format!("Keylet-{GONE}")]);
    for p in &planted {
        assert!(p.exists(), "{} belongs to this vault", p.display());
    }
    assert!(has_device_keys(&a));
    again.unlock(PW.into()).unwrap();
}

#[test]
fn an_old_wipe_order_does_not_run_on_the_same_vault_joined_again() {
    let (a, _b, _mail) = pair();
    let planted = plant(&a);
    let marker = core::wipe_marker(&a.files(), &a.vault_id);
    std::fs::write(&marker, b"").unwrap();
    let (again, hello) = restart(&a);
    again.resume_wipes();
    assert!(!marker.exists(), "the order is dropped");
    assert!(hello.asked.lock().unwrap().is_empty());
    for p in &planted {
        assert!(p.exists(), "{} was deleted", p.display());
    }
    assert!(has_device_keys(&a));
    again.unlock(PW.into()).unwrap();
}

#[test]
fn an_old_wipe_waits_while_the_vault_file_cannot_be_read() {
    let (a, _b, _mail) = pair();
    let (marker, blob) = leftovers(&a);
    let mut paths = a.app.0.paths.clone();
    paths.vault_file = a.files().join("damaged.keyletdb");
    std::fs::write(&paths.vault_file, [7u8; 4096]).unwrap();
    let hello = Arc::new(FakeHello::default());
    let again = AppState::with_hello(paths, Arc::new(NullShell), hello.clone());
    again.resume_wipes();
    assert!(marker.exists() && blob.exists(), "nothing was decided");
    assert!(hello.asked.lock().unwrap().is_empty());
}

#[test]
fn keys_saved_while_a_wipe_ran_are_deleted_again() {
    let (a, b, _mail) = pair();
    settle(&a, &b);
    let b_id = row(&a, "Old laptop").id;
    a.app.device_wipe(vec![b_id], PW.into()).unwrap();
    round(&a);
    let v = b.app.0.slot.handle().unwrap();
    round(&b);
    assert!(v.is_wiped());
    // What an unlock that was under way saves after the eraser has been.
    keylet_platform::devkeys::save(&b.files(), &b.vault_id, &[7u8; 96]).unwrap();
    let err = b.app.undo_if_wiped(&v, &b.vault_id).unwrap_err();
    assert_eq!(err.code, "device_removed");
    assert!(!has_device_keys(&b));
    assert!(!core::wipe_marker(&b.files(), &b.vault_id).exists());
}

#[test]
fn a_new_vault_waits_until_an_old_wipe_is_finished() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path().join("v.keyletdb"), &dir.path().join("cfg"));
    let app = AppState::with_hello(paths, Arc::new(NullShell), Arc::new(FakeHello::default()));
    let retry = app.wipe_retry();
    let (tx, rx) = std::sync::mpsc::channel();
    let other = app.clone();
    let made = std::thread::spawn(move || {
        tx.send(()).unwrap();
        other.create_vault(PW.into()).map(|_| ())
    });
    rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(!made.is_finished());
    assert!(!app.0.paths.vault_file.exists());
    drop(retry);
    made.join().unwrap().unwrap();
}

#[test]
fn a_vault_opened_twice_at_once_keeps_the_first_handle() {
    let (a, _b, _mail) = pair();
    let first = a.app.0.slot.handle().unwrap();
    let second =
        KeyletVault::open(a.app.0.paths.vault_file.to_string_lossy().into_owned()).unwrap();
    assert!(Arc::ptr_eq(&a.app.0.slot.set_if_empty(second), &first));
    assert!(a.app.is_unlocked());
}

#[test]
fn lock_all_summary_sentences() {
    assert_eq!(
        lock_all_summary(0, 0, false, true),
        "There are no other devices to lock."
    );
    assert_eq!(
        lock_all_summary(1, 0, false, false),
        "Turn on sync to lock your other devices."
    );
    assert!(lock_all_summary(2, 0, true, true).starts_with("Lock sent."));
    assert!(lock_all_summary(2, 0, false, true).starts_with("Lock queued."));
    assert!(lock_all_summary(1, 1, true, true).ends_with("1 device can't receive it yet."));
    assert!(lock_all_summary(0, 3, true, true).ends_with("3 devices can't receive it yet."));
}

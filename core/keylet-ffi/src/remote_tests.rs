//! Lock all and remote wipe through the FFI (ADR 0008), driving real sync sessions against an
//! in-memory Keylet Sync server.

use super::*;
use keylet_vault::keylet_sync::mailbox::{
    decode_ack_body, decode_upload_body, encode_download_body,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

const PW: &str = "correct horse";
const URL: &str = "http://sync.test";

struct Seg {
    id: u64,
    readers: BTreeSet<[u8; 16]>,
    writer: [u8; 16],
    bytes: Vec<u8>,
}

/// A stateful fake of the server API (ADR 0003 §14): no proof of work, one shared id counter.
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
            let mut rid = [0u8; 16];
            let mut after = 0u64;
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

    fn round(&mut self, v: &Arc<KeyletVault>) -> SyncReportRecord {
        let s = v.clone().begin_sync(format!("{URL}/")).unwrap();
        let mut n = 0;
        while let Some(q) = s.next_request().unwrap() {
            let r = self.answer(&q);
            s.handle_response(r).unwrap();
            n += 1;
            assert!(n < 200);
        }
        s.report()
    }

    fn post_all(&mut self, reqs: &[HttpRequestRecord]) {
        for q in reqs {
            assert_eq!(self.answer(q).status, 200);
        }
    }
}

fn meta(name: &str) -> Option<DeviceMetaRecord> {
    Some(DeviceMetaRecord {
        name: name.into(),
        platform: "macOS".into(),
        model: "Test".into(),
    })
}

struct Pair {
    _dir: tempfile::TempDir,
    a: Arc<KeyletVault>,
    b: Arc<KeyletVault>,
    b_path: String,
    b_keys: Vec<u8>,
    b_id: Vec<u8>,
}

fn pair() -> Pair {
    let dir = tempfile::tempdir().unwrap();
    let a = KeyletVault::create(
        dir.path().join("a.db").to_string_lossy().into_owned(),
        PW.into(),
        KdfClass::Constrained,
        generate_device_keys().unwrap(),
        new_vault_id().unwrap(),
        meta("Office Mac"),
    )
    .unwrap();
    let b_keys = generate_device_keys().unwrap();
    let rec = joiner_record(b_keys.clone(), KdfClass::Constrained, meta("Old laptop")).unwrap();
    let bundle = a.sponsor(PW.into(), rec).unwrap();
    let b_path = dir.path().join("b.db").to_string_lossy().into_owned();
    let b = KeyletVault::join(
        b_path.clone(),
        bundle.welcome,
        PW.into(),
        KdfClass::Constrained,
        b_keys.clone(),
        bundle.export,
    )
    .unwrap();
    let b_id = b
        .devices()
        .unwrap()
        .into_iter()
        .find(|d| d.this_device)
        .unwrap()
        .id;
    Pair {
        _dir: dir,
        a,
        b,
        b_path,
        b_keys,
        b_id,
    }
}

fn settle(s: &mut Server, p: &Pair) {
    for _ in 0..3 {
        s.round(&p.a);
        s.round(&p.b);
    }
}

#[test]
fn lock_all_locks_the_other_device_and_this_one_after_the_round() {
    let p = pair();
    let mut s = Server::default();
    settle(&mut s, &p);
    let row = |v: &KeyletVault, id: &[u8]| {
        v.devices()
            .unwrap()
            .into_iter()
            .find(|d| d.id == id)
            .unwrap()
    };
    assert!(row(&p.a, &p.b_id).receives_lock_all);
    let r = p.a.lock_all_devices(true).unwrap();
    assert_eq!((r.recipients, r.unconfirmed), (1, 0));
    assert!(matches!(
        p.a.lock_all_devices(true),
        Err(KeyletError::TooManyAttempts { .. })
    ));
    let ra = s.round(&p.a);
    assert!(ra.locked_self && !p.a.is_unlocked());
    let rb = s.round(&p.b);
    let lock = rb.locked_from.expect("B obeyed");
    assert_eq!(lock.device_name.as_deref(), Some("Office Mac"));
    assert!(!p.b.is_unlocked());
    // The notice is there once, while locked.
    assert_eq!(p.b.take_remote_lock(), Some(lock));
    assert_eq!(p.b.take_remote_lock(), None);
}

/// Pairs a device onto the chain `a` is on; returns it with its keys.
fn chain_paired(a: &KeyletVault, path: String, name: &str) -> (Arc<KeyletVault>, Vec<u8>) {
    let (keys, store) = (generate_device_keys().unwrap(), MemoryPqKeyStore::new(true));
    let class = KdfClass::Constrained;
    let rec = joiner_record_pq(keys.clone(), class, meta(name), store.clone()).unwrap();
    let b = a.sponsor(PW.into(), rec).unwrap();
    let (pw, k) = (PW.into(), keys.clone());
    let v = KeyletVault::join_with_key_store(path, b.welcome, pw, class, k, b.export, store);
    (v.unwrap(), keys)
}

/// ADR 0013 build note 1.6g: "Locked from …" names a device paired after the upgrade, also once
/// this one is quick-unlocked and once the keys are reset; one without a name still locks.
#[test]
fn a_remote_lock_from_a_device_paired_onto_a_chain_names_it() {
    for (given, shown) in [("Phone C", Some("Phone C")), (" ", None)] {
        let dir = tempfile::tempdir().unwrap();
        let path = |n: &str| dir.path().join(n).to_string_lossy().into_owned();
        let a_keys = generate_device_keys().unwrap();
        let a = KeyletVault::create(
            path("a.db"),
            PW.into(),
            KdfClass::Constrained,
            a_keys.clone(),
            new_vault_id().unwrap(),
            meta("Office Mac"),
        )
        .unwrap();
        a.set_key_store(MemoryPqKeyStore::new(true)).unwrap();
        a.upgrade_vault_protection(PW.into(), vec![]).unwrap();
        let luk = a.unlock_secret().unwrap();
        // One sender per lock: a device may ask only once per 30 seconds.
        let [c, e] = ["c.db", "e.db"].map(|n| chain_paired(&a, path(n), given));
        let mut s = Server::default();
        let mut locked_by = |(from, keys): &(Arc<KeyletVault>, Vec<u8>), shown: Option<&str>| {
            for _ in 0..3 {
                s.round(&a);
                // An earlier sender's order locked this one too.
                from.unlock(PW.into(), keys.clone()).unwrap();
                s.round(from);
            }
            from.lock_all_devices(false).unwrap();
            s.round(from);
            let lock = s.round(&a).locked_from.expect("A obeyed");
            assert_eq!(lock.device_name.as_deref(), shown);
            assert!(!a.is_unlocked());
            assert_eq!(a.take_remote_lock(), Some(lock));
        };
        // Pairing looks up its own name there, so a chain-paired device must be in its old list.
        assert!(c.0.devices().unwrap().iter().any(|d| d.this_device));
        locked_by(&c, shown);

        a.unlock_with_secret(luk, a_keys.clone()).unwrap();
        locked_by(&e, shown);

        a.unlock(PW.into(), a_keys).unwrap();
        let invited = a.reset_preview().unwrap().invitees;
        a.reset_vault_keys(PW.into(), invited).unwrap();
        // C and E can't lock A now: they don't follow a reset yet (roadmap 1.6e), and only the
        // chain A is on can lock it. A device paired after the reset can.
        let d = chain_paired(&a, path("d.db"), "Phone D");
        locked_by(&d, Some("Phone D"));
    }
}

#[test]
fn an_open_admin_sheet_defers_the_remote_lock() {
    let p = pair();
    let mut s = Server::default();
    settle(&mut s, &p);
    p.a.lock_all_devices(false).unwrap();
    s.round(&p.a);
    assert!(p.a.is_unlocked(), "not asked to lock itself");
    p.b.set_admin_sheet_open(true).unwrap();
    let rb = s.round(&p.b);
    assert!(rb.locked_from.is_some());
    assert!(p.b.is_unlocked(), "waits for the sheet");
    let applied = p.b.set_admin_sheet_open(false).unwrap();
    assert!(applied.is_some());
    assert!(!p.b.is_unlocked());
    assert!(p.b.take_remote_lock().is_some());
}

struct Recorder {
    calls: AtomicUsize,
    seen: Mutex<Vec<(String, String)>>,
    fail_first: bool,
}

impl WipeExecutor for Recorder {
    fn wipe(&self, vault_id: String, vault_path: String) -> Result<(), KeyletError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        // The core deleted the database before calling.
        let path = std::path::Path::new(&vault_path);
        assert!(!path.exists());
        // ... and left the note that this wipe hasn't finished.
        assert!(wipe_marker(path.parent().unwrap(), &vault_id).exists());
        self.seen.lock().unwrap().push((vault_id, vault_path));
        if self.fail_first && n == 0 {
            return Err(KeyletError::Io {
                message: "keychain busy".into(),
            });
        }
        Ok(())
    }
}

fn recorder(fail_first: bool) -> Arc<Recorder> {
    Arc::new(Recorder {
        calls: AtomicUsize::new(0),
        seen: Mutex::new(Vec::new()),
        fail_first,
    })
}

#[test]
fn a_wiped_device_erases_itself_in_a_round_and_reports_back() {
    let p = pair();
    let mut s = Server::default();
    settle(&mut s, &p);
    assert!(matches!(
        p.a.wipe_devices(vec![p.b_id.clone()], "nope".into()),
        Err(KeyletError::WrongPassword)
    ));
    let a_id =
        p.a.devices()
            .unwrap()
            .into_iter()
            .find(|d| d.this_device)
            .unwrap()
            .id;
    assert!(matches!(
        p.a.wipe_devices(vec![a_id], PW.into()),
        Err(KeyletError::InvalidInput { .. })
    ));
    p.a.wipe_devices(vec![p.b_id.clone()], PW.into()).unwrap();
    let row = |v: &KeyletVault| {
        v.devices()
            .unwrap()
            .into_iter()
            .find(|d| d.id == p.b_id)
            .unwrap()
    };
    assert!(matches!(row(&p.a).wipe, DeviceWipeRecord::Pending { .. }));
    assert_eq!(row(&p.a).status, DeviceStatusRecord::Removed);
    s.round(&p.a);
    let exec = recorder(false);
    p.b.set_wipe_executor(exec.clone()).unwrap();
    let vault_id = p.b.vault_id().unwrap();
    let rb = s.round(&p.b);
    assert!(rb.wipe_ordered && rb.wiped_self);
    assert!(p.b.is_wiped() && !p.b.is_unlocked());
    assert_eq!(exec.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        exec.seen.lock().unwrap()[0],
        (vault_id.clone(), p.b_path.clone())
    );
    for f in keylet_vault::vault_files(std::path::Path::new(&p.b_path)) {
        assert!(!f.exists());
    }
    let marker = wipe_marker(std::path::Path::new(&p.b_path).parent().unwrap(), &vault_id);
    assert!(!marker.exists(), "a finished wipe leaves no note");
    // Nothing opens again, and the vault id is still known for the platform's cleanup.
    assert!(matches!(
        p.b.unlock(PW.into(), p.b_keys.clone()),
        Err(KeyletError::DeviceRemoved)
    ));
    assert_eq!(p.b.vault_id().unwrap(), vault_id);
    // The report goes out after the wipe; A shows it.
    let reqs = p.b.take_wiped_report(URL.into()).unwrap();
    assert!(!reqs.is_empty());
    assert!(p.b.take_wiped_report(URL.into()).unwrap().is_empty());
    s.post_all(&reqs);
    let ra = s.round(&p.a);
    assert_eq!(ra.wiped_reports, 1);
    assert!(matches!(row(&p.a).wipe, DeviceWipeRecord::Reported { .. }));
}

#[test]
fn without_an_executor_the_order_waits_for_the_next_unlock() {
    let p = pair();
    let mut s = Server::default();
    settle(&mut s, &p);
    p.a.wipe_devices(vec![p.b_id.clone()], PW.into()).unwrap();
    s.round(&p.a);
    let rb = s.round(&p.b);
    assert!(rb.wipe_ordered && !rb.wiped_self);
    assert!(p.b.is_unlocked());
    p.b.lock().unwrap();
    // A platform that registers its executor at launch: the unlock wipes. The first executor
    // run fails; `wipe_this_device` retries only the platform half.
    let exec = recorder(true);
    p.b.set_wipe_executor(exec.clone()).unwrap();
    assert!(matches!(
        p.b.unlock(PW.into(), p.b_keys.clone()),
        Err(KeyletError::Io { .. })
    ));
    assert!(p.b.is_wiped());
    let marker = wipe_marker(
        std::path::Path::new(&p.b_path).parent().unwrap(),
        &p.b.vault_id().unwrap(),
    );
    assert!(marker.exists(), "an unfinished wipe leaves a note");
    p.b.wipe_this_device().unwrap();
    assert!(!marker.exists());
    assert_eq!(exec.calls.load(Ordering::SeqCst), 2);
    assert!(!std::path::Path::new(&p.b_path).exists());
}

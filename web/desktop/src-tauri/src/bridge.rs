//! The extension bridge's two plugs: [`BridgeVault`] over the shared vault handle, and [`BridgeUi`]
//! over the app's windows and clipboard (ADR 0007 section 4).

use crate::clip::Clip;
use crate::shell::Shell;
use keylet_ext_host as host;
use keylet_ext_host::{BridgeError, BridgeUi, BridgeVault, CopyField, VaultResult};
use keylet_ffi::{self as core, KeyletError, KeyletVault};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use zeroize::Zeroizing;

/// How long a pairing dialog waits for the owner.
pub const PAIR_TIMEOUT: Duration = Duration::from_secs(90);

/// The event the tray's "Lock all devices…" sends to the main window.
pub const LOCK_ALL_EVENT: &str = "lock-all-request";
/// A main window that loads within this long of the tray choice still shows the question.
const LOCK_ALL_REPLAY_MS: i64 = 5000;

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The one vault handle, shared by the commands and the bridge. `None` until a vault exists.
#[derive(Default)]
pub struct VaultSlot {
    vault: RwLock<Option<Arc<KeyletVault>>>,
    /// Called after the extension wrote to the vault (a login or a passkey), so the app can sync
    /// and refresh what Windows knows about the passkeys.
    on_write: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl VaultSlot {
    pub fn set_on_write(&self, f: Arc<dyn Fn() + Send + Sync>) {
        *self.on_write.write().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    fn wrote(&self) {
        let f = self
            .on_write
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = f {
            f();
        }
    }

    pub fn handle(&self) -> Option<Arc<KeyletVault>> {
        self.vault.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set(&self, v: Arc<KeyletVault>) {
        *self.vault.write().unwrap_or_else(|e| e.into_inner()) = Some(v);
    }

    /// Fills the slot only if it is empty, and returns what is in it then: two threads may open the
    /// vault at once, and the later one must not replace a handle that was unlocked meanwhile.
    pub fn set_if_empty(&self, v: Arc<KeyletVault>) -> Arc<KeyletVault> {
        let mut slot = self.vault.write().unwrap_or_else(|e| e.into_inner());
        Arc::clone(slot.get_or_insert(v))
    }

    /// Forgets the vault handle (this device was removed and erased; a new vault comes next).
    pub fn clear(&self) {
        *self.vault.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn with<T>(&self, f: impl FnOnce(&KeyletVault) -> Result<T, KeyletError>) -> VaultResult<T> {
        let v = self.handle().ok_or(BridgeError::Locked)?;
        f(&v).map_err(|e| map_err(&e))
    }
}

pub fn map_err(e: &KeyletError) -> BridgeError {
    match e {
        KeyletError::Locked => BridgeError::Locked,
        KeyletError::NotFound => BridgeError::NotFound,
        KeyletError::InvalidInput { .. } => BridgeError::InvalidInput,
        KeyletError::ReadOnly => BridgeError::ReadOnly,
        KeyletError::PasskeyNotAllowed => BridgeError::PasskeyNotAllowed,
        KeyletError::PasskeyExcluded => BridgeError::PasskeyExcluded,
        KeyletError::PasskeyUnsupported => BridgeError::PasskeyUnsupported,
        KeyletError::PasskeyUserVerificationRequired => {
            BridgeError::PasskeyUserVerificationRequired
        }
        KeyletError::PasskeyOccupied => BridgeError::PasskeyOccupied,
        _ => BridgeError::Other,
    }
}

fn summary(s: core::ItemSummary) -> host::ItemSummary {
    host::ItemSummary {
        id: s.id,
        title: s.title,
        username: s.username,
        has_totp: s.has_totp,
        favorite: s.favorite,
        trashed: s.trashed,
    }
}

fn caller(c: &host::PasskeyCaller) -> core::PasskeyCaller {
    core::PasskeyCaller::Web {
        origin: c.origin.clone(),
        top_origin: c.top_origin.clone(),
        cross_origin_allowed: false,
    }
}

impl BridgeVault for VaultSlot {
    fn is_unlocked(&self) -> bool {
        self.handle().is_some_and(|v| v.is_unlocked())
    }

    fn list(&self) -> VaultResult<Vec<host::ItemSummary>> {
        self.with(|v| {
            v.list().map(|l| {
                l.into_iter()
                    .filter(|s| s.kind == core::ItemKind::Login)
                    .map(summary)
                    .collect()
            })
        })
    }

    fn search(&self, query: &str) -> VaultResult<Vec<host::ItemSummary>> {
        self.with(|v| {
            v.search(query.to_owned()).map(|l| {
                l.into_iter()
                    .filter(|s| s.kind == core::ItemKind::Login)
                    .map(summary)
                    .collect()
            })
        })
    }

    fn matches_for_host(&self, h: &str) -> VaultResult<Vec<host::ItemSummary>> {
        self.with(|v| {
            v.matches_for_host(h.to_owned())
                .map(|l| l.into_iter().map(summary).collect())
        })
    }

    fn site_candidates(&self, h: &str, label: &str) -> VaultResult<Vec<host::SiteCandidate>> {
        self.with(|v| {
            v.site_candidates(h.to_owned(), label.to_owned()).map(|l| {
                l.into_iter()
                    .map(|c| host::SiteCandidate {
                        summary: summary(c.summary),
                        urls: c.urls,
                        has_passkey: c.has_passkey,
                    })
                    .collect()
            })
        })
    }

    fn get(&self, id: &str) -> VaultResult<host::LoginRecord> {
        self.with(|v| {
            v.get(id.to_owned()).map(|r| host::LoginRecord {
                id: r.id,
                title: r.title,
                username: r.username,
                password: Zeroizing::new(r.password),
                urls: r.urls,
                notes: r.notes,
                totp: r.totp,
                favorite: r.favorite,
                has_passkey: r.passkey.is_some(),
            })
        })
    }

    fn totp(&self, id: &str, unix_secs: u64) -> VaultResult<Option<host::TotpCode>> {
        self.with(|v| {
            v.totp(id.to_owned(), unix_secs).map(|c| {
                c.map(|c| host::TotpCode {
                    code: c.code,
                    seconds_remaining: c.seconds_remaining,
                    period: c.period,
                })
            })
        })
    }

    fn add(&self, i: host::LoginInput) -> VaultResult<String> {
        let r = self.with(|v| v.add(login_input(i)));
        if r.is_ok() {
            self.wrote();
        }
        r
    }

    fn update(&self, id: &str, i: host::LoginInput) -> VaultResult<()> {
        let r = self.with(|v| v.update(id.to_owned(), login_input(i)));
        if r.is_ok() {
            self.wrote();
        }
        r
    }

    fn generate_password(&self) -> VaultResult<Zeroizing<String>> {
        let g = core::generate_password(core::PasswordOptions {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        })
        .map_err(|e| map_err(&e))?;
        Ok(Zeroizing::new(g.text))
    }

    fn passkey_candidates(
        &self,
        c: &host::PasskeyCaller,
        rp_id: &str,
        allow: &[Vec<u8>],
    ) -> VaultResult<Vec<host::PasskeyCandidate>> {
        self.with(|v| {
            v.passkey_candidates(caller(c), rp_id.to_owned(), allow.to_vec())
                .map(|l| {
                    l.into_iter()
                        .map(|p| host::PasskeyCandidate {
                            item_id: p.item_id,
                            credential_id: p.credential_id,
                            title: p.title,
                            user_name: p.user_name,
                            user_display_name: p.user_display_name,
                        })
                        .collect()
                })
        })
    }

    fn passkey_register(
        &self,
        c: &host::PasskeyCaller,
        i: host::PasskeyCreateInput,
    ) -> VaultResult<host::PasskeyRegistration> {
        let r = self.with(|v| {
            v.passkey_register(
                caller(c),
                core::PasskeyCreateInput {
                    rp_id: i.rp_id,
                    rp_name: i.rp_name,
                    user_handle: i.user_handle,
                    user_name: i.user_name,
                    user_display_name: i.user_display_name,
                    algorithms: i.algorithms,
                    client_data_hash: i.client_data_hash,
                    user_verified: i.user_verified,
                    user_verification_required: i.user_verification_required,
                    exclude_credentials: i.exclude_credentials,
                    attach_to: None,
                },
            )
            .map(|r| host::PasskeyRegistration {
                item_id: r.item_id,
                credential_id: r.credential_id,
                authenticator_data: r.authenticator_data,
                attestation_object: r.attestation_object,
                public_key_spki_der: r.public_key_spki_der,
                algorithm: r.algorithm,
            })
        });
        if r.is_ok() {
            self.wrote();
        }
        r
    }

    fn passkey_assert(
        &self,
        c: &host::PasskeyCaller,
        rp_id: &str,
        item_id: &str,
        client_data_hash: &[u8],
        user_verified: bool,
        user_verification_required: bool,
    ) -> VaultResult<host::PasskeyAssertion> {
        self.with(|v| {
            v.passkey_assert(
                caller(c),
                rp_id.to_owned(),
                item_id.to_owned(),
                client_data_hash.to_vec(),
                user_verified,
                user_verification_required,
            )
            .map(|a| host::PasskeyAssertion {
                credential_id: a.credential_id,
                authenticator_data: a.authenticator_data,
                signature: a.signature,
                user_handle: a.user_handle,
            })
        })
    }
}

fn login_input(i: host::LoginInput) -> core::LoginInput {
    core::LoginInput {
        title: i.title,
        username: i.username,
        password: (*i.password).clone(),
        urls: i.urls,
        notes: i.notes,
        totp: i.totp,
        favorite: i.favorite,
    }
}

/// What the bridge asks of the windows and the clipboard, plus the pairing dialogs in flight.
pub struct Hub {
    shell: Arc<dyn Shell>,
    clip: Arc<Clip>,
    /// Mirrors `Settings::clipboard_clear_seconds`.
    pub clear_secs: AtomicU32,
    pending: Mutex<HashMap<String, tokio::sync::oneshot::Sender<bool>>>,
    /// Passkey dialogs (Windows plugin) waiting for the owner; the plugin thread blocks on these.
    pk_confirm: Mutex<HashMap<String, std::sync::mpsc::Sender<bool>>>,
    pk_choose: Mutex<HashMap<String, std::sync::mpsc::Sender<Option<String>>>>,
    /// Every prompt event still waiting for an answer, as `(id, event, payload)`. Windows are
    /// created on demand, so a page that loads after the event was sent asks for these.
    prompts: Mutex<Vec<(String, &'static str, serde_json::Value)>>,
    next_id: AtomicU64,
    /// When the tray's "Lock all devices…" was last chosen (Unix ms, 0 = never): a main window that
    /// is still loading asks for it once through `pending_prompts`.
    lock_all_at: AtomicI64,
}

impl Hub {
    pub fn new(shell: Arc<dyn Shell>, clip: Arc<Clip>, clear_secs: u32) -> Self {
        Self {
            shell,
            clip,
            clear_secs: AtomicU32::new(clear_secs),
            pending: Mutex::new(HashMap::new()),
            pk_confirm: Mutex::new(HashMap::new()),
            pk_choose: Mutex::new(HashMap::new()),
            prompts: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
            lock_all_at: AtomicI64::new(0),
        }
    }

    /// The tray's "Lock all devices…": tells the main window to ask. A window that is not loaded
    /// yet finds it in `pending_prompts` for the next few seconds.
    pub fn ask_lock_all(&self) {
        self.lock_all_at.store(unix_ms(), Ordering::Relaxed);
        self.shell.emit(LOCK_ALL_EVENT, serde_json::Value::Null);
    }

    /// Records a prompt, then sends it to the windows that are already loaded.
    pub(crate) fn post(&self, id: &str, event: &'static str, payload: serde_json::Value) {
        self.prompts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((id.to_owned(), event, payload.clone()));
        self.shell.emit(event, payload);
    }

    pub(crate) fn unpost(&self, id: &str) {
        self.prompts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(i, _, _)| i != id);
    }

    /// Prompts still waiting, oldest first, as `{event, payload}`; for a page that just loaded.
    pub fn pending_prompts(&self) -> Vec<serde_json::Value> {
        let mut out: Vec<serde_json::Value> = self
            .prompts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(_, event, payload)| serde_json::json!({ "event": event, "payload": payload }))
            .collect();
        let at = self.lock_all_at.swap(0, Ordering::Relaxed);
        if at != 0 && unix_ms() - at < LOCK_ALL_REPLAY_MS {
            out.push(serde_json::json!({ "event": LOCK_ALL_EVENT, "payload": null }));
        }
        out
    }

    /// The owner's answer to a `pair-request`. `false` when nothing is waiting under `id`.
    pub fn respond(&self, id: &str, accept: bool) -> bool {
        let tx = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        tx.is_some_and(|tx| tx.send(accept).is_ok())
    }

    /// Opens a pairing request and returns its id and the answer channel.
    fn open_request(&self) -> (String, tokio::sync::oneshot::Receiver<bool>) {
        let id = format!("pair-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), tx);
        (id, rx)
    }

    fn drop_request(&self, id: &str) {
        self.unpost(id);
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }

    /// Asks the owner in the Pocket to approve using a passkey (user presence when Windows Hello
    /// is not there). Blocks up to `wait`; no answer is "no".
    pub fn passkey_confirm(&self, rp_id: &str, user_name: &str, wait: Duration) -> bool {
        let id = format!("passkey-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = std::sync::mpsc::channel();
        self.pk_confirm
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), tx);
        self.post(
            &id,
            "passkey-confirm",
            serde_json::json!({ "id": id, "rpId": rp_id, "userName": user_name }),
        );
        self.shell.show_pocket();
        let answer = rx.recv_timeout(wait);
        self.unpost(&id);
        self.pk_confirm
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        answer == Ok(true)
    }

    /// The owner's answer to a `passkey-confirm`. `false` when nothing waits under `id`.
    pub fn passkey_confirm_respond(&self, id: &str, accept: bool) -> bool {
        let tx = self
            .pk_confirm
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        tx.is_some_and(|tx| tx.send(accept).is_ok())
    }

    /// Asks the owner in the Pocket which passkey to use. `options` are `(credential id hex,
    /// user name)`. `None` means cancelled or no answer within `wait`.
    pub fn passkey_choose(
        &self,
        rp_id: &str,
        options: &[(String, String)],
        wait: Duration,
    ) -> Option<String> {
        let id = format!("passkey-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = std::sync::mpsc::channel();
        self.pk_choose
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), tx);
        let options: Vec<_> = options
            .iter()
            .map(|(c, u)| serde_json::json!({ "credentialId": c, "userName": u }))
            .collect();
        self.post(
            &id,
            "passkey-choose",
            serde_json::json!({ "id": id, "rpId": rp_id, "options": options }),
        );
        self.shell.show_pocket();
        let answer = rx.recv_timeout(wait).ok().flatten();
        self.unpost(&id);
        self.pk_choose
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        answer.filter(|c| options.iter().any(|o| o["credentialId"] == *c))
    }

    /// The owner's answer to a `passkey-choose` (`None` cancels). `false` when nothing waits.
    pub fn passkey_choose_respond(&self, id: &str, credential_id: Option<String>) -> bool {
        let tx = self
            .pk_choose
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
        tx.is_some_and(|tx| tx.send(credential_id).is_ok())
    }

    pub fn copy(&self, value: &str) {
        let secs = self.clear_secs.load(Ordering::Relaxed);
        let _ = self.clip.copy(value, secs);
    }

    /// Clears the clipboard if it still holds the last value Keylet copied (a remote lock does).
    pub fn clear_clipboard(&self) {
        self.clip.clear();
    }
}

/// `BridgeUi` for the app.
pub struct HubUi(pub Arc<Hub>);

impl BridgeUi for HubUi {
    async fn confirm_pairing(&self, name: String, sas: String) -> bool {
        let hub = &self.0;
        let (id, rx) = hub.open_request();
        hub.post(
            &id,
            "pair-request",
            serde_json::json!({ "name": name, "sas": sas, "id": id }),
        );
        hub.shell.show_main();
        let answer = tokio::time::timeout(PAIR_TIMEOUT, rx).await;
        hub.drop_request(&id);
        matches!(answer, Ok(Ok(true)))
    }

    fn copy(&self, _field: CopyField, value: Zeroizing<String>) {
        self.0.copy(&value);
    }

    fn show_unlock(&self) {
        self.0.shell.show_pocket();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::NullShell;
    use keylet_ffi::KdfClass;

    fn slot_with_vault() -> (tempfile::TempDir, Arc<VaultSlot>, Arc<KeyletVault>) {
        let dir = tempfile::tempdir().unwrap();
        let keys = core::generate_device_keys().unwrap();
        let v = KeyletVault::create(
            dir.path().join("v.keyletdb").to_string_lossy().into_owned(),
            "bridge pass".into(),
            KdfClass::Constrained,
            keys,
            core::new_vault_id().unwrap(),
            None,
        )
        .unwrap();
        let slot = Arc::new(VaultSlot::default());
        slot.set(Arc::clone(&v));
        (dir, slot, v)
    }

    fn input(title: &str, pw: &str, url: &str) -> host::LoginInput {
        host::LoginInput {
            title: title.into(),
            username: "sam".into(),
            password: Zeroizing::new(pw.into()),
            urls: vec![url.into()],
            notes: String::new(),
            totp: None,
            favorite: false,
        }
    }

    #[test]
    fn adapter_maps_vault_calls_and_errors() {
        let (_d, slot, vault) = slot_with_vault();
        assert!(slot.is_unlocked());
        let id = slot
            .add(input("Example", "pw-1", "https://example.com/"))
            .unwrap();
        let rec = slot.get(&id).unwrap();
        assert_eq!(&*rec.password, "pw-1");
        assert!(!rec.has_passkey);
        assert_eq!(slot.list().unwrap().len(), 1);
        assert_eq!(slot.search("exam").unwrap()[0].id, id);
        assert_eq!(slot.matches_for_host("example.com").unwrap().len(), 1);
        let cands = slot.site_candidates("example.com", "Example").unwrap();
        assert_eq!(cands[0].summary.id, id);
        slot.update(&id, input("Example", "pw-2", "https://example.com/"))
            .unwrap();
        assert_eq!(&*slot.get(&id).unwrap().password, "pw-2");
        assert_eq!(slot.totp(&id, 0).unwrap(), None);
        assert_eq!(slot.generate_password().unwrap().len(), 20);
        assert_eq!(slot.get("zz").unwrap_err(), BridgeError::InvalidInput);
        assert_eq!(
            slot.get(&"00".repeat(16)).unwrap_err(),
            BridgeError::NotFound
        );

        vault.lock().unwrap();
        assert!(!slot.is_unlocked());
        assert_eq!(slot.list().unwrap_err(), BridgeError::Locked);
        assert_eq!(
            VaultSlot::default().list().unwrap_err(),
            BridgeError::Locked
        );
    }

    #[test]
    fn open_prompts_are_kept_for_late_windows_until_answered() {
        let hub = Arc::new(Hub::new(Arc::new(NullShell), Arc::new(Clip::default()), 90));
        assert!(hub.pending_prompts().is_empty());
        let h = Arc::clone(&hub);
        let t = std::thread::spawn(move || {
            h.passkey_confirm("example.com", "sam", Duration::from_secs(10))
        });
        let mut list = Vec::new();
        for _ in 0..200 {
            list = hub.pending_prompts();
            if !list.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["event"], "passkey-confirm");
        assert_eq!(list[0]["payload"]["rpId"], "example.com");
        let id = list[0]["payload"]["id"].as_str().unwrap().to_owned();
        assert!(hub.passkey_confirm_respond(&id, true));
        assert!(t.join().unwrap());
        assert!(
            hub.pending_prompts().is_empty(),
            "answered prompts are dropped"
        );
    }

    #[test]
    fn pairing_waits_for_the_owner_and_refuses_unknown_ids() {
        let hub = Arc::new(Hub::new(Arc::new(NullShell), Arc::new(Clip::default()), 90));
        assert!(!hub.respond("pair-1", true), "nothing is waiting yet");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (a, b) =
            rt.block_on(async {
                let ui = HubUi(Arc::clone(&hub));
                let t = tokio::spawn(async move {
                    ui.confirm_pairing("Chrome".into(), "123 456".into()).await
                });
                while !hub.respond("pair-1", true) {
                    tokio::task::yield_now().await;
                }
                let yes = t.await.unwrap();
                let ui = HubUi(Arc::clone(&hub));
                let t = tokio::spawn(async move {
                    ui.confirm_pairing("Edge".into(), "654 321".into()).await
                });
                while !hub.respond("pair-2", false) {
                    tokio::task::yield_now().await;
                }
                (yes, t.await.unwrap())
            });
        assert!(a);
        assert!(!b);
    }
}

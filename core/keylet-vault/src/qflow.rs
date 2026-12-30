//! The clean cutover's app flow (ADR 0013 step 3e, part 1): what the app screens call. A child
//! module of `vault` so it can use the store, the engine and the item view.
//!
//! * **Key storage.** A device's ML-DSA-65 seed ξ and the seed of its fresh q-chain X-Wing key
//!   (the DKPK its enrolment binds, Q4) live in the platform's keystore behind [`QKeyStore`]
//!   (Keychain, Windows credential store). [`QDevice::ensure`] keeps C10's rules for both: a seed
//!   is made only in a real keystore, written and read back before use, and never regenerated.
//! * **Unlock.** A password unlock unwraps every chain's VKq and ASKq from its local re-wraps
//!   (`q_keys`) and keeps VKq also under the local-record key, so a quick unlock (LUK) reopens the
//!   chain without the password (ASKq stays password-only). Then [`UnlockedVault::q_password_entry`]
//!   runs one password entry (CU2, V9, CU7, CU8).
//! * **Content.** Once crossed, the item view and every item write go to the chain this device
//!   sits on; the old engine is the read-only archive.
//! * **Sync.** The vault's mailbox methods read and plan both mailboxes (see `vault.rs`); this
//!   module holds the q half.
//! * **Upgrade and reset.** [`UnlockedVault::upgrade_preview`] gives the device list the owner
//!   confirms; [`UnlockedVault::upgrade_start`] starts the chain. "Reset vault keys" is the same
//!   for a re-cut.
//! * **A q-only vault.** [`Vault::join_chain`] makes the database of a device paired onto a
//!   q-chain: its old engine is a local stub that never syncs.

use super::{UnlockedVault, Vault, engine_ms, open_admin};
use crate::Error;
use crate::devices::{DeviceMeta, DeviceStatus};
use crate::welcome::Welcome;
use keylet_cbor::Value;
use keylet_crypto::{
    AdminKey, AdminKeyQ, AeadKey, AlgKey, DeviceId, DeviceKeys, DevicePqKey, ItemId, KdfClass,
    KdfParams, KeyAlg, Kind, LocalQWraps, MetaKey, PqSeedStore, VaultId, VaultKey, XWingKeyPair,
    aad, derive_awk, derive_awk_q, derive_luk, derive_mkey, ensure_pq_seed, open, peek_header,
    random_bytes, seal, unwrap_admin_q, unwrap_vk, wrap_admin, wrap_admin_q, wrap_vk,
};
use keylet_sync::caps::Capability;
use keylet_sync::cutover::{Decision, GenesisPlan};
use keylet_sync::qbody::QBody;
use keylet_sync::qchain::{ChainId, QKeys};
use keylet_sync::qsync::{
    AddedDevice, DeviceChain, PendingInvitee, QChangeKey, QSigner, QSync, QWipeOrder,
};
use keylet_sync::{DeviceRecord, ItemState, PlannedUpload, SecretValue, WipeStatus};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;
use zeroize::Zeroizing;

// ---- platform key storage ---------------------------------------------------------------------

/// What a [`QKeyStore`] holds for one device of one vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QKeySlot {
    /// ξ, the 32-byte ML-DSA-65 seed (O1).
    MlDsaSeed,
    /// The 32-byte seed of the device's q-chain X-Wing key (its fresh DKPK, Q4; opens the
    /// chain's key deliveries, QK2).
    XWingSeed,
}

/// The platform keystore for a device's post-quantum secrets (ADR 0013 C10). One store per
/// device and vault; the platform namespaces it (for example the Keychain service plus the
/// vault id). Implementations must never return a seed they didn't store, and must fail, not
/// overwrite, when a slot is already full.
pub trait QKeyStore {
    /// True only for a real platform keystore (Keychain, the Windows credential store, Android
    /// Keystore); false for a plain file. Seeds are only ever made in a real one.
    fn is_real_keystore(&self) -> bool;
    /// The stored seed, or `None` if the slot is empty. A damaged slot is an error.
    fn load(&self, slot: QKeySlot) -> Result<Option<Zeroizing<[u8; 32]>>, Error>;
    /// Stores a seed in an empty slot.
    fn store(&self, slot: QKeySlot, secret: &[u8; 32]) -> Result<(), Error>;
}

/// An in-memory [`QKeyStore`] for tests (and as a reference for platform implementations).
pub struct MemQKeyStore {
    real: bool,
    slots: Mutex<BTreeMap<QKeySlot, Zeroizing<[u8; 32]>>>,
}

impl MemQKeyStore {
    /// An empty store; `real` says whether it counts as a real keystore (C10).
    pub fn new(real: bool) -> Self {
        Self {
            real,
            slots: Mutex::new(BTreeMap::new()),
        }
    }

    /// A store already holding these seeds (as a platform keystore after a restart).
    pub fn with_seeds(real: bool, mldsa: [u8; 32], xwing: [u8; 32]) -> Self {
        let s = Self::new(real);
        if let Ok(mut m) = s.slots.lock() {
            m.insert(QKeySlot::MlDsaSeed, Zeroizing::new(mldsa));
            m.insert(QKeySlot::XWingSeed, Zeroizing::new(xwing));
        }
        s
    }
}

impl QKeyStore for MemQKeyStore {
    fn is_real_keystore(&self) -> bool {
        self.real
    }

    fn load(&self, slot: QKeySlot) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
        let m = self.slots.lock().map_err(|_| Error::Corrupt)?;
        Ok(m.get(&slot).map(|s| Zeroizing::new(**s)))
    }

    fn store(&self, slot: QKeySlot, secret: &[u8; 32]) -> Result<(), Error> {
        let mut m = self.slots.lock().map_err(|_| Error::Corrupt)?;
        if m.contains_key(&slot) {
            return Err(Error::Io("key slot already holds a seed".into()));
        }
        m.insert(slot, Zeroizing::new(*secret));
        Ok(())
    }
}

/// [`PqSeedStore`] over the ξ slot of a [`QKeyStore`], so ξ goes through
/// [`keylet_crypto::ensure_pq_seed`] unchanged.
struct XiSlot<'a>(&'a dyn QKeyStore);

impl PqSeedStore for XiSlot<'_> {
    fn is_real_keystore(&self) -> bool {
        self.0.is_real_keystore()
    }
    fn load_pq_seed(&self) -> Result<Option<Zeroizing<[u8; 32]>>, keylet_crypto::Error> {
        self.0
            .load(QKeySlot::MlDsaSeed)
            .map_err(|_| keylet_crypto::Error::KeystoreReadBack)
    }
    fn store_pq_seed(&mut self, xi: &[u8; 32]) -> Result<(), keylet_crypto::Error> {
        self.0
            .store(QKeySlot::MlDsaSeed, xi)
            .map_err(|_| keylet_crypto::Error::KeystoreReadBack)
    }
}

/// A device's post-quantum keys: ML-DSA-65 (ξ) and its q-chain X-Wing key.
pub struct QDevice {
    pq: DevicePqKey,
    qdk: XWingKeyPair,
    qkeys: QKeys,
}

impl core::fmt::Debug for QDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("QDevice { [redacted] }")
    }
}

impl QDevice {
    /// The device's keys from `store`, making any that are missing (C10: only in a real keystore,
    /// written and read back before use, never regenerated). A store that isn't real and holds no
    /// seed gives [`Error::QKeysUnavailable`].
    pub fn ensure(store: &dyn QKeyStore) -> Result<Self, Error> {
        let pq = ensure_pq_seed(&mut XiSlot(store)).map_err(|e| match e {
            keylet_crypto::Error::KeystoreRequired => Error::QKeysUnavailable,
            other => Error::Crypto(other),
        })?;
        let qdk = match store.load(QKeySlot::XWingSeed)? {
            Some(s) => XWingKeyPair::from_seed(&s),
            None => {
                if !store.is_real_keystore() {
                    return Err(Error::QKeysUnavailable);
                }
                let k = XWingKeyPair::generate()?;
                store.store(QKeySlot::XWingSeed, k.seed())?;
                match store.load(QKeySlot::XWingSeed)? {
                    Some(back) if *back == *k.seed() => k,
                    _ => return Err(Error::Crypto(keylet_crypto::Error::KeystoreReadBack)),
                }
            }
        };
        Ok(Self::from_parts(pq, qdk))
    }

    /// From known keys (tests, and a store that was already read).
    pub fn from_parts(pq: DevicePqKey, qdk: XWingKeyPair) -> Self {
        let qkeys = QKeys::new(&pq, qdk.public());
        Self { pq, qdk, qkeys }
    }

    /// The new-chain public keys (`DPK_pq` and the fresh DKPK).
    pub fn qkeys(&self) -> &QKeys {
        &self.qkeys
    }

    /// The algorithm-tagged keys a joiner record carries (key 7, ADR 0013 V10): ML-DSA-65 and
    /// the q-chain X-Wing key.
    pub fn record_keys(&self) -> Result<Vec<AlgKey>, Error> {
        let mut v = vec![
            AlgKey::new(KeyAlg::MlDsa65, &*self.pq.public())?,
            AlgKey::new(KeyAlg::XWing, self.qdk.public().as_bytes())?,
        ];
        v.sort_by_key(AlgKey::alg_code);
        Ok(v)
    }

    fn signer<'a>(&'a self, keys: &'a DeviceKeys) -> QSigner<'a> {
        QSigner {
            keys,
            pq: &self.pq,
            qkeys: &self.qkeys,
            qdk: &self.qdk,
        }
    }
}

/// A joiner record (ADR 0003 §11) that can be paired onto a q-chain: the classic record plus the
/// ML-DSA-65 and q-chain X-Wing keys (key 7).
pub fn device_record_q(
    keys: &DeviceKeys,
    device_id: DeviceId,
    params: KdfParams,
    meta: Option<&DeviceMeta>,
    q: &QDevice,
) -> Result<DeviceRecord, Error> {
    let mut r = super::device_record_with_meta(keys, device_id, params, meta);
    r.ext.keys = q.record_keys()?;
    Ok(r)
}

// ---- what the app shows -------------------------------------------------------------------------

/// Where this device is in the clean cutover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutoverPhase {
    /// No cutover seen: the vault is on its original chain.
    NotStarted,
    /// An invite (or a chain this device opened without joining) waits: unlock with the master
    /// password to join.
    JoinPending,
    /// On a post-quantum chain.
    Upgraded,
    /// On a chain that is out; the next password entry re-cuts (O9: "Post-quantum protection
    /// paused").
    Paused,
    /// This device was removed on the chain it sits on.
    Removed,
    /// The stored cutover state doesn't open (damaged or from another vault): the cutover is
    /// off on this device and nothing overwrites the state.
    Unreadable,
}

/// Why "Upgrade vault protection" (or "Reset vault keys") can't run now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeBlock {
    /// Already on a post-quantum chain (use "Reset vault keys").
    AlreadyUpgraded,
    /// Not upgraded yet ("Reset vault keys" only applies after the upgrade).
    NotUpgraded,
    /// An invite waits: join instead (unlock with the password).
    JoinPending,
    /// Some active devices run an older Keylet ("Needs an update", B-T15).
    DevicesNeedUpdate,
    /// This device can't make changes.
    ReadOnly,
    /// This device has no post-quantum keys (no real keystore attached).
    NoKeys,
}

/// What "Upgrade vault protection" (or "Reset vault keys") would do: the list the owner
/// confirms before anything is written (CU1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradePreview {
    /// `None` when it can run now.
    pub blocked: Option<UpgradeBlock>,
    /// Devices that will be invited (this device not included).
    pub invitees: Vec<DeviceId>,
    /// Devices it should invite but can't (no authenticated key): they pair again afterwards.
    pub must_repair: Vec<DeviceId>,
    /// Active devices that run an older Keylet (protocol below 3).
    pub needs_update: Vec<DeviceId>,
}

/// O8 on a q-chain (build note 3e-1): devices outside the owner's control that hold this chain's
/// admin key ASKq. A removed device keeps ASKq (O6), and so does every device it added on the
/// chain (their Welcome carried it). Remedy: remove them, then "Reset vault keys".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminKeyWarning {
    /// Removed devices that held ASKq ("Admin key held by <names>").
    pub removed_holders: Vec<DeviceId>,
    /// Devices added on the chain under that key by one of them, with sponsor and time.
    pub added_by_them: Vec<AddedDevice>,
}

/// Everything the cutover screens read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutoverStatus {
    /// Where this device is.
    pub phase: CutoverPhase,
    /// The chain this device sits on.
    pub chain_id: Option<ChainId>,
    /// "Upgrade vault protection" can run now (the device list still needs confirming).
    pub upgrade_available: bool,
    /// Active devices on an older Keylet (shown as "Needs an update").
    pub needs_update: Vec<DeviceId>,
    /// Invitees still to join, with the end of their 90 days (V9).
    pub pending: Vec<PendingInvitee>,
    /// Invitees whose 90 days are over: the next password entry removes them (owner answer:
    /// automatically).
    pub due_for_removal: Vec<DeviceId>,
    /// Invitees the last password entry removed ("Expired: pair again").
    pub expired_removed: Vec<DeviceId>,
    /// ADR 0013 3g (O1): invites the last password entry couldn't open with the current
    /// password: the app asks once for "the master password you used before"
    /// ([`UnlockedVault::q_open_invite_with_earlier_password`]).
    pub earlier_password_invites: Vec<ChainId>,
    /// ADR 0013 F6: "Unknown device in this upgrade": the chain this device would join invites
    /// devices it doesn't know. The owner answers with
    /// [`UnlockedVault::q_answer_unknown_invitees`] ("Continue" or "Don't join").
    pub unknown_invitees: Option<UnknownInviteesQuestion>,
    /// A new Recovery Kit is needed (V6, N6).
    pub needs_kit: bool,
    /// O8 analogue.
    pub admin_key_warning: Option<AdminKeyWarning>,
    /// This device holds ASKq of its chain (false after a quick unlock: actions that need it ask
    /// for the password).
    pub has_admin_key: bool,
}

/// ADR 0013 F6: a device invited to a chain this device would join, that this device doesn't
/// know (not in its old device list, not on its chain or a chain the owner confirmed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownInvitee {
    /// The device.
    pub id: DeviceId,
    /// Its name, if a chain this device opened carries one (a q `device_add`).
    pub meta: Option<DeviceMeta>,
    /// Who added it: the sponsor of its `device_add`, else the chain's author (who invited it).
    pub added_by: DeviceId,
    /// That device's name, if known.
    pub added_by_meta: Option<DeviceMeta>,
}

/// ADR 0013 F6: the question "Unknown device in this upgrade".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownInviteesQuestion {
    /// The chain this device would join.
    pub chain_id: ChainId,
    /// The devices it invites that this device doesn't know.
    pub devices: Vec<UnknownInvitee>,
    /// F6b: "Remove this device" is offered ([`UnlockedVault::q_remove_unknown_invitee`]).
    pub can_remove: bool,
}

/// One device as the upgraded vault's Devices list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainDevice {
    /// The device.
    pub id: DeviceId,
    /// This device.
    pub this_device: bool,
    /// Name, platform, model (from the old registry or the q `device_add`).
    pub meta: Option<DeviceMeta>,
    /// Active, removed or lost on the chain this device sits on.
    pub status: DeviceStatus,
    /// Joined the chain (enrolled, the author, or added); false: still invited.
    pub joined: bool,
    /// Where it is (B-T12: "on another chain").
    pub chain: DeviceChain,
    /// Paired onto the chain by this sponsor (V10), with the time.
    pub added_by: Option<(DeviceId, u64)>,
    /// Its remote wipe, on the chain or on the old chain if it never joined.
    pub wipe: WipeStatus,
}

/// What a password entry did, for the screens.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QEntryOutcome {
    /// Chains whose invite opened.
    pub joined: Vec<ChainId>,
    /// Invitees removed by the 90-day limit.
    pub expired: Vec<DeviceId>,
    /// "Upgrade vault protection" or "Reset vault keys" is due (no eligible chain left).
    pub start_needed: bool,
    /// ADR 0013 F6: a chain with unknown invitees waits for the owner (nothing joined it).
    pub confirm_needed: Option<ChainId>,
}

// ---- local seals ------------------------------------------------------------------------------

/// Local record holding each chain's VKq for quick unlock: `n × (chain_id ‖ VKq)`.
const Q_LOCAL: &str = "q_chain_keys";
/// Local record marking a vault that lives on a q-chain only (`[1]`).
const Q_ONLY: &str = "q_only";
/// Local record: per chain, the highest q password change applied (`chain_id ‖ u64 hlc ‖
/// author ‖ u64 seq`).
const Q_PW_MARKER: &str = "q_pw_marker";
const Q_LOCAL_FLOOR: usize = 256;

/// The Argon2 cap for an invite (V8: the Desktop class, 256 MiB, as the Welcome's).
fn invite_params(own: KdfParams) -> KdfParams {
    let cap = KdfClass::Desktop.params();
    if own.m_kib > cap.m_kib { cap } else { own }
}

/// The author's local re-wraps of a chain it started (as [`keylet_crypto::OpenedInvite`]'s
/// `into_local` for an invitee): VKq under `wrap_pw`, ASKq under `admin_wrap_q`.
fn local_wraps(
    password: &str,
    own: KdfParams,
    vault_id: &VaultId,
    chain_id: &ChainId,
    device_id: &DeviceId,
    vkq: &VaultKey,
    ask: &AdminKeyQ,
) -> Result<LocalQWraps, Error> {
    let salt_pw = random_bytes::<16>()?;
    let mkey = derive_mkey(password, &salt_pw, own)?;
    let luk = derive_luk(&mkey, vault_id, device_id);
    let awkq = derive_awk_q(&mkey, vault_id, chain_id, device_id);
    drop(mkey);
    Ok(LocalQWraps {
        salt_pw,
        params: own,
        wrap_pw: wrap_vk(&luk, vkq, 0, vault_id, device_id)?,
        admin_wrap_q: wrap_admin_q(&awkq, ask, vault_id, chain_id, device_id)?,
    })
}

/// A joiner's name sealed under the chain's genesis key (the ADR 0003 `meta` seal at epoch 0).
fn seal_q_meta(
    m: &DeviceMeta,
    vkq: &VaultKey,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<Vec<u8>, Error> {
    let key = MetaKey::derive(vkq, vault_id, 0);
    Ok(seal(
        Kind::DeviceMeta,
        &key,
        0,
        &m.encode(),
        &aad::device_meta(vault_id, device_id),
    )?)
}

/// What this device knows about another one's name (ADR 0013 build note 1.6d).
#[derive(Debug, Default)]
struct KnownName {
    meta: Option<DeviceMeta>,
    sponsor: Option<DeviceId>,
}

/// One device's adds on earlier chains, oldest first, as sponsor and readable name. Names that
/// differ prove nothing, so none is shown; with no readable name, the sponsor is kept only if
/// every add agrees on it.
fn agreed_name(adds: &[(DeviceId, Option<DeviceMeta>)]) -> KnownName {
    let mut readable = adds.iter().filter_map(|(s, m)| Some((s, m.as_ref()?)));
    let Some((sponsor, meta)) = readable.next() else {
        let first = adds.first().map(|(s, _)| *s);
        return KnownName {
            meta: None,
            sponsor: first.filter(|f| adds.iter().all(|(s, _)| s == f)),
        };
    };
    if readable.any(|(_, m)| m != meta) {
        return KnownName::default();
    }
    KnownName {
        meta: Some(meta.clone()),
        sponsor: Some(*sponsor),
    }
}

fn open_q_meta(
    b: &[u8],
    vkq: &VaultKey,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Option<DeviceMeta> {
    let (kind, epoch) = peek_header(b).ok()?;
    if kind != Kind::DeviceMeta || epoch != 0 {
        return None;
    }
    let key = MetaKey::derive(vkq, vault_id, 0);
    let pt = open(
        Kind::DeviceMeta,
        &key,
        0,
        b,
        &aad::device_meta(vault_id, device_id),
    )
    .ok()?;
    DeviceMeta::decode(&pt)
}

/// One entry of a q `password_change` payload (build note 3e-4): ADR 0003 §13's
/// `salt, params, LUK, admin wrap` for one set of parameters, as canonical CBOR
/// `{0: salt[16], 1: {0: m, 1: t, 2: p}, 2: LUK[32], 3: admin_wrap_q, ?4: admin_wrap}`.
fn q_pw_entry(
    salt: &[u8; 16],
    p: KdfParams,
    luk: &[u8; 32],
    admin_wrap_q: &[u8],
    admin_wrap: Option<Vec<u8>>,
) -> Value {
    let i = |n: u32| Value::Int(i128::from(n));
    let mut m = vec![
        (Value::Int(0), Value::Bytes(salt.to_vec())),
        (
            Value::Int(1),
            Value::Map(vec![
                (Value::Int(0), i(p.m_kib)),
                (Value::Int(1), i(p.t)),
                (Value::Int(2), i(p.p)),
            ]),
        ),
        (Value::Int(2), Value::Bytes(luk.to_vec())),
        (Value::Int(3), Value::Bytes(admin_wrap_q.to_vec())),
    ];
    if let Some(w) = admin_wrap {
        m.push((Value::Int(4), Value::Bytes(w)));
    }
    Value::Map(m)
}

/// A parsed [`q_pw_entry`].
struct QPwEntry {
    salt: [u8; 16],
    params: KdfParams,
    luk: keylet_crypto::Luk,
    admin_wrap_q: Vec<u8>,
    admin_wrap: Option<Vec<u8>>,
}

/// Most entries a q password-change payload may carry.
const MAX_PW_ENTRIES: usize = 4;

fn parse_q_pw_payload(b: &[u8]) -> Option<Vec<QPwEntry>> {
    let Value::Array(es) = keylet_cbor::decode(b).ok()? else {
        return None;
    };
    if es.is_empty() || es.len() > MAX_PW_ENTRIES {
        return None;
    }
    let bytes = |v: &Value| match v {
        Value::Bytes(b) => Some(b.clone()),
        _ => None,
    };
    let mut out = Vec::new();
    for e in &es {
        let Value::Map(m) = e else { return None };
        if !(4..=5).contains(&m.len()) {
            return None;
        }
        let get = |k: i128| m.iter().find(|(x, _)| *x == Value::Int(k)).map(|(_, v)| v);
        let salt: [u8; 16] = bytes(get(0)?)?.try_into().ok()?;
        let params = super::kdf_params_of(get(1)?)?;
        let luk: [u8; 32] = bytes(get(2)?)?.try_into().ok()?;
        let admin_wrap_q = bytes(get(3)?)?;
        let admin_wrap = match get(4) {
            Some(v) => Some(bytes(v)?),
            None if m.len() == 4 => None,
            None => return None,
        };
        if admin_wrap_q.is_empty() || admin_wrap.as_ref().is_some_and(Vec::is_empty) {
            return None;
        }
        out.push(QPwEntry {
            salt,
            params,
            luk: keylet_crypto::Luk::from_bytes(luk),
            admin_wrap_q,
            admin_wrap,
        });
    }
    Some(out)
}

/// Opens one chain's local key re-wraps with `password`: VKq and ASKq.
fn open_row(
    row: &keylet_store::QKeyRow,
    password: &str,
    vid: &VaultId,
    did: &DeviceId,
) -> Option<(VaultKey, AdminKeyQ)> {
    let params = KdfParams {
        m_kib: row.kdf_m,
        t: row.kdf_t,
        p: row.kdf_p,
    };
    let mkey = derive_mkey(password, &row.salt_pw, params).ok()?;
    let luk = derive_luk(&mkey, vid, did);
    let awkq = derive_awk_q(&mkey, vid, &row.chain_id, did);
    drop(mkey);
    let (vkq, _) = unwrap_vk(&luk, &row.wrap_pw, vid, did).ok()?;
    let ask = unwrap_admin_q(&awkq, &row.admin_wrap, vid, &row.chain_id, did).ok()?;
    Some((vkq, ask))
}

/// High bit of a planned upload's ticket: the q half planned it.
pub(super) const Q_TICKET: u64 = 1 << 63;

impl UnlockedVault {
    // ---- keys and unlock --------------------------------------------------------------------

    /// Attaches this device's post-quantum keys from the platform keystore, making them if
    /// missing (C10). Idempotent. Needed before any cutover action and for the q half of sync.
    pub fn attach_q_keys(&mut self, store: &dyn QKeyStore) -> Result<(), Error> {
        if self.qdev.is_none() {
            self.qdev = Some(QDevice::ensure(store)?);
        }
        Ok(())
    }

    /// Attaches known keys (tests).
    pub fn attach_q_device(&mut self, d: QDevice) {
        self.qdev = Some(d);
    }

    /// True once post-quantum keys are attached.
    pub fn has_q_keys(&self) -> bool {
        self.qdev.is_some()
    }

    /// [`Self::q_load`] that never fails the unlock: a stored state that doesn't open turns the
    /// cutover off on this device ([`CutoverPhase::Unreadable`]) and is left as it is.
    pub(super) fn q_load_or_disable(&mut self, password: Option<&str>) {
        if self.q_load(password).is_err() {
            self.q = None;
            self.q_items = None;
            self.q_unreadable = true;
            self.rebuild_view();
        }
    }

    /// Loads the cutover state at unlock (step 3e): with the password, every chain's VKq and
    /// ASKq from its local re-wraps (and VKq is kept for quick unlock); without it (LUK), VKq from
    /// the quick-unlock seal only. A vault that never saw a cutover gets an idle state, saved
    /// only once something arrives. Errors only for a stored state that doesn't open.
    pub(super) fn q_load(&mut self, password: Option<&str>) -> Result<(), Error> {
        self.q_only = self.local_record(Q_ONLY, Q_LOCAL_FLOOR)?.is_some();
        let mut q = match self.load_cutover()? {
            Some(q) => q,
            None => QSync::new(self.meta.vault_id, self.meta.device_id),
        };
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        // Quick-unlock seal first; a password then also gives ASKq.
        if let Some(pt) = self.local_record(Q_LOCAL, Q_LOCAL_FLOOR)? {
            for e in pt.as_chunks::<64>().0 {
                let mut c = [0u8; 32];
                c.copy_from_slice(&e[..32]);
                let mut k = [0u8; 32];
                k.copy_from_slice(&e[32..]);
                q.set_chain_keys(&c, VaultKey::from_bytes(k), None);
            }
        }
        if let Some(pw) = password {
            for row in self.store.q_keys()? {
                let params = KdfParams {
                    m_kib: row.kdf_m,
                    t: row.kdf_t,
                    p: row.kdf_p,
                };
                // A row that doesn't open under this password (stale after a change on another
                // build) is skipped; the quick-unlock seal still gives VKq.
                let Ok(mkey) = derive_mkey(pw, &row.salt_pw, params) else {
                    continue;
                };
                let luk = derive_luk(&mkey, &vid, &did);
                let awkq = derive_awk_q(&mkey, &vid, &row.chain_id, &did);
                drop(mkey);
                let Ok((vkq, _)) = unwrap_vk(&luk, &row.wrap_pw, &vid, &did) else {
                    continue;
                };
                let ask = unwrap_admin_q(&awkq, &row.admin_wrap, &vid, &row.chain_id, &did).ok();
                q.set_chain_keys(&row.chain_id, vkq, ask);
            }
        }
        q.set_unlocked_at(engine_ms());
        self.q = Some(q);
        if password.is_some() {
            self.q_seal_local()?;
        }
        self.q_refresh_items();
        self.rebuild_view();
        Ok(())
    }

    /// Writes the quick-unlock seal of every chain key this device holds.
    fn q_seal_local(&self) -> Result<(), Error> {
        let Some(q) = &self.q else { return Ok(()) };
        let mut pt = Zeroizing::new(Vec::new());
        for c in q.cutover().opened() {
            if let Some(k) = q.genesis_key(c) {
                pt.extend_from_slice(c);
                pt.extend_from_slice(k.expose());
            }
        }
        if pt.is_empty() {
            return Ok(());
        }
        self.put_local_record(Q_LOCAL, &pt, Q_LOCAL_FLOOR)
    }

    /// Persists the q state now (after an action outside a commit).
    pub(super) fn q_persist(&mut self) -> Result<(), Error> {
        let Some(mut q) = self.q.take() else {
            return Ok(());
        };
        let r = if q.is_idle() {
            Ok(())
        } else {
            self.save_cutover(&mut q)
        };
        self.q = Some(q);
        if r.is_ok() {
            self.q_dirty = false;
        }
        self.q_refresh_items();
        self.rebuild_view();
        r
    }

    /// One master-password entry (CU2, V9, CU7, CU8) after a password unlock: opens every
    /// pending invite (keeping its local re-wraps, B-T3), removes invitees past their 90 days,
    /// moves to a better chain and relays. A vault that never saw a cutover does nothing.
    /// `StartFromOld` / `Recut` are reported as `start_needed`: the owner confirms the device
    /// list first ([`Self::upgrade_preview`]).
    pub fn q_password_entry(&mut self, password: &str) -> Result<QEntryOutcome, Error> {
        self.q_password_entry_at(password, engine_ms())
    }

    /// ADR 0013 3g (O1b): an upgrade is under way and this device hasn't joined it.
    pub(super) fn q_upgrade_under_way(&self) -> bool {
        self.q.as_ref().is_some_and(QSync::upgrade_under_way)
    }

    /// ADR 0013 3g (O1a): opens the invite to `chain` with `earlier`, "the master password you
    /// used before", when it doesn't open with the current one. `current` is checked first
    /// (wrong: [`Error::WrongPassword`]); the invite's keys are re-wrapped under `current` only;
    /// `earlier` is used for this invite and never stored. Then the usual password entry runs
    /// with `current` (join, move, relay). An `earlier` that doesn't open it:
    /// [`Error::WrongPassword`]; no such invite waits: [`Error::UpgradeUnavailable`].
    pub fn q_open_invite_with_earlier_password(
        &mut self,
        chain: &ChainId,
        current: &str,
        earlier: &str,
    ) -> Result<QEntryOutcome, Error> {
        self.q_open_invite_with_earlier_password_at(chain, current, earlier, engine_ms())
    }

    /// [`Self::q_open_invite_with_earlier_password`] at `now`.
    #[doc(hidden)]
    pub fn q_open_invite_with_earlier_password_at(
        &mut self,
        chain: &ChainId,
        current: &str,
        earlier: &str,
        now: u64,
    ) -> Result<QEntryOutcome, Error> {
        drop(self.check_password(current)?);
        if !self
            .q
            .as_ref()
            .is_some_and(|q| q.pending_invites().contains(chain))
        {
            return Err(Error::UpgradeUnavailable(
                "no upgrade invite waits for that password",
            ));
        }
        let Some(d) = self.qdev.as_ref() else {
            return Err(Error::QKeysUnavailable);
        };
        let Some(q) = self.q.as_mut() else {
            return Err(Error::UpgradeUnavailable(
                "no upgrade invite waits for that password",
            ));
        };
        let signer = d.signer(self.engine.device_keys());
        let dk = self.engine.device_keys().dkpk_pair();
        let opened = q
            .open_invite(&self.engine, chain, earlier, dk, now)
            .or_else(|_| q.open_invite(&self.engine, chain, earlier, signer.qdk, now))
            .map_err(|_| Error::WrongPassword)?;
        let own = KdfParams {
            m_kib: self.meta.kdf_m,
            t: self.meta.kdf_t,
            p: self.meta.kdf_p,
        };
        let w = opened.into_local(
            current,
            own,
            &self.meta.vault_id,
            chain,
            &self.meta.device_id,
        )?;
        self.put_q_keys(chain, &w)?;
        let mut out = self.q_password_entry_at(current, now)?;
        if !out.joined.contains(chain) {
            out.joined.insert(0, *chain);
        }
        Ok(out)
    }

    /// [`Self::q_password_entry`] at `now` (tests of the 90-day limit, B-T8).
    #[doc(hidden)]
    pub fn q_password_entry_at(
        &mut self,
        password: &str,
        now: u64,
    ) -> Result<QEntryOutcome, Error> {
        let idle = self.q.as_ref().is_none_or(QSync::is_idle);
        if idle {
            return Ok(QEntryOutcome::default());
        }
        let Some(d) = self.qdev.as_ref() else {
            return Err(Error::QKeysUnavailable);
        };
        let Some(q) = self.q.as_mut() else {
            return Ok(QEntryOutcome::default());
        };
        let signer = d.signer(self.engine.device_keys());
        let dk = self.engine.device_keys().dkpk_pair();
        let (rep, opened) = q.password_entry(&self.engine, password, dk, &signer, now)?;
        let own = KdfParams {
            m_kib: self.meta.kdf_m,
            t: self.meta.kdf_t,
            p: self.meta.kdf_p,
        };
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        for (c, o) in opened {
            let w = o.into_local(password, own, &vid, &c, &did)?;
            self.put_q_keys(&c, &w)?;
        }
        let out = QEntryOutcome {
            joined: rep.opened.clone(),
            expired: rep.expired.clone(),
            start_needed: matches!(rep.decision, Some(Decision::StartFromOld | Decision::Recut))
                && self.q.as_ref().is_some_and(|q| q.cutover().crossed()),
            confirm_needed: match rep.decision {
                Some(Decision::Confirm(c)) => Some(c),
                _ => None,
            },
        };
        self.q_last_expired.clone_from(&out.expired);
        self.q_needs_earlier = self
            .q
            .as_ref()
            .map_or_else(Vec::new, QSync::pending_invites);
        self.q_seal_local()?;
        self.q_persist()?;
        Ok(out)
    }

    /// ADR 0013 F6: the owner's answer to "Unknown device in this upgrade" on `chain` (from
    /// [`CutoverStatus::unknown_invitees`]): `accept` ("Continue") joins as usual; `false`
    /// ("Don't join") refuses that chain for good on this device (it never joins it, its invite
    /// list adds no unknown device here, and nothing is relayed into it). No password needed:
    /// the chain was opened at the last password entry. Then the device moves, relays and keeps
    /// its keys as after a password entry. A chain that isn't asked about:
    /// [`Error::UpgradeUnavailable`].
    pub fn q_answer_unknown_invitees(
        &mut self,
        chain: &ChainId,
        accept: bool,
    ) -> Result<QEntryOutcome, Error> {
        self.q_answer_unknown_invitees_at(chain, accept, engine_ms())
    }

    /// [`Self::q_answer_unknown_invitees`] at `now`.
    #[doc(hidden)]
    pub fn q_answer_unknown_invitees_at(
        &mut self,
        chain: &ChainId,
        accept: bool,
        now: u64,
    ) -> Result<QEntryOutcome, Error> {
        let none = || Error::UpgradeUnavailable("no unknown device waits for an answer");
        let Some(d) = self.qdev.as_ref() else {
            return Err(Error::QKeysUnavailable);
        };
        let Some(q) = self.q.as_mut() else {
            return Err(none());
        };
        let signer = d.signer(self.engine.device_keys());
        let rep = q
            .answer_unknown_invitees(&self.engine, chain, accept, &signer, now)
            .map_err(|e| match e {
                keylet_sync::Error::Malformed(_) => none(),
                e => e.into(),
            })?;
        let out = QEntryOutcome {
            joined: Vec::new(),
            expired: rep.expired.clone(),
            start_needed: matches!(rep.decision, Some(Decision::StartFromOld | Decision::Recut))
                && self.q.as_ref().is_some_and(|q| q.cutover().crossed()),
            confirm_needed: match rep.decision {
                Some(Decision::Confirm(c)) => Some(c),
                _ => None,
            },
        };
        self.q_last_expired.extend(out.expired.iter().copied());
        self.q_seal_local()?;
        self.q_persist()?;
        Ok(out)
    }

    /// Device names, and who added each device, from what this device already stores (ADR 0013
    /// build note 1.6d): the old registry, then the current chain's own counting adds, then the
    /// eligible adds of earlier chains ([`Cutover::name_adds`]). Earlier chains that disagree
    /// about a device give it neither a name nor a sponsor.
    fn q_device_names(&self, q: &QSync) -> BTreeMap<DeviceId, KnownName> {
        let open = |chain: &ChainId, sealed: &[u8], id: &DeviceId| {
            open_q_meta(sealed, &q.genesis_key(chain)?, &self.meta.vault_id, id)
        };
        let mut out: BTreeMap<DeviceId, KnownName> = BTreeMap::new();
        if let Some(c) = q.cutover().current() {
            for a in q.added_devices(&c) {
                out.insert(
                    a.device_id,
                    KnownName {
                        meta: open(&c, &a.meta, &a.device_id),
                        sponsor: Some(a.sponsor),
                    },
                );
            }
        }
        for d in self.devices() {
            if d.meta.is_some() {
                out.entry(d.id).or_default().meta = d.meta;
            }
        }
        // Per device: every earlier add's sponsor and name.
        let mut earlier: BTreeMap<DeviceId, Vec<(DeviceId, Option<DeviceMeta>)>> = BTreeMap::new();
        for a in q.cutover().name_adds(&self.engine.old_view()) {
            let meta = open(&a.chain, &a.meta, &a.device_id);
            earlier
                .entry(a.device_id)
                .or_default()
                .push((a.sponsor, meta));
        }
        for (id, adds) in earlier {
            let found = agreed_name(&adds);
            let e = out.entry(id).or_default();
            if e.meta.is_none() {
                e.meta = found.meta;
            }
            e.sponsor = e.sponsor.or(found.sponsor);
        }
        out
    }

    /// Every device name this device knows, as the Devices list shows them (ADR 0013 build note
    /// 1.6g). Display only: an empty or unreadable name is left out, and nothing may depend on
    /// one being there.
    pub fn device_names(&self) -> BTreeMap<DeviceId, String> {
        let named = |(id, meta): (DeviceId, Option<DeviceMeta>)| {
            let name = meta?.name;
            (!name.trim().is_empty()).then_some((id, name))
        };
        match &self.q {
            Some(q) => {
                let all = self.q_device_names(q).into_iter();
                all.map(|(id, n)| (id, n.meta)).filter_map(named).collect()
            }
            None => {
                let old = self.devices().into_iter().map(|d| (d.id, d.meta));
                old.filter_map(named).collect()
            }
        }
    }

    /// ADR 0013 F6: the "Unknown device in this upgrade" question, with names where known.
    fn unknown_invitees_question(&self, q: &QSync) -> Option<UnknownInviteesQuestion> {
        let (c, ids) = q.unknown_invitees_question(&self.engine)?;
        let author = q.cutover().chain(&c)?.info.author;
        let names = self.q_device_names(q);
        let name = |id: &DeviceId| names.get(id).and_then(|n| n.meta.clone());
        let devices = ids
            .into_iter()
            .map(|id| {
                let added_by = names.get(&id).and_then(|n| n.sponsor).unwrap_or(author);
                UnknownInvitee {
                    id,
                    meta: name(&id),
                    added_by,
                    added_by_meta: name(&added_by),
                }
            })
            .collect();
        Some(UnknownInviteesQuestion {
            chain_id: c,
            devices,
            can_remove: q.unknown_removal_offered(&self.engine, &c),
        })
    }

    // ---- content ----------------------------------------------------------------------------

    /// The chain whose content the vault shows (crossed, holding its genesis key).
    pub(super) fn q_content_chain(&self) -> Option<ChainId> {
        let q = self.q.as_ref()?;
        let c = q.cutover().current()?;
        q.genesis_key(&c).map(|_| c)
    }

    /// Recomputes the item states from the current chain (or clears them before crossing).
    pub(super) fn q_refresh_items(&mut self) {
        self.q_items = self.q_content_chain().and_then(|c| {
            let q = self.q.as_ref()?;
            Some(q.cutover().chain(&c)?.content().items())
        });
    }

    /// One item's state: the chain's once crossed, else the engine's.
    pub(super) fn item_state(&self, id: &ItemId) -> Option<&ItemState> {
        match &self.q_items {
            Some(m) => m.get(id),
            None => self.engine.item(id),
        }
    }

    /// True if item writes go to the q-chain.
    pub(super) fn q_routed(&self) -> bool {
        self.q_items.is_some()
    }

    /// Whether this device may write on its q-chain.
    pub(super) fn q_can_edit(&self) -> bool {
        let (Some(q), Some(c)) = (self.q.as_ref(), self.q_content_chain()) else {
            return false;
        };
        self.qdev.is_some() && q.cutover().reg(&c).active.contains(&self.meta.device_id)
    }

    /// Writes item fields, to the q-chain once crossed (as [`keylet_sync::Engine::put`]).
    pub(super) fn put_item(
        &mut self,
        id: ItemId,
        writes: Vec<(u64, Value)>,
        now_ms: u64,
    ) -> Result<(), keylet_sync::Error> {
        if !self.q_routed() {
            return self.engine.put(id, writes, now_ms).map(|_| ());
        }
        let mut writes = writes;
        if writes.is_empty() {
            return Err(keylet_sync::Error::Malformed("empty item_put"));
        }
        writes.sort_by_key(|(f, _)| *f);
        if writes.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(keylet_sync::Error::Malformed("duplicate field"));
        }
        for (_, v) in &writes {
            if keylet_cbor::decode(&keylet_cbor::encode(v)).as_ref() != Ok(v) {
                return Err(keylet_sync::Error::Malformed("value"));
            }
        }
        let body = QBody::ItemPut {
            item_id: id,
            writes: writes
                .into_iter()
                .map(|(f, v)| (f, SecretValue::new(v)))
                .collect(),
        };
        self.q_write(&[body], now_ms)
    }

    /// Purges an item, on the q-chain once crossed.
    pub(super) fn purge_item(&mut self, id: ItemId, now_ms: u64) -> Result<(), keylet_sync::Error> {
        if !self.q_routed() {
            return self.engine.purge(id, now_ms).map(|_| ());
        }
        self.q_write(&[QBody::ItemPurge { item_id: id }], now_ms)
    }

    fn q_write(&mut self, bodies: &[QBody], now_ms: u64) -> Result<(), keylet_sync::Error> {
        let c = self
            .q_content_chain()
            .ok_or(keylet_sync::Error::NotActive)?;
        let d = self.qdev.as_ref().ok_or(keylet_sync::Error::NotActive)?;
        let q = self.q.as_mut().ok_or(keylet_sync::Error::NotActive)?;
        let signer = d.signer(self.engine.device_keys());
        q.write(&c, bodies, &signer, now_ms)?;
        self.q_dirty = true;
        self.q_refresh_items();
        Ok(())
    }

    // ---- sync (the q half) --------------------------------------------------------------------

    /// Plans the q half of a round (tickets tagged with [`Q_TICKET`]).
    pub(super) fn q_plan(&mut self) -> Result<Vec<PlannedUpload>, Error> {
        let (Some(q), Some(d)) = (self.q.as_mut(), self.qdev.as_ref()) else {
            return Ok(Vec::new());
        };
        if q.is_idle() {
            return Ok(Vec::new());
        }
        let signer = d.signer(self.engine.device_keys());
        let mut out = if self.q_only {
            q.plan_q(&signer)?
        } else {
            q.plan(&self.engine, &signer)?
        };
        for p in &mut out {
            p.ticket |= Q_TICKET;
        }
        self.q_dirty = true;
        Ok(out)
    }

    /// A q-chain wipe order for this device (step 3d), for the wipe executor.
    pub fn q_wipe_order(&self) -> Option<QWipeOrder> {
        self.q.as_ref().and_then(QSync::wipe_order)
    }

    /// The signed `wiped` report for a q wipe order. Build it before anything is deleted.
    pub fn q_wiped_report(&mut self, order: &QWipeOrder) -> Result<Vec<PlannedUpload>, Error> {
        let (Some(q), Some(d)) = (self.q.as_mut(), self.qdev.as_ref()) else {
            return Err(Error::QKeysUnavailable);
        };
        let signer = d.signer(self.engine.device_keys());
        Ok(q.wiped_uploads(order, &signer, engine_ms())?)
    }

    /// True if this device holds a wipe order on either chain (the old one only while it
    /// honours it, V4).
    pub fn has_wipe_order(&self) -> bool {
        self.wipe_order().is_some() || self.q_wipe_order().is_some()
    }

    /// The signed `wiped` report for whichever order this device holds (the q-chain's first).
    /// Build it before anything is deleted.
    pub fn wiped_report_any(&mut self) -> Result<Vec<PlannedUpload>, Error> {
        if let Some(o) = self.q_wipe_order() {
            return self.q_wiped_report(&o);
        }
        match self.wipe_order() {
            Some(o) => self.wiped_report(&o),
            None => Ok(Vec::new()),
        }
    }

    /// Lock all on the q-chain (crossed devices only). Returns how many members it goes to.
    pub(super) fn q_lock_all(&mut self) -> Result<Option<usize>, Error> {
        if self.q_content_chain().is_none() {
            return Ok(None);
        }
        let (Some(q), Some(d)) = (self.q.as_mut(), self.qdev.as_ref()) else {
            return Ok(None);
        };
        let signer = d.signer(self.engine.device_keys());
        let n = q.lock_all(&signer, engine_ms()).map_err(|e| match e {
            keylet_sync::Error::RateLimited { retry_after_ms } => {
                Error::TooManyAttempts { retry_after_ms }
            }
            other => other.into(),
        })?;
        Ok(Some(n))
    }

    /// True until the old mailbox retires (V5): an uncrossed device reads only it, so "Lock
    /// all" still goes there too.
    pub(super) fn old_mailbox_live(&self) -> bool {
        !self.q_only && !self.engine.archive().retired
    }

    // ---- removal ----------------------------------------------------------------------------

    /// Unwraps ASKq of the current chain with the password into the q state (a quick unlock
    /// doesn't hold it).
    fn q_admin_with(&mut self, password: &str) -> Result<ChainId, Error> {
        let c = self.q_content_chain().ok_or(Error::ReadOnly)?;
        if self.q.as_ref().is_some_and(|q| q.has_admin_key(&c)) {
            return Ok(c);
        }
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        let row = self
            .store
            .q_keys()?
            .into_iter()
            .find(|r| r.chain_id == c)
            .ok_or(Error::Sync(keylet_sync::Error::NoAdminKey))?;
        let mkey = derive_mkey(
            password,
            &row.salt_pw,
            KdfParams {
                m_kib: row.kdf_m,
                t: row.kdf_t,
                p: row.kdf_p,
            },
        )?;
        let awkq = derive_awk_q(&mkey, &vid, &c, &did);
        drop(mkey);
        let ask = unwrap_admin_q(&awkq, &row.admin_wrap, &vid, &c, &did)
            .map_err(|_| Error::WrongPassword)?;
        if let Some(q) = self.q.as_mut()
            && let Some(vkq) = q.genesis_key(&c)
        {
            q.set_chain_keys(&c, vkq, Some(ask));
        }
        Ok(c)
    }

    /// Removes `device` on the q-chain (cutoff at its current seq, as the old chain's remove),
    /// rotating the chain key in the same action (QK6). A device that never joined is also
    /// removed on the old chain with the old ASK (it still obeys that, V4).
    pub(super) fn q_remove_device(
        &mut self,
        password: &str,
        device: DeviceId,
        lost: bool,
    ) -> Result<(), Error> {
        let mkey = self.check_password(password)?;
        let old_admin = open_admin(&self.meta, &mkey).ok();
        drop(mkey);
        let c = self.q_admin_with(password)?;
        if device == self.meta.device_id {
            return Err(Error::SelfRemoval);
        }
        let now = engine_ms();
        let (Some(q), Some(_)) = (self.q.as_ref(), self.qdev.as_ref()) else {
            return Err(Error::QKeysUnavailable);
        };
        let reg = q.cutover().reg(&c);
        let frozen_known = q
            .cutover()
            .frozen_view()
            .is_some_and(|f| f.keys.contains_key(&device));
        if !(reg.known.contains(&device) || frozen_known) || reg.cut.contains_key(&device) {
            return Err(Error::Sync(keylet_sync::Error::UnknownDevice));
        }
        self.q_write_removal(&c, device, lost, old_admin.as_ref(), now)?;
        self.q_dirty = true;
        self.commit()
    }

    /// Writes the removal of `device` on chain `c` (this device's chain, ASKq open): a q
    /// `device_remove` with the cutoff at its current seq, then key upkeep (QK6: the chain key
    /// rotates). A device that never joined `c` is also removed on the old chain with the old
    /// ASK, if the old registry knows it and hasn't removed it (it still obeys that, V4).
    fn q_write_removal(
        &mut self,
        c: &ChainId,
        device: DeviceId,
        lost: bool,
        old_admin: Option<&AdminKey>,
        now: u64,
    ) -> Result<(), Error> {
        let (Some(q), Some(d)) = (self.q.as_mut(), self.qdev.as_ref()) else {
            return Err(Error::QKeysUnavailable);
        };
        let joined = q.cutover().reg(c).claimed.contains_key(&device);
        let signer = d.signer(self.engine.device_keys());
        let body = QBody::Remove {
            target: device,
            cutoff: q.cutover().vv(c, &device),
            origin: keylet_sync::qbody::RemoveOrigin::Chain(*c),
            lost,
        };
        q.write(c, &[body], &signer, now)?;
        q.maintain_keys(c, &signer, now)?;
        if !joined
            && !self.q_only
            && self.engine.registry().is_known(&device)
            && self.engine.registry().cut(&device).is_none()
            && let Some(a) = old_admin
        {
            self.engine.remove_device(device, lost, a, now)?;
        }
        Ok(())
    }

    /// ADR 0013 F6b: "Remove this device" on the "Unknown device in this upgrade" question
    /// about `chain` ([`CutoverStatus::unknown_invitees`], when its `can_remove` is set). The
    /// master password is checked first. A crossed device removes `device` on the chain it sits
    /// on, as [`UnlockedVault::remove_device`] does (q `device_remove`, chain key rotation, and
    /// the old-chain removal when the old registry knows it). A device that hasn't crossed has
    /// no chain to remove it on: it joins `chain` first (as "Continue"), then removes it there.
    /// Then the device settles as after a password entry: the removal is relayed into the other
    /// chains it opened and the chain choice runs again (it may move, ask again, or need a
    /// re-cut). Not a listed unknown device, or removal not offered: [`Error::UpgradeUnavailable`].
    pub fn q_remove_unknown_invitee(
        &mut self,
        password: &str,
        chain: &ChainId,
        device: DeviceId,
    ) -> Result<QEntryOutcome, Error> {
        self.q_remove_unknown_invitee_at(password, chain, device, engine_ms())
    }

    /// [`Self::q_remove_unknown_invitee`] at `now`.
    #[doc(hidden)]
    pub fn q_remove_unknown_invitee_at(
        &mut self,
        password: &str,
        chain: &ChainId,
        device: DeviceId,
        now: u64,
    ) -> Result<QEntryOutcome, Error> {
        let none = || Error::UpgradeUnavailable("no unknown device waits for an answer");
        let mkey = self.check_password(password)?;
        let old_admin = open_admin(&self.meta, &mkey).ok();
        drop(mkey);
        if device == self.meta.device_id {
            return Err(Error::SelfRemoval);
        }
        let Some(q) = self.q.as_ref() else {
            return Err(none());
        };
        match q.unknown_invitees_question(&self.engine) {
            Some((c, ids)) if c == *chain && ids.contains(&device) => {}
            _ => return Err(none()),
        }
        if !q.unknown_removal_offered(&self.engine, chain) {
            return Err(Error::UpgradeUnavailable(
                "this device can't remove that device before it joins the upgrade",
            ));
        }
        let mut expired = Vec::new();
        if !q.cutover().crossed() {
            let (Some(q), Some(d)) = (self.q.as_mut(), self.qdev.as_ref()) else {
                return Err(Error::QKeysUnavailable);
            };
            let signer = d.signer(self.engine.device_keys());
            let rep = q
                .answer_unknown_invitees(&self.engine, chain, true, &signer, now)
                .map_err(|e| match e {
                    keylet_sync::Error::Malformed(_) => none(),
                    e => e.into(),
                })?;
            expired.extend(rep.expired);
            let joined = q.cutover().current() == Some(*chain);
            self.q_dirty = true;
            if !joined {
                self.commit()?;
                return Err(Error::UpgradeUnavailable(
                    "this device couldn't join the upgrade",
                ));
            }
            self.q_seal_local()?;
            self.q_refresh_items();
        }
        let c = self.q_admin_with(password)?;
        self.q_write_removal(&c, device, false, old_admin.as_ref(), now)?;
        let (Some(q), Some(d)) = (self.q.as_mut(), self.qdev.as_ref()) else {
            return Err(Error::QKeysUnavailable);
        };
        let signer = d.signer(self.engine.device_keys());
        let mut rep = keylet_sync::qsync::EntryReport::default();
        q.settle(&self.engine, &signer, now, &mut rep)?;
        expired.extend(rep.expired.iter().copied());
        let out = QEntryOutcome {
            joined: Vec::new(),
            expired,
            start_needed: matches!(rep.decision, Some(Decision::StartFromOld | Decision::Recut))
                && self.q.as_ref().is_some_and(|q| q.cutover().crossed()),
            confirm_needed: match rep.decision {
                Some(Decision::Confirm(c)) => Some(c),
                _ => None,
            },
        };
        self.q_last_expired.extend(out.expired.iter().copied());
        self.q_seal_local()?;
        self.q_dirty = true;
        self.commit()?;
        Ok(out)
    }

    /// Remove and wipe on the q-chain (step 3d), with the old ASK for devices that never joined.
    pub(super) fn q_remove_and_wipe(
        &mut self,
        password: &str,
        ids: &[DeviceId],
    ) -> Result<(), Error> {
        let mkey = self.check_password(password)?;
        let old_admin = open_admin(&self.meta, &mkey).ok();
        drop(mkey);
        self.q_admin_with(password)?;
        let keys = DeviceKeys::from_secret_bytes(&self.engine.device_keys().secret_bytes());
        let (Some(q), Some(d)) = (self.q.as_mut(), self.qdev.as_ref()) else {
            return Err(Error::QKeysUnavailable);
        };
        let signer = d.signer(&keys);
        let r = q.remove_and_wipe(
            &mut self.engine,
            ids,
            old_admin.as_ref(),
            &signer,
            engine_ms(),
        );
        self.q_dirty = true;
        let saved = self.commit();
        r.map_err(|e| match e {
            keylet_sync::Error::SelfRemoval => Error::SelfRemoval,
            other => other.into(),
        })?;
        saved
    }

    // ---- history purge (ADR 0010 on the q-chain) ---------------------------------------------

    /// Writes an ADR 0010 `history_purge` on this device's chain under its ASKq (opened with
    /// the password). The caller checked the password and commits.
    pub(super) fn q_history_purge(
        &mut self,
        password: &str,
        scope: keylet_sync::PurgeScope,
    ) -> Result<(), Error> {
        let c = self.q_admin_with(password)?;
        let (Some(q), Some(d)) = (self.q.as_mut(), self.qdev.as_ref()) else {
            return Err(Error::QKeysUnavailable);
        };
        let signer = d.signer(self.engine.device_keys());
        q.history_purge(&c, scope, &signer, engine_ms())?;
        self.q_dirty = true;
        self.q_refresh_items();
        self.rebuild_view();
        Ok(())
    }

    // ---- password change --------------------------------------------------------------------

    /// Re-wraps every chain's local key wraps under a new password (with a password change).
    /// Each row is opened with `old` (so a quick unlock, which holds no ASKq, loses nothing); a
    /// row that doesn't open under `old` (already stale) is left as it is.
    pub(super) fn q_rewrap(&mut self, old: &str, new: &str) -> Result<(), Error> {
        if self.q.is_none() {
            return Ok(());
        }
        let own = KdfParams {
            m_kib: self.meta.kdf_m,
            t: self.meta.kdf_t,
            p: self.meta.kdf_p,
        };
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        let mut rows = Vec::new();
        for row in self.store.q_keys()? {
            let c = row.chain_id;
            let Some((vkq, ask)) = open_row(&row, old, &vid, &did) else {
                continue;
            };
            rows.push((c, local_wraps(new, own, &vid, &c, &did, &vkq, &ask)?));
        }
        for (c, w) in rows {
            self.put_q_keys(&c, &w)?;
        }
        Ok(())
    }

    /// Sends `new` to the other members of this device's chain (ADR 0003 §13 on a q-chain,
    /// build note 3e-4): a q `password_change` under ASKq (opened with `old`), one payload per
    /// recipient with its own salt and parameters, and re-issued invites for the devices left
    /// behind. `old_admin` (the old chain's admin key, if this device holds it) is re-wrapped for
    /// recipients too. Adds to `report`. Nothing is sent before a crossing.
    pub(super) fn q_propagate_password(
        &mut self,
        old: &str,
        new: &str,
        old_admin: Option<&AdminKey>,
        report: &mut super::PasswordChangeReport,
    ) -> Result<(), Error> {
        let Some(c) = self.q_content_chain() else {
            return Ok(());
        };
        if !self.q_can_edit() {
            return Ok(());
        }
        self.q_admin_with(old)?;
        let own = KdfParams {
            m_kib: self.meta.kdf_m,
            t: self.meta.kdf_t,
            p: self.meta.kdf_p,
        };
        let (Some(q), Some(d)) = (self.q.as_ref(), self.qdev.as_ref()) else {
            return Err(Error::QKeysUnavailable);
        };
        let ask = q
            .admin_key(&c)
            .ok_or(Error::Sync(keylet_sync::Error::NoAdminKey))?;
        let vid = self.meta.vault_id;
        let mut payloads = Vec::new();
        for r in q.password_recipients(&c) {
            // ADR 0003 §13: the recipient's own parameters, from its old-chain record; a device
            // paired onto the chain has none there, so each class row (and ours) is offered and
            // it takes the one equal to its own.
            let known = self
                .engine
                .registry()
                .get(&r)
                .and_then(|e| e.record.as_ref())
                .and_then(|rec| super::kdf_params_of(&rec.kdf))
                .filter(|p| p.validate().is_ok());
            let candidates: Vec<KdfParams> = match known {
                Some(p) => vec![p],
                None => {
                    let mut v = vec![own];
                    for k in [KdfClass::Desktop, KdfClass::Phone, KdfClass::Constrained] {
                        if !v.contains(&k.params()) {
                            v.push(k.params());
                        }
                    }
                    v
                }
            };
            let mut entries = Vec::new();
            for params in candidates {
                let salt: [u8; 16] = random_bytes()?;
                let mkey = derive_mkey(new, &salt, params)?;
                let luk = derive_luk(&mkey, &vid, &r);
                let awkq = derive_awk_q(&mkey, &vid, &c, &r);
                let awk = derive_awk(&mkey, &vid, &r);
                drop(mkey);
                let admin_q = wrap_admin_q(&awkq, &ask, &vid, &c, &r)?;
                let admin_old = match old_admin {
                    Some(a) => Some(wrap_admin(&awk, a, &vid, &r)?),
                    None => None,
                };
                entries.push(q_pw_entry(
                    &salt,
                    params,
                    luk.as_bytes(),
                    &admin_q,
                    admin_old,
                ));
            }
            payloads.push((
                r,
                Zeroizing::new(keylet_cbor::encode(&Value::Array(entries))),
            ));
            if !report.delivered.contains(&r) {
                report.delivered.push(r);
            }
            report.skipped.retain(|x| *x != r);
        }
        let signer = d.signer(self.engine.device_keys());
        let now = engine_ms();
        let q = self.q.as_mut().ok_or(Error::QKeysUnavailable)?;
        if !payloads.is_empty() {
            let key = q.change_password(&c, payloads, &signer, now)?;
            self.q_set_pw_marker(&c, key)?;
            report.sent = true;
        }
        // A device left behind opens its invite with the password it will be asked for.
        let q = self.q.as_mut().ok_or(Error::QKeysUnavailable)?;
        q.reissue_invites(&c, new, invite_params(own))?;
        report.delivered.sort();
        self.q_dirty = true;
        Ok(())
    }

    /// Applies the q password change that counts and lists this device (build note 3e-4, as
    /// the old chain's `apply_password_change`): sets the header's salt and `wrap_pw` (and the
    /// old admin wrap, if it came) and the chain's local key re-wraps, so the new password opens
    /// this device. A delivery that doesn't open, doesn't parse or offers no entry with this
    /// device's parameters changes nothing but the marker. Best effort: errors leave it for the
    /// next commit.
    pub(super) fn q_apply_password_change(&mut self) {
        let Some(c) = self.q_content_chain() else {
            return;
        };
        let marker = self.q_pw_marker(&c);
        let (Some(q), Some(d)) = (self.q.as_ref(), self.qdev.as_ref()) else {
            return;
        };
        let Some(pc) = q.pending_password_change(&c, &d.qdk, marker) else {
            return;
        };
        let Some(vkq) = q.genesis_key(&c) else {
            return;
        };
        let m = &self.meta;
        let own = KdfParams {
            m_kib: m.kdf_m,
            t: m.kdf_t,
            p: m.kdf_p,
        };
        let (vid, did) = (m.vault_id, m.device_id);
        let entry = pc
            .payload
            .as_deref()
            .and_then(|p| parse_q_pw_payload(p))
            .and_then(|es| es.into_iter().find(|e| e.params == own));
        if let Some(e) = entry {
            let (Ok(wrap_pw), Ok(wrap_q)) = (
                wrap_vk(&e.luk, &self.vk, m.epoch, &vid, &did),
                wrap_vk(&e.luk, &vkq, 0, &vid, &did),
            ) else {
                return;
            };
            let w = LocalQWraps {
                salt_pw: e.salt,
                params: own,
                wrap_pw: wrap_q,
                admin_wrap_q: e.admin_wrap_q,
            };
            if self.put_q_keys(&c, &w).is_err() {
                return;
            }
            let mut meta = self.meta.clone();
            meta.salt_pw = e.salt;
            meta.wrap_pw = wrap_pw;
            if meta.admin_pk.is_some() {
                // The old wrap is under the old password and can't be opened any more. A q-only
                // vault's admin key is its local stub's own, which no other device holds.
                meta.admin_wrap = if self.q_only { None } else { e.admin_wrap };
            }
            self.meta = meta;
            self.luk = e.luk;
            self.meta_dirty = true;
        }
        let _ = self.q_set_pw_marker(&c, pc.key);
    }

    /// The marker of chain `c`: the highest q password change applied or skipped there.
    fn q_pw_marker(&self, c: &ChainId) -> Option<QChangeKey> {
        let pt = self.local_record(Q_PW_MARKER, Q_LOCAL_FLOOR).ok()??;
        pt.as_chunks::<64>().0.iter().find_map(|e| {
            (e[..32] == c[..]).then(|| {
                let hlc = u64::from_be_bytes(e[32..40].try_into().expect("8"));
                let mut a = [0u8; 16];
                a.copy_from_slice(&e[40..56]);
                let seq = u64::from_be_bytes(e[56..64].try_into().expect("8"));
                (keylet_sync::Hlc(hlc), a, seq)
            })
        })
    }

    /// Raises the marker of chain `c` to `key` (it never goes down).
    pub(super) fn q_set_pw_marker(&mut self, c: &ChainId, key: QChangeKey) -> Result<(), Error> {
        if self.q_pw_marker(c).is_some_and(|m| m >= key) {
            return Ok(());
        }
        let old = self
            .local_record(Q_PW_MARKER, Q_LOCAL_FLOOR)?
            .unwrap_or_default();
        let mut pt = Zeroizing::new(Vec::new());
        for e in old.as_chunks::<64>().0 {
            if e[..32] != c[..] {
                pt.extend_from_slice(e);
            }
        }
        pt.extend_from_slice(c);
        pt.extend_from_slice(&key.0.0.to_be_bytes());
        pt.extend_from_slice(&key.1);
        pt.extend_from_slice(&key.2.to_be_bytes());
        self.put_local_record(Q_PW_MARKER, &pt, Q_LOCAL_FLOOR)
    }

    /// After a Recovery Kit unlock ([`super::LockedVault::recover`], build note 3e-4): loads the
    /// cutover state (VKq from the quick-unlock seal), and, if `rk` is the Kit that counts on
    /// this device's chain, opens VKq, ASKq and the chain's keys from its q-chain seals and
    /// re-wraps them under `new_password`. With the old chain's Kit (the chain has none yet) only
    /// VKq comes back: ASKq stays out of reach until another member's password change delivers
    /// it. Never fails the recovery. [`Self::q_after_recovery`] finishes once the q keys are
    /// attached.
    pub(super) fn q_recover(&mut self, rk: &keylet_crypto::RecoveryKey, new_password: &str) {
        self.q_load_or_disable(None);
        let opened = self.q.as_ref().and_then(|q| {
            let (c, vkq, ask) = self.open_q_recovery(q, rk).ok()?;
            let ring = self.open_q_recovery_ring(q, rk).unwrap_or_default();
            Some((c, vkq, ask, ring))
        });
        let Some((c, vkq, ask, ring)) = opened else {
            return;
        };
        let own = KdfParams {
            m_kib: self.meta.kdf_m,
            t: self.meta.kdf_t,
            p: self.meta.kdf_p,
        };
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        if let Ok(w) = local_wraps(new_password, own, &vid, &c, &did, &vkq, &ask)
            && self.put_q_keys(&c, &w).is_ok()
            && let Some(q) = self.q.as_mut()
        {
            q.set_chain_keys(&c, vkq, Some(ask));
            q.add_ring_keys(&c, ring);
            self.q_recovered = true;
            self.q_dirty = true;
        }
        let _ = self.q_seal_local();
        self.q_refresh_items();
        self.rebuild_view();
    }

    /// The rest of a Recovery Kit unlock on a crossed vault, once the q keys are attached
    /// ([`Self::attach_q_keys`]; the FFI does both): a pending q password change is marked
    /// applied (the recovered password is this device's newest decision, as on the old chain)
    /// and, when the Kit reopened ASKq, `new_password` goes to the chain's members (a q
    /// password_change) and its pending invitees. Call it right after the recovery, before
    /// anything else commits. A vault that never crossed does nothing.
    pub fn q_after_recovery(
        &mut self,
        new_password: &str,
    ) -> Result<super::PasswordChangeReport, Error> {
        let mut report = super::PasswordChangeReport::default();
        if self.qdev.is_none() || self.q_content_chain().is_none() {
            return Ok(report);
        }
        self.q_skip_pending_password();
        if std::mem::take(&mut self.q_recovered) {
            let old_admin = self.recovered_admin.take();
            let r = self.q_propagate_password(
                new_password,
                new_password,
                old_admin.as_ref(),
                &mut report,
            );
            self.recovered_admin = old_admin;
            r?;
        }
        self.q_dirty = true;
        self.commit()?;
        Ok(report)
    }

    /// Marks the q password change now pending on this device's chain as applied without
    /// applying it (a recovered password is this device's newest decision, as on the old chain).
    pub(super) fn q_skip_pending_password(&mut self) {
        let Some(c) = self.q_content_chain() else {
            return;
        };
        let marker = self.q_pw_marker(&c);
        let key = match (self.q.as_ref(), self.qdev.as_ref()) {
            (Some(q), Some(d)) => q.pending_password_change(&c, &d.qdk, marker).map(|p| p.key),
            _ => None,
        };
        if let Some(k) = key {
            let _ = self.q_set_pw_marker(&c, k);
        }
    }

    // ---- upgrade and reset ------------------------------------------------------------------

    fn needs_update(&self) -> Vec<DeviceId> {
        if self.q_only {
            return Vec::new();
        }
        self.engine
            .registry()
            .active()
            .into_iter()
            .filter(|d| !self.engine.supports(d, Capability::CleanCutover))
            .collect()
    }

    fn preview_of(
        &self,
        plan: Option<&GenesisPlan>,
        blocked: Option<UpgradeBlock>,
    ) -> UpgradePreview {
        UpgradePreview {
            blocked,
            invitees: plan.map_or_else(Vec::new, |p| p.invitees.keys().copied().collect()),
            must_repair: plan.map_or_else(Vec::new, |p| p.unsealable.iter().copied().collect()),
            needs_update: self.needs_update(),
        }
    }

    fn upgrade_block(&self, recut: bool) -> Option<UpgradeBlock> {
        let q = self.q.as_ref();
        let crossed = q.is_some_and(|q| q.cutover().crossed());
        if recut {
            if !crossed {
                return Some(UpgradeBlock::NotUpgraded);
            }
        } else {
            if crossed {
                return Some(UpgradeBlock::AlreadyUpgraded);
            }
            if q.is_some_and(|q| !q.pending_invites().is_empty()) {
                return Some(UpgradeBlock::JoinPending);
            }
            if !self.engine.can_author() {
                return Some(UpgradeBlock::ReadOnly);
            }
            if !self.needs_update().is_empty() {
                return Some(UpgradeBlock::DevicesNeedUpdate);
            }
        }
        if self.qdev.is_none() {
            return Some(UpgradeBlock::NoKeys);
        }
        None
    }

    fn plan(&self, recut: bool, nonce: [u8; 32]) -> Option<GenesisPlan> {
        let q = self.q.as_ref()?;
        let old = self.engine.old_view();
        if recut {
            q.cutover().plan_recut(&old, nonce)
        } else {
            Some(q.cutover().plan_from_old(&old, nonce))
        }
    }

    /// "Upgrade vault protection" (CU1): whether it can run and the device list the owner
    /// confirms. Writes nothing.
    pub fn upgrade_preview(&self) -> UpgradePreview {
        let blocked = self.upgrade_block(false);
        let plan = self.plan(false, [0; 32]);
        self.preview_of(plan.as_ref(), blocked)
    }

    /// "Reset vault keys" (Q2, CU7 re-cut): the same for a new chain from the current one.
    pub fn reset_preview(&self) -> UpgradePreview {
        let blocked = self.upgrade_block(true);
        let plan = self.plan(true, [0; 32]);
        self.preview_of(plan.as_ref(), blocked)
    }

    /// Starts the new chain after the owner confirmed `confirmed` (the preview's invitees,
    /// in any order): checks the password, makes ASKq, VKq and the genesis, seals an invite to
    /// each invitee (Argon2 capped at the Desktop class, V8), keeps the local re-wraps and saves.
    /// A list that no longer matches gives [`Error::DeviceListChanged`]. Returns the chain.
    pub fn upgrade_start(
        &mut self,
        password: &str,
        confirmed: &[DeviceId],
    ) -> Result<ChainId, Error> {
        self.start_chain(password, confirmed, false)
    }

    /// "Reset vault keys": as [`Self::upgrade_start`] for a re-cut (a crossed device). The new
    /// chain asks for a new Recovery Kit (V6).
    pub fn reset_vault_keys(
        &mut self,
        password: &str,
        confirmed: &[DeviceId],
    ) -> Result<ChainId, Error> {
        self.start_chain(password, confirmed, true)
    }

    fn start_chain(
        &mut self,
        password: &str,
        confirmed: &[DeviceId],
        recut: bool,
    ) -> Result<ChainId, Error> {
        if let Some(b) = self.upgrade_block(recut) {
            return Err(Error::UpgradeUnavailable(match b {
                UpgradeBlock::AlreadyUpgraded => "this vault is already upgraded",
                UpgradeBlock::NotUpgraded => "this vault isn't upgraded yet",
                UpgradeBlock::JoinPending => "an upgrade invite is waiting on this device",
                UpgradeBlock::DevicesNeedUpdate => "some devices need an update first",
                UpgradeBlock::ReadOnly => "this device can't make changes",
                UpgradeBlock::NoKeys => "this device has no post-quantum keys",
            }));
        }
        drop(self.check_password(password)?);
        let plan = self
            .plan(recut, QSync::nonce()?)
            .ok_or(Error::UpgradeUnavailable("no chain to reset"))?;
        let want: BTreeSet<DeviceId> = plan.invitees.keys().copied().collect();
        let got: BTreeSet<DeviceId> = confirmed.iter().copied().collect();
        if want != got || got.len() != confirmed.len() {
            return Err(Error::DeviceListChanged);
        }
        let own = KdfParams {
            m_kib: self.meta.kdf_m,
            t: self.meta.kdf_t,
            p: self.meta.kdf_p,
        };
        let now = engine_ms();
        let (Some(q), Some(d)) = (self.q.as_mut(), self.qdev.as_ref()) else {
            return Err(Error::QKeysUnavailable);
        };
        let signer = d.signer(self.engine.device_keys());
        let (c, vkq, ask) = q.start(
            &self.engine,
            plan,
            password,
            invite_params(own),
            &signer,
            now,
        )?;
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        let w = local_wraps(password, own, &vid, &c, &did, &vkq, &ask)?;
        self.put_q_keys(&c, &w)?;
        self.q_seal_local()?;
        self.q_persist()?;
        Ok(c)
    }

    // ---- status queries ---------------------------------------------------------------------

    /// Everything the cutover screens show (no side effects).
    pub fn cutover_status(&self, now_ms: u64) -> CutoverStatus {
        let me = self.meta.device_id;
        let needs_update = self.needs_update();
        let Some(q) = self.q.as_ref() else {
            return CutoverStatus {
                phase: if self.q_unreadable {
                    CutoverPhase::Unreadable
                } else {
                    CutoverPhase::NotStarted
                },
                chain_id: None,
                upgrade_available: false,
                needs_update,
                pending: Vec::new(),
                due_for_removal: Vec::new(),
                expired_removed: Vec::new(),
                earlier_password_invites: Vec::new(),
                unknown_invitees: None,
                needs_kit: false,
                admin_key_warning: None,
                has_admin_key: false,
            };
        };
        let cur = q.cutover().current();
        let old = q
            .cutover()
            .frozen_view()
            .cloned()
            .unwrap_or_else(|| self.engine.old_view());
        let phase = match cur {
            Some(c) if q.cutover().reg(&c).cut.contains_key(&me) => CutoverPhase::Removed,
            Some(_) if q.paused(&old) => CutoverPhase::Paused,
            Some(_) => CutoverPhase::Upgraded,
            None if !q.pending_invites().is_empty() || q.cutover().opened().next().is_some() => {
                CutoverPhase::JoinPending
            }
            None => CutoverPhase::NotStarted,
        };
        let pending = q.pending_invitees();
        let due_for_removal = q.expired_invitees(now_ms).into_iter().collect();
        CutoverStatus {
            phase,
            chain_id: cur,
            upgrade_available: phase == CutoverPhase::NotStarted
                && self.upgrade_block(false).is_none(),
            needs_update,
            pending,
            due_for_removal,
            expired_removed: self.q_last_expired.clone(),
            earlier_password_invites: self
                .q_needs_earlier
                .iter()
                .filter(|c| q.pending_invites().contains(c))
                .copied()
                .collect(),
            unknown_invitees: self.unknown_invitees_question(q),
            // ADR 0013 Phase 4: a Kit made before Phase 4 (no FPK) asks for a new one too
            // (owner answer 6c), through the same "Make a new Recovery Kit" prompt.
            needs_kit: cur.is_some() && (q.needs_kit() || q.kit_needs_upgrade()),
            admin_key_warning: cur.and_then(|c| self.admin_key_warning(q, &c)),
            has_admin_key: cur.is_some_and(|c| q.has_admin_key(&c)),
        }
    }

    fn admin_key_warning(&self, q: &QSync, c: &ChainId) -> Option<AdminKeyWarning> {
        let ch = q.cutover().chain(c)?;
        let reg = q.cutover().reg(c);
        let added = q.added_devices(c);
        // Who received ASKq: the invitees (their invite), the author, and every added device
        // (its Welcome). Of those, the removed ones keep it (O6).
        let mut holders: BTreeSet<DeviceId> = ch.info.invitees.keys().copied().collect();
        holders.insert(ch.info.author);
        holders.extend(added.iter().map(|a| a.device_id));
        let removed: Vec<DeviceId> = holders
            .into_iter()
            .filter(|d| reg.cut.contains_key(d) && reg.claimed.contains_key(d))
            .collect();
        if removed.is_empty() {
            return None;
        }
        let rs: BTreeSet<DeviceId> = removed.iter().copied().collect();
        let added_by_them = added
            .into_iter()
            .filter(|a| rs.contains(&a.sponsor) && !reg.cut.contains_key(&a.device_id))
            .collect();
        Some(AdminKeyWarning {
            removed_holders: removed,
            added_by_them,
        })
    }

    /// The upgraded vault's Devices list: every device the chain or the frozen old view knows.
    pub fn chain_devices(&self) -> Vec<ChainDevice> {
        let me = self.meta.device_id;
        let Some(q) = self.q.as_ref() else {
            return Vec::new();
        };
        let Some(c) = q.cutover().current() else {
            return Vec::new();
        };
        let Some(ch) = q.cutover().chain(&c) else {
            return Vec::new();
        };
        let reg = q.cutover().reg(&c);
        let added: BTreeMap<DeviceId, AddedDevice> = q
            .added_devices(&c)
            .into_iter()
            .map(|a| (a.device_id, a))
            .collect();
        let mut names = self.q_device_names(q);
        let mut ids: BTreeSet<DeviceId> = reg.known.clone();
        ids.insert(ch.info.author);
        if let Some(f) = q.cutover().frozen_view() {
            ids.extend(f.active.iter().copied());
        }
        let mut out: Vec<ChainDevice> = ids
            .into_iter()
            .map(|id| {
                let lost = ch.records().values().any(|r| {
                    matches!(r.body, QBody::Remove { target, lost: true, .. } if target == id)
                        && reg.claims(r)
                });
                let status = if reg.cut.contains_key(&id) {
                    if lost {
                        DeviceStatus::Lost
                    } else {
                        DeviceStatus::Removed
                    }
                } else {
                    DeviceStatus::Active
                };
                let meta = names.remove(&id).and_then(|n| n.meta);
                let wipe = match q.wipe_status(&id) {
                    WipeStatus::None => self.engine.wipe_status(&id),
                    w => w,
                };
                ChainDevice {
                    id,
                    this_device: id == me,
                    meta,
                    status,
                    joined: reg.claimed.contains_key(&id) || id == ch.info.author,
                    chain: q.device_chain(&id),
                    added_by: added.get(&id).map(|a| (a.sponsor, a.at_ms)),
                    wipe,
                }
            })
            .collect();
        out.sort_by_key(|d| (!d.this_device, d.status != DeviceStatus::Active, d.id));
        out
    }

    /// The upgraded chain's Recovery Kit is needed (V6, N6): after crossing, a re-cut, or its
    /// setter's removal; or the Kit predates ADR 0013 Phase 4 (no FPK, so its seals can't be
    /// suite 0x02) and a new one upgrades it (owner answer 6c).
    pub fn q_needs_kit(&self) -> bool {
        self.q.as_ref().is_some_and(|q| {
            q.cutover().current().is_some() && (q.needs_kit() || q.kit_needs_upgrade())
        })
    }

    /// Commits a new Recovery Kit on the q-chain (phase two of CRYPTO §7.1; see
    /// [`Self::commit_q_kit`]): the caller made `rk` and showed its text. Needs ASKq (the
    /// password, if this was a quick unlock).
    pub fn q_commit_kit(
        &mut self,
        password: &str,
        rk: &keylet_crypto::RecoveryKey,
    ) -> Result<(), Error> {
        let mkey = self.check_password(password)?;
        let old_admin = open_admin(&self.meta, &mkey).ok();
        drop(mkey);
        self.q_admin_with(password)?;
        let (Some(mut q), Some(d)) = (self.q.take(), self.qdev.take()) else {
            return Err(Error::QKeysUnavailable);
        };
        let keys = DeviceKeys::from_secret_bytes(&self.engine.device_keys().secret_bytes());
        let r = self.commit_q_kit(&mut q, &d.signer(&keys), rk, old_admin.as_ref());
        self.q = Some(q);
        self.qdev = Some(d);
        r
    }

    /// Tests only: [`Self::q_commit_kit`] as builds before ADR 0013 Phase 4 did it (a
    /// `kit_set` without FPK, suite-0x01 seals), to test the upgrade to a new Kit.
    #[cfg(feature = "pre-phase4-kit")]
    pub fn q_commit_kit_pre_phase4(
        &mut self,
        password: &str,
        rk: &keylet_crypto::RecoveryKey,
    ) -> Result<(), Error> {
        let mkey = self.check_password(password)?;
        let old_admin = open_admin(&self.meta, &mkey).ok();
        drop(mkey);
        self.q_admin_with(password)?;
        let (Some(mut q), Some(d)) = (self.q.take(), self.qdev.take()) else {
            return Err(Error::QKeysUnavailable);
        };
        let keys = DeviceKeys::from_secret_bytes(&self.engine.device_keys().secret_bytes());
        let r = self.commit_q_kit_inner(&mut q, &d.signer(&keys), rk, old_admin.as_ref(), false);
        self.q = Some(q);
        self.qdev = Some(d);
        r
    }

    /// Pairs `joiner` onto this device's chain (ADR 0013 V10) with the joiner's name sealed in
    /// the `device_add` (build note 3e-1). See [`Self::sponsor_on_chain`].
    pub fn sponsor_q(
        &mut self,
        password: &str,
        joiner: &DeviceRecord,
    ) -> Result<super::ChainSponsored, Error> {
        self.q_admin_with(password)?;
        let (Some(mut q), Some(d)) = (self.q.take(), self.qdev.take()) else {
            return Err(Error::QKeysUnavailable);
        };
        let keys = DeviceKeys::from_secret_bytes(&self.engine.device_keys().secret_bytes());
        let meta = match (
            DeviceMeta::decode(&joiner.meta),
            q.cutover().current().and_then(|c| q.genesis_key(&c)),
        ) {
            (Some(m), Some(vkq)) => seal_q_meta(&m, &vkq, &self.meta.vault_id, &joiner.device_id)?,
            _ => Vec::new(),
        };
        let r = self.sponsor_on_chain_meta(password, joiner, meta, &mut q, &d.signer(&keys));
        self.q = Some(q);
        self.qdev = Some(d);
        r
    }

    /// The q state (tests and diagnostics).
    pub fn q_state(&self) -> Option<&QSync> {
        self.q.as_ref()
    }
}

impl Vault {
    /// Makes the vault database of a device paired onto a q-chain (ADR 0013 V10, step 3e): it
    /// never had the old chain. Checks the password and the pinned export, finds this device's
    /// add in the export (by `keys`' DPK), joins the chain under `qdev`'s keys and writes the
    /// database: a local old-engine stub (its own random key, never synced) that holds the
    /// header, the local records and the archive state, the chain's local key re-wraps and the
    /// cutover state. A version 1 Welcome gives [`Error::InvalidWelcome`].
    pub fn join_chain(
        path: &Path,
        welcome: &Welcome,
        password: &str,
        params: KdfParams,
        keys: DeviceKeys,
        qdev: QDevice,
        export: &[u8],
    ) -> Result<UnlockedVault, Error> {
        let chain = welcome.chain().copied().ok_or(Error::InvalidWelcome)?;
        let me = QSync::export_member(export, &keys.dpk()).map_err(|_| Error::InvalidWelcome)?;
        let now = engine_ms();
        let mut q = welcome.join_chain(password, me, qdev.qkeys(), export, now)?;
        let (vkq, ask) = (
            q.genesis_key(&chain).ok_or(Error::InvalidWelcome)?,
            q.admin_key(&chain).ok_or(Error::InvalidWelcome)?,
        );
        let mut v = Self::create_stub(path, password, params, keys, welcome.vault_id, me)?;
        let w = local_wraps(password, params, &welcome.vault_id, &chain, &me, &vkq, &ask)?;
        v.put_q_keys(&chain, &w)?;
        v.put_local_record(Q_ONLY, &[1], Q_LOCAL_FLOOR)?;
        v.q_only = true;
        q.set_unlocked_at(now);
        v.save_cutover(&mut q)?;
        v.q = Some(q);
        v.qdev = Some(qdev);
        v.q_seal_local()?;
        v.q_refresh_items();
        v.rebuild_view();
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn earlier_names_that_differ_show_no_name() {
        let named = |n: &str| {
            Some(DeviceMeta {
                name: n.into(),
                ..Default::default()
            })
        };
        let of = |adds: &[(DeviceId, Option<DeviceMeta>)]| {
            let k = agreed_name(adds);
            (k.meta.map(|m| m.name), k.sponsor.map(|s| s[0]))
        };
        let (a, b) = ([1; 16], [2; 16]);
        let phone = || Some("Phone".to_string());
        assert_eq!(of(&[]), (None, None));
        assert_eq!(of(&[(a, named("Phone"))]), (phone(), Some(1)));
        assert_eq!(
            of(&[(b, None), (a, named("Phone")), (b, named("Phone"))]),
            (phone(), Some(1)),
            "the oldest readable add"
        );
        assert_eq!(
            of(&[(a, named("Phone")), (a, named("Mac"))]),
            (None, None),
            "even from one sponsor"
        );
        assert_eq!(of(&[(a, None), (a, None)]), (None, Some(1)));
        assert_eq!(of(&[(a, None), (b, None)]), (None, None));
    }
}

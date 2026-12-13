//! ADR 0013 clean cutover (build step 3e-1): the calls behind "Upgrade vault protection",
//! "Reset vault keys", pairing onto a post-quantum chain and the status the app shows. No
//! screens live here; the app asks these and draws its own.
//!
//! The platform hands in a [`PqKeyStore`] (Keychain, the Windows credential store, Android
//! Keystore) with [`KeyletVault::set_key_store`] before unlocking. It holds this device's two
//! 32-byte post-quantum seeds; nothing else about the cutover leaves Rust.

use std::path::Path;
use std::sync::{Arc, Mutex};

use keylet_vault::keylet_sync::DeviceRecord;
use keylet_vault::keylet_sync::qsync::DeviceChain;
use keylet_vault::{
    AdminKeyWarning, ChainDevice, CutoverPhase, CutoverStatus, DeviceMeta, DeviceStatus, QDevice,
    QKeySlot, QKeyStore, UnknownInviteesQuestion, UnlockedVault, UpgradeBlock, UpgradePreview,
    Vault,
};
use zeroize::Zeroizing;

use crate::{
    DeviceMetaRecord, DeviceStatusRecord, DeviceWipeRecord, KdfClass, KeyletError, KeyletVault,
    SponsorBundle, State, decode_welcome, device_keys, internal,
};

// ---------------------------------------------------------------------------------------------
// Platform key storage
// ---------------------------------------------------------------------------------------------

/// Which of the device's post-quantum seeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PqKeySlot {
    /// ξ, the ML-DSA-65 signing seed.
    MlDsaSeed,
    /// The seed of the device's post-quantum chain X-Wing key.
    XWingSeed,
}

impl From<QKeySlot> for PqKeySlot {
    fn from(s: QKeySlot) -> Self {
        match s {
            QKeySlot::MlDsaSeed => Self::MlDsaSeed,
            QKeySlot::XWingSeed => Self::XWingSeed,
        }
    }
}

/// The platform keystore for this device's post-quantum seeds (ADR 0013 C10), one per vault
/// (namespace it by the vault id). Each slot holds exactly 32 bytes. Rules:
/// - `load` returns `None` for an empty slot, never a seed it didn't store; a damaged slot is
///   an error.
/// - `store` writes an empty slot and fails if the slot is full (never overwrite).
/// - `is_real_keystore` is true only for a hardware- or OS-protected store. Seeds are only made
///   in a real one; a plain file can hold seeds moved there but never makes new ones.
///
/// The `WipeExecutor` deletes both slots along with the device keys.
#[uniffi::export(with_foreign)]
pub trait PqKeyStore: Send + Sync {
    fn is_real_keystore(&self) -> bool;
    fn load(&self, slot: PqKeySlot) -> Result<Option<Vec<u8>>, KeyletError>;
    fn store(&self, slot: PqKeySlot, secret: Vec<u8>) -> Result<(), KeyletError>;
}

/// The platform store seen as the vault's [`QKeyStore`].
struct StoreAdapter(Arc<dyn PqKeyStore>);

fn store_err(e: KeyletError) -> keylet_vault::Error {
    keylet_vault::Error::Io(format!("post-quantum key store: {e}"))
}

impl QKeyStore for StoreAdapter {
    fn is_real_keystore(&self) -> bool {
        self.0.is_real_keystore()
    }

    fn load(&self, slot: QKeySlot) -> Result<Option<Zeroizing<[u8; 32]>>, keylet_vault::Error> {
        let Some(v) = self.0.load(slot.into()).map_err(store_err)? else {
            return Ok(None);
        };
        let v = Zeroizing::new(v);
        let a: [u8; 32] = v
            .as_slice()
            .try_into()
            .map_err(|_| keylet_vault::Error::Corrupt)?;
        Ok(Some(Zeroizing::new(a)))
    }

    fn store(&self, slot: QKeySlot, secret: &[u8; 32]) -> Result<(), keylet_vault::Error> {
        self.0
            .store(slot.into(), secret.to_vec())
            .map_err(store_err)
    }
}

/// An in-memory [`PqKeyStore`] for tests and as a reference for platform code. `real` says
/// whether it counts as a real keystore.
#[derive(uniffi::Object)]
pub struct MemoryPqKeyStore {
    real: bool,
    slots: Mutex<Vec<(PqKeySlot, Zeroizing<Vec<u8>>)>>,
}

#[uniffi::export]
impl MemoryPqKeyStore {
    #[uniffi::constructor]
    pub fn new(real: bool) -> Arc<Self> {
        Arc::new(Self {
            real,
            slots: Mutex::new(Vec::new()),
        })
    }
}

impl PqKeyStore for MemoryPqKeyStore {
    fn is_real_keystore(&self) -> bool {
        self.real
    }

    fn load(&self, slot: PqKeySlot) -> Result<Option<Vec<u8>>, KeyletError> {
        let g = self
            .slots
            .lock()
            .map_err(|_| internal("key store unavailable"))?;
        Ok(g.iter().find(|(s, _)| *s == slot).map(|(_, v)| v.to_vec()))
    }

    fn store(&self, slot: PqKeySlot, secret: Vec<u8>) -> Result<(), KeyletError> {
        let secret = Zeroizing::new(secret);
        let mut g = self
            .slots
            .lock()
            .map_err(|_| internal("key store unavailable"))?;
        if g.iter().any(|(s, _)| *s == slot) {
            return Err(KeyletError::InvalidInput {
                message: "key slot already holds a seed".into(),
            });
        }
        g.push((slot, secret));
        Ok(())
    }
}

/// Attaches the platform store's keys to an unlocked vault and, after a password unlock, runs
/// the master-password entry (join an invite, remove invitees past 90 days, follow a better
/// chain; ADR 0013 CU2, V9). Best effort: a failure here never fails the unlock; the status
/// (`cutover_status`) says what is missing.
pub(crate) fn after_unlock_q(
    v: &mut UnlockedVault,
    store: Option<&Arc<dyn PqKeyStore>>,
    password: Option<&str>,
) {
    if let Some(s) = store {
        let _ = v.attach_q_keys(&StoreAdapter(s.clone()));
    }
    if let Some(pw) = password {
        let _ = v.q_password_entry(pw);
    }
}

// ---------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------

/// Where this device is in the move to post-quantum protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CutoverPhaseRecord {
    /// Not upgraded.
    NotStarted,
    /// An upgrade waits for this device: unlock with the master password to join it.
    JoinPending,
    /// Protected (on a post-quantum chain).
    Upgraded,
    /// "Post-quantum protection paused" (O9): the chain this device is on was replaced; the
    /// next master-password unlock moves on, or "Reset vault keys" starts a new one.
    Paused,
    /// This device was removed.
    Removed,
    /// The stored upgrade state can't be read; the upgrade is off on this device.
    Unreadable,
}

impl From<CutoverPhase> for CutoverPhaseRecord {
    fn from(p: CutoverPhase) -> Self {
        match p {
            CutoverPhase::NotStarted => Self::NotStarted,
            CutoverPhase::JoinPending => Self::JoinPending,
            CutoverPhase::Upgraded => Self::Upgraded,
            CutoverPhase::Paused => Self::Paused,
            CutoverPhase::Removed => Self::Removed,
            CutoverPhase::Unreadable => Self::Unreadable,
        }
    }
}

/// Why "Upgrade vault protection" or "Reset vault keys" can't run now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UpgradeBlockRecord {
    AlreadyUpgraded,
    NotUpgraded,
    JoinPending,
    /// Some devices run an older Keylet: "Needs an update" on each of them.
    DevicesNeedUpdate,
    ReadOnly,
    /// No secure keystore for this device's post-quantum keys.
    NoKeys,
}

impl From<UpgradeBlock> for UpgradeBlockRecord {
    fn from(b: UpgradeBlock) -> Self {
        match b {
            UpgradeBlock::AlreadyUpgraded => Self::AlreadyUpgraded,
            UpgradeBlock::NotUpgraded => Self::NotUpgraded,
            UpgradeBlock::JoinPending => Self::JoinPending,
            UpgradeBlock::DevicesNeedUpdate => Self::DevicesNeedUpdate,
            UpgradeBlock::ReadOnly => Self::ReadOnly,
            UpgradeBlock::NoKeys => Self::NoKeys,
        }
    }
}

/// What the upgrade (or the reset) would do. The owner confirms `invitees`; pass the same ids
/// back to `upgrade_vault_protection` / `reset_vault_keys`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UpgradePreviewRecord {
    pub blocked: Option<UpgradeBlockRecord>,
    /// The other devices that will be invited (this device starts the chain and is on it at once).
    pub invitees: Vec<Vec<u8>>,
    /// Devices left out that must be paired again afterwards.
    pub must_repair: Vec<Vec<u8>>,
    /// Devices that block the upgrade until updated.
    pub needs_update: Vec<Vec<u8>>,
}

fn ids(v: Vec<[u8; 16]>) -> Vec<Vec<u8>> {
    v.into_iter().map(|i| i.to_vec()).collect()
}

impl From<UpgradePreview> for UpgradePreviewRecord {
    fn from(p: UpgradePreview) -> Self {
        Self {
            blocked: p.blocked.map(Into::into),
            invitees: ids(p.invitees),
            must_repair: ids(p.must_repair),
            needs_update: ids(p.needs_update),
        }
    }
}

/// A device that has 90 days to join the upgrade.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingInviteeRecord {
    pub device_id: Vec<u8>,
    /// When its 90 days end (ms since the epoch). After this, the next master-password unlock
    /// on any device removes it automatically (V9).
    pub deadline_ms: u64,
}

/// A device added under the admin key (O8 warning detail).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AddedDeviceRecord {
    pub device_id: Vec<u8>,
    /// The device that added it.
    pub sponsor: Vec<u8>,
    pub at_ms: u64,
    /// Its name, if it gave one and it can be read.
    pub meta: Option<DeviceMetaRecord>,
}

/// O8: "Admin key held only by <device>". Removed devices still hold this chain's admin key,
/// and these devices were added by them. "Reset vault keys" ends it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AdminKeyWarningRecord {
    pub removed_holders: Vec<Vec<u8>>,
    pub added_by_them: Vec<AddedDeviceRecord>,
}

/// ADR 0013 F6: a device invited to the upgrade this device would join that this device doesn't
/// know.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UnknownInviteeRecord {
    pub device_id: Vec<u8>,
    /// Its name, if known.
    pub meta: Option<DeviceMetaRecord>,
    /// The device that added (or invited) it.
    pub added_by: Vec<u8>,
    /// That device's name, if known.
    pub added_by_meta: Option<DeviceMetaRecord>,
}

/// ADR 0013 F6: "Unknown device in this upgrade". Show the devices with "Continue" and "Don't
/// join"; answer with `answer_unknown_invitees(chain_id, ...)`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UnknownInviteesRecord {
    /// The chain this device would join (32 bytes).
    pub chain_id: Vec<u8>,
    pub devices: Vec<UnknownInviteeRecord>,
    /// F6b: show "Remove this device" for each device (`remove_unknown_invitee`).
    pub can_remove: bool,
}

impl From<UnknownInviteesQuestion> for UnknownInviteesRecord {
    fn from(q: UnknownInviteesQuestion) -> Self {
        Self {
            chain_id: q.chain_id.to_vec(),
            devices: q
                .devices
                .into_iter()
                .map(|d| UnknownInviteeRecord {
                    device_id: d.id.to_vec(),
                    meta: d.meta.map(Into::into),
                    added_by: d.added_by.to_vec(),
                    added_by_meta: d.added_by_meta.map(Into::into),
                })
                .collect(),
            can_remove: q.can_remove,
        }
    }
}

/// Everything the app shows about the upgrade, in one call.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CutoverStatusRecord {
    pub phase: CutoverPhaseRecord,
    /// The chain this device is on (32 bytes), if any.
    pub chain_id: Option<Vec<u8>>,
    /// Offer "Upgrade vault protection".
    pub upgrade_available: bool,
    /// Active devices that must update Keylet first (B-T15).
    pub needs_update: Vec<Vec<u8>>,
    /// Invitees that haven't joined yet, with their 90-day deadlines.
    pub pending: Vec<PendingInviteeRecord>,
    /// Invitees past their deadline, removed at the next master-password unlock.
    pub due_for_removal: Vec<Vec<u8>>,
    /// Invitees this device removed at its last password unlock (tell the owner once).
    pub expired_removed: Vec<Vec<u8>>,
    /// ADR 0013 3g (O1): upgrade invites (chain ids) the current master password didn't open at
    /// the last password unlock: ask once for "the master password you used before" and call
    /// `open_invite_with_earlier_password`.
    pub earlier_password_invites: Vec<Vec<u8>>,
    /// ADR 0013 F6: the upgrade this device would join invites devices it doesn't know: show
    /// "Unknown device in this upgrade" and call `answer_unknown_invitees`.
    pub unknown_invitees: Option<UnknownInviteesRecord>,
    /// "Make a new Recovery Kit" (V6): the chain has none yet.
    pub needs_new_recovery_kit: bool,
    pub admin_key_warning: Option<AdminKeyWarningRecord>,
    /// This device holds the chain's admin key here (it can add and remove devices).
    pub has_admin_key: bool,
    /// O9: "Post-quantum protection paused".
    pub protection_paused: bool,
    /// This device has post-quantum keys attached (a key store was set and it works).
    pub has_device_keys: bool,
}

/// Where a device sits relative to this device's chain.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceChainRecord {
    /// On this device's chain.
    Here,
    /// "On another chain": seen on a chain this device can't open.
    Elsewhere {
        chain_id: Vec<u8>,
    },
    Unknown,
}

/// One row of the post-quantum device list.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChainDeviceRecord {
    pub id: Vec<u8>,
    pub this_device: bool,
    pub meta: Option<DeviceMetaRecord>,
    pub status: DeviceStatusRecord,
    /// It has joined (false: invited, not yet joined).
    pub joined: bool,
    pub chain: DeviceChainRecord,
    /// The device that added it and when, for devices paired after the upgrade.
    pub added_by: Option<Vec<u8>>,
    pub added_at_ms: Option<u64>,
    pub wipe: DeviceWipeRecord,
}

fn status_record(s: DeviceStatus) -> DeviceStatusRecord {
    match s {
        DeviceStatus::Active => DeviceStatusRecord::Active,
        DeviceStatus::Removed => DeviceStatusRecord::Removed,
        DeviceStatus::Lost => DeviceStatusRecord::Lost,
    }
}

impl From<ChainDevice> for ChainDeviceRecord {
    fn from(d: ChainDevice) -> Self {
        Self {
            id: d.id.to_vec(),
            this_device: d.this_device,
            meta: d.meta.map(Into::into),
            status: status_record(d.status),
            joined: d.joined,
            chain: match d.chain {
                DeviceChain::Here => DeviceChainRecord::Here,
                DeviceChain::Elsewhere(c) => DeviceChainRecord::Elsewhere {
                    chain_id: c.to_vec(),
                },
                DeviceChain::Unknown => DeviceChainRecord::Unknown,
            },
            added_by: d.added_by.map(|(s, _)| s.to_vec()),
            added_at_ms: d.added_by.map(|(_, at)| at),
            wipe: d.wipe.into(),
        }
    }
}

fn warning_record(w: AdminKeyWarning, names: &[ChainDevice]) -> AdminKeyWarningRecord {
    let name = |id: &[u8; 16]| {
        names
            .iter()
            .find(|d| &d.id == id)
            .and_then(|d| d.meta.clone())
            .map(Into::into)
    };
    AdminKeyWarningRecord {
        removed_holders: ids(w.removed_holders),
        added_by_them: w
            .added_by_them
            .into_iter()
            .map(|a| AddedDeviceRecord {
                meta: name(&a.device_id),
                device_id: a.device_id.to_vec(),
                sponsor: a.sponsor.to_vec(),
                at_ms: a.at_ms,
            })
            .collect(),
    }
}

fn status_of(v: &UnlockedVault, now_ms: u64) -> CutoverStatusRecord {
    let s: CutoverStatus = v.cutover_status(now_ms);
    let names = if s.admin_key_warning.is_some() {
        v.chain_devices()
    } else {
        Vec::new()
    };
    CutoverStatusRecord {
        protection_paused: s.phase == CutoverPhase::Paused,
        phase: s.phase.into(),
        chain_id: s.chain_id.map(|c| c.to_vec()),
        upgrade_available: s.upgrade_available,
        needs_update: ids(s.needs_update),
        pending: s
            .pending
            .into_iter()
            .map(|p| PendingInviteeRecord {
                device_id: p.device_id.to_vec(),
                deadline_ms: p.deadline_ms,
            })
            .collect(),
        due_for_removal: ids(s.due_for_removal),
        expired_removed: ids(s.expired_removed),
        earlier_password_invites: s
            .earlier_password_invites
            .into_iter()
            .map(|c| c.to_vec())
            .collect(),
        unknown_invitees: s.unknown_invitees.map(Into::into),
        needs_new_recovery_kit: s.needs_kit,
        admin_key_warning: s.admin_key_warning.map(|w| warning_record(w, &names)),
        has_admin_key: s.has_admin_key,
        has_device_keys: v.has_q_keys(),
    }
}

fn parse_ids(v: Vec<Vec<u8>>) -> Result<Vec<[u8; 16]>, KeyletError> {
    v.into_iter()
        .map(|i| {
            <[u8; 16]>::try_from(i.as_slice()).map_err(|_| KeyletError::InvalidInput {
                message: "device ids are 16 bytes".into(),
            })
        })
        .collect()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

// ---------------------------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------------------------

/// The joiner's public device record with its post-quantum keys, so it can be paired onto an
/// upgraded vault (ADR 0013 V10). Makes the seeds in `key_store` if it is empty. If the store
/// isn't a real keystore and holds no seeds, gives the classic record (`joiner_record`): an
/// upgraded vault then refuses the pairing with a clear message.
#[uniffi::export(default(meta = None))]
pub fn joiner_record_pq(
    device_keys: Vec<u8>,
    class: KdfClass,
    meta: Option<DeviceMetaRecord>,
    key_store: Arc<dyn PqKeyStore>,
) -> Result<Vec<u8>, KeyletError> {
    let keys = self::device_keys(device_keys)?;
    let id: [u8; 16] =
        keylet_crypto::random_bytes().map_err(|_| internal("random source unavailable"))?;
    let class: keylet_crypto::KdfClass = class.into();
    let meta: Option<DeviceMeta> = meta.map(Into::into);
    let r = match QDevice::ensure(&StoreAdapter(key_store)) {
        Ok(q) => keylet_vault::device_record_q(&keys, id, class.params(), meta.as_ref(), &q)?,
        Err(keylet_vault::Error::QKeysUnavailable) => {
            keylet_vault::device_record_with_meta(&keys, id, class.params(), meta.as_ref())
        }
        Err(e) => return Err(e.into()),
    };
    Ok(r.encode())
}

// ---------------------------------------------------------------------------------------------
// KeyletVault
// ---------------------------------------------------------------------------------------------

impl KeyletVault {
    pub(crate) fn key_store(&self) -> Option<Arc<dyn PqKeyStore>> {
        self.key_store.lock().ok().and_then(|g| g.clone())
    }
}

#[uniffi::export]
impl KeyletVault {
    /// Hand in this device's post-quantum key store. Call it before unlocking (and again after
    /// opening the vault); if the vault is already unlocked the keys are attached now.
    pub fn set_key_store(&self, key_store: Arc<dyn PqKeyStore>) -> Result<(), KeyletError> {
        if let Ok(mut g) = self.key_store.lock() {
            *g = Some(key_store.clone());
        }
        match &mut *self.guard()? {
            State::Unlocked(v) => {
                v.attach_q_keys(&StoreAdapter(key_store))?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The upgrade status for this device (cheap; no Argon2).
    pub fn cutover_status(&self) -> Result<CutoverStatusRecord, KeyletError> {
        self.with_unlocked(|v| Ok(status_of(v, now_ms())))
    }

    /// "Upgrade vault protection": whether it can run and the device list to confirm. Writes
    /// nothing.
    pub fn upgrade_preview(&self) -> Result<UpgradePreviewRecord, KeyletError> {
        self.with_unlocked(|v| Ok(v.upgrade_preview().into()))
    }

    /// "Reset vault keys": the same for a new chain from the current one.
    pub fn reset_preview(&self) -> Result<UpgradePreviewRecord, KeyletError> {
        self.with_unlocked(|v| Ok(v.reset_preview().into()))
    }

    /// Start the upgrade after the owner confirmed `confirmed` (the preview's `invitees`). A
    /// list that no longer matches gives `InvalidInput` ("review it again"). Takes one Argon2
    /// run per invitee. Returns the new chain id. Run a sync round afterwards so the other
    /// devices see their invites; then offer `begin_chain_recovery_kit`.
    pub fn upgrade_vault_protection(
        &self,
        password: String,
        confirmed: Vec<Vec<u8>>,
    ) -> Result<Vec<u8>, KeyletError> {
        let confirmed = parse_ids(confirmed)?;
        self.with_unlocked(|v| Ok(v.upgrade_start(&password, &confirmed)?.to_vec()))
    }

    /// "Reset vault keys" (after a lost device, or when the O8 warning shows): a new chain from
    /// the current one, with new keys. As `upgrade_vault_protection`.
    pub fn reset_vault_keys(
        &self,
        password: String,
        confirmed: Vec<Vec<u8>>,
    ) -> Result<Vec<u8>, KeyletError> {
        let confirmed = parse_ids(confirmed)?;
        self.with_unlocked(|v| Ok(v.reset_vault_keys(&password, &confirmed)?.to_vec()))
    }

    /// ADR 0013 3g (O1): opens the upgrade invite to `chain_id` (from `cutover_status`'s
    /// `earlier_password_invites`) with "the master password you used before". `password` is the
    /// current master password (checked first; the invite's keys are kept under it);
    /// `earlier_password` is used for this invite only, never stored, and wiped after the call.
    /// A wrong password (either): `WrongPassword`. Run a sync round afterwards.
    pub fn open_invite_with_earlier_password(
        &self,
        chain_id: Vec<u8>,
        password: String,
        earlier_password: String,
    ) -> Result<(), KeyletError> {
        let password = Zeroizing::new(password);
        let earlier = Zeroizing::new(earlier_password);
        let c: [u8; 32] =
            chain_id
                .as_slice()
                .try_into()
                .map_err(|_| KeyletError::InvalidInput {
                    message: "chain id must be 32 bytes".into(),
                })?;
        self.with_unlocked(|v| {
            v.q_open_invite_with_earlier_password(&c, &password, &earlier)?;
            Ok(())
        })
    }

    /// ADR 0013 F6: the owner's answer to "Unknown device in this upgrade" (`cutover_status`'s
    /// `unknown_invitees`). `join` true ("Continue") joins that upgrade; false ("Don't join")
    /// refuses it for good on this device. No password needed. A chain that isn't asked about:
    /// `InvalidInput`. Run a sync round afterwards.
    pub fn answer_unknown_invitees(
        &self,
        chain_id: Vec<u8>,
        join: bool,
    ) -> Result<(), KeyletError> {
        let c: [u8; 32] =
            chain_id
                .as_slice()
                .try_into()
                .map_err(|_| KeyletError::InvalidInput {
                    message: "chain id must be 32 bytes".into(),
                })?;
        self.with_unlocked(|v| {
            v.q_answer_unknown_invitees(&c, join)?;
            Ok(())
        })
    }

    /// ADR 0013 F6b: "Remove this device" on "Unknown device in this upgrade" (when
    /// `unknown_invitees.can_remove`). Needs the master password. Removes the device on this
    /// device's chain (joining the upgrade first if this device hasn't yet), rotates the chain
    /// key, and re-runs the chain choice. Afterwards suggest a password change, as after any
    /// removal. Not a listed device: `UpgradeUnavailable`. Run a sync round afterwards.
    pub fn remove_unknown_invitee(
        &self,
        password: String,
        chain_id: Vec<u8>,
        device_id: Vec<u8>,
    ) -> Result<(), KeyletError> {
        let password = Zeroizing::new(password);
        let c: [u8; 32] =
            chain_id
                .as_slice()
                .try_into()
                .map_err(|_| KeyletError::InvalidInput {
                    message: "chain id must be 32 bytes".into(),
                })?;
        let d: [u8; 16] =
            device_id
                .as_slice()
                .try_into()
                .map_err(|_| KeyletError::InvalidInput {
                    message: "malformed device id".into(),
                })?;
        self.with_unlocked(|v| {
            v.q_remove_unknown_invitee(&password, &c, d)?;
            Ok(())
        })
    }

    /// The post-quantum device list (empty before the upgrade; use `devices` then).
    pub fn chain_devices(&self) -> Result<Vec<ChainDeviceRecord>, KeyletError> {
        self.with_unlocked(|v| Ok(v.chain_devices().into_iter().map(Into::into).collect()))
    }

    /// "Make a new Recovery Kit" for the upgraded vault (V6), phase one: returns the kit text
    /// to show once. Nothing is written yet; `commit_chain_recovery_kit` makes it live.
    pub fn begin_chain_recovery_kit(&self) -> Result<String, KeyletError> {
        let rk = keylet_crypto::RecoveryKey::generate()
            .map_err(|_| internal("random source unavailable"))?;
        let text = (*rk.kit_text()).clone();
        *self
            .pending_q_kit
            .lock()
            .map_err(|_| internal("vault state unavailable"))? = Some(rk);
        Ok(text)
    }

    /// Phase two: seals the chain's keys to the pending kit. Needs the master password.
    /// `NoPendingRecovery` if `begin_chain_recovery_kit` wasn't called.
    pub fn commit_chain_recovery_kit(&self, password: String) -> Result<(), KeyletError> {
        let rk = self
            .pending_q_kit
            .lock()
            .map_err(|_| internal("vault state unavailable"))?
            .take()
            .ok_or(KeyletError::NoPendingRecovery)?;
        let r = self.with_unlocked(|v| v.q_commit_kit(&password, &rk));
        if r.is_err()
            && let Ok(mut g) = self.pending_q_kit.lock()
        {
            *g = Some(rk);
        }
        r
    }

    /// Pair the device behind `joiner_record` (from `joiner_record_pq`) onto this device's
    /// post-quantum chain. `sponsor` does this on its own when the vault is upgraded.
    pub fn sponsor_on_chain(
        &self,
        password: String,
        joiner_record: Vec<u8>,
    ) -> Result<SponsorBundle, KeyletError> {
        let record = decode_record(&joiner_record)?;
        self.with_unlocked(|v| {
            let s = v.sponsor_q(&password, &record)?;
            Ok(SponsorBundle {
                welcome: s.welcome.to_vec(),
                export: s.export.to_vec(),
            })
        })
    }

    /// `join` for any vault: a classic Welcome joins as before; one from an upgraded vault
    /// (version 2) makes a vault that lives on the post-quantum chain only, under the seeds in
    /// `key_store` (the same store `joiner_record_pq` used).
    #[uniffi::constructor]
    pub fn join_with_key_store(
        path: String,
        welcome: Vec<u8>,
        password: String,
        class: KdfClass,
        device_keys: Vec<u8>,
        export: Vec<u8>,
        key_store: Arc<dyn PqKeyStore>,
    ) -> Result<Arc<Self>, KeyletError> {
        let keys = self::device_keys(device_keys)?;
        let welcome = Zeroizing::new(welcome);
        let welcome = decode_welcome(&welcome)?;
        let adapter = StoreAdapter(key_store.clone());
        let mut v = if welcome.chain().is_some() {
            let qdev = QDevice::ensure(&adapter)?;
            Vault::join_chain(
                Path::new(&path),
                &welcome,
                &password,
                keylet_crypto::KdfClass::from(class).params(),
                keys,
                qdev,
                &export,
            )?
        } else {
            Vault::join(
                Path::new(&path),
                &welcome,
                &password,
                class.into(),
                keys,
                &export,
            )?
        };
        let _ = v.attach_q_keys(&adapter);
        Ok(Arc::new(Self {
            state: Mutex::new(State::Unlocked(Box::new(v))),
            pending_kit: Mutex::new(None),
            remote: Mutex::default(),
            key_store: Mutex::new(Some(key_store)),
            pending_q_kit: Mutex::new(None),
        }))
    }
}

pub(crate) fn decode_record(bytes: &[u8]) -> Result<DeviceRecord, KeyletError> {
    DeviceRecord::decode(bytes).map_err(|_| KeyletError::InvalidInput {
        message: "invalid joiner record".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LoginInput, generate_device_keys, new_vault_id};

    const PW: &str = "correct horse";

    fn login(title: &str) -> LoginInput {
        LoginInput {
            title: title.into(),
            username: "me".into(),
            password: "pw-pw-pw-pw".into(),
            urls: vec![],
            notes: String::new(),
            totp: None,
            favorite: false,
        }
    }

    #[test]
    fn upgrade_relock_kit_and_pair_onto_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.keyletdb").to_string_lossy().into_owned();
        let keys = generate_device_keys().unwrap();
        let a = KeyletVault::create(
            path.clone(),
            PW.into(),
            KdfClass::Constrained,
            keys.clone(),
            new_vault_id().unwrap(),
            None,
        )
        .unwrap();
        a.add(login("before")).unwrap();

        // No key store yet: the upgrade is offered but blocked on keys.
        let p = a.upgrade_preview().unwrap();
        assert_eq!(p.blocked, Some(UpgradeBlockRecord::NoKeys));
        let store = MemoryPqKeyStore::new(true);
        a.set_key_store(store.clone()).unwrap();
        let st = a.cutover_status().unwrap();
        assert_eq!(st.phase, CutoverPhaseRecord::NotStarted);
        assert!(st.upgrade_available && st.has_device_keys);
        let p = a.upgrade_preview().unwrap();
        assert_eq!(p.blocked, None);
        assert!(p.invitees.is_empty(), "a one-device vault invites nobody");

        // A list that no longer matches is refused; the confirmed one starts the chain.
        assert!(matches!(
            a.upgrade_vault_protection(PW.into(), vec![vec![9; 16]]),
            Err(KeyletError::InvalidInput { .. })
        ));
        let chain = a
            .upgrade_vault_protection(PW.into(), p.invitees.clone())
            .unwrap();
        assert_eq!(chain.len(), 32);

        assert_eq!(
            a.cutover_status().unwrap().phase,
            CutoverPhaseRecord::Upgraded
        );

        // Relock; the password unlock reopens the chain keys (the store is kept on the handle).
        a.lock().unwrap();
        a.unlock(PW.into(), keys.clone()).unwrap();
        let st = a.cutover_status().unwrap();
        assert_eq!(st.phase, CutoverPhaseRecord::Upgraded, "{st:?}");
        assert_eq!(st.chain_id.as_deref(), Some(chain.as_slice()));
        assert!(st.has_admin_key && !st.protection_paused);
        assert!(st.needs_new_recovery_kit);
        assert!(st.pending.is_empty() && st.admin_key_warning.is_none());
        assert_eq!(a.list().unwrap().len(), 1, "content carried over");
        a.add(login("after")).unwrap();
        assert_eq!(a.list().unwrap().len(), 2);

        // The chain's Recovery Kit (V6).
        assert!(matches!(
            a.commit_chain_recovery_kit(PW.into()),
            Err(KeyletError::NoPendingRecovery)
        ));
        let kit = a.begin_chain_recovery_kit().unwrap();
        assert!(!kit.is_empty());
        assert!(a.commit_chain_recovery_kit("wrong".into()).is_err());
        a.commit_chain_recovery_kit(PW.into()).unwrap();
        assert!(!a.cutover_status().unwrap().needs_new_recovery_kit);

        // Pair a new device onto the chain: `sponsor` routes there on its own.
        let jkeys = generate_device_keys().unwrap();
        let jstore = MemoryPqKeyStore::new(true);
        let meta = DeviceMetaRecord {
            name: "New Phone".into(),
            platform: "iOS".into(),
            model: "iPhone16,1".into(),
        };
        let rec = joiner_record_pq(
            jkeys.clone(),
            KdfClass::Constrained,
            Some(meta),
            jstore.clone(),
        )
        .unwrap();
        let bundle = a.sponsor(PW.into(), rec).unwrap();
        let jdir = tempfile::tempdir().unwrap();
        let b = KeyletVault::join_with_key_store(
            jdir.path()
                .join("b.keyletdb")
                .to_string_lossy()
                .into_owned(),
            bundle.welcome,
            PW.into(),
            KdfClass::Constrained,
            jkeys.clone(),
            bundle.export,
            jstore.clone(),
        )
        .unwrap();
        let sb = b.cutover_status().unwrap();
        assert_eq!(sb.phase, CutoverPhaseRecord::Upgraded, "{sb:?}");
        assert_eq!(sb.chain_id.as_deref(), Some(chain.as_slice()));
        assert_eq!(
            b.list().unwrap().len(),
            2,
            "the q-only vault has the content"
        );

        // A sees the new device with its name, added by A.
        let devs = a.chain_devices().unwrap();
        let added = devs.iter().find(|d| !d.this_device).expect("joiner listed");
        assert_eq!(
            added.meta.as_ref().map(|m| m.name.as_str()),
            Some("New Phone")
        );
        assert!(added.added_by.is_some());

        // The q-only vault reopens from disk with its key store.
        drop(b);
        let b = KeyletVault::open(
            jdir.path()
                .join("b.keyletdb")
                .to_string_lossy()
                .into_owned(),
        )
        .unwrap();
        b.set_key_store(jstore).unwrap();
        b.unlock(PW.into(), jkeys).unwrap();
        assert_eq!(
            b.cutover_status().unwrap().phase,
            CutoverPhaseRecord::Upgraded
        );
        assert_eq!(b.list().unwrap().len(), 2);
    }

    #[test]
    fn a_file_store_never_makes_keys_and_gives_a_classic_record() {
        let file = MemoryPqKeyStore::new(false);
        let keys = generate_device_keys().unwrap();
        let rec =
            joiner_record_pq(keys.clone(), KdfClass::Constrained, None, file.clone()).unwrap();
        let classic = DeviceRecord::decode(&rec).unwrap();
        assert!(classic.ext.keys.is_empty());
        assert!(file.load(PqKeySlot::MlDsaSeed).unwrap().is_none());

        let real = MemoryPqKeyStore::new(true);
        let rec = joiner_record_pq(keys, KdfClass::Constrained, None, real.clone()).unwrap();
        assert!(!DeviceRecord::decode(&rec).unwrap().ext.keys.is_empty());
        assert_eq!(real.load(PqKeySlot::XWingSeed).unwrap().unwrap().len(), 32);
        assert!(real.store(PqKeySlot::XWingSeed, vec![0; 32]).is_err());
    }
}

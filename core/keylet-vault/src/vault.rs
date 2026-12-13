use crate::Error;
use crate::devices::{DeviceMeta, DeviceStatus, DeviceSummary, open_meta, seal_meta};
use crate::fields::{self, id as field};
use crate::index::{IndexEntry, host_of};
use crate::kinds::Collection;
use crate::model::{self, Item, ItemData, ItemKind, Login};
use crate::welcome::{ExportRef, PwVerify, Welcome};
use keylet_cbor::Value;
use keylet_crypto::{
    AdminKey, AeadKey, DeviceId, DeviceKeys, FrodoPublicKey, ItemKey, KdfClass, KdfParams, Kind,
    Kwk, Luk, MKey, Olk, RecoveryKey, SealedKind, VaultId, VaultKey, XWingPublicKey, aad,
    aad_rk_admin, aad_rk_wrap, derive_awk, derive_luk, derive_mkey, open, padding, pw_verify_tag,
    random_bytes, seal, seal_to_recovery, unwrap_admin, unwrap_vk, vk_commit, wrap_admin, wrap_vk,
};
use keylet_store::{Genesis, ItemRow, Meta, Store};
use keylet_sync::{
    Anchor, Delta, DeviceRecord, Download, Engine, ItemState, KeyId, MailboxRef, PlannedUpload,
    ReceiveReport, Restore, SealedExport, SyncState, VersionVector,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Payload padding floor (CRYPTO §5.5).
const PAYLOAD_FLOOR: usize = 256;

/// The reserved snapshot id of the persisted sync state (ADR 0003 §10).
const SYNC_STATE_SNAPSHOT_ID: [u8; 16] = [0; 16];

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[path = "transfer.rs"]
mod transfer;
pub use transfer::ImportOutcome;

#[path = "collections.rs"]
mod collections;
pub use collections::{CollectionInfo, ExportBundle, ExportItem, ImportBundle, ImportItem};

#[path = "history.rs"]
mod history;
pub use history::{HistoryEntry, HistoryField};

#[path = "remote.rs"]
mod remote;
pub use remote::{delete_vault_files, vault_files};

#[path = "cutover.rs"]
mod cutover;
pub use cutover::ChainSponsored;
#[path = "generator.rs"]
mod generator;
#[path = "local.rs"]
mod local;
#[path = "qflow.rs"]
mod qflow;
pub use generator::{GENERATOR_HISTORY_CAP, GeneratorEntry, GeneratorKind};
pub use qflow::{
    AdminKeyWarning, ChainDevice, CutoverPhase, CutoverStatus, MemQKeyStore, QDevice,
    QEntryOutcome, QKeySlot, QKeyStore, UnknownInvitee, UnknownInviteesQuestion, UpgradeBlock,
    UpgradePreview, device_record_q,
};

fn engine_ms() -> u64 {
    u64::try_from(now_ms()).unwrap_or(0)
}

/// The Argon2 parameters as published in a device record's `kdf` map (ADR 0003 §13):
/// `{0: m_kib, 1: t, 2: p}`.
fn kdf_value(p: &KdfParams) -> Value {
    Value::Map(vec![
        (Value::Int(0), Value::Int(i128::from(p.m_kib))),
        (Value::Int(1), Value::Int(i128::from(p.t))),
        (Value::Int(2), Value::Int(i128::from(p.p))),
    ])
}

/// Reads published parameters back: exactly the three keys, each a `u32`; anything else is
/// `None` (a record from before parameters were published).
fn kdf_params_of(v: &Value) -> Option<KdfParams> {
    let Value::Map(m) = v else { return None };
    if m.len() != 3 {
        return None;
    }
    let mut out = [None; 3];
    for (k, val) in m {
        let (Value::Int(k), Value::Int(n)) = (k, val) else {
            return None;
        };
        let slot = out.get_mut(usize::try_from(*k).ok()?)?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(u32::try_from(*n).ok()?);
    }
    let [Some(m_kib), Some(t), Some(p)] = out else {
        return None;
    };
    Some(KdfParams { m_kib, t, p })
}

/// A device record for `keys` that states the Argon2 `params` this device will join with
/// (ADR 0003 §13). `meta` is empty. A joiner hands this to its sponsor.
pub fn device_record(keys: &DeviceKeys, device_id: [u8; 16], params: KdfParams) -> DeviceRecord {
    device_record_with_meta(keys, device_id, params, None)
}

/// Like [`device_record`] with the joiner's device metadata in PLAINTEXT CBOR in `meta` (the
/// joiner has no vault key yet; the request travels over the pairing channel). The sponsor
/// normalizes and seals it before the record reaches the op log.
pub fn device_record_with_meta(
    keys: &DeviceKeys,
    device_id: [u8; 16],
    params: KdfParams,
    meta: Option<&DeviceMeta>,
) -> DeviceRecord {
    DeviceRecord {
        device_id,
        dpk: keys.dpk(),
        dkpk: keys.dkpk().as_bytes().to_vec(),
        npk: keys.npk(),
        kdf: kdf_value(&params),
        meta: meta.map(DeviceMeta::encode).unwrap_or_default(),
        ext: Default::default(),
    }
}

/// What a password change did to the other devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PasswordChangeReport {
    /// True when the change went out to the other devices as a password-change op (its list may
    /// be empty); false when only this device's header changed because it can't author or has
    /// no admin key.
    pub sent: bool,
    /// Devices that got the new password in the op.
    pub delivered: Vec<DeviceId>,
    /// Active devices that got nothing because their record states no usable KDF parameters;
    /// they keep their old password.
    pub skipped: Vec<DeviceId>,
}

/// Builds a delivery payload: `salt ‖ u32be m ‖ u32be t ‖ u32be p ‖ LUK ‖ admin_wrap`.
fn pw_payload(salt: &[u8; 16], p: &KdfParams, luk: &Luk, admin_wrap: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(60 + admin_wrap.len()));
    out.extend_from_slice(salt);
    for n in [p.m_kib, p.t, p.p] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    out.extend_from_slice(luk.as_bytes());
    out.extend_from_slice(admin_wrap);
    out
}

/// A parsed delivery payload.
struct PwPayload {
    salt: [u8; 16],
    params: KdfParams,
    luk: Luk,
    admin_wrap: Vec<u8>,
}

fn parse_pw_payload(b: &[u8]) -> Option<PwPayload> {
    let (salt, rest) = b.split_first_chunk::<16>()?;
    let (m, rest) = rest.split_first_chunk::<4>()?;
    let (t, rest) = rest.split_first_chunk::<4>()?;
    let (p, rest) = rest.split_first_chunk::<4>()?;
    let (luk, admin_wrap) = rest.split_first_chunk::<32>()?;
    if admin_wrap.is_empty() {
        return None;
    }
    Some(PwPayload {
        salt: *salt,
        params: KdfParams {
            m_kib: u32::from_be_bytes(*m),
            t: u32::from_be_bytes(*t),
            p: u32::from_be_bytes(*p),
        },
        luk: Luk::from_bytes(*luk),
        admin_wrap: admin_wrap.to_vec(),
    })
}

/// A freshly created vault plus its Recovery Kit text. The kit is shown to the user once; Keylet
/// never stores it (CRYPTO §7.1).
pub struct CreatedVault {
    /// The new vault, unlocked.
    pub vault: UnlockedVault,
    /// The Recovery Kit text, `XXXX-XXXX-…` (29 characters in groups of 4).
    pub recovery_kit: Zeroizing<String>,
}

impl core::fmt::Debug for CreatedVault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CreatedVault { [redacted] }")
    }
}

/// Plaintext of the recovery wrap: `VK ‖ u32_be(epoch)`.
fn recovery_plaintext(vk: &VaultKey, epoch: u32) -> Zeroizing<Vec<u8>> {
    let mut pt = Zeroizing::new(Vec::with_capacity(36));
    pt.extend_from_slice(vk.expose());
    pt.extend_from_slice(&epoch.to_be_bytes());
    pt
}

/// Parses the Kit's `FPK` (ADR 0013 Phase 4) when there is one.
pub(crate) fn fpk_of(fpk: Option<&[u8]>) -> Result<Option<FrodoPublicKey>, Error> {
    Ok(fpk.map(FrodoPublicKey::from_bytes).transpose()?)
}

/// Seals VK to the Recovery public key, bound to this vault and device (CRYPTO §7.1): suite
/// 0x02 when the Kit's `fpk` is known (ADR 0013 Phase 4), suite 0x01 otherwise.
fn make_recovery_wrap(
    rpk: &XWingPublicKey,
    fpk: Option<&[u8]>,
    vk: &VaultKey,
    epoch: u32,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<Vec<u8>, Error> {
    Ok(seal_to_recovery(
        SealedKind::RecoveryVk,
        rpk,
        fpk_of(fpk)?.as_ref(),
        &recovery_plaintext(vk, epoch),
        &aad_rk_wrap(vault_id, device_id),
    )?)
}

/// Seals the admin key to the Recovery public key, bound to this vault and device (ADR 0003 §5),
/// with the suite rule of [`make_recovery_wrap`].
fn make_admin_rk_wrap(
    rpk: &XWingPublicKey,
    fpk: Option<&[u8]>,
    admin: &AdminKey,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<Vec<u8>, Error> {
    Ok(seal_to_recovery(
        SealedKind::RecoveryAdmin,
        rpk,
        fpk_of(fpk)?.as_ref(),
        admin.expose(),
        &aad_rk_admin(vault_id, device_id),
    )?)
}

/// Both wraps of the admin key for this device: `admin_wrap` under the AWK of `mkey`, and
/// `admin_rk_wrap` sealed to `rpk` when there is one.
fn admin_wraps(
    admin: &AdminKey,
    mkey: &MKey,
    rpk: Option<&[u8]>,
    fpk: Option<&[u8]>,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<(Vec<u8>, Option<Vec<u8>>), Error> {
    let awk = derive_awk(mkey, vault_id, device_id);
    let wrap = wrap_admin(&awk, admin, vault_id, device_id)?;
    let rk_wrap = match rpk {
        Some(rpk) => {
            let rpk = XWingPublicKey::from_bytes(rpk)?;
            Some(make_admin_rk_wrap(&rpk, fpk, admin, vault_id, device_id)?)
        }
        None => None,
    };
    Ok((wrap, rk_wrap))
}

/// Opens `admin_wrap` with the AWK of `mkey`. No admin key gives a `NoAdminKey` error; a wrap
/// that doesn't open, or whose public key isn't the header's `admin_pk`, is `Corrupt`.
fn open_admin(meta: &Meta, mkey: &MKey) -> Result<AdminKey, Error> {
    let (Some(apk), Some(wrap)) = (meta.admin_pk, meta.admin_wrap.as_deref()) else {
        return Err(keylet_sync::Error::NoAdminKey.into());
    };
    let awk = derive_awk(mkey, &meta.vault_id, &meta.device_id);
    let admin =
        unwrap_admin(&awk, wrap, &meta.vault_id, &meta.device_id).map_err(|_| Error::Corrupt)?;
    if admin.public() != apk {
        return Err(Error::Corrupt);
    }
    Ok(admin)
}

/// Removes a database file and its journal files.
fn remove_db_files(path: &Path) {
    for ext in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(ext);
        let _ = std::fs::remove_file(PathBuf::from(name));
    }
}

/// Fails unless `path` is absent or an empty file (SQLite creates the file before its first
/// transaction, so a crash can leave a zero-byte file and a retry must still work). Never
/// touches an existing non-empty file.
fn check_fresh_path(path: &Path) -> Result<(), Error> {
    match std::fs::metadata(path) {
        Ok(m) if m.len() > 0 || !m.is_file() => {
            Err(Error::Store(keylet_store::Error::AlreadyExists))
        }
        _ => Ok(()),
    }
}

/// Creates the store with the header and the first save in one transaction. A failure removes
/// the files again (the caller already checked the path was absent or empty).
fn create_store(path: &Path, meta: &Meta, sealed: &SealedDelta, d: &Delta) -> Result<Store, Error> {
    match Store::create_with(path, meta, |s| write_delta_rows(s, sealed, d)) {
        Ok((store, ())) => Ok(store),
        Err(e) => {
            remove_db_files(path);
            Err(e.into())
        }
    }
}

/// Creates vaults.
pub struct Vault;

impl Vault {
    /// Creates a new vault database at `path` protected by `password`, using the default
    /// Argon2id parameters for `class`, and a Recovery Key whose kit text is returned once.
    /// Fails if a vault already exists there.
    pub fn create(
        path: &Path,
        password: &str,
        class: KdfClass,
        keys: DeviceKeys,
        meta: Option<DeviceMeta>,
    ) -> Result<CreatedVault, Error> {
        Self::create_with_params(path, password, class.params(), keys, meta)
    }

    /// Like [`Vault::create`] with a vault id the caller chose, so the platform can store the
    /// device keys under it before the vault exists.
    pub fn create_with_id(
        path: &Path,
        password: &str,
        class: KdfClass,
        keys: DeviceKeys,
        vault_id: [u8; 16],
        meta: Option<DeviceMeta>,
    ) -> Result<CreatedVault, Error> {
        Self::create_inner(path, password, class.params(), keys, vault_id, meta)
    }

    /// Like [`Vault::create`] with explicit parameters, which must meet some class floor.
    pub fn create_with_params(
        path: &Path,
        password: &str,
        params: KdfParams,
        keys: DeviceKeys,
        meta: Option<DeviceMeta>,
    ) -> Result<CreatedVault, Error> {
        Self::create_inner(path, password, params, keys, random_bytes()?, meta)
    }

    /// Like [`Vault::create_with_params`] with a caller-chosen vault id.
    pub fn create_with_params_and_id(
        path: &Path,
        password: &str,
        params: KdfParams,
        keys: DeviceKeys,
        vault_id: [u8; 16],
        meta: Option<DeviceMeta>,
    ) -> Result<CreatedVault, Error> {
        Self::create_inner(path, password, params, keys, vault_id, meta)
    }

    fn create_inner(
        path: &Path,
        password: &str,
        params: KdfParams,
        keys: DeviceKeys,
        vault_id: [u8; 16],
        device_meta: Option<DeviceMeta>,
    ) -> Result<CreatedVault, Error> {
        let device_id: [u8; 16] = random_bytes()?;
        let (vault, kit) = Self::create_core(
            path,
            password,
            params,
            keys,
            vault_id,
            device_id,
            device_meta,
            true,
        )?;
        Ok(CreatedVault {
            vault,
            recovery_kit: kit.unwrap_or_default(),
        })
    }

    /// The database of a device that lives on a q-chain only (ADR 0013 step 3e, see
    /// [`Vault::join_chain`]): a local old-engine stub under its own random vault key, with no
    /// Recovery Kit (the chain's Kit is separate, V6). It never syncs.
    pub(super) fn create_stub(
        path: &Path,
        password: &str,
        params: KdfParams,
        keys: DeviceKeys,
        vault_id: [u8; 16],
        device_id: DeviceId,
    ) -> Result<UnlockedVault, Error> {
        Ok(Self::create_core(
            path, password, params, keys, vault_id, device_id, None, false,
        )?
        .0)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_core(
        path: &Path,
        password: &str,
        params: KdfParams,
        keys: DeviceKeys,
        vault_id: [u8; 16],
        device_id: DeviceId,
        device_meta: Option<DeviceMeta>,
        with_recovery: bool,
    ) -> Result<(UnlockedVault, Option<Zeroizing<String>>), Error> {
        check_fresh_path(path)?;
        let salt_pw: [u8; 16] = random_bytes()?;
        let vk = VaultKey::generate()?;
        let epoch = 0;
        let dpk = keys.dpk();
        let admin = AdminKey::generate()?;
        let sealed_meta = match &device_meta {
            Some(m) => seal_meta(m, &vk, epoch, &vault_id, &device_id)?,
            None => Vec::new(),
        };
        let mut engine = Engine::create_vault_with_meta(
            vault_id,
            device_id,
            keys,
            VaultKey::from_bytes(*vk.expose()),
            epoch,
            Some(admin.public()),
            kdf_value(&params),
            sealed_meta,
            engine_ms(),
        )?;
        // One Argon2 run gives both LUK and AWK.
        let mkey = derive_mkey(password, &salt_pw, params)?;
        let luk = derive_luk(&mkey, &vault_id, &device_id);
        let rk = if with_recovery {
            Some(RecoveryKey::generate()?)
        } else {
            None
        };
        let rpk = rk.as_ref().map(RecoveryKey::public_key);
        // ADR 0013 Phase 4: a Kit made now has FPK, so its seals are suite 0x02.
        let fpk = rk
            .as_ref()
            .map(|r| r.frodo_public_key().as_bytes().to_vec());
        let (admin_wrap, admin_rk_wrap) = admin_wraps(
            &admin,
            &mkey,
            rpk.as_ref().map(|r| r.as_bytes().as_slice()),
            fpk.as_deref(),
            &vault_id,
            &device_id,
        )?;
        drop(mkey);
        let recovery_wrap = match &rpk {
            Some(r) => Some(make_recovery_wrap(
                r,
                fpk.as_deref(),
                &vk,
                epoch,
                &vault_id,
                &device_id,
            )?),
            None => None,
        };
        let meta = Meta {
            vault_id,
            device_id,
            epoch,
            salt_pw,
            kdf_m: params.m_kib,
            kdf_t: params.t,
            kdf_p: params.p,
            wrap_pw: wrap_vk(&luk, &vk, epoch, &vault_id, &device_id)?,
            rpk: rpk.as_ref().map(|r| r.as_bytes().to_vec()),
            recovery_wrap,
            fpk,
            genesis: Some(Genesis { device_id, dpk }),
            admin_pk: Some(admin.public()),
            admin_wrap: Some(admin_wrap),
            admin_rk_wrap,
        };
        // The header, the genesis and the first save go in as one transaction: a crash leaves
        // either nothing or a complete vault.
        let kwk = Kwk::derive(&vk, &vault_id, epoch);
        // A new device publishes its protocol version and capabilities at once (ADR 0013 B3).
        let _ = engine.publish_caps(engine_ms());
        engine.compact();
        let d = engine.delta();
        let olk = Olk::derive(&vk, &vault_id, epoch);
        let sealed = seal_delta(&d, &kwk, &olk, &vault_id, &device_id, epoch)?;
        let store = create_store(path, &meta, &sealed, &d)?;
        engine.mark_persisted(&d);
        let vault = UnlockedVault::new(store, meta, vk, luk, path.to_owned(), engine);
        Ok((vault, rk.map(|k| k.kit_text())))
    }

    /// Joins an existing vault from a [`Welcome`] and the export it pins (ADR 0003 §11), with
    /// this device's `class` parameters. Nothing is written until the password, the export and
    /// the engine all check out; a failure afterwards removes the file again.
    pub fn join(
        path: &Path,
        welcome: &Welcome,
        password: &str,
        class: KdfClass,
        keys: DeviceKeys,
        export_wire: &[u8],
    ) -> Result<UnlockedVault, Error> {
        let params = class.params();
        params.validate_for(class)?;
        Self::join_inner(path, welcome, password, params, keys, export_wire)
    }

    /// Like [`Vault::join`] with explicit parameters, which must meet some class floor.
    pub fn join_with_params(
        path: &Path,
        welcome: &Welcome,
        password: &str,
        params: KdfParams,
        keys: DeviceKeys,
        export_wire: &[u8],
    ) -> Result<UnlockedVault, Error> {
        Self::join_inner(path, welcome, password, params, keys, export_wire)
    }

    fn join_inner(
        path: &Path,
        welcome: &Welcome,
        password: &str,
        params: KdfParams,
        keys: DeviceKeys,
        export_wire: &[u8],
    ) -> Result<UnlockedVault, Error> {
        check_fresh_path(path)?;
        // A crossed sponsor's Welcome (ADR 0013 V10): a vault on a q-chain only is step 3e.
        if welcome.chain().is_some() {
            return Err(Error::ChainWelcome);
        }
        if !welcome.check_password(password) {
            return Err(Error::WrongPassword);
        }
        let e = &welcome.export;
        if u64::try_from(export_wire.len()).ok() != Some(e.len)
            || Sha256::digest(export_wire).as_slice() != e.sha256
            || export_wire.get(16..32) != Some(&e.snapshot_id[..])
        {
            return Err(Error::InvalidWelcome);
        }
        let (vault_id, epoch) = (welcome.vault_id, welcome.epoch);
        let vk = VaultKey::from_bytes(*welcome.vk.expose());
        let anchor = Anchor {
            genesis_id: welcome.genesis_id,
            genesis_dpk: welcome.genesis_dpk,
            admin_pk: welcome.admin.as_ref().map(AdminKey::public),
        };
        // The export carries its own APK; `join_sealed` rejects it unless it equals the one
        // derived from the Welcome's ASK.
        let (mut engine, fpk) = Engine::join_sealed_kit(
            vault_id,
            anchor,
            keys,
            VaultKey::from_bytes(*vk.expose()),
            epoch,
            export_wire,
            engine_ms(),
        )
        .map_err(|_| Error::InvalidWelcome)?;
        // ADR 0013 Phase 4b (review S4): the sponsor's Kit FPK travels in the export and the
        // Welcome pins its hash. Both or neither, and equal; then every Recovery seal this
        // device writes is suite 0x02 from the start.
        match (&fpk, &welcome.fpk_sha256) {
            (None, None) => {}
            (Some(f), Some(h)) if Sha256::digest(f).as_slice() == h => {
                fpk_of(Some(f)).map_err(|_| Error::InvalidWelcome)?;
            }
            _ => return Err(Error::InvalidWelcome),
        }
        if !engine.can_author() {
            return Err(Error::InvalidWelcome);
        }
        let device_id = *engine.device_id();
        // The sponsor's record for this device may state the parameters it expects (ADR 0003
        // §13); an empty or unreadable map is a record from before they were published.
        let stated = engine
            .registry()
            .get(&device_id)
            .and_then(|e| e.record.as_ref())
            .and_then(|r| kdf_params_of(&r.kdf));
        if stated.is_some_and(|p| p != params) {
            return Err(Error::KdfMismatch);
        }
        let salt_pw: [u8; 16] = random_bytes()?;
        let mkey = derive_mkey(password, &salt_pw, params)?;
        let luk = derive_luk(&mkey, &vault_id, &device_id);
        let (admin_wrap, admin_rk_wrap) = match &welcome.admin {
            Some(a) => {
                let (w, r) = admin_wraps(
                    a,
                    &mkey,
                    welcome.rpk.as_deref(),
                    fpk.as_deref(),
                    &vault_id,
                    &device_id,
                )?;
                (Some(w), r)
            }
            None => (None, None),
        };
        drop(mkey);
        let recovery_wrap = match &welcome.rpk {
            Some(rpk) => {
                let rpk = XWingPublicKey::from_bytes(rpk)?;
                Some(make_recovery_wrap(
                    &rpk,
                    fpk.as_deref(),
                    &vk,
                    epoch,
                    &vault_id,
                    &device_id,
                )?)
            }
            None => None,
        };
        let meta = Meta {
            vault_id,
            device_id,
            epoch,
            salt_pw,
            kdf_m: params.m_kib,
            kdf_t: params.t,
            kdf_p: params.p,
            wrap_pw: wrap_vk(&luk, &vk, epoch, &vault_id, &device_id)?,
            rpk: welcome.rpk.clone(),
            recovery_wrap,
            fpk,
            genesis: Some(Genesis {
                device_id: welcome.genesis_id,
                dpk: welcome.genesis_dpk,
            }),
            admin_pk: anchor.admin_pk,
            admin_wrap,
            admin_rk_wrap,
        };
        let kwk = Kwk::derive(&vk, &vault_id, epoch);
        // The sponsor holds what the export holds, and so do we now (ADR 0003 §14 step 5).
        let sponsor_id: DeviceId = export_wire[..16]
            .try_into()
            .map_err(|_| Error::InvalidWelcome)?;
        let export_vv = engine.version_vector().clone();
        engine.record_ack(sponsor_id, &export_vv);
        // A new device publishes its protocol version and capabilities at once (ADR 0013 B3).
        let _ = engine.publish_caps(engine_ms());
        engine.compact();
        let d = engine.delta();
        let olk = Olk::derive(&vk, &vault_id, epoch);
        let sealed = seal_delta(&d, &kwk, &olk, &vault_id, &device_id, epoch)?;
        let store = create_store(path, &meta, &sealed, &d)?;
        engine.mark_persisted(&d);
        Ok(UnlockedVault::new(
            store,
            meta,
            vk,
            luk,
            path.to_owned(),
            engine,
        ))
    }
}

/// A fresh Welcome and the export it pins, ready for the pairing channel.
pub struct Sponsored {
    /// The encoded [`Welcome`] (carries VK).
    pub welcome: Zeroizing<Vec<u8>>,
    /// The sealed export the joiner fetches.
    pub export: SealedExport,
}

impl core::fmt::Debug for Sponsored {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sponsored { [redacted] }")
    }
}

/// A vault on disk with no keys in memory.
#[derive(Debug, Clone)]
pub struct LockedVault {
    path: PathBuf,
}

impl LockedVault {
    /// Checks that `path` holds a readable vault and returns a locked handle to it.
    pub fn open(path: &Path) -> Result<Self, Error> {
        Store::open(path)?.meta()?;
        Ok(Self {
            path: path.to_owned(),
        })
    }

    /// Whether this vault has a Recovery Key (readable while locked: the header is not secret).
    /// `false` if the header cannot be read.
    pub fn has_recovery(&self) -> bool {
        Store::open(&self.path)
            .and_then(|s| s.meta())
            .is_ok_and(|m| m.rpk.is_some() && m.recovery_wrap.is_some())
    }

    /// The vault id, read from the plaintext header (works while locked, so the platform can
    /// find this vault's device keys before unlocking).
    pub fn vault_id(&self) -> Result<[u8; 16], Error> {
        Ok(Store::open(&self.path)?.meta()?.vault_id)
    }

    /// Derives the keys from `password` and decrypts every item. A wrong password gives
    /// [`Error::WrongPassword`]; any tampered item gives [`Error::Corrupt`]. A Milestone A vault
    /// is migrated to the sync data model here (ADR 0003 §8). If `keys` don't match the
    /// vault's registered key for this device, the vault opens read-only.
    pub fn unlock(&self, password: &str, keys: DeviceKeys) -> Result<UnlockedVault, Error> {
        let store = Store::open(&self.path)?;
        let meta = store.meta()?;
        let params = KdfParams {
            m_kib: meta.kdf_m,
            t: meta.kdf_t,
            p: meta.kdf_p,
        };
        let mkey = derive_mkey(password, &meta.salt_pw, params)?;
        let luk = derive_luk(&mkey, &meta.vault_id, &meta.device_id);
        let (vk, epoch) = unwrap_vk(&luk, &meta.wrap_pw, &meta.vault_id, &meta.device_id)?;
        if epoch != meta.epoch {
            return Err(Error::Corrupt);
        }
        let (mut v, _new_admin) =
            UnlockedVault::load(store, meta, vk, luk, Some(&mkey), self.path.clone(), keys)?;
        v.reseal_admin_rk(&mkey);
        drop(mkey);
        // Best effort: a failed save here must not fail the unlock; the next commit retries.
        let _ = v.settle();
        v.q_load_or_disable(Some(password));
        Ok(v)
    }

    /// Unlocks with this device's Local Unlock Key (ADR 0004 §1), as handed out by
    /// [`UnlockedVault::unlock_secret`]; skips Argon2. A stale or wrong LUK (for example after a
    /// password change) gives [`Error::WrongPassword`]. A Milestone A vault that still needs its
    /// admin key made (which takes the master key) gives [`Error::PasswordRequired`]: unlock
    /// with the password once.
    pub fn unlock_with_luk(&self, luk: Luk, keys: DeviceKeys) -> Result<UnlockedVault, Error> {
        let store = Store::open(&self.path)?;
        let meta = store.meta()?;
        let (vk, epoch) = unwrap_vk(&luk, &meta.wrap_pw, &meta.vault_id, &meta.device_id)?;
        if epoch != meta.epoch {
            return Err(Error::Corrupt);
        }
        let (mut v, _new_admin) =
            UnlockedVault::load(store, meta, vk, luk, None, self.path.clone(), keys)?;
        // Best effort, as in `unlock`; `reseal_admin_rk` needs the master key and is skipped.
        let _ = v.settle();
        v.q_load_or_disable(None);
        Ok(v)
    }

    /// Forgot-password path (CRYPTO §7.1): parses the Recovery Kit, opens the recovery wrap with
    /// it, and sets `new_password` for this device (fresh `salt_pw`, the stored KDF parameters).
    /// Items and VK are unchanged. A kit that parses but does not open the wrap gives
    /// [`Error::WrongRecoveryKey`]; a malformed one gives [`Error::RecoveryKey`]. Migrates a
    /// Milestone A vault like [`LockedVault::unlock`].
    pub fn recover(
        &self,
        kit_text: &str,
        new_password: &str,
        keys: DeviceKeys,
    ) -> Result<UnlockedVault, Error> {
        let rk = RecoveryKey::parse(kit_text)?;
        let store = Store::open(&self.path)?;
        let meta = store.meta()?;
        let wrap = meta.recovery_wrap.as_deref().ok_or(Error::NoRecovery)?;
        let pt = rk
            .open(
                SealedKind::RecoveryVk,
                wrap,
                &aad_rk_wrap(&meta.vault_id, &meta.device_id),
            )
            .map_err(|e| match e {
                keylet_crypto::Error::Decrypt => Error::WrongRecoveryKey,
                other => Error::Crypto(other),
            })?;
        let (vk_bytes, epoch_bytes) = pt.split_at_checked(32).ok_or(Error::Corrupt)?;
        let epoch = u32::from_be_bytes(epoch_bytes.try_into().map_err(|_| Error::Corrupt)?);
        if epoch != meta.epoch {
            return Err(Error::Corrupt);
        }
        let vk = VaultKey::from_bytes(vk_bytes.try_into().map_err(|_| Error::Corrupt)?);
        let params = KdfParams {
            m_kib: meta.kdf_m,
            t: meta.kdf_t,
            p: meta.kdf_p,
        };
        let salt_pw: [u8; 16] = random_bytes()?;
        let mkey = derive_mkey(new_password, &salt_pw, params)?;
        let luk = derive_luk(&mkey, &meta.vault_id, &meta.device_id);
        // The Kit opens the admin key too; it is re-wrapped under the new password and kept
        // in memory for the follow-up Kit rotation. Admin maintenance never fails a recovery:
        // a missing or unreadable `admin_rk_wrap` leaves the vault with no usable admin wrap.
        let mut admin_wrap = meta.admin_wrap.clone();
        let mut recovered_admin = None;
        if let (Some(apk), Some(rk_wrap)) = (meta.admin_pk, meta.admin_rk_wrap.as_deref()) {
            let opened = rk
                .open(
                    SealedKind::RecoveryAdmin,
                    rk_wrap,
                    &aad_rk_admin(&meta.vault_id, &meta.device_id),
                )
                .ok()
                .and_then(|pt| <[u8; 32]>::try_from(pt.as_slice()).ok())
                .map(AdminKey::from_bytes)
                .filter(|a| a.public() == apk);
            admin_wrap = match &opened {
                Some(a) => {
                    let awk = derive_awk(&mkey, &meta.vault_id, &meta.device_id);
                    Some(wrap_admin(&awk, a, &meta.vault_id, &meta.device_id)?)
                }
                None => None,
            };
            recovered_admin = opened;
        } else if meta.admin_pk.is_some() {
            // The old wrap is under the forgotten password's key and can't be opened again.
            admin_wrap = None;
        }
        let new_meta = Meta {
            salt_pw,
            wrap_pw: wrap_vk(&luk, &vk, epoch, &meta.vault_id, &meta.device_id)?,
            admin_wrap,
            ..meta
        };
        // Decrypt every item first: the header is only rewritten once VK is proven good.
        let (mut v, new_admin) = UnlockedVault::load(
            store,
            new_meta,
            vk,
            luk,
            Some(&mkey),
            self.path.clone(),
            keys,
        )?;
        drop(mkey);
        v.recovered_admin = recovered_admin.or(new_admin);
        // `load` may have migrated: keep the genesis it recorded.
        v.store.update_meta(&v.meta)?;
        // The recovered password is this device's newest decision: a change already in the log
        // but not applied yet must not overwrite it at the commit below (ADR 0003 §13).
        if let Some(pc) = v.engine.pending_password_change() {
            v.engine.mark_password_change(pc.key);
        }
        // ADR 0013 build note 3e-4: the chain keys come back with the Kit (and the new password
        // goes to the chain's members), not only at the next password entry.
        v.q_recover(&rk, new_password);
        // Best effort: a failed save here must not fail the unlock; the next commit retries.
        let _ = v.settle();
        let _ = v.commit();
        // The new password goes to the other devices, signed with the recovered admin key
        // (kept for the Kit offer). A failure leaves the local password set and the rest alone.
        if v.engine.can_author()
            && v.engine.admin_pk().is_some()
            && !v.engine.password_recipients().is_empty()
            && let Some(ask) = v.recovered_admin.take()
        {
            let _ = v.propagate_password(&ask, new_password);
            v.recovered_admin = Some(ask);
            let _ = v.commit();
        }
        Ok(v)
    }
}

/// A one-line view of an item for lists and search results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemSummary {
    /// Item id.
    pub id: [u8; 16],
    /// The kind of item.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// One line under the title, by kind, never a secret field: a login's username, a card's
    /// "Visa •••• 4242", an identity's name or email, an SSH key's "ED25519 · SHA256:ab12cd34…",
    /// a note's first line (or, in search results, the part of the body that matched).
    pub subtitle: String,
    /// Username (logins only; empty for every other kind).
    pub username: String,
    /// Host of the first URL, if any.
    pub primary_host: Option<String>,
    /// Whether a TOTP secret is stored.
    pub has_totp: bool,
    /// Favourite flag.
    pub favorite: bool,
    /// Last modified, Unix ms.
    pub modified_ms: i64,
    /// Whether the item is in the trash.
    pub trashed: bool,
    /// The collections the item is in, in sidebar order: only known, not trashed ones.
    pub collections: Vec<[u8; 16]>,
}

/// An engine item as the view files it.
#[allow(clippy::large_enum_variant)]
enum Tracked {
    Purged([u8; 16]),
    Collection([u8; 16], Collection),
    Item(Item),
}

struct Entry {
    item: Item,
    index: IndexEntry,
    /// The line under the title (see [`ItemSummary::subtitle`]).
    subtitle: String,
}

/// An unlocked vault: keys, decrypted items and the search index live in memory until
/// [`UnlockedVault::lock`] (or drop), which zeroizes them.
pub struct UnlockedVault {
    store: Store,
    meta: Meta,
    path: PathBuf,
    vk: VaultKey,
    kwk: Kwk,
    /// Encrypts the persisted sync state (the engine holds its own copy for the op-log).
    olk: Olk,
    /// Local unlock key, kept while unlocked so an epoch switch can re-wrap VK without a
    /// password prompt (ADR 0003 §12). Zeroizes on drop.
    luk: Luk,
    /// `meta` holds a header change (a password change) that is not on disk yet; the next
    /// commit writes it in the same transaction as the delta.
    meta_dirty: bool,
    engine: Engine,
    /// The typed view of the engine's visible items (every kind this client lists), plus the
    /// search index. Collections are in `collections`, never here.
    items: HashMap<[u8; 16], Entry>,
    /// Every visible type-64 item (trashed ones too), by id.
    collections: HashMap<[u8; 16], Collection>,
    /// Membership field id → the known collections it names (more than one only on a 63-bit
    /// collision, which a hostile member could arrange).
    collection_by_m: HashMap<u64, Vec<[u8; 16]>>,
    /// Membership field id → the purged items whose id maps to it. A membership found here is
    /// an orphan: reads ignore it and the next write of its item clears it (ADR 0011 §5.3).
    purged_by_m: HashMap<u64, Vec<[u8; 16]>>,
    /// A Recovery Key made by `begin_recovery_rotation` and not yet committed. Memory only;
    /// zeroized on drop, cancel, replace and lock.
    pending_recovery: Option<PendingRecovery>,
    /// The admin key opened with the Recovery Kit by `recover`; consumed by
    /// `begin_recovery_rotation(None)`, dropped by cancel and lock. Zeroizes on drop.
    recovered_admin: Option<AdminKey>,
    /// Throttles every master-password check on this unlocked vault. Memory only; lock drops it.
    throttle: Mutex<PasswordThrottle>,
    /// The clean cutover (ADR 0013 step 3e): this device's q state, loaded at unlock (an idle
    /// one for a vault that never saw a cutover).
    q: Option<keylet_sync::qsync::QSync>,
    /// This device's post-quantum keys, from the platform keystore.
    qdev: Option<qflow::QDevice>,
    /// The item states of the chain this device sits on, once crossed (the view's source).
    q_items: Option<std::collections::BTreeMap<keylet_crypto::ItemId, ItemState>>,
    /// The vault lives on a q-chain only (paired by a crossed sponsor): no old mailbox traffic.
    q_only: bool,
    /// The q state changed since it was last saved.
    q_dirty: bool,
    /// Invitees the last password entry removed (V9), for the screens.
    q_last_expired: Vec<DeviceId>,
    /// ADR 0013 3g (O1): invites the last password entry could not open with the current
    /// password (the app asks once for the earlier one).
    q_needs_earlier: Vec<keylet_sync::qchain::ChainId>,
    /// A Recovery Kit unlock that reopened a chain's ASKq: its new password still goes to the
    /// chain's members once the q keys are attached (build note 3e-4).
    q_recovered: bool,
    /// The stored cutover state didn't open at unlock: the cutover is off on this device (the
    /// vault itself still opens; the state is never silently replaced).
    q_unreadable: bool,
}

/// Wrong-password back-off: the first 4 failures are free; from the 5th on, the next check must
/// wait `min(2^(failures-5) s, 300 s)`.
#[derive(Debug, Default)]
struct PasswordThrottle {
    failures: u32,
    not_before: Option<Instant>,
}

/// A Recovery Key rotation between begin and commit: the new key and the admin key that will be
/// sealed to it (`None` only for a vault without an admin key). Zeroizes on drop.
struct PendingRecovery {
    rk: RecoveryKey,
    admin: Option<AdminKey>,
}

impl core::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UnlockedVault { [redacted] }")
    }
}

fn sort_key(e: &Entry) -> (&str, [u8; 16]) {
    (e.index.title_lc(), e.item.id)
}

fn is_live(e: &Entry) -> bool {
    e.item.data.trashed_ms().is_none()
}

/// The line under an item's title (ADR 0011 §6): never a secret field.
fn subtitle_of(data: &ItemData) -> String {
    fn clip(s: &str, n: usize) -> String {
        let mut out: String = s.chars().take(n).collect();
        if s.chars().count() > n {
            out.push('…');
        }
        out
    }
    match data {
        ItemData::Login(l) => l.username.clone(),
        ItemData::Note(n) => clip(
            n.common
                .notes
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or(""),
            80,
        ),
        ItemData::Card(c) => {
            let brand = c.effective_brand();
            let four = c.last_four();
            match (brand.is_empty(), four.is_empty()) {
                (false, false) => format!("{brand} •••• {four}"),
                (true, false) => format!("•••• {four}"),
                (false, true) => brand,
                (true, true) => c.holder.clone(),
            }
        }
        ItemData::Identity(i) => {
            let name = i.name.display();
            if !name.is_empty() {
                name
            } else if !i.email.is_empty() {
                i.email.clone()
            } else {
                i.company.clone()
            }
        }
        ItemData::SshKey(k) => k.info().map_or_else(String::new, |info| {
            let fp = info
                .fingerprint
                .strip_prefix("SHA256:")
                .unwrap_or(&info.fingerprint);
            let short: String = fp.chars().take(8).collect();
            format!("{} · SHA256:{short}…", info.kind.label())
        }),
    }
}

/// Opens one item row to its unpadded plaintext payload (AEAD, epoch and padding checked).
fn open_row(
    kwk: &Kwk,
    vault_id: &VaultId,
    epoch: u32,
    row: &ItemRow,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if row.epoch != epoch {
        return Err(Error::Corrupt);
    }
    let ik_bytes = open(
        Kind::ItemKey,
        kwk,
        epoch,
        &row.ik,
        &aad::item_key(vault_id, &row.item_id),
    )
    .map_err(|_| Error::Corrupt)?;
    let ik = ItemKey::from_bytes((**ik_bytes).try_into().map_err(|_| Error::Corrupt)?);
    let padded = open(
        Kind::ItemPayload,
        &ik,
        epoch,
        &row.payload,
        &aad::item(vault_id, &row.item_id),
    )
    .map_err(|_| Error::Corrupt)?;
    let plain = padding::unpad(&padded, PAYLOAD_FLOOR).map_err(|_| Error::Corrupt)?;
    Ok(Zeroizing::new(plain.to_vec()))
}

/// Everything of a [`Delta`] that needs keys, sealed before the transaction opens (crypto
/// errors can't pass through `Store::transaction`).
struct SealedDelta {
    rows: Vec<ItemRow>,
    sync_state: Vec<u8>,
}

/// Seals one item state as a row under `kwk` with a fresh item key.
fn seal_row(
    state: &ItemState,
    kwk: &Kwk,
    vault_id: &VaultId,
    epoch: u32,
) -> Result<ItemRow, Error> {
    let item_id = *state.item_id();
    let ik = ItemKey::generate()?;
    let padded = Zeroizing::new(padding::pad(&state.encode(), PAYLOAD_FLOOR));
    Ok(ItemRow {
        item_id,
        epoch,
        hlc: 0,
        ik: seal(
            Kind::ItemKey,
            kwk,
            epoch,
            ik.expose(),
            &aad::item_key(vault_id, &item_id),
        )?,
        payload: seal(
            Kind::ItemPayload,
            &ik,
            epoch,
            &padded,
            &aad::item(vault_id, &item_id),
        )?,
    })
}

/// Seals the persisted sync state under `olk`.
fn seal_sync_state(
    d: &Delta,
    olk: &Olk,
    vault_id: &VaultId,
    device_id: &DeviceId,
    epoch: u32,
) -> Result<Vec<u8>, Error> {
    let state = Zeroizing::new(d.state.encode());
    let padded_state = Zeroizing::new(padding::pad(&state, PAYLOAD_FLOOR));
    Ok(seal(
        Kind::Snapshot,
        olk,
        epoch,
        &padded_state,
        &aad::snapshot(vault_id, device_id, &SYNC_STATE_SNAPSHOT_ID),
    )?)
}

fn seal_delta(
    d: &Delta,
    kwk: &Kwk,
    olk: &Olk,
    vault_id: &VaultId,
    device_id: &DeviceId,
    epoch: u32,
) -> Result<SealedDelta, Error> {
    let mut rows = Vec::with_capacity(d.base_changed.len());
    for state in &d.base_changed {
        rows.push(seal_row(state, kwk, vault_id, epoch)?);
    }
    let sync_state = seal_sync_state(d, olk, vault_id, device_id, epoch)?;
    Ok(SealedDelta { rows, sync_state })
}

/// Writes a sealed delta in one transaction (with the genesis, when migrating).
fn write_delta(
    store: &mut Store,
    sealed: &SealedDelta,
    d: &Delta,
    genesis: Option<&Genesis>,
    meta: Option<&Meta>,
) -> Result<(), Error> {
    store.transaction(|s| {
        if let Some(g) = genesis {
            s.set_genesis(g)?;
        }
        if let Some(m) = meta {
            s.update_meta(m)?;
        }
        write_delta_rows(s, sealed, d)
    })?;
    Ok(())
}

/// The writes of a sealed delta, for a caller that already holds the transaction.
fn write_delta_rows(s: &Store, sealed: &SealedDelta, d: &Delta) -> Result<(), keylet_store::Error> {
    for row in &sealed.rows {
        s.put_item(row)?;
    }
    for (dev, seq, record) in &d.log_added {
        s.insert_log_op(dev, *seq, record)?;
    }
    for (dev, seq) in &d.log_removed {
        s.delete_log_op(dev, *seq)?;
    }
    if let Some(p) = &d.pending {
        let rows: Vec<(&[u8; 16], u64, &[u8])> = p
            .iter()
            .map(|(dv, sq, r)| (dv, *sq, r.as_slice()))
            .collect();
        s.replace_pending(&rows)?;
    }
    s.set_sync_state(&sealed.sync_state)?;
    Ok(())
}

impl UnlockedVault {
    fn new(
        store: Store,
        meta: Meta,
        vk: VaultKey,
        luk: Luk,
        path: PathBuf,
        engine: Engine,
    ) -> Self {
        let kwk = Kwk::derive(&vk, &meta.vault_id, meta.epoch);
        let olk = Olk::derive(&vk, &meta.vault_id, meta.epoch);
        let mut v = Self {
            store,
            meta,
            path,
            vk,
            kwk,
            olk,
            luk,
            meta_dirty: false,
            engine,
            items: HashMap::new(),
            collections: HashMap::new(),
            collection_by_m: HashMap::new(),
            purged_by_m: HashMap::new(),
            pending_recovery: None,
            recovered_admin: None,
            throttle: Mutex::new(PasswordThrottle::default()),
            q: None,
            qdev: None,
            q_items: None,
            q_only: false,
            q_dirty: false,
            q_last_expired: Vec::new(),
            q_needs_earlier: Vec::new(),
            q_recovered: false,
            q_unreadable: false,
        };
        v.q = Some(keylet_sync::qsync::QSync::new(
            v.meta.vault_id,
            v.meta.device_id,
        ));
        v.rebuild_view();
        v
    }

    /// Loads an existing vault: migrates a Milestone A one (no genesis yet) or restores the
    /// engine from what was persisted. A vault without an admin key gets one here when it is
    /// being migrated or its registry knows no device but this one; the key and its wraps are
    /// written in the same transaction as the migration. Returns the new admin key, if one was
    /// made (the caller drops it or keeps it for a follow-up). `mkey` is only borrowed; without it
    /// (a LUK unlock) a load that must make an admin key gives [`Error::PasswordRequired`].
    #[allow(clippy::too_many_arguments)]
    fn load(
        mut store: Store,
        mut meta: Meta,
        vk: VaultKey,
        luk: Luk,
        mkey: Option<&MKey>,
        path: PathBuf,
        keys: DeviceKeys,
    ) -> Result<(Self, Option<AdminKey>), Error> {
        let (vault_id, epoch) = (meta.vault_id, meta.epoch);
        let kwk = Kwk::derive(&vk, &vault_id, epoch);
        let mut new_admin = None;
        let engine = match meta.genesis.clone() {
            None => {
                let dpk = keys.dpk();
                if meta.admin_pk.is_none() {
                    let mkey = mkey.ok_or(Error::PasswordRequired)?;
                    let admin = AdminKey::generate()?;
                    let (w, r) = admin_wraps(
                        &admin,
                        mkey,
                        meta.rpk.as_deref(),
                        meta.fpk.as_deref(),
                        &vault_id,
                        &meta.device_id,
                    )?;
                    meta.admin_pk = Some(admin.public());
                    meta.admin_wrap = Some(w);
                    meta.admin_rk_wrap = r;
                    new_admin = Some(admin);
                }
                let engine = Self::migrate(&mut store, &meta, &kwk, &vk, keys)?;
                meta.genesis = Some(Genesis {
                    device_id: meta.device_id,
                    dpk,
                });
                engine
            }
            Some(g) => {
                let mut engine = Self::restore_engine(&store, &meta, &g, &kwk, &vk, keys)?;
                let only_self = engine
                    .registry()
                    .known()
                    .all(|(id, _)| *id == meta.device_id);
                if meta.admin_pk.is_none() && only_self {
                    let mkey = mkey.ok_or(Error::PasswordRequired)?;
                    let admin = AdminKey::generate()?;
                    let (w, r) = admin_wraps(
                        &admin,
                        mkey,
                        meta.rpk.as_deref(),
                        meta.fpk.as_deref(),
                        &vault_id,
                        &meta.device_id,
                    )?;
                    let mut updated = meta.clone();
                    updated.admin_pk = Some(admin.public());
                    updated.admin_wrap = Some(w);
                    updated.admin_rk_wrap = r;
                    store.update_meta(&updated)?;
                    engine.set_admin_pk(admin.public())?;
                    meta = updated;
                    new_admin = Some(admin);
                }
                engine
            }
        };
        Ok((Self::new(store, meta, vk, luk, path, engine), new_admin))
    }

    /// This device's Local Unlock Key (ADR 0004 §1), for the platform to wrap under a
    /// biometric-bound key. Hand it back through [`LockedVault::unlock_with_luk`]. It stops
    /// opening the vault when the password changes.
    pub fn unlock_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.luk.as_bytes())
    }

    /// Best effort, after a password unlock: a vault whose Recovery Kit predates the admin key
    /// gets its `admin_rk_wrap` now (sealing needs only RPK). Never fails the unlock.
    fn reseal_admin_rk(&mut self, mkey: &MKey) {
        let m = &self.meta;
        if m.admin_pk.is_none() || m.admin_rk_wrap.is_some() {
            return;
        }
        let Some(rpk) = m.rpk.as_deref() else {
            return;
        };
        let Ok(admin) = open_admin(m, mkey) else {
            return;
        };
        let Ok(rpk) = XWingPublicKey::from_bytes(rpk) else {
            return;
        };
        let Ok(wrap) =
            make_admin_rk_wrap(&rpk, m.fpk.as_deref(), &admin, &m.vault_id, &m.device_id)
        else {
            return;
        };
        let mut meta = m.clone();
        meta.admin_rk_wrap = Some(wrap);
        if self.store.update_meta(&meta).is_ok() {
            self.meta = meta;
        }
    }

    /// ADR 0003 §8: turns every flat item into one `item_put`, compacts, and rewrites the
    /// store in one transaction. Writes nothing on failure.
    fn migrate(
        store: &mut Store,
        meta: &Meta,
        kwk: &Kwk,
        vk: &VaultKey,
        keys: DeviceKeys,
    ) -> Result<Engine, Error> {
        let (vault_id, epoch) = (meta.vault_id, meta.epoch);
        let mut rows = store.all_items()?;
        rows.sort_by_key(|r| r.item_id);
        let mut logins = Vec::with_capacity(rows.len());
        for row in &rows {
            let plain = open_row(kwk, &vault_id, epoch, row)?;
            let ItemData::Login(l) = model::decode_flat(&plain)? else {
                return Err(Error::Corrupt);
            };
            logins.push((row.item_id, l));
        }
        let now = engine_ms();
        let dpk = keys.dpk();
        let mut engine = Engine::create_vault_with_id(
            vault_id,
            meta.device_id,
            keys,
            VaultKey::from_bytes(*vk.expose()),
            epoch,
            meta.admin_pk,
            kdf_value(&KdfParams {
                m_kib: meta.kdf_m,
                t: meta.kdf_t,
                p: meta.kdf_p,
            }),
            now,
        )?;
        for (id, l) in &logins {
            engine.put(*id, fields::from_flat(l), now)?;
        }
        engine.compact();
        let d = engine.delta();
        let state_olk = Olk::derive(vk, &vault_id, epoch);
        let sealed = seal_delta(&d, kwk, &state_olk, &vault_id, &meta.device_id, epoch)?;
        let genesis = Genesis {
            device_id: meta.device_id,
            dpk,
        };
        write_delta(store, &sealed, &d, Some(&genesis), Some(meta))?;
        engine.mark_persisted(&d);
        Ok(engine)
    }

    fn restore_engine(
        store: &Store,
        meta: &Meta,
        genesis: &Genesis,
        kwk: &Kwk,
        vk: &VaultKey,
        keys: DeviceKeys,
    ) -> Result<Engine, Error> {
        let (vault_id, epoch) = (meta.vault_id, meta.epoch);
        let mut base = Vec::new();
        for row in store.all_items()? {
            let plain = open_row(kwk, &vault_id, epoch, &row)?;
            let state = ItemState::decode(&plain).map_err(|_| Error::Corrupt)?;
            if *state.item_id() != row.item_id {
                return Err(Error::Corrupt);
            }
            base.push(state);
        }
        let (mut log, mut pending) = (Vec::new(), Vec::new());
        for row in store.ops()? {
            let (device_id, seq, _) =
                keylet_sync::op::split_record(&row.record).map_err(|_| Error::Corrupt)?;
            if device_id != row.device_id || seq != row.seq {
                return Err(Error::Corrupt);
            }
            if row.pending {
                pending.push(row.record);
            } else {
                log.push(row.record);
            }
        }
        let blob = store.sync_state()?.ok_or(Error::Corrupt)?;
        let state_olk = Olk::derive(vk, &vault_id, epoch);
        let plain = open(
            Kind::Snapshot,
            &state_olk,
            epoch,
            &blob,
            &aad::snapshot(&vault_id, &meta.device_id, &SYNC_STATE_SNAPSHOT_ID),
        )
        .map_err(|_| Error::Corrupt)?;
        let state = SyncState::decode(
            padding::unpad(&plain, PAYLOAD_FLOOR).map_err(|_| Error::Corrupt)?,
            &vault_id,
        )
        .map_err(|_| Error::Corrupt)?;
        Engine::restore(
            Restore {
                vault_id,
                epoch,
                device_id: meta.device_id,
                anchor: Anchor {
                    genesis_id: genesis.device_id,
                    genesis_dpk: genesis.dpk,
                    admin_pk: meta.admin_pk,
                },
                base,
                log,
                pending,
                state,
            },
            keys,
            VaultKey::from_bytes(*vk.expose()),
            engine_ms(),
        )
        .map_err(|_| Error::Corrupt)
    }

    fn insert_mem(&mut self, item: Item) {
        let index = IndexEntry::for_item(&item.data);
        let subtitle = subtitle_of(&item.data);
        self.items.insert(
            item.id,
            Entry {
                item,
                index,
                subtitle,
            },
        );
    }

    /// How the view files one engine item.
    fn classify(st: &ItemState) -> Option<Tracked> {
        let id = *st.item_id();
        if st.is_purged() {
            Some(Tracked::Purged(id))
        } else if let Some(c) = fields::collection_of(st) {
            Some(Tracked::Collection(id, c))
        } else {
            fields::item_of(st).map(|data| Tracked::Item(Item { id, data }))
        }
    }

    /// Files a classified item into the view: a typed item, a collection, or (purged) the
    /// orphan index.
    fn track(&mut self, t: Tracked) {
        match t {
            Tracked::Purged(id) => self
                .purged_by_m
                .entry(fields::membership_field(&id))
                .or_default()
                .push(id),
            Tracked::Collection(id, c) => {
                self.collection_by_m
                    .entry(fields::membership_field(&id))
                    .or_default()
                    .push(id);
                self.collections.insert(id, c);
            }
            Tracked::Item(item) => self.insert_mem(item),
        }
    }

    fn rebuild_view(&mut self) {
        self.items.clear();
        self.collections.clear();
        self.collection_by_m.clear();
        self.purged_by_m.clear();
        let all: Vec<Tracked> = match &self.q_items {
            Some(m) => m.values().filter_map(Self::classify).collect(),
            None => self.engine.items().filter_map(Self::classify).collect(),
        };
        for t in all {
            self.track(t);
        }
    }

    /// Brings one view entry in line with the engine.
    fn refresh(&mut self, id: &[u8; 16]) {
        let m = fields::membership_field(id);
        self.items.remove(id);
        self.collections.remove(id);
        for map in [&mut self.collection_by_m, &mut self.purged_by_m] {
            if let Some(v) = map.get_mut(&m) {
                v.retain(|x| x != id);
                if v.is_empty() {
                    map.remove(&m);
                }
            }
        }
        if let Some(t) = self.item_state(id).and_then(Self::classify) {
            self.track(t);
        }
    }

    /// The key the header (and so every stored row) is at.
    fn header_key(&self) -> keylet_sync::KeyId {
        (
            self.meta.epoch,
            vk_commit(&self.vk, &self.meta.vault_id, self.meta.epoch),
        )
    }

    /// Runs after unlock or recover: saves, which runs key maintenance (when this device can
    /// author) and switches epoch if the engine writes with a different key than the header.
    fn settle(&mut self) -> Result<(), Error> {
        if self.engine.can_author()
            || self.engine.write_key() != self.header_key()
            || self.meta_dirty
            || self.engine.pending_password_change().is_some()
        {
            self.commit()?;
        }
        Ok(())
    }

    /// Runs key maintenance (when this device can author), compacts, then writes everything
    /// the engine changed since the last save in one transaction; an epoch switch when the
    /// write key changed. A failed write leaves the delta unsaved (and memory at the old
    /// epoch); the next commit carries it.
    fn commit(&mut self) -> Result<(), Error> {
        // ADR 0013 build note 3e-4: a password change on this device's q-chain.
        self.q_apply_password_change();
        let mut saved = self.commit_rows();
        if saved.is_ok() && self.q_dirty {
            saved = self.commit_q();
        }
        // Rows were rewritten or records dropped under a purge: shrink the WAL so the old page
        // images go too (ADR 0010 C). Not done after a failed write; the engine keeps the flag.
        if saved.is_ok() {
            self.checkpoint_if_due();
        }
        saved
    }

    /// Folds the WAL into the file and truncates it if a checkpoint is owed (ADR 0010 C):
    /// rewritten or deleted rows, or replaced Recovery seals (Phase 4 security review S1), so
    /// their old page images don't stay at rest. Busy or failed: keep owing it; the next
    /// commit retries.
    pub(crate) fn checkpoint_if_due(&mut self) {
        if self.engine.take_checkpoint_due()
            && !matches!(self.store.checkpoint_truncate(), Ok(true))
        {
            self.engine.set_checkpoint_due();
        }
    }

    /// Saves the vault's own q state (no engine changes: see [`Self::save_cutover`]).
    fn commit_q(&mut self) -> Result<(), Error> {
        let Some(q) = self.q.take() else {
            return Ok(());
        };
        let r = if q.is_idle() {
            Ok(())
        } else {
            self.store_cutover_state(&q)
        };
        self.q = Some(q);
        if r.is_ok() {
            self.q_dirty = false;
        }
        r
    }

    fn commit_rows(&mut self) -> Result<(), Error> {
        self.apply_password_change();
        if self.engine.can_author() {
            // Never blocks saving: a failed maintenance is retried at the next commit.
            let _ = self.engine.maintain_keys(engine_ms());
            // Publishes this build's protocol version and capabilities once, after an upgrade
            // or a capability change (ADR 0013 §4.7 rule 3); a no-op otherwise.
            let _ = self.engine.publish_caps(engine_ms());
        }
        self.engine.compact();
        let d = self.engine.delta();
        if self.engine.write_key() != self.header_key() {
            return self.switch_epoch(&d);
        }
        let sealed = seal_delta(
            &d,
            &self.kwk,
            &self.olk,
            &self.meta.vault_id,
            &self.meta.device_id,
            self.meta.epoch,
        )?;
        let meta = self.meta_dirty.then_some(&self.meta);
        write_delta(&mut self.store, &sealed, &d, None, meta)?;
        self.meta_dirty = false;
        self.engine.mark_persisted(&d);
        Ok(())
    }

    /// Applies the password change the engine reports (ADR 0003 §13): sets the header in memory
    /// and marks it dirty, so the commit writes it with the marker. A delivery that doesn't
    /// open, doesn't parse or states other parameters changes nothing but the marker.
    fn apply_password_change(&mut self) {
        let Some(pc) = self.engine.pending_password_change() else {
            return;
        };
        if !self.engine.honours_old_control() {
            // ADR 0013 V4 (build note 3e-4): once crossed, an old-chain password change (whose
            // signature a quantum forger could make) is ignored; the chain's own comes as a q
            // password_change.
            self.engine.mark_password_change(pc.key);
            return;
        }
        let m = &self.meta;
        let own = KdfParams {
            m_kib: m.kdf_m,
            t: m.kdf_t,
            p: m.kdf_p,
        };
        let applied = pc
            .payload
            .as_deref()
            .and_then(|p| parse_pw_payload(p))
            .filter(|p| p.params == own)
            .and_then(|p| {
                let wrap_pw = wrap_vk(&p.luk, &self.vk, m.epoch, &m.vault_id, &m.device_id).ok()?;
                Some((p, wrap_pw))
            });
        if let Some((p, wrap_pw)) = applied {
            self.meta.salt_pw = p.salt;
            self.meta.admin_wrap = Some(p.admin_wrap);
            self.meta.wrap_pw = wrap_pw;
            self.luk = p.luk;
            self.meta_dirty = true;
        }
        self.engine.mark_password_change(pc.key);
    }

    /// Authors a `password_change` op delivering `new` to every other active device that states
    /// usable KDF parameters (ADR 0003 §13). Changes nothing locally on failure.
    fn propagate_password(
        &mut self,
        ask: &AdminKey,
        new: &str,
    ) -> Result<PasswordChangeReport, Error> {
        let vault_id = self.meta.vault_id;
        let mut payloads = Vec::new();
        let mut report = PasswordChangeReport::default();
        for (id, kdf) in self.engine.password_recipients() {
            let Some(params) = kdf_params_of(&kdf).filter(|p| p.validate().is_ok()) else {
                report.skipped.push(id);
                continue;
            };
            let salt: [u8; 16] = random_bytes()?;
            let mkey = derive_mkey(new, &salt, params)?;
            let luk_b = derive_luk(&mkey, &vault_id, &id);
            let awk_b = derive_awk(&mkey, &vault_id, &id);
            drop(mkey);
            let admin_wrap_b = wrap_admin(&awk_b, ask, &vault_id, &id)?;
            payloads.push((id, pw_payload(&salt, &params, &luk_b, &admin_wrap_b)));
            report.delivered.push(id);
        }
        self.engine.change_password(payloads, ask, engine_ms())?;
        report.sent = true;
        Ok(report)
    }

    /// Re-seals the whole vault under the engine's write key in one transaction (ADR 0003 §12).
    /// Memory changes only after the transaction commits.
    fn switch_epoch(&mut self, d: &Delta) -> Result<(), Error> {
        let (vault_id, device_id) = (self.meta.vault_id, self.meta.device_id);
        let new_epoch = self.engine.epoch();
        let new_vk = VaultKey::from_bytes(*self.engine.write_vk().expose());
        let new_kwk = Kwk::derive(&new_vk, &vault_id, new_epoch);
        let new_olk = Olk::derive(&new_vk, &vault_id, new_epoch);
        let mut rows = Vec::new();
        let mut keep: HashSet<[u8; 16]> = HashSet::new();
        for state in self.engine.base_items() {
            keep.insert(*state.item_id());
            rows.push(seal_row(state, &new_kwk, &vault_id, new_epoch)?);
        }
        let stale: Vec<[u8; 16]> = self
            .store
            .all_items()?
            .into_iter()
            .map(|r| r.item_id)
            .filter(|id| !keep.contains(id))
            .collect();
        let sealed = SealedDelta {
            rows,
            sync_state: seal_sync_state(d, &new_olk, &vault_id, &device_id, new_epoch)?,
        };
        let mut meta = self.meta.clone();
        meta.epoch = new_epoch;
        meta.wrap_pw = wrap_vk(&self.luk, &new_vk, new_epoch, &vault_id, &device_id)?;
        if let Some(rpk) = &self.meta.rpk {
            let rpk = XWingPublicKey::from_bytes(rpk)?;
            meta.recovery_wrap = Some(make_recovery_wrap(
                &rpk,
                self.meta.fpk.as_deref(),
                &new_vk,
                new_epoch,
                &vault_id,
                &device_id,
            )?);
        }
        self.store.transaction(|s| {
            for id in &stale {
                s.delete_item(id)?;
            }
            write_delta_rows(s, &sealed, d)?;
            s.update_meta(&meta)
        })?;
        self.vk = new_vk;
        self.kwk = new_kwk;
        self.olk = new_olk;
        self.meta = meta;
        self.meta_dirty = false;
        self.engine.mark_persisted(d);
        Ok(())
    }

    /// Checks the master password against this device's stored salt, parameters and `wrap_pw`.
    /// Returns the derived `MKey` on success. Authors and writes nothing.
    fn check_password(&self, password: &str) -> Result<MKey, Error> {
        let mut t = self.throttle.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(nb) = t.not_before {
            let now = Instant::now();
            if nb > now {
                let ms = (nb - now).as_millis().min(u128::from(u64::MAX)) as u64;
                return Err(Error::TooManyAttempts {
                    retry_after_ms: ms.max(1),
                });
            }
        }
        let m = &self.meta;
        let params = KdfParams {
            m_kib: m.kdf_m,
            t: m.kdf_t,
            p: m.kdf_p,
        };
        let mkey = derive_mkey(password, &m.salt_pw, params)?;
        let luk = derive_luk(&mkey, &m.vault_id, &m.device_id);
        match unwrap_vk(&luk, &m.wrap_pw, &m.vault_id, &m.device_id) {
            Ok(_) => {
                t.failures = 0;
                t.not_before = None;
                Ok(mkey)
            }
            Err(e) => {
                t.failures = t.failures.saturating_add(1);
                if t.failures >= 5 {
                    let secs = 1u64 << (t.failures - 5).min(8);
                    t.not_before = Some(Instant::now() + Duration::from_secs(secs.min(300)));
                }
                Err(e.into())
            }
        }
    }

    fn require_edit(&self) -> Result<(), Error> {
        if self.q_routed() {
            return if self.q_can_edit() {
                Ok(())
            } else {
                Err(Error::ReadOnly)
            };
        }
        if self.engine.can_author() {
            Ok(())
        } else {
            Err(Error::ReadOnly)
        }
    }

    /// Adds `joiner` to the vault and builds the Welcome and export for it (ADR 0003 §11). The
    /// master password is checked first; the added device is committed before anything is
    /// returned.
    ///
    /// After a clean cutover (ADR 0013 V10) this old-chain pairing is refused: a device that has
    /// crossed pairs only onto its chain ([`Error::ChainSponsorRequired`], see
    /// [`UnlockedVault::sponsor_on_chain`]), and one that holds an invite but hasn't joined
    /// doesn't pair at all ([`Error::UpgradePending`]). A vault that never saw a cutover pairs
    /// exactly as before.
    pub fn sponsor(&mut self, password: &str, joiner: DeviceRecord) -> Result<Sponsored, Error> {
        self.require_edit()?;
        if let Some(q) = self.load_cutover()? {
            match q.sponsor_mode() {
                keylet_sync::qsync::SponsorMode::Old => {}
                keylet_sync::qsync::SponsorMode::Refuse => return Err(Error::UpgradePending),
                keylet_sync::qsync::SponsorMode::Chain(_) => {
                    return Err(Error::ChainSponsorRequired);
                }
            }
        }
        let mut joiner = joiner;
        let joiner_id = joiner.device_id;
        let mkey = self.check_password(password)?;
        // ASK lives only in this call: it signs the add and travels in the Welcome.
        let admin = open_admin(&self.meta, &mkey)?;
        // The request carries the joiner's metadata in plaintext (or nothing). The op log only
        // ever gets empty or sponsor-sealed meta (ADR 0003 §11).
        joiner.meta = match DeviceMeta::decode(&joiner.meta) {
            Some(m) => seal_meta(
                &m,
                self.engine.write_vk(),
                self.engine.epoch(),
                &self.meta.vault_id,
                &joiner_id,
            )?,
            None => Vec::new(),
        };
        self.engine.add_device(joiner, &admin, engine_ms())?;
        // The commit also runs key maintenance (which grants the joiner every key) and may
        // switch epoch, so the Welcome below reads the CURRENT key and epoch.
        self.commit()?;
        // ADR 0013 Phase 4b (review S4): the Kit's FPK rides in the export (the Welcome pins its
        // hash), so the joiner seals its Recovery seals with suite 0x02 from the start. Only
        // with RPK: an FPK without the Kit it belongs to is never sent.
        let kit_fpk = self.meta.fpk.clone().filter(|_| self.meta.rpk.is_some());
        let export = self.engine.seal_export_kit(kit_fpk.as_deref())?;
        // The joiner starts from exactly this state, so it holds the export's version vector
        // (ADR 0003 §14 step 5): the mailbox needn't wait for it to say so.
        let export_vv = self.engine.version_vector().clone();
        self.engine.record_ack(joiner_id, &export_vv);
        self.commit()?;
        let m = &self.meta;
        let params = KdfParams {
            m_kib: m.kdf_m,
            t: m.kdf_t,
            p: m.kdf_p,
        };
        let (genesis_id, genesis_dpk) = self.engine.genesis();
        let welcome = Welcome::new(
            m.vault_id,
            m.epoch,
            VaultKey::from_bytes(*self.vk.expose()),
            genesis_id,
            genesis_dpk,
            m.rpk.clone(),
            kit_fpk.as_deref().map(|f| Sha256::digest(f).into()),
            PwVerify {
                salt_pw: m.salt_pw,
                params,
                tag: pw_verify_tag(&mkey, &m.vault_id),
            },
            ExportRef {
                snapshot_id: export.snapshot_id,
                len: export.wire.len() as u64,
                sha256: export.sha256,
            },
            Some(admin),
        );
        Ok(Sponsored {
            welcome: welcome.encode(),
            export,
        })
    }

    /// Removes `device` (`lost` marks it as lost rather than retired) and rotates the vault key
    /// so the removed device can't read anything written afterwards (ADR 0003 §12). The master
    /// password is re-checked first. The remove and the rotation are saved in one commit.
    /// Removing this device itself gives [`Error::SelfRemoval`].
    pub fn remove_device(
        &mut self,
        password: &str,
        device: DeviceId,
        lost: bool,
    ) -> Result<(), Error> {
        self.require_edit()?;
        if self.q_routed() {
            return self.q_remove_device(password, device, lost);
        }
        let mkey = self.check_password(password)?;
        let admin = open_admin(&self.meta, &mkey)?;
        drop(mkey);
        let removed = self
            .engine
            .remove_device(device, lost, &admin, engine_ms())
            .map_err(|e| match e {
                keylet_sync::Error::SelfRemoval => Error::SelfRemoval,
                other => other.into(),
            });
        drop(admin);
        removed?;
        let rotated = self.engine.rotate(engine_ms());
        // Save what was authored even if the rotation failed.
        let saved = self.commit();
        rotated?;
        saved
    }

    /// Rotates the vault key on demand: every item is re-sealed under a new key held by the active devices. The master
    /// password is re-checked first.
    pub fn rotate_vault_key(&mut self, password: &str) -> Result<(), Error> {
        self.require_edit()?;
        self.check_password(password)?;
        self.engine.rotate(engine_ms())?;
        self.commit()
    }

    /// Every device the registry knows: this device first, then active devices, then removed
    /// and lost ones; within a group by name (unnamed last), then id. Metadata that fails to
    /// open is `None`; it never fails the list.
    pub fn devices(&self) -> Vec<DeviceSummary> {
        let reg = self.engine.registry();
        let me = *self.engine.device_id();
        let vv = self.engine.version_vector();
        let mut out: Vec<DeviceSummary> = reg
            .known()
            .map(|(id, entry)| {
                let flags = self.engine.flagged_devices().get(id);
                let status = if reg.lost(id) {
                    DeviceStatus::Lost
                } else if reg.is_removed(id) {
                    DeviceStatus::Removed
                } else {
                    DeviceStatus::Active
                };
                DeviceSummary {
                    id: *id,
                    this_device: *id == me,
                    status,
                    trusted: reg.is_trusted(id),
                    meta: entry.record.as_ref().and_then(|r| {
                        open_meta(&r.meta, self.engine.key_ring(), &self.meta.vault_id, id)
                    }),
                    clock_drift: flags.is_some_and(|f| f.clock_drift),
                    equivocation: flags.is_some_and(|f| f.equivocation),
                    up_to_date: *id == me
                        || self.engine.ack_of(id).is_some_and(|a| a.dominates(vv)),
                    wipe: self.engine.wipe_status(id),
                    receives_lock_all: *id == me || self.engine.understands_control(id),
                    protocol: self.engine.device_caps().get(id).map(|c| c.protocol),
                }
            })
            .collect();
        let group = |d: &DeviceSummary| {
            if d.this_device {
                0
            } else if d.status == DeviceStatus::Active {
                1
            } else {
                2
            }
        };
        out.sort_by(|a, b| {
            let name = |d: &DeviceSummary| d.meta.as_ref().map(|m| m.name.clone());
            let (na, nb) = (name(a), name(b));
            group(a)
                .cmp(&group(b))
                // `None` (unnamed) sorts last within the group.
                .then_with(|| match (&na, &nb) {
                    (Some(x), Some(y)) => x.cmp(y),
                    (Some(_), None) => core::cmp::Ordering::Less,
                    (None, Some(_)) => core::cmp::Ordering::Greater,
                    (None, None) => core::cmp::Ordering::Equal,
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// What this device has verified (and will forward).
    pub fn version_vector(&self) -> &VersionVector {
        self.engine.version_vector()
    }

    /// Verified records the peer lacks.
    pub fn records_missing_from(&self, peer: &VersionVector) -> Vec<Vec<u8>> {
        self.engine.records_missing_from(peer)
    }

    /// Takes in records from a peer, saves the result and refreshes the item view. Works on a
    /// read-only vault too: nothing is authored.
    pub fn receive(&mut self, records: &[Vec<u8>]) -> Result<ReceiveReport, Error> {
        let report = self.engine.receive(records, engine_ms());
        let r = self.commit();
        self.rebuild_view();
        r.map(|()| report)
    }

    /// One mailbox per key in the ring, with this device's read cursor (ADR 0003 §14).
    pub fn mailbox_reads(&self) -> Vec<MailboxRef> {
        let mut r = if self.q_only {
            Vec::new()
        } else {
            self.engine.mailbox_reads()
        };
        if let Some(q) = &self.q {
            r.extend(q.reads());
        }
        r
    }

    /// Takes in mailbox downloads, saves the result and refreshes the item view. Returns the
    /// report and, per mailbox, the highest segment id to ack. Works on a read-only vault too.
    pub fn mailbox_receive(
        &mut self,
        downloads: Vec<Download>,
    ) -> Result<(ReceiveReport, Vec<(KeyId, u64)>), Error> {
        let now = engine_ms();
        let qkeys: HashSet<KeyId> = self
            .q
            .as_ref()
            .map(|q| q.reads().iter().map(|r| r.key).collect())
            .unwrap_or_default();
        let (qd, od): (Vec<Download>, Vec<Download>) =
            downloads.into_iter().partition(|d| qkeys.contains(&d.key));
        let mut acks: Vec<(KeyId, u64)> = Vec::new();
        let mut report = ReceiveReport::default();
        if !self.q_only {
            if let Some(q) = self.q.as_mut() {
                acks.extend(q.receive_old(&self.engine, &od));
            }
            let (rep, a) = self.engine.mailbox_receive(od, now);
            report = rep;
            acks.extend(a);
        }
        if let Some(q) = self.q.as_mut() {
            let got = q.receive_q(&qd, now);
            acks.extend(got.tops);
            if got.lock_from.is_some() {
                report.lock_from = got.lock_from;
            }
            report.wiped.extend(got.wiped);
            q.apply_archive(&mut self.engine, now);
            self.q_dirty = true;
        }
        // One ack per mailbox: the highest id any half opened there.
        let mut top: std::collections::BTreeMap<KeyId, u64> = std::collections::BTreeMap::new();
        for (k, t) in acks {
            let e = top.entry(k).or_insert(0);
            *e = (*e).max(t);
        }
        let r = self.commit();
        self.q_refresh_items();
        self.rebuild_view();
        r.map(|()| (report, top.into_iter().collect()))
    }

    /// The server accepted our ack up to `upto`. Persisted by the next commit.
    pub fn mailbox_acked(&mut self, key: KeyId, upto: u64) {
        if let Some(q) = self.q.as_mut()
            && q.reads().iter().any(|r| r.key == key)
        {
            q.acked(key, upto);
            self.q_dirty = true;
        } else {
            self.engine.mailbox_acked(key, upto);
        }
    }

    /// Binds the mailbox state to the server whose normalized URL hashes to `server`; a different
    /// (or unknown) server resets every cursor, held segment and upload in flight.
    pub fn mailbox_bind_server(&mut self, server: [u8; 32]) {
        if self.engine.mailbox_server() != Some(server)
            && let Some(q) = self.q.as_mut()
        {
            // ADR 0013 3c: the q-mailboxes' counterpart of a server change.
            q.reset_delivery();
            self.q_dirty = true;
        }
        self.engine.mailbox_bind_server(server);
    }

    /// Plans this round's uploads. Empty when this device can't author.
    pub fn mailbox_plan(&mut self) -> Result<Vec<PlannedUpload>, Error> {
        let mut out = if self.q_only {
            Vec::new()
        } else {
            match self.engine.mailbox_plan() {
                Err(keylet_sync::Error::KeyMismatch | keylet_sync::Error::NotActive) => Vec::new(),
                r => r?,
            }
        };
        out.extend(self.q_plan()?);
        Ok(out)
    }

    /// The server stored planned upload `ticket` as segment `id`. Persisted by the next commit.
    pub fn mailbox_uploaded(&mut self, ticket: u64, id: u64) {
        if ticket & qflow::Q_TICKET != 0 {
            if let Some(q) = self.q.as_mut() {
                q.uploaded(ticket & !qflow::Q_TICKET, id);
                self.q_dirty = true;
            }
        } else {
            self.engine.mailbox_uploaded(ticket, id);
        }
    }

    /// Saves the mailbox cursors and held segments (and anything else unsaved).
    pub fn mailbox_commit(&mut self) -> Result<(), Error> {
        self.commit()
    }

    /// Records that `device` holds `vv` and saves it (which may compact).
    pub fn record_ack(&mut self, device: DeviceId, vv: &VersionVector) -> Result<(), Error> {
        self.engine.record_ack(device, vv);
        let r = self.commit();
        self.rebuild_view();
        r
    }

    /// Whether this device can make changes. `false` when its device keys don't match the key
    /// registered for it: items can still be read.
    pub fn can_edit(&self) -> bool {
        if self.q_routed() {
            return self.q_can_edit();
        }
        self.engine.can_author()
    }

    /// The vault id.
    pub fn vault_id(&self) -> [u8; 16] {
        self.meta.vault_id
    }

    /// The sync engine, read-only.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Adds a login, stamping `created_ms` and `modified_ms` with the current time.
    pub fn add(&mut self, login: Login) -> Result<[u8; 16], Error> {
        self.add_item(ItemData::Login(login))
    }

    /// Adds an item of any kind, stamping `created_ms` and `modified_ms` with the current time.
    /// The kind is written once, with the item, and no call changes it afterwards (ADR 0011 §3).
    /// A card number loses spaces and dashes, an SSH key's public part is derived or checked
    /// against its private key, and every API limit (§6) is enforced.
    ///
    /// # Errors
    /// [`Error::InvalidItem`] for a refused value, [`Error::ReadOnly`], and the usual write errors.
    pub fn add_item(&mut self, mut data: ItemData) -> Result<[u8; 16], Error> {
        self.require_edit()?;
        data.normalize_and_check()?;
        let id: [u8; 16] = random_bytes()?;
        let now = now_ms();
        data.set_times(now, now, data.trashed_ms());
        self.put_item(id, fields::writes_for_new_item(&data), engine_ms())?;
        let r = self.commit();
        self.refresh(&id);
        r.map(|()| id)
    }

    /// Writes `writes` to one item, with the orphan sweep (ADR 0011 §5.3): memberships of
    /// known-purged collections are cleared in the same op, so there is no extra op.
    fn write_item(&mut self, id: &[u8; 16], mut writes: Vec<(u64, Value)>) -> Result<(), Error> {
        let sweep = self.orphan_clears(id, &writes);
        writes.extend(sweep);
        self.put_item(*id, writes, engine_ms())?;
        let r = self.commit();
        self.refresh(id);
        r
    }

    /// Writes the difference between the current view and `new`; nothing if there is none.
    fn apply(&mut self, id: &[u8; 16], old: &ItemData, mut new: ItemData) -> Result<(), Error> {
        new.set_times(old.created_ms(), old.modified_ms(), new.trashed_ms());
        let mut writes = fields::diff_item(old, &new);
        if writes.is_empty() {
            return Ok(());
        }
        writes.push((field::MODIFIED, Value::Int(i128::from(now_ms()))));
        self.write_item(id, writes)
    }

    /// Replaces a login's content: only the fields that differ are written. Keeps
    /// `created_ms` and sets `modified_ms` to now; a call that changes nothing writes nothing.
    pub fn update(&mut self, id: &[u8; 16], login: Login) -> Result<(), Error> {
        self.update_item(id, ItemData::Login(login))
    }

    /// Replaces an item's content like [`UnlockedVault::update`]. `data` must be of the item's
    /// own kind ([`Error::WrongKind`] otherwise: the kind never changes). An edit that leaves an
    /// already over-limit item (written by a peer that ignored the API) no worse is allowed, so
    /// such an item can still be favourited or trashed.
    ///
    /// # Errors
    /// [`Error::NotFound`], [`Error::WrongKind`], [`Error::InvalidItem`], [`Error::ReadOnly`].
    pub fn update_item(&mut self, id: &[u8; 16], mut data: ItemData) -> Result<(), Error> {
        self.require_edit()?;
        let old = self.get(id)?.data.clone();
        if old.kind() != data.kind() {
            return Err(Error::WrongKind);
        }
        if let Err(e) = data.normalize_and_check()
            && old.clone().normalize_and_check().is_ok()
        {
            return Err(e);
        }
        self.apply(id, &old, data)
    }

    fn edit(&mut self, id: &[u8; 16], f: impl FnOnce(&mut ItemData)) -> Result<(), Error> {
        self.require_edit()?;
        let old = self.get(id)?.data.clone();
        let mut new = old.clone();
        f(&mut new);
        self.apply(id, &old, new)
    }

    /// Moves an item to the trash. Its collection memberships are kept.
    pub fn trash(&mut self, id: &[u8; 16]) -> Result<(), Error> {
        self.edit(id, |d| d.set_trashed(Some(now_ms())))
    }

    /// Restores an item from the trash.
    pub fn restore(&mut self, id: &[u8; 16]) -> Result<(), Error> {
        self.edit(id, |d| d.set_trashed(None))
    }

    /// Permanently deletes an item (a purge on every device); its memberships go with it. Needs
    /// the master password (ADR 0010 R2): a thief with an unlocked device could otherwise trash
    /// and purge an item and destroy its current value and history together. A wrong password
    /// counts toward the same back-off as unlocking.
    pub fn delete_forever(&mut self, id: &[u8; 16], password: &str) -> Result<(), Error> {
        self.delete_forever_many(std::slice::from_ref(id), password)
    }

    /// [`delete_forever`](Self::delete_forever) for several items under one password check and
    /// one save ("Empty Trash"). Nothing is deleted if the password is wrong or an item is
    /// missing.
    pub fn delete_forever_many(&mut self, ids: &[[u8; 16]], password: &str) -> Result<(), Error> {
        self.require_edit()?;
        drop(self.check_password(password)?);
        if ids.iter().any(|id| !self.items.contains_key(id)) {
            return Err(Error::NotFound);
        }
        let now = engine_ms();
        for id in ids {
            self.purge_item(*id, now)?;
        }
        let r = self.commit();
        for id in ids {
            self.refresh(id);
        }
        r
    }

    /// Returns the decrypted item.
    pub fn get(&self, id: &[u8; 16]) -> Result<&Item, Error> {
        self.items.get(id).map(|e| &e.item).ok_or(Error::NotFound)
    }

    /// The summary of one item.
    fn summary_of(&self, e: &Entry) -> ItemSummary {
        let d = &e.item.data;
        ItemSummary {
            id: e.item.id,
            kind: d.kind(),
            title: d.title().to_owned(),
            subtitle: e.subtitle.clone(),
            username: match d {
                ItemData::Login(l) => l.username.clone(),
                _ => String::new(),
            },
            primary_host: e.index.primary_host().map(str::to_owned),
            has_totp: matches!(d, ItemData::Login(l) if l.totp.as_deref().is_some_and(|t| !t.trim().is_empty())),
            favorite: d.favorite(),
            modified_ms: d.modified_ms(),
            trashed: d.trashed_ms().is_some(),
            collections: self.collections_of(&e.item.id),
        }
    }

    /// All items (trashed ones flagged), sorted by title.
    pub fn list(&self) -> Vec<ItemSummary> {
        let mut v: Vec<&Entry> = self.items.values().collect();
        v.sort_by_key(|e| sort_key(e));
        v.into_iter().map(|e| self.summary_of(e)).collect()
    }

    /// Non-trashed items matching `query`, best first: exact host, title prefix, word prefix,
    /// substring; ties by favourite then title. An empty query lists every non-trashed item.
    /// Every kind is searched by its title and its non-secret display fields (an identity's
    /// name, email and company, a card's holder and brand, an SSH key's comment) and a secure
    /// note's body; never a secret field. A note found by its body shows a short excerpt of the
    /// match as its subtitle. The index lives in memory only.
    pub fn search(&self, query: &str) -> Vec<ItemSummary> {
        let q = query.trim().to_lowercase();
        let q_host = host_of(&q);
        let mut hits: Vec<(u8, &Entry)> = self
            .items
            .values()
            .filter(|e| is_live(e))
            .filter_map(|e| {
                let s = if q.is_empty() {
                    1
                } else {
                    e.index.score(&q, q_host.as_deref())
                };
                (s > 0).then_some((s, e))
            })
            .collect();
        hits.sort_by(|a, b| {
            let fav = |e: &Entry| e.item.data.favorite();
            b.0.cmp(&a.0)
                .then(fav(b.1).cmp(&fav(a.1)))
                .then_with(|| sort_key(a.1).cmp(&sort_key(b.1)))
        });
        hits.into_iter()
            .map(|(score, e)| {
                let mut s = self.summary_of(e);
                if score == 1
                    && !q.is_empty()
                    && let ItemData::Note(n) = &e.item.data
                    && !e.index.matches_outside_body(&q)
                    && let Some(x) = crate::index::excerpt(&n.common.notes, &q)
                {
                    s.subtitle = x;
                }
                s
            })
            .collect()
    }

    /// Logins for the menu bar's site section (ADR 0006 §8), in one pass: every live login that
    /// matches `host` (any [`crate::index::host_match`] tier) or whose title or a URL host contains
    /// `label` (lowercase; empty means host matches only). Each comes with its URLs and whether it
    /// holds a passkey, so the caller never has to read whole records (passwords included) to rank.
    pub fn site_candidates(
        &self,
        host: &str,
        label: &str,
    ) -> Vec<(ItemSummary, Vec<String>, bool)> {
        let h = host_of(host);
        let label = label.trim().to_lowercase();
        self.items
            .values()
            .filter(|e| is_live(e))
            .filter(|e| matches!(e.item.data, ItemData::Login(_)))
            .filter(|e| {
                h.as_deref().is_some_and(|h| e.index.host_score(h) > 0)
                    || (!label.is_empty()
                        && (e.index.title_lc().contains(&label)
                            || e.index.hosts.iter().any(|x| x.contains(&label))))
            })
            .filter_map(|e| {
                let ItemData::Login(l) = &e.item.data else {
                    return None;
                };
                Some((self.summary_of(e), l.urls.clone(), l.passkey.is_some()))
            })
            .collect()
    }

    /// Non-trashed logins whose URLs match `host`: exact host first, then the same host ignoring
    /// a leading `www.`, then the same registrable domain.
    pub fn matches_for_host(&self, host: &str) -> Vec<ItemSummary> {
        let Some(h) = host_of(host) else {
            return Vec::new();
        };
        let mut hits: Vec<(u8, &Entry)> = self
            .items
            .values()
            .filter(|e| is_live(e))
            .filter_map(|e| {
                let s = e.index.host_score(&h);
                (s > 0).then_some((s, e))
            })
            .collect();
        hits.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| sort_key(a.1).cmp(&sort_key(b.1)))
        });
        hits.into_iter().map(|(_, e)| self.summary_of(e)).collect()
    }

    /// Changes the master password (CRYPTO §5.3, ADR 0003 §13): checks `old`, picks a fresh salt
    /// and rewraps VK and the admin key; VK and item keys are unchanged. A device that can
    /// author and holds the admin key also sends the new password to every other active device
    /// in one op; the report says who got it and who was skipped. Any other device changes
    /// only its own header. The header is written with the op in one commit.
    ///
    /// ADR 0013 3g (O1): a device that hasn't joined an upgrade under way refuses with
    /// [`Error::UpgradeUnfinished`] before anything is checked or written.
    pub fn change_password(&mut self, old: &str, new: &str) -> Result<PasswordChangeReport, Error> {
        if self.q_upgrade_under_way() {
            return Err(Error::UpgradeUnfinished);
        }
        let old_mkey = self.check_password(old)?;
        let m = &self.meta;
        let params = KdfParams {
            m_kib: m.kdf_m,
            t: m.kdf_t,
            p: m.kdf_p,
        };
        // The old MKey opens the admin wrap; the new one re-wraps it, in the same write.
        let ask = if m.admin_wrap.is_some() {
            Some(open_admin(m, &old_mkey)?)
        } else {
            None
        };
        drop(old_mkey);
        let salt_pw: [u8; 16] = random_bytes()?;
        let mkey = derive_mkey(new, &salt_pw, params)?;
        let luk = derive_luk(&mkey, &m.vault_id, &m.device_id);
        let mut meta = m.clone();
        meta.salt_pw = salt_pw;
        meta.wrap_pw = wrap_vk(&luk, &self.vk, m.epoch, &m.vault_id, &m.device_id)?;
        if let Some(a) = &ask {
            let awk = derive_awk(&mkey, &m.vault_id, &m.device_id);
            meta.admin_wrap = Some(wrap_admin(&awk, a, &m.vault_id, &m.device_id)?);
        }
        drop(mkey);
        // If the op can't be authored, nothing local has changed yet.
        let mut report = match &ask {
            Some(a) if self.engine.can_author() && self.engine.admin_pk().is_some() => {
                self.propagate_password(a, new)?
            }
            _ => PasswordChangeReport::default(),
        };
        // ADR 0013 build note 3e-4: once crossed, the change also goes to the chain's members
        // (a q password_change under ASKq) and to its pending invitees (re-issued invites); the
        // chains' local key wraps follow the password.
        self.q_propagate_password(old, new, ask.as_ref(), &mut report)?;
        self.q_rewrap(old, new)?;
        self.meta = meta;
        self.luk = luk;
        self.meta_dirty = true;
        self.commit()?;
        Ok(report)
    }

    /// Whether a Recovery Key exists. Vaults created before schema v2 have none; the app should
    /// offer [`UnlockedVault::begin_recovery_rotation`] to make one.
    pub fn has_recovery(&self) -> bool {
        self.meta.rpk.is_some() && self.meta.recovery_wrap.is_some()
    }

    /// Phase one of a Recovery Key rotation: makes `RK2`, keeps it in memory only and returns its
    /// kit text (shown once). Writes nothing, so the current kit keeps working. Calling it again
    /// replaces the pending key. Also how a vault without recovery gets its first one.
    ///
    /// The new kit must also hold the admin key, so this needs it: `Some(password)` checks the
    /// password (wrong: [`Error::WrongPassword`]) and opens the admin key; `None` uses the one
    /// [`LockedVault::recover`] just opened (taken here), and is allowed without it only for a
    /// vault that has no admin key. Otherwise [`Error::PasswordRequired`]. The admin key stays in
    /// memory with the pending kit until commit, cancel or lock.
    pub fn begin_recovery_rotation(
        &mut self,
        password: Option<&str>,
    ) -> Result<Zeroizing<String>, Error> {
        let rk = RecoveryKey::generate()?;
        let admin = match password {
            Some(pw) => {
                let mkey = self.check_password(pw)?;
                let admin = if self.meta.admin_pk.is_some() {
                    Some(open_admin(&self.meta, &mkey)?)
                } else {
                    None
                };
                self.recovered_admin = None;
                admin
            }
            None if self.meta.admin_pk.is_none() => None,
            None => Some(self.recovered_admin.take().ok_or(Error::PasswordRequired)?),
        };
        let text = rk.kit_text();
        self.pending_recovery = Some(PendingRecovery { rk, admin });
        Ok(text)
    }

    /// Phase two: seals VK (and the admin key) to the pending `RPK2` and replaces `rpk`,
    /// `recovery_wrap` and `admin_rk_wrap` in one statement (atomic in SQLite). Only now does the
    /// old kit stop working. Errors with [`Error::NoPendingRecovery`] if nothing is pending.
    pub fn commit_recovery_rotation(&mut self) -> Result<(), Error> {
        let pending = self
            .pending_recovery
            .as_ref()
            .ok_or(Error::NoPendingRecovery)?;
        let rpk = pending.rk.public_key();
        // ADR 0013 Phase 4: a new Kit has FPK; its seals are suite 0x02.
        let fpk = pending.rk.frodo_public_key().as_bytes().to_vec();
        let m = &self.meta;
        let mut meta = m.clone();
        meta.recovery_wrap = Some(make_recovery_wrap(
            &rpk,
            Some(&fpk),
            &self.vk,
            m.epoch,
            &m.vault_id,
            &m.device_id,
        )?);
        meta.admin_rk_wrap = match &pending.admin {
            Some(a) => Some(make_admin_rk_wrap(
                &rpk,
                Some(&fpk),
                a,
                &m.vault_id,
                &m.device_id,
            )?),
            None => None,
        };
        meta.rpk = Some(rpk.as_bytes().to_vec());
        meta.fpk = Some(fpk);
        self.store.update_meta(&meta)?;
        self.meta = meta;
        self.pending_recovery = None;
        // The replaced seals open with the old Kit: their page images go now (review S1).
        self.engine.set_checkpoint_due();
        self.checkpoint_if_due();
        Ok(())
    }

    /// Drops the pending Recovery Key and its admin key, and any admin key `recover` kept. The
    /// current kit is untouched.
    pub fn cancel_recovery_rotation(&mut self) {
        self.pending_recovery = None;
        self.recovered_admin = None;
    }

    /// Whether the master password is right, checked against this device's stored parameters and
    /// `wrap_pw`. Changes nothing; costs one Argon2 run by design.
    pub fn verify_password(&self, password: &str) -> Result<bool, Error> {
        match self.check_password(password) {
            Ok(_) => Ok(true),
            Err(Error::WrongPassword) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Locks the vault: closes the database and zeroizes VK, derived keys, every decrypted item
    /// and the search index.
    pub fn lock(self) -> LockedVault {
        let path = self.path.clone();
        drop(self);
        LockedVault { path }
    }

    /// Path of the database (set by [`LockedVault::unlock`] and [`Vault::create`]).
    pub fn path(&self) -> &Path {
        &self.path
    }
}

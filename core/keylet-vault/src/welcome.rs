//! The Welcome: what a sponsor sends a joiner over the pairing channel (ADR 0003 §11).
//!
//! Version 2 (ADR 0013 V10, step 3d) is the Welcome of a sponsor that has crossed to a q-chain:
//! key 3 is VKq at epoch 0, key 10 holds the chain id and ASKq, key 9 (the old ASK) is absent,
//! and the export it pins is the q-chain export. A build from before step 3d rejects it as an
//! unknown version; this build rejects any version above 2 with [`Error::WelcomeNewer`].

use crate::Error;
use keylet_cbor::Value;
use keylet_crypto::{
    AdminKey, AdminKeyQ, DeviceId, KdfClass, KdfParams, VaultId, VaultKey, XWING_PK_LEN,
    XWingPublicKey, derive_mkey, pw_verify_matches,
};
use keylet_sync::qchain::{ChainId, QKeys};
use keylet_sync::qsync::QSync;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const VERSION: i128 = 1;
/// The Welcome of a crossed sponsor (ADR 0013 V10).
const VERSION_Q: i128 = 2;

/// What a version 2 Welcome adds (key 10): the q-chain the joiner lands on and its admin key.
pub struct QWelcome {
    /// The chain (`SHA-256` of its genesis body, which the export carries).
    pub chain_id: ChainId,
    /// ASKq. Zeroizes on drop.
    pub(crate) ask: AdminKeyQ,
}

/// The largest export a Welcome may pin (256 MiB). The joiner checks `len` against this before
/// fetching, so a transport can trust it to size a download without reading the export first.
pub const MAX_EXPORT_LEN: u64 = 256 * 1024 * 1024;

/// What lets the joiner check the master password before the bulk transfer.
#[derive(Clone, PartialEq, Eq)]
pub struct PwVerify {
    /// The sponsor's Argon2id salt.
    pub salt_pw: [u8; 16],
    /// The sponsor's Argon2id parameters.
    pub params: KdfParams,
    /// `HMAC(HKDF(MKey, "pw-verify"), vault_id)`.
    pub tag: [u8; 32],
}

/// Pins the export the joiner will fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRef {
    /// The export's snapshot id (never all zero).
    pub snapshot_id: [u8; 16],
    /// Length of the export wire form in bytes.
    pub len: u64,
    /// SHA-256 of the export wire form.
    pub sha256: [u8; 32],
}

/// The Welcome. Carries the vault key: zeroized on drop, never shown by `Debug`.
pub struct Welcome {
    /// Vault id.
    pub vault_id: VaultId,
    /// Key epoch.
    pub epoch: u32,
    pub(crate) vk: VaultKey,
    /// Genesis device id.
    pub genesis_id: DeviceId,
    /// Genesis device signing key.
    pub genesis_dpk: [u8; 32],
    /// The Recovery public key, if the vault has one.
    pub rpk: Option<Vec<u8>>,
    /// `SHA-256(FPK)` of that Kit when it has FPK (key 11, ADR 0013 Phase 4b, review S4). FPK
    /// itself (15 632 B) travels in the export, which keeps the Welcome small for BLE and the
    /// 8 KiB pre-auth frame; the joiner checks the export's FPK against this and seals its
    /// Recovery seals with suite 0x02 from the start. Never present without `rpk`.
    pub fpk_sha256: Option<[u8; 32]>,
    /// Password check data.
    pub pw_verify: PwVerify,
    /// The export reference.
    pub export: ExportRef,
    /// The admin signing key `ASK` (key 9), absent if the vault has no admin key. The joiner
    /// derives the vault's `APK` from it. Zeroizes on drop.
    pub(crate) admin: Option<AdminKey>,
    /// Version 2 only: the q-chain and ASKq (key 10).
    pub(crate) q: Option<QWelcome>,
}

impl core::fmt::Debug for Welcome {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Welcome")
            .field("vault_id", &self.vault_id)
            .field("epoch", &self.epoch)
            .field("export", &self.export)
            .finish_non_exhaustive()
    }
}

fn int(n: u64) -> Value {
    Value::Int(i128::from(n))
}

fn kv(k: u64, v: Value) -> (Value, Value) {
    (int(k), v)
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

impl Welcome {
    /// Creates a Welcome (the sponsor side).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        vault_id: VaultId,
        epoch: u32,
        vk: VaultKey,
        genesis_id: DeviceId,
        genesis_dpk: [u8; 32],
        rpk: Option<Vec<u8>>,
        fpk_sha256: Option<[u8; 32]>,
        pw_verify: PwVerify,
        export: ExportRef,
        admin: Option<AdminKey>,
    ) -> Self {
        Self {
            vault_id,
            epoch,
            vk,
            genesis_id,
            genesis_dpk,
            rpk,
            fpk_sha256,
            pw_verify,
            export,
            admin,
            q: None,
        }
    }

    /// A version 2 Welcome (ADR 0013 V10): onto q-chain `q.chain_id`, with `vkq` at epoch 0.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_q(
        vault_id: VaultId,
        vkq: VaultKey,
        genesis_id: DeviceId,
        genesis_dpk: [u8; 32],
        rpk: Option<Vec<u8>>,
        fpk_sha256: Option<[u8; 32]>,
        pw_verify: PwVerify,
        export: ExportRef,
        q: QWelcome,
    ) -> Self {
        Self {
            vault_id,
            epoch: 0,
            vk: vkq,
            genesis_id,
            genesis_dpk,
            rpk,
            fpk_sha256,
            pw_verify,
            export,
            admin: None,
            q: Some(q),
        }
    }

    /// The q-chain a version 2 Welcome pairs onto (`None` for the old chain's Welcome).
    pub fn chain(&self) -> Option<&ChainId> {
        self.q.as_ref().map(|q| &q.chain_id)
    }

    /// The joiner's side of a version 2 Welcome (ADR 0013 V10): checks the master password and
    /// the pinned export, then starts the joiner's cutover state on the sponsor's chain
    /// ([`QSync::join_sponsored`]: the genesis is the chain, ASKq gives its APKq, every record
    /// verifies, a counting `device_add` makes `me` a member under `my_keys`). Making a vault
    /// that lives on a q-chain only is step 3e; [`crate::Vault::join`] refuses such a Welcome.
    pub fn join_chain(
        &self,
        password: &str,
        me: DeviceId,
        my_keys: &QKeys,
        export: &[u8],
        now_ms: u64,
    ) -> Result<QSync, Error> {
        let q = self.q.as_ref().ok_or(Error::InvalidWelcome)?;
        if !self.check_password(password) {
            return Err(Error::WrongPassword);
        }
        let e = &self.export;
        if u64::try_from(export.len()).ok() != Some(e.len)
            || Sha256::digest(export).as_slice() != e.sha256
        {
            return Err(Error::InvalidWelcome);
        }
        let qs = QSync::join_sponsored(
            self.vault_id,
            me,
            &q.chain_id,
            VaultKey::from_bytes(*self.vk.expose()),
            AdminKeyQ::from_bytes(q.ask.expose(), &self.vault_id),
            my_keys,
            export,
            now_ms,
        )
        .map_err(|_| Error::InvalidWelcome)?;
        // ADR 0013 Phase 4b: the Kit the Welcome names (RPK, SHA-256 of FPK) must be the one that
        // counts in the admin-signed chain records the export carries.
        let kit_rpk = qs.kit().map(|(_, rpk)| rpk);
        let kit_fpk = qs.kit_fpk().map(|f| <[u8; 32]>::from(Sha256::digest(f)));
        if kit_rpk != self.rpk || kit_fpk != self.fpk_sha256 {
            return Err(Error::InvalidWelcome);
        }
        Ok(qs)
    }

    /// Whether the Welcome carries the admin signing key (key 9).
    pub fn has_admin_key(&self) -> bool {
        self.admin.is_some()
    }

    /// Deterministic CBOR (ADR 0003 §11).
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let version = if self.q.is_some() { 2 } else { 1 };
        let mut entries = vec![
            kv(0, int(version)),
            kv(1, bytes(&self.vault_id)),
            kv(2, int(u64::from(self.epoch))),
            kv(3, bytes(self.vk.expose())),
            kv(4, bytes(&self.genesis_id)),
            kv(5, bytes(&self.genesis_dpk)),
        ];
        if let Some(rpk) = &self.rpk {
            entries.push(kv(6, bytes(rpk)));
        }
        let p = &self.pw_verify;
        entries.push(kv(
            7,
            Value::Map(vec![
                kv(0, bytes(&p.salt_pw)),
                kv(1, int(u64::from(p.params.m_kib))),
                kv(2, int(u64::from(p.params.t))),
                kv(3, int(u64::from(p.params.p))),
                kv(4, bytes(&p.tag)),
            ]),
        ));
        let e = &self.export;
        entries.push(kv(
            8,
            Value::Map(vec![
                kv(0, bytes(&e.snapshot_id)),
                kv(1, int(e.len)),
                kv(2, bytes(&e.sha256)),
            ]),
        ));
        if let Some(a) = &self.admin {
            entries.push(kv(9, bytes(a.expose())));
        }
        if let Some(q) = &self.q {
            entries.push(kv(
                10,
                Value::Map(vec![
                    kv(0, bytes(&q.chain_id)),
                    kv(1, bytes(q.ask.expose())),
                ]),
            ));
        }
        if let Some(h) = &self.fpk_sha256 {
            entries.push(kv(11, bytes(h)));
        }
        let mut v = Value::Map(entries);
        let out = Zeroizing::new(keylet_cbor::encode(&v));
        v.zeroize();
        out
    }

    /// Strict decode: canonical CBOR, every required key with its exact size, nothing unknown
    /// inside the nested maps. Key 9 is the admin signing key, key 10 the q-chain (version 2), key 11 `SHA-256(FPK)` (ADR 0013
    /// Phase 4b, 32 bytes, only with key 6). Other integer top-level keys ≥ 10 are reserved for
    /// later additions and ignored; any other unknown top-level key is rejected.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut v = keylet_cbor::decode(buf).map_err(|_| Error::InvalidWelcome)?;
        let r = Self::from_value(&v);
        v.zeroize();
        r
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let Value::Map(top) = v else {
            return Err(Error::InvalidWelcome);
        };
        for (k, _) in top {
            match k {
                Value::Int(i) if *i >= 0 => {}
                _ => return Err(Error::InvalidWelcome),
            }
        }
        let get = |k: u64| lookup(top, k);
        let version = match get(0) {
            Some(Value::Int(v @ (VERSION | VERSION_Q))) => *v,
            // A newer sponsor's Welcome: say so (ADR 0013 V10's clear message).
            Some(Value::Int(v)) if *v > VERSION_Q => return Err(Error::WelcomeNewer),
            _ => return Err(Error::InvalidWelcome),
        };
        let vault_id = fixed::<16>(get(1))?;
        let epoch = u32::try_from(uint(get(2))?).map_err(|_| Error::InvalidWelcome)?;
        let vk = Zeroizing::new(fixed::<32>(get(3))?);
        let genesis_id = fixed::<16>(get(4))?;
        let genesis_dpk = fixed::<32>(get(5))?;
        let rpk = match get(6) {
            None => None,
            Some(Value::Bytes(b)) if b.len() == XWING_PK_LEN => {
                XWingPublicKey::from_bytes(b).map_err(|_| Error::InvalidWelcome)?;
                Some(b.clone())
            }
            Some(_) => return Err(Error::InvalidWelcome),
        };

        let Some(Value::Map(pv)) = get(7) else {
            return Err(Error::InvalidWelcome);
        };
        exact_keys(pv, 5)?;
        let params = KdfParams {
            m_kib: u32::try_from(uint(lookup(pv, 1))?).map_err(|_| Error::InvalidWelcome)?,
            t: u32::try_from(uint(lookup(pv, 2))?).map_err(|_| Error::InvalidWelcome)?,
            p: u32::try_from(uint(lookup(pv, 3))?).map_err(|_| Error::InvalidWelcome)?,
        };
        params.validate().map_err(|_| Error::InvalidWelcome)?;
        // The joiner runs Argon2 with these parameters before it knows the password is right,
        // so the sponsor (or whoever forged the Welcome) must not be able to pick an arbitrary
        // memory cost: nothing above the Desktop class (256 MiB) is accepted.
        if params.m_kib > KdfClass::Desktop.params().m_kib {
            return Err(Error::InvalidWelcome);
        }
        let pw_verify = PwVerify {
            salt_pw: fixed::<16>(lookup(pv, 0))?,
            params,
            tag: fixed::<32>(lookup(pv, 4))?,
        };

        let Some(Value::Map(ev)) = get(8) else {
            return Err(Error::InvalidWelcome);
        };
        exact_keys(ev, 3)?;
        let export = ExportRef {
            snapshot_id: fixed::<16>(lookup(ev, 0))?,
            len: uint(lookup(ev, 1))?,
            sha256: fixed::<32>(lookup(ev, 2))?,
        };
        if export.snapshot_id == [0; 16] || export.len == 0 || export.len > MAX_EXPORT_LEN {
            return Err(Error::InvalidWelcome);
        }
        let admin = match get(9) {
            None => None,
            // A version 2 Welcome never carries the old chain's admin key.
            Some(_) if version == VERSION_Q => return Err(Error::InvalidWelcome),
            Some(Value::Bytes(b)) if b.len() == 32 => {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(b);
                Some(AdminKey::from_bytes(*seed))
            }
            Some(_) => return Err(Error::InvalidWelcome),
        };
        let q = match (version, get(10)) {
            (VERSION_Q, Some(Value::Map(qm))) => {
                exact_keys(qm, 2)?;
                let chain_id = fixed::<32>(lookup(qm, 0))?;
                let ask = Zeroizing::new(fixed::<32>(lookup(qm, 1))?);
                Some(QWelcome {
                    chain_id,
                    ask: AdminKeyQ::from_bytes(&ask, &vault_id),
                })
            }
            (VERSION_Q, _) => return Err(Error::InvalidWelcome),
            // Version 1: keys >= 10 are reserved and ignored, as before.
            _ => None,
        };
        if q.is_some() && epoch != 0 {
            return Err(Error::InvalidWelcome);
        }
        let fpk_sha256 = match get(11) {
            None => None,
            Some(v) if rpk.is_some() => Some(fixed::<32>(Some(v))?),
            Some(_) => return Err(Error::InvalidWelcome),
        };
        Ok(Self {
            vault_id,
            epoch,
            vk: VaultKey::from_bytes(*vk),
            genesis_id,
            genesis_dpk,
            rpk,
            fpk_sha256,
            pw_verify,
            export,
            admin,
            q,
        })
    }

    /// Whether `password` is the sponsor's master password (one Argon2 run with the sponsor's
    /// parameters).
    pub fn check_password(&self, password: &str) -> bool {
        let p = &self.pw_verify;
        derive_mkey(password, &p.salt_pw, p.params)
            .is_ok_and(|mk| pw_verify_matches(&mk, &self.vault_id, &p.tag))
    }
}

fn lookup(map: &[(Value, Value)], key: u64) -> Option<&Value> {
    map.iter()
        .find(|(k, _)| *k == Value::Int(i128::from(key)))
        .map(|(_, v)| v)
}

/// A nested map must hold exactly the keys `0..n`.
fn exact_keys(map: &[(Value, Value)], n: usize) -> Result<(), Error> {
    if map.len() != n {
        return Err(Error::InvalidWelcome);
    }
    for (i, (k, _)) in map.iter().enumerate() {
        if *k != Value::Int(i as i128) {
            return Err(Error::InvalidWelcome);
        }
    }
    Ok(())
}

fn uint(v: Option<&Value>) -> Result<u64, Error> {
    match v {
        Some(Value::Int(i)) => u64::try_from(*i).map_err(|_| Error::InvalidWelcome),
        _ => Err(Error::InvalidWelcome),
    }
}

fn fixed<const N: usize>(v: Option<&Value>) -> Result<[u8; N], Error> {
    match v {
        Some(Value::Bytes(b)) => b.as_slice().try_into().map_err(|_| Error::InvalidWelcome),
        _ => Err(Error::InvalidWelcome),
    }
}

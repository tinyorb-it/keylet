//! Clean-cutover invites (ADR 0013 CU1, review fixes V1 and V8; build tests B-T1 to B-T3).
//!
//! An invite gives one invitee the new chain's admin key ASKq and vault key VKq under the master
//! password. It is the second named exception to CRYPTO rule 1 (password-derived material leaves
//! the device), next to the pairing verifier:
//!
//! ```text
//! ctx      = "keylet/v1/q-invite" ‖ chain_id[32] ‖ invitee device_id[16] ‖ DKPK[1216]
//! MKey_q   = Argon2id(NFKC(password), salt_q = rand(16), params_q)   (params_q ≤ 256 MiB)
//! IWK      = HKDF(MKey_q, salt = vault_id, info = "keylet/v1/q-iwk" ‖ chain_id ‖ device_id, 32)
//! inner    = Envelope(0x0C, IWK, epoch 0, ASKq[32] ‖ VKq[32], ctx_aad = ctx)
//! invite   = Sealed(0x18, to DKPK, salt_q ‖ u32 m_kib ‖ u32 t ‖ u32 p ‖ inner, ctx_aad = ctx)
//! ```
//!
//! So both layers bind chain, device and key: a different password fails the inner AEAD, a
//! different chain, device or DKPK fails both. The Argon2 parameters are checked against the
//! 256 MiB cap **before** any Argon2 runs (a thief with the password could otherwise make a
//! joiner allocate gigabytes). After opening, the caller checks ASKq against the genesis APKq
//! and the genesis signatures (`keylet-sync::qchain`), then re-wraps both keys under the
//! device's own fresh salt and class parameters ([`OpenedInvite::into_local`]) and deletes the
//! invite: no copy of the `salt_q` wrap is kept.

use crate::{
    AdminKeyQ, AeadKey, DeviceId, Error, KdfParams, Kind, MKey, SealedKind, VaultId, VaultKey,
    XWingKeyPair, XWingPublicKey, aad, derive_luk, derive_mkey, keys::hkdf32, open, open_sealed,
    random_bytes, seal, seal_to, wrap_vk,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Largest Argon2 memory an invite may ask for: the Desktop class (V8).
pub const INVITE_MAX_M_KIB: u32 = 256 * 1024;
const IWK_LABEL: &[u8] = b"keylet/v1/q-iwk";
const AWKQ_LABEL: &[u8] = b"keylet/v3/admin-wrap-q";
const PARAMS_LEN: usize = 12;
const SECRETS_LEN: usize = 64;

#[derive(Zeroize, ZeroizeOnDrop)]
struct WrapKey([u8; 32]);

impl AeadKey for WrapKey {
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

fn iwk(mkey: &MKey, vault_id: &VaultId, chain_id: &[u8; 32], device_id: &DeviceId) -> WrapKey {
    let info = [IWK_LABEL, chain_id, device_id].concat();
    WrapKey(*hkdf32(mkey.expose(), vault_id, &info))
}

/// `IWK` bytes for test vectors.
#[cfg(any(test, feature = "test-vectors"))]
pub fn iwk_bytes(
    mkey: &MKey,
    vault_id: &VaultId,
    chain_id: &[u8; 32],
    device_id: &DeviceId,
) -> [u8; 32] {
    iwk(mkey, vault_id, chain_id, device_id).0
}

/// Who an invite is for. The DKPK comes from an authenticated source (V1): an enrolment on a
/// chain the author opened, or, for a device not enrolled anywhere, the author's frozen old view.
#[derive(Clone, Copy)]
pub struct InviteTarget<'a> {
    /// The vault.
    pub vault_id: &'a VaultId,
    /// The new chain (`SHA-256` of its genesis body, V3).
    pub chain_id: &'a [u8; 32],
    /// The invitee.
    pub device_id: &'a DeviceId,
    /// The invitee's X-Wing key.
    pub dkpk: &'a XWingPublicKey,
}

fn check_cap(params: KdfParams) -> Result<(), Error> {
    if params.m_kib > INVITE_MAX_M_KIB {
        return Err(Error::InviteKdfTooLarge);
    }
    params.validate()
}

/// Seals an invite for `target` under `password` with Argon2 parameters `params` (normally the
/// invitee's published parameters, floored as in a password change; never above the cap).
pub fn seal_invite(
    target: InviteTarget<'_>,
    password: &str,
    params: KdfParams,
    askq: &AdminKeyQ,
    vkq: &VaultKey,
) -> Result<Vec<u8>, Error> {
    check_cap(params)?;
    let salt_q = random_bytes::<16>()?;
    let mkey = derive_mkey(password, &salt_q, params)?;
    let key = iwk(&mkey, target.vault_id, target.chain_id, target.device_id);
    drop(mkey);
    let ctx = aad::q_invite(target.chain_id, target.device_id, target.dkpk.as_bytes());
    let mut secrets = Zeroizing::new(Vec::with_capacity(SECRETS_LEN));
    secrets.extend_from_slice(askq.expose());
    secrets.extend_from_slice(vkq.expose());
    let inner = seal(Kind::QInviteWrap, &key, 0, &secrets, &ctx)?;
    let mut pt = Zeroizing::new(Vec::with_capacity(16 + PARAMS_LEN + inner.len()));
    pt.extend_from_slice(&salt_q);
    for n in [params.m_kib, params.t, params.p] {
        pt.extend_from_slice(&n.to_be_bytes());
    }
    pt.extend_from_slice(&inner);
    seal_to(SealedKind::QInvite, target.dkpk, &pt, &ctx)
}

/// The decrypted outer layer of an invite: still needs the password.
pub struct InvitePayload {
    /// The invite's salt.
    pub salt_q: [u8; 16],
    /// The invite's Argon2 parameters (checked against the cap and the floors).
    pub params: KdfParams,
    inner: Vec<u8>,
}

impl InvitePayload {
    /// Strict parse of the outer plaintext. The memory cap is checked here, before anything
    /// else and before any Argon2 can run ([`Error::InviteKdfTooLarge`]), then the floors and
    /// ceilings ([`Error::InvalidKdfParams`]).
    pub fn parse(pt: &[u8]) -> Result<Self, Error> {
        let (salt_q, rest) = pt.split_first_chunk::<16>().ok_or(Error::Malformed)?;
        let (m, rest) = rest.split_first_chunk::<4>().ok_or(Error::Malformed)?;
        let (t, rest) = rest.split_first_chunk::<4>().ok_or(Error::Malformed)?;
        let (p, inner) = rest.split_first_chunk::<4>().ok_or(Error::Malformed)?;
        let params = KdfParams {
            m_kib: u32::from_be_bytes(*m),
            t: u32::from_be_bytes(*t),
            p: u32::from_be_bytes(*p),
        };
        check_cap(params)?;
        if inner.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            salt_q: *salt_q,
            params,
            inner: inner.to_vec(),
        })
    }
}

/// An opened invite: the new chain's ASKq and VKq. Zeroized on drop. Hand it to
/// [`OpenedInvite::into_local`] once the genesis checks pass.
pub struct OpenedInvite {
    askq: Zeroizing<[u8; 32]>,
    vkq: VaultKey,
}

impl core::fmt::Debug for OpenedInvite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OpenedInvite { [redacted] }")
    }
}

/// Opens an invite sealed to this device's `keypair` (its own DKPK goes into the binding).
/// Errors: [`Error::Decrypt`] for another chain, device or key; [`Error::InviteKdfTooLarge`] or
/// [`Error::InvalidKdfParams`] before any Argon2; [`Error::WrongPassword`] for a wrong password.
pub fn open_invite(
    invite: &[u8],
    keypair: &XWingKeyPair,
    vault_id: &VaultId,
    chain_id: &[u8; 32],
    device_id: &DeviceId,
    password: &str,
) -> Result<OpenedInvite, Error> {
    let ctx = aad::q_invite(chain_id, device_id, keypair.public().as_bytes());
    let pt = open_sealed(SealedKind::QInvite, keypair, invite, &ctx)?;
    let payload = InvitePayload::parse(&pt)?;
    let mkey = derive_mkey(password, &payload.salt_q, payload.params)?;
    let key = iwk(&mkey, vault_id, chain_id, device_id);
    drop(mkey);
    let secrets = open(Kind::QInviteWrap, &key, 0, &payload.inner, &ctx).map_err(|e| match e {
        Error::Decrypt => Error::WrongPassword,
        other => other,
    })?;
    if secrets.len() != SECRETS_LEN {
        return Err(Error::Malformed);
    }
    let mut askq = Zeroizing::new([0u8; 32]);
    askq.copy_from_slice(&secrets[..32]);
    let mut vk = [0u8; 32];
    vk.copy_from_slice(&secrets[32..]);
    let vkq = VaultKey::from_bytes(vk);
    vk.zeroize();
    Ok(OpenedInvite { askq, vkq })
}

/// What a device keeps after joining (B-T3): both keys under its **own** fresh salt and class
/// parameters. Nothing here is derived from the invite's `salt_q`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalQWraps {
    /// Fresh `salt_pw`.
    pub salt_pw: [u8; 16],
    /// The device's own parameters.
    pub params: KdfParams,
    /// `wrap_pw = Envelope(0x05, LUK, VKq ‖ u32(0))` (CRYPTO §5.1).
    pub wrap_pw: Vec<u8>,
    /// `admin_wrap_q = Envelope(0x0A, AWKq, ASKq)` with ctx `"keylet/v3/admin-wrap-q" ‖ vault_id ‖
    /// chain_id ‖ device_id`.
    pub admin_wrap_q: Vec<u8>,
}

impl OpenedInvite {
    /// The admin key, rebuilt for `vault_id` (compare its public key with the genesis APKq).
    pub fn admin_key(&self, vault_id: &VaultId) -> AdminKeyQ {
        AdminKeyQ::from_bytes(&self.askq, vault_id)
    }

    /// The new chain's vault key.
    pub fn vault_key(&self) -> &VaultKey {
        &self.vkq
    }

    /// Re-wraps ASKq and VKq under the device's own fresh salt and `own` parameters (its class
    /// parameters, never the invite's) and consumes the opened invite.
    pub fn into_local(
        self,
        password: &str,
        own: KdfParams,
        vault_id: &VaultId,
        chain_id: &[u8; 32],
        device_id: &DeviceId,
    ) -> Result<LocalQWraps, Error> {
        let salt_pw = random_bytes::<16>()?;
        let mkey = derive_mkey(password, &salt_pw, own)?;
        let luk = derive_luk(&mkey, vault_id, device_id);
        let awkq = derive_awk_q(&mkey, vault_id, chain_id, device_id);
        drop(mkey);
        Ok(LocalQWraps {
            salt_pw,
            params: own,
            wrap_pw: wrap_vk(&luk, &self.vkq, 0, vault_id, device_id)?,
            admin_wrap_q: wrap_admin_q(
                &awkq,
                &self.admin_key(vault_id),
                vault_id,
                chain_id,
                device_id,
            )?,
        })
    }
}

/// `AWKq = HKDF(MKey, salt = vault_id, info = "keylet/v3/admin-wrap-q" ‖ chain_id ‖ device_id, 32)`.
pub fn derive_awk_q(
    mkey: &MKey,
    vault_id: &VaultId,
    chain_id: &[u8; 32],
    device_id: &DeviceId,
) -> crate::Awk {
    let info = [AWKQ_LABEL, chain_id, device_id].concat();
    crate::Awk::from_bytes(*hkdf32(mkey.expose(), vault_id, &info))
}

/// `admin_wrap_q = Envelope(0x0A, AWKq, ASKq)` (epoch 0), bound to vault, chain and device.
pub fn wrap_admin_q(
    awkq: &crate::Awk,
    askq: &AdminKeyQ,
    vault_id: &VaultId,
    chain_id: &[u8; 32],
    device_id: &DeviceId,
) -> Result<Vec<u8>, Error> {
    seal(
        Kind::AdminWrap,
        awkq,
        0,
        askq.expose(),
        &aad::admin_wrap_q(vault_id, chain_id, device_id),
    )
}

/// Opens `admin_wrap_q`. A wrong key or wrong ids give [`Error::Decrypt`].
pub fn unwrap_admin_q(
    awkq: &crate::Awk,
    wrap: &[u8],
    vault_id: &VaultId,
    chain_id: &[u8; 32],
    device_id: &DeviceId,
) -> Result<AdminKeyQ, Error> {
    let pt = open(
        Kind::AdminWrap,
        awkq,
        0,
        wrap,
        &aad::admin_wrap_q(vault_id, chain_id, device_id),
    )?;
    let b: Zeroizing<[u8; 32]> =
        Zeroizing::new(pt.as_slice().try_into().map_err(|_| Error::Malformed)?);
    Ok(AdminKeyQ::from_bytes(&b, vault_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfClass, unwrap_vk};

    const VID: VaultId = [1; 16];
    const CID: [u8; 32] = [2; 32];
    const DID: DeviceId = [3; 16];
    const PW: &str = "correct horse battery staple";

    fn params() -> KdfParams {
        KdfClass::Constrained.params()
    }

    fn fixture() -> (XWingKeyPair, AdminKeyQ, VaultKey) {
        (
            XWingKeyPair::from_seed(&[4; 32]),
            AdminKeyQ::from_bytes(&[5; 32], &VID),
            VaultKey::from_bytes([6; 32]),
        )
    }

    fn invite(kp: &XWingKeyPair, ask: &AdminKeyQ, vk: &VaultKey) -> Vec<u8> {
        let t = InviteTarget {
            vault_id: &VID,
            chain_id: &CID,
            device_id: &DID,
            dkpk: kp.public(),
        };
        seal_invite(t, PW, params(), ask, vk).unwrap()
    }

    /// B-T1: the invite opens only with the right password, chain, device and DKPK.
    #[test]
    fn invite_opens_only_with_right_password_chain_device_and_key() {
        let (kp, ask, vk) = fixture();
        let inv = invite(&kp, &ask, &vk);
        assert_eq!(inv[3], 0x18, "Sealed kind 0x18");
        let o = open_invite(&inv, &kp, &VID, &CID, &DID, PW).unwrap();
        assert_eq!(o.admin_key(&VID).public(), ask.public());
        assert_eq!(o.vault_key().expose(), vk.expose());

        let e = |r: Result<OpenedInvite, Error>| r.err().unwrap();
        assert_eq!(
            e(open_invite(&inv, &kp, &VID, &CID, &DID, "wrong password!")),
            Error::WrongPassword
        );
        assert_eq!(
            e(open_invite(&inv, &kp, &VID, &[9; 32], &DID, PW)),
            Error::Decrypt
        );
        assert_eq!(
            e(open_invite(&inv, &kp, &VID, &CID, &[9; 16], PW)),
            Error::Decrypt
        );
        let other = XWingKeyPair::from_seed(&[7; 32]);
        assert_eq!(
            e(open_invite(&inv, &other, &VID, &CID, &DID, PW)),
            Error::Decrypt
        );
        let mut flipped = inv.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert_eq!(
            e(open_invite(&flipped, &kp, &VID, &CID, &DID, PW)),
            Error::Decrypt
        );
        // The vault id goes only into IWK: a different one reads as a wrong password.
        assert_eq!(
            e(open_invite(&inv, &kp, &[8; 16], &CID, &DID, PW)),
            Error::WrongPassword
        );
    }

    /// The inner envelope is bound to chain, device and key on its own (not only by the seal).
    #[test]
    fn inner_wrap_is_bound_too() {
        let (kp, ask, vk) = fixture();
        let inv = invite(&kp, &ask, &vk);
        let ctx = aad::q_invite(&CID, &DID, kp.public().as_bytes());
        let pt = open_sealed(SealedKind::QInvite, &kp, &inv, &ctx).unwrap();
        let p = InvitePayload::parse(&pt).unwrap();
        assert_eq!(p.params, params());
        let mkey = derive_mkey(PW, &p.salt_q, p.params).unwrap();
        let key = iwk(&mkey, &VID, &CID, &DID);
        assert!(open(Kind::QInviteWrap, &key, 0, &p.inner, &ctx).is_ok());
        let other = XWingKeyPair::from_seed(&[7; 32]);
        for bad in [
            aad::q_invite(&[9; 32], &DID, kp.public().as_bytes()),
            aad::q_invite(&CID, &[9; 16], kp.public().as_bytes()),
            aad::q_invite(&CID, &DID, other.public().as_bytes()),
        ] {
            assert_eq!(
                open(Kind::QInviteWrap, &key, 0, &p.inner, &bad).err(),
                Some(Error::Decrypt)
            );
        }
        assert!(
            open(
                Kind::QInviteWrap,
                &iwk(&mkey, &VID, &[9; 32], &DID),
                0,
                &p.inner,
                &ctx
            )
            .is_err()
        );
    }

    fn raw_invite(kp: &XWingKeyPair, m_kib: u32, t: u32, p: u32) -> Vec<u8> {
        let ctx = aad::q_invite(&CID, &DID, kp.public().as_bytes());
        let mut pt = vec![0u8; 16];
        for n in [m_kib, t, p] {
            pt.extend_from_slice(&n.to_be_bytes());
        }
        pt.extend_from_slice(&[0xAA; 100]);
        seal_to(SealedKind::QInvite, kp.public(), &pt, &ctx).unwrap()
    }

    /// B-T2: memory above 256 MiB is refused before any Argon2 runs.
    #[test]
    fn argon2_memory_is_capped_before_any_argon2() {
        let kp = XWingKeyPair::from_seed(&[4; 32]);
        // 512 MiB with t = 64 would take far longer than this test allows if Argon2 ran.
        let start = std::time::Instant::now();
        for m in [INVITE_MAX_M_KIB + 1, 512 * 1024, 1024 * 1024, u32::MAX] {
            assert_eq!(
                open_invite(&raw_invite(&kp, m, 64, 4), &kp, &VID, &CID, &DID, PW).err(),
                Some(Error::InviteKdfTooLarge),
                "m = {m}"
            );
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        // At the cap it passes the decode check (and would run Argon2); below a floor it doesn't.
        let mut at_cap = vec![0u8; 16];
        for n in [INVITE_MAX_M_KIB, 3, 4] {
            at_cap.extend_from_slice(&n.to_be_bytes());
        }
        at_cap.push(0);
        assert!(InvitePayload::parse(&at_cap).is_ok());
        if !cfg!(feature = "insecure-test-kdf") {
            assert_eq!(
                open_invite(&raw_invite(&kp, 1024, 1, 1), &kp, &VID, &CID, &DID, PW).err(),
                Some(Error::InvalidKdfParams)
            );
        }
        // The author refuses to make one above the cap, too.
        let (_, ask, vk) = fixture();
        let t = InviteTarget {
            vault_id: &VID,
            chain_id: &CID,
            device_id: &DID,
            dkpk: kp.public(),
        };
        let big = KdfParams {
            m_kib: 512 * 1024,
            t: 3,
            p: 4,
        };
        assert_eq!(
            seal_invite(t, PW, big, &ask, &vk).err(),
            Some(Error::InviteKdfTooLarge)
        );
        assert!(InvitePayload::parse(&[0; 27]).is_err(), "truncated");
    }

    /// B-T3: after joining, the device's wraps use its own fresh salt and class parameters, and
    /// nothing derived from the invite's `salt_q` is kept.
    #[test]
    fn join_rewraps_under_own_salt_and_class() {
        let (kp, ask, vk) = fixture();
        let inv = invite(&kp, &ask, &vk);
        let ctx = aad::q_invite(&CID, &DID, kp.public().as_bytes());
        let p = InvitePayload::parse(&open_sealed(SealedKind::QInvite, &kp, &inv, &ctx).unwrap())
            .unwrap();
        let own = KdfClass::Phone.params();
        let local = open_invite(&inv, &kp, &VID, &CID, &DID, PW)
            .unwrap()
            .into_local(PW, own, &VID, &CID, &DID)
            .unwrap();
        assert_eq!(local.params, own);
        assert_ne!(local.params, p.params);
        assert_ne!(local.salt_pw, p.salt_q);
        let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        for blob in [&local.wrap_pw, &local.admin_wrap_q] {
            assert!(!contains(blob, &p.salt_q));
            assert!(!contains(blob, &p.inner[9..]), "no copy of the invite wrap");
            assert!(!contains(&inv, blob));
        }
        // They open with keys from the device's own salt, not from salt_q.
        let mkey = derive_mkey(PW, &local.salt_pw, own).unwrap();
        let (vk2, epoch) =
            unwrap_vk(&derive_luk(&mkey, &VID, &DID), &local.wrap_pw, &VID, &DID).unwrap();
        assert_eq!((vk2.expose(), epoch), (vk.expose(), 0));
        let awkq = derive_awk_q(&mkey, &VID, &CID, &DID);
        let ask2 = unwrap_admin_q(&awkq, &local.admin_wrap_q, &VID, &CID, &DID).unwrap();
        assert_eq!(ask2.public(), ask.public());
        assert!(unwrap_admin_q(&awkq, &local.admin_wrap_q, &VID, &[9; 32], &DID).is_err());
        let mq = derive_mkey(PW, &p.salt_q, own).unwrap();
        assert!(unwrap_vk(&derive_luk(&mq, &VID, &DID), &local.wrap_pw, &VID, &DID).is_err());
        // The old ASK's wrap context never opens an ASKq wrap.
        assert!(crate::unwrap_admin(&awkq, &local.admin_wrap_q, &VID, &DID).is_err());
    }
}

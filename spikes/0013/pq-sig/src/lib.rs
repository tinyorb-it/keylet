//! ADR 0013 Phase 3 spike: the hybrid "both must verify" signature block. **Not product code.**
//!
//! This crate is its own Cargo workspace and is not a member of `core/Cargo.toml`, so nothing
//! here is built, linked or shipped by the product. It prototypes, outside the product tree:
//!
//! * `alg` 0x02: Ed25519 + ML-DSA-65 (device keys), `alg` 0x03: Ed25519 + SLH-DSA-SHA2-128s
//!   (admin key), in the Phase 2 block layout `alg u8 ‖ sig_ed25519[64] ‖ sig_pq`;
//! * both halves sign `M = label_v2 ‖ alg ‖ SHA-256(content)` (the Phase 2 `block_message`),
//!   and the PQ half also takes `label_v2` as its FIPS 204/205 context string;
//! * the policy check (object × state → accepted algs) runs before any cryptography;
//! * the ASK2 derivations of §4.4 B, and the fresh ML-DSA device key of owner answer O1.
//!
//! The 128f variant (`alg` 0x04 in this spike only) is here for the measurements.

use ed25519_dalek::{Signer, Verifier};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use slh_dsa::signature::Keypair as _;

pub use ml_dsa::MlDsa65;
pub use slh_dsa::{Sha2_128f, Sha2_128s};

/// Ed25519 signature length.
pub const ED_SIG: usize = 64;
/// ML-DSA-65 signature / public key / expanded secret key lengths (FIPS 204 Table 2).
pub const MLDSA65_SIG: usize = 3309;
pub const MLDSA65_PK: usize = 1952;
pub const MLDSA65_SK_EXPANDED: usize = 4032;
/// SLH-DSA-SHA2-128s / 128f signature lengths, public and secret key (FIPS 205 Table 2).
pub const SLH128S_SIG: usize = 7856;
pub const SLH128F_SIG: usize = 17088;
pub const SLH128_PK: usize = 32;
pub const SLH128_SK: usize = 64;

/// Signature algorithm byte (ADR 0013 §4.7 rule 1, Phase 2 `SigAlg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Alg {
    Ed25519 = 0x01,
    Ed25519MlDsa65 = 0x02,
    Ed25519Slh128s = 0x03,
    /// Spike-only code for the 128f comparison; not assigned in the ADR.
    Ed25519Slh128f = 0x04,
}

impl Alg {
    pub fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0x01 => Self::Ed25519,
            0x02 => Self::Ed25519MlDsa65,
            0x03 => Self::Ed25519Slh128s,
            0x04 => Self::Ed25519Slh128f,
            _ => return None,
        })
    }
    /// Exact length of the bytes after the `alg` byte.
    pub fn sig_len(self) -> usize {
        ED_SIG
            + match self {
                Self::Ed25519 => 0,
                Self::Ed25519MlDsa65 => MLDSA65_SIG,
                Self::Ed25519Slh128s => SLH128S_SIG,
                Self::Ed25519Slh128f => SLH128F_SIG,
            }
    }
}

/// The closed set of Phase 3 signature labels (one per object type of `SigObject`). Each is
/// also the FIPS 204/205 context string of the PQ half. The set is prefix-free and disjoint from
/// every v1 label and from the Phase 1 Hello label (`keylet/v2/pair/hello`), see the tests.
pub mod label {
    pub const OP: &[u8] = b"keylet/v2/op-sig";
    pub const ADMIN: &[u8] = b"keylet/v2/admin-sig";
    pub const EXPORT: &[u8] = b"keylet/v2/export-sig";
    pub const HELLO: &[u8] = b"keylet/v3/pair/hello-sig";
    pub const MEMBERSHIP: &[u8] = b"keylet/v2/membership-sig";
    pub const CONTROL: &[u8] = b"keylet/v2/ctl-sig";
    pub const SEGMENT: &[u8] = b"keylet/v2/mb-seg-sig";
    pub const PQ_BIND_POP: &[u8] = b"keylet/v2/pq-bind";
    pub const ALL: [&[u8]; 8] = [OP, ADMIN, EXPORT, HELLO, MEMBERSHIP, CONTROL, SEGMENT, PQ_BIND_POP];
}

/// Who signs which object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Obj {
    Op,
    AdminOp,
    Export,
    Hello,
    Membership,
    Control,
    Segment,
}

impl Obj {
    pub const ALL: [Obj; 7] = [
        Obj::Op,
        Obj::AdminOp,
        Obj::Export,
        Obj::Hello,
        Obj::Membership,
        Obj::Control,
        Obj::Segment,
    ];
    pub fn label(self) -> &'static [u8] {
        match self {
            Obj::Op => label::OP,
            Obj::AdminOp => label::ADMIN,
            Obj::Export => label::EXPORT,
            Obj::Hello => label::HELLO,
            Obj::Membership => label::MEMBERSHIP,
            Obj::Control => label::CONTROL,
            Obj::Segment => label::SEGMENT,
        }
    }
    pub fn is_admin(self) -> bool {
        self == Obj::AdminOp
    }
}

/// Policy state of one record, derived by the caller from signed vault state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Classic,
    PqRequired,
}

/// The policy table (same shape as Phase 2's `accepted_algs`). The admin hybrid is the one
/// the build picks (`admin_alg`), 0x03 in the ADR.
pub fn accepted(obj: Obj, p: Policy, admin_alg: Alg) -> Vec<Alg> {
    match (p, obj.is_admin()) {
        (Policy::Classic, false) => vec![Alg::Ed25519, Alg::Ed25519MlDsa65],
        (Policy::Classic, true) => vec![Alg::Ed25519, admin_alg],
        (Policy::PqRequired, false) => vec![Alg::Ed25519MlDsa65],
        (Policy::PqRequired, true) => vec![admin_alg],
    }
}

/// `label ‖ alg ‖ SHA-256(content)`: what both halves sign.
pub fn block_message(label: &[u8], alg: Alg, content: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(label.len() + 33);
    m.extend_from_slice(label);
    m.push(alg as u8);
    m.extend_from_slice(&Sha256::digest(content));
    m
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    Unsupported(u8),
    PolicyRefused,
    BadSignature,
    WrongKey,
}

// ---- keys -------------------------------------------------------------------------------

/// A device's signing keys: the existing Ed25519 DSK and, per O1, a **fresh random** ML-DSA-65
/// seed ξ (32 bytes) stored beside it. The 4032-byte expanded key is rebuilt from ξ on load.
pub struct DeviceSigner {
    pub ed: ed25519_dalek::SigningKey,
    pub pq: ml_dsa::SigningKey<MlDsa65>,
}

/// What other devices hold: DPK (32 B) and `DPK_pq` (1952 B, key 7 entry `0x02 ‖ DPK_pq`).
#[derive(Clone)]
pub struct DevicePublic {
    pub ed: ed25519_dalek::VerifyingKey,
    pub pq: ml_dsa::VerifyingKey<MlDsa65>,
}

impl DeviceSigner {
    /// From the existing 32-byte Ed25519 seed and a fresh 32-byte ML-DSA seed ξ (O1).
    pub fn from_seeds(ed_seed: &[u8; 32], xi: &[u8; 32]) -> Self {
        Self {
            ed: ed25519_dalek::SigningKey::from_bytes(ed_seed),
            pq: ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*xi).into()),
        }
    }
    pub fn generate() -> Self {
        Self::from_seeds(&rand32(), &rand32())
    }
    pub fn public(&self) -> DevicePublic {
        DevicePublic {
            ed: self.ed.verifying_key(),
            pq: self.pq.verifying_key(),
        }
    }
}

impl DevicePublic {
    pub fn pq_bytes(&self) -> Vec<u8> {
        self.pq.encode().to_vec()
    }
}

/// The admin key ASK2 = rand(32); both halves come from it by HKDF (§4.4 B).
pub struct AdminSigner<P: SlhParams> {
    pub ed: ed25519_dalek::SigningKey,
    pub slh: slh_dsa::SigningKey<P>,
}

#[derive(Clone)]
pub struct AdminPublic<P: SlhParams> {
    pub ed: ed25519_dalek::VerifyingKey,
    pub slh: slh_dsa::VerifyingKey<P>,
}

/// The SLH-DSA parameter sets this spike compares.
pub trait SlhParams: slh_dsa::ParameterSet + slh_dsa::VerifyingKeyLen {
    const ALG: Alg;
    const INFO: &'static [u8];
}
impl SlhParams for Sha2_128s {
    const ALG: Alg = Alg::Ed25519Slh128s;
    const INFO: &'static [u8] = b"keylet/v2/admin-slh128s";
}
impl SlhParams for Sha2_128f {
    const ALG: Alg = Alg::Ed25519Slh128f;
    const INFO: &'static [u8] = b"keylet/v2/admin-slh128f";
}

impl<P: SlhParams> AdminSigner<P> {
    pub fn from_ask2(ask2: &[u8; 32], vault_id: &[u8; 16]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(vault_id), ask2);
        let mut ed = [0u8; 32];
        hk.expand(b"keylet/v2/admin-ed25519", &mut ed).unwrap();
        let mut s = [0u8; 48];
        hk.expand(P::INFO, &mut s).unwrap();
        let slh = slh_dsa::SigningKey::<P>::slh_keygen_internal(&s[0..16], &s[16..32], &s[32..48]);
        Self {
            ed: ed25519_dalek::SigningKey::from_bytes(&ed),
            slh,
        }
    }
    pub fn public(&self) -> AdminPublic<P> {
        AdminPublic {
            ed: self.ed.verifying_key(),
            slh: self.slh.verifying_key(),
        }
    }
}

impl<P: SlhParams> AdminPublic<P> {
    /// `APK2 = ed_pk ‖ slh_pk` (64 B).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.ed.to_bytes().to_vec();
        v.extend_from_slice(&self.slh.to_bytes());
        v
    }
}

pub fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("os rng");
    b
}

// ---- signing ----------------------------------------------------------------------------

/// FIPS 204 hedged ML-DSA.Sign with context `ctx` (Algorithm 2: `M' = 0 ‖ |ctx| ‖ ctx ‖ M`),
/// with `rnd` from the OS RNG.
pub fn mldsa_sign(sk: &ml_dsa::SigningKey<MlDsa65>, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    assert!(ctx.len() <= 255);
    let rnd: ml_dsa::B32 = rand32().into();
    let sig = sk
        .expanded_key()
        .sign_internal(&[&[0u8, ctx.len() as u8], ctx, msg], &rnd);
    sig.encode().to_vec()
}

pub fn mldsa_verify(pk: &ml_dsa::VerifyingKey<MlDsa65>, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = ml_dsa::EncodedSignature::<MlDsa65>::try_from(sig) else {
        return false;
    };
    let Some(s) = ml_dsa::Signature::<MlDsa65>::decode(&enc) else {
        return false;
    };
    pk.verify_with_context(msg, ctx, &s)
}

/// Signs `content` for a device object as `alg` 0x02.
pub fn sign_device(obj: Obj, k: &DeviceSigner, content: &[u8]) -> Vec<u8> {
    assert!(!obj.is_admin());
    let lbl = obj.label();
    let m = block_message(lbl, Alg::Ed25519MlDsa65, content);
    let mut out = vec![Alg::Ed25519MlDsa65 as u8];
    out.extend_from_slice(&k.ed.sign(&m).to_bytes());
    out.extend_from_slice(&mldsa_sign(&k.pq, &m, lbl));
    out
}

/// Signs `content` for a device object as Ed25519 alone (`alg` 0x01, Phase 2 form).
pub fn sign_device_classic(obj: Obj, k: &DeviceSigner, content: &[u8]) -> Vec<u8> {
    let m = block_message(obj.label(), Alg::Ed25519, content);
    let mut out = vec![Alg::Ed25519 as u8];
    out.extend_from_slice(&k.ed.sign(&m).to_bytes());
    out
}

/// Signs an admin op as the hybrid admin `alg` (hedged SLH-DSA: fresh `opt_rand`).
pub fn sign_admin<P: SlhParams>(k: &AdminSigner<P>, content: &[u8]) -> Vec<u8> {
    let lbl = label::ADMIN;
    let m = block_message(lbl, P::ALG, content);
    let mut out = vec![P::ALG as u8];
    out.extend_from_slice(&k.ed.sign(&m).to_bytes());
    let r = rand32();
    let s = k
        .slh
        .try_sign_with_context(&m, lbl, Some(&r[..16]))
        .expect("ctx ≤ 255");
    out.extend_from_slice(&s.to_bytes());
    out
}

fn parse(block: &[u8]) -> Result<(Alg, &[u8], &[u8]), Error> {
    let (&a, rest) = block.split_first().ok_or(Error::Malformed)?;
    let alg = Alg::from_code(a).ok_or(Error::Unsupported(a))?;
    if rest.len() != alg.sig_len() {
        return Err(Error::Malformed);
    }
    let (ed, pq) = rest.split_at(ED_SIG);
    Ok((alg, ed, pq))
}

fn ed_ok(pk: &ed25519_dalek::VerifyingKey, m: &[u8], sig: &[u8]) -> bool {
    let Ok(s) = ed25519_dalek::Signature::from_slice(sig) else {
        return false;
    };
    pk.verify_strict(m, &s).is_ok()
}

/// Verifies a device-object block. Policy first, then **both** halves; no early success.
pub fn verify_device(
    obj: Obj,
    p: Policy,
    pk: &DevicePublic,
    content: &[u8],
    block: &[u8],
) -> Result<(), Error> {
    assert!(!obj.is_admin());
    let (alg, ed, pq) = parse(block)?;
    if !accepted(obj, p, Alg::Ed25519Slh128s).contains(&alg) {
        return Err(Error::PolicyRefused);
    }
    let lbl = obj.label();
    let m = block_message(lbl, alg, content);
    let ed_good = ed_ok(&pk.ed, &m, ed);
    match alg {
        Alg::Ed25519 => ed_good.then_some(()).ok_or(Error::BadSignature),
        Alg::Ed25519MlDsa65 => {
            let pq_good = mldsa_verify(&pk.pq, &m, lbl, pq);
            (ed_good & pq_good).then_some(()).ok_or(Error::BadSignature)
        }
        _ => Err(Error::PolicyRefused),
    }
}

/// Verifies an admin block against the pinned APK2.
pub fn verify_admin<P: SlhParams>(
    p: Policy,
    pk: &AdminPublic<P>,
    content: &[u8],
    block: &[u8],
) -> Result<(), Error> {
    let (alg, ed, pq) = parse(block)?;
    if !accepted(Obj::AdminOp, p, P::ALG).contains(&alg) {
        return Err(Error::PolicyRefused);
    }
    let lbl = label::ADMIN;
    let m = block_message(lbl, alg, content);
    let ed_good = ed_ok(&pk.ed, &m, ed);
    if alg == Alg::Ed25519 {
        return ed_good.then_some(()).ok_or(Error::BadSignature);
    }
    if alg != P::ALG {
        return Err(Error::PolicyRefused);
    }
    let pq_good = match slh_dsa::Signature::<P>::try_from(pq) {
        Ok(s) => pk.slh.try_verify_with_context(&m, lbl, &s).is_ok(),
        Err(_) => false,
    };
    (ed_good & pq_good).then_some(()).ok_or(Error::BadSignature)
}

// ---- device_pq_bind (B4) ------------------------------------------------------------------

/// `pop` = ML-DSA-65 over `"keylet/v2/pq-bind" ‖ vault_id ‖ device_id ‖ DPK ‖ DPK_pq`, with the
/// label also as context. Carried in a v1 op whose Ed25519 signature binds it to DSK.
pub fn pq_bind_message(vault_id: &[u8; 16], device_id: &[u8; 16], pk: &DevicePublic) -> Vec<u8> {
    let mut m = label::PQ_BIND_POP.to_vec();
    m.extend_from_slice(vault_id);
    m.extend_from_slice(device_id);
    m.extend_from_slice(pk.ed.as_bytes());
    m.extend_from_slice(&pk.pq_bytes());
    m
}

pub fn pq_bind_pop(vault_id: &[u8; 16], device_id: &[u8; 16], k: &DeviceSigner) -> Vec<u8> {
    let m = pq_bind_message(vault_id, device_id, &k.public());
    mldsa_sign(&k.pq, &m, label::PQ_BIND_POP)
}

pub fn pq_bind_check(vault_id: &[u8; 16], device_id: &[u8; 16], pk: &DevicePublic, pop: &[u8]) -> bool {
    mldsa_verify(&pk.pq, &pq_bind_message(vault_id, device_id, pk), label::PQ_BIND_POP, pop)
}

/// The v1 op signature a pre-Phase-3 reader checks (`"keylet/v1/op-sig" ‖ H(Op_bytes)`).
pub fn v1_op_message(op_bytes: &[u8]) -> Vec<u8> {
    let mut m = b"keylet/v1/op-sig".to_vec();
    m.extend_from_slice(&Sha256::digest(op_bytes));
    m
}

#[allow(unused)]
fn _assert_verifier_trait(pk: &ed25519_dalek::VerifyingKey, m: &[u8], s: &ed25519_dalek::Signature) {
    let _ = pk.verify(m, s);
}

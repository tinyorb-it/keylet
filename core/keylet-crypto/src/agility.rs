//! Crypto-agility groundwork (ADR 0013 §4.7, Phase 2).
//!
//! * **Signature blocks** `alg u8 ‖ sig`: the `alg` byte names the algorithm, and the
//!   signed message binds it: `M = label_v2 ‖ alg ‖ SHA-256(content)`.
//! * **Algorithm-tagged keys** `alg u8 ‖ bytes`, so a device record can carry several keys and
//!   gain new ones without a new format. Unknown `alg` values are kept as opaque bytes.
//! * **Verifier policy** is a table (object type × policy state → accepted algorithms). It is
//!   never read from the signature: a block whose `alg` the table does not accept is refused
//!   before any cryptography runs.
//!
//! Phase 3 (clean cutover step 3a) adds the hybrids: 0x02 = Ed25519 + ML-DSA-65 (device keys)
//! and 0x03 = Ed25519 + SLH-DSA-SHA2-128s (the admin key ASKq), laid out
//! `alg ‖ sig_ed25519[64] ‖ sig_pq`. Both halves sign `M = label ‖ alg ‖ SHA-256(content)`; the
//! PQ half also takes `label` as its FIPS 204/205 context string; **both must verify**, combined
//! with a non-short-circuit AND, after the policy check. [`verify_block`] (the Ed25519-only
//! callers of Phase 2) still refuses hybrids, since it has no PQ key; [`verify_block_pq`] takes
//! one. This build still *publishes* only 0x01 ([`SUPPORTED_SIG_ALGS`]): nothing writes the
//! hybrids outside the q-chain formats until the app flow (step 3e) turns them on.

use crate::pq::{
    AdminKeyQ, DevicePqKey, MLDSA65_SIG_LEN, SLH128S_SIG_LEN, mldsa65_verify, slh128s_verify,
};
use crate::{DeviceKeys, ED25519_PK_LEN, ED25519_SIG_LEN, Error, verify_strict};
use sha2::{Digest, Sha256};

/// The closed, prefix-free set of hybrid signature labels (ADR 0013 spike S8, plus the
/// clean-cutover genesis label of step 3a). Each is also the PQ half's context string. Disjoint
/// from every v1 label and from the Phase 1 Hello label `keylet/v2/pair/hello`.
pub mod sig_label {
    /// Op signatures (op v2 and the q-chain's op v3; the version inside `Op_bytes` separates them).
    pub const OP: &[u8] = b"keylet/v2/op-sig";
    /// Admin signatures inside admin ops.
    pub const ADMIN: &[u8] = b"keylet/v2/admin-sig";
    /// Export / snapshot signature.
    pub const EXPORT: &[u8] = b"keylet/v2/export-sig";
    /// Pairing Hello (protocol 3).
    pub const HELLO: &[u8] = b"keylet/v3/pair/hello-sig";
    /// Peer membership proof (CRYPTO §9.2).
    pub const MEMBERSHIP: &[u8] = b"keylet/v2/membership-sig";
    /// ADR 0008 control messages.
    pub const CONTROL: &[u8] = b"keylet/v2/ctl-sig";
    /// Mailbox segments (segment v3).
    pub const SEGMENT: &[u8] = b"keylet/v2/mb-seg-sig";
    /// `device_pq_bind` proof of possession (gradual design; kept reserved, unused by the cutover).
    pub const PQ_BIND_POP: &[u8] = b"keylet/v2/pq-bind";
    /// The clean cutover's `q_genesis`, both its 0x03 (ASKq) and 0x02 (author) blocks (step 3a).
    pub const GENESIS: &[u8] = b"keylet/v3/q-genesis-sig";
    /// Every label above.
    pub const ALL: [&[u8]; 9] = [
        OP,
        ADMIN,
        EXPORT,
        HELLO,
        MEMBERSHIP,
        CONTROL,
        SEGMENT,
        PQ_BIND_POP,
        GENESIS,
    ];
}

/// Suites this build can open (Envelope and Sealed `suite` byte, CRYPTO §2). Published in this
/// device's `device_caps`.
pub const SUPPORTED_SUITES: &[u8] = &[0x01];
/// Signature algorithms this build can verify. Published in this device's `device_caps`.
pub const SUPPORTED_SIG_ALGS: &[u8] = &[SigAlg::Ed25519 as u8];

/// Signature algorithm of a signature block (ADR 0013 §4.7 rule 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SigAlg {
    /// 0x01 Ed25519 (RFC 8032, `verify_strict`).
    Ed25519 = 0x01,
    /// 0x02 Ed25519 + ML-DSA-65, both must verify (Phase 3).
    Ed25519MlDsa65 = 0x02,
    /// 0x03 Ed25519 + SLH-DSA-SHA2-128s, both must verify (Phase 3, admin key).
    Ed25519SlhDsa128s = 0x03,
}

impl SigAlg {
    /// From the wire byte; `None` for an unassigned value.
    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            0x01 => Some(Self::Ed25519),
            0x02 => Some(Self::Ed25519MlDsa65),
            0x03 => Some(Self::Ed25519SlhDsa128s),
            _ => None,
        }
    }

    /// The wire byte.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Exact length of the signature bytes after the `alg` byte.
    pub fn sig_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_SIG_LEN,
            Self::Ed25519MlDsa65 => ED25519_SIG_LEN + 3309,
            Self::Ed25519SlhDsa128s => ED25519_SIG_LEN + 7856,
        }
    }
}

/// A parsed signature block `alg ‖ sig[sig_len(alg)]`.
#[derive(Clone, PartialEq, Eq)]
pub struct SigBlock {
    alg: SigAlg,
    sig: Vec<u8>,
}

impl core::fmt::Debug for SigBlock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SigBlock({:?}, {} bytes)", self.alg, self.sig.len())
    }
}

impl SigBlock {
    /// Strict parse: a known `alg` and exactly its length, nothing after.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let (&a, sig) = bytes.split_first().ok_or(Error::Malformed)?;
        let alg = SigAlg::from_code(a).ok_or(Error::UnsupportedAlgorithm(a))?;
        if sig.len() != alg.sig_len() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            alg,
            sig: sig.to_vec(),
        })
    }

    /// An Ed25519 block from a raw signature.
    pub fn ed25519(sig: [u8; ED25519_SIG_LEN]) -> Self {
        Self {
            alg: SigAlg::Ed25519,
            sig: sig.to_vec(),
        }
    }

    /// The algorithm the block claims. Informational only: policy decides what is accepted.
    pub fn alg(&self) -> SigAlg {
        self.alg
    }

    /// The Ed25519 half (the whole signature for 0x01).
    pub fn ed25519_half(&self) -> &[u8] {
        &self.sig[..ED25519_SIG_LEN]
    }

    /// The post-quantum half (empty for 0x01).
    pub fn pq_half(&self) -> &[u8] {
        &self.sig[ED25519_SIG_LEN..]
    }

    /// `alg ‖ sig`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.sig.len());
        out.push(self.alg.code());
        out.extend_from_slice(&self.sig);
        out
    }
}

/// `label_v2 ‖ alg ‖ SHA-256(content)`: what every half of a block signs (ADR 0013 §4.4 A).
pub fn block_message(label_v2: &[u8], alg: SigAlg, content: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(label_v2.len() + 1 + 32);
    m.extend_from_slice(label_v2);
    m.push(alg.code());
    m.extend_from_slice(&Sha256::digest(content));
    m
}

/// Signs `content` as an Ed25519 block with `sign` (the device or admin key).
pub fn sign_ed25519_block(
    label_v2: &[u8],
    content: &[u8],
    sign: impl FnOnce(&[u8]) -> [u8; ED25519_SIG_LEN],
) -> SigBlock {
    SigBlock::ed25519(sign(&block_message(label_v2, SigAlg::Ed25519, content)))
}

/// Signs `content` as an 0x02 block (Ed25519 under DSK + ML-DSA-65 under ξ, both over
/// `label ‖ 0x02 ‖ SHA-256(content)`, the ML-DSA half with `label` as context).
pub fn sign_device_hybrid(
    label: &[u8],
    content: &[u8],
    keys: &DeviceKeys,
    pq: &DevicePqKey,
) -> Result<SigBlock, Error> {
    let alg = SigAlg::Ed25519MlDsa65;
    let m = block_message(label, alg, content);
    let mut sig = Vec::with_capacity(alg.sig_len());
    sig.extend_from_slice(&keys.sign(&m));
    sig.extend_from_slice(&pq.sign(label, &m)?);
    debug_assert_eq!(sig.len(), ED25519_SIG_LEN + MLDSA65_SIG_LEN);
    Ok(SigBlock { alg, sig })
}

/// Signs `content` as an 0x03 block under ASKq (Ed25519 + SLH-DSA-SHA2-128s, hedged).
pub fn sign_admin_hybrid(label: &[u8], content: &[u8], ask: &AdminKeyQ) -> Result<SigBlock, Error> {
    let alg = SigAlg::Ed25519SlhDsa128s;
    let m = block_message(label, alg, content);
    let mut sig = Vec::with_capacity(alg.sig_len());
    sig.extend_from_slice(&ask.sign_ed(&m));
    sig.extend_from_slice(&ask.sign_slh(label, &m)?);
    debug_assert_eq!(sig.len(), ED25519_SIG_LEN + SLH128S_SIG_LEN);
    Ok(SigBlock { alg, sig })
}

/// [`sign_device_hybrid`] with the deterministic ML-DSA variant (`rnd = 0`). Test vectors only.
#[cfg(any(test, feature = "test-vectors"))]
pub fn sign_device_hybrid_deterministic(
    label: &[u8],
    content: &[u8],
    keys: &DeviceKeys,
    pq: &DevicePqKey,
) -> SigBlock {
    let alg = SigAlg::Ed25519MlDsa65;
    let m = block_message(label, alg, content);
    let mut sig = keys.sign(&m).to_vec();
    sig.extend_from_slice(&pq.sign_deterministic(label, &m));
    SigBlock { alg, sig }
}

/// [`sign_admin_hybrid`] with the deterministic SLH-DSA variant. Test vectors only.
#[cfg(any(test, feature = "test-vectors"))]
pub fn sign_admin_hybrid_deterministic(label: &[u8], content: &[u8], ask: &AdminKeyQ) -> SigBlock {
    let alg = SigAlg::Ed25519SlhDsa128s;
    let m = block_message(label, alg, content);
    let mut sig = ask.sign_ed(&m).to_vec();
    sig.extend_from_slice(&ask.sign_slh_deterministic(label, &m));
    SigBlock { alg, sig }
}

/// Every object type that carries a signature (ADR 0013 §4.4 "Where HSig replaces Ed25519").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigObject {
    /// A `SignedOp` (device key).
    Op,
    /// The admin signature inside an admin op (admin key).
    AdminOp,
    /// The export / snapshot signature.
    Export,
    /// The pairing Hello.
    PairingHello,
    /// The iroh membership proof (CRYPTO §9.2).
    Membership,
    /// ADR 0008 control messages (`LockAll`, `wiped`).
    Control,
    /// Mailbox segments (ADR 0003 §14).
    MailboxSegment,
}

impl SigObject {
    /// Every object type, for exhaustive tests.
    pub const ALL: [Self; 7] = [
        Self::Op,
        Self::AdminOp,
        Self::Export,
        Self::PairingHello,
        Self::Membership,
        Self::Control,
        Self::MailboxSegment,
    ];

    /// Objects signed by the admin key (Ed25519 + SLH-DSA after the switch); every other
    /// object is signed by a device key (Ed25519 + ML-DSA-65).
    pub fn is_admin(self) -> bool {
        matches!(self, Self::AdminOp)
    }
}

/// Which signature policy is in force for one record. The caller derives it from signed vault
/// state (`pq_required` and its per-author cutoff, Phase 3), never from the record itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyState {
    /// Before `pq_required` applies to this record: Ed25519 alone is enough; a hybrid block
    /// is also accepted if both halves verify.
    Classic,
    /// `pq_required` applies to this record: only the hybrid is accepted.
    PqRequired,
}

/// The policy table: the algorithms accepted for `obj` in `state`.
pub fn accepted_algs(obj: SigObject, state: PolicyState) -> &'static [SigAlg] {
    use SigAlg::*;
    match (state, obj.is_admin()) {
        (PolicyState::Classic, false) => &[Ed25519, Ed25519MlDsa65],
        (PolicyState::Classic, true) => &[Ed25519, Ed25519SlhDsa128s],
        (PolicyState::PqRequired, false) => &[Ed25519MlDsa65],
        (PolicyState::PqRequired, true) => &[Ed25519SlhDsa128s],
    }
}

/// The algorithm a writer uses for `obj` in `state`, given the algorithms every active reader
/// has published (from signed `device_caps` records, never from a message). The strongest
/// accepted algorithm that this build and every reader can verify; `None` if there is none
/// (the writer must wait).
pub fn write_alg(obj: SigObject, state: PolicyState, readers_verify: &[u8]) -> Option<SigAlg> {
    accepted_algs(obj, state)
        .iter()
        .rev()
        .copied()
        .find(|a| SUPPORTED_SIG_ALGS.contains(&a.code()) && readers_verify.contains(&a.code()))
}

/// Verifies `block` over `content` for `obj` in `state`. The policy check comes first and does
/// not look at anything but the table: a block whose `alg` the table does not accept fails
/// with [`Error::PolicyRefused`] whatever its bytes are. `ed_pk` is the signer's Ed25519 key.
/// A hybrid block needs a PQ key, so it fails here with [`Error::UnsupportedAlgorithm`]; use
/// [`verify_block_pq`].
pub fn verify_block(
    obj: SigObject,
    state: PolicyState,
    label_v2: &[u8],
    content: &[u8],
    ed_pk: &[u8; ED25519_PK_LEN],
    block: &SigBlock,
) -> Result<(), Error> {
    verify_block_pq(obj, state, label_v2, content, ed_pk, None, block)
}

/// [`verify_block`] with the signer's PQ public key: the ML-DSA-65 `DPK_pq` (1 952 bytes) for
/// 0x02, the SLH-DSA half of `APKq` (32 bytes) for 0x03. Policy first; then **both** halves are
/// always checked and combined with a non-short-circuit AND, so a block passes only if each
/// half verifies over the same message under its own key.
pub fn verify_block_pq(
    obj: SigObject,
    state: PolicyState,
    label: &[u8],
    content: &[u8],
    ed_pk: &[u8; ED25519_PK_LEN],
    pq_pk: Option<&[u8]>,
    block: &SigBlock,
) -> Result<(), Error> {
    if !accepted_algs(obj, state).contains(&block.alg) {
        return Err(Error::PolicyRefused);
    }
    let m = block_message(label, block.alg, content);
    let mut ed = [0u8; ED25519_SIG_LEN];
    ed.copy_from_slice(block.ed25519_half());
    let ed_ok = verify_strict(ed_pk, &m, &ed).is_ok();
    let pq_ok = match (block.alg, pq_pk) {
        (SigAlg::Ed25519, _) => true,
        (SigAlg::Ed25519MlDsa65, Some(pk)) => mldsa65_verify(pk, label, &m, block.pq_half()),
        (SigAlg::Ed25519SlhDsa128s, Some(pk)) => slh128s_verify(pk, label, &m, block.pq_half()),
        (a, None) => return Err(Error::UnsupportedAlgorithm(a.code())),
    };
    if ed_ok & pq_ok {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

/// Key algorithm of an algorithm-tagged key `alg ‖ bytes` (ADR 0013 §4.7 rule 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum KeyAlg {
    /// 0x01 Ed25519 public key (32 bytes).
    Ed25519 = 0x01,
    /// 0x02 ML-DSA-65 public key (1952 bytes, Phase 3).
    MlDsa65 = 0x02,
    /// 0x03 SLH-DSA-SHA2-128s public key (32 bytes, Phase 3).
    SlhDsa128s = 0x03,
    /// 0x10 X-Wing public key (1216 bytes).
    XWing = 0x10,
    /// 0x11 FrodoKEM-976-SHAKE public key (15632 bytes, Phase 4).
    Frodo976 = 0x11,
}

impl KeyAlg {
    /// From the wire byte; `None` for an unassigned value.
    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            0x01 => Some(Self::Ed25519),
            0x02 => Some(Self::MlDsa65),
            0x03 => Some(Self::SlhDsa128s),
            0x10 => Some(Self::XWing),
            0x11 => Some(Self::Frodo976),
            _ => None,
        }
    }

    /// Exact public key length.
    pub fn key_len(self) -> usize {
        match self {
            Self::Ed25519 | Self::SlhDsa128s => 32,
            Self::MlDsa65 => 1952,
            Self::XWing => crate::XWING_PK_LEN,
            Self::Frodo976 => 15_632,
        }
    }
}

/// Largest algorithm-tagged key accepted (a FrodoKEM-976 key plus its tag), so an unknown
/// `alg` cannot carry an unbounded blob.
pub const MAX_ALG_KEY: usize = 1 + 15_632;

/// An algorithm-tagged public key `alg ‖ bytes`. A known `alg` must have its exact length (and,
/// for X-Wing, a valid key); an unknown `alg` is kept as opaque bytes so a newer build's keys
/// survive an older one.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlgKey(Vec<u8>);

impl AlgKey {
    /// Strict parse.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let (&a, key) = bytes.split_first().ok_or(Error::Malformed)?;
        if bytes.len() > MAX_ALG_KEY {
            return Err(Error::Malformed);
        }
        if let Some(alg) = KeyAlg::from_code(a) {
            if key.len() != alg.key_len() {
                return Err(Error::InvalidKey);
            }
            if alg == KeyAlg::XWing {
                crate::XWingPublicKey::from_bytes(key)?;
            }
        } else if key.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Builds `alg ‖ key`, checking it as [`AlgKey::parse`] does.
    pub fn new(alg: KeyAlg, key: &[u8]) -> Result<Self, Error> {
        let mut b = Vec::with_capacity(1 + key.len());
        b.push(alg as u8);
        b.extend_from_slice(key);
        Self::parse(&b)
    }

    /// The `alg` byte.
    pub fn alg_code(&self) -> u8 {
        self.0[0]
    }

    /// The algorithm, if this build knows it.
    pub fn alg(&self) -> Option<KeyAlg> {
        KeyAlg::from_code(self.alg_code())
    }

    /// The key bytes after the tag.
    pub fn key(&self) -> &[u8] {
        &self.0[1..]
    }

    /// `alg ‖ bytes`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceKeys;

    const L: &[u8] = b"keylet/v2/test-sig";

    #[test]
    fn sig_block_parse_is_exact() {
        let k = DeviceKeys::generate().unwrap();
        let b = sign_ed25519_block(L, b"c", |m| k.sign(m));
        let bytes = b.to_bytes();
        assert_eq!(bytes.len(), 65);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(SigBlock::parse(&bytes).unwrap(), b);
        assert!(SigBlock::parse(&bytes[..64]).is_err(), "truncated");
        let mut long = bytes.clone();
        long.push(0);
        assert!(SigBlock::parse(&long).is_err(), "trailing byte");
        assert_eq!(
            SigBlock::parse(&[0x7f; 65]),
            Err(Error::UnsupportedAlgorithm(0x7f))
        );
        assert!(SigBlock::parse(&[]).is_err());
        // The hybrids parse at their exact lengths only.
        let mut h = vec![0x02];
        h.resize(1 + 64 + 3309, 0);
        assert_eq!(SigBlock::parse(&h).unwrap().alg(), SigAlg::Ed25519MlDsa65);
        h.pop();
        assert!(SigBlock::parse(&h).is_err());
        let mut s = vec![0x03];
        s.resize(1 + 64 + 7856, 0);
        assert_eq!(
            SigBlock::parse(&s).unwrap().alg(),
            SigAlg::Ed25519SlhDsa128s
        );
    }

    #[test]
    fn ed25519_block_verifies_and_binds_label_alg_and_content() {
        let k = DeviceKeys::generate().unwrap();
        let b = sign_ed25519_block(L, b"content", |m| k.sign(m));
        let v = |label: &[u8], c: &[u8]| {
            verify_block(SigObject::Op, PolicyState::Classic, label, c, &k.dpk(), &b)
        };
        assert!(v(L, b"content").is_ok());
        assert!(v(b"keylet/v2/other", b"content").is_err());
        assert!(v(L, b"other").is_err());
        // A v1-style signature (no alg byte in the message) is not a v2 block signature.
        let mut v1 = L.to_vec();
        v1.extend_from_slice(&Sha256::digest(b"content"));
        let raw = SigBlock::ed25519(k.sign(&v1));
        assert!(
            verify_block(
                SigObject::Op,
                PolicyState::Classic,
                L,
                b"content",
                &k.dpk(),
                &raw
            )
            .is_err()
        );
    }

    /// P2-4: the table decides; a downgraded `alg` byte is refused for every object type once
    /// policy requires more, before any signature check.
    #[test]
    fn policy_is_a_table_and_refuses_downgrades_for_every_object() {
        let k = DeviceKeys::generate().unwrap();
        let ed = sign_ed25519_block(L, b"c", |m| k.sign(m));
        for obj in SigObject::ALL {
            assert!(
                verify_block(obj, PolicyState::Classic, L, b"c", &k.dpk(), &ed).is_ok(),
                "{obj:?} classic accepts Ed25519"
            );
            assert_eq!(
                verify_block(obj, PolicyState::PqRequired, L, b"c", &k.dpk(), &ed),
                Err(Error::PolicyRefused),
                "{obj:?} refuses Ed25519 once PQ is required"
            );
            let pq = accepted_algs(obj, PolicyState::PqRequired);
            assert_eq!(pq.len(), 1);
            assert!(!pq.contains(&SigAlg::Ed25519));
            // The wrong hybrid for the object is refused by policy too (admin vs device).
            let wrong = if obj.is_admin() {
                SigAlg::Ed25519MlDsa65
            } else {
                SigAlg::Ed25519SlhDsa128s
            };
            let mut w = vec![wrong.code()];
            w.resize(1 + wrong.sig_len(), 0);
            let wb = SigBlock::parse(&w).unwrap();
            for st in [PolicyState::Classic, PolicyState::PqRequired] {
                assert_eq!(
                    verify_block(obj, st, L, b"c", &k.dpk(), &wb),
                    Err(Error::PolicyRefused),
                    "{obj:?} {st:?} refuses the other key's hybrid"
                );
            }
        }
    }

    #[test]
    fn write_alg_comes_from_readers_and_this_build() {
        // Every reader verifies only Ed25519: Ed25519.
        assert_eq!(
            write_alg(SigObject::Op, PolicyState::Classic, &[1]),
            Some(SigAlg::Ed25519)
        );
        // Readers verify the hybrid but this build can't write it yet: still Ed25519.
        assert_eq!(
            write_alg(SigObject::Op, PolicyState::Classic, &[1, 2]),
            Some(SigAlg::Ed25519)
        );
        // Nothing both accepted and verifiable: wait.
        assert_eq!(
            write_alg(SigObject::Op, PolicyState::PqRequired, &[1, 2]),
            None
        );
        assert_eq!(write_alg(SigObject::Op, PolicyState::Classic, &[]), None);
    }

    #[test]
    fn alg_keys() {
        let k = DeviceKeys::generate().unwrap();
        let ed = AlgKey::new(KeyAlg::Ed25519, &k.dpk()).unwrap();
        assert_eq!(ed.alg(), Some(KeyAlg::Ed25519));
        assert_eq!(ed.key(), &k.dpk());
        assert_eq!(AlgKey::parse(ed.as_bytes()).unwrap(), ed);
        assert_eq!(
            AlgKey::new(KeyAlg::Ed25519, &[0; 31]),
            Err(Error::InvalidKey)
        );
        let xw = AlgKey::new(KeyAlg::XWing, k.dkpk().as_bytes()).unwrap();
        assert_eq!(xw.as_bytes().len(), 1 + 1216);
        // An unknown alg is preserved as opaque bytes.
        let unk = AlgKey::parse(&[0x7e, 1, 2, 3]).unwrap();
        assert_eq!(unk.alg(), None);
        assert_eq!(unk.alg_code(), 0x7e);
        assert_eq!(unk.key(), &[1, 2, 3]);
        assert!(AlgKey::parse(&[0x7e]).is_err());
        assert!(AlgKey::parse(&[]).is_err());
        assert!(AlgKey::parse(&vec![0x7e; MAX_ALG_KEY + 1]).is_err());
    }

    // ---- Phase 3 hybrids (step 3a) ------------------------------------------------------

    use crate::pq::{AdminKeyQ, DevicePqKey};

    fn dev() -> (DeviceKeys, DevicePqKey) {
        let b: Vec<u8> = (0u8..96).collect();
        (
            DeviceKeys::from_secret_bytes(&b.try_into().unwrap()),
            DevicePqKey::from_seed(&[0x42; 32]),
        )
    }

    fn admin() -> AdminKeyQ {
        AdminKeyQ::from_bytes(&[0x24; 32], &[1; 16])
    }

    /// Every Ed25519 label a device or admin key signs under today (from `core/`).
    const V1_SIG_LABELS: [&[u8]; 9] = [
        b"keylet/v1/op-sig",
        b"keylet/v1/snap-sig",
        b"keylet/v1/mb-seg-sig",
        b"keylet/v1/admin-sig",
        b"keylet/v1/ctl/lock-all",
        b"keylet/v1/ctl/wiped",
        b"keylet/v1/pair/hello",
        b"keylet/v1/export",
        b"keylet/v2/pair/hello",
    ];

    #[test]
    fn device_hybrid_round_trip_sizes_and_both_halves() {
        let (k, pq) = dev();
        let pk = pq.public();
        let b = sign_device_hybrid(sig_label::OP, b"c", &k, &pq).unwrap();
        assert_eq!(b.to_bytes().len(), 3374);
        assert_eq!(SigBlock::parse(&b.to_bytes()).unwrap(), b);
        let v = |st, label: &[u8], c: &[u8], ed: &[u8; 32], pqk: &[u8], blk: &SigBlock| {
            verify_block_pq(SigObject::Op, st, label, c, ed, Some(pqk), blk)
        };
        for st in [PolicyState::Classic, PolicyState::PqRequired] {
            assert_eq!(v(st, sig_label::OP, b"c", &k.dpk(), &*pk, &b), Ok(()));
        }
        let st = PolicyState::PqRequired;
        assert!(v(st, sig_label::OP, b"d", &k.dpk(), &*pk, &b).is_err());
        let other = DeviceKeys::generate().unwrap();
        assert_eq!(
            v(st, sig_label::OP, b"c", &other.dpk(), &*pk, &b),
            Err(Error::BadSignature),
            "wrong Ed25519 key: the PQ half alone is not enough"
        );
        let other_pq = DevicePqKey::from_seed(&[1; 32]).public();
        assert_eq!(
            v(st, sig_label::OP, b"c", &k.dpk(), &*other_pq, &b),
            Err(Error::BadSignature),
            "wrong ML-DSA key: the Ed25519 half alone is not enough"
        );
        assert_eq!(
            verify_block(SigObject::Op, st, sig_label::OP, b"c", &k.dpk(), &b),
            Err(Error::UnsupportedAlgorithm(0x02)),
            "no PQ key, no hybrid"
        );
        // One flipped bit in either half fails.
        for pos in [1, 64, 65, 3373] {
            let mut bytes = b.to_bytes();
            bytes[pos] ^= 1;
            let flipped = SigBlock::parse(&bytes).unwrap();
            assert_eq!(
                v(st, sig_label::OP, b"c", &k.dpk(), &*pk, &flipped),
                Err(Error::BadSignature),
                "bit at {pos}"
            );
        }
    }

    #[test]
    fn admin_hybrid_round_trip_and_both_halves() {
        let a = admin();
        let apk = a.public();
        let b = sign_admin_hybrid(sig_label::ADMIN, b"c", &a).unwrap();
        assert_eq!(b.to_bytes().len(), 7921);
        let ed: [u8; 32] = apk[..32].try_into().unwrap();
        let v = |c: &[u8], ed: &[u8; 32], slh: &[u8], blk: &SigBlock| {
            verify_block_pq(
                SigObject::AdminOp,
                PolicyState::PqRequired,
                sig_label::ADMIN,
                c,
                ed,
                Some(slh),
                blk,
            )
        };
        assert_eq!(v(b"c", &ed, &apk[32..], &b), Ok(()));
        assert!(v(b"x", &ed, &apk[32..], &b).is_err());
        let other = AdminKeyQ::from_bytes(&[0x25; 32], &[1; 16]).public();
        let other_ed: [u8; 32] = other[..32].try_into().unwrap();
        assert_eq!(v(b"c", &other_ed, &apk[32..], &b), Err(Error::BadSignature));
        assert_eq!(v(b"c", &ed, &other[32..], &b), Err(Error::BadSignature));
        let mut bytes = b.to_bytes();
        bytes[100] ^= 1;
        assert!(v(b"c", &ed, &apk[32..], &SigBlock::parse(&bytes).unwrap()).is_err());
    }

    /// Strip: the Ed25519 half of a hybrid, re-tagged 0x01, never verifies (it signed the 0x02 /
    /// 0x03 message), neither as a v2 block nor as a v1 signature under any label in use today.
    #[test]
    fn stripping_the_pq_half_never_yields_a_valid_signature() {
        let (k, pq) = dev();
        let a = admin();
        let apk = a.public();
        let aed: [u8; 32] = apk[..32].try_into().unwrap();
        for label in sig_label::ALL {
            let blocks = [
                (
                    sign_device_hybrid(label, b"c", &k, &pq).unwrap(),
                    k.dpk(),
                    SigObject::Op,
                ),
                (
                    sign_admin_hybrid(label, b"c", &a).unwrap(),
                    aed,
                    SigObject::AdminOp,
                ),
            ];
            for (b, ed, obj) in blocks {
                let mut half = [0u8; 64];
                half.copy_from_slice(b.ed25519_half());
                let stripped = SigBlock::ed25519(half);
                assert_eq!(
                    verify_block(obj, PolicyState::Classic, label, b"c", &ed, &stripped),
                    Err(Error::BadSignature)
                );
                for v1 in V1_SIG_LABELS {
                    let mut m = v1.to_vec();
                    m.extend_from_slice(&Sha256::digest(b"c"));
                    assert!(verify_strict(&ed, &m, &half).is_err());
                    assert!(verify_strict(&ed, b"c", &half).is_err());
                }
                // Dropping the PQ bytes but keeping the tag: refused at parse.
                assert!(SigBlock::parse(&b.to_bytes()[..65]).is_err());
                // Zeroing the PQ half: refused.
                let mut z = b.to_bytes();
                z[65..].fill(0);
                let pqk: Vec<u8> = if obj.is_admin() {
                    apk[32..].to_vec()
                } else {
                    pq.public().to_vec()
                };
                assert_eq!(
                    verify_block_pq(
                        obj,
                        PolicyState::PqRequired,
                        label,
                        b"c",
                        &ed,
                        Some(&pqk),
                        &SigBlock::parse(&z).unwrap()
                    ),
                    Err(Error::BadSignature)
                );
            }
        }
    }

    /// Downgrade: once PQ is required a valid 0x01 block is refused before any cryptography, and
    /// the `alg` byte can't be changed between the hybrids.
    #[test]
    fn downgrades_are_refused() {
        let (k, pq) = dev();
        let ed = sign_ed25519_block(sig_label::OP, b"c", |m| k.sign(m));
        assert_eq!(
            verify_block_pq(
                SigObject::Op,
                PolicyState::PqRequired,
                sig_label::OP,
                b"c",
                &k.dpk(),
                Some(&*pq.public()),
                &ed
            ),
            Err(Error::PolicyRefused)
        );
        let h = sign_device_hybrid(sig_label::OP, b"c", &k, &pq).unwrap();
        let mut retag = h.to_bytes();
        retag[0] = 0x03;
        assert!(
            SigBlock::parse(&retag).is_err(),
            "0x02 bytes don't parse as 0x03"
        );
        retag[0] = 0x01;
        assert!(SigBlock::parse(&retag).is_err());
        // A device hybrid never passes as an admin signature, nor the other way round.
        let a = admin();
        let ab = sign_admin_hybrid(sig_label::ADMIN, b"c", &a).unwrap();
        for st in [PolicyState::Classic, PolicyState::PqRequired] {
            assert_eq!(
                verify_block_pq(
                    SigObject::AdminOp,
                    st,
                    sig_label::ADMIN,
                    b"c",
                    &k.dpk(),
                    Some(&*pq.public()),
                    &h
                ),
                Err(Error::PolicyRefused)
            );
            assert_eq!(
                verify_block_pq(
                    SigObject::Op,
                    st,
                    sig_label::ADMIN,
                    b"c",
                    &k.dpk(),
                    Some(&a.public()[32..]),
                    &ab
                ),
                Err(Error::PolicyRefused)
            );
        }
    }

    /// Cross-label: a block made for one object never verifies as another, for every pair of
    /// labels; halves from two blocks don't combine.
    #[test]
    fn blocks_do_not_cross_labels_or_combine() {
        let (k, pq) = dev();
        let pk = pq.public();
        let blocks: Vec<_> = sig_label::ALL
            .iter()
            .map(|l| sign_device_hybrid(l, b"c", &k, &pq).unwrap())
            .collect();
        for (i, b) in blocks.iter().enumerate() {
            for (j, l) in sig_label::ALL.iter().enumerate() {
                let r = verify_block_pq(
                    SigObject::Op,
                    PolicyState::PqRequired,
                    l,
                    b"c",
                    &k.dpk(),
                    Some(&*pk),
                    b,
                );
                assert_eq!(r.is_ok(), i == j, "label {i} block under label {j}");
            }
        }
        let x = sign_device_hybrid(sig_label::OP, b"x", &k, &pq).unwrap();
        let y = sign_device_hybrid(sig_label::OP, b"y", &k, &pq).unwrap();
        let mut mixed = x.to_bytes()[..65].to_vec();
        mixed.extend_from_slice(y.pq_half());
        for c in [b"x", b"y"] {
            assert!(
                verify_block_pq(
                    SigObject::Op,
                    PolicyState::PqRequired,
                    sig_label::OP,
                    c,
                    &k.dpk(),
                    Some(&*pk),
                    &SigBlock::parse(&mixed).unwrap()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn hybrid_labels_are_prefix_free_and_disjoint_from_existing_ones() {
        let all = sig_label::ALL;
        for (i, a) in all.iter().enumerate() {
            assert!(a.len() <= 255, "FIPS 204/205 context limit");
            for (j, b) in all.iter().enumerate() {
                if i != j {
                    assert!(!b.starts_with(a));
                }
            }
            for old in V1_SIG_LABELS {
                assert!(!old.starts_with(a) && !a.starts_with(old));
            }
        }
    }

    #[test]
    fn this_build_still_publishes_ed25519_only() {
        // No behaviour change for existing vaults until step 3e turns the hybrids on.
        assert_eq!(SUPPORTED_SIG_ALGS, &[0x01]);
    }
}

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
//! This build verifies only `alg` 0x01 (Ed25519). The hybrid algorithms (0x02, 0x03) parse,
//! with their exact lengths, but do not verify until Phase 3 builds them.

use crate::{ED25519_PK_LEN, ED25519_SIG_LEN, Error, verify_strict};
use sha2::{Digest, Sha256};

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
pub fn verify_block(
    obj: SigObject,
    state: PolicyState,
    label_v2: &[u8],
    content: &[u8],
    ed_pk: &[u8; ED25519_PK_LEN],
    block: &SigBlock,
) -> Result<(), Error> {
    if !accepted_algs(obj, state).contains(&block.alg) {
        return Err(Error::PolicyRefused);
    }
    match block.alg {
        SigAlg::Ed25519 => {
            let mut sig = [0u8; ED25519_SIG_LEN];
            sig.copy_from_slice(&block.sig);
            verify_strict(
                ed_pk,
                &block_message(label_v2, SigAlg::Ed25519, content),
                &sig,
            )
        }
        // Phase 3 builds ML-DSA and SLH-DSA verification.
        a => Err(Error::UnsupportedAlgorithm(a.code())),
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
}

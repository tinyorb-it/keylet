//! The clean cutover's formats (ADR 0013 "Phase 3 alternative: clean cutover", CU1–CU2, review
//! fixes V1, V3, V6, V8; build step 3a). Formats and their checks only: nothing here decides
//! which chain a device sits on, who is a member, or when a record counts. That is the
//! q-registry of step 3b. Nothing outside tests writes these objects yet.
//!
//! * [`QGenesis`]: the first object of a new chain. Its body holds the vault, HLC, author, the
//!   new admin key APKq, the author's fresh keys, the **invitee table** `(device_id, DPK, DKPK)`
//!   (V1), a reference to the author's snapshot and the old-chain removals it embeds (CU6). It is
//!   signed twice over the body bytes, under `"keylet/v3/q-genesis-sig"`: an 0x03 block by ASKq
//!   and an 0x02 block by the author (Ed25519 under its DPK *as listed in the table*, ML-DSA under
//!   its fresh `DPK_pq`). `chain_id = SHA-256(body)` (V3), so two geneses with one body are one
//!   chain and different bodies are different chains.
//! * [`QOp`] / op v3: every record on a new chain. `Op_bytes(v = 3)` binds the `chain_id` (not
//!   the vault id), and the record is `Op_bytes ‖ HSig 0x02` under `"keylet/v2/op-sig"`; 0x01 is
//!   never accepted (policy state `PqRequired` from the first record).
//! * Enrolment (`q_enrol`, kind 0x1D): a device joins a chain, binding its fresh ML-DSA key and a
//!   fresh DKPK (owner answer Q4). Its op block's Ed25519 half is checked under the DPK **from the
//!   genesis invitee table**, never the reader's old registry (V3); its body carries an 0x03
//!   block by ASKq, which only the password reaches.
//! * `kit_set` (kind 0x1E): the new chain's Recovery Kit public key (V6), signed by the setter
//!   (0x02) and ASKq (0x03).
//! * [`QInvite`]: a stand-alone, content-addressed invite (K1) carrying a Sealed 0x18 (V8).

use crate::{Error, codec, hlc::Hlc, op::MAX_RECORD};
use keylet_cbor::Value;
use keylet_crypto::agility::{sig_label, sign_admin_hybrid, sign_device_hybrid, verify_block_pq};
use keylet_crypto::pq::{APKQ_LEN, MLDSA65_PK_LEN};
use keylet_crypto::{
    AdminKeyQ, AlgKey, DeviceId, DeviceKeys, DevicePqKey, ED25519_PK_LEN, FrodoPublicKey,
    KdfParams, KeyAlg, OpenedInvite, PolicyState, SigAlg, SigBlock, SigObject, VaultId, VaultKey,
    XWING_PK_LEN, XWingKeyPair, XWingPublicKey,
};
use sha2::{Digest, Sha256};

/// Genesis body format version.
pub const GENESIS_VERSION: u64 = 1;
/// Op format version 3: a q-chain op, `Op_bytes(v = 3) ‖ HSig 0x02`.
pub const OP_VERSION_3: u64 = 3;
/// Invite object format version.
pub const INVITE_VERSION: u64 = 1;
/// Most invitees one genesis may list (the mailbox's reader limit).
pub const MAX_INVITEES: usize = 255;
/// Most old-chain removals one genesis may embed.
pub const MAX_EMBEDDED_REMOVALS: usize = 1024;
/// Most algorithm-tagged keys an author or enrolment lists.
pub const MAX_Q_KEYS: usize = 8;
/// Largest stand-alone invite object.
pub const MAX_INVITE: usize = 16 * 1024;
/// Length of an `HSig` 0x02 block.
pub const HSIG_DEVICE_LEN: usize = 1 + 64 + 3309;
/// Length of an `HSig` 0x03 block.
pub const HSIG_ADMIN_LEN: usize = 1 + 64 + 7856;

/// Op kinds that exist only on a q-chain (the shared op-kind table of CRYPTO §6.4).
pub mod kind {
    /// A device joins the chain (CU2).
    pub const Q_ENROL: u8 = 0x1D;
    /// The chain's Recovery Kit public key (V6).
    pub const KIT_SET: u8 = 0x1E;
    /// CU6b: an old-chain removal a device held when it first crossed (step 3b).
    pub const Q_TAINT: u8 = 0x1F;
    /// CU5: a device's own content carried into a chain, writes keeping their ids (step 3b).
    pub const Q_CARRY: u8 = 0x20;
    /// QK2: a new vault key on the chain, delivered to its active members.
    pub const Q_VK_ROTATE: u8 = 0x21;
    /// QK2: existing vault keys of the chain delivered to one member.
    pub const Q_VK_GRANT: u8 = 0x22;
}

/// A chain's id: `SHA-256(genesis body)` (V3).
pub type ChainId = [u8; 32];

pub(crate) fn canonical(bytes: &[u8]) -> Result<Value, Error> {
    let v = keylet_cbor::decode(bytes)?;
    if keylet_cbor::encode(&v) != bytes {
        return Err(Error::Malformed("not canonical"));
    }
    Ok(v)
}

fn int(n: u64) -> Value {
    codec::int_value(n)
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

// ---- keys ----------------------------------------------------------------------------------

/// A q-chain signer's device keys: its Ed25519 DPK and its ML-DSA-65 `DPK_pq`.
#[derive(Clone, PartialEq, Eq)]
pub struct QSignerKeys {
    /// Ed25519 DPK.
    pub dpk: [u8; ED25519_PK_LEN],
    /// ML-DSA-65 public key.
    pub mldsa: Box<[u8; MLDSA65_PK_LEN]>,
}

impl core::fmt::Debug for QSignerKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "QSignerKeys({:02x?}…)", &self.dpk[..4])
    }
}

/// A device's new-chain public keys: 1 to 8 algorithm-tagged keys, `alg` strictly ascending,
/// including exactly one ML-DSA-65 key (0x02) and one X-Wing key (0x10). Other `alg` values are a
/// newer build's and are kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QKeys(Vec<AlgKey>);

impl QKeys {
    /// The two keys every device has: `DPK_pq` and a fresh DKPK.
    pub fn new(pq: &DevicePqKey, dkpk: &XWingPublicKey) -> Self {
        Self(vec![
            AlgKey::new(KeyAlg::MlDsa65, &*pq.public()).expect("1952-byte key"),
            AlgKey::new(KeyAlg::XWing, dkpk.as_bytes()).expect("valid X-Wing key"),
        ])
    }

    fn find(&self, alg: KeyAlg) -> &[u8] {
        self.0
            .iter()
            .find(|k| k.alg() == Some(alg))
            .map(AlgKey::key)
            .expect("checked at construction")
    }

    /// The ML-DSA-65 public key.
    pub fn mldsa(&self) -> Box<[u8; MLDSA65_PK_LEN]> {
        let mut out = Box::new([0u8; MLDSA65_PK_LEN]);
        out.copy_from_slice(self.find(KeyAlg::MlDsa65));
        out
    }

    /// The X-Wing public key (the device's new DKPK).
    pub fn dkpk(&self) -> &[u8] {
        self.find(KeyAlg::XWing)
    }

    /// The fingerprint the q-registry knows this device's signing key by: SHA-256 of the
    /// ML-DSA-65 public key.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.find(KeyAlg::MlDsa65)).into()
    }

    pub(crate) fn to_value(&self) -> Value {
        Value::Array(self.0.iter().map(|k| bytes(k.as_bytes())).collect())
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, Error> {
        let list = codec::items(v)?;
        let keys = list
            .iter()
            .map(|k| AlgKey::parse(codec::bytes(k)?).map_err(|_| Error::Malformed("q key")))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_alg_keys(keys)
    }

    /// From algorithm-tagged keys (a joiner's device record key 7, ADR 0013 V10): `alg`
    /// strictly ascending, one ML-DSA-65 and one X-Wing key among at most [`MAX_Q_KEYS`].
    pub fn from_alg_keys(keys: Vec<AlgKey>) -> Result<Self, Error> {
        if keys.is_empty() || keys.len() > MAX_Q_KEYS {
            return Err(Error::Malformed("q keys"));
        }
        if keys.windows(2).any(|w| w[0].alg_code() >= w[1].alg_code()) {
            return Err(Error::Malformed("q key order"));
        }
        let has = |a: KeyAlg| keys.iter().any(|k| k.alg() == Some(a));
        if !has(KeyAlg::MlDsa65) || !has(KeyAlg::XWing) {
            return Err(Error::Malformed("q keys missing"));
        }
        Ok(Self(keys))
    }
}

/// One row of the genesis invitee table (V1): the keys every reader judges this device's
/// enrolment by, and the DKPK its invite is sealed to.
#[derive(Clone, PartialEq, Eq)]
pub struct Invitee {
    /// Device id.
    pub device_id: DeviceId,
    /// Its Ed25519 DPK (from the author's frozen old view or an enrolment it holds).
    pub dpk: [u8; ED25519_PK_LEN],
    /// Its X-Wing DKPK (1216 bytes, validated).
    pub dkpk: Vec<u8>,
}

impl core::fmt::Debug for Invitee {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Invitee({:02x?})", self.device_id)
    }
}

impl Invitee {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (int(0), bytes(&self.device_id)),
            (int(1), bytes(&self.dpk)),
            (int(2), bytes(&self.dkpk)),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let f = codec::exact_map(v, 3)?;
        let dkpk = codec::bytes(f[2])?.to_vec();
        if dkpk.len() != XWING_PK_LEN || XWingPublicKey::from_bytes(&dkpk).is_err() {
            return Err(Error::Malformed("invitee dkpk"));
        }
        Ok(Self {
            device_id: codec::array(f[0])?,
            dpk: codec::array(f[1])?,
            dkpk,
        })
    }
}

// ---- genesis -------------------------------------------------------------------------------

/// The author's one-time snapshot of its old-view vault state, by reference: its length and
/// SHA-256. The snapshot object itself travels on the new mailbox (format: step 3b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotRef {
    /// Length in bytes.
    pub len: u64,
    /// SHA-256 of the snapshot bytes.
    pub hash: [u8; 32],
}

/// The signed content of a `q_genesis` (CU1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisBody {
    /// The vault (unchanged across chains).
    pub vault_id: VaultId,
    /// The author's HLC (B-T7's `now + 24 h` cap is applied by the q-registry, step 3b).
    pub hlc: Hlc,
    /// The author.
    pub author: DeviceId,
    /// `APKq = ed_pk ‖ slh_pk` of the new admin key.
    pub apk_q: [u8; APKQ_LEN],
    /// The author's new-chain keys (its fresh `DPK_pq` and DKPK).
    pub author_keys: QKeys,
    /// The invitee table, strictly ascending by device id, 1 to 255 rows, the author included.
    pub invitees: Vec<Invitee>,
    /// The author's snapshot.
    pub snapshot: SnapshotRef,
    /// Old-chain records (OpRecord bytes) of the removals behind every device left out (CU6);
    /// opaque here, checked by the list check (step 3b).
    pub removals: Vec<Vec<u8>>,
}

impl GenesisBody {
    /// Canonical CBOR:
    /// `{0: 1, 1: vault_id, 2: hlc, 3: author, 4: APKq, 5: [alg ‖ key], 6: [{0: id, 1: DPK, 2: DKPK}],
    /// 7: {0: len, 1: SHA-256}, 8: [removal record]}`.
    pub fn encode(&self) -> Vec<u8> {
        keylet_cbor::encode(&Value::Map(vec![
            (int(0), int(GENESIS_VERSION)),
            (int(1), bytes(&self.vault_id)),
            (int(2), int(self.hlc.0)),
            (int(3), bytes(&self.author)),
            (int(4), bytes(&self.apk_q)),
            (int(5), self.author_keys.to_value()),
            (
                int(6),
                Value::Array(self.invitees.iter().map(Invitee::to_value).collect()),
            ),
            (
                int(7),
                Value::Map(vec![
                    (int(0), int(self.snapshot.len)),
                    (int(1), bytes(&self.snapshot.hash)),
                ]),
            ),
            (
                int(8),
                Value::Array(self.removals.iter().map(|r| bytes(r)).collect()),
            ),
        ]))
    }

    /// Strict decode of [`GenesisBody::encode`], with the shape checks of [`Self::validate`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let v = canonical(b)?;
        let f = codec::exact_map(&v, 9)?;
        if codec::int(f[0])? != GENESIS_VERSION {
            return Err(Error::Malformed("genesis version"));
        }
        let snap = codec::exact_map(f[7], 2)?;
        let body = Self {
            vault_id: codec::array(f[1])?,
            hlc: Hlc(codec::int(f[2])?),
            author: codec::array(f[3])?,
            apk_q: codec::array(f[4])?,
            author_keys: QKeys::from_value(f[5])?,
            invitees: codec::items(f[6])?
                .iter()
                .map(Invitee::from_value)
                .collect::<Result<_, _>>()?,
            snapshot: SnapshotRef {
                len: codec::int(snap[0])?,
                hash: codec::array(snap[1])?,
            },
            removals: codec::items(f[8])?
                .iter()
                .map(|r| codec::bytes(r).map(<[u8]>::to_vec))
                .collect::<Result<_, _>>()?,
        };
        body.validate()?;
        Ok(body)
    }

    /// Invitees strictly ascending, 1 to 255, the author among them; removals bounded.
    pub fn validate(&self) -> Result<(), Error> {
        if self.invitees.is_empty() || self.invitees.len() > MAX_INVITEES {
            return Err(Error::Malformed("invitee count"));
        }
        if self
            .invitees
            .windows(2)
            .any(|w| w[0].device_id >= w[1].device_id)
        {
            return Err(Error::Malformed("invitee order"));
        }
        if self.invitee(&self.author).is_none() {
            return Err(Error::Malformed("author not in invitee table"));
        }
        if self.removals.len() > MAX_EMBEDDED_REMOVALS
            || self
                .removals
                .iter()
                .any(|r| r.is_empty() || r.len() > MAX_RECORD)
        {
            return Err(Error::Malformed("embedded removals"));
        }
        Ok(())
    }

    /// The invitee row for `id`.
    pub fn invitee(&self, id: &DeviceId) -> Option<&Invitee> {
        self.invitees
            .binary_search_by(|i| i.device_id.cmp(id))
            .ok()
            .map(|i| &self.invitees[i])
    }

    /// The author's signing keys: its DPK from the invitee table and its new `DPK_pq`.
    pub fn author_signer(&self) -> Option<QSignerKeys> {
        Some(QSignerKeys {
            dpk: self.invitee(&self.author)?.dpk,
            mldsa: self.author_keys.mldsa(),
        })
    }

    pub(crate) fn apk_parts(&self) -> ([u8; 32], &[u8]) {
        let mut ed = [0u8; 32];
        ed.copy_from_slice(&self.apk_q[..32]);
        (ed, &self.apk_q[32..])
    }
}

/// A `q_genesis`: its body and the two signatures over the body bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QGenesis {
    body: GenesisBody,
    body_bytes: Vec<u8>,
    admin_sig: SigBlock,
    author_sig: SigBlock,
}

impl QGenesis {
    /// Signs `body` with ASKq (0x03) and the author's keys (0x02). The keys must be the ones the
    /// body names: ASKq gives APKq, DSK gives the author's table DPK, ξ gives its `DPK_pq`.
    pub fn sign(
        body: GenesisBody,
        ask: &AdminKeyQ,
        keys: &DeviceKeys,
        pq: &DevicePqKey,
    ) -> Result<Self, Error> {
        body.validate()?;
        let signer = body.author_signer().ok_or(Error::UnknownDevice)?;
        if ask.public() != body.apk_q {
            return Err(Error::WrongAdminKey);
        }
        if signer.dpk != keys.dpk() || *signer.mldsa != *pq.public() {
            return Err(Error::KeyMismatch);
        }
        let body_bytes = body.encode();
        Ok(Self {
            admin_sig: sign_admin_hybrid(sig_label::GENESIS, &body_bytes, ask)?,
            author_sig: sign_device_hybrid(sig_label::GENESIS, &body_bytes, keys, pq)?,
            body,
            body_bytes,
        })
    }

    /// `chain_id = SHA-256(body bytes)` (V3). Signatures are not part of it: ML-DSA and SLH-DSA
    /// are hedged, so re-signing one body gives other signatures but the same chain.
    pub fn chain_id(&self) -> ChainId {
        Sha256::digest(&self.body_bytes).into()
    }

    /// The body.
    pub fn body(&self) -> &GenesisBody {
        &self.body
    }

    /// Both signatures verify: 0x03 under APKq, 0x02 under the author's table DPK and new
    /// `DPK_pq`. Only these algorithms are accepted.
    pub fn verify(&self) -> Result<(), Error> {
        let signer = self.body.author_signer().ok_or(Error::UnknownDevice)?;
        let (ed, slh) = self.body.apk_parts();
        verify_block_pq(
            SigObject::AdminOp,
            PolicyState::PqRequired,
            sig_label::GENESIS,
            &self.body_bytes,
            &ed,
            Some(slh),
            &self.admin_sig,
        )?;
        verify_block_pq(
            SigObject::Op,
            PolicyState::PqRequired,
            sig_label::GENESIS,
            &self.body_bytes,
            &signer.dpk,
            Some(&*signer.mldsa),
            &self.author_sig,
        )?;
        Ok(())
    }

    /// Wire form `{0: body bytes, 1: 0x03 block, 2: 0x02 block}`.
    pub fn encode(&self) -> Vec<u8> {
        keylet_cbor::encode(&Value::Map(vec![
            (int(0), bytes(&self.body_bytes)),
            (int(1), bytes(&self.admin_sig.to_bytes())),
            (int(2), bytes(&self.author_sig.to_bytes())),
        ]))
    }

    /// Strict decode **and** verification: a genesis that doesn't verify is never returned.
    pub fn open(b: &[u8]) -> Result<Self, Error> {
        let v = canonical(b)?;
        let f = codec::exact_map(&v, 3)?;
        let body_bytes = codec::bytes(f[0])?.to_vec();
        let body = GenesisBody::decode(&body_bytes)?;
        let admin_sig = SigBlock::parse(codec::bytes(f[1])?)?;
        let author_sig = SigBlock::parse(codec::bytes(f[2])?)?;
        let g = Self {
            body,
            body_bytes,
            admin_sig,
            author_sig,
        };
        g.verify()?;
        Ok(g)
    }
}

// ---- op v3 ---------------------------------------------------------------------------------

/// A q-chain op. Like ADR 0003 §2's op, but bound to `chain_id` instead of the vault id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QOp {
    /// The chain.
    pub chain_id: ChainId,
    /// Key epoch on this chain.
    pub epoch: u32,
    /// Author.
    pub device_id: DeviceId,
    /// Author's sequence number on this chain, from 1.
    pub seq: u64,
    /// Author's HLC.
    pub hlc: Hlc,
    /// Kind (the shared table of CRYPTO §6.4).
    pub kind: u8,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl QOp {
    /// `Op_bytes(v = 3)`: `{0: 3, 1: chain_id, 2: epoch, 3: device_id, 4: seq, 5: hlc, 6: kind,
    /// 7: body}`.
    pub fn encode(&self) -> Vec<u8> {
        keylet_cbor::encode(&Value::Map(vec![
            (int(0), int(OP_VERSION_3)),
            (int(1), bytes(&self.chain_id)),
            (int(2), int(u64::from(self.epoch))),
            (int(3), bytes(&self.device_id)),
            (int(4), int(self.seq)),
            (int(5), int(self.hlc.0)),
            (int(6), int(u64::from(self.kind))),
            (int(7), bytes(&self.body)),
        ]))
    }

    /// Strict decode of [`QOp::encode`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let v = canonical(b)?;
        let f = codec::exact_map(&v, 8)?;
        if codec::int(f[0])? != OP_VERSION_3 {
            return Err(Error::Malformed("op version"));
        }
        Ok(Self {
            chain_id: codec::array(f[1])?,
            epoch: u32::try_from(codec::int(f[2])?).map_err(|_| Error::Malformed("epoch"))?,
            device_id: codec::array(f[3])?,
            seq: codec::int(f[4])?,
            hlc: Hlc(codec::int(f[5])?),
            kind: u8::try_from(codec::int(f[6])?).map_err(|_| Error::Malformed("kind"))?,
            body: codec::bytes(f[7])?.to_vec(),
        })
    }

    /// The content an admin (0x03) block inside this op's body signs: the op itself with the
    /// body re-encoded without its admin-signature key. Binds chain, epoch, author, seq, HLC
    /// and kind as well as the body.
    pub fn admin_content(&self, unsigned_body: Vec<u8>) -> Vec<u8> {
        Self {
            body: unsigned_body,
            ..self.clone()
        }
        .encode()
    }
}

/// `Op_bytes ‖ HSig 0x02` under `"keylet/v2/op-sig"`.
pub fn sign_qop(op: &QOp, keys: &DeviceKeys, pq: &DevicePqKey) -> Result<Vec<u8>, Error> {
    let ob = op.encode();
    let block = sign_device_hybrid(sig_label::OP, &ob, keys, pq)?;
    let mut out = ob;
    out.extend_from_slice(&block.to_bytes());
    if out.len() > MAX_RECORD {
        return Err(Error::RecordTooLarge);
    }
    Ok(out)
}

/// Splits a signed q-op: the last [`HSIG_DEVICE_LEN`] bytes must be an 0x02 block (no other
/// algorithm is ever accepted on a q-chain) and the rest a canonical op v3.
pub fn split_qop(signed: &[u8]) -> Result<(QOp, SigBlock, &[u8]), Error> {
    if signed.len() > MAX_RECORD {
        return Err(Error::Malformed("record size"));
    }
    let at = signed
        .len()
        .checked_sub(HSIG_DEVICE_LEN)
        .ok_or(Error::Malformed("q-op"))?;
    let (ob, blk) = signed.split_at(at);
    let block = SigBlock::parse(blk)?;
    if block.alg() != SigAlg::Ed25519MlDsa65 {
        return Err(Error::Malformed("q-op signature"));
    }
    Ok((QOp::decode(ob)?, block, ob))
}

/// Verifies a signed q-op under `signer` and returns the op.
pub fn verify_qop(signed: &[u8], signer: &QSignerKeys) -> Result<QOp, Error> {
    let (op, block, ob) = split_qop(signed)?;
    verify_block_pq(
        SigObject::Op,
        PolicyState::PqRequired,
        sig_label::OP,
        ob,
        &signer.dpk,
        Some(&*signer.mldsa),
        &block,
    )?;
    Ok(op)
}

pub(crate) fn verify_admin_block(
    genesis: &GenesisBody,
    content: &[u8],
    block: &SigBlock,
) -> Result<(), Error> {
    let (ed, slh) = genesis.apk_parts();
    verify_block_pq(
        SigObject::AdminOp,
        PolicyState::PqRequired,
        sig_label::ADMIN,
        content,
        &ed,
        Some(slh),
        block,
    )
    .map_err(Error::from)
}

/// Where a new q-op goes: chain, epoch, author slot and clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QSlot {
    /// The chain.
    pub chain_id: ChainId,
    /// Key epoch.
    pub epoch: u32,
    /// Author.
    pub device_id: DeviceId,
    /// Author's seq.
    pub seq: u64,
    /// Author's HLC.
    pub hlc: Hlc,
}

impl QSlot {
    pub(crate) fn op(&self, kind: u8, body: Vec<u8>) -> QOp {
        QOp {
            chain_id: self.chain_id,
            epoch: self.epoch,
            device_id: self.device_id,
            seq: self.seq,
            hlc: self.hlc,
            kind,
            body,
        }
    }
}

/// Builds an admin-signed q-op: the body without its admin key is signed by ASKq over
/// [`QOp::admin_content`], then the full body is signed by the author.
pub(crate) fn admin_qop(
    slot: &QSlot,
    kind: u8,
    unsigned: Vec<(Value, Value)>,
    admin_key: i128,
    ask: &AdminKeyQ,
    keys: &DeviceKeys,
    pq: &DevicePqKey,
) -> Result<Vec<u8>, Error> {
    let draft = slot.op(kind, Vec::new());
    let content = draft.admin_content(keylet_cbor::encode(&Value::Map(unsigned.clone())));
    let admin = sign_admin_hybrid(sig_label::ADMIN, &content, ask)?;
    let mut full = unsigned;
    full.push((Value::Int(admin_key), bytes(&admin.to_bytes())));
    sign_qop(
        &slot.op(kind, keylet_cbor::encode(&Value::Map(full))),
        keys,
        pq,
    )
}

/// Splits an admin-signed body: the entries before the admin key, and the admin block.
pub(crate) fn split_admin_body(
    body: &[u8],
    n: usize,
) -> Result<(Vec<(Value, Value)>, SigBlock), Error> {
    let v = canonical(body)?;
    let f = codec::exact_map(&v, n)?;
    let block = SigBlock::parse(codec::bytes(f[n - 1])?)?;
    let pairs = codec::pairs(&v)?[..n - 1].to_vec();
    Ok((pairs, block))
}

// ---- enrolment -----------------------------------------------------------------------------

/// A device's enrolment on a chain (CU2): who, and its new keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrolment {
    /// The enrolled device.
    pub device_id: DeviceId,
    /// Its new keys (ML-DSA-65 and a fresh DKPK).
    pub keys: QKeys,
    /// The op's seq and HLC.
    pub seq: u64,
    /// The op's HLC.
    pub hlc: Hlc,
}

impl Enrolment {
    /// The signer keys later q-ops by this device are verified under: its table DPK and the
    /// ML-DSA key it enrolled.
    pub fn signer(&self, genesis: &GenesisBody) -> Option<QSignerKeys> {
        Some(QSignerKeys {
            dpk: genesis.invitee(&self.device_id)?.dpk,
            mldsa: self.keys.mldsa(),
        })
    }
}

/// Authors a `q_enrol` (kind 0x1D) body `{0: device_id, 1: [alg ‖ key], 2: 0x03 block}` as the
/// device of `slot`.
pub fn enrol(
    slot: &QSlot,
    new_keys: &QKeys,
    ask: &AdminKeyQ,
    keys: &DeviceKeys,
    pq: &DevicePqKey,
) -> Result<Vec<u8>, Error> {
    if *new_keys.mldsa() != *pq.public() {
        return Err(Error::KeyMismatch);
    }
    let unsigned = vec![
        (int(0), bytes(&slot.device_id)),
        (int(1), new_keys.to_value()),
    ];
    admin_qop(slot, kind::Q_ENROL, unsigned, 2, ask, keys, pq)
}

/// Checks an enrolment against `genesis` (V3): the op is on this chain; its author is in the
/// invitee table and enrols itself; its op block verifies under the **table** DPK and the
/// ML-DSA key it enrols; its admin block verifies under the genesis APKq. Whether it *counts*
/// (one enrolment per device, C8; removals) is the q-registry's question (step 3b).
pub fn verify_enrolment(genesis: &QGenesis, signed: &[u8]) -> Result<Enrolment, Error> {
    let (op, _, _) = split_qop(signed)?;
    if op.chain_id != genesis.chain_id() {
        return Err(Error::Malformed("other chain"));
    }
    if op.kind != kind::Q_ENROL {
        return Err(Error::Malformed("not an enrolment"));
    }
    let (pairs, admin) = split_admin_body(&op.body, 3)?;
    let device_id: DeviceId = codec::array(&pairs[0].1)?;
    let new_keys = QKeys::from_value(&pairs[1].1)?;
    if device_id != op.device_id {
        return Err(Error::Malformed("enrolment for another device"));
    }
    let row = genesis
        .body
        .invitee(&device_id)
        .ok_or(Error::UnknownDevice)?;
    let signer = QSignerKeys {
        dpk: row.dpk,
        mldsa: new_keys.mldsa(),
    };
    let op = verify_qop(signed, &signer)?;
    let content = op.admin_content(keylet_cbor::encode(&Value::Map(pairs)));
    verify_admin_block(&genesis.body, &content, &admin)?;
    Ok(Enrolment {
        device_id,
        keys: new_keys,
        seq: op.seq,
        hlc: op.hlc,
    })
}

// ---- kit_set (V6) --------------------------------------------------------------------------

/// A `kit_set`: the Recovery Kit public key its setter generated and showed.
#[derive(Clone, PartialEq, Eq)]
pub struct KitSet {
    /// The setter (the device that generated RK and showed the Kit).
    pub setter: DeviceId,
    /// `RPK` (X-Wing, 1216 bytes).
    pub rpk: Vec<u8>,
    /// `FPK` (FrodoKEM-976-SHAKE, 15 632 bytes; ADR 0013 Phase 4). `None` on a Kit made before.
    pub fpk: Option<Vec<u8>>,
    /// The op's seq.
    pub seq: u64,
    /// The op's HLC.
    pub hlc: Hlc,
}

impl core::fmt::Debug for KitSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KitSet({:02x?}, seq {})", self.setter, self.seq)
    }
}

/// Authors a `kit_set` (kind 0x1E) body `{0: RPK, 1: FPK, 2: 0x03 block}` (ADR 0013 Phase 4,
/// B8: FPK is published only under the admin signature). FPK is required (Phase 4b, review S5);
/// the pre-Phase-4 form is [`kit_set_pre_phase4`], test-only.
pub fn kit_set(
    slot: &QSlot,
    rpk: &XWingPublicKey,
    fpk: &FrodoPublicKey,
    ask: &AdminKeyQ,
    keys: &DeviceKeys,
    pq: &DevicePqKey,
) -> Result<Vec<u8>, Error> {
    kit_set_body(slot, rpk, Some(fpk), ask, keys, pq)
}

/// Tests only: the pre-Phase-4 `kit_set` `{0: RPK, 1: 0x03 block}` (no FPK), to test the upgrade
/// and the FPK ratchet. Behind the test-only feature `pre-phase4-kit`.
#[cfg(feature = "pre-phase4-kit")]
pub fn kit_set_pre_phase4(
    slot: &QSlot,
    rpk: &XWingPublicKey,
    ask: &AdminKeyQ,
    keys: &DeviceKeys,
    pq: &DevicePqKey,
) -> Result<Vec<u8>, Error> {
    kit_set_body(slot, rpk, None, ask, keys, pq)
}

fn kit_set_body(
    slot: &QSlot,
    rpk: &XWingPublicKey,
    fpk: Option<&FrodoPublicKey>,
    ask: &AdminKeyQ,
    keys: &DeviceKeys,
    pq: &DevicePqKey,
) -> Result<Vec<u8>, Error> {
    let mut pairs = vec![(int(0), bytes(rpk.as_bytes()))];
    if let Some(f) = fpk {
        pairs.push((int(1), bytes(f.as_bytes())));
    }
    let n = pairs.len() as i128;
    admin_qop(slot, kind::KIT_SET, pairs, n, ask, keys, pq)
}

/// Checks a `kit_set` against `genesis` and its setter's keys (from the genesis or the setter's
/// enrolment). Whether it counts (only under its setter, void once the setter is removed, V6)
/// is the q-registry's question (step 3b).
pub fn verify_kit_set(
    genesis: &QGenesis,
    setter: &QSignerKeys,
    signed: &[u8],
) -> Result<KitSet, Error> {
    let op = verify_qop(signed, setter)?;
    if op.chain_id != genesis.chain_id() {
        return Err(Error::Malformed("other chain"));
    }
    if op.kind != kind::KIT_SET {
        return Err(Error::Malformed("not a kit_set"));
    }
    let n = codec::pairs(&canonical(&op.body)?)?.len();
    let (pairs, admin) = split_admin_body(&op.body, if n == 3 { 3 } else { 2 })?;
    let rpk = codec::bytes(&pairs[0].1)?.to_vec();
    if XWingPublicKey::from_bytes(&rpk).is_err() {
        return Err(Error::Malformed("rpk"));
    }
    let fpk = match pairs.get(1) {
        Some((_, v)) => {
            let fpk = codec::bytes(v)?.to_vec();
            if FrodoPublicKey::from_bytes(&fpk).is_err() {
                return Err(Error::Malformed("fpk"));
            }
            Some(fpk)
        }
        None => None,
    };
    let content = op.admin_content(keylet_cbor::encode(&Value::Map(pairs)));
    verify_admin_block(&genesis.body, &content, &admin)?;
    Ok(KitSet {
        setter: op.device_id,
        rpk,
        fpk,
        seq: op.seq,
        hlc: op.hlc,
    })
}

// ---- invites (K1, V8) ----------------------------------------------------------------------

/// A stand-alone invite object, content-addressed in the old mailbox (K1: never an old-chain op).
/// `{0: 1, 1: vault_id, 2: chain_id, 3: invitee device_id, 4: Sealed 0x18}`.
#[derive(Clone, PartialEq, Eq)]
pub struct QInvite {
    /// The vault.
    pub vault_id: VaultId,
    /// The chain it invites to.
    pub chain_id: ChainId,
    /// The invitee.
    pub device_id: DeviceId,
    /// The sealed invite (CRYPTO §4, Sealed kind 0x18).
    pub sealed: Vec<u8>,
}

impl core::fmt::Debug for QInvite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "QInvite({:02x?})", self.device_id)
    }
}

impl QInvite {
    /// Seals an invite for `device_id` to the DKPK the genesis invitee table lists for it (V1).
    pub fn seal(
        genesis: &QGenesis,
        device_id: &DeviceId,
        password: &str,
        params: KdfParams,
        ask: &AdminKeyQ,
        vkq: &VaultKey,
    ) -> Result<Self, Error> {
        if ask.public() != genesis.body.apk_q {
            return Err(Error::WrongAdminKey);
        }
        let row = genesis
            .body
            .invitee(device_id)
            .ok_or(Error::UnknownDevice)?;
        let dkpk = XWingPublicKey::from_bytes(&row.dkpk)?;
        let chain_id = genesis.chain_id();
        let target = keylet_crypto::InviteTarget {
            vault_id: &genesis.body.vault_id,
            chain_id: &chain_id,
            device_id,
            dkpk: &dkpk,
        };
        Ok(Self {
            vault_id: genesis.body.vault_id,
            chain_id,
            device_id: *device_id,
            sealed: keylet_crypto::seal_invite(target, password, params, ask, vkq)?,
        })
    }

    /// Canonical CBOR.
    pub fn encode(&self) -> Vec<u8> {
        keylet_cbor::encode(&Value::Map(vec![
            (int(0), int(INVITE_VERSION)),
            (int(1), bytes(&self.vault_id)),
            (int(2), bytes(&self.chain_id)),
            (int(3), bytes(&self.device_id)),
            (int(4), bytes(&self.sealed)),
        ]))
    }

    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() > MAX_INVITE {
            return Err(Error::Malformed("invite size"));
        }
        let v = canonical(b)?;
        let f = codec::exact_map(&v, 5)?;
        if codec::int(f[0])? != INVITE_VERSION {
            return Err(Error::Malformed("invite version"));
        }
        Ok(Self {
            vault_id: codec::array(f[1])?,
            chain_id: codec::array(f[2])?,
            device_id: codec::array(f[3])?,
            sealed: codec::bytes(f[4])?.to_vec(),
        })
    }

    /// Its content address: `SHA-256` of the encoded object.
    pub fn address(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// Opens the invite as `device_id` holding `keypair` and checks it against `genesis` (V8):
    /// same vault and chain, this device invited at this DKPK, the genesis verifies, and the
    /// unwrapped ASKq gives the genesis APKq ([`Error::WrongAdminKey`] otherwise). The caller
    /// then re-wraps with [`OpenedInvite::into_local`] and deletes the invite.
    pub fn open(
        &self,
        genesis: &QGenesis,
        keypair: &XWingKeyPair,
        device_id: &DeviceId,
        password: &str,
    ) -> Result<OpenedInvite, Error> {
        genesis.verify()?;
        let chain_id = genesis.chain_id();
        if self.vault_id != genesis.body.vault_id
            || self.chain_id != chain_id
            || self.device_id != *device_id
        {
            return Err(Error::Malformed("invite for another chain or device"));
        }
        let row = genesis
            .body
            .invitee(device_id)
            .ok_or(Error::UnknownDevice)?;
        if row.dkpk.as_slice() != keypair.public().as_bytes() {
            return Err(Error::KeyMismatch);
        }
        let opened = keylet_crypto::open_invite(
            &self.sealed,
            keypair,
            &genesis.body.vault_id,
            &chain_id,
            device_id,
            password,
        )?;
        if opened.admin_key(&genesis.body.vault_id).public() != genesis.body.apk_q {
            return Err(Error::WrongAdminKey);
        }
        Ok(opened)
    }
}

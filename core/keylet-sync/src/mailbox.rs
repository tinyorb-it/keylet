//! The client half of the Keylet Sync mailbox (ADR 0003 §14): the segment codec, the binary wire
//! bodies, the proof of work and the per-mailbox state the engine persists. Sans-IO: nothing
//! here opens a socket or reads a clock.

use crate::{Error, VersionVector, codec, ring::KeyId};
use keylet_cbor::Value;
use keylet_crypto::agility::{sig_label, sign_device_hybrid, verify_block_pq};
use keylet_crypto::{
    DeviceId, DeviceKeys, DevicePqKey, ED25519_PK_LEN, ED25519_SIG_LEN, Kind, Olk, PolicyState,
    SigAlg, SigBlock, SigObject, VaultId, aad, open, padding, seal, verify_strict,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The largest sealed segment on the wire (the server's limit; clients split).
pub const MAX_SEGMENT: usize = 4 * 1024 * 1024;
/// The most readers one segment may list.
pub const MAX_READERS: usize = 255;
/// Leading zero bits the proof of work needs when creating a mailbox.
pub const POW_BITS: u32 = 20;

const SEG_VERSION: u64 = 1;
/// Control segments (ADR 0008 §2): key 7 lists control messages, the record list is empty.
const SEG_VERSION_CONTROL: u64 = 2;
/// Most control messages one segment carries.
pub const MAX_CONTROLS: usize = 64;
/// Segments pad to at least 1 KiB (CRYPTO §14 Q6).
const PAD_FLOOR: usize = 1024;
const SIG_LABEL: &[u8] = b"keylet/v1/mb-seg-sig";
const POW_LABEL: &[u8] = b"keylet/v1/pow";
const RID_LEN: usize = 16;

// ---- segments -------------------------------------------------------------------------

/// The plain content of a segment: who wrote it, what that writer holds, and the records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// The writing device.
    pub writer: DeviceId,
    /// The writer's version vector when it wrote.
    pub vv: VersionVector,
    /// Records in OpRecord form (ADR 0003 §2).
    pub records: Vec<Vec<u8>>,
}

/// A segment that opened and decoded. Whether the writer really signed it is still open:
/// call [`OpenedSegment::verify`] with the writer's registered DPK.
#[derive(Clone, Debug)]
pub struct OpenedSegment {
    /// The claimed writer.
    pub writer: DeviceId,
    /// The writer's version vector.
    pub vv: VersionVector,
    /// The records.
    pub records: Vec<Vec<u8>>,
    /// Control messages (v2 segments only; empty in v1).
    pub controls: Vec<Vec<u8>>,
    /// A v2 (control) segment.
    pub v2: bool,
    message: Vec<u8>,
    sig: [u8; ED25519_SIG_LEN],
}

impl OpenedSegment {
    /// True if `dpk` signed this segment (strict Ed25519 over the label and plain digest).
    pub fn verify(&self, dpk: &[u8; ED25519_PK_LEN]) -> bool {
        verify_strict(dpk, &self.message, &self.sig).is_ok()
    }
}

fn sig_message(plain: &[u8]) -> Vec<u8> {
    let mut m = SIG_LABEL.to_vec();
    m.extend_from_slice(&Sha256::digest(plain));
    m
}

fn plain_value(vault_id: &VaultId, key: KeyId, seg: &Segment) -> Value {
    Value::Map(vec![
        (Value::Int(0), codec::int_value(SEG_VERSION)),
        (Value::Int(1), Value::Bytes(vault_id.to_vec())),
        (Value::Int(2), codec::int_value(u64::from(key.0))),
        (Value::Int(3), Value::Bytes(key.1.to_vec())),
        (Value::Int(4), Value::Bytes(seg.writer.to_vec())),
        (Value::Int(5), seg.vv.to_value()),
        (
            Value::Int(6),
            Value::Array(seg.records.iter().cloned().map(Value::Bytes).collect()),
        ),
    ])
}

/// Seals a segment for the mailbox of `key`: signs the plain CBOR with `sign`, pads to 1 KiB
/// or Padmé, and encrypts under `olk` (the OLK of `key`).
pub fn seal_segment(
    olk: &Olk,
    vault_id: &VaultId,
    key: KeyId,
    seg: &Segment,
    sign: impl FnOnce(&[u8]) -> [u8; ED25519_SIG_LEN],
) -> Result<Vec<u8>, Error> {
    seal_plain(olk, vault_id, key, &plain_value(vault_id, key, seg), sign)
}

/// Seals a v2 control segment (ADR 0008 §2): `{0: v=2, 1..5 as v1, 6: [] , 7: [control]}`.
/// Its own segment, so a reader that predates v2 drops only it. An empty control list is a
/// capability announcement: the writer understands v2.
pub fn seal_control_segment(
    olk: &Olk,
    vault_id: &VaultId,
    key: KeyId,
    writer: DeviceId,
    vv: &VersionVector,
    controls: &[Vec<u8>],
    sign: impl FnOnce(&[u8]) -> [u8; ED25519_SIG_LEN],
) -> Result<Vec<u8>, Error> {
    if controls.len() > MAX_CONTROLS {
        return Err(Error::Malformed("controls"));
    }
    let Value::Map(mut m) = plain_value(
        vault_id,
        key,
        &Segment {
            writer,
            vv: vv.clone(),
            records: Vec::new(),
        },
    ) else {
        return Err(Error::Malformed("segment"));
    };
    m[0].1 = codec::int_value(SEG_VERSION_CONTROL);
    m.push((
        Value::Int(7),
        Value::Array(controls.iter().cloned().map(Value::Bytes).collect()),
    ));
    seal_plain(olk, vault_id, key, &Value::Map(m), sign)
}

fn seal_plain(
    olk: &Olk,
    vault_id: &VaultId,
    key: KeyId,
    value: &Value,
    sign: impl FnOnce(&[u8]) -> [u8; ED25519_SIG_LEN],
) -> Result<Vec<u8>, Error> {
    let plain = keylet_cbor::encode(value);
    let mut signed = Zeroizing::new(plain.clone());
    signed.extend_from_slice(&sign(&sig_message(&plain)));
    let padded = padding::pad(&signed, PAD_FLOOR);
    let wire = seal(
        Kind::MailboxSegment,
        olk,
        key.0,
        &padded,
        &aad::mailbox_segment(vault_id, key.0),
    )?;
    if wire.len() > MAX_SEGMENT {
        return Err(Error::Malformed("segment size"));
    }
    Ok(wire)
}

/// Opens and strictly decodes a segment. The vault, epoch and commit inside must equal
/// `vault_id` and `key`; anything else rejects the whole segment.
pub fn open_segment(
    olk: &Olk,
    vault_id: &VaultId,
    key: KeyId,
    wire: &[u8],
) -> Result<OpenedSegment, Error> {
    if wire.len() > MAX_SEGMENT {
        return Err(Error::Malformed("segment size"));
    }
    let padded = open(
        Kind::MailboxSegment,
        olk,
        key.0,
        wire,
        &aad::mailbox_segment(vault_id, key.0),
    )?;
    let signed = padding::unpad(&padded, PAD_FLOOR)?;
    let split = signed
        .len()
        .checked_sub(ED25519_SIG_LEN)
        .ok_or(Error::Malformed("segment"))?;
    let (plain, sig) = signed.split_at(split);
    let sig: [u8; ED25519_SIG_LEN] = sig.try_into().map_err(|_| Error::Malformed("segment"))?;
    let v = keylet_cbor::decode(plain)?;
    if keylet_cbor::encode(&v) != plain {
        return Err(Error::Malformed("segment"));
    }
    let n = codec::pairs(&v)?.len();
    let f = codec::exact_map(&v, if n == 8 { 8 } else { 7 })?;
    let version = codec::int(f[0])?;
    let v2 = version == SEG_VERSION_CONTROL && f.len() == 8;
    if !(v2 || version == SEG_VERSION && f.len() == 7)
        || codec::array::<16>(f[1])? != *vault_id
        || codec::int(f[2])? != u64::from(key.0)
        || codec::array::<32>(f[3])? != key.1
    {
        return Err(Error::Malformed("segment header"));
    }
    let writer = codec::array::<16>(f[4])?;
    let vv = VersionVector::from_value(f[5])?;
    let records = codec::items(f[6])?
        .iter()
        .map(|r| codec::bytes(r).map(<[u8]>::to_vec))
        .collect::<Result<Vec<_>, _>>()?;
    let controls = match f.get(7) {
        Some(c) => {
            if !records.is_empty() {
                return Err(Error::Malformed("control segment"));
            }
            let list = codec::items(c)?;
            if list.len() > MAX_CONTROLS {
                return Err(Error::Malformed("controls"));
            }
            list.iter()
                .map(|r| codec::bytes(r).map(<[u8]>::to_vec))
                .collect::<Result<Vec<_>, _>>()?
        }
        None => Vec::new(),
    };
    Ok(OpenedSegment {
        writer,
        vv,
        records,
        controls,
        v2,
        message: sig_message(plain),
        sig,
    })
}

// ---- segment v3 (clean cutover, ADR 0013 step 3a) ----------------------------------------

/// Segment version 3: a q-chain segment, signed with an `HSig` 0x02 block.
pub const SEG_VERSION_Q: u64 = 3;
const HSIG_DEVICE_LEN: usize = crate::qchain::HSIG_DEVICE_LEN;

/// A q-chain segment: records and control messages together (either list may be empty).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QSegment {
    /// The writing device.
    pub writer: DeviceId,
    /// The writer's version vector on this chain.
    pub vv: VersionVector,
    /// Records (q-op records).
    pub records: Vec<Vec<u8>>,
    /// Control messages.
    pub controls: Vec<Vec<u8>>,
}

/// A v3 segment that opened and decoded; [`OpenedQSegment::verify`] checks the writer's block.
#[derive(Clone, Debug)]
pub struct OpenedQSegment {
    /// The segment content (writer claimed, not yet verified).
    pub segment: QSegment,
    plain: Vec<u8>,
    block: SigBlock,
}

impl OpenedQSegment {
    /// True if the writer's q-chain keys signed this segment (both halves).
    pub fn verify(&self, signer: &crate::qchain::QSignerKeys) -> bool {
        verify_block_pq(
            SigObject::MailboxSegment,
            PolicyState::PqRequired,
            sig_label::SEGMENT,
            &self.plain,
            &signer.dpk,
            Some(&*signer.mldsa),
            &self.block,
        )
        .is_ok()
    }
}

fn plain_value_q(vault_id: &VaultId, chain_id: &[u8; 32], key: KeyId, seg: &QSegment) -> Value {
    let list = |l: &[Vec<u8>]| Value::Array(l.iter().cloned().map(Value::Bytes).collect());
    Value::Map(vec![
        (Value::Int(0), codec::int_value(SEG_VERSION_Q)),
        (Value::Int(1), Value::Bytes(vault_id.to_vec())),
        (Value::Int(2), codec::int_value(u64::from(key.0))),
        (Value::Int(3), Value::Bytes(key.1.to_vec())),
        (Value::Int(4), Value::Bytes(seg.writer.to_vec())),
        (Value::Int(5), seg.vv.to_value()),
        (Value::Int(6), list(&seg.records)),
        (Value::Int(7), list(&seg.controls)),
        (Value::Int(8), Value::Bytes(chain_id.to_vec())),
    ])
}

/// Seals a v3 segment: `{0: 3, 1: vault_id, 2: epoch, 3: commit, 4: writer, 5: vv, 6: [record],
/// 7: [control], 8: chain_id}` ‖ `HSig 0x02` over it under `"keylet/v2/mb-seg-sig"`, padded and
/// sealed as Envelope 0x09 like v1. A reader from before step 3a takes the last 64 bytes as an
/// Ed25519 signature, fails to decode the rest and drops the segment.
#[allow(clippy::too_many_arguments)]
pub fn seal_segment_v3(
    olk: &Olk,
    vault_id: &VaultId,
    chain_id: &[u8; 32],
    key: KeyId,
    seg: &QSegment,
    keys: &DeviceKeys,
    pq: &DevicePqKey,
) -> Result<Vec<u8>, Error> {
    if seg.controls.len() > MAX_CONTROLS {
        return Err(Error::Malformed("controls"));
    }
    let plain = keylet_cbor::encode(&plain_value_q(vault_id, chain_id, key, seg));
    let block = sign_device_hybrid(sig_label::SEGMENT, &plain, keys, pq)?;
    let mut signed = Zeroizing::new(plain);
    signed.extend_from_slice(&block.to_bytes());
    let padded = padding::pad(&signed, PAD_FLOOR);
    let wire = seal(
        Kind::MailboxSegment,
        olk,
        key.0,
        &padded,
        &aad::mailbox_segment(vault_id, key.0),
    )?;
    if wire.len() > MAX_SEGMENT {
        return Err(Error::Malformed("segment size"));
    }
    Ok(wire)
}

/// Opens and strictly decodes a v3 segment of `chain_id`. Anything but a version-3 segment of this
/// vault, chain, epoch and commit, signed with an 0x02 block, rejects the whole segment.
pub fn open_segment_v3(
    olk: &Olk,
    vault_id: &VaultId,
    chain_id: &[u8; 32],
    key: KeyId,
    wire: &[u8],
) -> Result<OpenedQSegment, Error> {
    let (c, seg) = open_segment_v3_any(olk, vault_id, key, wire)?;
    if c != *chain_id {
        return Err(Error::Malformed("segment header"));
    }
    Ok(seg)
}

/// Like [`open_segment_v3`] for a segment of any chain: returns the `chain_id` its header names.
/// Used on the old mailbox (ADR 0013 step 3c), where invites, geneses and enrolment notices of
/// chains the reader doesn't know yet arrive in v3 segments sealed under the old OLK.
pub fn open_segment_v3_any(
    olk: &Olk,
    vault_id: &VaultId,
    key: KeyId,
    wire: &[u8],
) -> Result<([u8; 32], OpenedQSegment), Error> {
    if wire.len() > MAX_SEGMENT {
        return Err(Error::Malformed("segment size"));
    }
    let padded = open(
        Kind::MailboxSegment,
        olk,
        key.0,
        wire,
        &aad::mailbox_segment(vault_id, key.0),
    )?;
    let signed = padding::unpad(&padded, PAD_FLOOR)?;
    let split = signed
        .len()
        .checked_sub(HSIG_DEVICE_LEN)
        .ok_or(Error::Malformed("segment"))?;
    let (plain, blk) = signed.split_at(split);
    let block = SigBlock::parse(blk).map_err(|_| Error::Malformed("segment signature"))?;
    if block.alg() != SigAlg::Ed25519MlDsa65 {
        return Err(Error::Malformed("segment signature"));
    }
    let v = keylet_cbor::decode(plain)?;
    if keylet_cbor::encode(&v) != plain {
        return Err(Error::Malformed("segment"));
    }
    let f = codec::exact_map(&v, 9)?;
    if codec::int(f[0])? != SEG_VERSION_Q
        || codec::array::<16>(f[1])? != *vault_id
        || codec::int(f[2])? != u64::from(key.0)
        || codec::array::<32>(f[3])? != key.1
    {
        return Err(Error::Malformed("segment header"));
    }
    let chain_id = codec::array::<32>(f[8])?;
    let list = |v: &Value| -> Result<Vec<Vec<u8>>, Error> {
        codec::items(v)?
            .iter()
            .map(|r| codec::bytes(r).map(<[u8]>::to_vec))
            .collect()
    };
    let controls = list(f[7])?;
    if controls.len() > MAX_CONTROLS {
        return Err(Error::Malformed("controls"));
    }
    Ok((
        chain_id,
        OpenedQSegment {
            segment: QSegment {
                writer: codec::array::<16>(f[4])?,
                vv: VersionVector::from_value(f[5])?,
                records: list(f[6])?,
                controls,
            },
            plain: plain.to_vec(),
            block,
        },
    ))
}

// ---- q-objects (ADR 0013 step 3c) ---------------------------------------------------------

/// Largest snapshot part one q-object carries; a larger snapshot is split across segments.
pub const SNAPSHOT_PART: usize = 3 * 1024 * 1024;
/// Most parts one snapshot may have (a snapshot is at most `MAX_CARRY_WRITES` writes).
pub const MAX_SNAPSHOT_PARTS: u64 = 1024;

/// An object carried in the control list (key 7) of a v3 segment. Each is self-authenticating,
/// so it doesn't depend on who wrote the segment:
/// * `{0: 1, 1: genesis}`: a `q_genesis` (verified by its own two signatures);
/// * `{0: 2, 1: invite}`: a stand-alone invite (K1; opens only with the password, V8);
/// * `{0: 3, 1: enrolment}`: a signed `q_enrol` record, published on the old mailbox so devices
///   that can't open its chain still see where a device went (B-T12, N4); verified against the
///   genesis sent with it;
/// * `{0: 4, 1: index, 2: count, 3: bytes}`: one part of a chain's snapshot object (checked as a
///   whole against the genesis's length and SHA-256), only ever on that chain's own mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QObject {
    /// A genesis, wire form.
    Genesis(Vec<u8>),
    /// An invite, wire form.
    Invite(Vec<u8>),
    /// A signed enrolment record.
    Enrolment(Vec<u8>),
    /// A part of the snapshot object.
    SnapshotPart {
        /// Zero-based part number.
        index: u64,
        /// Number of parts.
        count: u64,
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// A signed q control message (`LockAll`, `wiped`; ADR 0013 step 3d), on a chain's own
    /// mailbox.
    Control(Vec<u8>),
}

impl QObject {
    /// Canonical CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let i = codec::int_value;
        let b = |x: &[u8]| Value::Bytes(x.to_vec());
        keylet_cbor::encode(&Value::Map(match self {
            Self::Genesis(x) => vec![(Value::Int(0), i(1)), (Value::Int(1), b(x))],
            Self::Invite(x) => vec![(Value::Int(0), i(2)), (Value::Int(1), b(x))],
            Self::Enrolment(x) => vec![(Value::Int(0), i(3)), (Value::Int(1), b(x))],
            Self::Control(x) => vec![(Value::Int(0), i(5)), (Value::Int(1), b(x))],
            Self::SnapshotPart {
                index,
                count,
                bytes,
            } => vec![
                (Value::Int(0), i(4)),
                (Value::Int(1), i(*index)),
                (Value::Int(2), i(*count)),
                (Value::Int(3), b(bytes)),
            ],
        }))
    }

    /// Strict decode; an unknown type is `Ok(None)` (a newer build's object, skipped).
    pub fn decode(bytes: &[u8]) -> Result<Option<Self>, Error> {
        let v = keylet_cbor::decode(bytes)?;
        if keylet_cbor::encode(&v) != bytes {
            return Err(Error::Malformed("q-object"));
        }
        let pairs = codec::pairs(&v)?;
        let t = codec::int(
            pairs
                .first()
                .map(|p| &p.1)
                .ok_or(Error::Malformed("q-object"))?,
        )?;
        let one = || -> Result<Vec<u8>, Error> {
            let f = codec::exact_map(&v, 2)?;
            Ok(codec::bytes(f[1])?.to_vec())
        };
        Ok(Some(match t {
            1 => Self::Genesis(one()?),
            2 => Self::Invite(one()?),
            3 => Self::Enrolment(one()?),
            5 => Self::Control(one()?),
            4 => {
                let f = codec::exact_map(&v, 4)?;
                let (index, count) = (codec::int(f[1])?, codec::int(f[2])?);
                let bytes = codec::bytes(f[3])?.to_vec();
                if count == 0
                    || count > MAX_SNAPSHOT_PARTS
                    || index >= count
                    || bytes.len() > SNAPSHOT_PART
                {
                    return Err(Error::Malformed("snapshot part"));
                }
                Self::SnapshotPart {
                    index,
                    count,
                    bytes,
                }
            }
            _ => return Ok(None),
        }))
    }

    /// Splits a snapshot object into parts of at most [`SNAPSHOT_PART`] bytes.
    pub fn snapshot_parts(snapshot: &[u8]) -> Vec<Self> {
        let chunks: Vec<&[u8]> = if snapshot.is_empty() {
            vec![&[][..]]
        } else {
            snapshot.chunks(SNAPSHOT_PART).collect()
        };
        let count = chunks.len() as u64;
        chunks
            .into_iter()
            .enumerate()
            .map(|(n, c)| Self::SnapshotPart {
                index: n as u64,
                count,
                bytes: c.to_vec(),
            })
            .collect()
    }
}

// ---- wire bodies ----------------------------------------------------------------------

/// Upload request body: `u8 n ‖ n × reader rid ‖ writer rid ‖ segment` with `1 <= n <= 255`.
pub fn encode_upload_body(
    readers: &[[u8; 16]],
    writer: &[u8; 16],
    segment: &[u8],
) -> Result<Vec<u8>, Error> {
    if readers.is_empty() || readers.len() > MAX_READERS || segment.len() > MAX_SEGMENT {
        return Err(Error::Malformed("upload body"));
    }
    let mut out = Vec::with_capacity(1 + RID_LEN * (readers.len() + 1) + segment.len());
    out.push(readers.len() as u8); // at most 255, checked above
    for r in readers {
        out.extend_from_slice(r);
    }
    out.extend_from_slice(writer);
    out.extend_from_slice(segment);
    Ok(out)
}

/// An upload body decoded: `(readers, writer, segment)`.
pub type UploadBody = (Vec<[u8; 16]>, [u8; 16], Vec<u8>);

/// Strict decode of an upload body (used by servers and tests).
pub fn decode_upload_body(body: &[u8]) -> Result<UploadBody, Error> {
    let bad = Error::Malformed("upload body");
    let (&n, rest) = body.split_first().ok_or(bad.clone())?;
    let n = usize::from(n);
    if n == 0 || rest.len() < RID_LEN * (n + 1) {
        return Err(bad);
    }
    let (rids, segment) = rest.split_at(RID_LEN * (n + 1));
    if segment.is_empty() || segment.len() > MAX_SEGMENT {
        return Err(bad);
    }
    let (list, last) = rids.split_at(RID_LEN * n);
    let (chunks, _) = list.as_chunks::<RID_LEN>();
    let readers = chunks.to_vec();
    let writer = rid_of(last)?;
    Ok((readers, writer, segment.to_vec()))
}

fn rid_of(b: &[u8]) -> Result<[u8; 16], Error> {
    b.try_into().map_err(|_| Error::Malformed("reader id"))
}

/// Download response body: `u32 h ‖ h × u64 held ids ‖ (u64 id ‖ u32 len ‖ bytes)…`.
pub fn encode_download_body(held: &[u64], segs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&u32::try_from(held.len()).unwrap_or(u32::MAX).to_be_bytes());
    for h in held {
        out.extend_from_slice(&h.to_be_bytes());
    }
    for (id, bytes) in segs {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(bytes);
    }
    out
}

/// A download decoded: `(held ids, [(id, segment)])`.
pub type DownloadBody = (Vec<u64>, Vec<(u64, Vec<u8>)>);

/// Strict decode of a download body: truncation, oversized segments and trailing bytes fail.
pub fn decode_download_body(body: &[u8]) -> Result<DownloadBody, Error> {
    let bad = Error::Malformed("download body");
    let mut r = Reader { buf: body };
    let h = r.u32().ok_or(bad.clone())? as usize;
    let held_bytes = h.checked_mul(8).ok_or(bad.clone())?;
    if r.buf.len() < held_bytes {
        return Err(bad);
    }
    let mut held = Vec::with_capacity(h);
    for _ in 0..h {
        held.push(r.u64().ok_or(bad.clone())?);
    }
    let mut segs = Vec::new();
    while !r.buf.is_empty() {
        let id = r.u64().ok_or(bad.clone())?;
        let len = r.u32().ok_or(bad.clone())? as usize;
        if len > MAX_SEGMENT || r.buf.len() < len {
            return Err(bad);
        }
        let (seg, rest) = r.buf.split_at(len);
        segs.push((id, seg.to_vec()));
        r.buf = rest;
    }
    Ok((held, segs))
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (a, rest) = self.buf.split_first_chunk::<N>()?;
        self.buf = rest;
        Some(*a)
    }
    fn u32(&mut self) -> Option<u32> {
        self.take::<4>().map(u32::from_be_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.take::<8>().map(u64::from_be_bytes)
    }
}

/// Ack request body: `rid[16] ‖ u64 upto`.
pub fn encode_ack_body(rid: &[u8; 16], upto: u64) -> Vec<u8> {
    let mut out = rid.to_vec();
    out.extend_from_slice(&upto.to_be_bytes());
    out
}

/// Strict decode of an ack body (exactly 24 bytes).
pub fn decode_ack_body(body: &[u8]) -> Result<([u8; 16], u64), Error> {
    let bad = Error::Malformed("ack body");
    let mut r = Reader { buf: body };
    let rid = r.take::<16>().ok_or(bad.clone())?;
    let upto = r.u64().ok_or(bad.clone())?;
    if !r.buf.is_empty() {
        return Err(bad);
    }
    Ok((rid, upto))
}

// ---- proof of work --------------------------------------------------------------------

fn pow_digest(challenge: &[u8], mbid: &[u8; 16], nonce: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(POW_LABEL);
    h.update(challenge);
    h.update(mbid);
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

fn leading_zero_bits(d: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in d {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// True if `SHA-256("keylet/v1/pow" ‖ challenge ‖ mbid ‖ u64be(nonce))` has `bits` leading zero
/// bits.
pub fn pow_ok(challenge: &[u8], mbid: &[u8; 16], nonce: u64, bits: u32) -> bool {
    leading_zero_bits(&pow_digest(challenge, mbid, nonce)) >= bits
}

/// The smallest nonce that satisfies [`pow_ok`]. About `2^bits` hashes; `bits` above 64 never
/// finishes in practice.
pub fn pow_solve(challenge: &[u8], mbid: &[u8; 16], bits: u32) -> u64 {
    (0..=u64::MAX)
        .find(|n| pow_ok(challenge, mbid, *n, bits))
        .unwrap_or(u64::MAX)
}

/// The `Keylet-PoW` header value for a mailbox's first upload (ADR 0003 §14): lowercase hex of
/// `challenge ‖ u64be(nonce)`, with the nonce from [`pow_solve`].
pub fn pow_header(challenge: &[u8], mbid: &[u8; 16], bits: u32) -> String {
    let nonce = pow_solve(challenge, mbid, bits);
    let mut bytes = challenge.to_vec();
    bytes.extend_from_slice(&nonce.to_be_bytes());
    hex_lower(&bytes)
}

/// Lowercase hex.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(D[(b >> 4) as usize] as char);
        out.push(D[(b & 15) as usize] as char);
    }
    out
}

/// Base64url without padding.
pub(crate) fn base64url_nopad(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        let chars = c.len() + 1;
        for i in 0..chars {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

// ---- client state ---------------------------------------------------------------------

/// A segment this device wrote that the server still holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldSegment {
    /// The server's segment id.
    pub id: u64,
    /// The devices it was addressed to.
    pub readers: Vec<DeviceId>,
    /// Per device, the inclusive seq range of records it carries.
    pub ranges: BTreeMap<DeviceId, (u64, u64)>,
}

/// What a device remembers about one mailbox (persisted as sync state key 6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MailboxState {
    /// The last segment id read and acked.
    pub after: u64,
    /// The version vector last announced there.
    pub announced: Option<VersionVector>,
    /// Segments this device wrote that are still held.
    pub held: Vec<HeldSegment>,
}

/// Encodes the per-mailbox state: an array of
/// `[epoch, commit, after, [announced]?, [[id, [readers], [[device, lo, hi]…]]…]]`, ascending,
/// then, when known, a final 32-byte string: the hash of the server URL the cursors belong to.
pub(crate) fn state_to_value(
    m: &BTreeMap<KeyId, MailboxState>,
    server: Option<&[u8; 32]>,
) -> Value {
    Value::Array(
        m.iter()
            .map(|(k, s)| {
                let held = s
                    .held
                    .iter()
                    .map(|h| {
                        Value::Array(vec![
                            codec::int_value(h.id),
                            Value::Array(
                                h.readers.iter().map(|d| Value::Bytes(d.to_vec())).collect(),
                            ),
                            Value::Array(
                                h.ranges
                                    .iter()
                                    .map(|(d, (lo, hi))| {
                                        Value::Array(vec![
                                            Value::Bytes(d.to_vec()),
                                            codec::int_value(*lo),
                                            codec::int_value(*hi),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ])
                    })
                    .collect();
                Value::Array(vec![
                    codec::int_value(u64::from(k.0)),
                    Value::Bytes(k.1.to_vec()),
                    codec::int_value(s.after),
                    Value::Array(s.announced.iter().map(VersionVector::to_value).collect()),
                    Value::Array(held),
                ])
            })
            .chain(server.map(|h| Value::Bytes(h.to_vec())))
            .collect(),
    )
}

/// The decoded mailbox state: per-mailbox entries and the server hash, if recorded.
pub(crate) type StateParts = (BTreeMap<KeyId, MailboxState>, Option<[u8; 32]>);

/// Strict decode of [`state_to_value`]; the caller checks canonical re-encoding.
pub(crate) fn state_from_value(v: &Value) -> Result<StateParts, Error> {
    let bad = Error::Malformed("mailbox state");
    let mut out = BTreeMap::new();
    let mut server = None;
    let all = codec::items(v)?;
    let entries = match all.split_last() {
        Some((Value::Bytes(h), rest)) => {
            server = Some(codec::array::<32>(&Value::Bytes(h.clone()))?);
            rest
        }
        _ => all,
    };
    for e in entries {
        let [epoch, commit, after, announced, held] = codec::items(e)? else {
            return Err(bad);
        };
        let epoch = u32::try_from(codec::int(epoch)?).map_err(|_| bad.clone())?;
        let announced = match codec::items(announced)? {
            [] => None,
            [vv] => Some(VersionVector::from_value(vv)?),
            _ => return Err(bad),
        };
        let mut hs = Vec::new();
        for h in codec::items(held)? {
            let [id, readers, ranges] = codec::items(h)? else {
                return Err(bad);
            };
            let readers = codec::items(readers)?
                .iter()
                .map(codec::array::<16>)
                .collect::<Result<Vec<_>, _>>()?;
            let mut rg = BTreeMap::new();
            for r in codec::items(ranges)? {
                let [d, lo, hi] = codec::items(r)? else {
                    return Err(bad);
                };
                let (lo, hi) = (codec::int(lo)?, codec::int(hi)?);
                if lo == 0 || lo > hi {
                    return Err(bad);
                }
                rg.insert(codec::array::<16>(d)?, (lo, hi));
            }
            hs.push(HeldSegment {
                id: codec::int(id)?,
                readers,
                ranges: rg,
            });
        }
        let state = MailboxState {
            after: codec::int(after)?,
            announced,
            held: hs,
        };
        out.insert((epoch, codec::array::<32>(commit)?), state);
    }
    Ok((out, server))
}

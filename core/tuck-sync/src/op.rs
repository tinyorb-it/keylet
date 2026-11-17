//! Ops, signed ops and op records (ADR 0003 §2).

use crate::{Error, codec, hlc::Hlc, state::SecretValue};
use sha2::{Digest, Sha256};
use tuck_cbor::Value;
use tuck_crypto::{
    DeviceId, DeviceKeys, ED25519_PK_LEN, ED25519_SIG_LEN, ItemId, Kind, Olk, VaultId, aad, open,
    padding, seal, verify_strict,
};
use zeroize::{Zeroize, Zeroizing};

/// Op format version.
pub const OP_VERSION: u64 = 1;
/// Padmé floor for the padded `SignedOp`.
pub const PAD_FLOOR: usize = 256;
/// Domain separation for op signatures.
pub const SIG_CONTEXT: &[u8] = b"tuck/v1/op-sig";
/// Length of a device key-agreement public key (X-Wing).
pub const DKPK_LEN: usize = 1216;
/// Length of the `device_id ‖ seq` prefix of an op record.
pub const RECORD_PREFIX_LEN: usize = 16 + 8;

/// What an op does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    /// 0x01 field writes.
    ItemPut,
    /// 0x04 purge.
    ItemPurge,
    /// 0x10 device add.
    DeviceAdd,
    /// 0x11 device remove.
    DeviceRemove,
    /// 0x12 device lost.
    DeviceLost,
    /// Reserved or unknown: verified, kept, forwarded, no state effect.
    Other(u8),
}

impl OpKind {
    /// The wire code.
    pub fn code(self) -> u8 {
        match self {
            Self::ItemPut => 0x01,
            Self::ItemPurge => 0x04,
            Self::DeviceAdd => 0x10,
            Self::DeviceRemove => 0x11,
            Self::DeviceLost => 0x12,
            Self::Other(c) => c,
        }
    }

    /// From a wire code; anything unassigned is `Other`.
    pub fn from_code(c: u8) -> Self {
        match c {
            0x01 => Self::ItemPut,
            0x04 => Self::ItemPurge,
            0x10 => Self::DeviceAdd,
            0x11 => Self::DeviceRemove,
            0x12 => Self::DeviceLost,
            o => Self::Other(o),
        }
    }
}

/// A device's public record, carried by `device_add`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    /// Device id.
    pub device_id: DeviceId,
    /// Signing public key.
    pub dpk: [u8; ED25519_PK_LEN],
    /// Key-agreement public key (1216 bytes).
    pub dkpk: Vec<u8>,
    /// Network public key.
    pub npk: [u8; ED25519_PK_LEN],
    /// Opaque KDF parameters map.
    pub kdf: Value,
    /// Device metadata envelope (opaque here).
    pub meta: Vec<u8>,
}

impl DeviceRecord {
    /// Checks the shape constraints the decoder enforces.
    pub fn validate(&self) -> Result<(), Error> {
        if self.dkpk.len() != DKPK_LEN {
            return Err(Error::Malformed("dkpk length"));
        }
        if !matches!(self.kdf, Value::Map(_)) {
            return Err(Error::Malformed("kdf"));
        }
        Ok(())
    }
}

/// The typed body of an op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpBody {
    /// Field writes, ascending by field id; `Null` clears.
    ItemPut {
        /// Target item.
        item_id: ItemId,
        /// `(field_id, value)`.
        writes: Vec<(u64, SecretValue)>,
    },
    /// Purge.
    ItemPurge {
        /// Target item.
        item_id: ItemId,
    },
    /// Add a device.
    DeviceAdd(DeviceRecord),
    /// Remove (`lost == false`) or mark lost a device.
    DeviceRemove {
        /// Target device.
        device_id: DeviceId,
        /// Highest seq of the target the remover accepts.
        cutoff: u64,
        /// True for `device_lost`.
        lost: bool,
    },
    /// Unknown kind with its raw body bytes.
    Other {
        /// Wire kind code.
        kind: u8,
        /// Body bytes, uninterpreted.
        raw: Vec<u8>,
    },
}

impl OpBody {
    /// The op kind.
    pub fn kind(&self) -> OpKind {
        match self {
            Self::ItemPut { .. } => OpKind::ItemPut,
            Self::ItemPurge { .. } => OpKind::ItemPurge,
            Self::DeviceAdd(_) => OpKind::DeviceAdd,
            Self::DeviceRemove { lost: false, .. } => OpKind::DeviceRemove,
            Self::DeviceRemove { lost: true, .. } => OpKind::DeviceLost,
            Self::Other { kind, .. } => OpKind::Other(*kind),
        }
    }

    /// True for add/remove/lost.
    pub fn is_device_op(&self) -> bool {
        matches!(self, Self::DeviceAdd(_) | Self::DeviceRemove { .. })
    }

    /// True for put/purge.
    pub fn is_item_op(&self) -> bool {
        matches!(self, Self::ItemPut { .. } | Self::ItemPurge { .. })
    }

    /// Deterministic body bytes (may contain secrets).
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = match self {
            Self::ItemPut { item_id, writes } => Value::Map(vec![
                (Value::Int(0), Value::Bytes(item_id.to_vec())),
                (
                    Value::Int(1),
                    Value::Map(
                        writes
                            .iter()
                            .map(|(f, v)| (codec::int_value(*f), v.get().clone()))
                            .collect(),
                    ),
                ),
            ]),
            Self::ItemPurge { item_id } => {
                Value::Map(vec![(Value::Int(0), Value::Bytes(item_id.to_vec()))])
            }
            Self::DeviceAdd(r) => Value::Map(vec![
                (Value::Int(0), Value::Bytes(r.device_id.to_vec())),
                (Value::Int(1), Value::Bytes(r.dpk.to_vec())),
                (Value::Int(2), Value::Bytes(r.dkpk.clone())),
                (Value::Int(3), Value::Bytes(r.npk.to_vec())),
                (Value::Int(4), r.kdf.clone()),
                (Value::Int(5), Value::Bytes(r.meta.clone())),
            ]),
            Self::DeviceRemove {
                device_id, cutoff, ..
            } => Value::Map(vec![
                (Value::Int(0), Value::Bytes(device_id.to_vec())),
                (Value::Int(1), codec::int_value(*cutoff)),
            ]),
            Self::Other { raw, .. } => return Zeroizing::new(raw.clone()),
        };
        let out = tuck_cbor::encode(&v);
        v.zeroize();
        Zeroizing::new(out)
    }

    /// Strict decode of the body of `kind`.
    pub fn decode(kind: OpKind, bytes: &[u8]) -> Result<Self, Error> {
        if let OpKind::Other(k) = kind {
            return Ok(Self::Other {
                kind: k,
                raw: bytes.to_vec(),
            });
        }
        let v = Zeroizing::new(tuck_cbor::decode(bytes)?);
        match kind {
            OpKind::ItemPut => {
                let f = codec::exact_map(&v, 2)?;
                let item_id = codec::array(f[0])?;
                let mut writes = Vec::new();
                let mut prev: Option<u64> = None;
                for (k, val) in codec::pairs(f[1])? {
                    let id = codec::int(k)?;
                    if prev.is_some_and(|p| p >= id) {
                        return Err(Error::Malformed("field order"));
                    }
                    prev = Some(id);
                    writes.push((id, SecretValue::new(val.clone())));
                }
                if writes.is_empty() {
                    return Err(Error::Malformed("empty item_put"));
                }
                Ok(Self::ItemPut { item_id, writes })
            }
            OpKind::ItemPurge => {
                let f = codec::exact_map(&v, 1)?;
                Ok(Self::ItemPurge {
                    item_id: codec::array(f[0])?,
                })
            }
            OpKind::DeviceAdd => {
                let f = codec::exact_map(&v, 6)?;
                let r = DeviceRecord {
                    device_id: codec::array(f[0])?,
                    dpk: codec::array(f[1])?,
                    dkpk: codec::bytes(f[2])?.to_vec(),
                    npk: codec::array(f[3])?,
                    kdf: f[4].clone(),
                    meta: codec::bytes(f[5])?.to_vec(),
                };
                r.validate()?;
                Ok(Self::DeviceAdd(r))
            }
            OpKind::DeviceRemove | OpKind::DeviceLost => {
                let f = codec::exact_map(&v, 2)?;
                Ok(Self::DeviceRemove {
                    device_id: codec::array(f[0])?,
                    cutoff: codec::int(f[1])?,
                    lost: kind == OpKind::DeviceLost,
                })
            }
            OpKind::Other(_) => Err(Error::Malformed("op kind")),
        }
    }
}

/// An unsigned op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    /// Vault.
    pub vault_id: VaultId,
    /// Key epoch.
    pub epoch: u32,
    /// Author.
    pub device_id: DeviceId,
    /// Author's sequence number, from 1, no gaps.
    pub seq: u64,
    /// Author's HLC at creation.
    pub hlc: Hlc,
    /// What the op does.
    pub body: OpBody,
}

impl Op {
    /// The op kind.
    pub fn kind(&self) -> OpKind {
        self.body.kind()
    }

    /// Deterministic CBOR `{0: v, 1: vault_id, 2: epoch, 3: device_id, 4: seq, 5: hlc, 6: kind,
    /// 7: body}`.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let body = self.body.encode();
        let mut v = Value::Map(vec![
            (Value::Int(0), codec::int_value(OP_VERSION)),
            (Value::Int(1), Value::Bytes(self.vault_id.to_vec())),
            (Value::Int(2), codec::int_value(u64::from(self.epoch))),
            (Value::Int(3), Value::Bytes(self.device_id.to_vec())),
            (Value::Int(4), codec::int_value(self.seq)),
            (Value::Int(5), codec::int_value(self.hlc.0)),
            (
                Value::Int(6),
                codec::int_value(u64::from(self.kind().code())),
            ),
            (Value::Int(7), Value::Bytes(body.to_vec())),
        ]);
        let out = tuck_cbor::encode(&v);
        v.zeroize();
        Zeroizing::new(out)
    }

    /// Strict decode: exact keys and types, fixed lengths, `v == 1`, `seq >= 1`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let v = Zeroizing::new(tuck_cbor::decode(bytes)?);
        let f = codec::exact_map(&v, 8)?;
        if codec::int(f[0])? != OP_VERSION {
            return Err(Error::Malformed("op version"));
        }
        let seq = codec::int(f[4])?;
        if seq == 0 {
            return Err(Error::Malformed("op seq"));
        }
        let kind = OpKind::from_code(
            u8::try_from(codec::int(f[6])?).map_err(|_| Error::Malformed("op kind"))?,
        );
        Ok(Self {
            vault_id: codec::array(f[1])?,
            epoch: u32::try_from(codec::int(f[2])?).map_err(|_| Error::Malformed("epoch"))?,
            device_id: codec::array(f[3])?,
            seq,
            hlc: Hlc(codec::int(f[5])?),
            body: OpBody::decode(kind, codec::bytes(f[7])?)?,
        })
    }
}

/// `"tuck/v1/op-sig" ‖ SHA-256(op_bytes)`: the message the author signs.
pub fn signing_message(op_bytes: &[u8]) -> Vec<u8> {
    let mut m = SIG_CONTEXT.to_vec();
    m.extend_from_slice(&Sha256::digest(op_bytes));
    m
}

/// `Op_bytes ‖ signature`.
pub fn sign_op(keys: &DeviceKeys, op: &Op) -> Zeroizing<Vec<u8>> {
    let mut b = op.encode();
    let sig = keys.sign(&signing_message(&b));
    b.extend_from_slice(&sig);
    b
}

/// Builds the stored/sent record: `device_id ‖ u64be(seq) ‖ Envelope(OpLog, OLK, pad(SignedOp))`.
pub fn seal_record(olk: &Olk, keys: &DeviceKeys, op: &Op) -> Result<Vec<u8>, Error> {
    let signed = sign_op(keys, op);
    let padded = padding::pad(&signed, PAD_FLOOR);
    let env = seal(
        Kind::OpLog,
        olk,
        op.epoch,
        &padded,
        &aad::op(&op.vault_id, &op.device_id, op.seq),
    )?;
    let mut rec = Vec::with_capacity(RECORD_PREFIX_LEN + env.len());
    rec.extend_from_slice(&op.device_id);
    rec.extend_from_slice(&op.seq.to_be_bytes());
    rec.extend_from_slice(&env);
    Ok(rec)
}

/// Splits a record into `(device_id, seq, envelope)` without authenticating anything.
pub fn split_record(record: &[u8]) -> Result<(DeviceId, u64, &[u8]), Error> {
    if record.len() <= RECORD_PREFIX_LEN {
        return Err(Error::Malformed("record"));
    }
    let (head, env) = record.split_at(RECORD_PREFIX_LEN);
    let mut d = [0u8; 16];
    d.copy_from_slice(&head[..16]);
    let mut s = [0u8; 8];
    s.copy_from_slice(&head[16..]);
    Ok((d, u64::from_be_bytes(s), env))
}

/// A decrypted record with its signature split off. Neither the signature nor the op inside has
/// been checked: verify first, then call [`OpenedRecord::decode_op`].
pub struct OpenedRecord {
    /// The record bytes as received.
    pub record: Vec<u8>,
    /// Outer device id.
    pub device_id: DeviceId,
    /// Outer seq.
    pub seq: u64,
    /// The exact signed bytes.
    pub op_bytes: Zeroizing<Vec<u8>>,
    /// The signature over [`signing_message`].
    pub sig: [u8; ED25519_SIG_LEN],
}

impl core::fmt::Debug for OpenedRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OpenedRecord {{ seq: {}, .. }}", self.seq)
    }
}

impl OpenedRecord {
    /// True if the signature verifies under `dpk` (strict).
    pub fn verify(&self, dpk: &[u8; ED25519_PK_LEN]) -> bool {
        verify_strict(dpk, &signing_message(&self.op_bytes), &self.sig).is_ok()
    }

    /// Strict-decodes the op and checks it repeats the outer vault, epoch, device and seq.
    /// Call only after [`OpenedRecord::verify`].
    pub fn decode_op(&self, vault_id: &VaultId, epoch: u32) -> Result<Op, Error> {
        let op = Op::decode(&self.op_bytes)?;
        if op.vault_id != *vault_id
            || op.epoch != epoch
            || op.device_id != self.device_id
            || op.seq != self.seq
        {
            return Err(Error::HeaderMismatch);
        }
        Ok(op)
    }
}

/// Opens a record: AEAD under `olk` with the AAD rebuilt from the outer header, unpad, split the
/// signature. The op is not decoded here (verify, then [`OpenedRecord::decode_op`]).
pub fn open_record(
    olk: &Olk,
    vault_id: &VaultId,
    epoch: u32,
    record: &[u8],
) -> Result<OpenedRecord, Error> {
    let (device_id, seq, env) = split_record(record)?;
    let padded = open(
        Kind::OpLog,
        olk,
        epoch,
        env,
        &aad::op(vault_id, &device_id, seq),
    )?;
    let signed = padding::unpad(&padded, PAD_FLOOR)?;
    let split = signed
        .len()
        .checked_sub(ED25519_SIG_LEN)
        .ok_or(Error::Malformed("signed op"))?;
    let (op_bytes, sig) = signed.split_at(split);
    let mut s = [0u8; ED25519_SIG_LEN];
    s.copy_from_slice(sig);
    Ok(OpenedRecord {
        record: record.to_vec(),
        device_id,
        seq,
        op_bytes: Zeroizing::new(op_bytes.to_vec()),
        sig: s,
    })
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::*;

    pub fn keys(n: u8) -> DeviceKeys {
        let mut b = [0u8; 96];
        for (i, x) in b.iter_mut().enumerate() {
            *x = n.wrapping_mul(31).wrapping_add(i as u8);
        }
        DeviceKeys::from_secret_bytes(&b)
    }

    pub fn olk(n: u8) -> Olk {
        Olk::from_bytes([n; 32])
    }

    pub fn record_for(k: &DeviceKeys, id: DeviceId) -> DeviceRecord {
        DeviceRecord {
            device_id: id,
            dpk: k.dpk(),
            dkpk: k.dkpk().as_bytes().to_vec(),
            npk: k.npk(),
            kdf: Value::Map(vec![(Value::Int(0), Value::Int(1))]),
            meta: vec![1, 2, 3],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::*;
    use super::*;

    const V: VaultId = [7; 16];
    const D: DeviceId = [3; 16];

    fn put_op(seq: u64) -> Op {
        Op {
            vault_id: V,
            epoch: 1,
            device_id: D,
            seq,
            hlc: Hlc::from_ms(1000),
            body: OpBody::ItemPut {
                item_id: [5; 16],
                writes: vec![
                    (0, SecretValue::new(Value::Int(0))),
                    (18, SecretValue::new(Value::Text("pw".into()))),
                    (1 << 40, SecretValue::new(Value::Null)),
                ],
            },
        }
    }

    #[test]
    fn op_round_trips_for_every_kind() {
        let k = keys(1);
        let bodies = vec![
            put_op(1).body,
            OpBody::ItemPurge { item_id: [1; 16] },
            OpBody::DeviceAdd(record_for(&k, D)),
            OpBody::DeviceRemove {
                device_id: [9; 16],
                cutoff: 4,
                lost: false,
            },
            OpBody::DeviceRemove {
                device_id: [9; 16],
                cutoff: 0,
                lost: true,
            },
            OpBody::Other {
                kind: 0x14,
                raw: vec![1, 2, 3],
            },
        ];
        for body in bodies {
            let op = Op { body, ..put_op(2) };
            let bytes = op.encode();
            assert_eq!(Op::decode(&bytes).unwrap(), op);
        }
    }

    #[test]
    fn strict_rejection() {
        let good = put_op(1);
        let bytes = good.encode();
        let v = tuck_cbor::decode(&bytes).unwrap();
        let Value::Map(m) = v else { panic!() };
        let with = |idx: usize, nv: Value| {
            let mut m2 = m.clone();
            m2[idx].1 = nv;
            tuck_cbor::encode(&Value::Map(m2))
        };
        assert!(Op::decode(&with(0, Value::Int(2))).is_err(), "version");
        assert!(
            Op::decode(&with(1, Value::Bytes(vec![0; 15]))).is_err(),
            "vault len"
        );
        assert!(
            Op::decode(&with(2, Value::Int(1 << 33))).is_err(),
            "epoch range"
        );
        assert!(
            Op::decode(&with(3, Value::Text("x".into()))).is_err(),
            "type"
        );
        assert!(Op::decode(&with(4, Value::Int(0))).is_err(), "seq 0");
        assert!(Op::decode(&with(6, Value::Int(300))).is_err(), "kind range");
        assert!(Op::decode(&with(7, Value::Int(1))).is_err(), "body type");
        // extra key, missing key
        let mut extra = m.clone();
        extra.push((Value::Int(8), Value::Null));
        assert!(Op::decode(&tuck_cbor::encode(&Value::Map(extra))).is_err());
        assert!(Op::decode(&tuck_cbor::encode(&Value::Map(m[..7].to_vec()))).is_err());
        // body rules
        let bad_body = |b: Value| with(7, Value::Bytes(tuck_cbor::encode(&b)));
        assert!(
            Op::decode(&bad_body(Value::Map(vec![(
                Value::Int(0),
                Value::Bytes(vec![1; 16])
            )])))
            .is_err()
        );
        let empty_put = Value::Map(vec![
            (Value::Int(0), Value::Bytes(vec![1; 16])),
            (Value::Int(1), Value::Map(vec![])),
        ]);
        assert!(Op::decode(&bad_body(empty_put)).is_err());
        assert!(Op::decode(&with(7, Value::Bytes(vec![0xff]))).is_err());
        // trailing bytes
        let mut t = bytes.to_vec();
        t.push(0);
        assert!(Op::decode(&t).is_err());
        // device_add with short dkpk
        let k = keys(1);
        let mut r = record_for(&k, D);
        r.dkpk.pop();
        let ad = Op {
            body: OpBody::DeviceAdd(r),
            ..put_op(1)
        };
        assert!(Op::decode(&ad.encode()).is_err());
    }

    #[test]
    fn unknown_kinds_decode_as_other() {
        let op = Op {
            body: OpBody::Other {
                kind: 0x20,
                raw: vec![0xde, 0xad],
            },
            ..put_op(1)
        };
        let back = Op::decode(&op.encode()).unwrap();
        assert_eq!(back.kind(), OpKind::Other(0x20));
    }

    #[test]
    fn sign_verify_and_record_round_trip() {
        let k = keys(1);
        let olk = olk(4);
        let op = put_op(3);
        let rec = seal_record(&olk, &k, &op).unwrap();
        let o = open_record(&olk, &V, 1, &rec).unwrap();
        assert_eq!(o.decode_op(&V, 1).unwrap(), op);
        assert!(o.verify(&k.dpk()));
        assert!(!o.verify(&keys(2).dpk()));
        assert_eq!(&rec[..16], &D);
        assert_eq!(&rec[16..24], &3u64.to_be_bytes());
    }

    #[test]
    fn wrong_olk_vault_or_epoch_is_rejected() {
        let k = keys(1);
        let rec = seal_record(&olk(4), &k, &put_op(1)).unwrap();
        assert!(open_record(&olk(5), &V, 1, &rec).is_err());
        assert!(open_record(&olk(4), &[8; 16], 1, &rec).is_err());
        assert!(open_record(&olk(4), &V, 2, &rec).is_err());
    }

    #[test]
    fn relabelled_outer_device_or_seq_is_rejected() {
        let k = keys(1);
        let rec = seal_record(&olk(4), &k, &put_op(1)).unwrap();
        let mut a = rec.clone();
        a[0] ^= 1;
        assert!(open_record(&olk(4), &V, 1, &a).is_err());
        let mut b = rec.clone();
        b[23] ^= 1;
        assert!(open_record(&olk(4), &V, 1, &b).is_err());
        // A record whose envelope AAD matches its outer header but whose inner op disagrees.
        let op = put_op(1);
        let signed = sign_op(&k, &op);
        let padded = padding::pad(&signed, PAD_FLOOR);
        let other_dev = [9u8; 16];
        let env = seal(
            Kind::OpLog,
            &olk(4),
            1,
            &padded,
            &aad::op(&V, &other_dev, 1),
        )
        .unwrap();
        let mut forged = other_dev.to_vec();
        forged.extend_from_slice(&1u64.to_be_bytes());
        forged.extend_from_slice(&env);
        let o = open_record(&olk(4), &V, 1, &forged).unwrap();
        assert!(o.verify(&k.dpk()));
        assert_eq!(o.decode_op(&V, 1).unwrap_err(), Error::HeaderMismatch);
    }

    #[test]
    fn flipping_any_byte_is_rejected() {
        let k = keys(1);
        let rec = seal_record(&olk(4), &k, &put_op(1)).unwrap();
        for i in 0..rec.len() {
            let mut t = rec.clone();
            t[i] ^= 0x01;
            assert!(open_record(&olk(4), &V, 1, &t).is_err(), "byte {i}");
        }
        assert!(open_record(&olk(4), &V, 1, &rec[..rec.len() - 1]).is_err());
        assert!(open_record(&olk(4), &V, 1, &rec[..10]).is_err());
        assert!(open_record(&olk(4), &V, 1, &[]).is_err());
    }

    #[test]
    fn record_is_padded() {
        let k = keys(1);
        let rec = seal_record(
            &olk(4),
            &k,
            &Op {
                body: OpBody::ItemPurge { item_id: [1; 16] },
                ..put_op(1)
            },
        )
        .unwrap();
        // 24 prefix + 9 header + 24 nonce + 256 padded + 16 tag
        assert_eq!(rec.len(), 24 + 9 + 24 + 256 + 16);
    }
}

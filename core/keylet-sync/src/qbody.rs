//! Op v3 bodies on a q-chain and the snapshot object (ADR 0013 clean cutover, build step 3b).
//!
//! Step 3a fixed the op v3 envelope (`Op_bytes(v = 3) ‖ HSig 0x02`), `q_enrol` and `kit_set`.
//! This module gives every other kind a q-chain carries its body, in one typed [`QBody`]:
//!
//! | kind | body (exact CBOR map) | admin block (0x03, ASKq) |
//! |---|---|---|
//! | 0x01 `item_put`, 0x04 `item_purge` | as op v1 | no |
//! | 0x10 `device_add` | `{0: device_id, 1: DPK, 2: [alg ‖ key], 3: HSig}` | yes |
//! | 0x11 `device_remove`, 0x12 `device_lost` | `{0: target, 1: cutoff, 2: origin, 3: HSig}` | yes |
//! | 0x13 `password_change` | (3e-4) `{0: [[device_id, delivery]], 1: HSig}` | yes |
//! | 0x17 `history_purge` | `{0: unsigned v1 body, 1: HSig}` | yes |
//! | 0x18 `device_wipe` | `{0: target, 1: HSig}` | yes |
//! | 0x1D `q_enrol` | (3a) `{0: device_id, 1: [alg ‖ key], 2: HSig}` | yes |
//! | 0x1E `kit_set` | (3a) `{0: RPK, 1: HSig}` | yes |
//! | 0x1F `q_taint` | `{0: target, 1: HSig}` | yes |
//! | 0x20 `q_carry` | `{0: [carry write]}` | no |
//! | 0x21 `q_vk_rotate` | `{0: epoch, 1: commit, 2: [excluded device_id], 3: [[device_id, delivery]]}` | no |
//! | 0x22 `q_vk_grant` | `{0: device_id, 1: [[epoch, commit]], 2: delivery}` | no |
//!
//! `origin` of a removal is `0` (the remover's own old-chain removal re-issued at enrolment, CU4)
//! or the 32-byte `chain_id` of the chain the removal was first made on (native, or relayed from
//! another chain, CU8). A carry write is `[item_id, field, hlc, device, value, src]` with `src`
//! 0 for a write made on the old chain and 1 for one made on a q-chain (CU9: only q-chain writes
//! are voided by a cutoff-0 removal of their author on the new chain).
//!
//! Every admin block signs [`QOp::admin_content`] under `keylet/v2/admin-sig`; the op block
//! signs the whole op under `keylet/v2/op-sig` (3a).

use crate::op::{OpBody, OpKind, PurgeScope};
use crate::qchain::{
    ChainId, GenesisBody, QKeys, QOp, QSignerKeys, QSlot, SnapshotRef, admin_qop, canonical,
    kind as qkind, sign_qop, split_admin_body, split_qop, verify_admin_block, verify_qop,
};
use crate::state::{SETTINGS_ITEM_ID, SecretValue};
use crate::{Error, codec, hlc::Hlc};
use keylet_cbor::Value;
use keylet_crypto::{
    AdminKeyQ, DeviceId, DeviceKeys, DevicePqKey, ED25519_PK_LEN, FrodoPublicKey, ItemId, SigBlock,
    XWingPublicKey,
};
use sha2::{Digest, Sha256};

/// A signing key's fingerprint: SHA-256 of its ML-DSA-65 public key ([`QKeys::fingerprint`]).
pub type KeyFp = [u8; 32];

/// Most writes in one carry record or snapshot.
pub const MAX_CARRY_WRITES: usize = 65_536;
/// Most deliveries in one `q_vk_rotate`, and most excluded devices it lists.
pub const MAX_ROTATE_DELIVERIES: usize = 1024;
/// Most keys one `q_vk_grant` gives.
pub const MAX_GRANT_KEYS: usize = 4096;
/// Largest delivery accepted in a key op (a Sealed 0x10 of [`MAX_GRANT_KEYS`] entries).
const MAX_DELIVERY_LEN: usize = 5 + 1120 + 16 + 36 * MAX_GRANT_KEYS;
/// Largest delivery in a q `password_change` (a Sealed 0x11 of up to four payload entries).
pub const MAX_PW_DELIVERY_LEN: usize = 8192;
/// Snapshot object format version.
pub const SNAPSHOT_VERSION: u64 = 1;
/// Largest sealed `meta` a q `device_add` may carry (as the old chain's device record).
pub const MAX_ADD_META: usize = 4096;

fn int(n: u64) -> Value {
    codec::int_value(n)
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// An admin block and the content it signs.
pub type AdminPart = (SigBlock, Vec<u8>);

/// Where a q-chain removal was first made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RemoveOrigin {
    /// The remover's own old-chain removal, re-issued at its enrolment (CU4).
    Old,
    /// First made on this chain (native) or relayed from the chain named (CU8).
    Chain(ChainId),
}

/// One field write carried into a chain (CU5) or held by a snapshot, with its original id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarryWrite {
    /// The item.
    pub item_id: ItemId,
    /// The field.
    pub field: u64,
    /// The original write's HLC.
    pub hlc: Hlc,
    /// The original write's author (CU9 provenance).
    pub device: DeviceId,
    /// The value.
    pub value: SecretValue,
    /// True if the write was made on the old chain (judged by old-chain cuts, CU9).
    pub old: bool,
}

impl CarryWrite {
    /// The identity a carry or snapshot is deduplicated by: item, field and write id.
    pub fn key(&self) -> (ItemId, u64, Hlc, DeviceId) {
        (self.item_id, self.field, self.hlc, self.device)
    }

    fn to_value(&self) -> Value {
        Value::Array(vec![
            bytes(&self.item_id),
            int(self.field),
            int(self.hlc.0),
            bytes(&self.device),
            self.value.get().clone(),
            int(u64::from(!self.old)),
        ])
    }

    fn from_value(v: &Value) -> Result<Self, Error> {
        let [item, field, hlc, device, value, src] = codec::items(v)? else {
            return Err(Error::Malformed("carry write"));
        };
        let old = match codec::int(src)? {
            0 => true,
            1 => false,
            _ => return Err(Error::Malformed("carry write source")),
        };
        Ok(Self {
            item_id: codec::array(item)?,
            field: codec::int(field)?,
            hlc: Hlc(codec::int(hlc)?),
            device: codec::array(device)?,
            value: SecretValue::new(value.clone()),
            old,
        })
    }
}

fn writes_value(w: &[CarryWrite]) -> Value {
    Value::Array(w.iter().map(CarryWrite::to_value).collect())
}

fn writes_from(v: &Value) -> Result<Vec<CarryWrite>, Error> {
    let list = codec::items(v)?;
    if list.len() > MAX_CARRY_WRITES {
        return Err(Error::Malformed("too many writes"));
    }
    list.iter().map(CarryWrite::from_value).collect()
}

/// The typed body of a q-chain op (admin blocks stripped once verified).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QBody {
    /// `q_enrol` (0x1D): the author joins the chain with these keys (CU2).
    Enrol {
        /// Its new keys.
        keys: QKeys,
    },
    /// `device_add` (0x10): a device paired onto the chain by a crossed sponsor (V10).
    Add {
        /// The new device.
        device_id: DeviceId,
        /// Its Ed25519 DPK.
        dpk: [u8; ED25519_PK_LEN],
        /// Its ML-DSA-65 and X-Wing keys.
        keys: QKeys,
        /// Its name, platform and model, sealed by the sponsor under the chain's genesis key
        /// (ADR 0013 build note 3e-1; the ADR 0003 `meta` seal). Empty: none (body key 3 is then
        /// absent and the admin block is key 3).
        meta: Vec<u8>,
    },
    /// `device_remove` (0x11) or `device_lost` (0x12).
    Remove {
        /// The removed device.
        target: DeviceId,
        /// Highest seq of the target on this chain the remover accepts.
        cutoff: u64,
        /// Where the removal was first made.
        origin: RemoveOrigin,
        /// `device_lost`.
        lost: bool,
    },
    /// `q_taint` (0x1F, CU6b): the target was removed in the writer's old view when it first
    /// crossed. Removes no one; lowers chains the target authored to fallback rank.
    Taint {
        /// The tainted device.
        target: DeviceId,
    },
    /// `device_wipe` (0x18): orders the target to erase its local vault (ADR 0008).
    Wipe {
        /// The device to wipe.
        target: DeviceId,
    },
    /// `item_put` (0x01), as op v1.
    ItemPut {
        /// Item.
        item_id: ItemId,
        /// `(field, value)` ascending.
        writes: Vec<(u64, SecretValue)>,
    },
    /// `item_purge` (0x04), as op v1: a tombstone, whatever record brought the item in (V7).
    ItemPurge {
        /// Item.
        item_id: ItemId,
    },
    /// `password_change` (0x13, ADR 0003 §13 on a q-chain; build note 3e-4): one sealed
    /// payload per recipient, to its q DKPK, under ASKq.
    PasswordChange {
        /// `(recipient, Sealed 0x11)`, ascending by recipient, unique.
        deliveries: Vec<(DeviceId, Vec<u8>)>,
    },
    /// `history_purge` (0x17, ADR 0010) with the v1 scope.
    HistoryPurge {
        /// What it removes.
        scope: PurgeScope,
    },
    /// `kit_set` (0x1E, V6): the author's Recovery Kit public keys.
    Kit {
        /// RPK (X-Wing).
        rpk: Vec<u8>,
        /// FPK (FrodoKEM-976-SHAKE, ADR 0013 Phase 4, B8): present on every Kit made since
        /// Phase 4, which members then seal to with suite 0x02. `None` for a Kit made before;
        /// the app asks for a new one.
        fpk: Option<Vec<u8>>,
    },
    /// `q_carry` (0x20, CU5): the author's own content, write ids kept.
    Carry {
        /// The writes.
        writes: Vec<CarryWrite>,
    },
    /// `q_vk_rotate` (0x21, ADR 0013 QK2): a new vault key at `epoch`, named by `commit`,
    /// delivered to each listed device. `excluded` is every device the author counted removed on
    /// the chain when it made the key (QK5: a removed device not listed may still hold it).
    Rotate {
        /// The new key's epoch (≥ 1).
        epoch: u32,
        /// `q_vk_commit` of the new key.
        commit: [u8; 32],
        /// Devices counted removed by the author, ascending, unique.
        excluded: Vec<DeviceId>,
        /// `(recipient, Sealed 0x10)`, ascending by recipient, unique.
        deliveries: Vec<(DeviceId, Vec<u8>)>,
    },
    /// `q_vk_grant` (0x22, QK7): existing keys of the chain delivered to one device.
    Grant {
        /// The recipient.
        device_id: DeviceId,
        /// `(epoch, commit)` of each key, strictly ascending, not empty.
        keys: Vec<(u32, [u8; 32])>,
        /// Sealed 0x10 with the keys in that order.
        delivery: Vec<u8>,
    },
}

impl QBody {
    /// The op kind code.
    pub fn kind(&self) -> u8 {
        match self {
            Self::Enrol { .. } => qkind::Q_ENROL,
            Self::Add { .. } => OpKind::DeviceAdd.code(),
            Self::Remove { lost: false, .. } => OpKind::DeviceRemove.code(),
            Self::Remove { lost: true, .. } => OpKind::DeviceLost.code(),
            Self::Taint { .. } => qkind::Q_TAINT,
            Self::Wipe { .. } => OpKind::DeviceWipe.code(),
            Self::ItemPut { .. } => OpKind::ItemPut.code(),
            Self::ItemPurge { .. } => OpKind::ItemPurge.code(),
            Self::HistoryPurge { .. } => OpKind::HistoryPurge.code(),
            Self::PasswordChange { .. } => OpKind::PasswordChange.code(),
            Self::Kit { .. } => qkind::KIT_SET,
            Self::Carry { .. } => qkind::Q_CARRY,
            Self::Rotate { .. } => qkind::Q_VK_ROTATE,
            Self::Grant { .. } => qkind::Q_VK_GRANT,
        }
    }

    /// QK4: item content (edits and carries) is written under the writer's current key; every
    /// other record (membership, removals, taints, wipes, purges, the Kit, key ops: ids and public
    /// keys only) under the chain's genesis key, which every device that opened the chain holds,
    /// so removals, purges and wipes can still be relayed between chains (CU8, V7).
    pub fn is_content(&self) -> bool {
        matches!(self, Self::ItemPut { .. } | Self::Carry { .. })
    }

    /// True if the body carries an 0x03 block by ASKq (every membership, removal, purge, wipe
    /// and Kit record; never item content).
    pub fn is_admin(&self) -> bool {
        !matches!(
            self,
            Self::ItemPut { .. }
                | Self::ItemPurge { .. }
                | Self::Carry { .. }
                | Self::Rotate { .. }
                | Self::Grant { .. }
        )
    }

    /// What a relay is deduplicated by (CU8, V7): the kind and the body. Two removals of one
    /// device with different cutoffs or origins are different records.
    pub fn relay_key(&self) -> Vec<u8> {
        let mut k = vec![self.kind()];
        k.extend(keylet_cbor::encode(&Value::Map(
            self.unsigned_pairs(&[0; 16]),
        )));
        k
    }

    /// The body's entries without the admin block (what the admin block signs), as written by
    /// `author` (only an enrolment names its author in the body).
    pub fn unsigned_pairs(&self, author: &DeviceId) -> Vec<(Value, Value)> {
        let p = |i: u64, v: Value| (int(i), v);
        match self {
            Self::Enrol { keys } => vec![p(0, bytes(author)), p(1, keys.to_value())],
            Self::Add {
                device_id,
                dpk,
                keys,
                meta,
            } => {
                let mut v = vec![
                    p(0, bytes(device_id)),
                    p(1, bytes(dpk)),
                    p(2, keys.to_value()),
                ];
                if !meta.is_empty() {
                    v.push(p(3, bytes(meta)));
                }
                v
            }
            Self::Remove {
                target,
                cutoff,
                origin,
                ..
            } => vec![
                p(0, bytes(target)),
                p(1, int(*cutoff)),
                p(
                    2,
                    match origin {
                        RemoveOrigin::Old => int(0),
                        RemoveOrigin::Chain(c) => bytes(c),
                    },
                ),
            ],
            Self::Taint { target } | Self::Wipe { target } => vec![p(0, bytes(target))],
            Self::HistoryPurge { scope } => {
                let v1 = OpBody::HistoryPurge {
                    scope: scope.clone(),
                    admin_sig: None,
                };
                vec![p(0, bytes(&v1.encode()))]
            }
            Self::Kit { rpk, fpk: None } => vec![p(0, bytes(rpk))],
            Self::Kit {
                rpk,
                fpk: Some(fpk),
            } => vec![p(0, bytes(rpk)), p(1, bytes(fpk))],
            Self::PasswordChange { deliveries } => vec![p(
                0,
                Value::Array(
                    deliveries
                        .iter()
                        .map(|(d, b)| Value::Array(vec![bytes(d), bytes(b)]))
                        .collect(),
                ),
            )],
            Self::Carry { writes } => vec![p(0, writes_value(writes))],
            Self::ItemPut { item_id, writes } => {
                let v1 = OpBody::ItemPut {
                    item_id: *item_id,
                    writes: writes.clone(),
                };
                match keylet_cbor::decode(&v1.encode()) {
                    Ok(Value::Map(m)) => m,
                    _ => unreachable!("op v1 bodies are maps"),
                }
            }
            Self::ItemPurge { item_id } => vec![p(0, bytes(item_id))],
            Self::Rotate {
                epoch,
                commit,
                excluded,
                deliveries,
            } => vec![
                p(0, int(u64::from(*epoch))),
                p(1, bytes(commit)),
                p(2, Value::Array(excluded.iter().map(|d| bytes(d)).collect())),
                p(
                    3,
                    Value::Array(
                        deliveries
                            .iter()
                            .map(|(d, b)| Value::Array(vec![bytes(d), bytes(b)]))
                            .collect(),
                    ),
                ),
            ],
            Self::Grant {
                device_id,
                keys,
                delivery,
            } => vec![
                p(0, bytes(device_id)),
                p(
                    1,
                    Value::Array(
                        keys.iter()
                            .map(|(e, c)| Value::Array(vec![int(u64::from(*e)), bytes(c)]))
                            .collect(),
                    ),
                ),
                p(2, bytes(delivery)),
            ],
        }
    }

    /// Strict decode of a q-op body of `kind` written by `author`. Returns the body and its admin
    /// block (unverified) with the content it signs.
    pub fn decode(op: &QOp) -> Result<(Self, Option<AdminPart>), Error> {
        let k = op.kind;
        let admin = |n: usize| -> Result<(Vec<(Value, Value)>, AdminPart), Error> {
            let (pairs, block) = split_admin_body(&op.body, n)?;
            let content = op.admin_content(keylet_cbor::encode(&Value::Map(pairs.clone())));
            Ok((pairs, (block, content)))
        };
        let id = |v: &Value| codec::array::<16>(v);
        let body = match k {
            qkind::Q_ENROL => {
                let (p, a) = admin(3)?;
                let device: DeviceId = id(&p[0].1)?;
                if device != op.device_id {
                    return Err(Error::Malformed("enrolment for another device"));
                }
                return Ok((
                    Self::Enrol {
                        keys: QKeys::from_value(&p[1].1)?,
                    },
                    Some(a),
                ));
            }
            0x10 => {
                // Key 3 (sealed meta, build note 3e-1) is optional; the admin block is last.
                let n = match canonical(&op.body)? {
                    Value::Map(m) => m.len(),
                    _ => return Err(Error::Malformed("q device_add")),
                };
                let (p, a) = admin(if n == 5 { 5 } else { 4 })?;
                let meta = match p.get(3) {
                    Some((Value::Int(3), v)) => {
                        let m = codec::bytes(v)?.to_vec();
                        if m.is_empty() || m.len() > MAX_ADD_META {
                            return Err(Error::Malformed("q device_add meta"));
                        }
                        m
                    }
                    Some(_) => return Err(Error::Malformed("q device_add")),
                    None => Vec::new(),
                };
                return Ok((
                    Self::Add {
                        device_id: id(&p[0].1)?,
                        dpk: codec::array(&p[1].1)?,
                        keys: QKeys::from_value(&p[2].1)?,
                        meta,
                    },
                    Some(a),
                ));
            }
            0x11 | 0x12 => {
                let (p, a) = admin(4)?;
                let origin = match &p[2].1 {
                    Value::Int(0) => RemoveOrigin::Old,
                    v => RemoveOrigin::Chain(codec::array(v)?),
                };
                return Ok((
                    Self::Remove {
                        target: id(&p[0].1)?,
                        cutoff: codec::int(&p[1].1)?,
                        origin,
                        lost: k == 0x12,
                    },
                    Some(a),
                ));
            }
            qkind::Q_TAINT | 0x18 => {
                let (p, a) = admin(2)?;
                let target = id(&p[0].1)?;
                let b = if k == 0x18 {
                    Self::Wipe { target }
                } else {
                    Self::Taint { target }
                };
                return Ok((b, Some(a)));
            }
            0x17 => {
                let (p, a) = admin(2)?;
                let OpBody::HistoryPurge {
                    scope,
                    admin_sig: None,
                } = OpBody::decode(OpKind::HistoryPurge, codec::bytes(&p[0].1)?)?
                else {
                    return Err(Error::Malformed("q history_purge"));
                };
                let ok = match &scope {
                    PurgeScope::All { floor } | PurgeScope::Items { floor, .. } => *floor <= op.hlc,
                    PurgeScope::Field { floor, .. } => *floor <= (op.hlc, op.device_id),
                };
                if !ok {
                    return Err(Error::Malformed("purge floor"));
                }
                return Ok((Self::HistoryPurge { scope }, Some(a)));
            }
            0x13 => {
                let (p, a) = admin(2)?;
                let dl = codec::items(&p[0].1)?;
                if dl.is_empty() || dl.len() > crate::op::MAX_DELIVERIES {
                    return Err(Error::Malformed("q password_change deliveries"));
                }
                let mut deliveries: Vec<(DeviceId, Vec<u8>)> = Vec::new();
                for e in dl {
                    let [d, b] = codec::items(e)? else {
                        return Err(Error::Malformed("q password_change delivery"));
                    };
                    let d: DeviceId = id(d)?;
                    let b = codec::bytes(b)?;
                    if deliveries.last().is_some_and(|(l, _)| *l >= d)
                        || d == op.device_id
                        || b.is_empty()
                        || b.len() > MAX_PW_DELIVERY_LEN
                    {
                        return Err(Error::Malformed("q password_change delivery"));
                    }
                    deliveries.push((d, b.to_vec()));
                }
                return Ok((Self::PasswordChange { deliveries }, Some(a)));
            }
            qkind::KIT_SET => {
                // `{0: RPK, 1: admin}` before Phase 4, `{0: RPK, 1: FPK, 2: admin}` since.
                let n = canonical(&op.body)
                    .ok()
                    .and_then(|v| codec::pairs(&v).ok().map(|p| p.len()))
                    .unwrap_or(0);
                let (p, a) = admin(if n == 3 { 3 } else { 2 })?;
                let rpk = codec::bytes(&p[0].1)?.to_vec();
                if XWingPublicKey::from_bytes(&rpk).is_err() {
                    return Err(Error::Malformed("rpk"));
                }
                let fpk = match p.get(1) {
                    Some((_, v)) => {
                        let fpk = codec::bytes(v)?.to_vec();
                        if FrodoPublicKey::from_bytes(&fpk).is_err() {
                            return Err(Error::Malformed("fpk"));
                        }
                        Some(fpk)
                    }
                    None => None,
                };
                return Ok((Self::Kit { rpk, fpk }, Some(a)));
            }
            qkind::Q_CARRY => {
                let v = canonical(&op.body)?;
                let f = codec::exact_map(&v, 1)?;
                let writes = writes_from(f[0])?;
                if writes.is_empty() {
                    return Err(Error::Malformed("empty carry"));
                }
                Self::Carry { writes }
            }
            qkind::Q_VK_ROTATE => {
                let v = canonical(&op.body)?;
                let f = codec::exact_map(&v, 4)?;
                let epoch = u32::try_from(codec::int(f[0])?)
                    .map_err(|_| Error::Malformed("rotate epoch"))?;
                if epoch == 0 {
                    return Err(Error::Malformed("rotate epoch"));
                }
                let mut excluded: Vec<DeviceId> = Vec::new();
                let ex = codec::items(f[2])?;
                if ex.len() > MAX_ROTATE_DELIVERIES {
                    return Err(Error::Malformed("rotate excluded"));
                }
                for d in ex {
                    let d: DeviceId = id(d)?;
                    if excluded.last().is_some_and(|l| *l >= d) {
                        return Err(Error::Malformed("rotate excluded order"));
                    }
                    excluded.push(d);
                }
                let dl = codec::items(f[3])?;
                if dl.len() > MAX_ROTATE_DELIVERIES {
                    return Err(Error::Malformed("rotate deliveries"));
                }
                let mut deliveries: Vec<(DeviceId, Vec<u8>)> = Vec::new();
                for e in dl {
                    let [d, b] = codec::items(e)? else {
                        return Err(Error::Malformed("rotate delivery"));
                    };
                    let d: DeviceId = id(d)?;
                    let b = codec::bytes(b)?;
                    if deliveries.last().is_some_and(|(l, _)| *l >= d) || b.len() > MAX_DELIVERY_LEN
                    {
                        return Err(Error::Malformed("rotate delivery"));
                    }
                    deliveries.push((d, b.to_vec()));
                }
                Self::Rotate {
                    epoch,
                    commit: codec::array(f[1])?,
                    excluded,
                    deliveries,
                }
            }
            qkind::Q_VK_GRANT => {
                let v = canonical(&op.body)?;
                let f = codec::exact_map(&v, 3)?;
                let ks = codec::items(f[1])?;
                if ks.is_empty() || ks.len() > MAX_GRANT_KEYS {
                    return Err(Error::Malformed("grant keys"));
                }
                let mut keys: Vec<(u32, [u8; 32])> = Vec::new();
                for k in ks {
                    let [e, c] = codec::items(k)? else {
                        return Err(Error::Malformed("grant key"));
                    };
                    let e = u32::try_from(codec::int(e)?)
                        .map_err(|_| Error::Malformed("grant epoch"))?;
                    let k = (e, codec::array::<32>(c)?);
                    if e == 0 || keys.last().is_some_and(|l| *l >= k) {
                        return Err(Error::Malformed("grant key order"));
                    }
                    keys.push(k);
                }
                let delivery = codec::bytes(f[2])?;
                if delivery.len() > MAX_DELIVERY_LEN {
                    return Err(Error::Malformed("grant delivery"));
                }
                Self::Grant {
                    device_id: id(f[0])?,
                    keys,
                    delivery: delivery.to_vec(),
                }
            }
            0x01 => match OpBody::decode(OpKind::ItemPut, &op.body)? {
                OpBody::ItemPut { item_id, writes } => Self::ItemPut { item_id, writes },
                _ => unreachable!(),
            },
            0x04 => match OpBody::decode(OpKind::ItemPurge, &op.body)? {
                OpBody::ItemPurge { item_id } => Self::ItemPurge { item_id },
                _ => unreachable!(),
            },
            _ => return Err(Error::Malformed("kind not allowed on a q-chain")),
        };
        Ok((body, None))
    }

    /// Signs this body as the op of `slot`: `ask` is needed exactly when [`Self::is_admin`].
    pub fn sign(
        &self,
        slot: &QSlot,
        ask: Option<&AdminKeyQ>,
        keys: &DeviceKeys,
        pq: &DevicePqKey,
    ) -> Result<Vec<u8>, Error> {
        let pairs = self.unsigned_pairs(&slot.device_id);
        if self.is_admin() {
            let ask = ask.ok_or(Error::NoAdminKey)?;
            let n = pairs.len() as i128;
            admin_qop(slot, self.kind(), pairs, n, ask, keys, pq)
        } else {
            sign_qop(
                &slot.op(self.kind(), keylet_cbor::encode(&Value::Map(pairs))),
                keys,
                pq,
            )
        }
    }
}

/// A q-chain record that verified: who wrote it, under which key, and what it does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QRec {
    /// Author.
    pub author: DeviceId,
    /// Author's seq on this chain.
    pub seq: u64,
    /// Author's HLC.
    pub hlc: Hlc,
    /// The ML-DSA key the op block verified under.
    pub key: KeyFp,
    /// The op's key epoch (QK4: 0 for everything but item content).
    pub epoch: u32,
    /// The body.
    pub body: QBody,
}

/// Verifies a signed q-op of `chain_id` under `signer` (op block) and, for admin kinds, the
/// genesis APKq (admin block). An enrolment is self-keyed: its signer is the author's table DPK
/// and the ML-DSA key it enrols ([`enrolment_signer`]).
pub fn verify_qrecord(
    genesis: &GenesisBody,
    chain_id: &ChainId,
    signed: &[u8],
    signer: &QSignerKeys,
) -> Result<QRec, Error> {
    let op = verify_qop(signed, signer)?;
    if op.chain_id != *chain_id {
        return Err(Error::Malformed("other chain"));
    }
    if op.seq == 0 {
        return Err(Error::Malformed("op seq"));
    }
    let (body, admin) = QBody::decode(&op)?;
    if !body.is_content() && op.epoch != 0 {
        return Err(Error::Malformed(
            "only item content is written at an epoch above 0",
        ));
    }
    if let Some((block, content)) = admin {
        verify_admin_block(genesis, &content, &block)?;
    }
    Ok(QRec {
        author: op.device_id,
        seq: op.seq,
        hlc: op.hlc,
        key: Sha256::digest(*signer.mldsa).into(),
        epoch: op.epoch,
        body,
    })
}

/// For a signed `q_enrol`: the keys it must verify under (the author's DPK from the genesis
/// invitee table, V3, and the ML-DSA key it enrols). `None` for any other kind or a non-invitee.
pub fn enrolment_signer(genesis: &GenesisBody, signed: &[u8]) -> Option<QSignerKeys> {
    let (op, _, _) = split_qop(signed).ok()?;
    if op.kind != qkind::Q_ENROL {
        return None;
    }
    let (QBody::Enrol { keys }, _) = QBody::decode(&op).ok()? else {
        return None;
    };
    Some(QSignerKeys {
        dpk: genesis.invitee(&op.device_id)?.dpk,
        mldsa: keys.mldsa(),
    })
}

/// The author and seq of a signed q-op, unverified (for pending storage).
pub fn peek_slot(signed: &[u8]) -> Result<(ChainId, DeviceId, u64), Error> {
    let (op, _, _) = split_qop(signed)?;
    Ok((op.chain_id, op.device_id, op.seq))
}

// ---- snapshot --------------------------------------------------------------------------------

/// The author's one-time snapshot of its vault state (CU1; a re-cut's: its current chain's
/// content, CU7). `{0: 1, 1: nonce[32], 2: [carry write], 3: [purged item id]}`. The genesis
/// holds its length and SHA-256 ([`SnapshotRef`]); the random nonce keeps that hash from
/// confirming a guess of the content. The object travels encrypted on the new mailbox (3c).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QSnapshot {
    /// 32 random bytes.
    pub nonce: [u8; 32],
    /// Every write, original ids and sources kept (CU9).
    pub writes: Vec<CarryWrite>,
    /// Items purged in the author's view (tombstones), ascending, unique.
    pub purged: Vec<ItemId>,
}

impl QSnapshot {
    /// Canonical CBOR.
    pub fn encode(&self) -> Vec<u8> {
        keylet_cbor::encode(&Value::Map(vec![
            (int(0), int(SNAPSHOT_VERSION)),
            (int(1), bytes(&self.nonce)),
            (int(2), writes_value(&self.writes)),
            (
                int(3),
                Value::Array(self.purged.iter().map(|i| bytes(i)).collect()),
            ),
        ]))
    }

    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let v = canonical(b)?;
        let f = codec::exact_map(&v, 4)?;
        if codec::int(f[0])? != SNAPSHOT_VERSION {
            return Err(Error::Malformed("snapshot version"));
        }
        let mut purged: Vec<ItemId> = Vec::new();
        for i in codec::items(f[3])? {
            let id: ItemId = codec::array(i)?;
            if purged.last().is_some_and(|p| *p >= id) || id == SETTINGS_ITEM_ID {
                return Err(Error::Malformed("snapshot purged order"));
            }
            purged.push(id);
        }
        Ok(Self {
            nonce: codec::array(f[1])?,
            writes: writes_from(f[2])?,
            purged,
        })
    }

    /// The reference the genesis carries.
    pub fn reference(&self) -> SnapshotRef {
        let b = self.encode();
        SnapshotRef {
            len: b.len() as u64,
            hash: Sha256::digest(&b).into(),
        }
    }

    /// Decodes `b` and checks it against the genesis reference.
    pub fn open(b: &[u8], r: &SnapshotRef) -> Result<Self, Error> {
        if b.len() as u64 != r.len || <[u8; 32]>::from(Sha256::digest(b)) != r.hash {
            return Err(Error::Malformed("snapshot does not match the genesis"));
        }
        Self::decode(b)
    }
}

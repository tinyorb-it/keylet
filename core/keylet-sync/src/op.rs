//! Ops, signed ops and op records (ADR 0003 §2).

use crate::{
    Error, codec,
    hlc::Hlc,
    ring::{KeyId, KeyRing},
    state::{HISTORY_FIELD_MIN, SETTINGS_ITEM_ID, SecretValue},
};
use keylet_cbor::Value;
use keylet_crypto::{
    AlgKey, DeviceId, DeviceKeys, ED25519_PK_LEN, ED25519_SIG_LEN, ItemId, Kind, MAX_DELIVERY_KEYS,
    Olk, PolicyState, SigBlock, SigObject, VaultId, aad,
    agility::{sign_ed25519_block, verify_block},
    open, padding, peek_header, seal, verify_strict,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// Op format version 1: `Op_bytes ‖ Ed25519 sig[64]`, readable by every build.
pub const OP_VERSION: u64 = 1;
/// Op format version 2 (ADR 0013 §4.7): `Op_bytes ‖ signature block (alg ‖ sig)`. Written only
/// once every active device has published protocol [`OP_V2_MIN_PROTOCOL`] or higher in its
/// `device_caps`: a build from before Phase 2 splits off the last 64 bytes as an Ed25519
/// signature, fails the check and stalls the author.
pub const OP_VERSION_2: u64 = 2;
/// Lowest published protocol that reads op v2 with a hybrid block (ADR 0013 §4.4 "Wire"). The
/// gradual design that would have switched the old chain to op v2 is superseded by the clean
/// cutover, and protocol 3 is the cutover's (ADR 0013 build note 3e-1): the old chain keeps
/// writing op v1 for every build up to and including this one.
pub const OP_V2_MIN_PROTOCOL: u16 = 4;
/// Domain separation for op v2 signature blocks; the message is
/// `"keylet/v2/op-sig" ‖ alg ‖ SHA-256(Op_bytes)`.
pub const SIG_CONTEXT_V2: &[u8] = b"keylet/v2/op-sig";
/// Most algorithm-tagged keys in a device record (body key 7).
pub const MAX_RECORD_KEYS: usize = 8;
/// Most unknown (newer) keys preserved in a device record or a `device_caps` body.
pub const MAX_UNKNOWN_KEYS: usize = 16;
/// Most suites or algorithms one `device_caps` may list.
pub const MAX_CAPS_LIST: usize = 32;
/// Padmé floor for the padded `SignedOp`.
pub const PAD_FLOOR: usize = 256;
/// Domain separation for op signatures.
pub const SIG_CONTEXT: &[u8] = b"keylet/v1/op-sig";
/// Domain separation for admin signatures on device ops (ADR 0003 §5).
pub const ADMIN_SIG_CONTEXT: &[u8] = b"keylet/v1/admin-sig";
/// Length of a device key-agreement public key (X-Wing).
pub const DKPK_LEN: usize = 1216;
/// Most deliveries one `vk_rotate` may carry.
pub const MAX_DELIVERIES: usize = 1024;
/// Largest op record (bytes) a device authors or accepts. Mailbox segments cannot split a
/// record, so an unbounded record would stall every upload.
pub const MAX_RECORD: usize = 1 << 20;
/// Most item ids one `history_purge` may name (ADR 0010 C).
pub const MAX_PURGE_ITEMS: usize = 1024;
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
    /// 0x13 password change.
    PasswordChange,
    /// 0x14 VK rotation.
    VkRotate,
    /// 0x16 VK grant.
    VkGrant,
    /// 0x17 history purge (ADR 0010 C/D).
    HistoryPurge,
    /// 0x18 wipe order for a removed device (ADR 0008 §3).
    DeviceWipe,
    /// 0x1C a device's published protocol version and capabilities (ADR 0013 §4.7, B3).
    DeviceCaps,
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
            Self::PasswordChange => 0x13,
            Self::VkRotate => 0x14,
            Self::VkGrant => 0x16,
            Self::HistoryPurge => 0x17,
            Self::DeviceWipe => 0x18,
            Self::DeviceCaps => 0x1C,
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
            0x13 => Self::PasswordChange,
            0x14 => Self::VkRotate,
            0x16 => Self::VkGrant,
            0x17 => Self::HistoryPurge,
            0x18 => Self::DeviceWipe,
            0x1C => Self::DeviceCaps,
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
    /// Algorithm-tagged keys and newer keys this build does not know (ADR 0013 §4.7 rule 2).
    pub ext: RecordExt,
}

/// The extensible part of a device record (ADR 0013 §4.7 rule 2, Phase 2): body key 7 holds
/// algorithm-tagged keys `alg ‖ bytes`, ascending by `alg`, one per `alg`; integer keys 8 and
/// up are a newer build's, kept and written back unchanged (they are covered by the admin
/// signature like every other key).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordExt {
    /// Body key 7: extra keys, `alg` strictly ascending.
    pub keys: Vec<AlgKey>,
    /// Body keys 8 and up, as received.
    pub unknown: Vec<(Value, Value)>,
}

impl RecordExt {
    fn entries(&self) -> Vec<(Value, Value)> {
        let mut m = Vec::new();
        if !self.keys.is_empty() {
            m.push((
                Value::Int(7),
                Value::Array(
                    self.keys
                        .iter()
                        .map(|k| Value::Bytes(k.as_bytes().to_vec()))
                        .collect(),
                ),
            ));
        }
        m.extend(self.unknown.iter().cloned());
        m
    }

    /// Parses the pairs after the fixed keys: an optional key 7, then integer keys >= 8.
    fn decode(rest: &[(Value, Value)]) -> Result<Self, Error> {
        let mut ext = Self::default();
        let mut rest = rest;
        if let Some(((Value::Int(7), v), tail)) = rest.split_first() {
            let list = codec::items(v)?;
            if list.is_empty() || list.len() > MAX_RECORD_KEYS {
                return Err(Error::Malformed("record keys"));
            }
            for k in list {
                let k =
                    AlgKey::parse(codec::bytes(k)?).map_err(|_| Error::Malformed("record key"))?;
                if ext
                    .keys
                    .last()
                    .is_some_and(|p| p.alg_code() >= k.alg_code())
                {
                    return Err(Error::Malformed("record key order"));
                }
                ext.keys.push(k);
            }
            rest = tail;
        }
        if rest.len() > MAX_UNKNOWN_KEYS {
            return Err(Error::Malformed("record unknown keys"));
        }
        for (k, _) in rest {
            if codec::int(k)? < 8 {
                return Err(Error::Malformed("record keys"));
            }
        }
        ext.unknown = rest.to_vec();
        Ok(ext)
    }
}

impl DeviceRecord {
    /// Checks the shape constraints the decoder enforces.
    pub fn validate(&self) -> Result<(), Error> {
        if self.dkpk.len() != DKPK_LEN
            || keylet_crypto::XWingPublicKey::from_bytes(&self.dkpk).is_err()
        {
            return Err(Error::Malformed("dkpk"));
        }
        if !matches!(self.kdf, Value::Map(_)) {
            return Err(Error::Malformed("kdf"));
        }
        Ok(())
    }

    /// The record's map entries, as `device_add` carries them (keys 0 to 5).
    fn entries(&self) -> Vec<(Value, Value)> {
        vec![
            (Value::Int(0), Value::Bytes(self.device_id.to_vec())),
            (Value::Int(1), Value::Bytes(self.dpk.to_vec())),
            (Value::Int(2), Value::Bytes(self.dkpk.clone())),
            (Value::Int(3), Value::Bytes(self.npk.to_vec())),
            (Value::Int(4), self.kdf.clone()),
            (Value::Int(5), Value::Bytes(self.meta.clone())),
        ]
        .into_iter()
        .chain(self.ext.entries())
        .collect()
    }

    /// Decodes keys 0 to 5, then `admin_sig` at key 6 if `with_sig` allows it, then the
    /// extension (key 7, keys >= 8).
    fn decode_map(
        v: &Value,
        with_sig: bool,
    ) -> Result<(Self, Option<[u8; ED25519_SIG_LEN]>), Error> {
        let m = codec::pairs(v)?;
        if m.len() < 6 {
            return Err(Error::Malformed("map size"));
        }
        let (fixed, mut rest) = m.split_at(6);
        let f = codec::exact_map(&Value::Map(fixed.to_vec()), 6)?
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        let mut admin_sig = None;
        if with_sig && let Some(((Value::Int(6), sig), tail)) = rest.split_first() {
            admin_sig = Some(codec::array(sig)?);
            rest = tail;
        }
        let r = Self {
            device_id: codec::array(&f[0])?,
            dpk: codec::array(&f[1])?,
            dkpk: codec::bytes(&f[2])?.to_vec(),
            npk: codec::array(&f[3])?,
            kdf: f[4].clone(),
            meta: codec::bytes(&f[5])?.to_vec(),
            ext: RecordExt::decode(rest)?,
        };
        r.validate()?;
        Ok((r, admin_sig))
    }

    /// Deterministic CBOR of a standalone record: the `device_add` body without a signature.
    /// A joiner hands this to its sponsor.
    pub fn encode(&self) -> Vec<u8> {
        keylet_cbor::encode(&Value::Map(self.entries()))
    }

    /// Strict inverse of [`DeviceRecord::encode`]: keys 0 to 5, then the extension (key 7 and
    /// keys >= 8, preserved).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let v = keylet_cbor::decode(bytes)?;
        Ok(Self::decode_map(&v, false)?.0)
    }
}

/// What a `history_purge` removes (ADR 0010 C/D).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PurgeScope {
    /// Every history field of every item (body kind 0): replaced writes already replaced at
    /// the floor HLC.
    All {
        /// Floor HLC, at most the op's own HLC.
        floor: Hlc,
    },
    /// Those items (body kind 1): 1 to 1 024 ids, sorted, unique.
    Items {
        /// Floor HLC, at most the op's own HLC.
        floor: Hlc,
        /// The items.
        ids: Vec<ItemId>,
    },
    /// One field (body kind 2, ADR 0010 D): every replaced write at or below `floor`.
    Field {
        /// The chosen write id `(hlc, device)`; its HLC is at most the op's own HLC.
        floor: (Hlc, DeviceId),
        /// The item.
        item: ItemId,
        /// The field, 16 or higher.
        field: u64,
    },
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
    DeviceAdd {
        /// The new device's public record.
        record: DeviceRecord,
        /// Admin signature (body key 6); `None` if absent.
        admin_sig: Option<[u8; ED25519_SIG_LEN]>,
    },
    /// Remove (`lost == false`) or mark lost a device.
    DeviceRemove {
        /// Target device.
        device_id: DeviceId,
        /// Highest seq of the target the remover accepts.
        cutoff: u64,
        /// True for `device_lost`.
        lost: bool,
        /// Admin signature (body key 2); `None` if absent.
        admin_sig: Option<[u8; ED25519_SIG_LEN]>,
    },
    /// Rotate the vault key to `epoch`, delivering it to each listed device.
    VkRotate {
        /// The new epoch (at least 1; validity is judged against the log, ADR 0003 §12).
        epoch: u32,
        /// `vk_commit` of the new key.
        commit: [u8; 32],
        /// `(recipient, delivery)`, ascending by device id.
        deliveries: Vec<(DeviceId, Vec<u8>)>,
    },
    /// Give existing keys to one device.
    VkGrant {
        /// The recipient.
        device_id: DeviceId,
        /// The keys delivered, strictly ascending.
        keys: Vec<KeyId>,
        /// The sealed delivery.
        delivery: Vec<u8>,
    },
    /// A master-password change delivered to every other active device (ADR 0003 §13).
    PasswordChange {
        /// `(recipient, delivery)`, strictly ascending by device id.
        deliveries: Vec<(DeviceId, Vec<u8>)>,
        /// Admin signature (body key 1); `None` if absent.
        admin_sig: Option<[u8; ED25519_SIG_LEN]>,
    },
    /// Removes replaced values from history (ADR 0010 C/D), admin-signed. Counts only if its
    /// signature verifies under the admin key and its author's seq is within the author's
    /// `cut`; never compacted.
    HistoryPurge {
        /// What it removes.
        scope: PurgeScope,
        /// Admin signature (body key 2); `None` if absent.
        admin_sig: Option<[u8; ED25519_SIG_LEN]>,
    },
    /// Orders a removed device to erase its local vault (ADR 0008 §3). Authored next to the
    /// `device_remove` it names; counts only if that remove is an in-remove.
    DeviceWipe {
        /// The device to wipe.
        device_id: DeviceId,
        /// `(author, seq)` of the `device_remove` that removed it.
        remove: (DeviceId, u64),
        /// Admin signature (body key 2); `None` if absent.
        admin_sig: Option<[u8; ED25519_SIG_LEN]>,
    },
    /// The author's published protocol version and capabilities (ADR 0013 §4.7 rule 3, B3):
    /// `{0: protocol u16, 1: [suite], 2: [alg]}`, lists strictly ascending and non-empty; keys
    /// 3 and up are a newer build's and are kept. Always about the author itself.
    DeviceCaps {
        /// Protocol version (at least 1).
        protocol: u16,
        /// Suites the author can open (Envelope and Sealed `suite` bytes).
        suites: Vec<u8>,
        /// Signature algorithms the author can verify.
        algs: Vec<u8>,
        /// Body keys 3 and up, as received.
        unknown: Vec<(Value, Value)>,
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
            Self::DeviceAdd { .. } => OpKind::DeviceAdd,
            Self::DeviceRemove { lost: false, .. } => OpKind::DeviceRemove,
            Self::DeviceRemove { lost: true, .. } => OpKind::DeviceLost,
            Self::PasswordChange { .. } => OpKind::PasswordChange,
            Self::VkRotate { .. } => OpKind::VkRotate,
            Self::VkGrant { .. } => OpKind::VkGrant,
            Self::HistoryPurge { .. } => OpKind::HistoryPurge,
            Self::DeviceWipe { .. } => OpKind::DeviceWipe,
            Self::DeviceCaps { .. } => OpKind::DeviceCaps,
            Self::Other { kind, .. } => OpKind::Other(*kind),
        }
    }

    /// True for add/remove/lost/wipe.
    pub fn is_device_op(&self) -> bool {
        matches!(
            self,
            Self::DeviceAdd { .. } | Self::DeviceRemove { .. } | Self::DeviceWipe { .. }
        )
    }

    /// True for vk_rotate/vk_grant.
    pub fn is_key_op(&self) -> bool {
        matches!(self, Self::VkRotate { .. } | Self::VkGrant { .. })
    }

    /// True for put/purge.
    pub fn is_item_op(&self) -> bool {
        matches!(self, Self::ItemPut { .. } | Self::ItemPurge { .. })
    }

    /// True for history_purge (ADR 0010 C/D).
    pub fn is_history_purge(&self) -> bool {
        matches!(self, Self::HistoryPurge { .. })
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
            Self::DeviceAdd {
                record: r,
                admin_sig,
            } => {
                let mut m = r.entries();
                if let Some(sig) = admin_sig {
                    m.push((Value::Int(6), Value::Bytes(sig.to_vec())));
                }
                Value::Map(m)
            }
            Self::DeviceRemove {
                device_id,
                cutoff,
                admin_sig,
                ..
            } => {
                let mut m = vec![
                    (Value::Int(0), Value::Bytes(device_id.to_vec())),
                    (Value::Int(1), codec::int_value(*cutoff)),
                ];
                if let Some(sig) = admin_sig {
                    m.push((Value::Int(2), Value::Bytes(sig.to_vec())));
                }
                Value::Map(m)
            }
            Self::VkRotate {
                epoch,
                commit,
                deliveries,
            } => Value::Map(vec![
                (Value::Int(0), codec::int_value(u64::from(*epoch))),
                (Value::Int(1), Value::Bytes(commit.to_vec())),
                (
                    Value::Int(2),
                    Value::Array(
                        deliveries
                            .iter()
                            .map(|(d, b)| {
                                Value::Array(vec![
                                    Value::Bytes(d.to_vec()),
                                    Value::Bytes(b.clone()),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
            Self::VkGrant {
                device_id,
                keys,
                delivery,
            } => Value::Map(vec![
                (Value::Int(0), Value::Bytes(device_id.to_vec())),
                (
                    Value::Int(1),
                    Value::Array(
                        keys.iter()
                            .map(|(e, c)| {
                                Value::Array(vec![
                                    codec::int_value(u64::from(*e)),
                                    Value::Bytes(c.to_vec()),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (Value::Int(2), Value::Bytes(delivery.clone())),
            ]),
            Self::PasswordChange {
                deliveries,
                admin_sig,
            } => {
                let mut m = vec![(
                    Value::Int(0),
                    Value::Array(
                        deliveries
                            .iter()
                            .map(|(d, b)| {
                                Value::Array(vec![
                                    Value::Bytes(d.to_vec()),
                                    Value::Bytes(b.clone()),
                                ])
                            })
                            .collect(),
                    ),
                )];
                if let Some(sig) = admin_sig {
                    m.push((Value::Int(1), Value::Bytes(sig.to_vec())));
                }
                Value::Map(m)
            }
            Self::HistoryPurge { scope, admin_sig } => {
                let sig = admin_sig.map(|s| (Value::Int(2), Value::Bytes(s.to_vec())));
                let m = match scope {
                    PurgeScope::All { floor } => {
                        let mut m = vec![
                            (Value::Int(0), Value::Int(0)),
                            (Value::Int(1), codec::int_value(floor.0)),
                        ];
                        m.extend(sig);
                        m
                    }
                    PurgeScope::Items { floor, ids } => {
                        let mut m = vec![
                            (Value::Int(0), Value::Int(1)),
                            (Value::Int(1), codec::int_value(floor.0)),
                        ];
                        m.extend(sig);
                        m.push((
                            Value::Int(3),
                            Value::Array(ids.iter().map(|i| Value::Bytes(i.to_vec())).collect()),
                        ));
                        m
                    }
                    PurgeScope::Field { floor, item, field } => {
                        let mut m = vec![
                            (Value::Int(0), Value::Int(2)),
                            (
                                Value::Int(1),
                                Value::Array(vec![
                                    codec::int_value(floor.0.0),
                                    Value::Bytes(floor.1.to_vec()),
                                ]),
                            ),
                        ];
                        m.extend(sig);
                        m.push((
                            Value::Int(3),
                            Value::Array(vec![
                                Value::Bytes(item.to_vec()),
                                codec::int_value(*field),
                            ]),
                        ));
                        m
                    }
                };
                Value::Map(m)
            }
            Self::DeviceWipe {
                device_id,
                remove,
                admin_sig,
            } => {
                let mut m = vec![
                    (Value::Int(0), Value::Bytes(device_id.to_vec())),
                    (
                        Value::Int(1),
                        Value::Array(vec![
                            Value::Bytes(remove.0.to_vec()),
                            codec::int_value(remove.1),
                        ]),
                    ),
                ];
                if let Some(sig) = admin_sig {
                    m.push((Value::Int(2), Value::Bytes(sig.to_vec())));
                }
                Value::Map(m)
            }
            Self::DeviceCaps {
                protocol,
                suites,
                algs,
                unknown,
            } => {
                let list = |l: &[u8]| {
                    Value::Array(l.iter().map(|b| codec::int_value(u64::from(*b))).collect())
                };
                let mut m = vec![
                    (Value::Int(0), codec::int_value(u64::from(*protocol))),
                    (Value::Int(1), list(suites)),
                    (Value::Int(2), list(algs)),
                ];
                m.extend(unknown.iter().cloned());
                Value::Map(m)
            }
            Self::Other { raw, .. } => return Zeroizing::new(raw.clone()),
        };
        let out = keylet_cbor::encode(&v);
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
        let v = Zeroizing::new(keylet_cbor::decode(bytes)?);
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
                let (record, admin_sig) = DeviceRecord::decode_map(&v, true)?;
                Ok(Self::DeviceAdd { record, admin_sig })
            }
            OpKind::DeviceCaps => {
                let m = codec::pairs(&v)?;
                if m.len() < 3 {
                    return Err(Error::Malformed("device_caps"));
                }
                let (fixed, rest) = m.split_at(3);
                let f = codec::exact_map(&v_prefix(fixed), 3)?
                    .into_iter()
                    .cloned()
                    .collect::<Vec<_>>();
                let protocol = u16::try_from(codec::int(&f[0])?)
                    .ok()
                    .filter(|p| *p >= 1)
                    .ok_or(Error::Malformed("caps protocol"))?;
                let list = |x: &Value| -> Result<Vec<u8>, Error> {
                    let a = codec::items(x)?;
                    if a.is_empty() || a.len() > MAX_CAPS_LIST {
                        return Err(Error::Malformed("caps list"));
                    }
                    let mut out: Vec<u8> = Vec::with_capacity(a.len());
                    for e in a {
                        let b = u8::try_from(codec::int(e)?)
                            .map_err(|_| Error::Malformed("caps list"))?;
                        if out.last().is_some_and(|p| *p >= b) {
                            return Err(Error::Malformed("caps list order"));
                        }
                        out.push(b);
                    }
                    Ok(out)
                };
                if rest.len() > MAX_UNKNOWN_KEYS {
                    return Err(Error::Malformed("device_caps"));
                }
                for (k, _) in rest {
                    if codec::int(k)? < 3 {
                        return Err(Error::Malformed("device_caps"));
                    }
                }
                Ok(Self::DeviceCaps {
                    protocol,
                    suites: list(&f[1])?,
                    algs: list(&f[2])?,
                    unknown: rest.to_vec(),
                })
            }
            OpKind::DeviceRemove | OpKind::DeviceLost => {
                let n = if codec::pairs(&v)?.len() == 3 { 3 } else { 2 };
                let f = codec::exact_map(&v, n)?;
                Ok(Self::DeviceRemove {
                    device_id: codec::array(f[0])?,
                    cutoff: codec::int(f[1])?,
                    lost: kind == OpKind::DeviceLost,
                    admin_sig: f.get(2).map(|x| codec::array(x)).transpose()?,
                })
            }
            OpKind::VkRotate => {
                let f = codec::exact_map(&v, 3)?;
                let epoch =
                    u32::try_from(codec::int(f[0])?).map_err(|_| Error::Malformed("epoch"))?;
                let commit = codec::array(f[1])?;
                let list = codec::items(f[2])?;
                if list.len() > MAX_DELIVERIES {
                    return Err(Error::Malformed("deliveries"));
                }
                let mut deliveries: Vec<(DeviceId, Vec<u8>)> = Vec::with_capacity(list.len());
                for it in list {
                    let [d, b] = codec::items(it)? else {
                        return Err(Error::Malformed("delivery entry"));
                    };
                    let d: DeviceId = codec::array(d)?;
                    if deliveries.last().is_some_and(|p| p.0 >= d) {
                        return Err(Error::Malformed("delivery order"));
                    }
                    deliveries.push((d, codec::bytes(b)?.to_vec()));
                }
                Ok(Self::VkRotate {
                    epoch,
                    commit,
                    deliveries,
                })
            }
            OpKind::VkGrant => {
                let f = codec::exact_map(&v, 3)?;
                let device_id = codec::array(f[0])?;
                let list = codec::items(f[1])?;
                if list.is_empty() || list.len() > MAX_DELIVERY_KEYS {
                    return Err(Error::Malformed("grant keys"));
                }
                let mut keys: Vec<KeyId> = Vec::with_capacity(list.len());
                for it in list {
                    let [e, c] = codec::items(it)? else {
                        return Err(Error::Malformed("grant key entry"));
                    };
                    let e = u32::try_from(codec::int(e)?).map_err(|_| Error::Malformed("epoch"))?;
                    let id = (e, codec::array::<32>(c)?);
                    if keys.last().is_some_and(|p| *p >= id) {
                        return Err(Error::Malformed("grant key order"));
                    }
                    keys.push(id);
                }
                Ok(Self::VkGrant {
                    device_id,
                    keys,
                    delivery: codec::bytes(f[2])?.to_vec(),
                })
            }
            OpKind::PasswordChange => {
                let n = if codec::pairs(&v)?.len() == 2 { 2 } else { 1 };
                let f = codec::exact_map(&v, n)?;
                let list = codec::items(f[0])?;
                if list.len() > MAX_DELIVERIES {
                    return Err(Error::Malformed("deliveries"));
                }
                let mut deliveries: Vec<(DeviceId, Vec<u8>)> = Vec::with_capacity(list.len());
                for it in list {
                    let [d, b] = codec::items(it)? else {
                        return Err(Error::Malformed("delivery entry"));
                    };
                    let d: DeviceId = codec::array(d)?;
                    if deliveries.last().is_some_and(|p| p.0 >= d) {
                        return Err(Error::Malformed("delivery order"));
                    }
                    deliveries.push((d, codec::bytes(b)?.to_vec()));
                }
                Ok(Self::PasswordChange {
                    deliveries,
                    admin_sig: f.get(1).map(|x| codec::array(x)).transpose()?,
                })
            }
            OpKind::HistoryPurge => decode_purge(&v),
            OpKind::DeviceWipe => {
                let n = if codec::pairs(&v)?.len() == 3 { 3 } else { 2 };
                let f = codec::exact_map(&v, n)?;
                let [a, s] = codec::items(f[1])? else {
                    return Err(Error::Malformed("wipe remove"));
                };
                let seq = codec::int(s)?;
                if seq == 0 {
                    return Err(Error::Malformed("wipe remove"));
                }
                Ok(Self::DeviceWipe {
                    device_id: codec::array(f[0])?,
                    remove: (codec::array(a)?, seq),
                    admin_sig: f.get(2).map(|x| codec::array(x)).transpose()?,
                })
            }
            OpKind::Other(_) => Err(Error::Malformed("op kind")),
        }
    }
}

fn v_prefix(fixed: &[(Value, Value)]) -> Value {
    Value::Map(fixed.to_vec())
}

/// Strict decode of a `history_purge` body: exact keys for its scope, with or without the
/// signature (an unsigned body is valid to decode and has no effect), sorted unique item ids,
/// a field of 16 or higher, and never the settings item.
fn decode_purge(v: &Value) -> Result<OpBody, Error> {
    let m = codec::pairs(v)?;
    let bad = Error::Malformed("history_purge");
    let kind = m.first().ok_or(bad)?;
    let kind = match kind {
        (Value::Int(0), k) => codec::int(k)?,
        _ => return Err(Error::Malformed("history_purge")),
    };
    // Keys in order: 0, 1, [2 signature], [3 scope list for kinds 1 and 2].
    let has_list = kind != 0;
    let mut keys: Vec<u64> = Vec::with_capacity(m.len());
    for (k, _) in m {
        keys.push(codec::int(k)?);
    }
    let signed = match (keys.as_slice(), has_list) {
        ([0, 1], false) | ([0, 1, 3], true) => false,
        ([0, 1, 2], false) | ([0, 1, 2, 3], true) => true,
        _ => return Err(Error::Malformed("history_purge keys")),
    };
    let admin_sig = if signed {
        Some(codec::array::<ED25519_SIG_LEN>(&m[2].1)?)
    } else {
        None
    };
    let scope = match kind {
        0 => PurgeScope::All {
            floor: Hlc(codec::int(&m[1].1)?),
        },
        1 => {
            let list = codec::items(&m[m.len() - 1].1)?;
            if list.is_empty() || list.len() > MAX_PURGE_ITEMS {
                return Err(Error::Malformed("purge items"));
            }
            let mut ids: Vec<ItemId> = Vec::with_capacity(list.len());
            for it in list {
                let id: ItemId = codec::array(it)?;
                if id == SETTINGS_ITEM_ID || ids.last().is_some_and(|p| *p >= id) {
                    return Err(Error::Malformed("purge item order"));
                }
                ids.push(id);
            }
            PurgeScope::Items {
                floor: Hlc(codec::int(&m[1].1)?),
                ids,
            }
        }
        2 => {
            let [h, d] = codec::items(&m[1].1)? else {
                return Err(Error::Malformed("purge write id"));
            };
            let [item, field] = codec::items(&m[m.len() - 1].1)? else {
                return Err(Error::Malformed("purge field"));
            };
            let item: ItemId = codec::array(item)?;
            let field = codec::int(field)?;
            if item == SETTINGS_ITEM_ID || field < HISTORY_FIELD_MIN {
                return Err(Error::Malformed("purge field"));
            }
            PurgeScope::Field {
                floor: (Hlc(codec::int(h)?), codec::array(d)?),
                item,
                field,
            }
        }
        _ => return Err(Error::Malformed("purge scope")),
    };
    Ok(OpBody::HistoryPurge { scope, admin_sig })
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

    /// The message the admin key signs for a device op (ADR 0003 §5):
    /// `"keylet/v1/admin-sig" ‖ vault_id ‖ author ‖ u64be(seq) ‖ u32be(epoch) ‖ u64be(hlc) ‖ u8(kind) ‖
    /// SHA-256(body without the signature key)`. `None` for any other kind of op.
    pub fn admin_message(&self) -> Option<Vec<u8>> {
        let unsigned = match &self.body {
            OpBody::DeviceAdd { record, .. } => OpBody::DeviceAdd {
                record: record.clone(),
                admin_sig: None,
            },
            OpBody::DeviceRemove {
                device_id,
                cutoff,
                lost,
                ..
            } => OpBody::DeviceRemove {
                device_id: *device_id,
                cutoff: *cutoff,
                lost: *lost,
                admin_sig: None,
            },
            OpBody::PasswordChange { deliveries, .. } => OpBody::PasswordChange {
                deliveries: deliveries.clone(),
                admin_sig: None,
            },
            OpBody::DeviceWipe {
                device_id, remove, ..
            } => OpBody::DeviceWipe {
                device_id: *device_id,
                remove: *remove,
                admin_sig: None,
            },
            OpBody::HistoryPurge { scope, .. } => OpBody::HistoryPurge {
                scope: scope.clone(),
                admin_sig: None,
            },
            _ => return None,
        };
        let mut m = ADMIN_SIG_CONTEXT.to_vec();
        m.extend_from_slice(&self.vault_id);
        m.extend_from_slice(&self.device_id);
        m.extend_from_slice(&self.seq.to_be_bytes());
        m.extend_from_slice(&self.epoch.to_be_bytes());
        m.extend_from_slice(&self.hlc.0.to_be_bytes());
        m.push(self.kind().code());
        m.extend_from_slice(&Sha256::digest(unsigned.encode().as_slice()));
        Some(m)
    }

    /// Deterministic CBOR `{0: v, 1: vault_id, 2: epoch, 3: device_id, 4: seq, 5: hlc, 6: kind,
    /// 7: body}` with `v = 1`.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        self.encode_v(OP_VERSION)
    }

    /// Like [`Op::encode`] with format version `version` (1 or 2).
    pub fn encode_v(&self, version: u64) -> Zeroizing<Vec<u8>> {
        let body = self.body.encode();
        let mut v = Value::Map(vec![
            (Value::Int(0), codec::int_value(version)),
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
        let out = keylet_cbor::encode(&v);
        v.zeroize();
        Zeroizing::new(out)
    }

    /// Strict decode: exact keys and types, fixed lengths, `v` 1 or 2, `seq >= 1`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self::decode_versioned(bytes)?.0)
    }

    /// Like [`Op::decode`], also returning the format version.
    pub fn decode_versioned(bytes: &[u8]) -> Result<(Self, u64), Error> {
        let v = Zeroizing::new(keylet_cbor::decode(bytes)?);
        let f = codec::exact_map(&v, 8)?;
        let version = codec::int(f[0])?;
        if version != OP_VERSION && version != OP_VERSION_2 {
            return Err(Error::Malformed("op version"));
        }
        let seq = codec::int(f[4])?;
        if seq == 0 {
            return Err(Error::Malformed("op seq"));
        }
        let kind = OpKind::from_code(
            u8::try_from(codec::int(f[6])?).map_err(|_| Error::Malformed("op kind"))?,
        );
        let epoch = u32::try_from(codec::int(f[2])?).map_err(|_| Error::Malformed("epoch"))?;
        let body = OpBody::decode(kind, codec::bytes(f[7])?)?;
        if let OpBody::VkRotate { epoch: next, .. } = &body
            && *next == 0
        {
            return Err(Error::Malformed("vk_rotate epoch"));
        }
        let hlc = Hlc(codec::int(f[5])?);
        let device_id: DeviceId = codec::array(f[3])?;
        if let OpBody::HistoryPurge { scope, .. } = &body {
            // A floor above the op's own HLC would reach into the future: no effect (ADR 0010
            // C/D review, fix 3).
            let ok = match scope {
                PurgeScope::All { floor } | PurgeScope::Items { floor, .. } => *floor <= hlc,
                PurgeScope::Field { floor, .. } => *floor <= (hlc, device_id),
            };
            if !ok {
                return Err(Error::Malformed("purge floor"));
            }
        }
        Ok((
            Self {
                vault_id: codec::array(f[1])?,
                epoch,
                device_id,
                seq,
                hlc,
                body,
            },
            version,
        ))
    }
}

/// `"keylet/v1/op-sig" ‖ SHA-256(op_bytes)`: the message the author signs.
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

/// Op v2: `Op_bytes(v = 2) ‖ alg ‖ sig`, an Ed25519 block over
/// `"keylet/v2/op-sig" ‖ 0x01 ‖ SHA-256(Op_bytes)` (ADR 0013 §4.7). Phase 3 adds the hybrid.
pub fn sign_op_v2(keys: &DeviceKeys, op: &Op) -> Zeroizing<Vec<u8>> {
    let mut b = op.encode_v(OP_VERSION_2);
    let block = sign_ed25519_block(SIG_CONTEXT_V2, &b, |m| keys.sign(m));
    b.extend_from_slice(&block.to_bytes());
    b
}

/// Builds the stored/sent record: `device_id ‖ u64be(seq) ‖ Envelope(OpLog, OLK, pad(SignedOp))`
/// in op format v1.
pub fn seal_record(olk: &Olk, keys: &DeviceKeys, op: &Op) -> Result<Vec<u8>, Error> {
    seal_record_v(olk, keys, op, OP_VERSION)
}

/// Like [`seal_record`] in op format `version` (1, or 2 behind the capability gate).
pub fn seal_record_v(
    olk: &Olk,
    keys: &DeviceKeys,
    op: &Op,
    version: u64,
) -> Result<Vec<u8>, Error> {
    let signed = if version == OP_VERSION_2 {
        sign_op_v2(keys, op)
    } else {
        sign_op(keys, op)
    };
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
    if record.len() <= RECORD_PREFIX_LEN || record.len() > MAX_RECORD {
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
    /// The envelope epoch of the key that opened the record.
    pub epoch: u32,
    /// The exact signed bytes.
    pub op_bytes: Zeroizing<Vec<u8>>,
    /// The signature, in the form the op's format version names.
    pub sig: OpSig,
}

/// The signature of a `SignedOp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpSig {
    /// Op v1: raw Ed25519 over [`signing_message`].
    V1([u8; ED25519_SIG_LEN]),
    /// Op v2: a signature block over `"keylet/v2/op-sig" ‖ alg ‖ SHA-256(Op_bytes)`.
    V2(SigBlock),
}

impl OpSig {
    /// The op format version this signature belongs to.
    pub fn version(&self) -> u64 {
        match self {
            Self::V1(_) => OP_VERSION,
            Self::V2(_) => OP_VERSION_2,
        }
    }
}

impl core::fmt::Debug for OpenedRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OpenedRecord {{ seq: {}, .. }}", self.seq)
    }
}

impl OpenedRecord {
    /// True if the signature verifies under `dpk` (strict). An op v2 block is checked against
    /// the verifier policy table first (ADR 0013 §4.7 rule 1); this build has no `pq_required`
    /// yet, so the state is always [`PolicyState::Classic`].
    pub fn verify(&self, dpk: &[u8; ED25519_PK_LEN]) -> bool {
        match &self.sig {
            OpSig::V1(sig) => verify_strict(dpk, &signing_message(&self.op_bytes), sig).is_ok(),
            OpSig::V2(block) => verify_block(
                SigObject::Op,
                PolicyState::Classic,
                SIG_CONTEXT_V2,
                &self.op_bytes,
                dpk,
                block,
            )
            .is_ok(),
        }
    }

    /// Strict-decodes the op and checks it repeats the outer vault, epoch, device and seq.
    /// Call only after [`OpenedRecord::verify`].
    pub fn decode_op(&self, vault_id: &VaultId) -> Result<Op, Error> {
        let (op, version) = Op::decode_versioned(&self.op_bytes)?;
        if version != self.sig.version() {
            return Err(Error::Malformed("op version"));
        }
        if op.vault_id != *vault_id
            || op.epoch != self.epoch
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
    finish_open(record, device_id, seq, epoch, &padded)
}

fn finish_open(
    record: &[u8],
    device_id: DeviceId,
    seq: u64,
    epoch: u32,
    padded: &[u8],
) -> Result<OpenedRecord, Error> {
    let signed = padding::unpad(padded, PAD_FLOOR)?;
    let (op_bytes, sig) = split_signed(signed)?;
    Ok(OpenedRecord {
        record: record.to_vec(),
        device_id,
        seq,
        epoch,
        op_bytes: Zeroizing::new(op_bytes.to_vec()),
        sig,
    })
}

/// Splits a `SignedOp`. It is op v2 only if it parses as one completely: a canonical map whose
/// first key (0, the version) is 2, followed by a well-formed signature block. Anything else is
/// split as v1 (the last 64 bytes are the Ed25519 signature), exactly as builds from before
/// Phase 2 do, so a signed record whose op does not decode still verifies, counts and is
/// forwarded without effect (ADR 0003 §2).
pub fn split_signed(signed: &[u8]) -> Result<(&[u8], OpSig), Error> {
    if let Ok((v, n)) = keylet_cbor::decode_prefix(signed) {
        let v = Zeroizing::new(v);
        let is_v2 = matches!(
            codec::pairs(&v).ok().and_then(|m| m.first()),
            Some((Value::Int(0), Value::Int(2)))
        );
        if is_v2 && let Ok(b) = SigBlock::parse(&signed[n..]) {
            return Ok((&signed[..n], OpSig::V2(b)));
        }
    }
    let split = signed
        .len()
        .checked_sub(ED25519_SIG_LEN)
        .ok_or(Error::Malformed("signed op"))?;
    let (op_bytes, sig) = signed.split_at(split);
    let mut s = [0u8; ED25519_SIG_LEN];
    s.copy_from_slice(sig);
    Ok((op_bytes, OpSig::V1(s)))
}

/// Why [`open_record_ring`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// No ring key at the record's epoch opens it (yet).
    NoKey,
    /// Not a well-formed op record.
    Invalid,
}

/// Opens a record with every ring key at the epoch named in its envelope header.
pub fn open_record_ring(
    ring: &KeyRing,
    vault_id: &VaultId,
    record: &[u8],
) -> Result<OpenedRecord, OpenError> {
    let (device_id, seq, env) = split_record(record).map_err(|_| OpenError::Invalid)?;
    let (kind, epoch) = peek_header(env).map_err(|_| OpenError::Invalid)?;
    if kind != Kind::OpLog {
        return Err(OpenError::Invalid);
    }
    let ctx = aad::op(vault_id, &device_id, seq);
    for (id, vk) in ring.at_epoch(epoch) {
        let olk = Olk::derive(vk, vault_id, id.0);
        if let Ok(padded) = open(Kind::OpLog, &olk, epoch, env, &ctx) {
            return finish_open(record, device_id, seq, epoch, &padded)
                .map_err(|_| OpenError::Invalid);
        }
    }
    Err(OpenError::NoKey)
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

    pub fn vk(n: u8) -> keylet_crypto::VaultKey {
        keylet_crypto::VaultKey::from_bytes([n; 32])
    }

    pub fn record_for(k: &DeviceKeys, id: DeviceId) -> DeviceRecord {
        DeviceRecord {
            device_id: id,
            dpk: k.dpk(),
            dkpk: k.dkpk().as_bytes().to_vec(),
            npk: k.npk(),
            kdf: Value::Map(vec![(Value::Int(0), Value::Int(1))]),
            meta: vec![1, 2, 3],
            ext: Default::default(),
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
    fn device_record_round_trips_strictly() {
        let r = record_for(&keys(1), D);
        let bytes = r.encode();
        assert_eq!(DeviceRecord::decode(&bytes).unwrap(), r);
        assert!(DeviceRecord::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(DeviceRecord::decode(&[0xa0]).is_err());
    }

    #[test]
    fn op_round_trips_for_every_kind() {
        let k = keys(1);
        let bodies = vec![
            put_op(1).body,
            OpBody::ItemPurge { item_id: [1; 16] },
            OpBody::DeviceAdd {
                record: record_for(&k, D),
                admin_sig: None,
            },
            OpBody::DeviceAdd {
                record: record_for(&k, D),
                admin_sig: Some([8; 64]),
            },
            OpBody::DeviceRemove {
                device_id: [9; 16],
                cutoff: 4,
                lost: false,
                admin_sig: None,
            },
            OpBody::DeviceRemove {
                device_id: [9; 16],
                cutoff: 0,
                lost: true,
                admin_sig: Some([7; 64]),
            },
            OpBody::Other {
                kind: 0x15,
                raw: vec![1, 2, 3],
            },
            OpBody::VkRotate {
                epoch: 2,
                commit: [4; 32],
                deliveries: vec![([1; 16], vec![1, 2]), ([2; 16], vec![3])],
            },
            OpBody::VkRotate {
                epoch: 2,
                commit: [4; 32],
                deliveries: vec![],
            },
            OpBody::VkGrant {
                device_id: [3; 16],
                keys: vec![(0, [1; 32]), (1, [0; 32]), (1, [9; 32])],
                delivery: vec![7, 7],
            },
            OpBody::DeviceWipe {
                device_id: [9; 16],
                remove: ([1; 16], 5),
                admin_sig: None,
            },
            OpBody::DeviceWipe {
                device_id: [9; 16],
                remove: ([1; 16], 5),
                admin_sig: Some([3; 64]),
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
        let v = keylet_cbor::decode(&bytes).unwrap();
        let Value::Map(m) = v else { panic!() };
        let with = |idx: usize, nv: Value| {
            let mut m2 = m.clone();
            m2[idx].1 = nv;
            keylet_cbor::encode(&Value::Map(m2))
        };
        assert!(Op::decode(&with(0, Value::Int(3))).is_err(), "version");
        assert!(Op::decode(&with(0, Value::Int(0))).is_err(), "version");
        assert_eq!(
            Op::decode_versioned(&with(0, Value::Int(2))).unwrap(),
            (good.clone(), OP_VERSION_2),
            "v2 is a known format"
        );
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
        assert!(Op::decode(&keylet_cbor::encode(&Value::Map(extra))).is_err());
        assert!(Op::decode(&keylet_cbor::encode(&Value::Map(m[..7].to_vec()))).is_err());
        // body rules
        let bad_body = |b: Value| with(7, Value::Bytes(keylet_cbor::encode(&b)));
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
            body: OpBody::DeviceAdd {
                record: r,
                admin_sig: None,
            },
            ..put_op(1)
        };
        assert!(Op::decode(&ad.encode()).is_err());
    }

    #[test]
    fn admin_message_binds_the_op_slot_clock_and_body_but_not_the_signature() {
        let rm = |sig, lost, seq, dev| Op {
            device_id: dev,
            seq,
            body: OpBody::DeviceRemove {
                device_id: [9; 16],
                cutoff: 4,
                lost,
                admin_sig: sig,
            },
            ..put_op(1)
        };
        let base = rm(None, false, 5, D).admin_message().unwrap();
        assert!(base.starts_with(ADMIN_SIG_CONTEXT));
        assert_eq!(
            rm(Some([1; 64]), false, 5, D).admin_message().unwrap(),
            base
        );
        assert_ne!(rm(None, true, 5, D).admin_message().unwrap(), base);
        assert_ne!(rm(None, false, 6, D).admin_message().unwrap(), base);
        assert_ne!(rm(None, false, 5, [4; 16]).admin_message().unwrap(), base);
        let mut later = rm(None, false, 5, D);
        later.hlc = Hlc(later.hlc.0 + 1);
        assert_ne!(later.admin_message().unwrap(), base);
        let mut other_epoch = rm(None, false, 5, D);
        other_epoch.epoch += 1;
        assert_ne!(other_epoch.admin_message().unwrap(), base);
        assert!(put_op(1).admin_message().is_none());
        // The signature key is optional on the wire and must be 64 bytes when present.
        let signed = rm(Some([1; 64]), false, 5, D);
        assert_eq!(Op::decode(&signed.encode()).unwrap(), signed);
        let mut bad = signed.encode().to_vec();
        assert!(Op::decode(&bad).is_ok());
        bad.truncate(bad.len() - 1);
        assert!(Op::decode(&bad).is_err());
    }

    fn key_op(kind: u8, body: Value, epoch: u64) -> Vec<u8> {
        let mut m = vec![
            (Value::Int(0), Value::Int(1)),
            (Value::Int(1), Value::Bytes(V.to_vec())),
            (Value::Int(2), Value::Int(i128::from(epoch))),
            (Value::Int(3), Value::Bytes(D.to_vec())),
            (Value::Int(4), Value::Int(1)),
            (Value::Int(5), Value::Int(1000)),
            (Value::Int(6), Value::Int(i128::from(kind))),
        ];
        m.push((Value::Int(7), Value::Bytes(keylet_cbor::encode(&body))));
        keylet_cbor::encode(&Value::Map(m))
    }

    fn rotate_body(epoch: i128, devs: Vec<Value>) -> Value {
        Value::Map(vec![
            (Value::Int(0), Value::Int(epoch)),
            (Value::Int(1), Value::Bytes(vec![0; 32])),
            (Value::Int(2), Value::Array(devs)),
        ])
    }

    fn deliv(d: u8, extra: bool) -> Value {
        let mut v = vec![Value::Bytes(vec![d; 16]), Value::Bytes(vec![1])];
        if extra {
            v.push(Value::Null);
        }
        Value::Array(v)
    }

    fn grant_body(keys: Vec<(i128, u8)>) -> Value {
        Value::Map(vec![
            (Value::Int(0), Value::Bytes(vec![5; 16])),
            (
                Value::Int(1),
                Value::Array(
                    keys.into_iter()
                        .map(|(e, c)| Value::Array(vec![Value::Int(e), Value::Bytes(vec![c; 32])]))
                        .collect(),
                ),
            ),
            (Value::Int(2), Value::Bytes(vec![1])),
        ])
    }

    #[test]
    fn vk_rotate_strict_rules() {
        assert!(Op::decode(&key_op(0x14, rotate_body(2, vec![deliv(1, false)]), 1)).is_ok());
        assert!(Op::decode(&key_op(0x14, rotate_body(2, vec![]), 1)).is_ok());
        assert!(
            Op::decode(&key_op(0x14, rotate_body(0, vec![]), 0)).is_err(),
            "epoch' must be at least 1"
        );
        assert!(
            Op::decode(&key_op(0x14, rotate_body(1, vec![]), 0)).is_ok(),
            "any epoch' >= 1 decodes"
        );
        assert!(Op::decode(&key_op(0x14, rotate_body(3, vec![]), 1)).is_ok());
        let max = i128::from(u32::MAX);
        assert!(Op::decode(&key_op(0x14, rotate_body(max, vec![]), 1)).is_ok());
        assert!(
            Op::decode(&key_op(0x14, rotate_body(max + 1, vec![]), 1)).is_err(),
            "overflow"
        );
        assert!(Op::decode(&key_op(0x14, rotate_body(1 << 33, vec![]), 1)).is_err());
        assert!(
            Op::decode(&key_op(
                0x14,
                rotate_body(2, vec![deliv(2, false), deliv(1, false)]),
                1
            ))
            .is_err(),
            "unsorted"
        );
        assert!(
            Op::decode(&key_op(
                0x14,
                rotate_body(2, vec![deliv(1, false), deliv(1, false)]),
                1
            ))
            .is_err(),
            "duplicate"
        );
        assert!(
            Op::decode(&key_op(0x14, rotate_body(2, vec![deliv(1, true)]), 1)).is_err(),
            "3-element entry"
        );
        let many: Vec<Value> = (0..=MAX_DELIVERIES as u16)
            .map(|i| {
                Value::Array(vec![
                    Value::Bytes([i.to_be_bytes().as_slice(), &[0; 14]].concat()),
                    Value::Bytes(vec![]),
                ])
            })
            .collect();
        assert!(
            Op::decode(&key_op(0x14, rotate_body(2, many), 1)).is_err(),
            "cap"
        );
    }

    #[test]
    fn vk_grant_strict_rules() {
        let ok = |k| Op::decode(&key_op(0x16, grant_body(k), 1));
        assert!(ok(vec![(0, 1)]).is_ok());
        assert!(ok(vec![(0, 1), (1, 0), (1, 1)]).is_ok());
        assert!(ok(vec![]).is_err(), "empty");
        assert!(ok(vec![(1, 1), (0, 1)]).is_err(), "unsorted");
        assert!(ok(vec![(1, 1), (1, 0)]).is_err(), "unsorted commit");
        assert!(ok(vec![(1, 1), (1, 1)]).is_err(), "duplicate");
        assert!(ok(vec![(1 << 33, 1)]).is_err(), "epoch range");
        let mut b = grant_body(vec![(1, 1)]);
        let Value::Map(m) = &mut b else { panic!() };
        m[1].1 = Value::Array(vec![Value::Array(vec![
            Value::Int(1),
            Value::Bytes(vec![1; 32]),
            Value::Null,
        ])]);
        assert!(Op::decode(&key_op(0x16, b, 1)).is_err(), "3-element entry");
        let body = OpBody::VkGrant {
            device_id: D,
            keys: vec![(0, [0; 32])],
            delivery: vec![],
        };
        assert!(body.is_key_op() && !body.is_device_op() && !body.is_item_op());
        assert_eq!(body.kind(), OpKind::VkGrant);
        assert_eq!(OpKind::from_code(0x14), OpKind::VkRotate);
        assert_eq!(OpKind::VkRotate.code(), 0x14);
    }

    #[test]
    fn ring_open_no_key_and_invalid() {
        let k = keys(1);
        let mut ring = KeyRing::new(V);
        ring.insert(1, vk(4)).unwrap();
        let olk4 = Olk::derive(&vk(4), &V, 1);
        let rec = seal_record(&olk4, &k, &put_op(1)).unwrap();
        let o = open_record_ring(&ring, &V, &rec).unwrap();
        assert_eq!(o.epoch, 1);
        assert_eq!(o.decode_op(&V).unwrap(), put_op(1));
        // Epoch the ring lacks, and a key of that epoch that does not open it.
        let mut other = KeyRing::new(V);
        assert_eq!(
            open_record_ring(&other, &V, &rec).unwrap_err(),
            OpenError::NoKey
        );
        other.insert(0, vk(1)).unwrap();
        assert_eq!(
            open_record_ring(&other, &V, &rec).unwrap_err(),
            OpenError::NoKey
        );
        other.insert(1, vk(5)).unwrap();
        assert_eq!(
            open_record_ring(&other, &V, &rec).unwrap_err(),
            OpenError::NoKey
        );
        other.insert(1, vk(4)).unwrap();
        assert!(open_record_ring(&other, &V, &rec).is_ok());
        // Garbage.
        assert_eq!(
            open_record_ring(&ring, &V, &[]).unwrap_err(),
            OpenError::Invalid
        );
        assert_eq!(
            open_record_ring(&ring, &V, &[1; 40]).unwrap_err(),
            OpenError::Invalid
        );
        assert_eq!(
            open_record_ring(&ring, &V, &rec[..30]).unwrap_err(),
            OpenError::Invalid
        );
        // A non-OpLog envelope.
        let env = seal(Kind::Snapshot, &olk4, 1, b"x", b"").unwrap();
        let rec2 = [D.as_slice(), &1u64.to_be_bytes(), &env].concat();
        assert_eq!(
            open_record_ring(&ring, &V, &rec2).unwrap_err(),
            OpenError::Invalid
        );
        // AEAD ok but not a padded signed op.
        let env = seal(Kind::OpLog, &olk4, 1, b"short", &aad::op(&V, &D, 1)).unwrap();
        let rec3 = [D.as_slice(), &1u64.to_be_bytes(), &env].concat();
        assert_eq!(
            open_record_ring(&ring, &V, &rec3).unwrap_err(),
            OpenError::Invalid
        );
    }

    fn pw_body(ids: &[u8], sig: Option<[u8; 64]>) -> OpBody {
        OpBody::PasswordChange {
            deliveries: ids.iter().map(|i| ([*i; 16], vec![*i; 5])).collect(),
            admin_sig: sig,
        }
    }

    #[test]
    fn password_change_codec_round_trip() {
        for b in [
            pw_body(&[], None),
            pw_body(&[1, 2, 3], None),
            pw_body(&[1, 9], Some([7; 64])),
        ] {
            let op = Op {
                body: b.clone(),
                ..put_op(1)
            };
            assert_eq!(op.kind(), OpKind::PasswordChange);
            let back = Op::decode(&op.encode()).unwrap();
            assert_eq!(back.body, b);
        }
        let signed = Op {
            body: pw_body(&[1], Some([7; 64])),
            ..put_op(1)
        };
        let unsigned = Op {
            body: pw_body(&[1], None),
            ..put_op(1)
        };
        assert_eq!(signed.admin_message(), unsigned.admin_message());
        assert!(signed.admin_message().is_some());
    }

    #[test]
    fn password_change_rejects_bad_lists() {
        let enc = |ids: Vec<[u8; 16]>| {
            keylet_cbor::encode(&Value::Map(vec![(
                Value::Int(0),
                Value::Array(
                    ids.into_iter()
                        .map(|d| {
                            Value::Array(vec![Value::Bytes(d.to_vec()), Value::Bytes(vec![1])])
                        })
                        .collect(),
                ),
            )]))
        };
        let dec = |b: &[u8]| OpBody::decode(OpKind::PasswordChange, b);
        assert!(dec(&enc(vec![[1; 16], [2; 16]])).is_ok());
        assert!(dec(&enc(vec![[2; 16], [1; 16]])).is_err());
        assert!(dec(&enc(vec![[1; 16], [1; 16]])).is_err());
        let many = |n: usize| -> Vec<[u8; 16]> {
            (0..n)
                .map(|i| {
                    let mut d = [0u8; 16];
                    d[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    d
                })
                .collect()
        };
        assert!(dec(&enc(many(1024))).is_ok());
        assert!(dec(&enc(many(1025))).is_err());
    }

    #[test]
    fn device_wipe_codec_is_strict_and_admin_signable() {
        let wipe = |extra: Option<Value>, remove: Value| {
            let mut m = vec![
                (Value::Int(0), Value::Bytes(vec![9; 16])),
                (Value::Int(1), remove),
            ];
            if let Some(x) = extra {
                m.push((Value::Int(2), x));
            }
            keylet_cbor::encode(&Value::Map(m))
        };
        let good_remove = || Value::Array(vec![Value::Bytes(vec![1; 16]), Value::Int(4)]);
        assert!(OpBody::decode(OpKind::DeviceWipe, &wipe(None, good_remove())).is_ok());
        assert!(
            OpBody::decode(
                OpKind::DeviceWipe,
                &wipe(Some(Value::Bytes(vec![1; 64])), good_remove())
            )
            .is_ok()
        );
        // seq 0, a short author, a wrong-length signature, a 3-entry remove: all rejected.
        for bad in [
            wipe(
                None,
                Value::Array(vec![Value::Bytes(vec![1; 16]), Value::Int(0)]),
            ),
            wipe(
                None,
                Value::Array(vec![Value::Bytes(vec![1; 15]), Value::Int(4)]),
            ),
            wipe(Some(Value::Bytes(vec![1; 63])), good_remove()),
            wipe(
                None,
                Value::Array(vec![
                    Value::Bytes(vec![1; 16]),
                    Value::Int(4),
                    Value::Int(4),
                ]),
            ),
        ] {
            assert!(OpBody::decode(OpKind::DeviceWipe, &bad).is_err());
        }
        // The admin message binds the named remove but not the signature.
        let mk = |remove, sig| Op {
            body: OpBody::DeviceWipe {
                device_id: [9; 16],
                remove,
                admin_sig: sig,
            },
            ..put_op(3)
        };
        let m = mk(([1; 16], 4), None).admin_message().unwrap();
        assert_eq!(m, mk(([1; 16], 4), Some([5; 64])).admin_message().unwrap());
        assert_ne!(m, mk(([1; 16], 5), None).admin_message().unwrap());
        assert_eq!(m[ADMIN_SIG_CONTEXT.len() + 16 + 16 + 8 + 4 + 8], 0x18);
        assert!(
            OpBody::DeviceWipe {
                device_id: [0; 16],
                remove: ([0; 16], 1),
                admin_sig: None
            }
            .is_device_op()
        );
    }

    // ---- history_purge (ADR 0010 C/D) ---------------------------------------------------

    fn purge_op(scope: PurgeScope, sig: Option<[u8; 64]>, hlc_ms: u64) -> Op {
        Op {
            vault_id: V,
            epoch: 1,
            device_id: [1; 16],
            seq: 4,
            hlc: Hlc::from_ms(hlc_ms),
            body: OpBody::HistoryPurge {
                scope,
                admin_sig: sig,
            },
        }
    }

    fn purge_scopes() -> Vec<PurgeScope> {
        vec![
            PurgeScope::All {
                floor: Hlc::from_ms(5),
            },
            PurgeScope::Items {
                floor: Hlc::from_ms(5),
                ids: vec![[1; 16], [2; 16], [9; 16]],
            },
            PurgeScope::Field {
                floor: (Hlc::from_ms(5), [3; 16]),
                item: [7; 16],
                field: 18,
            },
        ]
    }

    #[test]
    fn history_purge_round_trips_signed_and_unsigned() {
        for scope in purge_scopes() {
            for sig in [None, Some([5u8; 64])] {
                let op = purge_op(scope.clone(), sig, 10);
                assert_eq!(Op::decode(&op.encode()).unwrap(), op);
                assert_eq!(op.kind(), OpKind::HistoryPurge);
                assert_eq!(op.kind().code(), 0x17);
                assert_eq!(OpKind::from_code(0x17), OpKind::HistoryPurge);
                assert!(op.body.is_history_purge() && !op.body.is_item_op());
                assert!(!op.body.is_device_op() && !op.body.is_key_op());
            }
        }
    }

    #[test]
    fn history_purge_body_is_the_documented_map() {
        // all: {0: 0, 1: floor, 2: sig}
        let all = OpBody::HistoryPurge {
            scope: PurgeScope::All { floor: Hlc(9) },
            admin_sig: Some([1; 64]),
        };
        assert_eq!(
            keylet_cbor::decode(&all.encode()).unwrap(),
            Value::Map(vec![
                (Value::Int(0), Value::Int(0)),
                (Value::Int(1), Value::Int(9)),
                (Value::Int(2), Value::Bytes(vec![1; 64])),
            ])
        );
        // field: {0: 2, 1: [hlc, device], 2: sig, 3: [item, field]}
        let field = OpBody::HistoryPurge {
            scope: PurgeScope::Field {
                floor: (Hlc(9), [2; 16]),
                item: [3; 16],
                field: 20,
            },
            admin_sig: Some([1; 64]),
        };
        assert_eq!(
            keylet_cbor::decode(&field.encode()).unwrap(),
            Value::Map(vec![
                (Value::Int(0), Value::Int(2)),
                (
                    Value::Int(1),
                    Value::Array(vec![Value::Int(9), Value::Bytes(vec![2; 16])])
                ),
                (Value::Int(2), Value::Bytes(vec![1; 64])),
                (
                    Value::Int(3),
                    Value::Array(vec![Value::Bytes(vec![3; 16]), Value::Int(20)])
                ),
            ])
        );
    }

    fn purge_body(m: Vec<(i128, Value)>) -> Vec<u8> {
        keylet_cbor::encode(&Value::Map(
            m.into_iter().map(|(k, v)| (Value::Int(k), v)).collect(),
        ))
    }

    #[test]
    fn history_purge_decoder_rejects_what_the_adr_forbids() {
        let dec = |b: Vec<u8>| OpBody::decode(OpKind::HistoryPurge, &b);
        let sig = Value::Bytes(vec![1; 64]);
        let ids = |v: &[u8]| Value::Array(v.iter().map(|b| Value::Bytes(vec![*b; 16])).collect());
        let items = |floor: i128, l: Value| {
            purge_body(vec![
                (0, Value::Int(1)),
                (1, Value::Int(floor)),
                (2, sig.clone()),
                (3, l),
            ])
        };
        assert!(dec(items(5, ids(&[1, 2]))).is_ok());
        // Empty, unsorted, duplicate, settings item, and over 1 024 ids.
        assert!(dec(items(5, ids(&[]))).is_err());
        assert!(dec(items(5, ids(&[2, 1]))).is_err());
        assert!(dec(items(5, ids(&[1, 1]))).is_err());
        let settings = Value::Array(vec![Value::Bytes(SETTINGS_ITEM_ID.to_vec())]);
        assert!(dec(items(5, settings)).is_err());
        let many = |n: usize| {
            Value::Array(
                (0..n)
                    .map(|i| {
                        let mut id = [0u8; 16];
                        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                        Value::Bytes(id.to_vec())
                    })
                    .collect(),
            )
        };
        assert!(dec(items(5, many(MAX_PURGE_ITEMS))).is_ok());
        assert!(dec(items(5, many(MAX_PURGE_ITEMS + 1))).is_err());
        // A field below 16 and the settings item.
        let field = |item: Vec<u8>, f: i128| {
            purge_body(vec![
                (0, Value::Int(2)),
                (
                    1,
                    Value::Array(vec![Value::Int(5), Value::Bytes(vec![3; 16])]),
                ),
                (2, sig.clone()),
                (3, Value::Array(vec![Value::Bytes(item), Value::Int(f)])),
            ])
        };
        assert!(dec(field(vec![7; 16], 16)).is_ok());
        assert!(dec(field(vec![7; 16], 15)).is_err());
        assert!(dec(field(SETTINGS_ITEM_ID.to_vec(), 20)).is_err());
        // Wrong scope kind, key sets, key order, types and sizes.
        assert!(dec(purge_body(vec![(0, Value::Int(3)), (1, Value::Int(5))])).is_err());
        assert!(dec(purge_body(vec![(0, Value::Int(0))])).is_err());
        assert!(
            dec(purge_body(vec![
                (0, Value::Int(0)),
                (1, Value::Int(5)),
                (3, ids(&[1])),
            ]))
            .is_err(),
            "all takes no list"
        );
        assert!(
            dec(purge_body(vec![
                (0, Value::Int(1)),
                (1, Value::Int(5)),
                (2, sig.clone()),
            ]))
            .is_err(),
            "items needs a list"
        );
        assert!(
            dec(purge_body(vec![
                (0, Value::Int(0)),
                (1, Value::Int(5)),
                (2, Value::Bytes(vec![1; 63])),
            ]))
            .is_err()
        );
        assert!(
            dec(purge_body(vec![
                (0, Value::Int(0)),
                (1, Value::Int(-5)),
                (2, sig.clone()),
            ]))
            .is_err()
        );
        assert!(
            dec(purge_body(vec![
                (0, Value::Int(0)),
                (1, Value::Int(5)),
                (2, sig.clone()),
                (4, Value::Int(0)),
            ]))
            .is_err(),
            "extra key"
        );
        // Not even a map.
        assert!(dec(keylet_cbor::encode(&Value::Array(vec![]))).is_err());
        assert!(dec(vec![]).is_err());
    }

    #[test]
    fn a_floor_above_the_ops_own_hlc_does_not_decode() {
        for scope in purge_scopes() {
            // The floor is at HLC 5 ms: fine from 6 ms on, not before.
            assert!(Op::decode(&purge_op(scope.clone(), None, 6).encode()).is_ok());
            assert!(
                Op::decode(&purge_op(scope.clone(), None, 4).encode()).is_err(),
                "{scope:?}"
            );
        }
        // Same HLC, device above the author: a concurrent write's id, so not the past.
        let at = |dev: u8| PurgeScope::Field {
            floor: (Hlc::from_ms(5), [dev; 16]),
            item: [7; 16],
            field: 18,
        };
        assert!(Op::decode(&purge_op(at(1), None, 5).encode()).is_ok());
        assert!(Op::decode(&purge_op(at(2), None, 5).encode()).is_err());
    }

    #[test]
    fn history_purge_admin_message_binds_kind_scope_and_slot_but_not_the_signature() {
        let all = PurgeScope::All {
            floor: Hlc::from_ms(5),
        };
        let base = purge_op(all.clone(), None, 10).admin_message().unwrap();
        assert_eq!(
            purge_op(all.clone(), Some([9; 64]), 10)
                .admin_message()
                .unwrap(),
            base
        );
        assert_eq!(base[ADMIN_SIG_CONTEXT.len() + 16 + 16 + 8 + 4 + 8], 0x17);
        for other in [
            purge_op(
                PurgeScope::All {
                    floor: Hlc::from_ms(6),
                },
                None,
                10,
            ),
            purge_op(all.clone(), None, 11),
            Op {
                seq: 5,
                ..purge_op(all.clone(), None, 10)
            },
            Op {
                epoch: 2,
                ..purge_op(all.clone(), None, 10)
            },
            Op {
                device_id: [2; 16],
                ..purge_op(all.clone(), None, 10)
            },
        ] {
            assert_ne!(other.admin_message().unwrap(), base);
        }
        let items = purge_scopes()[1].clone();
        assert_ne!(
            purge_op(items, None, 10).admin_message().unwrap(),
            base,
            "the scope is bound"
        );
        // A signature over a device_remove of the same slot is not one over a purge.
        let rm = Op {
            body: OpBody::DeviceRemove {
                device_id: [3; 16],
                cutoff: 0,
                lost: false,
                admin_sig: None,
            },
            ..purge_op(all, None, 10)
        };
        assert_ne!(rm.admin_message().unwrap(), base);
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
        assert_eq!(o.decode_op(&V).unwrap(), op);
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
        assert_eq!(o.decode_op(&V).unwrap_err(), Error::HeaderMismatch);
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

    fn caps_body(extra: Vec<(Value, Value)>) -> Vec<u8> {
        let mut m = vec![
            (Value::Int(0), Value::Int(2)),
            (Value::Int(1), Value::Array(vec![Value::Int(1)])),
            (Value::Int(2), Value::Array(vec![Value::Int(1)])),
        ];
        m.extend(extra);
        keylet_cbor::encode(&Value::Map(m))
    }

    #[test]
    fn device_caps_body() {
        assert_eq!(OpKind::from_code(0x1C), OpKind::DeviceCaps);
        assert_eq!(OpKind::DeviceCaps.code(), 0x1C);
        let b = OpBody::DeviceCaps {
            protocol: 2,
            suites: vec![1],
            algs: vec![1],
            unknown: vec![],
        };
        let bytes = b.encode();
        assert_eq!(bytes.as_slice(), caps_body(vec![]).as_slice());
        assert_eq!(OpBody::decode(OpKind::DeviceCaps, &bytes).unwrap(), b);
        // Newer keys (3 and up) are kept and written back unchanged.
        let newer = caps_body(vec![(Value::Int(3), Value::Text("x".into()))]);
        let d = OpBody::decode(OpKind::DeviceCaps, &newer).unwrap();
        assert_eq!(d.encode().as_slice(), newer.as_slice());
        let bad = |v: Value| OpBody::decode(OpKind::DeviceCaps, &keylet_cbor::encode(&v)).is_err();
        let with = |i: usize, x: Value| {
            let mut m = match keylet_cbor::decode(&caps_body(vec![])).unwrap() {
                Value::Map(m) => m,
                _ => unreachable!(),
            };
            m[i].1 = x;
            Value::Map(m)
        };
        assert!(bad(with(0, Value::Int(0))), "protocol 0");
        assert!(bad(with(0, Value::Int(65_536))), "protocol above u16");
        assert!(bad(with(1, Value::Array(vec![]))), "empty suites");
        assert!(
            bad(with(1, Value::Array(vec![Value::Int(2), Value::Int(1)]))),
            "unsorted"
        );
        assert!(
            bad(with(2, Value::Array(vec![Value::Int(1), Value::Int(1)]))),
            "duplicate"
        );
        assert!(
            bad(with(2, Value::Array(vec![Value::Int(256)]))),
            "not a byte"
        );
        assert!(
            bad(Value::Map(vec![(Value::Int(0), Value::Int(2))])),
            "missing keys"
        );
        let many = (0..=MAX_CAPS_LIST as i128).map(Value::Int).collect();
        assert!(bad(with(1, Value::Array(many))), "too long");
    }

    #[test]
    fn device_record_extension_round_trips_and_is_signed() {
        let k = keys(4);
        let mut r = record_for(&k, [4; 16]);
        r.ext = RecordExt {
            keys: vec![AlgKey::new(keylet_crypto::KeyAlg::Ed25519, &k.npk()).unwrap()],
            unknown: vec![(Value::Int(12), Value::Bytes(vec![1, 2]))],
        };
        assert_eq!(DeviceRecord::decode(&r.encode()).unwrap(), r);
        let add = OpBody::DeviceAdd {
            record: r.clone(),
            admin_sig: Some([5; 64]),
        };
        let bytes = add.encode();
        assert_eq!(OpBody::decode(OpKind::DeviceAdd, &bytes).unwrap(), add);
        // The admin signature covers the extension.
        let op = |rec: DeviceRecord| Op {
            vault_id: V,
            epoch: 0,
            device_id: D,
            seq: 1,
            hlc: Hlc(1),
            body: OpBody::DeviceAdd {
                record: rec,
                admin_sig: None,
            },
        };
        let mut r2 = r.clone();
        r2.ext.unknown.clear();
        assert_ne!(op(r).admin_message(), op(r2).admin_message());
        // Strictness: key 6 is not a record key; key order and alg order are canonical.
        let enc = |m: Vec<(Value, Value)>| keylet_cbor::encode(&Value::Map(m));
        let Value::Map(base) = keylet_cbor::decode(&record_for(&k, [4; 16]).encode()).unwrap()
        else {
            unreachable!()
        };
        let mut m = base.clone();
        m.push((Value::Int(6), Value::Bytes(vec![0; 64])));
        assert!(
            DeviceRecord::decode(&enc(m)).is_err(),
            "admin sig in a record"
        );
        let key = |a: u8, n: usize| {
            let mut b = vec![a];
            b.resize(1 + n, 9);
            Value::Bytes(b)
        };
        let mut m = base.clone();
        m.push((
            Value::Int(7),
            Value::Array(vec![key(0x7f, 3), key(0x7e, 3)]),
        ));
        assert!(DeviceRecord::decode(&enc(m)).is_err(), "alg order");
        let mut m = base.clone();
        m.push((Value::Int(7), Value::Array(vec![])));
        assert!(DeviceRecord::decode(&enc(m)).is_err(), "empty key list");
        let mut m = base.clone();
        m.push((Value::Int(7), Value::Array(vec![key(0x01, 31)])));
        assert!(DeviceRecord::decode(&enc(m)).is_err(), "Ed25519 key length");
        let mut m = base;
        m.push((Value::Int(7), Value::Array(vec![key(0x7e, 3)])));
        assert!(DeviceRecord::decode(&enc(m)).is_ok(), "unknown alg kept");
    }

    #[test]
    fn op_v2_signs_with_an_alg_block_and_splits_cleanly() {
        let k = keys(1);
        let op = put_op(4);
        let signed = sign_op_v2(&k, &op);
        let (bytes, sig) = split_signed(&signed).unwrap();
        assert_eq!(bytes, op.encode_v(OP_VERSION_2).as_slice());
        let OpSig::V2(block) = &sig else { panic!("v2") };
        assert_eq!(block.alg(), keylet_crypto::SigAlg::Ed25519);
        let opened = OpenedRecord {
            record: vec![],
            device_id: op.device_id,
            seq: op.seq,
            epoch: op.epoch,
            op_bytes: Zeroizing::new(bytes.to_vec()),
            sig: sig.clone(),
        };
        assert!(opened.verify(&k.dpk()));
        assert!(!opened.verify(&keys(2).dpk()));
        assert_eq!(opened.decode_op(&V).unwrap(), op);
        // A v2 body under a v1 signature form (or the reverse) doesn't decode.
        let mixed = OpenedRecord {
            sig: OpSig::V1([0; 64]),
            ..opened
        };
        assert!(mixed.decode_op(&V).is_err());
        // v1 is unchanged.
        let s1 = sign_op(&k, &op);
        let (b1, sig1) = split_signed(&s1).unwrap();
        assert_eq!(b1, op.encode().as_slice());
        assert!(matches!(sig1, OpSig::V1(_)));
        // The v2 Ed25519 half doesn't verify as a v1 signature.
        let OpSig::V2(block) = sig else {
            unreachable!()
        };
        let raw: [u8; 64] = block.to_bytes()[1..].try_into().unwrap();
        assert!(verify_strict(&k.dpk(), &signing_message(bytes), &raw).is_err());
    }
}

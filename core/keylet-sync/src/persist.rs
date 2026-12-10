//! What a store persists and how it round-trips (ADR 0003 §10): the non-record engine state,
//! the full restore input and the incremental delta.

use crate::engine::DeviceFlags;
use crate::{
    Error, Hlc, codec,
    control::ControlState,
    mailbox::{self, MailboxState},
    registry::Anchor,
    ring::{KeyId, KeyRing},
    state::ItemState,
    vv::VersionVector,
};
use keylet_cbor::Value;
use keylet_crypto::{DeviceId, VaultId};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

const FLAG_EQUIVOCATION: u64 = 1;
const FLAG_CLOCK_DRIFT: u64 = 2;

/// The engine state that cannot be recomputed from records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncState {
    /// Highest contiguous verified seq per device.
    pub vv: VersionVector,
    /// The clock's last HLC.
    pub clock: Hlc,
    /// The latest version vector each peer acknowledged.
    pub acks: BTreeMap<DeviceId, VersionVector>,
    /// Devices flagged for equivocation or clock drift.
    pub flags: BTreeMap<DeviceId, DeviceFlags>,
    /// The key ring (key 4); `None` for a state written before VK rotation existed.
    pub ring: Option<KeyRing>,
    /// The password-change marker `(hlc, author, seq)` (key 5); `None` before any change.
    pub pw_marker: Option<(Hlc, DeviceId, u64)>,
    /// Per-mailbox Keylet Sync state (key 6); empty when absent (ADR 0003 §14).
    pub mailboxes: BTreeMap<KeyId, MailboxState>,
    /// SHA-256 of the normalized URL of the server the mailbox cursors belong to (inside key 6);
    /// `None` when unknown.
    pub mailbox_server: Option<[u8; 32]>,
    /// Control-message and wipe state (key 7; absent when empty, ADR 0008).
    pub control: ControlState,
}

impl SyncState {
    /// Deterministic CBOR `{0: vv, 1: clock, 2: {device: vv}, 3: {device: flag bits}, 4: ring}`,
    /// key 4 only when a ring is set. Flag entries with no bit set are omitted. (`keylet_cbor::encode` sorts map keys itself.)
    pub fn encode(&self) -> Vec<u8> {
        let acks = self
            .acks
            .iter()
            .map(|(d, v)| (Value::Bytes(d.to_vec()), v.to_value()))
            .collect();
        let flags = self
            .flags
            .iter()
            .filter_map(|(d, f)| {
                let bits = (if f.equivocation { FLAG_EQUIVOCATION } else { 0 })
                    | (if f.clock_drift { FLAG_CLOCK_DRIFT } else { 0 });
                (bits != 0).then(|| (Value::Bytes(d.to_vec()), codec::int_value(bits)))
            })
            .collect();
        let mut map = vec![
            (Value::Int(0), self.vv.to_value()),
            (Value::Int(1), codec::int_value(self.clock.0)),
            (Value::Int(2), Value::Map(acks)),
            (Value::Int(3), Value::Map(flags)),
        ];
        if let Some(r) = &self.ring {
            map.push((Value::Int(4), r.to_value()));
        }
        if let Some((h, d, q)) = &self.pw_marker {
            map.push((
                Value::Int(5),
                Value::Array(vec![
                    codec::int_value(h.0),
                    Value::Bytes(d.to_vec()),
                    codec::int_value(*q),
                ]),
            ));
        }
        if !self.mailboxes.is_empty() || self.mailbox_server.is_some() {
            map.push((
                Value::Int(6),
                mailbox::state_to_value(&self.mailboxes, self.mailbox_server.as_ref()),
            ));
        }
        if !self.control.is_empty() {
            map.push((Value::Int(7), self.control.to_value()));
        }
        let mut v = Value::Map(map);
        let out = keylet_cbor::encode(&v);
        v.zeroize();
        out
    }

    /// Strict decode: keys 0..=3 required, 4 (ring), 5 (password-change marker), 6 (mailbox state, never empty) and 7 (control state, never empty) optional, canonical, 16-byte device ids, non-zero flag
    /// values using only bits 0 and 1.
    pub fn decode(bytes: &[u8], vault_id: &VaultId) -> Result<Self, Error> {
        let v = Zeroizing::new(keylet_cbor::decode(bytes)?);
        let mut f: Vec<Option<&Value>> = vec![None; 8];
        for (k, val) in codec::pairs(&v)? {
            let i = usize::try_from(codec::int(k)?).map_err(|_| Error::Malformed("map keys"))?;
            *f.get_mut(i).ok_or(Error::Malformed("map keys"))? = Some(val);
        }
        let req = |i: usize| f[i].ok_or(Error::Malformed("map keys"));
        let (f0, f1, f2, f3) = (req(0)?, req(1)?, req(2)?, req(3)?);
        let vv = VersionVector::from_value(f0)?;
        let clock = Hlc(codec::int(f1)?);
        let mut acks = BTreeMap::new();
        for (k, val) in codec::pairs(f2)? {
            acks.insert(codec::array::<16>(k)?, VersionVector::from_value(val)?);
        }
        let mut flags = BTreeMap::new();
        for (k, val) in codec::pairs(f3)? {
            let bits = codec::int(val)?;
            if bits == 0 || bits & !(FLAG_EQUIVOCATION | FLAG_CLOCK_DRIFT) != 0 {
                return Err(Error::Malformed("device flags"));
            }
            flags.insert(
                codec::array::<16>(k)?,
                DeviceFlags {
                    equivocation: bits & FLAG_EQUIVOCATION != 0,
                    clock_drift: bits & FLAG_CLOCK_DRIFT != 0,
                },
            );
        }
        let ring = f[4].map(|r| KeyRing::from_value(vault_id, r)).transpose()?;
        let pw_marker = f[5]
            .map(|m| -> Result<_, Error> {
                let [h, d, q] = codec::items(m)? else {
                    return Err(Error::Malformed("pw marker"));
                };
                Ok((Hlc(codec::int(h)?), codec::array::<16>(d)?, codec::int(q)?))
            })
            .transpose()?;
        let (mailboxes, mailbox_server) = f[6]
            .map(mailbox::state_from_value)
            .transpose()?
            .unwrap_or_default();
        if f[6].is_some() && mailboxes.is_empty() && mailbox_server.is_none() {
            return Err(Error::Malformed("mailbox state"));
        }
        let control = f[7]
            .map(ControlState::from_value)
            .transpose()?
            .unwrap_or_default();
        let out = Self {
            vv,
            clock,
            acks,
            flags,
            ring,
            pw_marker,
            mailboxes,
            mailbox_server,
            control,
        };
        if out.encode() != bytes {
            return Err(Error::Malformed("sync state"));
        }
        Ok(out)
    }
}

/// Everything [`crate::Engine::restore`] needs from a store.
pub struct Restore {
    /// The vault id.
    pub vault_id: VaultId,
    /// The key epoch.
    pub epoch: u32,
    /// This device's id.
    pub device_id: DeviceId,
    /// The trust anchor: genesis id, genesis DPK and admin public key.
    pub anchor: Anchor,
    /// The compacted base items.
    pub base: Vec<ItemState>,
    /// Stored verified log records.
    pub log: Vec<Vec<u8>>,
    /// Stored pending records.
    pub pending: Vec<Vec<u8>>,
    /// The persisted sync state.
    pub state: SyncState,
}

impl core::fmt::Debug for Restore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Restore")
            .field("device_id", &self.device_id)
            .field("base", &self.base.len())
            .field("log", &self.log.len())
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

/// What changed since the last save: write it in one transaction, then call
/// [`crate::Engine::mark_persisted`].
#[derive(Clone)]
pub struct Delta {
    /// Log records to insert, as `(device, seq, record)`.
    pub log_added: Vec<(DeviceId, u64, Vec<u8>)>,
    /// Log records to delete (folded into the base).
    pub log_removed: Vec<(DeviceId, u64)>,
    /// The complete pending set, present only if it changed.
    pub pending: Option<Vec<(DeviceId, u64, Vec<u8>)>>,
    /// Base items to upsert.
    pub base_changed: Vec<ItemState>,
    /// The sync state to store.
    pub state: SyncState,
}

impl Delta {
    /// True if there is no log, pending or base change (the sync state may still differ).
    pub fn is_empty_change(&self) -> bool {
        self.log_added.is_empty()
            && self.log_removed.is_empty()
            && self.pending.is_none()
            && self.base_changed.is_empty()
    }
}

impl core::fmt::Debug for Delta {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Delta")
            .field("log_added", &self.log_added.len())
            .field("log_removed", &self.log_removed.len())
            .field("pending", &self.pending.as_ref().map(Vec::len))
            .field("base_changed", &self.base_changed.len())
            .finish_non_exhaustive()
    }
}

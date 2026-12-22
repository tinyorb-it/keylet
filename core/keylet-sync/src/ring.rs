//! The key ring: every vault key this device has held (ADR 0003 §12).

use crate::{Error, codec};
use keylet_cbor::Value;
use keylet_crypto::{Olk, VaultId, VaultKey, vk_commit};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// A key's name: `(epoch, commit)`.
pub type KeyId = (u32, [u8; 32]);

/// Most keys a ring holds.
pub const MAX_RING: usize = 65_536;
const ENTRY_LEN: usize = 4 + 32;

/// `{KeyId -> VK}` for one vault. Never pruned.
pub struct KeyRing {
    vault_id: VaultId,
    keys: BTreeMap<KeyId, VaultKey>,
}

impl KeyRing {
    /// An empty ring.
    pub fn new(vault_id: VaultId) -> Self {
        Self {
            vault_id,
            keys: BTreeMap::new(),
        }
    }

    /// Adds a key and returns its id. Adding a key already held changes nothing.
    pub fn insert(&mut self, epoch: u32, vk: VaultKey) -> Result<KeyId, Error> {
        let id = (epoch, vk_commit(&vk, &self.vault_id, epoch));
        if self.keys.contains_key(&id) {
            return Ok(id);
        }
        if let Some(g) = self.genesis_epoch()
            && epoch <= g
        {
            return Err(Error::Malformed("genesis-epoch key"));
        }
        if self.keys.len() >= MAX_RING {
            return Err(Error::Malformed("key ring size"));
        }
        self.keys.insert(id, vk);
        Ok(id)
    }

    fn genesis_epoch(&self) -> Option<u32> {
        self.keys.keys().next().map(|k| k.0)
    }

    /// The genesis key: the unique key at the lowest epoch. `None` for an empty ring.
    pub fn genesis(&self) -> Option<KeyId> {
        self.keys.keys().next().copied()
    }

    /// The key with this id.
    pub fn get(&self, id: &KeyId) -> Option<&VaultKey> {
        self.keys.get(id)
    }

    /// True if the ring holds this key.
    pub fn contains(&self, id: &KeyId) -> bool {
        self.keys.contains_key(id)
    }

    /// Every id, ascending.
    pub fn ids(&self) -> impl Iterator<Item = &KeyId> {
        self.keys.keys()
    }

    /// The keys of one epoch, ascending by commit.
    pub fn at_epoch(&self, epoch: u32) -> impl Iterator<Item = (&KeyId, &VaultKey)> {
        self.keys.range((epoch, [0u8; 32])..=(epoch, [0xff; 32]))
    }

    /// Number of keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True if the ring holds no key.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The op-log key derived from one ring key.
    pub fn olk(&self, id: &KeyId) -> Option<Olk> {
        self.keys
            .get(id)
            .map(|vk| Olk::derive(vk, &self.vault_id, id.0))
    }

    /// The vault this ring belongs to.
    pub fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// CBOR array of `bstr(u32(epoch) ‖ VK)`, ascending by id. Contains secrets.
    pub fn to_value(&self) -> Value {
        Value::Array(
            self.keys
                .iter()
                .map(|(id, vk)| {
                    let mut b = Vec::with_capacity(ENTRY_LEN);
                    b.extend_from_slice(&id.0.to_be_bytes());
                    b.extend_from_slice(vk.expose());
                    Value::Bytes(b)
                })
                .collect(),
        )
    }

    /// Strict decode of [`KeyRing::to_value`]: non-empty, at most [`MAX_RING`], 36-byte
    /// entries, strictly ascending ids, exactly one key at the lowest epoch.
    pub fn from_value(vault_id: &VaultId, v: &Value) -> Result<Self, Error> {
        let items = codec::items(v)?;
        if items.is_empty() || items.len() > MAX_RING {
            return Err(Error::Malformed("key ring size"));
        }
        let mut ring = Self::new(*vault_id);
        let mut prev: Option<KeyId> = None;
        for it in items {
            let b = codec::bytes(it)?;
            if b.len() != ENTRY_LEN {
                return Err(Error::Malformed("key ring entry"));
            }
            let epoch = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&b[4..]);
            let vk = VaultKey::from_bytes(*k);
            let id = (epoch, vk_commit(&vk, vault_id, epoch));
            if prev.is_some_and(|p| p >= id) {
                return Err(Error::Malformed("key ring order"));
            }
            prev = Some(id);
            ring.insert(epoch, vk)?;
        }
        Ok(ring)
    }
}

impl Clone for KeyRing {
    fn clone(&self) -> Self {
        Self {
            vault_id: self.vault_id,
            keys: self
                .keys
                .iter()
                .map(|(id, vk)| (*id, VaultKey::from_bytes(*vk.expose())))
                .collect(),
        }
    }
}

impl core::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KeyRing {{ len: {} }}", self.keys.len())
    }
}

impl PartialEq for KeyRing {
    fn eq(&self, other: &Self) -> bool {
        self.vault_id == other.vault_id && self.keys.keys().eq(other.keys.keys())
    }
}

impl Eq for KeyRing {}

#[cfg(test)]
mod tests {
    use super::*;

    const V: VaultId = [7; 16];

    fn vk(b: u8) -> VaultKey {
        VaultKey::from_bytes([b; 32])
    }

    fn ring3() -> KeyRing {
        let mut r = KeyRing::new(V);
        r.insert(0, vk(1)).unwrap();
        r.insert(1, vk(2)).unwrap();
        r.insert(1, vk(3)).unwrap();
        r
    }

    fn arr(entries: Vec<Vec<u8>>) -> Value {
        Value::Array(entries.into_iter().map(Value::Bytes).collect())
    }
    fn entry(epoch: u32, b: u8) -> Vec<u8> {
        [epoch.to_be_bytes().as_slice(), &[b; 32]].concat()
    }

    #[test]
    fn insert_get_and_idempotence() {
        let mut r = KeyRing::new(V);
        assert!(r.is_empty());
        let id = r.insert(0, vk(1)).unwrap();
        assert_eq!(id, (0, vk_commit(&vk(1), &V, 0)));
        assert_eq!(r.insert(0, vk(1)).unwrap(), id);
        assert_eq!(r.len(), 1);
        assert!(r.contains(&id));
        assert_eq!(r.get(&id).unwrap().expose(), &[1; 32]);
        assert_eq!(
            r.insert(0, vk(2)).unwrap_err(),
            Error::Malformed("genesis-epoch key")
        );
        r.insert(1, vk(2)).unwrap();
        r.insert(1, vk(3)).unwrap();
        r.insert(2, vk(4)).unwrap();
        assert_eq!(r.at_epoch(1).count(), 2);
        assert_eq!(r.at_epoch(3).count(), 0);
        let ids: Vec<_> = r.ids().collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        assert!(r.olk(&id).is_some());
        assert!(r.olk(&(9, [0; 32])).is_none());
        assert_eq!(r.vault_id(), &V);
        assert_eq!(r.genesis(), Some(id));
        assert_eq!(KeyRing::new(V).genesis(), None);
        assert!(r.insert(0, vk(5)).is_err(), "no second genesis key");
    }

    #[test]
    fn genesis_epoch_need_not_be_zero() {
        let mut r = KeyRing::new(V);
        let g = r.insert(3, vk(1)).unwrap();
        assert_eq!(r.genesis(), Some(g));
        assert!(r.insert(3, vk(2)).is_err());
        assert!(r.insert(2, vk(2)).is_err());
        r.insert(4, vk(2)).unwrap();
        assert_eq!(KeyRing::from_value(&V, &r.to_value()).unwrap(), r);
    }

    #[test]
    fn ring_size_is_capped() {
        let mut r = KeyRing::new(V);
        r.insert(0, vk(0xaa)).unwrap();
        for i in 0..MAX_RING - 1 {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            r.insert(1, VaultKey::from_bytes(k)).unwrap();
        }
        assert_eq!(
            r.insert(1, vk(0xee)).unwrap_err(),
            Error::Malformed("key ring size")
        );
    }

    #[test]
    fn value_round_trip_clone_eq() {
        let r = ring3();
        let back = KeyRing::from_value(&V, &r.to_value()).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.clone(), r);
        assert_eq!(
            back.get(&(0, vk_commit(&vk(1), &V, 0))).unwrap().expose(),
            &[1; 32]
        );
        assert_ne!(KeyRing::new([8; 16]), KeyRing::new(V));
        let Value::Array(a) = r.to_value() else {
            panic!()
        };
        assert!(
            a.iter()
                .all(|e| matches!(e, Value::Bytes(b) if b.len() == 36))
        );
    }

    #[test]
    fn strict_rejects() {
        let bad = |v: Value| KeyRing::from_value(&V, &v).is_err();
        assert!(bad(Value::Array(vec![])), "empty");
        assert!(bad(Value::Int(1)), "not an array");
        assert!(bad(Value::Array(vec![Value::Int(1)])), "not bstr");
        assert!(bad(arr(vec![entry(1, 1)[..35].to_vec()])), "35 bytes");
        assert!(bad(arr(vec![[entry(1, 1), vec![0]].concat()])), "37 bytes");
        assert!(bad(arr(vec![entry(1, 1), entry(1, 1)])), "duplicate");
        // Order depends on the commit; build both orders and expect exactly one to fail.
        let (a, b) = (entry(1, 1), entry(1, 2));
        let g = entry(0, 9);
        let ok = KeyRing::from_value(&V, &arr(vec![g.clone(), a.clone(), b.clone()])).is_ok();
        let ok2 = KeyRing::from_value(&V, &arr(vec![g, b, a])).is_ok();
        assert!(ok ^ ok2, "unsorted");
        assert!(bad(arr(vec![entry(1, 1), entry(0, 2)])), "epoch order");
        assert!(bad(arr(vec![entry(0, 1), entry(0, 2)])), "two epoch-0 keys");
        let many: Vec<Vec<u8>> = (0..=MAX_RING as u32)
            .map(|i| [(i + 1).to_be_bytes().as_slice(), &[9; 32]].concat())
            .collect();
        assert!(bad(arr(many)), "too many");
    }

    #[test]
    fn debug_hides_keys() {
        let r = ring3();
        assert_eq!(format!("{r:?}"), "KeyRing { len: 3 }");
    }
}

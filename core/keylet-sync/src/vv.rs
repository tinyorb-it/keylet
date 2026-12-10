//! Version vectors: `device_id -> highest contiguous seq received and signature-verified`.

use crate::{Error, codec};
use keylet_cbor::Value;
use keylet_crypto::DeviceId;
use std::collections::BTreeMap;

/// A version vector. Zero entries are never stored, so equal vectors are structurally equal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionVector(BTreeMap<DeviceId, u64>);

impl VersionVector {
    /// The empty vector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Entry for `id` (0 if absent).
    pub fn get(&self, id: &DeviceId) -> u64 {
        self.0.get(id).copied().unwrap_or(0)
    }

    /// Sets the entry for `id`; 0 removes it.
    pub fn set(&mut self, id: DeviceId, seq: u64) {
        if seq == 0 {
            self.0.remove(&id);
        } else {
            self.0.insert(id, seq);
        }
    }

    /// Pointwise maximum.
    pub fn merge(&mut self, other: &VersionVector) {
        for (id, seq) in &other.0 {
            let e = self.0.entry(*id).or_insert(0);
            *e = (*e).max(*seq);
        }
    }

    /// True if `self >= other` at every device.
    pub fn dominates(&self, other: &VersionVector) -> bool {
        other.0.iter().all(|(id, seq)| self.get(id) >= *seq)
    }

    /// True if there are no entries.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Entries in device-id order.
    pub fn iter(&self) -> impl Iterator<Item = (&DeviceId, u64)> {
        self.0.iter().map(|(k, v)| (k, *v))
    }

    /// Deterministic CBOR: `{bstr16 device_id: seq}`.
    pub fn encode(&self) -> Vec<u8> {
        keylet_cbor::encode(&self.to_value())
    }

    /// The CBOR value form.
    pub fn to_value(&self) -> Value {
        Value::Map(
            self.0
                .iter()
                .map(|(k, v)| (Value::Bytes(k.to_vec()), codec::int_value(*v)))
                .collect(),
        )
    }

    /// Strict decode: 16-byte ids, non-zero seqs, canonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&keylet_cbor::decode(bytes)?)
    }

    /// Strict decode from a CBOR value.
    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let mut out = BTreeMap::new();
        for (k, val) in codec::pairs(v)? {
            let seq = codec::int(val)?;
            if seq == 0 {
                return Err(Error::Malformed("zero version vector entry"));
            }
            out.insert(codec::array::<16>(k)?, seq);
        }
        Ok(Self(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> DeviceId {
        [n; 16]
    }

    #[test]
    fn get_set_merge_dominates() {
        let mut a = VersionVector::new();
        a.set(id(1), 3);
        a.set(id(2), 5);
        let mut b = VersionVector::new();
        b.set(id(1), 4);
        assert_eq!(a.get(&id(3)), 0);
        assert!(!a.dominates(&b));
        assert!(!b.dominates(&a));
        let mut m = a.clone();
        m.merge(&b);
        assert_eq!(m.get(&id(1)), 4);
        assert_eq!(m.get(&id(2)), 5);
        assert!(m.dominates(&a) && m.dominates(&b));
        m.set(id(2), 0);
        assert_eq!(m.get(&id(2)), 0);
        assert_eq!(m.iter().count(), 1);
    }

    #[test]
    fn codec_round_trip_and_strictness() {
        let mut a = VersionVector::new();
        a.set(id(9), 7);
        a.set(id(1), 1);
        let bytes = a.encode();
        assert_eq!(VersionVector::decode(&bytes).unwrap(), a);
        assert_eq!(
            VersionVector::decode(&VersionVector::new().encode()).unwrap(),
            VersionVector::new()
        );
        let zero = keylet_cbor::encode(&Value::Map(vec![(
            Value::Bytes(vec![1; 16]),
            Value::Int(0),
        )]));
        assert!(VersionVector::decode(&zero).is_err());
        let short = keylet_cbor::encode(&Value::Map(vec![(
            Value::Bytes(vec![1; 15]),
            Value::Int(1),
        )]));
        assert!(VersionVector::decode(&short).is_err());
        let neg = keylet_cbor::encode(&Value::Map(vec![(
            Value::Bytes(vec![1; 16]),
            Value::Int(-1),
        )]));
        assert!(VersionVector::decode(&neg).is_err());
        assert!(VersionVector::decode(&[0x01]).is_err());
        assert!(VersionVector::decode(&[]).is_err());
    }
}

//! Control messages (ADR 0008 §2, §3): signed, never part of the op log, carried in v2 mailbox
//! segments. `LockAll` asks every other device to lock; `Wiped` is a removed device's report that
//! it erased its local vault.
//!
//! Wire form (deterministic CBOR, a five-key map; key 4 is the signature):
//! - LockAll: `{0: vault_id, 1: sender, 2: hlc, 3: nonce[16], 4: sig}`
//! - Wiped:   `{0: vault_id, 1: device_id, 2: hlc, 3: [remove_author, remove_seq], 4: sig}`
//!
//! `sig = Ed25519(DSK, label ‖ SHA-256(canonical CBOR of keys 0–3))`, checked with
//! `verify_strict`. The label differs per message, so one can't be passed off as the other.

use crate::{Error, codec, hlc::Hlc, vv::VersionVector};
use keylet_cbor::Value;
use keylet_crypto::{DeviceId, ED25519_PK_LEN, ED25519_SIG_LEN, VaultId, verify_strict};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Signature label of `LockAll`.
pub const LOCK_ALL_LABEL: &[u8] = b"keylet/v1/ctl/lock-all";
/// Signature label of `Wiped`.
pub const WIPED_LABEL: &[u8] = b"keylet/v1/ctl/wiped";
/// Largest encoded control message accepted.
pub const MAX_CONTROL: usize = 512;

/// What a control message says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Control {
    /// Lock every other device of the vault.
    LockAll {
        /// The vault.
        vault_id: VaultId,
        /// The device asking.
        sender: DeviceId,
        /// The sender's HLC when it asked.
        hlc: Hlc,
        /// Random, so two requests never encode alike.
        nonce: [u8; 16],
    },
    /// A removed device reports that it wiped itself.
    Wiped {
        /// The vault.
        vault_id: VaultId,
        /// The device that wiped.
        device_id: DeviceId,
        /// Its HLC when it wiped.
        hlc: Hlc,
        /// `(author, seq)` of the `device_remove` its wipe order named.
        remove: (DeviceId, u64),
    },
}

impl Control {
    /// The device that signs this message.
    pub fn signer(&self) -> DeviceId {
        match self {
            Self::LockAll { sender, .. } => *sender,
            Self::Wiped { device_id, .. } => *device_id,
        }
    }

    /// The vault the message is for.
    pub fn vault_id(&self) -> &VaultId {
        match self {
            Self::LockAll { vault_id, .. } | Self::Wiped { vault_id, .. } => vault_id,
        }
    }

    fn label(&self) -> &'static [u8] {
        match self {
            Self::LockAll { .. } => LOCK_ALL_LABEL,
            Self::Wiped { .. } => WIPED_LABEL,
        }
    }

    fn entries(&self) -> Vec<(Value, Value)> {
        match self {
            Self::LockAll {
                vault_id,
                sender,
                hlc,
                nonce,
            } => vec![
                (Value::Int(0), Value::Bytes(vault_id.to_vec())),
                (Value::Int(1), Value::Bytes(sender.to_vec())),
                (Value::Int(2), codec::int_value(hlc.0)),
                (Value::Int(3), Value::Bytes(nonce.to_vec())),
            ],
            Self::Wiped {
                vault_id,
                device_id,
                hlc,
                remove,
            } => vec![
                (Value::Int(0), Value::Bytes(vault_id.to_vec())),
                (Value::Int(1), Value::Bytes(device_id.to_vec())),
                (Value::Int(2), codec::int_value(hlc.0)),
                (
                    Value::Int(3),
                    Value::Array(vec![
                        Value::Bytes(remove.0.to_vec()),
                        codec::int_value(remove.1),
                    ]),
                ),
            ],
        }
    }

    /// `label ‖ SHA-256(canonical CBOR of keys 0–3)`: what the signer signs.
    pub fn signing_message(&self) -> Vec<u8> {
        let body = keylet_cbor::encode(&Value::Map(self.entries()));
        let mut m = self.label().to_vec();
        m.extend_from_slice(&Sha256::digest(&body));
        m
    }

    /// Signs with `sign` (the signer's DSK) and encodes.
    pub fn seal(&self, sign: impl FnOnce(&[u8]) -> [u8; ED25519_SIG_LEN]) -> Vec<u8> {
        let sig = sign(&self.signing_message());
        let mut m = self.entries();
        m.push((Value::Int(4), Value::Bytes(sig.to_vec())));
        keylet_cbor::encode(&Value::Map(m))
    }
}

/// A decoded control message whose signature is not checked yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedControl {
    /// The message.
    pub msg: Control,
    sig: [u8; ED25519_SIG_LEN],
}

impl SignedControl {
    /// Strict decode: canonical CBOR, exactly keys 0–4, fixed lengths, `seq ≥ 1`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_CONTROL {
            return Err(Error::Malformed("control"));
        }
        let v = keylet_cbor::decode(bytes)?;
        if keylet_cbor::encode(&v) != bytes {
            return Err(Error::Malformed("control"));
        }
        let f = codec::exact_map(&v, 5)?;
        let vault_id = codec::array(f[0])?;
        let id = codec::array(f[1])?;
        let hlc = Hlc(codec::int(f[2])?);
        let sig = codec::array(f[4])?;
        let msg = match f[3] {
            Value::Bytes(_) => Control::LockAll {
                vault_id,
                sender: id,
                hlc,
                nonce: codec::array(f[3])?,
            },
            Value::Array(_) => {
                let [a, s] = codec::items(f[3])? else {
                    return Err(Error::Malformed("control"));
                };
                let seq = codec::int(s)?;
                if seq == 0 {
                    return Err(Error::Malformed("control"));
                }
                Control::Wiped {
                    vault_id,
                    device_id: id,
                    hlc,
                    remove: (codec::array(a)?, seq),
                }
            }
            _ => return Err(Error::Malformed("control")),
        };
        Ok(Self { msg, sig })
    }

    /// True if `dpk` signed this message (strict).
    pub fn verify(&self, dpk: &[u8; ED25519_PK_LEN]) -> bool {
        verify_strict(dpk, &self.msg.signing_message(), &self.sig).is_ok()
    }
}

/// A removed device's `wiped` report, as recorded by a receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WipedReport {
    /// When it reported, ms since the epoch (its HLC wall time, never later than receipt).
    pub at_ms: u64,
    /// The remove its wipe order named.
    pub remove: (DeviceId, u64),
}

/// Control-message and wipe state that can't be recomputed from records; sync state key 7.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlState {
    /// Per-sender high-water mark of accepted `LockAll` HLCs (key 0).
    pub lock_hwm: BTreeMap<DeviceId, Hlc>,
    /// Peers confirmed to read v2 (control) segments: a v2 segment they signed reached us
    /// (key 1).
    pub v2_peers: BTreeSet<DeviceId>,
    /// Peers this device sent its v2 announcement to (key 2).
    pub hello_sent: BTreeSet<DeviceId>,
    /// `wiped` reports accepted, by device (key 3).
    pub wiped: BTreeMap<DeviceId, WipedReport>,
    /// Per wipe-pending device, the highest seq per author of the device ops already uploaded
    /// to it (key 4). A removed device never announces its version vector, so this is what
    /// stops re-sending.
    pub wipe_sent: BTreeMap<DeviceId, VersionVector>,
}

impl ControlState {
    /// Nothing recorded.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// `{0: {dev: hlc}, 1: [dev], 2: [dev], 3: {dev: [ms, author, seq]}, 4: {dev: vv}}`, each
    /// key only when non-empty.
    pub(crate) fn to_value(&self) -> Value {
        let ids = |s: &BTreeSet<DeviceId>| {
            Value::Array(s.iter().map(|d| Value::Bytes(d.to_vec())).collect())
        };
        let mut m = Vec::new();
        if !self.lock_hwm.is_empty() {
            m.push((
                Value::Int(0),
                Value::Map(
                    self.lock_hwm
                        .iter()
                        .map(|(d, h)| (Value::Bytes(d.to_vec()), codec::int_value(h.0)))
                        .collect(),
                ),
            ));
        }
        if !self.v2_peers.is_empty() {
            m.push((Value::Int(1), ids(&self.v2_peers)));
        }
        if !self.hello_sent.is_empty() {
            m.push((Value::Int(2), ids(&self.hello_sent)));
        }
        if !self.wiped.is_empty() {
            m.push((
                Value::Int(3),
                Value::Map(
                    self.wiped
                        .iter()
                        .map(|(d, w)| {
                            (
                                Value::Bytes(d.to_vec()),
                                Value::Array(vec![
                                    codec::int_value(w.at_ms),
                                    Value::Bytes(w.remove.0.to_vec()),
                                    codec::int_value(w.remove.1),
                                ]),
                            )
                        })
                        .collect(),
                ),
            ));
        }
        if !self.wipe_sent.is_empty() {
            m.push((
                Value::Int(4),
                Value::Map(
                    self.wipe_sent
                        .iter()
                        .map(|(d, v)| (Value::Bytes(d.to_vec()), v.to_value()))
                        .collect(),
                ),
            ));
        }
        Value::Map(m)
    }

    /// Strict inverse of [`ControlState::to_value`]; an empty map or an empty entry is malformed.
    pub(crate) fn from_value(v: &Value) -> Result<Self, Error> {
        let bad = || Error::Malformed("control state");
        let mut out = Self::default();
        let pairs = codec::pairs(v)?;
        if pairs.is_empty() {
            return Err(bad());
        }
        let ids = |v: &Value| -> Result<BTreeSet<DeviceId>, Error> {
            let list = codec::items(v)?;
            let set: BTreeSet<DeviceId> = list
                .iter()
                .map(|x| codec::array::<16>(x))
                .collect::<Result<_, _>>()?;
            if set.is_empty() || set.len() != list.len() {
                return Err(bad());
            }
            Ok(set)
        };
        for (k, val) in pairs {
            match codec::int(k)? {
                0 => {
                    for (d, h) in codec::pairs(val)? {
                        out.lock_hwm.insert(codec::array(d)?, Hlc(codec::int(h)?));
                    }
                    if out.lock_hwm.is_empty() {
                        return Err(bad());
                    }
                }
                1 => out.v2_peers = ids(val)?,
                2 => out.hello_sent = ids(val)?,
                3 => {
                    for (d, w) in codec::pairs(val)? {
                        let [ms, a, s] = codec::items(w)? else {
                            return Err(bad());
                        };
                        out.wiped.insert(
                            codec::array(d)?,
                            WipedReport {
                                at_ms: codec::int(ms)?,
                                remove: (codec::array(a)?, codec::int(s)?),
                            },
                        );
                    }
                    if out.wiped.is_empty() {
                        return Err(bad());
                    }
                }
                4 => {
                    for (d, vv) in codec::pairs(val)? {
                        out.wipe_sent
                            .insert(codec::array(d)?, VersionVector::from_value(vv)?);
                    }
                    if out.wipe_sent.is_empty() {
                        return Err(bad());
                    }
                }
                _ => return Err(bad()),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::op::test_util::keys;
    use proptest::prelude::*;

    fn lock(nonce: u8, hlc: u64) -> Control {
        Control::LockAll {
            vault_id: [7; 16],
            sender: [1; 16],
            hlc: Hlc(hlc),
            nonce: [nonce; 16],
        }
    }

    #[test]
    fn round_trip_and_verify() {
        let k = keys(1);
        for m in [
            lock(3, 99),
            Control::Wiped {
                vault_id: [7; 16],
                device_id: [1; 16],
                hlc: Hlc(5),
                remove: ([2; 16], 9),
            },
        ] {
            let wire = m.seal(|x| k.sign(x));
            let d = SignedControl::decode(&wire).unwrap();
            assert_eq!(d.msg, m);
            assert!(d.verify(&k.dpk()));
            assert!(!d.verify(&keys(2).dpk()));
        }
    }

    #[test]
    fn labels_separate_the_two_messages() {
        let k = keys(1);
        let wire = lock(3, 99).seal(|x| k.sign(x));
        let d = SignedControl::decode(&wire).unwrap();
        // The same signature over a Wiped body with the same fields doesn't verify.
        let forged = SignedControl {
            msg: Control::Wiped {
                vault_id: [7; 16],
                device_id: [1; 16],
                hlc: Hlc(99),
                remove: ([3; 16], 1),
            },
            sig: d.sig,
        };
        assert!(!forged.verify(&k.dpk()));
    }

    #[test]
    fn strict_rejection() {
        let k = keys(1);
        let ok = lock(3, 99).seal(|x| k.sign(x));
        let v = keylet_cbor::decode(&ok).unwrap();
        let Value::Map(m) = v else { unreachable!() };
        // A sixth key, a missing key, a short nonce, a zero seq.
        let mut extra = m.clone();
        extra.push((Value::Int(5), Value::Int(0)));
        let mut missing = m.clone();
        missing.remove(3);
        let mut short = m.clone();
        short[3].1 = Value::Bytes(vec![0; 15]);
        let mut zero = m.clone();
        zero[3].1 = Value::Array(vec![Value::Bytes(vec![1; 16]), Value::Int(0)]);
        for bad in [extra, missing, short, zero] {
            let wire = keylet_cbor::encode(&Value::Map(bad));
            assert!(SignedControl::decode(&wire).is_err());
        }
        assert!(SignedControl::decode(&[0u8; MAX_CONTROL + 1]).is_err());
    }

    #[test]
    fn state_round_trips_and_rejects_empty_entries() {
        let mut st = ControlState::default();
        assert!(st.is_empty());
        st.lock_hwm.insert([1; 16], Hlc(7));
        st.v2_peers.insert([2; 16]);
        st.hello_sent.insert([3; 16]);
        st.wiped.insert(
            [4; 16],
            WipedReport {
                at_ms: 9,
                remove: ([1; 16], 3),
            },
        );
        let mut vv = VersionVector::new();
        vv.set([1; 16], 4);
        st.wipe_sent.insert([4; 16], vv);
        let v = st.to_value();
        assert_eq!(ControlState::from_value(&v).unwrap(), st);
        for bad in [
            Value::Map(vec![]),
            Value::Map(vec![(Value::Int(1), Value::Array(vec![]))]),
            Value::Map(vec![(Value::Int(0), Value::Map(vec![]))]),
            Value::Map(vec![(Value::Int(9), Value::Int(0))]),
        ] {
            assert!(ControlState::from_value(&bad).is_err());
        }
    }

    proptest! {
        /// Any single flipped bit either fails to decode or fails to verify.
        #[test]
        fn tampering_never_verifies(nonce in any::<u8>(), hlc in any::<u64>(), at in any::<usize>(), bit in 0u8..8) {
            let k = keys(1);
            let mut wire = lock(nonce, hlc).seal(|x| k.sign(x));
            let i = at % wire.len();
            wire[i] ^= 1 << bit;
            if let Ok(d) = SignedControl::decode(&wire) {
                prop_assert!(!d.verify(&k.dpk()));
            }
        }
    }
}

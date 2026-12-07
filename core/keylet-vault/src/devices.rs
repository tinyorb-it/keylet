//! Device metadata and the device list (CRYPTO §6.3, ADR 0003 §11).
//!
//! A device record's `meta` is empty or an Envelope (kind 0x06) under the `MetaKey` of the VK of
//! the envelope's epoch, over the CBOR map `{0: name, 1: platform, 2: model}`. A joiner's request
//! carries the same CBOR in plaintext over the pairing channel; the sponsor seals it before the
//! record reaches the op log.

use crate::Error;
use keylet_cbor::Value;
use keylet_crypto::{DeviceId, Kind, MetaKey, VaultId, VaultKey, aad, open, peek_header, seal};
use keylet_sync::KeyRing;

/// Longest device name, in chars.
pub const MAX_NAME_CHARS: usize = 64;
/// Longest platform or model, in chars.
pub const MAX_FIELD_CHARS: usize = 32;
/// Largest plaintext metadata a joiner may send, in bytes; anything bigger is dropped.
pub const MAX_PLAIN_META: usize = 1024;

/// What a device says about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceMeta {
    /// A name the owner chose, e.g. "Sam's iPhone".
    pub name: String,
    /// The platform, e.g. "iOS".
    pub platform: String,
    /// The hardware model, e.g. "iPhone15,2".
    pub model: String,
}

/// Bidirectional formatting characters: they could make one device's name display as another's.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn clean(s: &str, max: usize) -> String {
    let t: String = s
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_control(*c))
        .collect();
    t.trim()
        .chars()
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

impl DeviceMeta {
    /// Trims, strips control and bidirectional formatting characters and caps the name at 64 chars and the platform and model
    /// at 32 chars each.
    pub fn normalized(&self) -> Self {
        Self {
            name: clean(&self.name, MAX_NAME_CHARS),
            platform: clean(&self.platform, MAX_FIELD_CHARS),
            model: clean(&self.model, MAX_FIELD_CHARS),
        }
    }

    /// The CBOR map `{0: name, 1: platform, 2: model}` of the normalized value.
    pub fn encode(&self) -> Vec<u8> {
        let n = self.normalized();
        keylet_cbor::encode(&Value::Map(vec![
            (Value::Int(0), Value::Text(n.name)),
            (Value::Int(1), Value::Text(n.platform)),
            (Value::Int(2), Value::Text(n.model)),
        ]))
    }

    /// Reads the CBOR map. Keys 0 to 2 must all be text; unknown keys are ignored. Input over
    /// 1 KiB is rejected; the fields are normalized.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PLAIN_META {
            return None;
        }
        let Value::Map(m) = keylet_cbor::decode(bytes).ok()? else {
            return None;
        };
        let mut f: [Option<String>; 3] = [None, None, None];
        for (k, v) in m {
            if let Value::Int(i @ 0..=2) = k {
                let Value::Text(t) = v else {
                    return None;
                };
                f[usize::try_from(i).ok()?] = Some(t);
            }
        }
        let [Some(name), Some(platform), Some(model)] = f else {
            return None;
        };
        Some(
            Self {
                name,
                platform,
                model,
            }
            .normalized(),
        )
    }
}

/// Seals `meta` for `(vault_id, device_id)` under the `MetaKey` of `vk` at `epoch`.
pub(crate) fn seal_meta(
    meta: &DeviceMeta,
    vk: &VaultKey,
    epoch: u32,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<Vec<u8>, Error> {
    let key = MetaKey::derive(vk, vault_id, epoch);
    Ok(seal(
        Kind::DeviceMeta,
        &key,
        epoch,
        &meta.encode(),
        &aad::device_meta(vault_id, device_id),
    )?)
}

/// Opens a sealed `meta` with the key ring. Any failure gives `None`.
pub(crate) fn open_meta(
    bytes: &[u8],
    ring: &KeyRing,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Option<DeviceMeta> {
    if bytes.is_empty() {
        return None;
    }
    let (kind, epoch) = peek_header(bytes).ok()?;
    if kind != Kind::DeviceMeta {
        return None;
    }
    let ctx = aad::device_meta(vault_id, device_id);
    ring.at_epoch(epoch).find_map(|(_, vk)| {
        let key = MetaKey::derive(vk, vault_id, epoch);
        let pt = open(Kind::DeviceMeta, &key, epoch, bytes, &ctx).ok()?;
        DeviceMeta::decode(&pt)
    })
}

/// Whether a device is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    /// Trusted and not removed.
    Active,
    /// Removed by the owner.
    Removed,
    /// Removed as lost.
    Lost,
}

/// One row of the device list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSummary {
    /// Device id.
    pub id: [u8; 16],
    /// This is the device the list was read on.
    pub this_device: bool,
    /// Active, removed or lost.
    pub status: DeviceStatus,
    /// The strict registry pass admitted this device.
    pub trusted: bool,
    /// Its metadata, if it has any and it opened.
    pub meta: Option<DeviceMeta>,
    /// It sent an HLC more than 24 h ahead of local time.
    pub clock_drift: bool,
    /// It signed two different records for one `(device, seq)`.
    pub equivocation: bool,
    /// This device holds everything the device acknowledged, or is this device.
    pub up_to_date: bool,
    /// Where its remote wipe stands (ADR 0008 §3).
    pub wipe: keylet_sync::WipeStatus,
    /// It sent us a control segment, so it understands "Lock all devices" (ADR 0008 §2); always
    /// true for this device.
    pub receives_lock_all: bool,
    /// The protocol version it published in a signed `device_caps` op (ADR 0013 B3); `None`
    /// if it published none (a build from before ADR 0013 Phase 2).
    pub protocol: Option<u16>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes() {
        let m = DeviceMeta {
            name: format!("  a\u{0}b\n{}  ", "x".repeat(100)),
            platform: "\tiOS\u{7}".into(),
            model: "é".repeat(40),
        }
        .normalized();
        assert!(m.name.starts_with("abxx"));
        assert_eq!(m.name.chars().count(), 64);
        assert_eq!(m.platform, "iOS");
        assert_eq!(m.model.chars().count(), 32);
        // Bidirectional overrides are stripped so a name can't display as another one.
        let spoof = DeviceMeta {
            name: "Sam\u{202E}enohPi\u{202C}'s".into(),
            ..Default::default()
        };
        assert_eq!(spoof.normalized().name, "SamenohPi's");
    }

    #[test]
    fn decode_rejects_non_text_and_oversize() {
        let bad = keylet_cbor::encode(&Value::Map(vec![
            (Value::Int(0), Value::Int(1)),
            (Value::Int(1), Value::Text("a".into())),
            (Value::Int(2), Value::Text("b".into())),
        ]));
        assert!(DeviceMeta::decode(&bad).is_none());
        assert!(DeviceMeta::decode(&vec![0u8; 2000]).is_none());
        assert!(DeviceMeta::decode(b"junk").is_none());
    }

    #[test]
    fn open_meta_failures_are_none() {
        let vault = [3u8; 16];
        let dev = [4u8; 16];
        let vk = VaultKey::from_bytes([5; 32]);
        let mut ring = KeyRing::new(vault);
        ring.insert(1, VaultKey::from_bytes([5; 32])).unwrap();
        let m = DeviceMeta {
            name: "n".into(),
            platform: "p".into(),
            model: "m".into(),
        };
        let sealed = seal_meta(&m, &vk, 1, &vault, &dev).unwrap();
        assert_eq!(open_meta(&sealed, &ring, &vault, &dev), Some(m));
        // Tampered: flip each region.
        for i in [0, 3, 5, 12, sealed.len() - 1] {
            let mut t = sealed.clone();
            t[i] ^= 1;
            assert_eq!(open_meta(&t, &ring, &vault, &dev), None, "byte {i}");
        }
        // Another device's record, another vault, an epoch the ring lacks, junk, empty.
        assert_eq!(open_meta(&sealed, &ring, &vault, &[9; 16]), None);
        assert_eq!(open_meta(&sealed, &ring, &[9; 16], &dev), None);
        assert_eq!(open_meta(&sealed, &KeyRing::new(vault), &vault, &dev), None);
        let s2 = seal_meta(&DeviceMeta::default(), &vk, 2, &vault, &dev).unwrap();
        assert_eq!(open_meta(&s2, &ring, &vault, &dev), None);
        assert_eq!(open_meta(b"junk", &ring, &vault, &dev), None);
        assert_eq!(open_meta(&[], &ring, &vault, &dev), None);
    }
}

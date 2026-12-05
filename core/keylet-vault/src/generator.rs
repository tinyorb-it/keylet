//! The generator history: the last 50 generated values, encrypted and local to this device
//! (CRYPTO §5.7). Never synced and never exported: it is one envelope in the `local_records`
//! table, not an item and not an op, so no other device ever sees it.
//!
//! A child module of `vault` so it can use the store and the key ring.

use super::{UnlockedVault, now_ms};
use crate::Error;
use keylet_cbor::Value;
use keylet_crypto::{Kind, Lrk, aad, open, padding, peek_header, seal};
use zeroize::Zeroizing;

/// Values kept.
pub const GENERATOR_HISTORY_CAP: usize = 50;

/// The name of the record in `local_records`.
const RECORD_NAME: &str = "generator_history";
/// Padding floor of the record (CRYPTO §5.7): about 50 values fit without the size changing.
const RECORD_FLOOR: usize = 4096;
/// Version of the plaintext layout.
const LAYOUT: i128 = 1;

/// What a generated value was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeneratorKind {
    /// A random character password.
    Password,
    /// A passphrase of words.
    Passphrase,
}

/// A generated value. The value is a secret: it never appears in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratorEntry {
    /// The generated value.
    pub value: String,
    /// When it was recorded (Unix ms).
    pub at_ms: i64,
    /// Password or passphrase.
    pub kind: GeneratorKind,
}

impl core::fmt::Debug for GeneratorEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GeneratorEntry")
            .field("kind", &self.kind)
            .field("at_ms", &self.at_ms)
            .field("value", &"[redacted]")
            .finish_non_exhaustive()
    }
}

fn kind_code(k: GeneratorKind) -> i128 {
    match k {
        GeneratorKind::Password => 0,
        GeneratorKind::Passphrase => 1,
    }
}

fn encode(entries: &[GeneratorEntry]) -> Zeroizing<Vec<u8>> {
    let rows = entries
        .iter()
        .map(|e| {
            Value::Array(vec![
                Value::Int(i128::from(e.at_ms)),
                Value::Text(e.value.clone()),
                Value::Int(kind_code(e.kind)),
            ])
        })
        .collect();
    Zeroizing::new(keylet_cbor::encode(&Value::Array(vec![
        Value::Int(LAYOUT),
        Value::Array(rows),
    ])))
}

fn decode(bytes: &[u8]) -> Option<Vec<GeneratorEntry>> {
    let Value::Array(top) = keylet_cbor::decode(bytes).ok()? else {
        return None;
    };
    let [Value::Int(LAYOUT), Value::Array(rows)] = top.as_slice() else {
        return None;
    };
    rows.iter()
        .map(|r| {
            let Value::Array(c) = r else { return None };
            let [Value::Int(at), Value::Text(v), Value::Int(k)] = c.as_slice() else {
                return None;
            };
            Some(GeneratorEntry {
                value: v.clone(),
                at_ms: i64::try_from(*at).ok()?,
                kind: match k {
                    0 => GeneratorKind::Password,
                    1 => GeneratorKind::Passphrase,
                    _ => return None,
                },
            })
        })
        .collect()
}

impl UnlockedVault {
    fn local_aad(&self) -> Vec<u8> {
        aad::local_record(&self.meta.vault_id, RECORD_NAME.as_bytes())
    }

    /// Opens a local record with whichever key of its epoch the ring holds. `None` when it
    /// cannot be opened (a key we never had, tampering, a record from another vault).
    fn open_local(&self, blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (_, epoch) = peek_header(blob).ok()?;
        let ctx = self.local_aad();
        self.engine.key_ring().at_epoch(epoch).find_map(|(_, vk)| {
            let k = Lrk::derive(vk, &self.meta.vault_id, epoch);
            open(Kind::LocalRecord, &k, epoch, blob, &ctx).ok()
        })
    }

    fn read_generator(&self) -> Result<Vec<GeneratorEntry>, Error> {
        let Some(blob) = self.store.local_record(RECORD_NAME)? else {
            return Ok(Vec::new());
        };
        // A record that does not open or parse reads as empty: it is a convenience, not data
        // anyone depends on, and the next write replaces it.
        let entries = self
            .open_local(&blob)
            .and_then(|pt| padding::unpad(&pt, RECORD_FLOOR).ok().and_then(decode));
        Ok(entries.unwrap_or_default())
    }

    fn write_generator(&self, entries: &[GeneratorEntry]) -> Result<(), Error> {
        let (epoch, _) = self.engine.write_key();
        let k = Lrk::derive(self.engine.write_vk(), &self.meta.vault_id, epoch);
        let padded = padding::pad(&encode(entries), RECORD_FLOOR);
        let blob = seal(Kind::LocalRecord, &k, epoch, &padded, &self.local_aad())?;
        self.store.put_local_record(RECORD_NAME, &blob)?;
        Ok(())
    }

    /// The generated values this device remembers, newest first, at most
    /// [`GENERATOR_HISTORY_CAP`].
    pub fn generator_history(&self) -> Result<Vec<GeneratorEntry>, Error> {
        self.read_generator()
    }

    /// Remembers a value the person copied or used. Putting a value that is already there back
    /// moves it to the top, so a list never shows the same value twice; an empty value is
    /// ignored. Keeps the newest [`GENERATOR_HISTORY_CAP`]. Not synced.
    pub fn record_generated(&mut self, value: &str, kind: GeneratorKind) -> Result<(), Error> {
        if value.is_empty() {
            return Ok(());
        }
        let mut entries = self.read_generator()?;
        entries.retain(|e| e.value != value);
        entries.insert(
            0,
            GeneratorEntry {
                value: value.to_owned(),
                at_ms: now_ms(),
                kind,
            },
        );
        entries.truncate(GENERATOR_HISTORY_CAP);
        self.write_generator(&entries)
    }

    /// Forgets every remembered value.
    pub fn clear_generator_history(&mut self) -> Result<(), Error> {
        self.store.delete_local_record(RECORD_NAME)?;
        Ok(())
    }
}

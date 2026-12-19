//! Local-only records (CRYPTO §5.7): data that belongs to this device only. One envelope of kind
//! 0x0B per fixed name in the `local_records` table, sealed under the LRK of the current epoch,
//! padded to a floor. Never an item, never an op, never exported or synced.
//!
//! Users: the generator history (`generator_history`) and the Agent Bridge's connected agents and
//! audit log (`agents`, `agent_audit`, ADR 0009). A child module of `vault` so it can use the store
//! and the key ring.

use super::UnlockedVault;
use crate::Error;
use keylet_crypto::{Kind, Lrk, aad, open, padding, peek_header, seal};
use zeroize::Zeroizing;

/// Names are fixed identifiers chosen by the code, never user data: `[a-z_]{1,40}`.
fn name_ok(name: &str) -> bool {
    (1..=40).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

impl UnlockedVault {
    fn local_aad_for(&self, name: &str) -> Vec<u8> {
        aad::local_record(&self.meta.vault_id, name.as_bytes())
    }

    /// Opens a local record with whichever key of its epoch the ring holds. `None` when it
    /// cannot be opened (a key we never had, tampering, a record from another vault or name).
    fn open_local_named(&self, name: &str, blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (_, epoch) = peek_header(blob).ok()?;
        let ctx = self.local_aad_for(name);
        self.engine.key_ring().at_epoch(epoch).find_map(|(_, vk)| {
            let k = Lrk::derive(vk, &self.meta.vault_id, epoch);
            open(Kind::LocalRecord, &k, epoch, blob, &ctx).ok()
        })
    }

    /// The plaintext of local record `name`, unpadded with `floor`. `None` when there is no
    /// record, or it does not open or unpad: a local record is a convenience, and the next write
    /// replaces it.
    pub fn local_record(
        &self,
        name: &str,
        floor: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        if !name_ok(name) {
            return Err(Error::InvalidItem("local record name"));
        }
        let Some(blob) = self.store.local_record(name)? else {
            return Ok(None);
        };
        Ok(self.open_local_named(name, &blob).and_then(|pt| {
            padding::unpad(&pt, floor)
                .ok()
                .map(|u| Zeroizing::new(u.to_vec()))
        }))
    }

    /// Seals `plaintext` (padded to `floor`, ISO/IEC 7816-4) under the current write key and
    /// stores it as local record `name`, replacing the old one.
    pub fn put_local_record(
        &self,
        name: &str,
        plaintext: &[u8],
        floor: usize,
    ) -> Result<(), Error> {
        if !name_ok(name) {
            return Err(Error::InvalidItem("local record name"));
        }
        let (epoch, _) = self.engine.write_key();
        let k = Lrk::derive(self.engine.write_vk(), &self.meta.vault_id, epoch);
        let padded = Zeroizing::new(padding::pad(plaintext, floor));
        let blob = seal(
            Kind::LocalRecord,
            &k,
            epoch,
            &padded,
            &self.local_aad_for(name),
        )?;
        self.store.put_local_record(name, &blob)?;
        Ok(())
    }

    /// Deletes local record `name` (`secure_delete` is on). True if there was one.
    pub fn remove_local_record(&self, name: &str) -> Result<bool, Error> {
        if !name_ok(name) {
            return Err(Error::InvalidItem("local record name"));
        }
        Ok(self.store.delete_local_record(name)?)
    }
}

#[cfg(test)]
mod tests {
    use super::name_ok;

    #[test]
    fn names_are_fixed_identifiers() {
        assert!(name_ok("agent_audit"));
        assert!(!name_ok(""));
        assert!(!name_ok("Agent"));
        assert!(!name_ok("a/b"));
        assert!(!name_ok(&"a".repeat(41)));
    }
}

//! The clean cutover's state in the vault database (ADR 0013 step 3c): this device's
//! [`QSync`] state, sealed like a local record (Envelope 0x0B under the LRK of the current write
//! key, context `"keylet/v1/local" ‖ vault_id ‖ "q_cutover"`) in the `cutover` table, and each
//! q-chain's local key re-wraps in `q_keys`. A vault that never saw a cutover has neither and
//! behaves exactly as before. Nothing in the apps starts a cutover yet (step 3e). A child module
//! of `vault` so it can use the store, the engine and the key ring.

use super::{UnlockedVault, engine_ms};
use crate::Error;
use keylet_crypto::{Kind, LocalQWraps, Lrk, aad, open, padding, peek_header, seal};
use keylet_store::QKeyRow;
use keylet_sync::qsync::QSync;
use zeroize::Zeroizing;

const NAME: &[u8] = b"q_cutover";
/// Pad floor of the sealed state.
const FLOOR: usize = 4096;

impl UnlockedVault {
    fn cutover_aad(&self) -> Vec<u8> {
        aad::local_record(&self.meta.vault_id, NAME)
    }

    /// This device's cutover state, or `None` if it never saw a cutover. Applies the archive
    /// state to the engine (read-only once crossed, the old mailbox retired, the archive deleted
    /// when due, all from new-chain records) and saves what that changed. A stored state that
    /// doesn't open or decode is an error, never silently dropped. Chain keys come back with
    /// [`QSync::set_chain_keys`] after the caller unwraps them.
    pub fn load_cutover(&mut self) -> Result<Option<QSync>, Error> {
        let Some(blob) = self.store.cutover_state()? else {
            return Ok(None);
        };
        let (_, epoch) = peek_header(&blob)?;
        let ctx = self.cutover_aad();
        let pt = self
            .engine
            .key_ring()
            .at_epoch(epoch)
            .find_map(|(_, vk)| {
                let k = Lrk::derive(vk, &self.meta.vault_id, epoch);
                open(Kind::LocalRecord, &k, epoch, &blob, &ctx).ok()
            })
            .ok_or(Error::Sync(keylet_sync::Error::Malformed("cutover state")))?;
        let plain = Zeroizing::new(padding::unpad(&pt, FLOOR)?.to_vec());
        let mut q = QSync::decode(self.meta.vault_id, self.meta.device_id, &plain)?;
        self.apply_cutover(&mut q)?;
        Ok(Some(q))
    }

    /// Seals and saves the cutover state, after applying its archive state to the engine.
    pub fn save_cutover(&mut self, q: &mut QSync) -> Result<(), Error> {
        self.apply_cutover(q)?;
        let (epoch, _) = self.engine.write_key();
        let k = Lrk::derive(self.engine.write_vk(), &self.meta.vault_id, epoch);
        let padded = Zeroizing::new(padding::pad(&q.encode(), FLOOR));
        let blob = seal(Kind::LocalRecord, &k, epoch, &padded, &self.cutover_aad())?;
        self.store.set_cutover_state(&blob)?;
        Ok(())
    }

    fn apply_cutover(&mut self, q: &mut QSync) -> Result<(), Error> {
        if q.apply_archive(&mut self.engine, engine_ms()) {
            self.commit()?;
        }
        self.rebuild_view();
        Ok(())
    }

    /// Keeps one q-chain's local key re-wraps (V8, B-T3: the invite itself is not kept).
    pub fn put_q_keys(&self, chain_id: &[u8; 32], w: &LocalQWraps) -> Result<(), Error> {
        self.store.put_q_keys(&QKeyRow {
            chain_id: *chain_id,
            salt_pw: w.salt_pw,
            kdf_m: w.params.m_kib,
            kdf_t: w.params.t,
            kdf_p: w.params.p,
            wrap_pw: w.wrap_pw.clone(),
            admin_wrap: w.admin_wrap_q.clone(),
        })?;
        Ok(())
    }

    /// Every q-chain's stored key re-wraps.
    pub fn q_keys(&self) -> Result<Vec<QKeyRow>, Error> {
        Ok(self.store.q_keys()?)
    }
}

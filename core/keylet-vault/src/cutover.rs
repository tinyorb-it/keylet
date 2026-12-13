//! The clean cutover's state in the vault database (ADR 0013 step 3c): this device's
//! [`QSync`] state, sealed like a local record (Envelope 0x0B under the LRK of the current write
//! key, context `"keylet/v1/local" ‖ vault_id ‖ "q_cutover"`) in the `cutover` table, and each
//! q-chain's local key re-wraps in `q_keys`. A vault that never saw a cutover has neither and
//! behaves exactly as before. Nothing in the apps starts a cutover yet (step 3e). A child module
//! of `vault` so it can use the store, the engine and the key ring.

use super::{UnlockedVault, engine_ms};
use crate::Error;
use crate::welcome::{ExportRef, PwVerify, QWelcome, Welcome};
use keylet_crypto::{
    AdminKeyQ, AlgKey, DeviceId, KdfParams, KeyAlg, Kind, LocalQWraps, Lrk, RecoveryKey,
    SUITE_XWING_FRODO, SealedKind, VaultId, VaultKey, XWingPublicKey, aad, open, padding,
    peek_header, pw_verify_tag, seal, seal_to_recovery, sealed_suite,
};
use keylet_store::{QKeyRow, QRecoveryRow};
use keylet_sync::DeviceRecord;
use keylet_sync::qbody::QBody;
use keylet_sync::qchain::{ChainId, QKeys};
use keylet_sync::qsync::{QSigner, QSync, SponsorMode};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// What a crossed sponsor sends its joiner (ADR 0013 V10).
pub struct ChainSponsored {
    /// The encoded version 2 [`Welcome`] (carries VKq and ASKq; goes only inside the sealed
    /// pairing channel).
    pub welcome: Zeroizing<Vec<u8>>,
    /// The q-chain export the Welcome pins.
    pub export: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for ChainSponsored {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ChainSponsored { [redacted] }")
    }
}

/// `"keylet/v3/rk-wrap-q" ‖ vault_id ‖ chain_id ‖ device_id`: the context of a q-chain's
/// Recovery seal of VKq (Sealed 0x13; CRYPTO §7.1 for the old chain's).
fn aad_rk_wrap_q(vault_id: &VaultId, chain_id: &ChainId, device_id: &DeviceId) -> Vec<u8> {
    [
        b"keylet/v3/rk-wrap-q".as_slice(),
        vault_id,
        chain_id,
        device_id,
    ]
    .concat()
}

/// `"keylet/v3/rk-admin-q" ‖ vault_id ‖ chain_id ‖ device_id`: the context of a q-chain's
/// Recovery seal of ASKq (Sealed 0x15).
fn aad_rk_admin_q(vault_id: &VaultId, chain_id: &ChainId, device_id: &DeviceId) -> Vec<u8> {
    [
        b"keylet/v3/rk-admin-q".as_slice(),
        vault_id,
        chain_id,
        device_id,
    ]
    .concat()
}

/// The joiner's q-chain keys from its device record (ADR 0013 V10): the ML-DSA-65 key from
/// key 7 (required: a record without it is an older Keylet) and the X-Wing key from key 7, or
/// else the record's DKPK.
fn joiner_qkeys(r: &DeviceRecord) -> Result<QKeys, Error> {
    let mut keys: Vec<AlgKey> = r.ext.keys.clone();
    if !keys.iter().any(|k| k.alg() == Some(KeyAlg::MlDsa65)) {
        return Err(Error::JoinerOutdated);
    }
    if !keys.iter().any(|k| k.alg() == Some(KeyAlg::XWing)) {
        keys.push(AlgKey::new(KeyAlg::XWing, &r.dkpk).map_err(|_| Error::InvalidWelcome)?);
        keys.sort_by_key(AlgKey::alg_code);
    }
    QKeys::from_alg_keys(keys).map_err(|_| Error::JoinerOutdated)
}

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
        self.store_cutover_state(q)?;
        // Seals to a replaced Kit, or in the wrong suite, were just rewritten (review S1).
        self.checkpoint_if_due();
        Ok(())
    }

    /// Seals and stores the state as it is (the Kit re-sealed first, QK9), without touching the
    /// engine: what a commit runs for the vault's own q state.
    pub(super) fn store_cutover_state(&mut self, q: &QSync) -> Result<(), Error> {
        self.reseal_q_kit(q)?;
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

    // ---- pairing (V10) ------------------------------------------------------------------------

    /// Pairs `joiner` onto the q-chain this device sits on (ADR 0013 V10): checks the master
    /// password, writes a q `device_add` under ASKq, and returns a version 2 Welcome (the chain
    /// id, VKq, ASKq, the chain's Kit RPK if one counts, `pw_verify`) and the q-chain export it
    /// pins. The chain's keys must have been handed to `q` ([`QSync::set_chain_keys`]); the
    /// joiner's record must carry an ML-DSA-65 key ([`Error::JoinerOutdated`] otherwise). The
    /// cutover state is saved before anything is returned.
    pub fn sponsor_on_chain(
        &mut self,
        password: &str,
        joiner: &DeviceRecord,
        q: &mut QSync,
        signer: &QSigner<'_>,
    ) -> Result<ChainSponsored, Error> {
        self.sponsor_on_chain_meta(password, joiner, Vec::new(), q, signer)
    }

    /// [`Self::sponsor_on_chain`] with the joiner's sealed `meta` in the q `device_add`.
    pub(super) fn sponsor_on_chain_meta(
        &mut self,
        password: &str,
        joiner: &DeviceRecord,
        meta: Vec<u8>,
        q: &mut QSync,
        signer: &QSigner<'_>,
    ) -> Result<ChainSponsored, Error> {
        let mkey = self.check_password(password)?;
        let c = match q.sponsor_mode() {
            SponsorMode::Chain(c) => c,
            SponsorMode::Refuse => return Err(Error::UpgradePending),
            SponsorMode::Old => return Err(Error::InvalidWelcome),
        };
        let qkeys = joiner_qkeys(joiner)?;
        let sp = q.sponsor_with_meta(
            &joiner.device_id,
            &joiner.dpk,
            &qkeys,
            meta,
            signer,
            engine_ms(),
        )?;
        self.save_cutover(q)?;
        let m = &self.meta;
        let (genesis_id, genesis_dpk) = self.engine.genesis();
        let welcome = Welcome::new_q(
            m.vault_id,
            VaultKey::from_bytes(*sp.vkq.expose()),
            genesis_id,
            genesis_dpk,
            q.kit().map(|(_, rpk)| rpk),
            // ADR 0013 Phase 4b: pins the counting Kit's FPK, which the export's admin-signed
            // `kit_set` carries; `Welcome::join_chain` checks they agree.
            q.kit_fpk().map(|f| Sha256::digest(&f).into()),
            PwVerify {
                salt_pw: m.salt_pw,
                params: KdfParams {
                    m_kib: m.kdf_m,
                    t: m.kdf_t,
                    p: m.kdf_p,
                },
                tag: pw_verify_tag(&mkey, &m.vault_id),
            },
            ExportRef {
                snapshot_id: sp.export_id,
                len: sp.export.len() as u64,
                sha256: Sha256::digest(&sp.export[..]).into(),
            },
            QWelcome {
                chain_id: c,
                ask: AdminKeyQ::from_bytes(sp.ask.expose(), &m.vault_id),
            },
        );
        Ok(ChainSponsored {
            welcome: welcome.encode(),
            export: sp.export,
        })
    }

    // ---- Recovery Kit (V6) --------------------------------------------------------------------

    /// Commits a new Recovery Kit on the q-chain this device sits on (ADR 0013 V6, owner answer
    /// 6). Phase two of CRYPTO §7.1: the caller made `rk` and showed its kit text, and the person
    /// confirmed they saved it. Writes the `kit_set` under ASKq, seals VKq and ASKq to its RPK
    /// (kept in `q_recovery`), voids the old chain's Kit and saves the cutover state. The chain's
    /// keys must be in `q`.
    ///
    /// Build note 3e-4: the old Kit is voided by re-sealing the header's Recovery wraps (VK of
    /// this device's own database, and `old_admin`, the old chain's admin key, if given) to the
    /// new Kit instead of dropping them. The old RK then opens nothing, and the new Kit can still
    /// reopen this device's database at a recovery ([`super::LockedVault::recover`]), which
    /// without VK it couldn't.
    ///
    /// ADR 0013 Phase 4: the `kit_set` carries the Kit's FPK (under ASKq, B8) and every seal to
    /// the Kit is suite 0x02.
    pub fn commit_q_kit(
        &mut self,
        q: &mut QSync,
        signer: &QSigner<'_>,
        rk: &RecoveryKey,
        old_admin: Option<&keylet_crypto::AdminKey>,
    ) -> Result<(), Error> {
        self.commit_q_kit_inner(q, signer, rk, old_admin, true)
    }

    pub(crate) fn commit_q_kit_inner(
        &mut self,
        q: &mut QSync,
        signer: &QSigner<'_>,
        rk: &RecoveryKey,
        old_admin: Option<&keylet_crypto::AdminKey>,
        with_frodo: bool,
    ) -> Result<(), Error> {
        let (c, vkq, ask) = q
            .chain_keys()
            .ok_or(Error::Sync(keylet_sync::Error::NoAdminKey))?;
        let rpk = rk.public_key();
        // ADR 0013 Phase 4: the Kit publishes FPK beside RPK, under ASKq (B8), and every seal
        // to it is suite 0x02.
        // `with_frodo` is false only for tests of the upgrade (a pre-Phase-4 Kit).
        let fpk = with_frodo.then(|| rk.frodo_public_key());
        match &fpk {
            Some(f) => q.set_kit(rpk.as_bytes(), f.as_bytes(), signer, engine_ms())?,
            #[cfg(feature = "pre-phase4-kit")]
            None => q.set_kit_pre_phase4(rpk.as_bytes(), signer, engine_ms())?,
            #[cfg(not(feature = "pre-phase4-kit"))]
            None => {
                return Err(Error::Sync(keylet_sync::Error::Malformed(
                    "kit without fpk",
                )));
            }
        }
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        let pt = kit_plain(&vkq, &q.chain_ring(&c));
        let row = QRecoveryRow {
            chain_id: c,
            rpk: rpk.as_bytes().to_vec(),
            recovery_wrap: seal_to_recovery(
                SealedKind::RecoveryVk,
                &rpk,
                fpk.as_ref(),
                &pt,
                &aad_rk_wrap_q(&vid, &c, &did),
            )?,
            admin_rk_wrap: seal_to_recovery(
                SealedKind::RecoveryAdmin,
                &rpk,
                fpk.as_ref(),
                ask.expose(),
                &aad_rk_admin_q(&vid, &c, &did),
            )?,
        };
        self.store.put_q_recovery(&row)?;
        // Owner answer 6: the new Kit voids the old one (build note 3e-4: by re-sealing).
        let mut meta = self.meta.clone();
        let fpk = fpk.map(|f| f.as_bytes().to_vec());
        meta.recovery_wrap = Some(super::make_recovery_wrap(
            &rpk,
            fpk.as_deref(),
            &self.vk,
            meta.epoch,
            &vid,
            &did,
        )?);
        meta.admin_rk_wrap = match old_admin.filter(|a| meta.admin_pk == Some(a.public())) {
            Some(a) => Some(super::make_admin_rk_wrap(
                &rpk,
                fpk.as_deref(),
                a,
                &vid,
                &did,
            )?),
            None => None,
        };
        meta.rpk = Some(rpk.as_bytes().to_vec());
        meta.fpk = fpk;
        self.store.update_meta(&meta)?;
        self.meta = meta;
        // The replaced seals open with the old Kit: `save_cutover` folds the WAL (review S1).
        self.engine.set_checkpoint_due();
        self.save_cutover(q)
    }

    /// Opens the q-chain Recovery seals with `rk` (ADR 0013 V6): VKq and ASKq of the chain this
    /// device sits on. Only a Kit that counts there opens anything: one whose maker has been
    /// removed is void ([`Error::NoRecovery`]), as is a Kit of another chain or none. A Kit that
    /// counts but isn't `rk` is [`Error::WrongRecoveryKey`]. Choosing a new password with these
    /// keys is the app flow (step 3e).
    pub fn open_q_recovery(
        &self,
        q: &QSync,
        rk: &RecoveryKey,
    ) -> Result<(ChainId, VaultKey, AdminKeyQ), Error> {
        let c = q.cutover().current().ok_or(Error::NoRecovery)?;
        let (_, counting) = q.kit().ok_or(Error::NoRecovery)?;
        let row = self
            .store
            .q_recovery()?
            .into_iter()
            .find(|r| r.chain_id == c && r.rpk == counting)
            .ok_or(Error::NoRecovery)?;
        if rk.public_key().as_bytes() != row.rpk.as_slice() {
            return Err(Error::WrongRecoveryKey);
        }
        XWingPublicKey::from_bytes(&row.rpk)?;
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        // Either suite (a Kit made before Phase 4 is suite 0x01): RK gives both key pairs.
        let pt = rk
            .open(
                SealedKind::RecoveryVk,
                &row.recovery_wrap,
                &aad_rk_wrap_q(&vid, &c, &did),
            )
            .map_err(|_| Error::WrongRecoveryKey)?;
        if pt.len() < 36 || pt.len() % 36 != 0 {
            return Err(Error::Corrupt);
        }
        let (vk, epoch) = pt[..36].split_at(32);
        if epoch != 0u32.to_be_bytes() {
            return Err(Error::Corrupt);
        }
        let a = rk
            .open(
                SealedKind::RecoveryAdmin,
                &row.admin_rk_wrap,
                &aad_rk_admin_q(&vid, &c, &did),
            )
            .map_err(|_| Error::WrongRecoveryKey)?;
        let a: [u8; 32] = a.as_slice().try_into().map_err(|_| Error::Corrupt)?;
        let ask = AdminKeyQ::from_bytes(&a, &vid);
        let genesis = q
            .cutover()
            .chain(&c)
            .and_then(|ch| ch.genesis())
            .ok_or(Error::Corrupt)?;
        if ask.public() != genesis.apk_q {
            return Err(Error::Corrupt);
        }
        let vk: [u8; 32] = vk.try_into().map_err(|_| Error::Corrupt)?;
        Ok((c, VaultKey::from_bytes(vk), ask))
    }

    /// The chain keys above epoch 0 the q-chain Recovery seal holds (ADR 0013 QK9: a new epoch
    /// reaches the Kit). Same checks as [`Self::open_q_recovery`].
    pub fn open_q_recovery_ring(
        &self,
        q: &QSync,
        rk: &RecoveryKey,
    ) -> Result<Vec<(u32, VaultKey)>, Error> {
        let (c, _, _) = self.open_q_recovery(q, rk)?;
        let row = self
            .store
            .q_recovery()?
            .into_iter()
            .find(|r| r.chain_id == c)
            .ok_or(Error::NoRecovery)?;
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        let pt = rk
            .open(
                SealedKind::RecoveryVk,
                &row.recovery_wrap,
                &aad_rk_wrap_q(&vid, &c, &did),
            )
            .map_err(|_| Error::WrongRecoveryKey)?;
        Ok(pt[36..]
            .as_chunks::<36>()
            .0
            .iter()
            .map(|e| {
                let epoch = u32::from_be_bytes([e[0], e[1], e[2], e[3]]);
                let mut k = [0u8; 32];
                k.copy_from_slice(&e[4..]);
                (epoch, VaultKey::from_bytes(k))
            })
            .collect())
    }

    /// QK9: re-seals the q-chain Recovery seal of VKq with every chain key this device now holds,
    /// while the Kit it sealed to still counts (a removed setter's Kit gets no new keys, V6).
    ///
    /// ADR 0013 3f fix: every member follows the Kit that counts, not only its setter (owner
    /// answer 6). The header's `recovery_wrap` (this database's VK) is re-sealed to the counting
    /// RPK as soon as the `kit_set` is seen, so the old Kit stops opening this device; the old
    /// admin key's `admin_rk_wrap` is dropped and re-sealed at the next password unlock
    /// (`reseal_admin_rk`). The q-chain seals of VKq, the ring and ASKq follow once this device
    /// holds ASKq (a password unlock). A chain Kit that no longer counts (its setter removed, or
    /// not inherited by a re-cut, V6) is dropped: the header's Recovery wraps and every q-chain
    /// seal to it go, and the app asks for a new Kit (N6).
    ///
    /// ADR 0013 Phase 4: seals to a Kit that has `FPK` are suite 0x02. A seal of this device
    /// in the wrong suite for the counting Kit (a joiner sealed its header to the Welcome's RPK
    /// before it saw the `kit_set`, or a Kit made before Phase 4 was replaced) is redone, so
    /// no suite-0x01 Recovery seal is left once the Kit has FPK.
    fn reseal_q_kit(&mut self, q: &QSync) -> Result<(), Error> {
        let Some(c) = q.cutover().current() else {
            return Ok(());
        };
        let Some((_, counting)) = q.kit() else {
            return self.drop_void_kit(q);
        };
        let counting_fpk = q.kit_fpk();
        let rpk = XWingPublicKey::from_bytes(&counting)?;
        let fpk = super::fpk_of(counting_fpk.as_deref())?;
        let suite = if fpk.is_some() {
            SUITE_XWING_FRODO
        } else {
            0x01
        };
        let in_suite = |b: &[u8]| sealed_suite(b).is_ok_and(|s| s == suite);
        let (vid, did) = (self.meta.vault_id, self.meta.device_id);
        let header_ok = self.meta.rpk.as_deref() == Some(counting.as_slice())
            && self.meta.fpk == counting_fpk
            && self.meta.recovery_wrap.as_deref().is_some_and(in_suite)
            && self.meta.admin_rk_wrap.as_deref().is_none_or(in_suite);
        if !header_ok {
            let mut meta = self.meta.clone();
            meta.recovery_wrap = Some(super::make_recovery_wrap(
                &rpk,
                counting_fpk.as_deref(),
                &self.vk,
                meta.epoch,
                &vid,
                &did,
            )?);
            // Re-sealed by `reseal_admin_rk` at the next password unlock (it needs the old
            // admin key, which only the password opens).
            meta.admin_rk_wrap = None;
            meta.rpk = Some(counting.clone());
            meta.fpk = counting_fpk.clone();
            self.store.update_meta(&meta)?;
            self.meta = meta;
            // The old header seals (another Kit's, or suite 0x01) must not linger (review S1).
            self.engine.set_checkpoint_due();
        }
        let rows = self.store.q_recovery()?;
        for r in rows.iter().filter(|r| r.rpk != counting) {
            // A seal to a Kit that no longer counts (another chain's, or replaced): void (V6).
            self.store.delete_q_recovery(&r.chain_id)?;
            self.engine.set_checkpoint_due();
        }
        let existing = rows
            .into_iter()
            .find(|r| r.chain_id == c && r.rpk == counting);
        let Some((_, vkq, ask)) = q.chain_keys() else {
            return Ok(());
        };
        let ring = q.chain_ring(&c);
        let seal_all = |row_ring: &[(keylet_sync::ring::KeyId, VaultKey)]| {
            Ok::<_, Error>(QRecoveryRow {
                chain_id: c,
                rpk: counting.clone(),
                recovery_wrap: seal_to_recovery(
                    SealedKind::RecoveryVk,
                    &rpk,
                    fpk.as_ref(),
                    &kit_plain(&vkq, row_ring),
                    &aad_rk_wrap_q(&vid, &c, &did),
                )?,
                admin_rk_wrap: seal_to_recovery(
                    SealedKind::RecoveryAdmin,
                    &rpk,
                    fpk.as_ref(),
                    ask.expose(),
                    &aad_rk_admin_q(&vid, &c, &did),
                )?,
            })
        };
        let Some(mut row) = existing else {
            self.store.put_q_recovery(&seal_all(&ring)?)?;
            return Ok(());
        };
        if !in_suite(&row.recovery_wrap) || !in_suite(&row.admin_rk_wrap) {
            self.store.put_q_recovery(&seal_all(&ring)?)?;
            self.engine.set_checkpoint_due();
            return Ok(());
        }
        if ring.is_empty() {
            return Ok(());
        }
        row.recovery_wrap = seal_to_recovery(
            SealedKind::RecoveryVk,
            &rpk,
            fpk.as_ref(),
            &kit_plain(&vkq, &ring),
            &aad_rk_wrap_q(&vid, &c, &did),
        )?;
        self.store.put_q_recovery(&row)?;
        Ok(())
    }
}

impl UnlockedVault {
    /// V6 on every member (3f): if the header is sealed to a chain Kit (a `kit_set` RPK on any
    /// chain this device opened) and no Kit counts on its chain now, that Kit is void here too.
    fn drop_void_kit(&mut self, q: &QSync) -> Result<(), Error> {
        let Some(rpk) = self.meta.rpk.clone() else {
            return Ok(());
        };
        let cut = q.cutover();
        let chain_kit = cut.opened().filter_map(|c| cut.chain(c)).any(|ch| {
            ch.records()
                .values()
                .any(|r| matches!(&r.body, QBody::Kit { rpk: k, .. } if *k == rpk))
        });
        if chain_kit {
            let mut meta = self.meta.clone();
            meta.rpk = None;
            meta.fpk = None;
            meta.recovery_wrap = None;
            meta.admin_rk_wrap = None;
            self.store.update_meta(&meta)?;
            self.meta = meta;
            self.engine.set_checkpoint_due();
        }
        for row in self.store.q_recovery()? {
            if q.kit().is_none_or(|(_, k)| k != row.rpk) {
                self.store.delete_q_recovery(&row.chain_id)?;
                self.engine.set_checkpoint_due();
            }
        }
        Ok(())
    }
}

/// The q-chain Recovery seal's plaintext: `VKq ‖ u32(0)`, then `u32(epoch) ‖ VK` for every
/// chain key above epoch 0 (QK9).
fn kit_plain(vkq: &VaultKey, ring: &[(keylet_sync::ring::KeyId, VaultKey)]) -> Zeroizing<Vec<u8>> {
    let mut pt = Zeroizing::new(Vec::with_capacity(36 * (1 + ring.len())));
    pt.extend_from_slice(vkq.expose());
    pt.extend_from_slice(&0u32.to_be_bytes());
    for ((e, _), vk) in ring {
        pt.extend_from_slice(&e.to_be_bytes());
        pt.extend_from_slice(vk.expose());
    }
    pt
}

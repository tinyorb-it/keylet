//! Chain choice for one device during and after the clean cutover (ADR 0013 CU4–CU9, K1, CU6b,
//! review fixes V1, V2, V6, V7; build step 3b).
//!
//! [`Cutover`] is one device's state across every q-chain it has opened: their genesis data and
//! verified records, which one it sits on, and its old view frozen at its first crossing (V2).
//! It decides, and says what to write; it never signs or sends. The caller (the app flow, step
//! 3e) opens invites with the master password, signs the [`QBody`] values it gets back with
//! [`QBody::sign`] and publishes them (mailbox, step 3c).
//!
//! The old chain is read only through an [`OldView`] the old engine computes. Until the device
//! first crosses it is the live view; from then on every rule reads the copy frozen at that
//! moment (V2), so no old-chain record, forged or not, changes anything after crossing.

use crate::hlc::Hlc;
use crate::qbody::{
    CarryWrite, KeyFp, QBody, QRec, QSnapshot, RemoveOrigin, enrolment_signer, peek_slot,
    verify_qrecord,
};
use crate::qchain::{ChainId, GenesisBody, QKeys, QSignerKeys};
use crate::qreg::{ChainInfo, InviteeKeys, QContent, QRecords, QReg};
use crate::qring::QKeyView;
use crate::{Error, hlc::DRIFT_LIMIT_MS};
use keylet_crypto::{DeviceId, ItemId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

/// B-T7: a genesis whose HLC is more than this ahead of local time is refused (the ADR 0008
/// bound), so a member can't outrank every honest reset with `hlc = MAX`.
pub const GENESIS_HLC_SLACK_MS: u64 = DRIFT_LIMIT_MS;

/// Most writes per carry record (a carry is split across records).
pub const CARRY_CHUNK: usize = 2_048;

/// How a device checks one old-chain removal record embedded in a genesis (CU6): its target
/// if it is a well-signed `device_remove`/`device_lost` in the reader's old view.
pub trait EmbeddedCheck {
    /// The removed device, or `None` if the record doesn't check.
    fn removal_target(&self, record: &[u8]) -> Option<DeviceId>;
}

/// One device's keys in the old registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OldKeys {
    /// Ed25519 DPK.
    pub dpk: [u8; 32],
    /// X-Wing DKPK.
    pub dkpk: Vec<u8>,
}

/// What chain choice reads from the old chain, as the old engine computes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OldView {
    /// Active devices in the old registry.
    pub active: BTreeSet<DeviceId>,
    /// Keys of every device the old registry knows (active or not).
    pub keys: BTreeMap<DeviceId, OldKeys>,
    /// Every device some removal in the view targets.
    pub removed: BTreeSet<DeviceId>,
    /// The removal records behind `removed` (embedded in a genesis, CU6).
    pub removal_records: Vec<Vec<u8>>,
    /// Devices this device itself removed on the old chain (CU4).
    pub own_removals: BTreeSet<DeviceId>,
    /// This device's own old purges, as q-chain bodies (V7).
    pub own_purges: Vec<QBody>,
    /// Devices this device itself ordered wiped on the old chain (V7).
    pub own_wipes: BTreeSet<DeviceId>,
    /// This device's own live old-chain writes (CU5: its first carry).
    pub own_writes: Vec<CarryWrite>,
    /// The whole old-view state (a genesis snapshot).
    pub writes: Vec<CarryWrite>,
    /// Items purged in the old view.
    pub purged: Vec<ItemId>,
}

impl OldView {
    /// The frozen copy kept after the first crossing (V2): ids, keys and removals, no content.
    pub fn frozen(&self) -> Self {
        Self {
            own_writes: Vec::new(),
            writes: Vec::new(),
            purged: Vec::new(),
            ..self.clone()
        }
    }
}

/// Where a removal this device sees came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Seen {
    /// A re-issued old-chain removal (CU4).
    Old,
    /// First made on the chain named.
    Chain(ChainId),
    /// A Taint (CU6b).
    Taint,
}

/// One removal or Taint a device sees: target, origin, the chain it sits in, cutoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeenRemoval {
    /// Target.
    pub target: DeviceId,
    /// Origin.
    pub origin: Seen,
    /// Chain the record sits in.
    pub sits: ChainId,
    /// Cutoff (0 for a Taint).
    pub cutoff: u64,
}

/// A `device_add` on an earlier chain whose sealed name may be shown (ADR 0013 build note 1.6d).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameAdd {
    /// The chain it sits on (its genesis key opens `meta`).
    pub chain: ChainId,
    /// The added device.
    pub device_id: DeviceId,
    /// Who added it.
    pub sponsor: DeviceId,
    /// The sealed name.
    pub meta: Vec<u8>,
}

/// One q-chain the device has opened.
#[derive(Debug)]
pub struct QChain {
    /// From the genesis.
    pub info: ChainInfo,
    /// The genesis body (verification of signed records), if opened from a real genesis.
    genesis: Option<GenesisBody>,
    /// Devices whose omission an embedded removal explains (CU6), as this reader checks them.
    pub explained: BTreeSet<DeviceId>,
    snapshot: Option<QSnapshot>,
    recs: QRecords,
    /// Signed records whose author's key isn't known yet.
    pending: Vec<Vec<u8>>,
    reg: Mutex<Option<Arc<QReg>>>,
    keys: Mutex<Option<Arc<QKeyView>>>,
}

impl QChain {
    /// The verified records, keep-first per slot.
    pub fn records(&self) -> &QRecords {
        &self.recs
    }

    /// The snapshot, once received.
    pub fn snapshot(&self) -> Option<&QSnapshot> {
        self.snapshot.as_ref()
    }

    /// The genesis body, if opened from a real genesis.
    pub fn genesis(&self) -> Option<&GenesisBody> {
        self.genesis.as_ref()
    }

    /// Every key pair `author` could sign a record or segment with on this chain.
    pub fn signer_keys(&self, author: &DeviceId) -> Vec<QSignerKeys> {
        self.signers(author)
    }

    /// The replayed registry (cached until the next record).
    pub fn reg(&self) -> Arc<QReg> {
        let mut g = self.reg.lock().expect("registry cache");
        g.get_or_insert_with(|| Arc::new(QReg::replay(&self.info, &self.recs)))
            .clone()
    }

    /// The chain's keys (QK1–QK8, cached until the next record).
    pub fn keys(&self) -> Arc<QKeyView> {
        let mut g = self.keys.lock().expect("key view cache");
        g.get_or_insert_with(|| Arc::new(QKeyView::build(&self.info, &self.reg(), &self.recs)))
            .clone()
    }

    /// The content.
    pub fn content(&self) -> QContent {
        self.reg().content(self.snapshot.as_ref(), &self.recs)
    }

    /// The q `password_change` that counts here for `me` (build note 3e-4, as the old chain's
    /// `pending_password_change`): among the changes that count under the strict rule and list
    /// `me`, the one with the highest `(hlc, author, seq)`, with `me`'s sealed delivery.
    pub fn password_change_for(&self, me: &DeviceId) -> Option<(PwChangeKey, &[u8])> {
        let reg = self.reg();
        let mut best: Option<(PwChangeKey, &[u8])> = None;
        for r in self.recs.values() {
            let QBody::PasswordChange { deliveries } = &r.body else {
                continue;
            };
            let Some((_, d)) = deliveries.iter().find(|(x, _)| x == me) else {
                continue;
            };
            if !reg.content_ok(r) {
                continue;
            }
            let key = (r.hlc, r.author, r.seq);
            if best.is_none_or(|(k, _)| key > k) {
                best = Some((key, d.as_slice()));
            }
        }
        best
    }

    fn insert(&mut self, r: QRec) -> bool {
        let slot = (r.author, r.seq);
        if self.recs.contains_key(&slot) {
            return false;
        }
        self.recs.insert(slot, r);
        *self.reg.lock().expect("registry cache") = None;
        *self.keys.lock().expect("key view cache") = None;
        true
    }

    /// ML-DSA keys `author` could sign with here: for an invitee its enrolments and the genesis
    /// (author), for any other device the adds of it. An add that names an invitee never counts
    /// in the registry, so its key must not verify anything either: whoever held the admin key
    /// could otherwise sign junk as that invitee and take the slot of a genuine record (build
    /// note 1.6i).
    fn signers(&self, author: &DeviceId) -> Vec<QSignerKeys> {
        let mut out = Vec::new();
        if let Some(row) = self.info.invitees.get(author) {
            if *author == self.info.author
                && let Some(g) = &self.genesis
                && let Some(s) = g.author_signer()
            {
                out.push(s);
            }
            for r in self.recs.values() {
                if let QBody::Enrol { keys } = &r.body
                    && r.author == *author
                {
                    out.push(QSignerKeys {
                        dpk: row.dpk,
                        mldsa: keys.mldsa(),
                    });
                }
            }
            return out;
        }
        for r in self.recs.values() {
            if let QBody::Add {
                device_id,
                dpk,
                keys,
                ..
            } = &r.body
                && device_id == author
            {
                out.push(QSignerKeys {
                    dpk: *dpk,
                    mldsa: keys.mldsa(),
                });
            }
        }
        out
    }

    fn try_verify(&self, signed: &[u8]) -> Option<QRec> {
        let g = self.genesis.as_ref()?;
        let id = self.info.chain_id;
        if let Some(s) = enrolment_signer(g, signed) {
            return verify_qrecord(g, &id, signed, &s).ok();
        }
        let (_, author, _) = peek_slot(signed).ok()?;
        self.signers(&author)
            .iter()
            .find_map(|s| verify_qrecord(g, &id, signed, s).ok())
    }
}

/// Orders q password changes on one chain: `(hlc, author, seq)` (ADR 0003 §13).
pub type PwChangeKey = (Hlc, DeviceId, u64);

/// What a device should do next on a password entry (CU7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Nothing.
    Stay,
    /// Enrol in (move to) this chain: [`Cutover::enrol`].
    Move(ChainId),
    /// No chain it opened is eligible and it hasn't crossed: start one from its old view.
    StartFromOld,
    /// Its chain is out and nothing else is eligible: re-cut ([`Cutover::plan_recut`]).
    Recut,
    /// ADR 0013 F6: chain `c` invites devices this device doesn't know
    /// ([`Cutover::unknown_invitees`]); the owner answers first ([`Cutover::answer`]: continue
    /// or "Don't join"). The device doesn't move, start or re-cut until then.
    Confirm(ChainId),
}

/// A genesis to write: who to invite under which keys, the snapshot and the embedded removals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisPlan {
    /// Invitees other than the author, with the keys their invite is sealed to (V1).
    pub invitees: BTreeMap<DeviceId, InviteeKeys>,
    /// Devices it should invite but has no authenticated key for (they must re-pair).
    pub unsealable: BTreeSet<DeviceId>,
    /// The snapshot.
    pub snapshot: QSnapshot,
    /// Old-chain removal records to embed (CU6).
    pub embedded: Vec<Vec<u8>>,
    /// A new Recovery Kit is needed (owner answer 6; a re-cut never inherits one, V6).
    pub needs_kit: bool,
}

/// One device's cutover state.
#[derive(Debug)]
pub struct Cutover {
    me: DeviceId,
    chains: BTreeMap<ChainId, QChain>,
    cur: Option<ChainId>,
    frozen: Option<OldView>,
    old_taint: Option<BTreeSet<DeviceId>>,
    /// F6: chains whose unknown invitees the owner confirmed ("Continue").
    accepted: BTreeSet<ChainId>,
    /// F6: chains the owner refused ("Don't join"): never joined, their lists vouch only for
    /// known devices (as a removed author's, O2), no V1 keys are taken from them.
    refused: BTreeSet<ChainId>,
}

/// The part of a [`Cutover`] that is not its chains (persisted beside them, ADR 0013 step 3c).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CutoverParts {
    /// The chain it sits on.
    pub current: Option<ChainId>,
    /// The old view frozen at the first crossing (V2).
    pub frozen: Option<OldView>,
    /// CU6b: its old removals at the first crossing.
    pub old_taint: Option<BTreeSet<DeviceId>>,
    /// F6: chains whose unknown invitees the owner confirmed.
    pub accepted: BTreeSet<ChainId>,
    /// F6: chains the owner refused to join.
    pub refused: BTreeSet<ChainId>,
}

/// The one signing key `d` claimed on a chain, if it claimed exactly one.
fn one_key(reg: &QReg, d: &DeviceId) -> Option<KeyFp> {
    let keys = reg.claimed.get(d)?;
    match keys.len() {
        1 => keys.first().copied(),
        _ => None,
    }
}

/// `d`'s Ed25519 key on a chain: its invitee row, else the key in the adds of it. Every add held
/// counts here, claimed or not, because signatures are checked against all of them; if they
/// differ there is no answer.
fn dpk_on(ch: &QChain, d: &DeviceId) -> Option<[u8; 32]> {
    if let Some(row) = ch.info.invitees.get(d) {
        return Some(row.dpk);
    }
    let mut keys = ch.recs.values().filter_map(|r| match &r.body {
        QBody::Add { device_id, dpk, .. } if device_id == d => Some(*dpk),
        _ => None,
    });
    let first = keys.next()?;
    keys.all(|k| k == first).then_some(first)
}

/// Who is in the vault now, for [`Cutover::name_adds`].
struct Members<'a> {
    cut: &'a Cutover,
    /// The frozen old view, or the live one before the first crossing.
    old: &'a OldView,
    /// Removed on any opened chain.
    gone: BTreeSet<DeviceId>,
    current: Option<(ChainId, Arc<QReg>)>,
}

impl Members<'_> {
    fn member(&self, d: &DeviceId) -> bool {
        if self.gone.contains(d) {
            return false;
        }
        let Some((c, reg)) = &self.current else {
            return self.old.active.contains(d);
        };
        !reg.cut.contains_key(d)
            && (reg.active.contains(d)
                || self
                    .cut
                    .chain(c)
                    .is_some_and(|ch| ch.info.author == *d || ch.info.invited(d)))
    }

    /// The Ed25519 key a member that claimed no key on the current chain must hold: its invitee
    /// row there or, before the first crossing, its key in the old view.
    fn reference_dpk(&self, d: &DeviceId) -> Option<[u8; 32]> {
        match &self.current {
            Some((c, _)) => Some(self.cut.chain(c)?.info.invitees.get(d)?.dpk),
            None => Some(self.old.keys.get(d)?.dpk),
        }
    }

    /// True if whoever signs as `d` on `ch` is that member: one signing key there, and the same
    /// one as on the current chain. If it claimed none there yet, its Ed25519 key must match
    /// instead. A chain's author never vouches for a key: anyone can write a genesis that names
    /// a live device as its author.
    fn proven_member(&self, ch: &QChain, reg: &QReg, d: &DeviceId) -> bool {
        let Some(key) = one_key(reg, d) else {
            return false;
        };
        self.member(d)
            && match &self.current {
                Some((_, r)) if r.claimed.contains_key(d) => one_key(r, d) == Some(key),
                _ => {
                    let dpk = dpk_on(ch, d);
                    dpk.is_some() && dpk == self.reference_dpk(d)
                }
            }
    }
}

impl Cutover {
    /// Everything but the chains, for persistence.
    pub fn parts(&self) -> CutoverParts {
        CutoverParts {
            current: self.cur,
            frozen: self.frozen.clone(),
            old_taint: self.old_taint.clone(),
            accepted: self.accepted.clone(),
            refused: self.refused.clone(),
        }
    }

    /// Rebuilds a device's state from [`Cutover::parts`]; the chains follow with
    /// [`Cutover::reopen`], then their snapshots and records.
    pub fn restore(me: DeviceId, p: CutoverParts) -> Self {
        Self {
            me,
            chains: BTreeMap::new(),
            cur: p.current,
            frozen: p.frozen,
            old_taint: p.old_taint,
            accepted: p.accepted,
            refused: p.refused,
        }
    }

    /// Re-opens a persisted chain: `explained` is what the embedded removals explained when it
    /// was first opened (CU6 reads them only then). No B-T7 check (it passed at first open).
    pub fn reopen(&mut self, g: &crate::qchain::QGenesis, explained: BTreeSet<DeviceId>) {
        let info = ChainInfo::from_genesis(g);
        self.chains.entry(info.chain_id).or_insert_with(|| QChain {
            info,
            genesis: Some(g.body().clone()),
            explained,
            snapshot: None,
            recs: BTreeMap::new(),
            pending: Vec::new(),
            reg: Mutex::new(None),
            keys: Mutex::new(None),
        });
    }

    /// A device that has opened no chain yet.
    pub fn new(me: DeviceId) -> Self {
        Self {
            me,
            chains: BTreeMap::new(),
            cur: None,
            frozen: None,
            old_taint: None,
            accepted: BTreeSet::new(),
            refused: BTreeSet::new(),
        }
    }

    /// This device.
    pub fn me(&self) -> DeviceId {
        self.me
    }

    /// The chain it sits on.
    pub fn current(&self) -> Option<ChainId> {
        self.cur
    }

    /// True once it has crossed (enrolled anywhere). From then on it ignores every old-chain
    /// record except invites (V4, V2).
    pub fn crossed(&self) -> bool {
        self.cur.is_some()
    }

    /// V4: an old-chain wipe (or LockAll) is honoured only until the device crosses.
    pub fn honours_old_control(&self) -> bool {
        !self.crossed()
    }

    /// A device paired onto chain `c` by a crossed sponsor (V10) sits on it from the start. It
    /// never had an old chain, so its frozen old view is empty.
    pub fn adopt(&mut self, c: &ChainId) {
        if self.chains.contains_key(c) {
            self.cur = Some(*c);
            self.frozen.get_or_insert_with(OldView::default);
            self.old_taint.get_or_insert_with(BTreeSet::new);
        }
    }

    /// The old view frozen at the first crossing (V2).
    pub fn frozen_view(&self) -> Option<&OldView> {
        self.frozen.as_ref()
    }

    /// Chains it has opened.
    pub fn opened(&self) -> impl Iterator<Item = &ChainId> {
        self.chains.keys()
    }

    /// One opened chain.
    pub fn chain(&self, c: &ChainId) -> Option<&QChain> {
        self.chains.get(c)
    }

    /// Opens a chain whose invite it opened (or that it authored). B-T7: refused if the
    /// genesis HLC is more than [`GENESIS_HLC_SLACK_MS`] ahead of `now_ms`. `check` judges the
    /// embedded removals (CU6). Opening twice is a no-op.
    pub fn open(
        &mut self,
        info: ChainInfo,
        genesis: Option<GenesisBody>,
        check: &dyn EmbeddedCheck,
        now_ms: u64,
    ) -> Result<(), Error> {
        if info.hlc.ms() > now_ms.saturating_add(GENESIS_HLC_SLACK_MS) {
            return Err(Error::Malformed("genesis hlc beyond now + 24 h"));
        }
        if self.chains.contains_key(&info.chain_id) {
            return Ok(());
        }
        let explained = info
            .embedded
            .iter()
            .filter_map(|r| check.removal_target(r))
            .collect();
        self.chains.insert(
            info.chain_id,
            QChain {
                info,
                genesis,
                explained,
                snapshot: None,
                recs: BTreeMap::new(),
                pending: Vec::new(),
                reg: Mutex::new(None),
                keys: Mutex::new(None),
            },
        );
        Ok(())
    }

    /// Opens a chain from its verified genesis ([`crate::qchain::QGenesis::open`]).
    pub fn open_genesis(
        &mut self,
        g: &crate::qchain::QGenesis,
        check: &dyn EmbeddedCheck,
        now_ms: u64,
    ) -> Result<(), Error> {
        self.open(
            ChainInfo::from_genesis(g),
            Some(g.body().clone()),
            check,
            now_ms,
        )
    }

    /// Takes the chain's snapshot object (checked against the genesis reference).
    pub fn set_snapshot(&mut self, c: &ChainId, bytes: &[u8]) -> Result<(), Error> {
        let ch = self
            .chains
            .get_mut(c)
            .ok_or(Error::Malformed("chain not opened"))?;
        ch.snapshot = Some(QSnapshot::open(bytes, &ch.info.snapshot)?);
        Ok(())
    }

    /// Takes the author's snapshot directly (the author, or a caller that checked it).
    pub fn put_snapshot(&mut self, c: &ChainId, s: QSnapshot) {
        if let Some(ch) = self.chains.get_mut(c) {
            ch.snapshot = Some(s);
        }
    }

    /// Adds a record that already verified (keep-first per slot). Returns true if new.
    pub fn insert(&mut self, c: &ChainId, r: QRec) -> bool {
        self.chains.get_mut(c).is_some_and(|ch| ch.insert(r))
    }

    /// Verifies and adds a signed q-op of chain `c`. A record whose author's key isn't known yet
    /// waits and is retried whenever a record is added. Returns how many records were added.
    pub fn ingest(&mut self, c: &ChainId, signed: &[u8]) -> Result<usize, Error> {
        Ok(self.ingest_verified(c, signed)?.len())
    }

    /// [`Cutover::ingest`], returning the signed bytes of every record it added (this one, and any
    /// that waited for its signer).
    pub(crate) fn ingest_verified(
        &mut self,
        c: &ChainId,
        signed: &[u8],
    ) -> Result<Vec<Vec<u8>>, Error> {
        let ch = self
            .chains
            .get_mut(c)
            .ok_or(Error::Malformed("chain not opened"))?;
        let (chain, _, _) = peek_slot(signed)?;
        if chain != *c {
            return Err(Error::Malformed("other chain"));
        }
        ch.pending.push(signed.to_vec());
        let mut added = Vec::new();
        loop {
            let mut progress = false;
            let pending = std::mem::take(&mut ch.pending);
            for p in pending {
                match ch.try_verify(&p) {
                    Some(r) => {
                        progress = true;
                        if ch.insert(r) {
                            added.push(p);
                        }
                    }
                    None => ch.pending.push(p),
                }
            }
            if !progress {
                break;
            }
        }
        Ok(added)
    }

    /// Stops waiting for the signer of `signed` (a copy that lost its place, build note 1.6i).
    pub(crate) fn forget(&mut self, c: &ChainId, signed: &[u8]) {
        if let Some(ch) = self.chains.get_mut(c) {
            ch.pending.retain(|p| p != signed);
        }
    }

    /// The registry of an opened chain.
    pub fn reg(&self, c: &ChainId) -> Arc<QReg> {
        self.chains.get(c).map(QChain::reg).unwrap_or_default()
    }

    /// The highest contiguous seq of `of` on chain `c` (a removal's cutoff).
    pub fn vv(&self, c: &ChainId, of: &DeviceId) -> u64 {
        let Some(ch) = self.chains.get(c) else {
            return 0;
        };
        let mut s = 0;
        while ch.recs.contains_key(&(*of, s + 1)) {
            s += 1;
        }
        s
    }

    /// This device's next seq on chain `c`.
    pub fn next_seq(&self, c: &ChainId) -> u64 {
        self.chains.get(c).map_or(1, |ch| {
            ch.recs
                .range((self.me, 0)..=(self.me, u64::MAX))
                .next_back()
                .map_or(1, |((_, s), _)| s + 1)
        })
    }

    // ---- views -------------------------------------------------------------------------------

    fn view<'a>(&'a self, old: &'a OldView) -> &'a OldView {
        self.frozen.as_ref().unwrap_or(old)
    }

    /// Every removal and Taint it sees, in every chain it opened, by an author holding a key
    /// there (removes count whoever wrote them).
    pub fn removals(&self) -> Vec<SeenRemoval> {
        let mut out = Vec::new();
        for (id, ch) in &self.chains {
            let reg = ch.reg();
            for r in ch.recs.values() {
                let (target, origin, cutoff) = match &r.body {
                    QBody::Remove {
                        target,
                        cutoff,
                        origin,
                        ..
                    } => (
                        *target,
                        match origin {
                            RemoveOrigin::Old => Seen::Old,
                            RemoveOrigin::Chain(c) => Seen::Chain(*c),
                        },
                        *cutoff,
                    ),
                    QBody::Taint { target } => (*target, Seen::Taint, 0),
                    _ => continue,
                };
                if reg.claims(r) {
                    out.push(SeenRemoval {
                        target,
                        origin,
                        sits: *id,
                        cutoff,
                    });
                }
            }
        }
        out
    }

    /// Devices really removed (not only tainted) in some chain it opened.
    pub fn removed_anywhere(&self) -> BTreeSet<DeviceId> {
        self.removals()
            .into_iter()
            .filter(|s| s.origin != Seen::Taint)
            .map(|s| s.target)
            .collect()
    }

    /// CU6b: devices removed in its old view (frozen at its first crossing).
    pub fn old_removed(&self, old: &OldView) -> BTreeSet<DeviceId> {
        self.old_taint
            .clone()
            .unwrap_or_else(|| old.removed.clone())
    }

    /// O2 (ADR 0013 3g): authors whose invite lists don't count in full: removed or tainted in
    /// any chain it opened, or removed in its own old view (CU6b's set: the live view before it
    /// crosses, the view frozen at its first crossing after). Taints carry each member's old-view
    /// removals into the chain (CU6b), so devices that learnt of an old removal differently still
    /// agree on whose lists count (P1).
    pub fn unlisted_authors(&self, old: &OldView) -> BTreeSet<DeviceId> {
        let mut gone: BTreeSet<DeviceId> = self.removals().into_iter().map(|s| s.target).collect();
        gone.extend(self.old_removed(old));
        gone
    }

    /// ADR 0013 build note 1.6d: the adds on chains other than the current one whose names may
    /// be shown, oldest first (hlc, author, seq). Display only: nothing here makes a device a
    /// member. An add is eligible if its chain wasn't refused, it counts there, and its sponsor
    /// is a member proven on that chain. A removed sponsor's adds name nobody: the cutoff on its
    /// removal can be one it chose itself (CU8 copies it back).
    pub fn name_adds(&self, old: &OldView) -> Vec<NameAdd> {
        let who = Members {
            cut: self,
            old: self.view(old),
            gone: self.removed_anywhere(),
            current: self.current().map(|c| (c, self.reg(&c))),
        };
        let mut out: Vec<((Hlc, DeviceId, u64), NameAdd)> = Vec::new();
        for (x, ch) in &self.chains {
            if self.current() == Some(*x) || self.refused.contains(x) {
                continue;
            }
            let reg = ch.reg();
            let mut sponsors: BTreeMap<DeviceId, bool> = BTreeMap::new();
            for r in ch.recs.values() {
                let QBody::Add {
                    device_id, meta, ..
                } = &r.body
                else {
                    continue;
                };
                if !reg.counts(r) || ch.info.invited(device_id) {
                    continue;
                }
                let ok = *sponsors
                    .entry(r.author)
                    .or_insert_with(|| who.proven_member(ch, &reg, &r.author));
                if ok {
                    out.push((
                        (r.hlc, r.author, r.seq),
                        NameAdd {
                            chain: *x,
                            device_id: *device_id,
                            sponsor: r.author,
                            meta: meta.clone(),
                        },
                    ));
                }
            }
        }
        out.sort_by_key(|(k, _)| *k);
        out.into_iter().map(|(_, a)| a).collect()
    }

    /// O2 (ADR 0013 3g): the opened chains whose invite lists count in full, those whose author
    /// is not removed ([`Self::unlisted_authors`]). A removed password holder can still write a
    /// genesis whose invites open; its list must neither add a device nobody else knows (a
    /// phantom whose keys it chose) to the CU6 check nor give V1 keys to seal to (its removals
    /// still count, CU8).
    /// F6: a chain the owner refused is read the same way.
    fn listing_chains<'a>(
        &'a self,
        unlisted: &'a BTreeSet<DeviceId>,
    ) -> impl Iterator<Item = (&'a ChainId, &'a QChain)> + 'a {
        self.chains
            .iter()
            .filter(move |(c, ch)| self.lists_in_full(c, ch, unlisted))
    }

    fn lists_in_full(&self, c: &ChainId, ch: &QChain, unlisted: &BTreeSet<DeviceId>) -> bool {
        !unlisted.contains(&ch.info.author) && !self.refused.contains(c)
    }

    /// Who it believes the members are: its old view (frozen, V2), the invite list of every
    /// chain it opened whose author is not removed, and (O2) from a removed author's list only
    /// the devices it already knows (in its old view's keys, or enrolled on a chain whose author
    /// is not removed); minus every device removed in a chain it opened. A removed author's list
    /// still vouches for known members (a chain that leaves one out must explain it, as before:
    /// the author may have been honest when it wrote the list), but never adds a phantom.
    pub fn candidates(&self, old: &OldView) -> BTreeSet<DeviceId> {
        let gone = self.removed_anywhere();
        let unlisted = self.unlisted_authors(old);
        let view = self.view(old);
        let mut cand = view.active.clone();
        let mut known: BTreeSet<DeviceId> = view.keys.keys().copied().collect();
        for (_, ch) in self.listing_chains(&unlisted) {
            cand.extend(ch.info.invitees.keys().copied());
            known.extend(ch.reg().keyed.keys().copied());
        }
        for (_, ch) in self
            .chains
            .iter()
            .filter(|(c, ch)| !self.lists_in_full(c, ch, &unlisted))
        {
            cand.extend(
                ch.info
                    .invitees
                    .keys()
                    .filter(|d| known.contains(*d))
                    .copied(),
            );
        }
        cand.retain(|d| !gone.contains(d));
        cand
    }

    /// CU6: every candidate is invited to `c`, or its omission is explained by a removal the
    /// genesis embeds.
    pub fn list_ok(&self, old: &OldView, c: &ChainId) -> bool {
        let Some(ch) = self.chains.get(c) else {
            return false;
        };
        self.candidates(old)
            .iter()
            .all(|d| ch.info.invited(d) || ch.explained.contains(d))
    }

    /// CU7 level of chain `c`: 2 preferred, 1 fallback (author only tainted), 0 out (list check
    /// fails; author removed outside the chain or natively with cutoff 0; before crossing,
    /// author removed in its own old view, CU6b).
    pub fn level(&self, old: &OldView, c: &ChainId) -> u8 {
        let Some(ch) = self.chains.get(c) else {
            return 0;
        };
        if self.refused.contains(c) || !self.list_ok(old, c) {
            return 0;
        }
        let a = ch.info.author;
        if self.cur.is_none() && a != self.me && self.old_removed(old).contains(&a) {
            return 0;
        }
        let rem = self.removals();
        let out = rem.iter().any(|s| {
            s.target == a
                && s.origin != Seen::Taint
                && (s.origin != Seen::Chain(*c) || (s.sits == *c && s.cutoff == 0))
        });
        if out {
            return 0;
        }
        if rem.iter().any(|s| s.target == a && s.origin == Seen::Taint) {
            return 1;
        }
        2
    }

    /// `(level, hlc, author, chain_id)`: the device sits on the greatest eligible chain.
    pub fn rank(&self, old: &OldView, c: &ChainId) -> (u8, Hlc, DeviceId, ChainId) {
        let l = self.level(old, c);
        let (h, a, id) = self.chains[c].info.order();
        (l, h, a, id)
    }

    /// CU7: what to do on a password entry, given every chain it has opened. F6: a move to a
    /// chain with unknown invitees, or a start or re-cut while a chain's unknown invitees count
    /// as candidates, waits for the owner ([`Decision::Confirm`]).
    pub fn choose(&self, old: &OldView) -> Decision {
        let d = self.choose_cu7(old);
        match d {
            Decision::Move(t) if self.needs_answer(old, &t) => Decision::Confirm(t),
            Decision::StartFromOld | Decision::Recut => {
                let unlisted = self.unlisted_authors(old);
                self.listing_chains(&unlisted)
                    .map(|(c, _)| c)
                    .filter(|c| self.needs_answer(old, c))
                    .max_by_key(|c| self.rank(old, c))
                    .map_or(d, |c| Decision::Confirm(*c))
            }
            _ => d,
        }
    }

    /// F6: the invitees of chain `c` this device doesn't know: not this device, not removed in
    /// any chain it opened, without keys in its old view (frozen once crossed) and not keyed on
    /// the chain it sits on or on a chain the owner confirmed (other than `c`).
    pub fn unknown_invitees(&self, old: &OldView, c: &ChainId) -> BTreeSet<DeviceId> {
        let Some(ch) = self.chains.get(c) else {
            return BTreeSet::new();
        };
        let gone = self.removed_anywhere();
        let view = self.view(old);
        let trusted: Vec<Arc<QReg>> = self
            .cur
            .iter()
            .chain(self.accepted.iter())
            .filter(|t| *t != c)
            .filter_map(|t| self.chains.get(t).map(QChain::reg))
            .collect();
        ch.info
            .invitees
            .keys()
            .filter(|x| **x != self.me && !gone.contains(*x) && !view.keys.contains_key(*x))
            .filter(|x| !trusted.iter().any(|r| r.keyed.contains_key(*x)))
            .copied()
            .collect()
    }

    /// F6: chain `c` waits for the owner's answer: opened, not the chain it sits on, not
    /// answered, and it invites a device this device doesn't know.
    pub fn needs_answer(&self, old: &OldView, c: &ChainId) -> bool {
        self.chains.contains_key(c)
            && self.cur != Some(*c)
            && !self.accepted.contains(c)
            && !self.refused.contains(c)
            && !self.unknown_invitees(old, c).is_empty()
    }

    /// F6: the owner's answer on chain `c` ([`Decision::Confirm`]): `true` continues (its
    /// unknown invitees count as known from then on), `false` refuses it ("Don't join": level 0
    /// here, its list vouches only for known devices, nothing is relayed into it). Only for a
    /// chain that [`Self::needs_answer`]; the answer is kept.
    pub fn answer(&mut self, old: &OldView, c: &ChainId, accept: bool) -> Result<(), Error> {
        if !self.needs_answer(old, c) {
            return Err(Error::Malformed("no question on this chain"));
        }
        if accept {
            self.accepted.insert(*c);
        } else {
            self.refused.insert(*c);
        }
        Ok(())
    }

    /// F6b: "Remove this device" is offered on the question about chain `c` (it
    /// [`Self::needs_answer`]). A crossed device removes on the chain it sits on, so it must be
    /// active there and not removed anywhere. A device that hasn't crossed has no q-chain to
    /// remove on and its old registry doesn't know the device (else it wouldn't be unknown): it
    /// is offered only when the question is a move to `c` ([`Decision::Move`] but for the
    /// question), and the removal joins `c` first, then removes the device there.
    pub fn removal_offered(&self, old: &OldView, c: &ChainId) -> bool {
        if !self.needs_answer(old, c) {
            return false;
        }
        match self.cur {
            Some(cur) => {
                self.reg(&cur).active.contains(&self.me)
                    && !self.removed_anywhere().contains(&self.me)
            }
            None => self.choose_cu7(old) == Decision::Move(*c),
        }
    }

    /// F6: chains the owner refused to join.
    pub fn refused(&self) -> &BTreeSet<ChainId> {
        &self.refused
    }

    fn choose_cu7(&self, old: &OldView) -> Decision {
        if self.chains.is_empty() {
            return Decision::Stay;
        }
        let self_removed = self.removed_anywhere().contains(&self.me);
        // A device that sees its own removal anywhere stays put and never starts a chain.
        if self.cur.is_some() && self_removed {
            return Decision::Stay;
        }
        let best = self
            .chains
            .keys()
            .filter(|c| self.level(old, c) >= 1)
            .max_by_key(|c| self.rank(old, c))
            .copied();
        if let Some(t) = best {
            let better = match self.cur {
                None => true,
                Some(c) => c != t && self.rank(old, &t) > self.rank(old, &c),
            };
            if better {
                return Decision::Move(t);
            }
        }
        match self.cur {
            None => {
                if !self_removed && old.active.contains(&self.me) {
                    Decision::StartFromOld
                } else {
                    Decision::Stay
                }
            }
            Some(c) => {
                if best.is_none()
                    && self.level(old, &c) == 0
                    && self.reg(&c).active.contains(&self.me)
                    && !self_removed
                {
                    Decision::Recut
                } else {
                    Decision::Stay
                }
            }
        }
    }

    // ---- writing -----------------------------------------------------------------------------

    /// CU2/CU4/CU5/CU6b/V6/V7: enrols in `to` (moving from the current chain, if any) and
    /// returns the records to write there, in order. `author` is true for the genesis author,
    /// whose keys are in the genesis (no `q_enrol`) and whose content is in the snapshot.
    /// Afterwards the device sits on `to`; on its first crossing its old view is frozen (V2).
    pub fn enrol(
        &mut self,
        old: &OldView,
        to: &ChainId,
        my_keys: &QKeys,
        author: bool,
    ) -> Vec<QBody> {
        let from = self.cur;
        let mut out = Vec::new();
        if !author {
            out.push(QBody::Enrol {
                keys: my_keys.clone(),
            });
        }
        // CU5: its own content only.
        let mut carry: Vec<CarryWrite> = Vec::new();
        match from {
            None if !author => carry.extend(old.own_writes.iter().cloned()),
            Some(p) => {
                let ch = &self.chains[&p];
                for r in ch.recs.values().filter(|r| r.author == self.me) {
                    match &r.body {
                        QBody::ItemPut { item_id, writes } => {
                            carry.extend(writes.iter().map(|(f, v)| CarryWrite {
                                item_id: *item_id,
                                field: *f,
                                hlc: r.hlc,
                                device: r.author,
                                value: v.clone(),
                                old: false,
                            }));
                        }
                        QBody::Carry { writes } => carry.extend(writes.iter().cloned()),
                        _ => {}
                    }
                }
                if ch.info.author == self.me
                    && !author
                    && let Some(s) = &ch.snapshot
                {
                    carry.extend(s.writes.iter().cloned());
                }
            }
            None => {}
        }
        if let Some(s) = self.chains.get(to).and_then(|c| c.snapshot.as_ref()) {
            let have: BTreeSet<_> = s.writes.iter().map(CarryWrite::key).collect();
            carry.retain(|w| !have.contains(&w.key()));
        }
        let mut seen = BTreeSet::new();
        carry.retain(|w| seen.insert(w.key()));
        for chunk in carry.chunks(CARRY_CHUNK) {
            out.push(QBody::Carry {
                writes: chunk.to_vec(),
            });
        }
        if let (Some(p), false) = (from, author) {
            // V6: a mover carries only a kit_set it wrote; the author of a re-cut (or "Reset
            // vault keys") carries none: its new chain asks for a new Kit (step 3d).
            let kit = self.chains[&p]
                .recs
                .values()
                .filter(|r| r.author == self.me)
                .filter_map(|r| match &r.body {
                    k @ QBody::Kit { .. } => Some(k.clone()),
                    _ => None,
                })
                .next_back();
            if let Some(k) = kit {
                out.push(k);
            }
        }
        if from.is_none() {
            // V7: its own old purges and wipes cross like its removals.
            out.extend(old.own_purges.iter().cloned());
            out.extend(old.own_wipes.iter().map(|t| QBody::Wipe { target: *t }));
        }
        // CU4: its own old removals, non-members too.
        let own = self.view(old).own_removals.clone();
        for t in own.iter().filter(|t| **t != self.me) {
            out.push(QBody::Remove {
                target: *t,
                cutoff: 0,
                origin: RemoveOrigin::Old,
                lost: false,
            });
        }
        // CU6b: at the first crossing, every removal in its old view as a Taint.
        if self.old_taint.is_none() {
            let taint = old.removed.clone();
            for t in taint.iter().filter(|t| **t != self.me) {
                out.push(QBody::Taint { target: *t });
            }
            self.old_taint = Some(taint);
        }
        if self.frozen.is_none() {
            self.frozen = Some(old.frozen());
        }
        self.cur = Some(*to);
        out
    }

    /// CU8/V7: what to relay into each opened chain: every removal and Taint it knows that the
    /// chain doesn't hold yet (its own old removals; removals in its other chains; a removal
    /// native to a chain learned elsewhere, relayed back with its own cutoff), and every purge or
    /// wipe that counts elsewhere and has no counting copy here. It enrols first where it holds
    /// no key yet (if invited). Removed devices relay too.
    pub fn relays(&self, old: &OldView, my_keys: &QKeys) -> Vec<(ChainId, Vec<QBody>)> {
        let all = self.removals();
        let view = self.view(old);
        let mut out = Vec::new();
        for (c, ch) in &self.chains {
            // F6: nothing goes into a chain the owner refused (a relay would enrol there).
            if self.refused.contains(c) {
                continue;
            }
            let reg = ch.reg();
            let here: BTreeSet<(DeviceId, bool)> = ch
                .recs
                .values()
                .filter(|r| reg.claims(r))
                .filter_map(|r| match r.body {
                    QBody::Remove {
                        target, cutoff: 0, ..
                    } => Some((target, false)),
                    QBody::Taint { target } => Some((target, true)),
                    _ => None,
                })
                .collect();
            let mut todo: BTreeMap<(DeviceId, bool), Seen> = BTreeMap::new();
            for t in &view.own_removals {
                if *t != self.me && !here.contains(&(*t, false)) {
                    todo.entry((*t, false)).or_insert(Seen::Old);
                }
            }
            for s in &all {
                let taint = s.origin == Seen::Taint;
                if s.sits != *c && s.origin != Seen::Chain(*c) && !here.contains(&(s.target, taint))
                {
                    todo.entry((s.target, taint)).or_insert(s.origin);
                }
            }
            let mut back: BTreeMap<DeviceId, u64> = BTreeMap::new();
            for s in &all {
                if s.origin == Seen::Chain(*c) && s.sits != *c && !reg.cut.contains_key(&s.target) {
                    let e = back.entry(s.target).or_insert(s.cutoff);
                    *e = (*e).min(s.cutoff);
                }
            }
            // V7: a relay is skipped only if this chain holds a copy that counts here.
            let relayable = |b: &QBody| {
                matches!(
                    b,
                    QBody::ItemPurge { .. } | QBody::HistoryPurge { .. } | QBody::Wipe { .. }
                )
            };
            let here_ops: BTreeSet<Vec<u8>> = ch
                .recs
                .values()
                .filter(|r| r.author == self.me || (relayable(&r.body) && reg.content_ok(r)))
                .map(|r| r.body.relay_key())
                .collect();
            let mut extra: Vec<QBody> = Vec::new();
            let mut extra_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
            let mut push = |b: QBody, extra: &mut Vec<QBody>| {
                let k = b.relay_key();
                if !here_ops.contains(&k) && extra_keys.insert(k) {
                    extra.push(b);
                }
            };
            for (o, och) in self.chains.iter().filter(|(o, _)| *o != c) {
                let _ = o;
                let ro = och.reg();
                for r in och.recs.values() {
                    if relayable(&r.body) && ro.content_ok(r) {
                        push(r.body.clone(), &mut extra);
                    }
                }
            }
            for b in &view.own_purges {
                push(b.clone(), &mut extra);
            }
            for t in &view.own_wipes {
                push(QBody::Wipe { target: *t }, &mut extra);
            }
            if todo.is_empty() && back.is_empty() && extra.is_empty() {
                continue;
            }
            let mut recs = Vec::new();
            if !reg.claimed.contains_key(&self.me) {
                if !ch.info.invited(&self.me) {
                    continue;
                }
                recs.push(QBody::Enrol {
                    keys: my_keys.clone(),
                });
            }
            for ((t, _), o) in todo {
                recs.push(match o {
                    Seen::Taint => QBody::Taint { target: t },
                    Seen::Old => QBody::Remove {
                        target: t,
                        cutoff: 0,
                        origin: RemoveOrigin::Old,
                        lost: false,
                    },
                    Seen::Chain(x) => QBody::Remove {
                        target: t,
                        cutoff: 0,
                        origin: RemoveOrigin::Chain(x),
                        lost: false,
                    },
                });
            }
            for (t, cut) in back {
                recs.push(QBody::Remove {
                    target: t,
                    cutoff: cut,
                    origin: RemoveOrigin::Chain(*c),
                    lost: false,
                });
            }
            recs.extend(extra);
            out.push((*c, recs));
        }
        out
    }

    /// V1: the keys an invite to `x` is sealed to. A device enrolled (or added) on a chain this
    /// device opened: from that record (post-quantum signed). Otherwise from the old view, frozen
    /// at the first crossing (V2) once crossed. Otherwise (invited by a chain it opened, enrolled
    /// nowhere, unknown to its old view) from that chain's invitee table.
    pub fn invite_keys(&self, old: &OldView, x: &DeviceId) -> Option<InviteeKeys> {
        for ch in self.chains.values() {
            let reg = ch.reg();
            let Some(k) = reg.keyed.get(x) else { continue };
            for r in ch.recs.values() {
                match &r.body {
                    QBody::Enrol { keys } if r.author == *x && keys.fingerprint() == *k => {
                        return Some(InviteeKeys {
                            dpk: ch.info.invitees.get(x)?.dpk,
                            dkpk: keys.dkpk().to_vec(),
                        });
                    }
                    QBody::Add {
                        device_id,
                        dpk,
                        keys,
                        ..
                    } if device_id == x && keys.fingerprint() == *k => {
                        return Some(InviteeKeys {
                            dpk: *dpk,
                            dkpk: keys.dkpk().to_vec(),
                        });
                    }
                    _ => {}
                }
            }
            if *x == ch.info.author && *k == ch.info.author_key {
                return Some(InviteeKeys {
                    dpk: ch.info.invitees.get(x)?.dpk,
                    dkpk: ch.info.author_dkpk.clone(),
                });
            }
        }
        if let Some(k) = self.view(old).keys.get(x) {
            return Some(InviteeKeys {
                dpk: k.dpk,
                dkpk: k.dkpk.clone(),
            });
        }
        // Invited by a chain it opened but enrolled nowhere and unknown to its old view: the
        // keys that chain's invitee table lists (signed by a password holder; the current
        // chain's first), only from a chain whose author is not removed (O2).
        let unlisted = self.unlisted_authors(old);
        let listing: BTreeSet<&ChainId> = self.listing_chains(&unlisted).map(|(c, _)| c).collect();
        self.cur
            .iter()
            .chain(self.chains.keys())
            .filter(|c| listing.contains(c))
            .find_map(|c| self.chains[c].info.invitees.get(x).cloned())
    }

    fn plan(
        &self,
        old: &OldView,
        invited: BTreeSet<DeviceId>,
        snapshot: QSnapshot,
        embedded: Vec<Vec<u8>>,
    ) -> GenesisPlan {
        let mut invitees = BTreeMap::new();
        let mut unsealable = BTreeSet::new();
        for x in invited.into_iter().filter(|x| *x != self.me) {
            match self.invite_keys(old, &x) {
                Some(k) => {
                    invitees.insert(x, k);
                }
                None => {
                    unsealable.insert(x);
                }
            }
        }
        GenesisPlan {
            invitees,
            unsealable,
            snapshot,
            embedded,
            needs_kit: true,
        }
    }

    /// CU1 from the old view (a device that hasn't crossed): invite every candidate (the owner
    /// confirms the list first; a device they don't recognise is removed on the old chain and
    /// so drops out), snapshot its old-view state, embed every old removal it holds.
    pub fn plan_from_old(&self, old: &OldView, nonce: [u8; 32]) -> GenesisPlan {
        let invited = self.candidates(old);
        let snapshot = QSnapshot {
            nonce,
            writes: old.writes.clone(),
            purged: old.purged.clone(),
        };
        self.plan(old, invited, snapshot, old.removal_records.clone())
    }

    /// CU7 re-cut (also "Reset vault keys", owner answer 2): invite the current chain's members
    /// and every candidate, minus removed devices; the snapshot is the current content, without
    /// the old snapshot if the chain is ineligible; embed the frozen view's removals; always ask
    /// for a new Kit (V6).
    pub fn plan_recut(&self, old: &OldView, nonce: [u8; 32]) -> Option<GenesisPlan> {
        let cur = self.cur?;
        let ch = &self.chains[&cur];
        let reg = ch.reg();
        let gone = self.removed_anywhere();
        // O2: when the current chain's author is now removed, its invite list no longer counts:
        // an invitee of it stays only if it enrolled there (or is a candidate below).
        let drop_list = self.unlisted_authors(old).contains(&ch.info.author);
        let mut invited: BTreeSet<DeviceId> = ch
            .info
            .invitees
            .keys()
            .chain(reg.known.iter())
            .copied()
            .filter(|x| !gone.contains(x))
            .filter(|x| {
                !drop_list || !ch.info.invitees.contains_key(x) || reg.keyed.contains_key(x)
            })
            .collect();
        invited.extend(self.candidates(old));
        let mut content = ch.content();
        if self.level(old, &cur) == 0
            && let Some(s) = &ch.snapshot
        {
            let theirs: BTreeSet<_> = s.writes.iter().map(CarryWrite::key).collect();
            content.writes.retain(|k, _| !theirs.contains(k));
            for i in &s.purged {
                content.purged.remove(i);
            }
        }
        let embedded = self.view(old).removal_records.clone();
        Some(self.plan(old, invited, content.to_snapshot(nonce), embedded))
    }

    /// The Kit the current chain seals to (V6), if any.
    pub fn kit(&self) -> Option<(DeviceId, Vec<u8>)> {
        self.reg(&self.cur?).kit.clone()
    }

    /// The `FPK` of that Kit (ADR 0013 Phase 4); `None` if no Kit counts or it predates Phase 4.
    pub fn kit_fpk(&self) -> Option<Vec<u8>> {
        self.reg(&self.cur?).kit_fpk.clone()
    }

    /// True if a counting `device_wipe` of this device sits in any chain it opened.
    pub fn wiped_on_q(&self) -> bool {
        self.chains
            .values()
            .any(|ch| ch.reg().wipes(&ch.recs).contains(&self.me))
    }

    /// Ids of every key fingerprint and DPK of chains it opened (diagnostics).
    pub fn key_of(&self, c: &ChainId, d: &DeviceId) -> Option<KeyFp> {
        self.reg(c).keyed.get(d).copied()
    }
}

/// The real CU6 check of an embedded removal: an old-chain record that opens under the reader's
/// old OLK, whose op signature verifies under its author's DPK in the reader's old view (frozen
/// once crossed), and whose body is a `device_remove`/`device_lost` admin-signed under the old
/// APK. Forgeable by a quantum forger, like everything old (R1 legacy); never read after the
/// chain is opened.
pub struct OldRemovalCheck<'a> {
    /// The vault.
    pub vault_id: keylet_crypto::VaultId,
    /// The old epoch the records are sealed under.
    pub epoch: u32,
    /// The old op-log key.
    pub olk: &'a keylet_crypto::Olk,
    /// The old admin public key.
    pub apk: [u8; 32],
    /// The reader's old view (author keys).
    pub view: &'a OldView,
}

impl EmbeddedCheck for OldRemovalCheck<'_> {
    fn removal_target(&self, record: &[u8]) -> Option<DeviceId> {
        let opened = crate::op::open_record(self.olk, &self.vault_id, self.epoch, record).ok()?;
        let dpk = self.view.keys.get(&opened.device_id)?.dpk;
        if !opened.verify(&dpk) {
            return None;
        }
        let op = opened.decode_op(&self.vault_id).ok()?;
        match &op.body {
            crate::op::OpBody::DeviceRemove {
                device_id,
                admin_sig: Some(sig),
                ..
            } if keylet_crypto::verify_admin(&self.apk, &op.admin_message()?, sig) => {
                Some(*device_id)
            }
            _ => None,
        }
    }
}

//! The clean cutover over the mailbox (ADR 0013 step 3c): one device's [`Cutover`] driven by
//! mailbox traffic. Sans-IO, like the engine's mailbox half: the platform runs the same loop
//! (reads → downloads → receive → plan → uploads → acks) against these methods.
//!
//! * **Old mailbox.** Invites, geneses and enrolment notices travel as [`QObject`]s in v3 segments
//!   sealed under the *old* OLK of the mailbox each recipient reads (K1: never old-chain ops). A
//!   reader from before step 3a drops them as malformed; the old engine skips them; this module
//!   picks them up from the same downloads ([`QSync::receive_old`]). Each object verifies by
//!   itself, so the segment's writer doesn't matter.
//! * **New mailbox.** One per chain, from VKq and the `chain_id` ([`keylet_crypto::q_mailbox_keys`],
//!   key id `(0, chain_id)`). It carries the chain's signed q-ops and, from the author, the
//!   snapshot object in parts; segments are v3, signed by the writer's q-chain keys.
//! * **Retirement and the archive (V5, V9, owner answer 5).** Decided from new-chain records
//!   only; applied to the old engine with [`QSync::apply_archive`].

use crate::Error;
use crate::codec;
use crate::cutover::{
    Cutover, CutoverParts, Decision, EmbeddedCheck, GenesisPlan, OldKeys, OldView,
};
use crate::engine::{
    Archive, Download, Engine, LOCK_ALL_INTERVAL_MS, LOCK_ALL_WINDOW_MS, MailboxRef, PlannedUpload,
    WIPE_DELIVERY_MS, WipeStatus,
};
use crate::hlc::{Clock, DRIFT_LIMIT_MS, Hlc};
use crate::mailbox::{
    MAX_CONTROLS, MAX_READERS, MAX_SEGMENT, OpenedQSegment, QObject, QSegment, open_segment_v3,
    open_segment_v3_any, seal_segment_v3,
};
use crate::op::{OpBody, OpKind, PurgeScope};
use crate::qbody::{QBody, RemoveOrigin};
use crate::qchain::{
    ChainId, GenesisBody, Invitee, QGenesis, QInvite, QKeys, QSignerKeys, QSlot, kind as qkind,
    verify_enrolment,
};
use crate::qcontrol::{QControl, SignedQControl};
use crate::ring::KeyId;
use crate::vv::VersionVector;
use keylet_cbor::Value;
use keylet_crypto::{
    AdminKey, AdminKeyQ, DeviceId, DeviceKeys, DevicePqKey, ED25519_PK_LEN, KdfParams,
    OpenedInvite, SealedKind, VaultId, VaultKey, XWingKeyPair, XWingPublicKey, aad,
    mailbox_reader_id, open_sealed, open_vk_delivery, q_mailbox_keys, q_vk_commit, random_bytes,
    seal_to, seal_vk_delivery,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// V9: an invitee that hasn't enrolled on any chain this device opened this long after the
/// genesis is removed at the next password entry ("Expired: pair again").
pub const JOIN_WINDOW_MS: u64 = 90 * 24 * 3600 * 1000;
/// Owner answer 5: the archive is deleted this long after every invitee has settled.
pub const ARCHIVE_KEEP_MS: u64 = 90 * 24 * 3600 * 1000;
/// Format version of the persisted state (2 adds the control and wipe state of step 3d, 3 the
/// chain key rings, record keys and per-key cursors of the VK rotation; versions 1 and 2 still
/// load).
const STATE_VERSION: u64 = 4;

/// Most invites kept per chain (each costs an Argon2 run to try at a password entry).
pub const MAX_INVITES_PER_CHAIN: usize = 4;

/// Build note 1.6i: unverified copies kept per record slot. The oldest goes first.
const MAX_WAITING: usize = 4;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Build note 1.6i: how long a device waits, attempt by attempt, before it sends removals and key
/// changes again to a peer whose own signed state doesn't show them. The last one repeats.
const PRESS_WAITS_MS: [u64; 6] = [
    DAY_MS,
    2 * DAY_MS,
    4 * DAY_MS,
    8 * DAY_MS,
    16 * DAY_MS,
    30 * DAY_MS,
];
/// Build note 1.6i: at most one segment sent only to answer a given writer per this long.
const ANSWER_INTERVAL_MS: u64 = 12 * 60 * 60 * 1000;

/// Build note 1.6i: what must reach every member, or a removed device stays trusted there.
fn must_arrive(b: &QBody) -> bool {
    matches!(
        b,
        QBody::Enrol { .. }
            | QBody::Add { .. }
            | QBody::Remove { .. }
            | QBody::Taint { .. }
            | QBody::Wipe { .. }
            | QBody::Rotate { .. }
            | QBody::Grant { .. }
    )
}

/// Build note 1.6i: the ones that still do something here, so are worth sending again. Removals,
/// taints and what proves their signer count whatever their author's cutoff (CU3, M15). So a
/// removed device can't stop its own removal by removing the device that wrote it.
fn send_again(reg: &crate::qreg::QReg, r: &crate::qbody::QRec) -> bool {
    match r.body {
        QBody::Enrol { .. } | QBody::Add { .. } | QBody::Remove { .. } | QBody::Taint { .. } => {
            reg.claims(r)
        }
        _ => must_arrive(&r.body) && reg.within(&r.author, r.seq),
    }
}

/// When the records a peer hasn't shown are sent to it again, and how often that was done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Press {
    due_ms: u64,
    step: usize,
}

impl Press {
    fn first(now: u64) -> Self {
        Self {
            due_ms: now.saturating_add(DAY_MS),
            step: 0,
        }
    }

    fn wait(self) -> u64 {
        PRESS_WAITS_MS[self.step.min(PRESS_WAITS_MS.len() - 1)]
    }

    /// Something new must arrive, or the peer showed it is alive: the short waits again, never
    /// later than already due.
    fn restart(&mut self, now: u64) {
        self.step = 0;
        self.due_ms = self.due_ms.min(now.saturating_add(DAY_MS));
    }
}

/// Orders q password changes on one chain: `(hlc, author, seq)` (ADR 0003 §13).
pub type QChangeKey = (Hlc, DeviceId, u64);

/// A q `password_change` waiting to be applied on this device (build note 3e-4).
pub struct QPendingPassword {
    /// The chain it is on.
    pub chain: ChainId,
    /// Its key (the marker to record once applied or skipped).
    pub key: QChangeKey,
    /// The opened payload, if the delivery opened.
    pub payload: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for QPendingPassword {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QPendingPassword")
            .field("chain", &self.chain)
            .field("key", &self.key)
            .field("opened", &self.payload.is_some())
            .finish()
    }
}

/// A key op's delivery to this device: its slot, the keys it names, the sealed box.
type KeyOpDelivery = ((DeviceId, u64), Vec<KeyId>, Vec<u8>);
/// A queued q `LockAll` not uploaded within this long is dropped (as the engine's).
const OUTBOX_TTL_MS: u64 = 10 * 60 * 1000;
/// Most records per wipe-delivery segment (admin records are at most ~11.5 KB each).
const WIPE_CHUNK: usize = 64;
/// Format version of the q-chain pairing export (V10).
const EXPORT_VERSION: u64 = 1;
/// The largest q-chain pairing export accepted (as the Welcome's export limit, 256 MiB).
pub const MAX_Q_EXPORT: usize = 256 * 1024 * 1024;

/// The keys a device signs q-chain records and segments with.
pub struct QSigner<'a> {
    /// Its device keys (the Ed25519 half under its DPK).
    pub keys: &'a DeviceKeys,
    /// Its ML-DSA-65 key (fresh ξ, O1).
    pub pq: &'a DevicePqKey,
    /// Its new-chain public keys (`DPK_pq` and a fresh DKPK, Q4).
    pub qkeys: &'a QKeys,
    /// The key pair of the fresh DKPK in `qkeys` (opens the chain's key deliveries, QK2).
    pub qdk: &'a XWingKeyPair,
}

/// Where a device is, as this device sees it (B-T12, N4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceChain {
    /// Enrolled (or the author) on the chain this device sits on.
    Here,
    /// Seen enrolled on a chain this device can't open: "on another chain".
    Elsewhere(ChainId),
    /// Neither.
    Unknown,
}

/// What one password entry did ([`QSync::password_entry`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryReport {
    /// Chains whose invite opened.
    pub opened: Vec<ChainId>,
    /// The decision taken (or left to the caller: `StartFromOld` and `Recut` need the owner).
    pub decision: Option<Decision>,
    /// Invitees removed by the 90-day limit (V9).
    pub expired: Vec<DeviceId>,
    /// Records written.
    pub written: usize,
}

/// What [`QSync::receive_q`] found besides records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QReceived {
    /// Per q-mailbox, the highest segment id that opened (to ack).
    pub tops: Vec<(KeyId, u64)>,
    /// An accepted q `LockAll`: the sender of the newest one. The caller saves, then locks
    /// (deferred while an admin sheet is open, ADR 0008 S3, exactly as for the old chain's).
    pub lock_from: Option<DeviceId>,
    /// Removed members whose `wiped` report was accepted.
    pub wiped: Vec<DeviceId>,
}

/// A q-chain wipe order for this device: a counting `device_wipe` (strict rule: its author is
/// trusted, signed under its one key, within its cutoff).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct QWipeOrder {
    /// HLC of the `device_wipe`.
    pub hlc: Hlc,
    /// The chain it sits in.
    pub chain: ChainId,
    /// `(author, seq)` of the `device_wipe`.
    pub wipe: (DeviceId, u64),
}

/// A removed member's accepted `wiped` report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QWipedReport {
    /// When it reported (its HLC wall time, capped at receipt).
    pub at_ms: u64,
    /// The chain whose wipe it obeyed.
    pub chain: ChainId,
    /// `(author, seq)` of that `device_wipe`.
    pub wipe: (DeviceId, u64),
}

/// What [`QSync::remove_and_wipe`] wrote.
#[derive(Debug, Default)]
pub struct QRemoveWipe {
    /// q-chain records written (a `device_remove` and a `device_wipe` per device).
    pub q_written: usize,
    /// Devices that never joined the chain: also removed and wiped on the old chain (they still
    /// obey it, V4), delivered through the old mailbox as ADR 0008 (V5 keeps that delivery).
    pub left_behind: Vec<DeviceId>,
    /// The old-chain records the engine authored for them (the caller commits the engine).
    pub old_records: Vec<Vec<u8>>,
}

/// Whether and where this device may sponsor a new device (V10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SponsorMode {
    /// No cutover seen: pair onto the old chain exactly as before.
    Old,
    /// Crossed: pair only onto this chain (a q `device_add`, a v2 Welcome).
    Chain(ChainId),
    /// An invite arrived (or a chain was opened) but this device hasn't joined: it refuses to
    /// sponsor, since its joiner would land on the closed chain.
    Refuse,
}

/// What a crossed sponsor hands its joiner (V10): the chain, its keys and the export.
pub struct QSponsored {
    /// The chain the joiner lands on.
    pub chain_id: ChainId,
    /// VKq.
    pub vkq: VaultKey,
    /// ASKq (both halves derive from it).
    pub ask: AdminKeyQ,
    /// The q-chain export: genesis, every verified record, the snapshot.
    pub export: Zeroizing<Vec<u8>>,
    /// The export's id (pinned by the Welcome beside its length and SHA-256).
    pub export_id: [u8; 16],
}

impl core::fmt::Debug for QSponsored {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("QSponsored { [redacted] }")
    }
}

/// A q `LockAll` waiting for upload, with the members it hasn't reached yet.
struct QOutgoing {
    chain: ChainId,
    wire: Vec<u8>,
    hlc: Hlc,
    pending: BTreeSet<DeviceId>,
}

/// An embedded-removal check that explains nothing: a joiner paired onto a q-chain has no old
/// chain (it never reads one).
struct NoOldChain;

impl EmbeddedCheck for NoOldChain {
    fn removal_target(&self, _record: &[u8]) -> Option<DeviceId> {
        None
    }
}

/// One chain's mailbox side.
#[derive(Default)]
struct Side {
    genesis: Vec<u8>,
    snapshot: Option<Vec<u8>>,
    parts: BTreeMap<u64, Vec<u8>>,
    signed: BTreeMap<(DeviceId, u64), Vec<u8>>,
    acks: BTreeMap<DeviceId, VersionVector>,
    /// Per peer and key: the records at that key sent to it (QK8: each key is its own stream).
    sent: BTreeMap<(DeviceId, KeyId), VersionVector>,
    snap_sent: BTreeSet<DeviceId>,
    /// In memory only: the chain's genesis key VKq, from its invite (or the author's own), never
    /// persisted here (the local re-wraps are the caller's, [`OpenedInvite::into_local`]).
    vkq: Option<VaultKey>,
    ask: Option<AdminKeyQ>,
    /// QK1: the chain's keys above epoch 0 this device holds (persisted with the state, which
    /// already holds every record in the clear; VKq itself stays in the caller's wraps).
    ring: BTreeMap<KeyId, VaultKey>,
    /// QK4: the key each item-content record arrived under or was written at (absent = the
    /// genesis key). A record is only ever sent again under the same key.
    tags: BTreeMap<(DeviceId, u64), KeyId>,
    /// Per mailbox (one per held key): the last segment id read.
    after_k: BTreeMap<KeyId, u64>,
    /// Build note 1.6i: records whose signature doesn't verify yet (the signer may still be
    /// unknown), with the key each arrived under. They never take the slot in `signed`, which
    /// only holds verified records.
    waiting: BTreeMap<(DeviceId, u64), Copies>,
    /// Build note 1.6i: the state each peer signed itself, with the fingerprint of the one key it
    /// signed under. Unlike `acks`, nobody else's key can add to it.
    shown: BTreeMap<DeviceId, ([u8; 32], VersionVector)>,
    /// Build note 1.6i: peers that haven't shown a removal or key change they were sent.
    press: BTreeMap<DeviceId, Press>,
    /// Build note 1.6i: when a segment was last sent only to show a writer our state.
    answered: BTreeMap<DeviceId, u64>,
    /// In memory only: writers of removals and key changes that haven't seen our state since.
    owed: BTreeSet<DeviceId>,
    /// In memory only: key ops whose delivery to this device was opened (or failed for good).
    opened_ops: BTreeSet<(DeviceId, u64)>,
}

/// Copies of one record, each with the key it arrived under.
type Copies = Vec<(KeyId, Vec<u8>)>;
/// Record slots `(author, seq)`.
type Slots = Vec<(DeviceId, u64)>;
/// One stream of a plan: key, records, with the snapshot, `again` (a re-send) and `fresh` (it has
/// removals or key changes that weren't sent before).
type Stream = (KeyId, Slots, bool, bool, bool);
/// A segment to seal, the record slots it carries and whether it is a snapshot part.
type Planned = (QSegment, Slots, bool);

/// Objects queued for the old mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OldOut {
    id: u64,
    chain: ChainId,
    to: BTreeSet<DeviceId>,
    objects: Vec<QObject>,
}

enum Flight {
    Old {
        id: u64,
        to: Vec<DeviceId>,
    },
    Q {
        chain: ChainId,
        key: KeyId,
        to: Vec<DeviceId>,
        slots: Vec<(DeviceId, u64)>,
        snapshot: bool,
        again: bool,
        fresh: bool,
        /// The last segment of its stream.
        last: bool,
    },
    /// Only our state, for writers of removals and key changes.
    Answer {
        chain: ChainId,
        to: Vec<DeviceId>,
    },
    Control {
        chain: ChainId,
        hlc: Hlc,
        to: Vec<DeviceId>,
    },
    Wipe {
        chain: ChainId,
        target: DeviceId,
        slots: Vec<(DeviceId, u64)>,
    },
}

/// One device's clean cutover over the mailbox.
pub struct QSync {
    vault_id: VaultId,
    me: DeviceId,
    cut: Cutover,
    clock: Clock,
    sides: BTreeMap<ChainId, Side>,
    seen: BTreeMap<ChainId, Vec<u8>>,
    /// Invites per chain, oldest first (a re-issue after a password change adds one, build note
    /// 3e-4); at most [`MAX_INVITES_PER_CHAIN`], the newest kept.
    invites: BTreeMap<ChainId, Vec<Vec<u8>>>,
    enrolled_on: BTreeMap<DeviceId, BTreeSet<ChainId>>,
    old_out: Vec<OldOut>,
    next_out: u64,
    deleted: bool,
    uploads: BTreeMap<u64, Flight>,
    next_ticket: u64,
    /// Per-sender high-water mark of accepted q `LockAll`s (persisted: replay, ADR 0008 S2).
    lock_hwm: BTreeMap<DeviceId, Hlc>,
    /// Accepted `wiped` reports of removed members (persisted).
    wiped: BTreeMap<DeviceId, QWipedReport>,
    /// Device ops sent to each wipe-pending member, per chain (persisted: no resend loop).
    wipe_sent: BTreeMap<(ChainId, DeviceId), BTreeSet<(DeviceId, u64)>>,
    /// q `LockAll`s to upload. In memory only.
    outbox: Vec<QOutgoing>,
    /// When this device last queued a q `LockAll`. In memory only.
    last_lock_sent_ms: Option<u64>,
    /// When this device was unlocked (a q `LockAll` from well before is stale).
    unlocked_at_ms: u64,
    /// The time of the last round ([`QSync::receive_q`]). In memory only.
    round_ms: u64,
}

impl core::fmt::Debug for QSync {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QSync")
            .field("me", &self.me)
            .field("current", &self.cut.current())
            .field("chains", &self.sides.len())
            .finish_non_exhaustive()
    }
}

/// The CU6 check of an embedded removal against the old engine (its ring and admin key) and an
/// old view (frozen once crossed).
pub struct EngineCheck<'a> {
    /// The old engine.
    pub engine: &'a Engine,
    /// The view whose keys judge the removal's author.
    pub view: &'a OldView,
}

impl EmbeddedCheck for EngineCheck<'_> {
    fn removal_target(&self, record: &[u8]) -> Option<DeviceId> {
        self.engine.embedded_removal_target(record, self.view)
    }
}

fn q_key(c: &ChainId) -> KeyId {
    (0, *c)
}

impl QSync {
    /// A device that has seen nothing of a cutover.
    pub fn new(vault_id: VaultId, me: DeviceId) -> Self {
        Self {
            vault_id,
            me,
            cut: Cutover::new(me),
            clock: Clock::new(),
            sides: BTreeMap::new(),
            seen: BTreeMap::new(),
            invites: BTreeMap::new(),
            enrolled_on: BTreeMap::new(),
            old_out: Vec::new(),
            next_out: 0,
            deleted: false,
            uploads: BTreeMap::new(),
            next_ticket: 0,
            lock_hwm: BTreeMap::new(),
            wiped: BTreeMap::new(),
            wipe_sent: BTreeMap::new(),
            outbox: Vec::new(),
            last_lock_sent_ms: None,
            unlocked_at_ms: 0,
            round_ms: 0,
        }
    }

    /// The chain choice state.
    pub fn cutover(&self) -> &Cutover {
        &self.cut
    }

    /// True if nothing of a cutover was ever seen (an existing vault behaves exactly as before).
    pub fn is_idle(&self) -> bool {
        self.sides.is_empty()
            && self.seen.is_empty()
            && self.invites.is_empty()
            && self.old_out.is_empty()
            && !self.deleted
    }

    /// ADR 0013 3g (O1b): an upgrade is under way and this device hasn't crossed (it holds an
    /// invite or has seen a genesis). Such a device refuses a master-password change: a change
    /// here would leave its invites under a password it no longer has (F3 path a).
    pub fn upgrade_under_way(&self) -> bool {
        !self.cut.crossed() && (!self.invites.is_empty() || !self.seen.is_empty())
    }

    /// Chains whose genesis and an invite to this device arrived, not yet opened.
    pub fn pending_invites(&self) -> Vec<ChainId> {
        self.invites
            .keys()
            .filter(|c| self.seen.contains_key(*c) && !self.sides.contains_key(*c))
            .copied()
            .collect()
    }

    /// Geneses seen on the old mailbox (verified).
    pub fn seen_chains(&self) -> impl Iterator<Item = &ChainId> {
        self.seen.keys()
    }

    /// Gives the keys of an opened chain after a restart (from the caller's local re-wraps).
    pub fn set_chain_keys(&mut self, c: &ChainId, vkq: VaultKey, ask: Option<AdminKeyQ>) {
        if let Some(s) = self.sides.get_mut(c) {
            s.vkq = Some(vkq);
            s.ask = ask;
        }
    }

    /// True if this device holds the keys of chain `c` (it can read and write there).
    pub fn has_keys(&self, c: &ChainId) -> bool {
        self.sides.get(c).is_some_and(|s| s.vkq.is_some())
    }

    // ---- old mailbox ------------------------------------------------------------------------

    /// Picks the cutover's objects out of old-mailbox downloads (the same downloads the old
    /// engine's [`Engine::mailbox_receive`] takes; it skips these segments). Returns, per
    /// mailbox, the highest id among the v3 segments that opened (ack it with the engine's).
    pub fn receive_old(&mut self, engine: &Engine, downloads: &[Download]) -> Vec<(KeyId, u64)> {
        let mut objects: Vec<(ChainId, QObject)> = Vec::new();
        let mut tops = Vec::new();
        for d in downloads {
            let Some(olk) = engine.old_olk(&d.key) else {
                continue;
            };
            let mut top = 0;
            for (id, bytes) in &d.segments {
                let Ok((c, seg)) = open_segment_v3_any(&olk, &self.vault_id, d.key, bytes) else {
                    continue;
                };
                top = top.max(*id);
                for o in &seg.segment.controls {
                    if let Ok(Some(o)) = QObject::decode(o) {
                        objects.push((c, o));
                    }
                }
            }
            if top > 0 {
                tops.push((d.key, top));
            }
        }
        // Geneses first: the other objects are checked against them.
        for (c, o) in &objects {
            if let QObject::Genesis(b) = o
                && !self.seen.contains_key(c)
                && let Ok(g) = QGenesis::open(b)
                && g.chain_id() == *c
                && g.body().vault_id == self.vault_id
            {
                self.enrolled_on
                    .entry(g.body().author)
                    .or_default()
                    .insert(*c);
                self.seen.insert(*c, b.clone());
            }
        }
        for (c, o) in objects {
            match o {
                QObject::Invite(b) => {
                    if let Ok(inv) = QInvite::decode(&b)
                        && inv.chain_id == c
                        && inv.device_id == self.me
                        && inv.vault_id == self.vault_id
                        && !self.sides.contains_key(&c)
                    {
                        let held = self.invites.entry(c).or_default();
                        if !held.contains(&b) {
                            held.push(b);
                            if held.len() > MAX_INVITES_PER_CHAIN {
                                held.remove(0);
                            }
                        }
                    }
                }
                QObject::Enrolment(b) => {
                    if let Some(g) = self.seen.get(&c).and_then(|g| QGenesis::open(g).ok())
                        && let Ok(e) = verify_enrolment(&g, &b)
                    {
                        self.enrolled_on.entry(e.device_id).or_default().insert(c);
                    }
                }
                _ => {}
            }
        }
        tops
    }

    /// Opens the invite to chain `c` with the master password (CU2, V8) and opens the chain.
    /// `dk` is this device's current X-Wing key pair (the DKPK the invite is sealed to). The
    /// stored invite is deleted (B-T3); the caller re-wraps the returned keys with
    /// [`OpenedInvite::into_local`] and keeps those wraps.
    pub fn open_invite(
        &mut self,
        engine: &Engine,
        c: &ChainId,
        password: &str,
        dk: &XWingKeyPair,
        now_ms: u64,
    ) -> Result<OpenedInvite, Error> {
        let g = QGenesis::open(self.seen.get(c).ok_or(Error::Malformed("no genesis"))?)?;
        let held = self.invites.get(c).ok_or(Error::Malformed("no invite"))?;
        // Newest first: a re-issue after a password change is the one the current password opens.
        let mut opened = Err(Error::Malformed("no invite"));
        for b in held.iter().rev() {
            opened = QInvite::decode(b).and_then(|inv| inv.open(&g, dk, &self.me, password));
            if opened.is_ok() {
                break;
            }
        }
        let opened = opened?;
        let live = engine.old_view();
        let view = self.cut.frozen_view().cloned().unwrap_or(live);
        self.cut.open_genesis(
            &g,
            &EngineCheck {
                engine,
                view: &view,
            },
            now_ms,
        )?;
        let side = self.sides.entry(*c).or_default();
        side.genesis = g.encode();
        side.vkq = Some(VaultKey::from_bytes(*opened.vault_key().expose()));
        side.ask = Some(opened.admin_key(&self.vault_id));
        self.invites.remove(c);
        Ok(opened)
    }

    /// One master-password entry (CU2, CU7, CU8, V9): opens every pending invite it can (under
    /// `dk` or, for a re-cut's invite to a crossed device, `signer.qdk`),
    /// removes invitees past the 90-day limit, moves if a better chain is eligible, and relays.
    /// `StartFromOld` and `Recut` are returned for the caller (the owner confirms the device
    /// list first): [`QSync::start`] with [`Cutover::plan_from_old`] or
    /// [`Cutover::plan_recut`]. Returns the opened invites' keys for local re-wrapping.
    pub fn password_entry(
        &mut self,
        engine: &Engine,
        password: &str,
        dk: &XWingKeyPair,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<(EntryReport, Vec<(ChainId, OpenedInvite)>), Error> {
        let mut rep = EntryReport::default();
        let mut keys = Vec::new();
        for c in self.pending_invites() {
            // V1: a device that has crossed is invited under its enrolment's DKPK (the q key
            // pair in `signer`), one that hasn't under its old DKPK (`dk`).
            let o = self
                .open_invite(engine, &c, password, dk, now_ms)
                .or_else(|_| self.open_invite(engine, &c, password, signer.qdk, now_ms));
            if let Ok(o) = o {
                rep.opened.push(c);
                keys.push((c, o));
            }
        }
        self.settle(engine, signer, now_ms, &mut rep)?;
        Ok((rep, keys))
    }

    /// The part of a password entry after the invites: V9 removals, the CU7 decision (a move is
    /// made here; [`Decision::Confirm`] waits for the owner), relays and key upkeep. Needs no
    /// password: it also runs after the owner's F6 answer ([`QSync::answer_unknown_invitees`]).
    pub fn settle(
        &mut self,
        engine: &Engine,
        signer: &QSigner<'_>,
        now_ms: u64,
        rep: &mut EntryReport,
    ) -> Result<(), Error> {
        let old = engine.old_view();
        let expired = self.remove_expired(signer, now_ms)?;
        rep.written += expired.len();
        rep.expired.extend(expired);
        let d = self.cut.choose(&old);
        rep.decision = Some(d);
        if let Decision::Move(c) = d
            && self.has_keys(&c)
        {
            let bodies = self.cut.enrol(&old, &c, signer.qkeys, false);
            rep.written += self.write_bodies(&c, &bodies, signer, now_ms)?;
            self.notify_enrolment(&old, &c);
        }
        rep.written += self.relay(&old, signer, now_ms)?;
        rep.written += self.maintain_all_keys(signer, now_ms)?;
        Ok(())
    }

    /// ADR 0013 F6: the chain whose unknown invitees wait for the owner, with them (the
    /// "Unknown device in this upgrade" question), if any.
    pub fn unknown_invitees_question(&self, engine: &Engine) -> Option<(ChainId, Vec<DeviceId>)> {
        let old = engine.old_view();
        match self.cut.choose(&old) {
            Decision::Confirm(c) => {
                Some((c, self.cut.unknown_invitees(&old, &c).into_iter().collect()))
            }
            _ => None,
        }
    }

    /// ADR 0013 F6: the owner's answer on chain `c` (it must be the chain
    /// [`QSync::unknown_invitees_question`] asks about): `accept` continues, `false` is "Don't
    /// join". The answer is kept; then the device settles as after a password entry.
    pub fn answer_unknown_invitees(
        &mut self,
        engine: &Engine,
        c: &ChainId,
        accept: bool,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<EntryReport, Error> {
        if self.unknown_invitees_question(engine).map(|(q, _)| q) != Some(*c) {
            return Err(Error::Malformed("no question on this chain"));
        }
        let old = engine.old_view();
        self.cut.answer(&old, c, accept)?;
        let mut rep = EntryReport::default();
        self.settle(engine, signer, now_ms, &mut rep)?;
        Ok(rep)
    }

    /// ADR 0013 F6b: "Remove this device" is offered on the question about chain `c`
    /// ([`Cutover::removal_offered`]); before crossing also only while this device holds `c`'s
    /// keys, since it joins `c` first and removes the device there.
    pub fn unknown_removal_offered(&self, engine: &Engine, c: &ChainId) -> bool {
        let old = engine.old_view();
        self.cut.removal_offered(&old, c) && (self.cut.crossed() || self.has_keys(c))
    }

    /// CU8/V7: writes every relay into every chain it holds the keys of.
    pub fn relay(
        &mut self,
        old: &OldView,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<usize, Error> {
        let mut n = 0;
        for (c, bodies) in self.cut.relays(old, signer.qkeys) {
            if self.has_keys(&c) {
                n += self.write_bodies(&c, &bodies, signer, now_ms)?;
            }
        }
        Ok(n)
    }

    /// Starts a chain (CU1, or a re-cut, CU7): makes ASKq, VKq and the genesis from `plan`,
    /// seals an invite to every invitee under `password` with the `invite` Argon2 parameters,
    /// opens the chain, enrols as its author and queues the genesis and invites for the old
    /// mailbox. The plan's invitees must exclude this device. Returns the chain id and its keys
    /// (the caller keeps local re-wraps of them).
    pub fn start(
        &mut self,
        engine: &Engine,
        plan: GenesisPlan,
        password: &str,
        invite: KdfParams,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<(ChainId, VaultKey, AdminKeyQ), Error> {
        let old = engine.old_view();
        let ask = AdminKeyQ::generate(&self.vault_id)?;
        let vkq = VaultKey::generate()?;
        let mut invitees: Vec<Invitee> = plan
            .invitees
            .iter()
            .filter(|(d, _)| **d != self.me)
            .map(|(d, k)| Invitee {
                device_id: *d,
                dpk: k.dpk,
                dkpk: k.dkpk.clone(),
            })
            .collect();
        invitees.push(Invitee {
            device_id: self.me,
            dpk: signer.keys.dpk(),
            dkpk: signer.keys.dkpk().as_bytes().to_vec(),
        });
        invitees.sort_by_key(|i| i.device_id);
        let body = GenesisBody {
            vault_id: self.vault_id,
            hlc: self.clock.tick(now_ms),
            author: self.me,
            apk_q: ask.public(),
            author_keys: signer.qkeys.clone(),
            invitees,
            snapshot: plan.snapshot.reference(),
            removals: plan.embedded.clone(),
        };
        let g = QGenesis::sign(body, &ask, signer.keys, signer.pq)?;
        let c = g.chain_id();
        let mut sealed = Vec::new();
        for x in plan.invitees.keys().filter(|x| **x != self.me) {
            sealed.push((*x, QInvite::seal(&g, x, password, invite, &ask, &vkq)?));
        }
        let view = self
            .cut
            .frozen_view()
            .cloned()
            .unwrap_or_else(|| old.clone());
        self.cut.open_genesis(
            &g,
            &EngineCheck {
                engine,
                view: &view,
            },
            now_ms,
        )?;
        self.cut.put_snapshot(&c, plan.snapshot.clone());
        let side = self.sides.entry(c).or_default();
        side.genesis = g.encode();
        side.snapshot = Some(plan.snapshot.encode());
        side.vkq = Some(VaultKey::from_bytes(*vkq.expose()));
        side.ask = Some(AdminKeyQ::from_bytes(ask.expose(), &self.vault_id));
        self.seen.insert(c, g.encode());
        self.enrolled_on.entry(self.me).or_default().insert(c);
        // Every old peer and invitee gets the genesis (so even a device left out sees where this
        // device went, B-T12); each invitee also gets its invite.
        let mut peers: BTreeSet<DeviceId> = self
            .cut
            .frozen_view()
            .map_or(&old.active, |f| &f.active)
            .clone();
        peers.extend(plan.invitees.keys().copied());
        peers.remove(&self.me);
        // The genesis once for all peers (it can be large: up to 1 024 embedded removals), then
        // each invite to its invitee alone.
        if !peers.is_empty() {
            self.queue_old(c, peers, vec![QObject::Genesis(g.encode())]);
        }
        for (x, i) in sealed {
            self.queue_old(c, [x].into(), vec![QObject::Invite(i.encode())]);
        }
        let bodies = self.cut.enrol(&old, &c, signer.qkeys, true);
        self.write_bodies(&c, &bodies, signer, now_ms)?;
        Ok((c, vkq, ask))
    }

    /// A fresh snapshot nonce.
    pub fn nonce() -> Result<[u8; 32], Error> {
        Ok(random_bytes::<32>()?)
    }

    fn queue_old(&mut self, chain: ChainId, to: BTreeSet<DeviceId>, objects: Vec<QObject>) {
        self.next_out += 1;
        self.old_out.push(OldOut {
            id: self.next_out,
            chain,
            to,
            objects,
        });
    }

    /// Publishes this device's enrolment on chain `c` on the old mailbox, with the genesis, to
    /// every old peer (B-T12: devices that can't open `c` still see where it went).
    fn notify_enrolment(&mut self, old: &OldView, c: &ChainId) {
        let Some(side) = self.sides.get(c) else {
            return;
        };
        let enrol = side
            .signed
            .iter()
            .filter(|((d, _), _)| *d == self.me)
            .find(|(_, b)| {
                crate::qchain::split_qop(b).is_ok_and(|(op, _, _)| op.kind == qkind::Q_ENROL)
            })
            .map(|(_, b)| b.clone());
        let Some(enrol) = enrol else { return };
        let genesis = side.genesis.clone();
        let mut peers: BTreeSet<DeviceId> = self
            .cut
            .frozen_view()
            .map_or(&old.active, |f| &f.active)
            .clone();
        for ch in self.cut.opened() {
            if let Some(q) = self.cut.chain(ch) {
                peers.extend(q.info.invitees.keys().copied());
            }
        }
        peers.remove(&self.me);
        self.enrolled_on.entry(self.me).or_default().insert(*c);
        if !peers.is_empty() {
            self.queue_old(
                *c,
                peers,
                vec![QObject::Genesis(genesis), QObject::Enrolment(enrol)],
            );
        }
    }

    // ---- writing --------------------------------------------------------------------------

    /// Signs `bodies` as this device's next records on chain `c` and adds them. Needs the
    /// chain's ASKq for admin kinds. Item content goes under the chain key [`Self::content_key`]
    /// picks (rotating first if needed, QK5); everything else under the genesis key.
    ///
    /// A `kit_set` without FPK (`QBody::Kit { fpk: None, .. }`) is refused unless the test-only
    /// feature `pre-phase4-kit` is on (ADR 0013 Phase 4b, review S5): no product build authors a
    /// pre-Phase-4 Kit. (A mover still carries its own earlier `kit_set` across, CU5/V6.)
    pub fn write(
        &mut self,
        c: &ChainId,
        bodies: &[QBody],
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<usize, Error> {
        if !cfg!(feature = "pre-phase4-kit")
            && bodies
                .iter()
                .any(|b| matches!(b, QBody::Kit { fpk: None, .. }))
        {
            return Err(Error::Malformed("kit without fpk"));
        }
        self.write_bodies(c, bodies, signer, now_ms)
    }

    /// [`Self::write`] without the authoring checks: the cutover's own writes (carries).
    fn write_bodies(
        &mut self,
        c: &ChainId,
        bodies: &[QBody],
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<usize, Error> {
        let mut n = 0;
        for b in bodies {
            let key = if b.is_content() {
                self.content_key(c, signer, now_ms)?
            } else {
                q_key(c)
            };
            self.write_at(c, b, key, signer, now_ms)?;
            n += 1;
        }
        Ok(n)
    }

    /// Writes an ADR 0010 `history_purge` on chain `c` (build note 3e-4): an `All` or `Items`
    /// floor becomes the record's own HLC, as the old engine's; a `Field` floor must name a write
    /// no later than the HLC this record gets. Needs the chain's ASKq.
    pub fn history_purge(
        &mut self,
        c: &ChainId,
        scope: PurgeScope,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<(), Error> {
        if let PurgeScope::Field { floor, .. } = &scope {
            let next = Hlc(self.clock.last().0.saturating_add(1)).max(Hlc::from_ms(now_ms));
            if *floor > (next, self.me) {
                return Err(Error::Malformed("purge write ahead of this clock"));
            }
        }
        self.write_with(
            c,
            &QBody::HistoryPurge { scope },
            q_key(c),
            true,
            signer,
            now_ms,
        )?;
        Ok(())
    }

    /// Signs one body at key `key` (its epoch goes in the op) and adds it.
    fn write_at(
        &mut self,
        c: &ChainId,
        b: &QBody,
        key: KeyId,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<u64, Error> {
        self.write_with(c, b, key, false, signer, now_ms)
    }

    /// [`Self::write_at`]; `own_floor` sets an `All`/`Items` purge floor to the record's HLC (a
    /// new purge; a relayed one keeps its floor).
    fn write_with(
        &mut self,
        c: &ChainId,
        b: &QBody,
        key: KeyId,
        own_floor: bool,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<u64, Error> {
        let slot = QSlot {
            chain_id: *c,
            epoch: key.0,
            device_id: self.me,
            seq: self.cut.next_seq(c),
            hlc: self.clock.tick(now_ms),
        };
        let side = self
            .sides
            .get(c)
            .ok_or(Error::Malformed("chain not opened"))?;
        // ADR 0010 C review fix 3: an `All`/`Items` purge floor is the record's own HLC.
        let patched;
        let b = match b {
            QBody::HistoryPurge {
                scope: PurgeScope::All { .. },
            } if own_floor => {
                patched = QBody::HistoryPurge {
                    scope: PurgeScope::All { floor: slot.hlc },
                };
                &patched
            }
            QBody::HistoryPurge {
                scope: PurgeScope::Items { ids, .. },
            } if own_floor => {
                patched = QBody::HistoryPurge {
                    scope: PurgeScope::Items {
                        floor: slot.hlc,
                        ids: ids.clone(),
                    },
                };
                &patched
            }
            other => other,
        };
        let signed = b.sign(&slot, side.ask.as_ref(), signer.keys, signer.pq)?;
        let added = self.cut.ingest_verified(c, &signed)?;
        self.take_slots(c, &added);
        if !self
            .cut
            .chain(c)
            .is_some_and(|q| q.records().contains_key(&(self.me, slot.seq)))
        {
            return Err(Error::Malformed("own record did not verify"));
        }
        if let Some(s) = self.sides.get_mut(c) {
            s.signed.insert((self.me, slot.seq), signed);
            if key != q_key(c) {
                s.tags.insert((self.me, slot.seq), key);
            }
        }
        Ok(slot.seq)
    }

    // ---- keys (QK1-QK8) -----------------------------------------------------------------------

    /// QK5: the key item content is written with on chain `c`: the best held, valid key no device
    /// removed in this view may hold. If there is none and this device is active there, it
    /// rotates first (QK6); a device that isn't active (it can't rotate, and what it writes
    /// doesn't count) uses its best held valid key.
    pub fn content_key(
        &mut self,
        c: &ChainId,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<KeyId, Error> {
        self.absorb_keys(c, signer.qdk);
        let ch = self
            .cut
            .chain(c)
            .ok_or(Error::Malformed("chain not opened"))?;
        let (reg, view) = (ch.reg(), ch.keys());
        if let Some(k) = view.write_key(&reg, &self.me, |k| self.holds_key(c, k)) {
            return Ok(k);
        }
        if reg.active.contains(&self.me) && self.holds_key(c, &q_key(c)) {
            return self.rotate(c, signer, now_ms);
        }
        Ok(view
            .fallback_key(|k| self.holds_key(c, k))
            .unwrap_or_else(|| q_key(c)))
    }

    /// The key item content would be written with on chain `c` now, without rotating (`None`:
    /// the next write rotates first).
    pub fn write_key(&self, c: &ChainId) -> Option<KeyId> {
        let ch = self.cut.chain(c)?;
        ch.keys()
            .write_key(&ch.reg(), &self.me, |k| self.holds_key(c, k))
    }

    /// The X-Wing key `d` holds on chain `c` (from its one signing key's enrolment or add, or the
    /// genesis for the author): where its key deliveries are sealed to.
    fn q_dkpk(&self, c: &ChainId, d: &DeviceId) -> Option<XWingPublicKey> {
        let ch = self.cut.chain(c)?;
        let reg = ch.reg();
        let fp = reg.keyed.get(d)?;
        if *d == ch.info.author && *fp == ch.info.author_key {
            return XWingPublicKey::from_bytes(&ch.info.author_dkpk).ok();
        }
        ch.records().values().find_map(|r| match &r.body {
            QBody::Enrol { keys } if r.author == *d && keys.fingerprint() == *fp => {
                XWingPublicKey::from_bytes(keys.dkpk()).ok()
            }
            QBody::Add {
                device_id, keys, ..
            } if device_id == d && keys.fingerprint() == *fp => {
                XWingPublicKey::from_bytes(keys.dkpk()).ok()
            }
            _ => None,
        })
    }

    /// QK6: a new key at one above the highest valid epoch, delivered to every other device active
    /// here, listing every device removed here as excluded. Returns its id.
    fn rotate(&mut self, c: &ChainId, signer: &QSigner<'_>, now_ms: u64) -> Result<KeyId, Error> {
        let ch = self
            .cut
            .chain(c)
            .ok_or(Error::Malformed("chain not opened"))?;
        let (reg, view) = (ch.reg(), ch.keys());
        let epoch = view.next_epoch();
        let (to, excluded) = view.rotation_parties(&reg, &self.me);
        let vk = VaultKey::generate()?;
        let commit = q_vk_commit(&vk, &self.vault_id, c, epoch);
        let seq = self.cut.next_seq(c);
        let mut deliveries = Vec::new();
        for d in to.iter().take(crate::qbody::MAX_ROTATE_DELIVERIES) {
            let Some(pk) = self.q_dkpk(c, d) else {
                continue;
            };
            let ctx = aad::q_vk_delivery(c, d, &self.me, seq);
            deliveries.push((*d, seal_vk_delivery(&pk, &[(epoch, &vk)], &ctx)?));
        }
        let body = QBody::Rotate {
            epoch,
            commit,
            excluded: excluded
                .into_iter()
                .take(crate::qbody::MAX_ROTATE_DELIVERIES)
                .collect(),
            deliveries,
        };
        let id = (epoch, commit);
        if let Some(s) = self.sides.get_mut(c) {
            s.ring.insert(id, vk);
        }
        self.write_at(c, &body, q_key(c), signer, now_ms)?;
        Ok(id)
    }

    /// QK2: opens every delivery to this device in a verified key op of chain `c` whose keys are
    /// all named by a rotation there, checking each key against its commit. A delivery whose keys
    /// aren't all named yet is retried later; one that doesn't open or doesn't match is ignored.
    fn absorb_keys(&mut self, c: &ChainId, qdk: &XWingKeyPair) -> usize {
        let Some(ch) = self.cut.chain(c) else {
            return 0;
        };
        let Some(side) = self.sides.get(c) else {
            return 0;
        };
        if side.vkq.is_none() {
            return 0;
        }
        let view = ch.keys();
        let mut todo: Vec<KeyOpDelivery> = Vec::new();
        for (slot, r) in ch.records() {
            if side.opened_ops.contains(slot) {
                continue;
            }
            let (expected, delivery) = match &r.body {
                QBody::Rotate {
                    epoch,
                    commit,
                    deliveries,
                    ..
                } => match deliveries.iter().find(|(d, _)| *d == self.me) {
                    Some((_, b)) => (vec![(*epoch, *commit)], b.clone()),
                    None => continue,
                },
                QBody::Grant {
                    device_id,
                    keys,
                    delivery,
                } if *device_id == self.me => (keys.clone(), delivery.clone()),
                _ => continue,
            };
            todo.push((*slot, expected, delivery));
        }
        let mut added = 0;
        for (slot, expected, delivery) in todo {
            let side = self.sides.get_mut(c).expect("checked");
            if expected.iter().all(|k| side.ring.contains_key(k)) {
                side.opened_ops.insert(slot);
                continue;
            }
            if !expected.iter().all(|k| view.cands.contains_key(k)) {
                continue;
            }
            let ctx = aad::q_vk_delivery(c, &self.me, &slot.0, slot.1);
            side.opened_ops.insert(slot);
            let Ok(entries) = open_vk_delivery(qdk, &delivery, &ctx) else {
                continue;
            };
            if entries.len() != expected.len() {
                continue;
            }
            let ok = entries
                .iter()
                .zip(&expected)
                .all(|((e, vk), k)| *e == k.0 && q_vk_commit(vk, &self.vault_id, c, *e) == k.1);
            if !ok {
                continue;
            }
            for ((_, vk), k) in entries.into_iter().zip(expected) {
                if side.ring.len() < crate::ring::MAX_RING && side.ring.insert(k, vk).is_none() {
                    added += 1;
                }
            }
        }
        added
    }

    /// QK6/QK7 key maintenance on chain `c`: opens deliveries; if active there and no held key
    /// is clean, rotates; then grants every held key (QK7 gate) to every other active device
    /// that doesn't hold it, one grant each. Returns the records written.
    pub fn maintain_keys(
        &mut self,
        c: &ChainId,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<usize, Error> {
        if !self.holds_key(c, &q_key(c)) {
            return Ok(0);
        }
        self.absorb_keys(c, signer.qdk);
        let Some(ch) = self.cut.chain(c) else {
            return Ok(0);
        };
        if !ch.reg().active.contains(&self.me) {
            return Ok(0);
        }
        let mut n = 0;
        if self.write_key(c).is_none() {
            self.rotate(c, signer, now_ms)?;
            n += 1;
        }
        let ch = self.cut.chain(c).expect("opened");
        let (reg, view) = (ch.reg(), ch.keys());
        let grants = view.grants(&reg, &self.me, |k| self.holds_key(c, k));
        for (d, keys) in grants {
            let Some(pk) = self.q_dkpk(c, &d) else {
                continue;
            };
            let keys: Vec<KeyId> = keys
                .into_iter()
                .take(crate::qbody::MAX_GRANT_KEYS)
                .collect();
            let seq = self.cut.next_seq(c);
            let ctx = aad::q_vk_delivery(c, &d, &self.me, seq);
            let side = &self.sides[c];
            let entries: Vec<(u32, &VaultKey)> =
                keys.iter().map(|k| (k.0, &side.ring[k])).collect();
            let delivery = seal_vk_delivery(&pk, &entries, &ctx)?;
            let body = QBody::Grant {
                device_id: d,
                keys,
                delivery,
            };
            self.write_at(c, &body, q_key(c), signer, now_ms)?;
            n += 1;
        }
        Ok(n)
    }

    /// [`Self::maintain_keys`] on every chain whose genesis key this device holds.
    pub fn maintain_all_keys(&mut self, signer: &QSigner<'_>, now_ms: u64) -> Result<usize, Error> {
        let chains: Vec<ChainId> = self.sides.keys().copied().collect();
        let mut n = 0;
        for c in chains {
            n += self.maintain_keys(&c, signer, now_ms)?;
        }
        Ok(n)
    }

    // ---- V9, V5 ---------------------------------------------------------------------------

    fn enrolled_anywhere(&self, x: &DeviceId) -> Option<Hlc> {
        let mut best: Option<Hlc> = None;
        for c in self.cut.opened() {
            let Some(ch) = self.cut.chain(c) else {
                continue;
            };
            let t = if ch.info.author == *x {
                Some(ch.info.hlc)
            } else {
                ch.records()
                    .values()
                    .filter(|r| r.author == *x && matches!(r.body, QBody::Enrol { .. }))
                    .map(|r| r.hlc)
                    .min()
            };
            if let Some(t) = t {
                best = Some(best.map_or(t, |b| b.min(t)));
            }
        }
        best
    }

    fn removed_at(&self, x: &DeviceId) -> Option<Hlc> {
        let mut best: Option<Hlc> = None;
        for c in self.cut.opened() {
            let Some(ch) = self.cut.chain(c) else {
                continue;
            };
            let reg = ch.reg();
            for r in ch.records().values() {
                if let QBody::Remove { target, .. } = &r.body
                    && target == x
                    && reg.claims(r)
                {
                    best = Some(best.map_or(r.hlc, |b| b.min(r.hlc)));
                }
            }
        }
        best
    }

    /// V9: invitees of the current chain that never enrolled on any chain this device opened,
    /// aren't removed, and whose 90 days since the genesis are over.
    pub fn expired_invitees(&self, now_ms: u64) -> BTreeSet<DeviceId> {
        let Some(c) = self.cut.current() else {
            return BTreeSet::new();
        };
        let Some(ch) = self.cut.chain(&c) else {
            return BTreeSet::new();
        };
        if now_ms < ch.info.hlc.ms().saturating_add(JOIN_WINDOW_MS) {
            return BTreeSet::new();
        }
        let gone = self.cut.removed_anywhere();
        ch.info
            .invitees
            .keys()
            .filter(|x| **x != self.me && !gone.contains(*x))
            .filter(|x| self.enrolled_anywhere(x).is_none())
            .copied()
            .collect()
    }

    /// V9: removes every [`QSync::expired_invitees`] device on the current chain (cutoff 0,
    /// native). A device that sees its own removal writes nothing.
    pub fn remove_expired(
        &mut self,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<Vec<DeviceId>, Error> {
        let Some(c) = self.cut.current() else {
            return Ok(Vec::new());
        };
        if self.cut.removed_anywhere().contains(&self.me) || !self.has_keys(&c) {
            return Ok(Vec::new());
        }
        let x: Vec<DeviceId> = self.expired_invitees(now_ms).into_iter().collect();
        let bodies: Vec<QBody> = x
            .iter()
            .map(|t| QBody::Remove {
                target: *t,
                cutoff: 0,
                origin: RemoveOrigin::Chain(c),
                lost: false,
            })
            .collect();
        self.write_bodies(&c, &bodies, signer, now_ms)?;
        Ok(x)
    }

    /// When every invitee of the current chain settled, by new-chain records only (V5): the
    /// latest of each invitee's first enrolment on a chain it opened (the author: the genesis),
    /// its first counting removal, or for one still pending, the end of its 90 days once past.
    /// `None` while any invitee is unsettled or before crossing.
    pub fn settled_at(&self, now_ms: u64) -> Option<u64> {
        let c = self.cut.current()?;
        let ch = self.cut.chain(&c)?;
        let window = ch.info.hlc.ms().saturating_add(JOIN_WINDOW_MS);
        let mut last = ch.info.hlc.ms();
        for x in ch.info.invitees.keys() {
            let t = match (self.enrolled_anywhere(x), self.removed_at(x)) {
                (Some(a), Some(b)) => a.min(b).ms(),
                (Some(a), None) | (None, Some(a)) => a.ms(),
                (None, None) if now_ms >= window => window,
                (None, None) => return None,
            };
            last = last.max(t);
        }
        Some(last)
    }

    /// V5: the old mailbox is retired once every invitee settled. Only wipe-pending deliveries
    /// still go there.
    pub fn old_mailbox_retired(&self, now_ms: u64) -> bool {
        self.settled_at(now_ms).is_some()
    }

    /// Owner answer 5: the archive is deleted [`ARCHIVE_KEEP_MS`] after every invitee settled.
    pub fn archive_delete_at(&self, now_ms: u64) -> Option<u64> {
        self.settled_at(now_ms)
            .map(|t| t.saturating_add(ARCHIVE_KEEP_MS))
    }

    /// The old chain's state for the engine: read-only once crossed, retired and deleted per
    /// new-chain records.
    pub fn archive(&self, now_ms: u64) -> Archive {
        let crossed = self.cut.crossed();
        Archive {
            read_only: crossed || self.deleted,
            retired: crossed && self.old_mailbox_retired(now_ms),
            deleted: self.deleted
                || (crossed && self.archive_delete_at(now_ms).is_some_and(|t| now_ms >= t)),
        }
    }

    /// Applies [`QSync::archive`] to the old engine (call on every load and after every round).
    /// Deletes the archive's content when it is due. Returns true if it deleted it now.
    pub fn apply_archive(&mut self, engine: &mut Engine, now_ms: u64) -> bool {
        let a = self.archive(now_ms);
        let fresh = a.deleted && !engine.archive().deleted;
        if fresh {
            engine.delete_archive();
            self.deleted = true;
        }
        engine.set_archive(a);
        fresh
    }

    /// B-T12: where device `x` is.
    pub fn device_chain(&self, x: &DeviceId) -> DeviceChain {
        if let Some(c) = self.cut.current()
            && (self.cut.reg(&c).claimed.contains_key(x)
                || self.cut.chain(&c).is_some_and(|ch| ch.info.author == *x))
        {
            return DeviceChain::Here;
        }
        let opened: BTreeSet<ChainId> = self.cut.opened().copied().collect();
        self.enrolled_on
            .get(x)
            .and_then(|cs| cs.iter().find(|c| !opened.contains(*c)))
            .map_or(DeviceChain::Unknown, |c| DeviceChain::Elsewhere(*c))
    }

    // ---- LockAll, wipes and wipe reports on a q-chain (step 3d) ----------------------------

    /// Sets the time this device was unlocked (a q `LockAll` from well before is stale).
    pub fn set_unlocked_at(&mut self, now_ms: u64) {
        self.unlocked_at_ms = now_ms;
    }

    /// Queues a q `LockAll` for every other active member of the chain this device sits on
    /// (ADR 0008 §2); the next [`QSync::plan`] uploads it. No password. One per 30 s. Returns
    /// how many members it goes to. Needs a crossed device that is active on its chain.
    pub fn lock_all(&mut self, signer: &QSigner<'_>, now_ms: u64) -> Result<usize, Error> {
        let c = self.cut.current().ok_or(Error::NotActive)?;
        let reg = self.cut.reg(&c);
        if !reg.active.contains(&self.me) || !self.has_keys(&c) {
            return Err(Error::NotActive);
        }
        if let Some(last) = self.last_lock_sent_ms {
            let next = last.saturating_add(LOCK_ALL_INTERVAL_MS);
            if now_ms < next {
                return Err(Error::RateLimited {
                    retry_after_ms: next - now_ms,
                });
            }
        }
        let hlc = self.clock.tick(now_ms);
        let msg = QControl::LockAll {
            vault_id: self.vault_id,
            chain_id: c,
            sender: self.me,
            hlc,
            nonce: random_bytes::<16>()?,
        };
        let wire = msg.sign(signer.keys, signer.pq)?;
        let peers: BTreeSet<DeviceId> = reg
            .active
            .iter()
            .filter(|d| **d != self.me)
            .copied()
            .collect();
        let n = peers.len();
        if n > 0 {
            self.outbox.push(QOutgoing {
                chain: c,
                wire,
                hlc,
                pending: peers,
            });
        }
        self.last_lock_sent_ms = Some(now_ms);
        Ok(n)
    }

    /// Every counting `device_wipe` on chain `c`, by target.
    fn wipe_orders_on(&self, c: &ChainId) -> Vec<(DeviceId, QWipeOrder)> {
        let Some(ch) = self.cut.chain(c) else {
            return Vec::new();
        };
        let reg = ch.reg();
        ch.records()
            .values()
            .filter_map(|r| match r.body {
                QBody::Wipe { target } if reg.content_ok(r) => Some((
                    target,
                    QWipeOrder {
                        hlc: r.hlc,
                        chain: *c,
                        wipe: (r.author, r.seq),
                    },
                )),
                _ => None,
            })
            .collect()
    }

    /// The q-chain wipe order for this device, if one counts in any chain it opened. A removed
    /// member is still sent the chain's device ops (never content) until it reports `wiped`, so
    /// it finds the order at its next unlock with network ([`Cutover::wiped_on_q`]).
    pub fn wipe_order(&self) -> Option<QWipeOrder> {
        self.cut
            .opened()
            .flat_map(|c| self.wipe_orders_on(c))
            .filter(|(t, _)| *t == self.me)
            .map(|(_, o)| o)
            .min()
    }

    /// Where the q-chain wipe of `id` stands in this device's view (its current chain).
    pub fn wipe_status(&self, id: &DeviceId) -> WipeStatus {
        if let Some(w) = self.wiped.get(id) {
            return WipeStatus::Reported { at_ms: w.at_ms };
        }
        let Some(c) = self.cut.current() else {
            return WipeStatus::None;
        };
        self.wipe_orders_on(&c)
            .iter()
            .filter(|(t, _)| t == id)
            .map(|(_, o)| o.hlc.ms())
            .min()
            .map_or(WipeStatus::None, |since_ms| WipeStatus::Pending {
                since_ms,
            })
    }

    /// The signed `wiped` report for `order` (ADR 0008 §3 step 4), as uploads to the chain's
    /// mailbox addressed to every member still active in this device's view. Build it before
    /// the device keys are deleted; the uploads are self-contained.
    pub fn wiped_uploads(
        &mut self,
        order: &QWipeOrder,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<Vec<PlannedUpload>, Error> {
        let c = order.chain;
        let vkq = self
            .sides
            .get(&c)
            .and_then(|s| s.vkq.as_ref())
            .ok_or(Error::Malformed("chain keys"))?;
        let (olk, mbid, mbt) = q_mailbox_keys(vkq, &self.vault_id, &c, 0);
        let msg = QControl::Wiped {
            vault_id: self.vault_id,
            chain_id: c,
            device_id: self.me,
            hlc: self.clock.tick(now_ms),
            wipe: order.wipe,
        };
        let wire = msg.sign(signer.keys, signer.pq)?;
        let readers: Vec<DeviceId> = self
            .cut
            .reg(&c)
            .active
            .iter()
            .filter(|d| **d != self.me)
            .copied()
            .collect();
        let mut out = Vec::new();
        for group in readers.chunks(MAX_READERS) {
            let seg = QSegment {
                writer: self.me,
                vv: VersionVector::new(),
                records: Vec::new(),
                controls: vec![QObject::Control(wire.clone()).encode()],
            };
            out.push(PlannedUpload {
                ticket: 0,
                key: q_key(&c),
                mbid: mbid.0,
                token: Zeroizing::new(*keylet_crypto::AeadKey::as_bytes(&mbt)),
                writer: mailbox_reader_id(&mbt, &self.me),
                readers: group.iter().map(|d| mailbox_reader_id(&mbt, d)).collect(),
                segment: seal_segment_v3(
                    &olk,
                    &self.vault_id,
                    &c,
                    q_key(&c),
                    &seg,
                    signer.keys,
                    signer.pq,
                )?,
            });
        }
        Ok(out)
    }

    /// Removes each of `ids` from the chain this device sits on and orders it to wipe (ADR 0008
    /// §3 on a q-chain): per device a q `device_remove` (cutoff: what this device holds of it)
    /// and a q `device_wipe`, both under ASKq. A device that joined the chain gets them on the
    /// chain's mailbox ([`QSync::plan`] keeps sending it the device ops until it reports
    /// `wiped`). A device that never joined can't read the chain: it is also removed and wiped
    /// on the old chain (`old_admin`, the old ASK, is needed then), which it still obeys until it
    /// crosses (V4) and which reaches it through the old mailbox even once retired (V5). Every id
    /// must be known (on the chain or in the frozen old view), not this device, not yet removed
    /// here, without duplicates; otherwise nothing is written.
    pub fn remove_and_wipe(
        &mut self,
        engine: &mut Engine,
        ids: &[DeviceId],
        old_admin: Option<&AdminKey>,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<QRemoveWipe, Error> {
        let c = self.cut.current().ok_or(Error::NotActive)?;
        let reg = self.cut.reg(&c);
        if !reg.active.contains(&self.me) {
            return Err(Error::NotActive);
        }
        if self.sides.get(&c).and_then(|s| s.ask.as_ref()).is_none() {
            return Err(Error::NoAdminKey);
        }
        if ids.is_empty() || ids.len() > MAX_READERS {
            return Err(Error::Malformed("wipe list"));
        }
        let frozen = self.cut.frozen_view().cloned().unwrap_or_default();
        let mut seen = BTreeSet::new();
        let mut left = Vec::new();
        for id in ids {
            if *id == self.me {
                return Err(Error::SelfRemoval);
            }
            if !seen.insert(*id) {
                return Err(Error::Malformed("duplicate device"));
            }
            let known = reg.known.contains(id) || frozen.keys.contains_key(id);
            if !known || reg.cut.contains_key(id) {
                return Err(Error::UnknownDevice);
            }
            if !reg.claimed.contains_key(id) {
                left.push(*id);
            }
        }
        // Old-chain removal of the devices left behind: only those the old registry still
        // counts (a device already removed there needs nothing more).
        let old_ids: Vec<DeviceId> = left
            .iter()
            .filter(|d| engine.registry().is_known(d) && engine.registry().cut(d).is_none())
            .copied()
            .collect();
        if !old_ids.is_empty() && old_admin.is_none() {
            return Err(Error::NoAdminKey);
        }
        let mut out = QRemoveWipe {
            left_behind: left,
            ..QRemoveWipe::default()
        };
        if let (false, Some(a)) = (old_ids.is_empty(), old_admin) {
            out.old_records = engine.remove_and_wipe(&old_ids, a, now_ms)?;
        }
        let mut bodies = Vec::with_capacity(ids.len() * 2);
        for id in ids {
            bodies.push(QBody::Remove {
                target: *id,
                cutoff: self.cut.vv(&c, id),
                origin: RemoveOrigin::Chain(c),
                lost: false,
            });
            bodies.push(QBody::Wipe { target: *id });
        }
        out.q_written = self.write_bodies(&c, &bodies, signer, now_ms)?;
        // QK6: the rotation goes with the removal, in the same action (as the old chain's).
        out.q_written += self.maintain_keys(&c, signer, now_ms)?;
        Ok(out)
    }

    // ---- Recovery Kit (V6) ------------------------------------------------------------------

    /// The Recovery Kit that counts on the chain this device sits on: `(setter, RPK)`. Only a
    /// `kit_set` whose setter is not removed (any cutoff) counts, so a removed setter's Kit gets
    /// no new seals; a re-cut or "Reset vault keys" starts without one.
    pub fn kit(&self) -> Option<(DeviceId, Vec<u8>)> {
        self.cut.kit()
    }

    /// True once crossed while no Kit counts on its chain: the app asks for a new one (owner
    /// answer 6; N6 until it is made).
    pub fn needs_kit(&self) -> bool {
        self.cut.crossed() && self.kit().is_none()
    }

    /// The `FPK` of the counting Kit (ADR 0013 Phase 4): members seal to `(RPK, FPK)` with
    /// suite 0x02. `None` if no Kit counts, or it was made before Phase 4.
    pub fn kit_fpk(&self) -> Option<Vec<u8>> {
        self.cut.kit_fpk()
    }

    /// True once crossed while the counting Kit predates Phase 4 (no `FPK`): its seals can only
    /// be suite 0x01, so the app asks for a new Kit, as for [`Self::needs_kit`] (owner answer
    /// 6c: upgrade by making a new Kit).
    pub fn kit_needs_upgrade(&self) -> bool {
        self.cut.crossed() && self.kit().is_some() && self.kit_fpk().is_none()
    }

    /// Publishes this device's new Recovery Kit (its RPK) on the chain it sits on, as a
    /// `kit_set` under ASKq. The caller seals VKq (and ASKq) to it only after this succeeds
    /// (CRYPTO §7.1 two-phase: the old Kit works until the new one is committed).
    /// `fpk` is the Kit's FrodoKEM public key (ADR 0013 Phase 4, B8: published only here, under
    /// the admin signature). It is required (Phase 4b, review S5): a pre-Phase-4 Kit is written
    /// only by [`Self::set_kit_pre_phase4`], behind the test-only feature `pre-phase4-kit`.
    pub fn set_kit(
        &mut self,
        rpk: &[u8],
        fpk: &[u8],
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<(), Error> {
        self.set_kit_inner(rpk, Some(fpk), signer, now_ms)
    }

    /// Tests only: [`Self::set_kit`] as builds before ADR 0013 Phase 4 did it (no FPK), to test
    /// the upgrade and the FPK ratchet (Phase 4b, S5). Never in a product build.
    #[cfg(feature = "pre-phase4-kit")]
    pub fn set_kit_pre_phase4(
        &mut self,
        rpk: &[u8],
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<(), Error> {
        self.set_kit_inner(rpk, None, signer, now_ms)
    }

    fn set_kit_inner(
        &mut self,
        rpk: &[u8],
        fpk: Option<&[u8]>,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let c = self.cut.current().ok_or(Error::NotActive)?;
        if !self.cut.reg(&c).active.contains(&self.me) {
            return Err(Error::NotActive);
        }
        keylet_crypto::XWingPublicKey::from_bytes(rpk)?;
        if let Some(f) = fpk {
            keylet_crypto::FrodoPublicKey::from_bytes(f)?;
        }
        let body = QBody::Kit {
            rpk: rpk.to_vec(),
            fpk: fpk.map(<[u8]>::to_vec),
        };
        self.write_bodies(&c, &[body], signer, now_ms)?;
        if self.kit().is_none_or(|(d, k)| d != self.me || k != rpk)
            || self.kit_fpk().as_deref() != fpk
        {
            return Err(Error::Malformed("kit did not count"));
        }
        Ok(())
    }

    /// VKq and ASKq of the chain this device sits on (to seal them to a new Kit).
    pub fn chain_keys(&self) -> Option<(ChainId, VaultKey, AdminKeyQ)> {
        let c = self.cut.current()?;
        let s = self.sides.get(&c)?;
        Some((
            c,
            VaultKey::from_bytes(*s.vkq.as_ref()?.expose()),
            AdminKeyQ::from_bytes(s.ask.as_ref()?.expose(), &self.vault_id),
        ))
    }

    // ---- password change (ADR 0003 §13 on a q-chain, build note 3e-4) ----------------------

    /// Every other device active on chain `c` that has a q DKPK there: where a password change
    /// goes, ascending.
    pub fn password_recipients(&self, c: &ChainId) -> Vec<DeviceId> {
        let Some(ch) = self.cut.chain(c) else {
            return Vec::new();
        };
        ch.reg()
            .active
            .iter()
            .filter(|d| **d != self.me && self.q_dkpk(c, d).is_some())
            .copied()
            .collect()
    }

    /// Writes a q `password_change` on chain `c` (ADR 0003 §13 as on the old chain): one
    /// payload per recipient, each sealed to its q DKPK (`Sealed 0x11`, ctx
    /// [`aad::q_pw_delivery`]), under ASKq. Its HLC sorts above every password change held on
    /// `c`, so it wins over every change this device has seen. Recipients must be active there,
    /// other than this device, without duplicates. Returns the change's key (mark it applied).
    pub fn change_password(
        &mut self,
        c: &ChainId,
        payloads: Vec<(DeviceId, Zeroizing<Vec<u8>>)>,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<QChangeKey, Error> {
        let mut payloads = payloads;
        payloads.sort_by_key(|(d, _)| *d);
        if payloads.is_empty() || payloads.len() > crate::op::MAX_DELIVERIES {
            return Err(Error::Malformed("deliveries"));
        }
        if payloads.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::Malformed("duplicate recipient"));
        }
        let ch = self
            .cut
            .chain(c)
            .ok_or(Error::Malformed("chain not opened"))?;
        if !ch.reg().active.contains(&self.me) {
            return Err(Error::NotActive);
        }
        let top = ch
            .records()
            .values()
            .filter(|r| matches!(r.body, QBody::PasswordChange { .. }))
            .map(|r| r.hlc)
            .max();
        if let Some(top) = top {
            self.clock.observe(top, now_ms);
        }
        let seq = self.cut.next_seq(c);
        let mut deliveries = Vec::with_capacity(payloads.len());
        for (r, payload) in &payloads {
            if *r == self.me {
                return Err(Error::Malformed("self recipient"));
            }
            if !self.cut.reg(c).active.contains(r) {
                return Err(Error::UnknownDevice);
            }
            let pk = self.q_dkpk(c, r).ok_or(Error::UnknownDevice)?;
            let ctx = aad::q_pw_delivery(c, r, &self.me, seq);
            let d = seal_to(SealedKind::PasswordWrapDelivery, &pk, payload, &ctx)?;
            if d.len() > crate::qbody::MAX_PW_DELIVERY_LEN {
                return Err(Error::Malformed("password delivery too large"));
            }
            deliveries.push((*r, d));
        }
        let body = QBody::PasswordChange { deliveries };
        let wrote = self.write_at(c, &body, q_key(c), signer, now_ms)?;
        let hlc = self
            .cut
            .chain(c)
            .and_then(|ch| ch.records().get(&(self.me, wrote)).map(|r| r.hlc))
            .ok_or(Error::Malformed("own record did not verify"))?;
        Ok((hlc, self.me, wrote))
    }

    /// The password change that counts on chain `c` (the strict rule: its author trusted and
    /// within its cutoff, as the old chain's `pw_valid`), lists this device and has the highest
    /// key, if that key is above `marker`. Its payload is opened with this device's q key pair
    /// `qdk`; `None` if it doesn't open.
    pub fn pending_password_change(
        &self,
        c: &ChainId,
        qdk: &XWingKeyPair,
        marker: Option<QChangeKey>,
    ) -> Option<QPendingPassword> {
        let (key, delivery) = self.cut.chain(c)?.password_change_for(&self.me)?;
        if marker.is_some_and(|m| key <= m) {
            return None;
        }
        let ctx = aad::q_pw_delivery(c, &self.me, &key.1, key.2);
        let payload = open_sealed(SealedKind::PasswordWrapDelivery, qdk, delivery, &ctx).ok();
        Some(QPendingPassword {
            chain: *c,
            key,
            payload,
        })
    }

    /// Seals a new invite under `password` to every invitee of chain `c` that hasn't enrolled on
    /// any chain this device opened (`c` must be the chain it sits on), and queues each for the
    /// old mailbox (as [`Self::start`] does). After a password change, so a device left behind opens its invite with the new
    /// password (build note 3e-4). Needs the chain's VKq and ASKq. Returns how many it sealed.
    pub fn reissue_invites(
        &mut self,
        c: &ChainId,
        password: &str,
        invite: KdfParams,
    ) -> Result<usize, Error> {
        if self.cut.current() != Some(*c) {
            return Ok(0);
        }
        let pending: Vec<DeviceId> = self
            .pending_invitees()
            .into_iter()
            .map(|p| p.device_id)
            .collect();
        if pending.is_empty() {
            return Ok(0);
        }
        let side = self
            .sides
            .get(c)
            .ok_or(Error::Malformed("chain not opened"))?;
        let (Some(vkq), Some(ask)) = (side.vkq.as_ref(), side.ask.as_ref()) else {
            return Err(Error::NoAdminKey);
        };
        let g = QGenesis::open(&side.genesis)?;
        let mut sealed = Vec::new();
        for x in &pending {
            if g.body().invitees.iter().any(|i| i.device_id == *x) {
                sealed.push((*x, QInvite::seal(&g, x, password, invite, ask, vkq)?));
            }
        }
        let n = sealed.len();
        for (x, i) in sealed {
            self.queue_old(*c, [x].into(), vec![QObject::Invite(i.encode())]);
        }
        Ok(n)
    }

    // ---- pairing (V10) ------------------------------------------------------------------------

    /// Whether this device may sponsor, and onto which chain (V10).
    pub fn sponsor_mode(&self) -> SponsorMode {
        match self.cut.current() {
            Some(c) => SponsorMode::Chain(c),
            None if !self.invites.is_empty() || !self.sides.is_empty() => SponsorMode::Refuse,
            None => SponsorMode::Old,
        }
    }

    /// Pairs a new device onto the chain this device sits on (V10): writes a q `device_add`
    /// for it under ASKq and returns what its Welcome carries (the chain id, VKq, ASKq) and the
    /// export (the genesis, every verified record including the add, the snapshot). Refused
    /// unless this device has crossed, is active there and holds ASKq; refused for a device the
    /// chain already knows.
    pub fn sponsor(
        &mut self,
        joiner: &DeviceId,
        dpk: &[u8; ED25519_PK_LEN],
        keys: &crate::qchain::QKeys,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<QSponsored, Error> {
        self.sponsor_with_meta(joiner, dpk, keys, Vec::new(), signer, now_ms)
    }

    /// [`QSync::sponsor`] with the joiner's name, platform and model in the `device_add`
    /// (`meta`: sealed by the caller under the chain's genesis key; build note 3e-1).
    pub fn sponsor_with_meta(
        &mut self,
        joiner: &DeviceId,
        dpk: &[u8; ED25519_PK_LEN],
        keys: &crate::qchain::QKeys,
        meta: Vec<u8>,
        signer: &QSigner<'_>,
        now_ms: u64,
    ) -> Result<QSponsored, Error> {
        if meta.len() > crate::qbody::MAX_ADD_META {
            return Err(Error::Malformed("q device_add meta"));
        }
        let SponsorMode::Chain(c) = self.sponsor_mode() else {
            return Err(Error::NotActive);
        };
        let reg = self.cut.reg(&c);
        if !reg.active.contains(&self.me) {
            return Err(Error::NotActive);
        }
        if reg.known.contains(joiner) || *joiner == self.me {
            return Err(Error::Malformed("device already on the chain"));
        }
        let Some((_, vkq, ask)) = self.chain_keys() else {
            return Err(Error::NoAdminKey);
        };
        let add = QBody::Add {
            device_id: *joiner,
            dpk: *dpk,
            keys: keys.clone(),
            meta,
        };
        self.write(&c, &[add], signer, now_ms)?;
        if !self.cut.reg(&c).active.contains(joiner) {
            return Err(Error::Malformed("add did not count"));
        }
        // QK9 (V10): grant the joiner every key this device may grant, so peers see from the
        // chain that it holds them; the export carries those keys too.
        self.maintain_keys(&c, signer, now_ms)?;
        let export_id: [u8; 16] = random_bytes()?;
        let export = self.export_chain(&c, export_id, Some(joiner))?;
        // The joiner starts from exactly this state: don't send it again.
        let vv = self.vv(&c);
        if let Some(s) = self.sides.get_mut(&c) {
            let mut keys: Vec<KeyId> = s.ring.keys().copied().collect();
            keys.push(q_key(&c));
            for k in keys {
                s.sent.insert((*joiner, k), vv.clone());
            }
            s.snap_sent.insert(*joiner);
        }
        Ok(QSponsored {
            chain_id: c,
            vkq,
            ask,
            export,
            export_id,
        })
    }

    /// The pairing export of chain `c`: `[1, export_id, genesis, [record], [snapshot], [[author,
    /// seq, epoch, commit]], [[epoch, commit, VK]]]` (canonical CBOR). Each record carries its own
    /// `HSig`; the genesis hashes to the chain id; the snapshot checks against the genesis. The
    /// last two (QK9) are the key each item-content record above epoch 0 was written under, and
    /// the keys granted to `joiner` (they travel inside the sealed pairing channel, as the old
    /// chain's export carries its ring).
    fn export_chain(
        &self,
        c: &ChainId,
        export_id: [u8; 16],
        joiner: Option<&DeviceId>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let side = self
            .sides
            .get(c)
            .ok_or(Error::Malformed("chain not opened"))?;
        let ch = self
            .cut
            .chain(c)
            .ok_or(Error::Malformed("chain not opened"))?;
        let recs: Vec<Value> = side
            .signed
            .iter()
            .filter(|(k, _)| ch.records().contains_key(k))
            .map(|(_, b)| bytes(b))
            .collect();
        let tags: Vec<Value> = side
            .tags
            .iter()
            .filter(|(k, _)| ch.records().contains_key(k))
            .map(|((a, q), (e, m))| {
                Value::Array(vec![bytes(a), int(*q), int(u64::from(*e)), bytes(m)])
            })
            .collect();
        let view = ch.keys();
        let ring: Vec<Value> = side
            .ring
            .iter()
            .filter(|(k, _)| joiner.is_some_and(|j| view.holds(j, k)))
            .map(|((e, m), vk)| {
                Value::Array(vec![int(u64::from(*e)), bytes(m), bytes(vk.expose())])
            })
            .collect();
        let v = Value::Array(vec![
            int(EXPORT_VERSION),
            bytes(&export_id),
            bytes(&side.genesis),
            Value::Array(recs),
            Value::Array(side.snapshot.iter().map(|b| bytes(b)).collect()),
            Value::Array(tags),
            Value::Array(ring),
        ]);
        let out = Zeroizing::new(keylet_cbor::encode(&v));
        if out.len() > MAX_Q_EXPORT {
            return Err(Error::Malformed("export too large"));
        }
        Ok(out)
    }

    /// The joiner's side of V10: a device paired by a crossed sponsor starts on that chain only.
    /// Checks that the export's genesis is the Welcome's chain and this vault, that `ask` gives
    /// the genesis's APKq, that every record and the snapshot verify, and that a counting
    /// `device_add` makes this device an active member under `my_keys`. The joiner has no old
    /// chain: its frozen old view is empty, and it never reads the old mailbox for content.
    #[allow(clippy::too_many_arguments)]
    pub fn join_sponsored(
        vault_id: VaultId,
        me: DeviceId,
        chain_id: &ChainId,
        vkq: VaultKey,
        ask: AdminKeyQ,
        my_keys: &crate::qchain::QKeys,
        export: &[u8],
        now_ms: u64,
    ) -> Result<Self, Error> {
        let bad = || Error::Malformed("q export");
        if export.len() > MAX_Q_EXPORT {
            return Err(bad());
        }
        let v = keylet_cbor::decode(export)?;
        if keylet_cbor::encode(&v) != export {
            return Err(bad());
        }
        let all = codec::items(&v)?;
        let (base, extra) = match all.len() {
            5 => (&all[..5], None),
            7 => (&all[..5], Some((&all[5], &all[6]))),
            _ => return Err(bad()),
        };
        let [ver, _id, genesis, recs, snap] = base else {
            return Err(bad());
        };
        if codec::int(ver)? != EXPORT_VERSION {
            return Err(bad());
        }
        let gb = codec::bytes(genesis)?.to_vec();
        let g = QGenesis::open(&gb)?;
        if g.chain_id() != *chain_id || g.body().vault_id != vault_id {
            return Err(bad());
        }
        if ask.public() != g.body().apk_q {
            return Err(Error::Malformed("admin key is not the chain's"));
        }
        let mut q = Self::new(vault_id, me);
        q.cut.open_genesis(&g, &NoOldChain, now_ms)?;
        let side = q.sides.entry(*chain_id).or_default();
        side.genesis = gb.clone();
        q.seen.insert(*chain_id, gb);
        if let Some(sn) = opt(snap)? {
            let sn = codec::bytes(sn)?.to_vec();
            q.cut.set_snapshot(chain_id, &sn)?;
            if let Some(s) = q.sides.get_mut(chain_id) {
                s.snapshot = Some(sn);
            }
        }
        let mut tags: BTreeMap<(DeviceId, u64), KeyId> = BTreeMap::new();
        let mut ring: Vec<(u32, VaultKey)> = Vec::new();
        if let Some((t, r)) = extra {
            for e in codec::items(t)? {
                let [a, n, ep, m] = codec::items(e)? else {
                    return Err(bad());
                };
                let ep = u32::try_from(codec::int(ep)?).map_err(|_| bad())?;
                tags.insert((codec::array(a)?, codec::int(n)?), (ep, codec::array(m)?));
            }
            for e in codec::items(r)? {
                let [ep, _m, k] = codec::items(e)? else {
                    return Err(bad());
                };
                let ep = u32::try_from(codec::int(ep)?).map_err(|_| bad())?;
                ring.push((ep, VaultKey::from_bytes(codec::array(k)?)));
            }
        }
        for r in codec::items(recs)? {
            let b = codec::bytes(r)?;
            let key = crate::qchain::split_qop(b)
                .ok()
                .and_then(|(op, _, _)| tags.get(&(op.device_id, op.seq)).copied())
                .unwrap_or((0, *chain_id));
            q.take_record_at(chain_id, b, key);
        }
        q.set_chain_keys(chain_id, VaultKey::from_bytes(*vkq.expose()), None);
        q.add_ring_keys(chain_id, ring);
        let reg = q.cut.reg(chain_id);
        if reg.keyed.get(&me) != Some(&my_keys.fingerprint()) || !reg.active.contains(&me) {
            return Err(Error::Malformed("not added to the chain"));
        }
        q.cut.adopt(chain_id);
        q.set_chain_keys(chain_id, vkq, Some(ask));
        q.enrolled_on.entry(me).or_default().insert(*chain_id);
        Ok(q)
    }

    // ---- new mailbox ------------------------------------------------------------------------

    /// One mailbox per key this device holds of every opened chain whose genesis key it holds
    /// (QK8: an uploader picks the key a record was written under, so a reader reads them all).
    pub fn reads(&self) -> Vec<MailboxRef> {
        let mut out = Vec::new();
        for (c, s) in &self.sides {
            let Some(vkq) = s.vkq.as_ref() else { continue };
            for (k, vk) in
                std::iter::once((q_key(c), vkq)).chain(s.ring.iter().map(|(k, v)| (*k, v)))
            {
                let (_, mbid, mbt) = q_mailbox_keys(vk, &self.vault_id, c, k.0);
                out.push(MailboxRef {
                    key: k,
                    mbid: mbid.0,
                    token: Zeroizing::new(*keylet_crypto::AeadKey::as_bytes(&mbt)),
                    rid: mailbox_reader_id(&mbt, &self.me),
                    after: s.after_k.get(&k).copied().unwrap_or(0),
                });
            }
        }
        out
    }

    /// The chain a mailbox key belongs to, and that key's VK (held keys only).
    fn key_vk(&self, key: &KeyId) -> Option<(ChainId, &VaultKey)> {
        if key.0 == 0 {
            let s = self.sides.get(&key.1)?;
            return Some((key.1, s.vkq.as_ref()?));
        }
        self.sides
            .iter()
            .find_map(|(c, s)| s.ring.get(key).map(|v| (*c, v)))
    }

    /// True if this device holds key `k` of chain `c`.
    fn holds_key(&self, c: &ChainId, k: &KeyId) -> bool {
        self.sides.get(c).is_some_and(|s| {
            if *k == q_key(c) {
                s.vkq.is_some()
            } else {
                s.ring.contains_key(k)
            }
        })
    }

    /// The keys of chain `c` this device holds above epoch 0, with their VKs (for a new Recovery
    /// Kit seal, QK9: the Kit must reach every epoch).
    pub fn chain_ring(&self, c: &ChainId) -> Vec<(KeyId, VaultKey)> {
        self.sides.get(c).map_or_else(Vec::new, |s| {
            s.ring
                .iter()
                .map(|(k, v)| (*k, VaultKey::from_bytes(*v.expose())))
                .collect()
        })
    }

    /// Adds keys of chain `c` this device learned out of band (a Recovery Kit or a restored
    /// backup). Each must be named by a rotation on the chain and match its commit.
    pub fn add_ring_keys(&mut self, c: &ChainId, keys: Vec<(u32, VaultKey)>) -> usize {
        let named: BTreeSet<KeyId> = self
            .cut
            .chain(c)
            .map(|ch| ch.keys().cands.keys().copied().collect())
            .unwrap_or_default();
        let Some(side) = self.sides.get_mut(c) else {
            return 0;
        };
        let mut n = 0;
        for (e, vk) in keys {
            let id = (e, q_vk_commit(&vk, &self.vault_id, c, e));
            if e > 0
                && named.contains(&id)
                && side.ring.len() < crate::ring::MAX_RING
                && side.ring.insert(id, vk).is_none()
            {
                n += 1;
            }
        }
        n
    }

    /// The server changed (or lost its data): forget every q-mailbox cursor and what was sent,
    /// so everything is sent again (the engine's [`Engine::mailbox_bind_server`] counterpart;
    /// queued old-mailbox objects stay queued).
    pub fn reset_delivery(&mut self) {
        for s in self.sides.values_mut() {
            s.after_k.clear();
            s.sent.clear();
            s.snap_sent.clear();
            s.press.clear();
        }
        self.uploads.clear();
    }

    /// The server accepted our ack on a q-mailbox.
    pub fn acked(&mut self, key: KeyId, upto: u64) {
        let Some((c, _)) = self.key_vk(&key) else {
            return;
        };
        if let Some(s) = self.sides.get_mut(&c) {
            let a = s.after_k.entry(key).or_insert(0);
            *a = (*a).max(upto);
        }
    }

    /// Consumes q-mailbox downloads: records are verified and added, snapshot parts assembled
    /// and checked against the genesis, and the acks of writers whose segment signature
    /// verifies recorded. Control messages (`LockAll`, `wiped`) of authentic segments are
    /// checked after every record is in (step 3d). Returns, per mailbox, the highest id that
    /// opened (to ack), and what the control messages said.
    pub fn receive_q(&mut self, downloads: &[Download], now_ms: u64) -> QReceived {
        self.round_ms = now_ms;
        let mut out = QReceived::default();
        let mut controls: Vec<(ChainId, Vec<u8>)> = Vec::new();
        for d in downloads {
            let Some((c, vk)) = self.key_vk(&d.key) else {
                continue;
            };
            let (olk, _, _) = q_mailbox_keys(vk, &self.vault_id, &c, d.key.0);
            let genesis = d.key == q_key(&c);
            let mut top = 0;
            for (id, bytes) in &d.segments {
                let Ok(seg) = open_segment_v3(&olk, &self.vault_id, &c, d.key, bytes) else {
                    continue;
                };
                top = top.max(*id);
                let w = seg.segment.writer;
                for r in &seg.segment.records {
                    self.take_record_at(&c, r, d.key);
                }
                self.take_shown(&c, &seg, now_ms);
                if !genesis {
                    // Snapshot parts and control messages travel under the genesis key only.
                    let ok = self
                        .cut
                        .chain(&c)
                        .is_some_and(|ch| ch.signer_keys(&w).iter().any(|k| seg.verify(k)));
                    if ok && let Some(s) = self.sides.get_mut(&c) {
                        s.acks.entry(w).or_default().merge(&seg.segment.vv);
                    }
                    continue;
                }
                let mut parts = Vec::new();
                let mut ctl = Vec::new();
                for o in &seg.segment.controls {
                    match QObject::decode(o) {
                        Ok(Some(QObject::SnapshotPart {
                            index,
                            count,
                            bytes,
                        })) => parts.push((index, count, bytes)),
                        Ok(Some(QObject::Control(b))) => ctl.push(b),
                        _ => {}
                    }
                }
                self.take_parts(&c, parts);
                let ok = self
                    .cut
                    .chain(&c)
                    .is_some_and(|ch| ch.signer_keys(&w).iter().any(|k| seg.verify(k)));
                if ok {
                    if let Some(s) = self.sides.get_mut(&c) {
                        s.acks.entry(w).or_default().merge(&seg.segment.vv);
                    }
                    controls.extend(ctl.into_iter().map(|b| (c, b)));
                }
            }
            if top > 0 {
                out.tops.push((d.key, top));
            }
        }
        for (c, b) in controls {
            self.take_control(&c, &b, now_ms, &mut out);
        }
        out
    }

    /// The one key `d` can sign with on chain `c`: `None` while anything names a second one.
    fn sole_signer(&self, c: &ChainId, d: &DeviceId) -> Option<([u8; 32], QSignerKeys)> {
        let k = self.keyed_signer(c, d)?;
        let all = self.cut.chain(c)?.signer_keys(d);
        all.iter()
            .all(|x| *x == k)
            .then(|| (Sha256::digest(&k.mldsa[..]).into(), k))
    }

    /// The state `d` showed under the one key it still signs with.
    fn shown(&self, c: &ChainId, d: &DeviceId) -> Option<&VersionVector> {
        let (fp, vv) = self.sides.get(c)?.shown.get(d)?;
        (self.sole_signer(c, d)?.0 == *fp).then_some(vv)
    }

    /// Build note 1.6i: keeps the state a segment's writer signed under its one key, and notes
    /// that a writer of removals or key changes waits to see ours.
    fn take_shown(&mut self, c: &ChainId, seg: &OpenedQSegment, now: u64) {
        let w = seg.segment.writer;
        if w == self.me {
            return;
        }
        let Some((fp, _)) = self.sole_signer(c, &w).filter(|(_, k)| seg.verify(k)) else {
            return;
        };
        let old = self.shown(c, &w).cloned().unwrap_or_default();
        let mut new = old.clone();
        new.merge(&seg.segment.vv);
        let recs = self.cut.chain(c).map(|ch| ch.records());
        let news = recs.is_some_and(|r| {
            r.iter().any(|((a, n), r)| {
                *a != w && *n > old.get(a) && *n <= new.get(a) && must_arrive(&r.body)
            })
        });
        let owed = recs.is_some_and(|recs| {
            seg.segment.records.iter().any(|b| {
                crate::qchain::split_qop(b).is_ok_and(|(op, _, _)| {
                    recs.get(&(op.device_id, op.seq))
                        .is_some_and(|r| must_arrive(&r.body))
                })
            })
        });
        let Some(side) = self.sides.get_mut(c) else {
            return;
        };
        side.shown.insert(w, (fp, new));
        if news && let Some(p) = side.press.get_mut(&w) {
            p.restart(now);
        }
        if owed {
            side.owed.insert(w);
        }
    }

    /// The signer keys of `d`'s one content key on chain `c` (the strict rule's key).
    fn keyed_signer(&self, c: &ChainId, d: &DeviceId) -> Option<QSignerKeys> {
        let ch = self.cut.chain(c)?;
        let fp = *ch.reg().keyed.get(d)?;
        ch.signer_keys(d)
            .into_iter()
            .find(|k| <[u8; 32]>::from(Sha256::digest(&k.mldsa[..])) == fp)
    }

    /// Checks one q control message and applies it (ADR 0008 §2, §3 on a q-chain).
    fn take_control(&mut self, c: &ChainId, bytes: &[u8], now_ms: u64, out: &mut QReceived) {
        let Ok(sc) = SignedQControl::decode(bytes) else {
            return;
        };
        if sc.msg.vault_id() != &self.vault_id
            || sc.msg.chain_id() != c
            || sc.msg.signer() == self.me
        {
            return;
        }
        match sc.msg {
            QControl::LockAll { sender, hlc, .. } => {
                // Only the chain this device sits on can lock it, and only from an active member
                // signing under its one key.
                if self.cut.current() != Some(*c) || !self.cut.reg(c).active.contains(&sender) {
                    return;
                }
                let Some(k) = self.keyed_signer(c, &sender) else {
                    return;
                };
                if !sc.verify(&k) {
                    return;
                }
                if let Some(h) = self.lock_hwm.get(&sender)
                    && (hlc <= *h || hlc.ms() < h.ms().saturating_add(LOCK_ALL_INTERVAL_MS))
                {
                    return;
                }
                if hlc.ms().saturating_add(LOCK_ALL_WINDOW_MS) < self.unlocked_at_ms
                    || hlc.ms() > now_ms.saturating_add(DRIFT_LIMIT_MS)
                {
                    return;
                }
                self.lock_hwm.insert(sender, hlc);
                out.lock_from = Some(sender);
            }
            QControl::Wiped {
                device_id,
                hlc,
                wipe,
                ..
            } => {
                if self.wiped.contains_key(&device_id)
                    || !self
                        .wipe_orders_on(c)
                        .iter()
                        .any(|(t, o)| *t == device_id && o.wipe == wipe)
                {
                    return;
                }
                let Some(ch) = self.cut.chain(c) else { return };
                if !ch.signer_keys(&device_id).iter().any(|k| sc.verify(k)) {
                    return;
                }
                self.wiped.insert(
                    device_id,
                    QWipedReport {
                        at_ms: hlc.ms().min(now_ms),
                        chain: *c,
                        wipe,
                    },
                );
                out.wiped.push(device_id);
            }
        }
    }

    /// Takes a record that arrived under key `key` of chain `c` (QK4): its op epoch must be the
    /// key's, and only item content may arrive under a key other than the genesis key. A record
    /// keeps the first key it arrived under, and is only sent on under it.
    fn take_record_at(&mut self, c: &ChainId, r: &[u8], key: KeyId) {
        let Ok((op, _, _)) = crate::qchain::split_qop(r) else {
            return;
        };
        if op.chain_id != *c || op.epoch != key.0 {
            return;
        }
        let genesis = key == q_key(c);
        if !genesis && !matches!(op.kind, 0x01 | qkind::Q_CARRY) {
            return;
        }
        let slot = (op.device_id, op.seq);
        let Some(side) = self.sides.get_mut(c) else {
            return;
        };
        if side.signed.contains_key(&slot) {
            return;
        }
        let wait = side.waiting.entry(slot).or_default();
        if wait.iter().any(|(_, b)| b == r) {
            return;
        }
        wait.push((key, r.to_vec()));
        let old = (wait.len() > MAX_WAITING).then(|| wait.remove(0));
        if let Some((_, b)) = old {
            self.cut.forget(c, &b);
        }
        if let Ok(added) = self.cut.ingest_verified(c, r) {
            self.take_slots(c, &added);
        }
    }

    /// Gives each record that just verified its slot and drops the other copies that waited for
    /// it (build note 1.6i: a junk record must never keep a genuine one out).
    fn take_slots(&mut self, c: &ChainId, added: &[Vec<u8>]) {
        for b in added {
            let Ok((op, _, _)) = crate::qchain::split_qop(b) else {
                continue;
            };
            let slot = (op.device_id, op.seq);
            let Some(side) = self.sides.get_mut(c) else {
                return;
            };
            let wait = side.waiting.remove(&slot).unwrap_or_default();
            if let Some((k, _)) = wait.iter().find(|(_, w)| w == b)
                && *k != q_key(c)
            {
                side.tags.insert(slot, *k);
            }
            side.signed.insert(slot, b.clone());
            for (_, w) in wait.iter().filter(|(_, w)| w != b) {
                self.cut.forget(c, w);
            }
        }
    }

    fn take_parts(&mut self, c: &ChainId, parts: Vec<(u64, u64, Vec<u8>)>) {
        let Some(side) = self.sides.get_mut(c) else {
            return;
        };
        if side.snapshot.is_some() {
            return;
        }
        let mut count = None;
        for (i, n, b) in parts {
            side.parts.insert(i, b);
            count = Some(n);
        }
        let Some(n) = count else { return };
        if (0..n).all(|i| side.parts.contains_key(&i)) {
            let whole: Vec<u8> = (0..n).flat_map(|i| side.parts[&i].clone()).collect();
            if self.cut.set_snapshot(c, &whole).is_ok() {
                side.snapshot = Some(whole);
            }
            side.parts.clear();
        }
    }

    fn vv(&self, c: &ChainId) -> VersionVector {
        let mut vv = VersionVector::new();
        if let Some(ch) = self.cut.chain(c) {
            let authors: BTreeSet<DeviceId> = ch.records().keys().map(|(d, _)| *d).collect();
            for a in authors {
                let s = self.cut.vv(c, &a);
                if s > 0 {
                    vv.set(a, s);
                }
            }
        }
        vv
    }

    /// Plans this round's uploads: queued old-mailbox objects (each at the mailbox its recipient
    /// reads), and on every chain it holds the keys of, the verified records each member hasn't
    /// had from this device, plus the snapshot from its author. Supersedes any earlier plan.
    pub fn plan(
        &mut self,
        engine: &Engine,
        signer: &QSigner<'_>,
    ) -> Result<Vec<PlannedUpload>, Error> {
        self.uploads.clear();
        let mut out = Vec::new();
        let mut ticket = self.next_ticket;
        for o in &self.old_out {
            let mut by_key: BTreeMap<KeyId, Vec<DeviceId>> = BTreeMap::new();
            for d in &o.to {
                if let Some(r) = engine.old_route(d) {
                    by_key.entry(r.key).or_default().push(*d);
                }
            }
            for (key, to) in by_key {
                let Some(r) = engine.old_route(&to[0]) else {
                    continue;
                };
                for group in to.chunks(MAX_READERS) {
                    let seg = QSegment {
                        writer: self.me,
                        vv: VersionVector::new(),
                        records: Vec::new(),
                        controls: o.objects.iter().map(QObject::encode).collect(),
                    };
                    let wire = seal_segment_v3(
                        &r.olk,
                        &self.vault_id,
                        &o.chain,
                        key,
                        &seg,
                        signer.keys,
                        signer.pq,
                    )?;
                    ticket += 1;
                    self.uploads.insert(
                        ticket,
                        Flight::Old {
                            id: o.id,
                            to: group.to_vec(),
                        },
                    );
                    out.push(PlannedUpload {
                        ticket,
                        key,
                        mbid: r.mbid.0,
                        token: Zeroizing::new(*keylet_crypto::AeadKey::as_bytes(&r.mbt)),
                        writer: engine.old_rid(&r, &self.me),
                        readers: group.iter().map(|d| engine.old_rid(&r, d)).collect(),
                        segment: wire,
                    });
                }
            }
        }
        self.plan_chains(signer, &mut ticket, &mut out)?;
        self.next_ticket = ticket;
        Ok(out)
    }

    /// [`QSync::plan`] without the old mailbox: the q-mailboxes only. A device paired onto a
    /// q-chain (V10) has no old chain and plans with this.
    pub fn plan_q(&mut self, signer: &QSigner<'_>) -> Result<Vec<PlannedUpload>, Error> {
        self.uploads.clear();
        let mut out = Vec::new();
        let mut ticket = self.next_ticket;
        self.plan_chains(signer, &mut ticket, &mut out)?;
        self.next_ticket = ticket;
        Ok(out)
    }

    /// Records and snapshots on every chain it holds the keys of, queued controls and wipe
    /// deliveries.
    fn plan_chains(
        &mut self,
        signer: &QSigner<'_>,
        ticket: &mut u64,
        out: &mut Vec<PlannedUpload>,
    ) -> Result<(), Error> {
        let now = self.clock.last().ms();
        self.maintain_all_keys(signer, now)?;
        let chains: Vec<ChainId> = self.sides.keys().copied().collect();
        let mut told_on: BTreeSet<(ChainId, DeviceId)> = BTreeSet::new();
        let at = if self.round_ms == 0 {
            now
        } else {
            self.round_ms
        };
        for c in chains {
            if self.sides[&c].vkq.is_none() {
                continue;
            }
            let mut outstanding = self.press(&c, at);
            let Some(ch) = self.cut.chain(&c) else {
                continue;
            };
            let reg = ch.reg();
            let view = ch.keys();
            let mut peers: BTreeSet<DeviceId> = ch.info.invitees.keys().copied().collect();
            peers.extend(reg.known.iter().copied());
            peers.remove(&self.me);
            peers.retain(|p| !reg.cut.contains_key(p));
            let author = ch.info.author == self.me;
            let side = &self.sides[&c];
            let verified = ch.records();
            let k0 = q_key(&c);
            let key_of = |slot: &(DeviceId, u64)| side.tags.get(slot).copied().unwrap_or(k0);
            // QK8: per key, the records a peer hasn't had at that key, sent only once the peer
            // holds the key (it is granted it otherwise); the snapshot under the genesis key.
            let mut groups: BTreeMap<Stream, Vec<DeviceId>> = BTreeMap::new();
            for p in peers {
                let ack = side.acks.get(&p);
                let shown = self.shown(&c, &p);
                let mut fresh = false;
                let mut by_key: BTreeMap<KeyId, Slots> = BTreeMap::new();
                for slot in side.signed.keys() {
                    let (d, q) = slot;
                    let Some(rec) = verified.get(slot).filter(|_| *d != p) else {
                        continue;
                    };
                    let k = key_of(slot);
                    // Build note 1.6i: `acks` may come from a key a rogue named for `p`. That
                    // must not stop a removal from being sent.
                    let must = must_arrive(&rec.body);
                    let floor = if must { shown } else { ack }
                        .map_or(0, |v| v.get(d))
                        .max(side.sent.get(&(p, k)).map_or(0, |v| v.get(d)));
                    if *q <= floor || (k != k0 && !view.holds(&p, &k)) || !self.holds_key(&c, &k) {
                        continue;
                    }
                    fresh |= send_again(&reg, rec);
                    by_key.entry(k).or_default().push(*slot);
                }
                let again = outstanding.remove(&p);
                if let Some(slots) = &again {
                    let k = by_key.entry(k0).or_default();
                    k.extend(slots);
                    k.sort_unstable();
                    k.dedup();
                }
                let snap = author && side.snapshot.is_some() && !side.snap_sent.contains(&p);
                if snap {
                    by_key.entry(k0).or_default();
                }
                for (k, need) in by_key {
                    let snap_here = snap && k == k0;
                    if need.is_empty() && !snap_here {
                        continue;
                    }
                    let (again, fresh) = (k == k0 && again.is_some(), k == k0 && fresh);
                    groups
                        .entry((k, need, snap_here, again, fresh))
                        .or_default()
                        .push(p);
                }
            }
            let vv = self.vv(&c);
            for ((key, need, snap, again, fresh), to) in groups {
                let Some((_, vk)) = self.key_vk(&key) else {
                    continue;
                };
                let (olk, mbid, mbt) = q_mailbox_keys(vk, &self.vault_id, &c, key.0);
                let mut segs: Vec<Planned> = Vec::new();
                if snap && let Some(b) = &side.snapshot {
                    for part in QObject::snapshot_parts(b) {
                        segs.push((
                            QSegment {
                                writer: self.me,
                                vv: vv.clone(),
                                records: Vec::new(),
                                controls: vec![part.encode()],
                            },
                            Vec::new(),
                            true,
                        ));
                    }
                }
                let budget = MAX_SEGMENT.saturating_sub(16 * 1024 + 40 * vv.iter().count()) / 9 * 8;
                let mut cur: Vec<(DeviceId, u64)> = Vec::new();
                let mut size = 0usize;
                let flush = |cur: &mut Vec<(DeviceId, u64)>, segs: &mut Vec<Planned>| {
                    if !cur.is_empty() {
                        segs.push((
                            QSegment {
                                writer: self.me,
                                vv: vv.clone(),
                                records: cur.iter().map(|k| side.signed[k].clone()).collect(),
                                controls: Vec::new(),
                            },
                            core::mem::take(cur),
                            false,
                        ));
                    }
                };
                for k in need {
                    let len = side.signed[&k].len() + 9;
                    if !cur.is_empty() && size + len > budget {
                        flush(&mut cur, &mut segs);
                        size = 0;
                    }
                    cur.push(k);
                    size += len;
                }
                flush(&mut cur, &mut segs);
                told_on.extend(to.iter().map(|d| (c, *d)));
                for group in to.chunks(MAX_READERS) {
                    for (i, (seg, slots, is_snap)) in segs.iter().enumerate() {
                        debug_assert!(seg.controls.len() <= MAX_CONTROLS);
                        let wire = seal_segment_v3(
                            &olk,
                            &self.vault_id,
                            &c,
                            key,
                            seg,
                            signer.keys,
                            signer.pq,
                        )?;
                        *ticket += 1;
                        self.uploads.insert(
                            *ticket,
                            Flight::Q {
                                chain: c,
                                key,
                                to: group.to_vec(),
                                slots: slots.clone(),
                                snapshot: *is_snap,
                                again,
                                fresh,
                                last: i + 1 == segs.len(),
                            },
                        );
                        out.push(PlannedUpload {
                            ticket: *ticket,
                            key,
                            mbid: mbid.0,
                            token: Zeroizing::new(*keylet_crypto::AeadKey::as_bytes(&mbt)),
                            writer: mailbox_reader_id(&mbt, &self.me),
                            readers: group.iter().map(|d| mailbox_reader_id(&mbt, d)).collect(),
                            segment: wire,
                        });
                    }
                }
            }
        }
        self.plan_answers(signer, at, &told_on, ticket, out)?;
        self.plan_controls(signer, ticket, out)?;
        self.plan_wipes(signer, ticket, out)
    }

    /// Build note 1.6i: per peer whose wait is over, the removals and key changes it was sent and
    /// hasn't shown. Starts, keeps or ends each peer's wait.
    fn press(&mut self, c: &ChainId, now: u64) -> BTreeMap<DeviceId, Slots> {
        let mut out = BTreeMap::new();
        let (Some(ch), Some(side)) = (self.cut.chain(c), self.sides.get(c)) else {
            return out;
        };
        let reg = ch.reg();
        let must: Slots = side
            .signed
            .keys()
            .filter(|s| ch.records().get(s).is_some_and(|r| send_again(&reg, r)))
            .copied()
            .collect();
        let mut press = BTreeMap::new();
        for ((p, k), sent) in &side.sent {
            if *k != q_key(c) || reg.cut.contains_key(p) || ch.signer_keys(p).is_empty() {
                continue;
            }
            let shown = self.shown(c, p);
            let open: Slots = must
                .iter()
                .filter(|(a, n)| a != p && *n <= sent.get(a) && *n > shown.map_or(0, |v| v.get(a)))
                .copied()
                .collect();
            if open.is_empty() {
                continue;
            }
            let mut e = side.press.get(p).copied().unwrap_or(Press::first(now));
            // A clock that was wrong once must not put the next attempt off for years.
            e.due_ms = e.due_ms.min(now.saturating_add(e.wait()));
            if e.due_ms <= now {
                out.insert(*p, open);
            }
            press.insert(*p, e);
        }
        if let Some(side) = self.sides.get_mut(c) {
            side.press = press;
        }
        out
    }

    /// Build note 1.6i: a segment with only our state for each writer of removals and key changes
    /// that gets nothing else from us in this plan. `told`: who does.
    fn plan_answers(
        &mut self,
        signer: &QSigner<'_>,
        now: u64,
        told: &BTreeSet<(ChainId, DeviceId)>,
        ticket: &mut u64,
        out: &mut Vec<PlannedUpload>,
    ) -> Result<(), Error> {
        for (c, side) in &self.sides {
            let Some(ch) = self.cut.chain(c).filter(|_| side.vkq.is_some()) else {
                continue;
            };
            let (reg, view) = (ch.reg(), ch.keys());
            let newest = self.write_key(c);
            let mut by_key: BTreeMap<KeyId, Vec<DeviceId>> = BTreeMap::new();
            for w in &side.owed {
                let recent = side
                    .answered
                    .get(w)
                    .is_some_and(|t| t.abs_diff(now) < ANSWER_INTERVAL_MS);
                if recent || reg.cut.contains_key(w) || told.contains(&(*c, *w)) {
                    continue;
                }
                let key = newest
                    .filter(|k| view.holds(w, k) && self.holds_key(c, k))
                    .unwrap_or(q_key(c));
                by_key.entry(key).or_default().push(*w);
            }
            for (key, to) in by_key {
                let Some((_, vk)) = self.key_vk(&key) else {
                    continue;
                };
                let (olk, mbid, mbt) = q_mailbox_keys(vk, &self.vault_id, c, key.0);
                for group in to.chunks(MAX_READERS) {
                    let seg = QSegment {
                        writer: self.me,
                        vv: self.vv(c),
                        records: Vec::new(),
                        controls: Vec::new(),
                    };
                    let wire = seal_segment_v3(
                        &olk,
                        &self.vault_id,
                        c,
                        key,
                        &seg,
                        signer.keys,
                        signer.pq,
                    )?;
                    *ticket += 1;
                    self.uploads.insert(
                        *ticket,
                        Flight::Answer {
                            chain: *c,
                            to: group.to_vec(),
                        },
                    );
                    out.push(PlannedUpload {
                        ticket: *ticket,
                        key,
                        mbid: mbid.0,
                        token: Zeroizing::new(*keylet_crypto::AeadKey::as_bytes(&mbt)),
                        writer: mailbox_reader_id(&mbt, &self.me),
                        readers: group.iter().map(|d| mailbox_reader_id(&mbt, d)).collect(),
                        segment: wire,
                    });
                }
            }
        }
        Ok(())
    }

    /// Queued q `LockAll`s, each to the members it hasn't reached that are still active.
    fn plan_controls(
        &mut self,
        signer: &QSigner<'_>,
        ticket: &mut u64,
        out: &mut Vec<PlannedUpload>,
    ) -> Result<(), Error> {
        let now = self.clock.last().ms();
        self.outbox
            .retain(|o| o.hlc.ms().saturating_add(OUTBOX_TTL_MS) >= now && !o.pending.is_empty());
        for o in &self.outbox {
            let Some(vkq) = self.sides.get(&o.chain).and_then(|s| s.vkq.as_ref()) else {
                continue;
            };
            let (olk, mbid, mbt) = q_mailbox_keys(vkq, &self.vault_id, &o.chain, 0);
            let active = self.cut.reg(&o.chain).active.clone();
            let to: Vec<DeviceId> = o.pending.intersection(&active).copied().collect();
            for group in to.chunks(MAX_READERS) {
                let seg = QSegment {
                    writer: self.me,
                    vv: VersionVector::new(),
                    records: Vec::new(),
                    controls: vec![QObject::Control(o.wire.clone()).encode()],
                };
                let wire = seal_segment_v3(
                    &olk,
                    &self.vault_id,
                    &o.chain,
                    q_key(&o.chain),
                    &seg,
                    signer.keys,
                    signer.pq,
                )?;
                *ticket += 1;
                self.uploads.insert(
                    *ticket,
                    Flight::Control {
                        chain: o.chain,
                        hlc: o.hlc,
                        to: group.to_vec(),
                    },
                );
                out.push(PlannedUpload {
                    ticket: *ticket,
                    key: q_key(&o.chain),
                    mbid: mbid.0,
                    token: Zeroizing::new(*keylet_crypto::AeadKey::as_bytes(&mbt)),
                    writer: mailbox_reader_id(&mbt, &self.me),
                    readers: group.iter().map(|d| mailbox_reader_id(&mbt, d)).collect(),
                    segment: wire,
                });
            }
        }
        Ok(())
    }

    /// Wipe-pending members (ADR 0008 §3 on a q-chain): a member removed with a counting
    /// `device_wipe`, that joined the chain (it holds VKq: a q-chain has no key rotation yet)
    /// and hasn't reported `wiped`, is sent the chain's membership, removal and wipe records it
    /// hasn't had from this device (never content, Kit or purge records) for
    /// [`WIPE_DELIVERY_MS`] after the order. A device that never joined is wiped through the old
    /// chain instead ([`QSync::remove_and_wipe`]).
    fn plan_wipes(
        &mut self,
        signer: &QSigner<'_>,
        ticket: &mut u64,
        out: &mut Vec<PlannedUpload>,
    ) -> Result<(), Error> {
        let now = self.clock.last().ms();
        let chains: Vec<ChainId> = self.sides.keys().copied().collect();
        for c in chains {
            let Some(vkq) = self.sides[&c].vkq.as_ref() else {
                continue;
            };
            let (olk, mbid, mbt) = q_mailbox_keys(vkq, &self.vault_id, &c, 0);
            let Some(ch) = self.cut.chain(&c) else {
                continue;
            };
            let reg = ch.reg();
            let mut targets: BTreeMap<DeviceId, Hlc> = BTreeMap::new();
            for (t, o) in self.wipe_orders_on(&c) {
                let e = targets.entry(t).or_insert(o.hlc);
                *e = (*e).min(o.hlc);
            }
            for (t, since) in targets {
                if t == self.me
                    || !reg.cut.contains_key(&t)
                    || !reg.claimed.contains_key(&t)
                    || self.wiped.contains_key(&t)
                    || now > since.ms().saturating_add(WIPE_DELIVERY_MS)
                {
                    continue;
                }
                let sent = self.wipe_sent.get(&(c, t));
                let side = &self.sides[&c];
                let slots: Vec<(DeviceId, u64)> = ch
                    .records()
                    .iter()
                    .filter(|(k, r)| {
                        k.0 != t
                            && matches!(
                                r.body,
                                QBody::Enrol { .. }
                                    | QBody::Add { .. }
                                    | QBody::Remove { .. }
                                    | QBody::Wipe { .. }
                                    | QBody::Taint { .. }
                            )
                            && side.signed.contains_key(k)
                            && sent.is_none_or(|s| !s.contains(k))
                    })
                    .map(|(k, _)| *k)
                    .collect();
                if slots.is_empty() {
                    continue;
                }
                for chunk in slots.chunks(WIPE_CHUNK) {
                    let seg = QSegment {
                        writer: self.me,
                        vv: VersionVector::new(),
                        records: chunk.iter().map(|k| side.signed[k].clone()).collect(),
                        controls: Vec::new(),
                    };
                    let wire = seal_segment_v3(
                        &olk,
                        &self.vault_id,
                        &c,
                        q_key(&c),
                        &seg,
                        signer.keys,
                        signer.pq,
                    )?;
                    *ticket += 1;
                    self.uploads.insert(
                        *ticket,
                        Flight::Wipe {
                            chain: c,
                            target: t,
                            slots: chunk.to_vec(),
                        },
                    );
                    out.push(PlannedUpload {
                        ticket: *ticket,
                        key: q_key(&c),
                        mbid: mbid.0,
                        token: Zeroizing::new(*keylet_crypto::AeadKey::as_bytes(&mbt)),
                        writer: mailbox_reader_id(&mbt, &self.me),
                        readers: vec![mailbox_reader_id(&mbt, &t)],
                        segment: wire,
                    });
                }
            }
        }
        Ok(())
    }

    /// The server stored the planned upload `ticket`. An unknown ticket does nothing.
    pub fn uploaded(&mut self, ticket: u64, _id: u64) {
        let now = if self.round_ms == 0 {
            self.clock.last().ms()
        } else {
            self.round_ms
        };
        match self.uploads.remove(&ticket) {
            Some(Flight::Old { id, to }) => {
                if let Some(o) = self.old_out.iter_mut().find(|o| o.id == id) {
                    for d in &to {
                        o.to.remove(d);
                    }
                }
                self.old_out.retain(|o| !o.to.is_empty());
            }
            Some(Flight::Q {
                chain,
                key,
                to,
                slots,
                snapshot,
                again,
                fresh,
                last,
            }) => {
                let Some(s) = self.sides.get_mut(&chain) else {
                    return;
                };
                for p in to {
                    s.owed.remove(&p);
                    if again || fresh {
                        let e = s.press.entry(p).or_insert(Press::first(now));
                        if fresh {
                            e.restart(now);
                        }
                        if again {
                            // A re-send that stops halfway is tried again tomorrow.
                            if last && !fresh {
                                e.step = (e.step + 1).min(PRESS_WAITS_MS.len() - 1);
                                e.due_ms = now.saturating_add(e.wait());
                            } else {
                                e.due_ms = now.saturating_add(DAY_MS);
                            }
                        }
                    }
                    if snapshot {
                        s.snap_sent.insert(p);
                    }
                    let sent = s.sent.entry((p, key)).or_default();
                    for (d, q) in &slots {
                        if sent.get(d) < *q {
                            sent.set(*d, *q);
                        }
                    }
                }
            }
            Some(Flight::Answer { chain, to }) => {
                if let Some(s) = self.sides.get_mut(&chain) {
                    for p in to {
                        s.owed.remove(&p);
                        s.answered.insert(p, now);
                    }
                }
            }
            Some(Flight::Control { chain, hlc, to }) => {
                if let Some(o) = self
                    .outbox
                    .iter_mut()
                    .find(|o| o.chain == chain && o.hlc == hlc)
                {
                    for d in &to {
                        o.pending.remove(d);
                    }
                }
                self.outbox.retain(|o| !o.pending.is_empty());
            }
            Some(Flight::Wipe {
                chain,
                target,
                slots,
            }) => {
                self.wipe_sent
                    .entry((chain, target))
                    .or_default()
                    .extend(slots);
            }
            None => {}
        }
    }

    /// The build-note-1.6i part of a saved chain.
    fn take_arrival(&mut self, c: &ChainId, v: &Value) -> Result<(), Error> {
        let bad = || Error::Malformed("cutover state");
        let [waiting, shown, press, answered] = codec::items(v)? else {
            return Err(bad());
        };
        for x in codec::items(waiting)? {
            let [e, m, b] = codec::items(x)? else {
                return Err(bad());
            };
            let e = u32::try_from(codec::int(e)?).map_err(|_| bad())?;
            self.take_record_at(c, codec::bytes(b)?, (e, codec::array(m)?));
        }
        let side = self.sides.get_mut(c).ok_or_else(bad)?;
        for x in codec::items(shown)? {
            let [d, fp, vv] = codec::items(x)? else {
                return Err(bad());
            };
            side.shown.insert(
                codec::array(d)?,
                (codec::array(fp)?, VersionVector::from_value(vv)?),
            );
        }
        for x in codec::items(press)? {
            let [d, due, step] = codec::items(x)? else {
                return Err(bad());
            };
            let step = usize::try_from(codec::int(step)?)
                .ok()
                .filter(|s| *s < PRESS_WAITS_MS.len())
                .ok_or_else(bad)?;
            side.press.insert(
                codec::array(d)?,
                Press {
                    due_ms: codec::int(due)?,
                    step,
                },
            );
        }
        for x in codec::items(answered)? {
            let [d, t] = codec::items(x)? else {
                return Err(bad());
            };
            side.answered.insert(codec::array(d)?, codec::int(t)?);
        }
        Ok(())
    }

    // ---- persistence ------------------------------------------------------------------------

    /// The persisted state (secret: it holds item content; the caller seals it). Chain keys
    /// are not part of it.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let ids = |s: &BTreeSet<DeviceId>| Value::Array(s.iter().map(|d| bytes(d)).collect());
        let list = |l: &[Vec<u8>]| Value::Array(l.iter().map(|b| bytes(b)).collect());
        let vvs = |m: &BTreeMap<DeviceId, VersionVector>| {
            Value::Array(
                m.iter()
                    .map(|(d, v)| Value::Array(vec![bytes(d), v.to_value()]))
                    .collect(),
            )
        };
        let p = self.cut.parts();
        let mut chains = Vec::new();
        for (c, s) in &self.sides {
            let explained = self
                .cut
                .chain(c)
                .map(|ch| ch.explained.clone())
                .unwrap_or_default();
            chains.push(Value::Array(vec![
                bytes(&s.genesis),
                ids(&explained),
                Value::Array(s.snapshot.iter().map(|b| bytes(b)).collect()),
                Value::Array(
                    s.parts
                        .iter()
                        .map(|(i, b)| Value::Array(vec![int(*i), bytes(b)]))
                        .collect(),
                ),
                list(&s.signed.values().cloned().collect::<Vec<_>>()),
                int(s.after_k.get(&q_key(c)).copied().unwrap_or(0)),
                vvs(&s.acks),
                vvs(&s
                    .sent
                    .iter()
                    .filter(|((_, k), _)| *k == q_key(c))
                    .map(|((p, _), v)| (*p, v.clone()))
                    .collect()),
                ids(&s.snap_sent),
                Value::Array(
                    s.ring
                        .iter()
                        .map(|((e, m), vk)| {
                            Value::Array(vec![int(u64::from(*e)), bytes(m), bytes(vk.expose())])
                        })
                        .collect(),
                ),
                Value::Array(
                    s.tags
                        .iter()
                        .map(|((a, q), (e, m))| {
                            Value::Array(vec![bytes(a), int(*q), int(u64::from(*e)), bytes(m)])
                        })
                        .collect(),
                ),
                Value::Array(
                    s.after_k
                        .iter()
                        .filter(|(k, _)| **k != q_key(c))
                        .map(|((e, m), a)| {
                            Value::Array(vec![int(u64::from(*e)), bytes(m), int(*a)])
                        })
                        .collect(),
                ),
                Value::Array(
                    s.sent
                        .iter()
                        .filter(|((_, k), _)| *k != q_key(c))
                        .map(|((p, (e, m)), v)| {
                            Value::Array(vec![bytes(p), int(u64::from(*e)), bytes(m), v.to_value()])
                        })
                        .collect(),
                ),
                Value::Array(vec![
                    Value::Array(
                        s.waiting
                            .values()
                            .flatten()
                            .map(|((e, m), b)| {
                                Value::Array(vec![int(u64::from(*e)), bytes(m), bytes(b)])
                            })
                            .collect(),
                    ),
                    Value::Array(
                        s.shown
                            .iter()
                            .map(|(d, (fp, v))| {
                                Value::Array(vec![bytes(d), bytes(fp), v.to_value()])
                            })
                            .collect(),
                    ),
                    Value::Array(
                        s.press
                            .iter()
                            .map(|(d, p)| {
                                Value::Array(vec![bytes(d), int(p.due_ms), int(p.step as u64)])
                            })
                            .collect(),
                    ),
                    Value::Array(
                        s.answered
                            .iter()
                            .map(|(d, t)| Value::Array(vec![bytes(d), int(*t)]))
                            .collect(),
                    ),
                ]),
            ]));
        }
        let mut v = vec![
            int(STATE_VERSION),
            Value::Array(p.current.iter().map(|c| bytes(c)).collect()),
            Value::Array(p.frozen.iter().map(view_value).collect()),
            Value::Array(p.old_taint.iter().map(ids).collect()),
            Value::Array(chains),
            list(&self.seen.values().cloned().collect::<Vec<_>>()),
            list(&self.invites.values().flatten().cloned().collect::<Vec<_>>()),
            Value::Array(
                self.enrolled_on
                    .iter()
                    .map(|(d, cs)| {
                        Value::Array(vec![
                            bytes(d),
                            Value::Array(cs.iter().map(|c| bytes(c)).collect()),
                        ])
                    })
                    .collect(),
            ),
            Value::Array(
                self.old_out
                    .iter()
                    .map(|o| {
                        Value::Array(vec![
                            int(o.id),
                            bytes(&o.chain),
                            ids(&o.to),
                            Value::Array(o.objects.iter().map(|x| bytes(&x.encode())).collect()),
                        ])
                    })
                    .collect(),
            ),
            Value::Bool(self.deleted),
            int(self.clock.last().0),
            Value::Array(vec![
                Value::Array(
                    self.lock_hwm
                        .iter()
                        .map(|(d, h)| Value::Array(vec![bytes(d), int(h.0)]))
                        .collect(),
                ),
                Value::Array(
                    self.wiped
                        .iter()
                        .map(|(d, w)| {
                            Value::Array(vec![
                                bytes(d),
                                int(w.at_ms),
                                bytes(&w.chain),
                                bytes(&w.wipe.0),
                                int(w.wipe.1),
                            ])
                        })
                        .collect(),
                ),
                Value::Array(
                    self.wipe_sent
                        .iter()
                        .map(|((c, t), set)| {
                            Value::Array(vec![
                                bytes(c),
                                bytes(t),
                                Value::Array(
                                    set.iter()
                                        .map(|(a, q)| Value::Array(vec![bytes(a), int(*q)]))
                                        .collect(),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ]),
        ];
        // F6 answers, only once there are any (state without them keeps its old shape).
        if !p.accepted.is_empty() || !p.refused.is_empty() {
            let chains = |s: &BTreeSet<ChainId>| Value::Array(s.iter().map(|c| bytes(c)).collect());
            v.push(Value::Array(vec![chains(&p.accepted), chains(&p.refused)]));
        }
        Zeroizing::new(keylet_cbor::encode(&Value::Array(v)))
    }

    /// Rebuilds the state from [`QSync::encode`]: every genesis re-verified, every record
    /// re-verified on ingest, every snapshot re-checked. Chain keys come back with
    /// [`QSync::set_chain_keys`].
    pub fn decode(vault_id: VaultId, me: DeviceId, b: &[u8]) -> Result<Self, Error> {
        let bad = || Error::Malformed("cutover state");
        let v = keylet_cbor::decode(b)?;
        let all = codec::items(&v)?;
        let (fixed, control, answers) = match all.len() {
            11 => (&all[..11], None, None),
            12 => (&all[..11], Some(&all[11]), None),
            13 => (&all[..11], Some(&all[11]), Some(&all[12])),
            _ => return Err(bad()),
        };
        let [
            ver,
            cur,
            frozen,
            taint,
            chains,
            seen,
            invites,
            enrolled,
            old_out,
            deleted,
            clock,
        ] = fixed
        else {
            return Err(bad());
        };
        let version = codec::int(ver)?;
        match (version, control) {
            (1, None) | (2 | 3 | STATE_VERSION, Some(_)) => {}
            _ => return Err(bad()),
        }
        let parts = CutoverParts {
            current: opt(cur)?.map(codec::array::<32>).transpose()?,
            frozen: opt(frozen)?.map(view_from).transpose()?,
            old_taint: opt(taint)?.map(id_set).transpose()?,
            accepted: BTreeSet::new(),
            refused: BTreeSet::new(),
        };
        let mut parts = parts;
        if let Some(a) = answers {
            let chain_set = |v: &Value| -> Result<BTreeSet<ChainId>, Error> {
                codec::items(v)?.iter().map(codec::array::<32>).collect()
            };
            let [acc, refd] = codec::items(a)? else {
                return Err(bad());
            };
            parts.accepted = chain_set(acc)?;
            parts.refused = chain_set(refd)?;
        }
        let mut q = Self::new(vault_id, me);
        q.cut = Cutover::restore(me, parts);
        q.clock = Clock::resume(Hlc(codec::int(clock)?));
        q.deleted = matches!(deleted, Value::Bool(true));
        for g in codec::items(seen)? {
            let b = codec::bytes(g)?.to_vec();
            let g = QGenesis::open(&b)?;
            q.seen.insert(g.chain_id(), b);
        }
        for i in codec::items(invites)? {
            let b = codec::bytes(i)?.to_vec();
            let inv = QInvite::decode(&b)?;
            let held = q.invites.entry(inv.chain_id).or_default();
            if held.len() < MAX_INVITES_PER_CHAIN {
                held.push(b);
            }
        }
        for e in codec::items(enrolled)? {
            let [d, cs] = codec::items(e)? else {
                return Err(bad());
            };
            let set = codec::items(cs)?
                .iter()
                .map(codec::array::<32>)
                .collect::<Result<BTreeSet<_>, _>>()?;
            q.enrolled_on.insert(codec::array(d)?, set);
        }
        for o in codec::items(old_out)? {
            let [id, chain, to, objs] = codec::items(o)? else {
                return Err(bad());
            };
            let mut objects = Vec::new();
            for x in codec::items(objs)? {
                objects.push(QObject::decode(codec::bytes(x)?)?.ok_or_else(bad)?);
            }
            let id = codec::int(id)?;
            q.next_out = q.next_out.max(id);
            q.old_out.push(OldOut {
                id,
                chain: codec::array(chain)?,
                to: id_set(to)?,
                objects,
            });
        }
        for ch in codec::items(chains)? {
            let items = codec::items(ch)?;
            let (base, keyed, arrival) = match (items.len(), version) {
                (9, 1 | 2) => (&items[..9], None, None),
                (13, 3) => (&items[..9], Some(&items[9..13]), None),
                (14, STATE_VERSION) => (&items[..9], Some(&items[9..13]), Some(&items[13])),
                _ => return Err(bad()),
            };
            let [
                g,
                explained,
                snap,
                parts,
                signed,
                after,
                acks,
                sent,
                snap_sent,
            ] = base
            else {
                return Err(bad());
            };
            let gb = codec::bytes(g)?.to_vec();
            let g = QGenesis::open(&gb)?;
            let c = g.chain_id();
            q.cut.reopen(&g, id_set(explained)?);
            let k0 = q_key(&c);
            let mut side = Side {
                genesis: gb,
                after_k: BTreeMap::from([(k0, codec::int(after)?)]),
                acks: vv_map(acks)?,
                sent: vv_map(sent)?
                    .into_iter()
                    .map(|(p, v)| ((p, k0), v))
                    .collect(),
                snap_sent: id_set(snap_sent)?,
                ..Side::default()
            };
            let mut tags: BTreeMap<(DeviceId, u64), KeyId> = BTreeMap::new();
            if let Some([ring, tg, afters, sents]) = keyed {
                let key = |e: &Value, m: &Value| -> Result<KeyId, Error> {
                    Ok((
                        u32::try_from(codec::int(e)?).map_err(|_| bad())?,
                        codec::array(m)?,
                    ))
                };
                for x in codec::items(ring)? {
                    let [e, m, k] = codec::items(x)? else {
                        return Err(bad());
                    };
                    let id = key(e, m)?;
                    let vk = VaultKey::from_bytes(codec::array(k)?);
                    if id.0 == 0 || q_vk_commit(&vk, &vault_id, &c, id.0) != id.1 {
                        return Err(bad());
                    }
                    side.ring.insert(id, vk);
                }
                for x in codec::items(tg)? {
                    let [a, n, e, m] = codec::items(x)? else {
                        return Err(bad());
                    };
                    tags.insert((codec::array(a)?, codec::int(n)?), key(e, m)?);
                }
                for x in codec::items(afters)? {
                    let [e, m, a] = codec::items(x)? else {
                        return Err(bad());
                    };
                    side.after_k.insert(key(e, m)?, codec::int(a)?);
                }
                for x in codec::items(sents)? {
                    let [p, e, m, v] = codec::items(x)? else {
                        return Err(bad());
                    };
                    side.sent.insert(
                        (codec::array(p)?, key(e, m)?),
                        VersionVector::from_value(v)?,
                    );
                }
            }
            if let Some(s) = opt(snap)? {
                let s = codec::bytes(s)?.to_vec();
                q.cut.set_snapshot(&c, &s)?;
                side.snapshot = Some(s);
            }
            for p in codec::items(parts)? {
                let [i, b] = codec::items(p)? else {
                    return Err(bad());
                };
                side.parts.insert(codec::int(i)?, codec::bytes(b)?.to_vec());
            }
            q.sides.insert(c, side);
            for r in codec::items(signed)? {
                let b = codec::bytes(r)?;
                let key = crate::qchain::split_qop(b)
                    .ok()
                    .filter(|(op, _, _)| op.epoch != 0)
                    .and_then(|(op, _, _)| tags.get(&(op.device_id, op.seq)).copied())
                    .unwrap_or(k0);
                q.take_record_at(&c, b, key);
            }
            if let Some(a) = arrival {
                q.take_arrival(&c, a)?;
            }
        }
        if let Some(ctl) = control {
            let [hwm, wiped, wipe_sent] = codec::items(ctl)? else {
                return Err(bad());
            };
            for e in codec::items(hwm)? {
                let [d, h] = codec::items(e)? else {
                    return Err(bad());
                };
                q.lock_hwm.insert(codec::array(d)?, Hlc(codec::int(h)?));
            }
            for e in codec::items(wiped)? {
                let [d, at, c, a, n] = codec::items(e)? else {
                    return Err(bad());
                };
                q.wiped.insert(
                    codec::array(d)?,
                    QWipedReport {
                        at_ms: codec::int(at)?,
                        chain: codec::array(c)?,
                        wipe: (codec::array(a)?, codec::int(n)?),
                    },
                );
            }
            for e in codec::items(wipe_sent)? {
                let [c, t, set] = codec::items(e)? else {
                    return Err(bad());
                };
                let mut slots = BTreeSet::new();
                for k in codec::items(set)? {
                    let [a, n] = codec::items(k)? else {
                        return Err(bad());
                    };
                    slots.insert((codec::array(a)?, codec::int(n)?));
                }
                q.wipe_sent
                    .insert((codec::array(c)?, codec::array(t)?), slots);
            }
        }
        Ok(q)
    }
}

fn int(n: u64) -> Value {
    codec::int_value(n)
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

fn opt(x: &Value) -> Result<Option<&Value>, Error> {
    match codec::items(x)? {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        _ => Err(Error::Malformed("cutover state")),
    }
}

fn id_set(v: &Value) -> Result<BTreeSet<DeviceId>, Error> {
    codec::items(v)?.iter().map(codec::array::<16>).collect()
}

fn vv_map(v: &Value) -> Result<BTreeMap<DeviceId, VersionVector>, Error> {
    let mut m = BTreeMap::new();
    for e in codec::items(v)? {
        let [d, vv] = codec::items(e)? else {
            return Err(Error::Malformed("cutover state"));
        };
        m.insert(codec::array(d)?, VersionVector::from_value(vv)?);
    }
    Ok(m)
}

/// The frozen old view (V2: ids, keys, removals; no content).
fn view_value(v: &OldView) -> Value {
    let ids = |s: &BTreeSet<DeviceId>| Value::Array(s.iter().map(|d| bytes(d)).collect());
    Value::Array(vec![
        ids(&v.active),
        Value::Array(
            v.keys
                .iter()
                .map(|(d, k)| Value::Array(vec![bytes(d), bytes(&k.dpk), bytes(&k.dkpk)]))
                .collect(),
        ),
        ids(&v.removed),
        Value::Array(v.removal_records.iter().map(|r| bytes(r)).collect()),
        ids(&v.own_removals),
        Value::Array(
            v.own_purges
                .iter()
                .filter_map(|b| match b {
                    QBody::ItemPurge { item_id } => {
                        Some(Value::Array(vec![int(0), bytes(item_id)]))
                    }
                    QBody::HistoryPurge { scope } => Some(Value::Array(vec![
                        int(1),
                        bytes(
                            &OpBody::HistoryPurge {
                                scope: scope.clone(),
                                admin_sig: None,
                            }
                            .encode(),
                        ),
                    ])),
                    _ => None,
                })
                .collect(),
        ),
        ids(&v.own_wipes),
    ])
}

fn view_from(v: &Value) -> Result<OldView, Error> {
    let bad = || Error::Malformed("frozen view");
    let [
        active,
        keys,
        removed,
        records,
        own_rm,
        own_purges,
        own_wipes,
    ] = codec::items(v)?
    else {
        return Err(bad());
    };
    let mut out = OldView {
        active: id_set(active)?,
        removed: id_set(removed)?,
        own_removals: id_set(own_rm)?,
        own_wipes: id_set(own_wipes)?,
        ..OldView::default()
    };
    for k in codec::items(keys)? {
        let [d, dpk, dkpk] = codec::items(k)? else {
            return Err(bad());
        };
        out.keys.insert(
            codec::array(d)?,
            OldKeys {
                dpk: codec::array(dpk)?,
                dkpk: codec::bytes(dkpk)?.to_vec(),
            },
        );
    }
    for r in codec::items(records)? {
        out.removal_records.push(codec::bytes(r)?.to_vec());
    }
    for p in codec::items(own_purges)? {
        let [t, b] = codec::items(p)? else {
            return Err(bad());
        };
        out.own_purges.push(match codec::int(t)? {
            0 => QBody::ItemPurge {
                item_id: codec::array(b)?,
            },
            1 => match OpBody::decode(OpKind::HistoryPurge, codec::bytes(b)?)? {
                OpBody::HistoryPurge { scope, .. } => QBody::HistoryPurge { scope },
                _ => return Err(bad()),
            },
            _ => return Err(bad()),
        });
    }
    Ok(out)
}

/// A device paired onto a chain by a q `device_add` (V10), as the Devices list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedDevice {
    /// The added device.
    pub device_id: DeviceId,
    /// The device that wrote the add (it handed over ASKq in the Welcome).
    pub sponsor: DeviceId,
    /// When (the add's HLC wall time).
    pub at_ms: u64,
    /// Its sealed `meta` (name, platform, model), empty if none.
    pub meta: Vec<u8>,
}

/// An invitee of the current chain that hasn't enrolled on any chain this device opened (V9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingInvitee {
    /// The invitee.
    pub device_id: DeviceId,
    /// When its 90 days end (genesis HLC + [`JOIN_WINDOW_MS`]); past this, the next password
    /// entry on any member removes it (owner answer: automatically).
    pub deadline_ms: u64,
}

impl QSync {
    /// The genesis key VKq of an opened chain, if this device holds it.
    pub fn genesis_key(&self, c: &ChainId) -> Option<VaultKey> {
        self.sides
            .get(c)
            .and_then(|s| s.vkq.as_ref())
            .map(|k| VaultKey::from_bytes(*k.expose()))
    }

    /// True if this device holds ASKq of chain `c`.
    pub fn has_admin_key(&self, c: &ChainId) -> bool {
        self.sides.get(c).is_some_and(|s| s.ask.is_some())
    }

    /// ASKq of an opened chain, if this device holds it.
    pub fn admin_key(&self, c: &ChainId) -> Option<AdminKeyQ> {
        self.sides
            .get(c)
            .and_then(|s| s.ask.as_ref())
            .map(|a| AdminKeyQ::from_bytes(a.expose(), &self.vault_id))
    }

    /// V9 for the UI: invitees of the current chain not enrolled on any chain this device opened
    /// and not removed, with the end of their 90 days.
    pub fn pending_invitees(&self) -> Vec<PendingInvitee> {
        let Some(c) = self.cut.current() else {
            return Vec::new();
        };
        let Some(ch) = self.cut.chain(&c) else {
            return Vec::new();
        };
        let deadline_ms = ch.info.hlc.ms().saturating_add(JOIN_WINDOW_MS);
        let gone = self.cut.removed_anywhere();
        ch.info
            .invitees
            .keys()
            .filter(|x| **x != self.me && !gone.contains(*x))
            .filter(|x| self.enrolled_anywhere(x).is_none())
            .map(|x| PendingInvitee {
                device_id: *x,
                deadline_ms,
            })
            .collect()
    }

    /// Devices added to chain `c` by a q `device_add` that counts there (the strict rule), with
    /// their sponsor, time and sealed `meta`; the first counting add per device.
    pub fn added_devices(&self, c: &ChainId) -> Vec<AddedDevice> {
        let Some(ch) = self.cut.chain(c) else {
            return Vec::new();
        };
        let reg = ch.reg();
        let mut out: BTreeMap<DeviceId, AddedDevice> = BTreeMap::new();
        for r in ch.records().values() {
            if let QBody::Add {
                device_id, meta, ..
            } = &r.body
                && reg.counts(r)
                && !ch.info.invited(device_id)
            {
                out.entry(*device_id).or_insert_with(|| AddedDevice {
                    device_id: *device_id,
                    sponsor: r.author,
                    at_ms: r.hlc.ms(),
                    meta: meta.clone(),
                });
            }
        }
        out.into_values().collect()
    }

    /// O9 on a q-chain (build note 3e-1): this device has crossed, but the chain it sits on is
    /// out (level 0, e.g. its author was removed) and nothing else eligible holds its keys: it
    /// must re-cut at its next password entry ("Post-quantum protection paused").
    pub fn paused(&self, old: &OldView) -> bool {
        let Some(c) = self.cut.current() else {
            return false;
        };
        if self.cut.removed_anywhere().contains(&self.me) {
            return false;
        }
        match self.cut.choose(old) {
            Decision::Recut | Decision::StartFromOld => true,
            Decision::Move(m) => self.cut.level(old, &c) == 0 && !self.has_keys(&m),
            Decision::Stay | Decision::Confirm(_) => false,
        }
    }

    /// The device a q-chain pairing export adds under the Ed25519 key `dpk` (the joiner finds
    /// its own id there, as the old chain's joiner finds itself in the export). Unverified: the
    /// caller then runs [`QSync::join_sponsored`], which checks everything.
    pub fn export_member(export: &[u8], dpk: &[u8; ED25519_PK_LEN]) -> Result<DeviceId, Error> {
        let bad = || Error::Malformed("q export");
        if export.len() > MAX_Q_EXPORT {
            return Err(bad());
        }
        let v = keylet_cbor::decode(export)?;
        let all = codec::items(&v)?;
        let recs = all.get(3).ok_or_else(bad)?;
        for r in codec::items(recs)? {
            let b = codec::bytes(r)?;
            let Ok((op, _, _)) = crate::qchain::split_qop(b) else {
                continue;
            };
            if op.kind != OpKind::DeviceAdd.code() {
                continue;
            }
            if let Ok((
                QBody::Add {
                    device_id, dpk: k, ..
                },
                _,
            )) = QBody::decode(&op)
                && k == *dpk
            {
                return Ok(device_id);
            }
        }
        Err(Error::Malformed("not added to the chain"))
    }
}

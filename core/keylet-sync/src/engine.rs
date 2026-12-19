//! The sync engine (ADR 0003 §2-§6): local ops, gossip receipt, registry rebuilds and
//! compaction. A removed device is outside causal stability, so after compaction it may stop
//! converging; that is intended: peers refuse it and VK rotation cuts it off (ADR 0003 §6).
//! All time is passed in as `now_ms`; nothing reads the system clock.

use crate::{
    Error,
    caps::{self, Capability, DeviceCaps},
    control::{Control, ControlState, SignedControl, WipedReport},
    hlc::{Clock, DRIFT_LIMIT_MS, Hlc},
    mailbox::{
        HeldSegment, MAX_CONTROLS, MAX_READERS, MAX_SEGMENT, MailboxState, Segment, open_segment,
        seal_control_segment, seal_segment,
    },
    op::{
        DeviceRecord, MAX_DELIVERIES, MAX_PURGE_ITEMS, MAX_RECORD, OP_V2_MIN_PROTOCOL, OP_VERSION,
        OP_VERSION_2, Op, OpBody, OpSig, OpenError, OpenedRecord, PurgeScope, RecordExt,
        open_record_ring, seal_record_v, split_record,
    },
    persist::{Delta, Restore, SyncState},
    registry::{Anchor, Registry},
    ring::{KeyId, KeyRing, MAX_RING},
    state::{
        Floors, HISTORY_FIELD_MIN, HistoryPolicy, ItemState, SETTINGS_ITEM_ID, SecretValue, Write,
        WriteId,
    },
    vv::VersionVector,
};
use keylet_cbor::Value;
use keylet_crypto::{
    AdminKey, AeadKey, DeviceId, DeviceKeys, ED25519_PK_LEN, ItemId, MAX_DELIVERY_KEYS, Mbid, Mbt,
    Olk, SealedKind, VaultId, VaultKey, XWingPublicKey, aad, mailbox_reader_id, open_sealed,
    open_vk_delivery, seal_to, seal_vk_delivery, verify_admin, vk_commit,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

mod archive;
pub use archive::Archive;

/// Identifies a password change: `(hlc, author, seq)`, ordered so the highest wins.
pub type ChangeKey = (Hlc, DeviceId, u64);

/// A password change that counts, lists this device and is above its applied marker
/// (ADR 0003 §13).
pub struct PendingPasswordChange {
    /// The change's key.
    pub key: ChangeKey,
    /// The device that authored it.
    pub author: DeviceId,
    /// The opened delivery payload; `None` if it did not open.
    pub payload: Option<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for PendingPasswordChange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingPasswordChange")
            .field("key", &self.key)
            .field("author", &self.author)
            .field("payload", &self.payload.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Most unverified records kept waiting for a gap or an unknown device.
pub const MAX_PENDING: usize = 16_384;

/// Why a device is flagged for the user.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceFlags {
    /// It signed two different records for one `(device, seq)`.
    pub equivocation: bool,
    /// It sent an HLC more than 24 h ahead of local time.
    pub clock_drift: bool,
}

/// Outcome of one [`Engine::receive`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiveReport {
    /// Records verified and added to the log.
    pub accepted: usize,
    /// Records we already had (or that compaction already folded).
    pub duplicates: usize,
    /// Garbage, bad signatures, overflow of the pending queue.
    pub invalid: usize,
    /// Well-formed records no key we hold opens (dropped; the peer resends them).
    pub no_key: usize,
    /// Records now waiting for a gap or an unknown device.
    pub pending: usize,
    /// Keys newly inserted into the ring by deliveries.
    pub keys_added: usize,
    /// Devices newly flagged for equivocation.
    pub equivocations: Vec<DeviceId>,
    /// Devices newly flagged for clock drift.
    pub clock_drift: Vec<DeviceId>,
    /// A device op changed the registry.
    pub registry_changed: bool,
    /// Item state was rebuilt from base and valid ops (a retraction or reinstatement).
    pub items_rebuilt: bool,
    /// An accepted `LockAll` (ADR 0008 §2): the sender of the newest one. The caller saves,
    /// then locks.
    pub lock_from: Option<DeviceId>,
    /// Removed devices whose `wiped` report was accepted.
    pub wiped: Vec<DeviceId>,
}

/// A wipe order that counts (ADR 0008 §3): an admin-signed `device_wipe` by an in-author naming
/// an admin-signed in-remove of the same device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WipeOrder {
    /// The device to wipe.
    pub target: DeviceId,
    /// `(author, seq)` of the remove it names.
    pub remove: (DeviceId, u64),
    /// `(author, seq)` of the `device_wipe`.
    pub wipe: (DeviceId, u64),
    /// HLC of the `device_wipe`.
    pub hlc: Hlc,
}

/// Where a removed device's wipe stands, in this device's view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WipeStatus {
    /// No wipe order counts for it.
    None,
    /// Ordered, no report yet; `since_ms` is the order's HLC wall time.
    Pending {
        /// When the first counting order was authored.
        since_ms: u64,
    },
    /// The device reported that it wiped itself (it could forge this if its DSK leaked).
    Reported {
        /// When it reported.
        at_ms: u64,
    },
}

/// What [`Engine::lock_all`] queued.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockAllQueued {
    /// Active peers confirmed to understand `LockAll`.
    pub recipients: usize,
    /// Active peers not confirmed yet (they get it with this device's v2 announcement if they
    /// are new enough; an older version ignores it).
    pub unconfirmed: usize,
}

/// A sender may send one `LockAll` per this many ms; a receiver accepts one per sender per this.
pub const LOCK_ALL_INTERVAL_MS: u64 = 30_000;
/// A `LockAll` older than the receiver's last unlock by more than this is stale.
pub const LOCK_ALL_WINDOW_MS: u64 = 10 * 60 * 1000;
/// A queued `LockAll` not uploaded within this long is dropped.
const OUTBOX_TTL_MS: u64 = 10 * 60 * 1000;
/// A wipe-pending device is addressed for this long after the order (the server's segment TTL).
pub const WIPE_DELIVERY_MS: u64 = 90 * 24 * 60 * 60 * 1000;

/// A control message waiting for upload, with the peers it hasn't reached yet.
struct Outgoing {
    wire: Vec<u8>,
    hlc: Hlc,
    pending: BTreeSet<DeviceId>,
}

/// Per-device `(lowest, highest)` seqs a segment covers.
type Ranges = BTreeMap<DeviceId, (u64, u64)>;

/// What a planned upload carries, so its confirmation updates the right state.
enum Flight {
    /// Op records (and our VV) for active peers.
    Records,
    /// A v2 segment: the announcement to `hello`, and outbox entries (by HLC) to readers.
    Control {
        hello: Vec<DeviceId>,
        controls: Vec<(Hlc, Vec<DeviceId>)>,
    },
    /// Device ops for a wipe-pending device.
    Wipe { target: DeviceId },
}

/// One vault key as the log describes it (ADR 0003 §12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Author of the earliest op naming this key (the genesis device for the genesis key).
    pub author: DeviceId,
    /// Seq of that op (0 for the genesis key).
    pub seq: u64,
    /// HLC of that op (0 for the genesis key).
    pub hlc: Hlc,
    /// The key counts: its rotation is accepted and its epoch chain is dense.
    pub valid: bool,
    /// This device's ring holds the key.
    pub held: bool,
    /// Valid and at least one holder is active.
    pub live: bool,
    /// Devices known (from the log) to hold the key.
    pub holders: BTreeSet<DeviceId>,
}

/// The key candidates derived from the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyView {
    /// The genesis key.
    pub genesis: KeyId,
    /// Every candidate by id.
    pub candidates: BTreeMap<KeyId, Candidate>,
    /// The highest epoch with a live candidate (the genesis epoch if none).
    pub e_max: u32,
    /// Some live candidate at `e_max` has a known holder that is no longer active.
    pub tainted: bool,
}

/// What [`Engine::maintain_keys`] authored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyActions {
    /// Every record authored, in order.
    pub records: Vec<Vec<u8>>,
    /// A rotation was authored.
    pub rotated: bool,
    /// Number of `vk_grant` ops authored.
    pub grants: usize,
}

/// What a sponsor hands a joining device.
#[derive(Clone, Debug)]
pub struct Export {
    /// The sponsor's version vector (covers the base and every record).
    pub base_vv: VersionVector,
    /// The compacted base items.
    pub base_items: Vec<ItemState>,
    /// Every record the sponsor holds, pending ones included.
    pub records: Vec<Vec<u8>>,
    /// Every vault key the sponsor holds.
    pub ring: KeyRing,
    /// The trust anchor the sponsor works under.
    pub anchor: Anchor,
}

struct Held {
    record: Vec<u8>,
    /// `None` for a verified record whose op does not decode: counted, forwarded, no effect.
    op: Option<Op>,
    dpk: [u8; ED25519_PK_LEN],
    /// Item ops only: counts under the current registry.
    effective: bool,
}

#[allow(clippy::large_enum_variant)] // transient, never stored
impl Held {
    fn is_item_op(&self) -> bool {
        self.op.as_ref().is_some_and(|o| o.body.is_item_op())
    }

    /// Item ops and history purges: ops whose effect depends on the registry (`effective`).
    fn tracks_effect(&self) -> bool {
        self.op
            .as_ref()
            .is_some_and(|o| o.body.is_item_op() || o.body.is_history_purge())
    }
}

enum Step {
    Accepted,
    Done,
    Wait(OpenedRecord),
}

/// One device's view of one vault.
pub struct Engine {
    vault_id: VaultId,
    ring: KeyRing,
    write_key: KeyId,
    id: DeviceId,
    keys: DeviceKeys,
    anchor: Anchor,
    clock: Clock,
    vv: VersionVector,
    registry: Registry,
    log: BTreeMap<(DeviceId, u64), Held>,
    pending: Vec<OpenedRecord>,
    base: BTreeMap<ItemId, ItemState>,
    items: BTreeMap<ItemId, ItemState>,
    acks: BTreeMap<DeviceId, VersionVector>,
    flags: BTreeMap<DeviceId, DeviceFlags>,
    /// Log keys the store already holds.
    saved_log: BTreeSet<(DeviceId, u64)>,
    /// SHA-256 of every pending record the store already holds.
    saved_pending: BTreeSet<[u8; 32]>,
    /// Base items changed since they were last persisted.
    dirty_base: BTreeSet<ItemId>,
    /// Key ops (by author and seq) with an entry left out for now. In memory only.
    skipped: BTreeMap<(DeviceId, u64), Skip>,
    /// Unsure keys taken this session, by the author of the key op that delivered them.
    unsure_taken: BTreeMap<DeviceId, usize>,
    /// Deliveries already decapsulated this session.
    opened: BTreeSet<(DeviceId, u64)>,
    /// The highest password change this device applied or authored.
    pw_marker: Option<ChangeKey>,
    /// Keylet Sync state per mailbox (ADR 0003 §14), persisted as sync state key 6.
    mailboxes: BTreeMap<KeyId, MailboxState>,
    /// SHA-256 of the normalized URL of the server the mailbox state belongs to; unknown if `None`.
    mailbox_server: Option<[u8; 32]>,
    /// Uploads planned and not yet confirmed, by ticket. In memory only.
    uploads: BTreeMap<u64, InFlight>,
    next_ticket: u64,
    /// Behave like a build from before ADR 0010 B (tests only).
    legacy_history: bool,
    /// Control-message and wipe state (sync state key 7).
    control: ControlState,
    /// `LockAll` messages to upload. In memory only.
    outbox: Vec<Outgoing>,
    /// When this engine was unlocked (ms); a `LockAll` from well before is stale.
    unlocked_at_ms: u64,
    /// When this device last queued a `LockAll`. In memory only.
    last_lock_sent_ms: Option<u64>,
    /// Behave like a build from before ADR 0008 (tests only): 0x18 is an unknown kind and v2
    /// segments don't decode.
    legacy_wipe: bool,
    /// What the purges that count have removed (ADR 0010 C/D), derived from the log in
    /// `rebuild_items`. The view applies all of them.
    floors: Floors,
    /// The floors of the stable purges the base rows were last normalized under. In memory
    /// only: a restart normalizes once more.
    base_floors: Floors,
    /// Behave like a build from before ADR 0010 C/D (tests only): 0x17 is an unknown kind.
    legacy_purge: bool,
    /// Rows were rewritten or records dropped under a purge: the store should checkpoint and
    /// truncate its write-ahead log (ADR 0010 C).
    checkpoint_due: bool,
    /// Published caps per device (ADR 0013 B3), derived from the log and the registry.
    caps: BTreeMap<DeviceId, DeviceCaps>,
    /// What this device publishes instead of [`caps::own`] (tests only).
    caps_override: Option<(u16, Vec<u8>, Vec<u8>)>,
    /// Behave like a build from before ADR 0013 Phase 2 (tests only): 0x1C is an unknown kind,
    /// a device record with keys 7 and up does not decode, and an op v2 record fails its
    /// signature check (the last 64 bytes are taken as an Ed25519 signature).
    legacy_caps: bool,
    /// The old chain's archive state after a clean cutover (ADR 0013 step 3c). In memory only:
    /// the caller sets it from the cutover state on every load. Default: a live chain.
    archive: Archive,
}

/// An upload handed to the platform that has no server id yet.
struct InFlight {
    key: KeyId,
    readers: Vec<DeviceId>,
    ranges: BTreeMap<DeviceId, (u64, u64)>,
    vv: VersionVector,
    what: Flight,
}

/// One mailbox to read (ADR 0003 §14): where it is, how to authenticate and where we left off.
#[derive(Clone)]
pub struct MailboxRef {
    /// The ring key this mailbox belongs to.
    pub key: KeyId,
    /// The mailbox address.
    pub mbid: [u8; 16],
    /// The bearer token (secret).
    pub token: Zeroizing<[u8; 32]>,
    /// This device's reader id in the mailbox.
    pub rid: [u8; 16],
    /// The last segment id already read and acked.
    pub after: u64,
}

impl MailboxRef {
    /// The `Authorization` header value: `Bearer ` and the base64url (no padding) token.
    pub fn authorization(&self) -> String {
        format!("Bearer {}", crate::mailbox::base64url_nopad(&*self.token))
    }

    /// The mailbox address as 32 lowercase hex characters (the URL path segment).
    pub fn mbid_hex(&self) -> String {
        crate::mailbox::hex_lower(&self.mbid)
    }
}

impl core::fmt::Debug for MailboxRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MailboxRef")
            .field("key", &self.key)
            .field("mbid", &self.mbid)
            .field("token", &"[redacted]")
            .field("rid", &self.rid)
            .field("after", &self.after)
            .finish()
    }
}

/// What one mailbox GET returned.
#[derive(Clone, Debug)]
pub struct Download {
    /// The mailbox's ring key.
    pub key: KeyId,
    /// Ids of our own segments the server still holds there.
    pub held: Vec<u64>,
    /// Segments addressed to us, as `(id, sealed bytes)`.
    pub segments: Vec<(u64, Vec<u8>)>,
}

/// One segment to POST.
#[derive(Clone)]
pub struct PlannedUpload {
    /// Pass back to [`Engine::mailbox_uploaded`] with the server's segment id.
    pub ticket: u64,
    /// The mailbox's ring key.
    pub key: KeyId,
    /// The mailbox address.
    pub mbid: [u8; 16],
    /// The bearer token (secret).
    pub token: Zeroizing<[u8; 32]>,
    /// This device's reader id (the writer field of the request).
    pub writer: [u8; 16],
    /// Reader ids the segment is addressed to (1 to 255).
    pub readers: Vec<[u8; 16]>,
    /// The sealed segment.
    pub segment: Vec<u8>,
}

impl PlannedUpload {
    /// The `Authorization` header value for the upload.
    pub fn authorization(&self) -> String {
        format!("Bearer {}", crate::mailbox::base64url_nopad(&*self.token))
    }

    /// The mailbox address as 32 lowercase hex characters (the URL path segment).
    pub fn mbid_hex(&self) -> String {
        crate::mailbox::hex_lower(&self.mbid)
    }
}

impl core::fmt::Debug for PlannedUpload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PlannedUpload")
            .field("ticket", &self.ticket)
            .field("key", &self.key)
            .field("readers", &self.readers.len())
            .field("segment", &self.segment.len())
            .finish_non_exhaustive()
    }
}

/// Most keys taken per session from one deliverer while their candidate is not valid
/// (ADR 0003 §12).
const MAX_UNSURE_PER_DELIVERER: usize = 64;

/// Why a key op's entries were left out, so it is retried only when that can change.
#[derive(Default)]
struct Skip {
    /// Entries no `vk_rotate` in the log names yet.
    unnamed: BTreeSet<KeyId>,
    /// An entry was left out for the ring or unsure budget.
    budget: bool,
}

/// What a key op addressed to us carries.
struct KeyOp {
    author: DeviceId,
    seq: u64,
    delivery: Vec<u8>,
    expected: Vec<KeyId>,
}

fn record_hash(record: &[u8]) -> [u8; 32] {
    Sha256::digest(record).into()
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("id", &self.id)
            .field("vv", &self.vv)
            .finish_non_exhaustive()
    }
}

fn apply_op(items: &mut BTreeMap<ItemId, ItemState>, op: &Op, policy: &HistoryPolicy) {
    match &op.body {
        OpBody::ItemPut { item_id, writes } => {
            let st = items
                .entry(*item_id)
                .or_insert_with(|| ItemState::new(*item_id));
            for (f, v) in writes {
                st.put_with(
                    *f,
                    Write::new(op.hlc, op.device_id, v.get().clone()),
                    policy,
                );
            }
        }
        OpBody::ItemPurge { item_id } => items
            .entry(*item_id)
            .or_insert_with(|| ItemState::new(*item_id))
            .purge(),
        _ => {}
    }
}

/// True for an item op on the settings item.
fn touches_settings(op: &Op) -> bool {
    matches!(&op.body, OpBody::ItemPut { item_id, .. } | OpBody::ItemPurge { item_id } if *item_id == SETTINGS_ITEM_ID)
}

impl Engine {
    fn blank(
        vault_id: VaultId,
        id: DeviceId,
        anchor: Anchor,
        keys: DeviceKeys,
        vk: VaultKey,
        epoch: u32,
    ) -> Result<Self, Error> {
        let mut ring = KeyRing::new(vault_id);
        let write_key = ring.insert(epoch, vk)?;
        Ok(Self::blank_with_ring(
            vault_id, id, anchor, keys, ring, write_key,
        ))
    }

    fn blank_with_ring(
        vault_id: VaultId,
        id: DeviceId,
        anchor: Anchor,
        keys: DeviceKeys,
        ring: KeyRing,
        write_key: KeyId,
    ) -> Self {
        Self {
            vault_id,
            ring,
            write_key,
            id,
            keys,
            anchor,
            clock: Clock::new(),
            vv: VersionVector::new(),
            registry: Registry::replay(&anchor, &[]),
            log: BTreeMap::new(),
            pending: Vec::new(),
            base: BTreeMap::new(),
            items: BTreeMap::new(),
            acks: BTreeMap::new(),
            flags: BTreeMap::new(),
            saved_log: BTreeSet::new(),
            saved_pending: BTreeSet::new(),
            dirty_base: BTreeSet::new(),
            skipped: BTreeMap::new(),
            unsure_taken: BTreeMap::new(),
            opened: BTreeSet::new(),
            pw_marker: None,
            mailboxes: BTreeMap::new(),
            mailbox_server: None,
            uploads: BTreeMap::new(),
            next_ticket: 0,
            legacy_history: false,
            control: ControlState::default(),
            outbox: Vec::new(),
            unlocked_at_ms: 0,
            last_lock_sent_ms: None,
            legacy_wipe: false,
            floors: Floors::none(),
            base_floors: Floors::none(),
            legacy_purge: false,
            checkpoint_due: false,
            caps: BTreeMap::new(),
            caps_override: None,
            legacy_caps: false,
            archive: Archive::default(),
        }
    }

    /// Creates a vault with a random device id. This device is the genesis; `device_add(self)`
    /// is seq 1. `admin_pk` is the vault's admin public key (`None` for a vault that has none
    /// yet: it can't add or remove devices).
    pub fn create_vault(
        vault_id: VaultId,
        keys: DeviceKeys,
        vk: VaultKey,
        epoch: u32,
        admin_pk: Option<[u8; ED25519_PK_LEN]>,
        kdf: Value,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let id = keylet_crypto::random_bytes::<16>()?;
        Self::create_vault_with_id(vault_id, id, keys, vk, epoch, admin_pk, kdf, now_ms)
    }

    /// Like [`Engine::create_vault`] with a caller-chosen device id (tests need determinism).
    /// `kdf` is the genesis device record's KDF parameters map (ADR 0003 §13).
    #[allow(clippy::too_many_arguments)]
    pub fn create_vault_with_id(
        vault_id: VaultId,
        device_id: DeviceId,
        keys: DeviceKeys,
        vk: VaultKey,
        epoch: u32,
        admin_pk: Option<[u8; ED25519_PK_LEN]>,
        kdf: Value,
        now_ms: u64,
    ) -> Result<Self, Error> {
        Self::create_vault_with_meta(
            vault_id,
            device_id,
            keys,
            vk,
            epoch,
            admin_pk,
            kdf,
            Vec::new(),
            now_ms,
        )
    }

    /// Like [`Engine::create_vault_with_id`] with the genesis device record's `meta` (an opaque,
    /// already sealed device-metadata envelope; empty for none).
    #[allow(clippy::too_many_arguments)]
    pub fn create_vault_with_meta(
        vault_id: VaultId,
        device_id: DeviceId,
        keys: DeviceKeys,
        vk: VaultKey,
        epoch: u32,
        admin_pk: Option<[u8; ED25519_PK_LEN]>,
        kdf: Value,
        meta: Vec<u8>,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let dpk = keys.dpk();
        let anchor = Anchor {
            genesis_id: device_id,
            genesis_dpk: dpk,
            admin_pk,
        };
        let mut e = Self::blank(vault_id, device_id, anchor, keys, vk, epoch)?;
        e.unlocked_at_ms = now_ms;
        let record = DeviceRecord {
            device_id,
            dpk,
            dkpk: e.keys.dkpk().as_bytes().to_vec(),
            npk: e.keys.npk(),
            kdf,
            meta,
            ext: Default::default(),
        };
        e.author(
            OpBody::DeviceAdd {
                record,
                admin_sig: None,
            },
            now_ms,
        )?;
        Ok(e)
    }

    /// Joins from a sponsor's export. The joiner's own `device_add` (made by the sponsor with
    /// [`Engine::add_device`]) must be in it; the device id is found by matching our DPK.
    #[allow(clippy::too_many_arguments)]
    pub fn join(
        vault_id: VaultId,
        anchor: Anchor,
        keys: DeviceKeys,
        vk: VaultKey,
        epoch: u32,
        export: &Export,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let write_key = (epoch, keylet_crypto::vk_commit(&vk, &vault_id, epoch));
        if export.ring.vault_id() != &vault_id || !export.ring.contains(&write_key) {
            return Err(Error::Malformed("export ring"));
        }
        let mut e = Self::blank_with_ring(
            vault_id,
            [0; 16],
            anchor,
            keys,
            export.ring.clone(),
            write_key,
        );
        e.vv = export.base_vv.clone();
        for it in &export.base_items {
            for (_, reg) in it.fields() {
                for w in reg.writes() {
                    e.clock.observe(w.hlc, now_ms);
                }
            }
            e.base.insert(*it.item_id(), it.clone());
        }
        e.items = e.base.clone();
        e.dirty_base = e.base.keys().copied().collect();
        e.unlocked_at_ms = now_ms;
        e.receive_inner(&export.records, now_ms, true);
        let mine = e.keys.dpk();
        let id = e
            .registry
            .known()
            .find(|(_, en)| {
                en.dpk == Some(mine) && en.trusted && !en.removed && en.record.is_some()
            })
            .map(|(id, _)| *id)
            .ok_or(Error::NotAdded)?;
        e.id = id;
        e.refresh_write_key();
        Ok(e)
    }

    /// Rebuilds an engine from what a store persisted (ADR 0003 §10). Every stored record is
    /// re-opened and its signature re-verified as in [`Engine::join`]. Fails with
    /// [`Error::Malformed`] if the stored data is inconsistent: a duplicate base item, a
    /// record that fails verification, a log record that does not end up in the log byte for
    /// byte, or a pending record at or below the version vector.
    pub fn restore(r: Restore, keys: DeviceKeys, vk: VaultKey, now_ms: u64) -> Result<Self, Error> {
        let mut ring = r.state.ring.unwrap_or_else(|| KeyRing::new(r.vault_id));
        if ring.vault_id() != &r.vault_id {
            return Err(Error::Malformed("key ring"));
        }
        let write_key = ring.insert(r.epoch, vk)?;
        let mut e = Self::blank_with_ring(r.vault_id, r.device_id, r.anchor, keys, ring, write_key);
        e.vv = r.state.vv;
        e.clock = Clock::resume(r.state.clock);
        e.acks = r.state.acks;
        e.flags = r.state.flags;
        e.pw_marker = r.state.pw_marker;
        e.mailboxes = r.state.mailboxes;
        e.mailbox_server = r.state.mailbox_server;
        e.control = r.state.control;
        e.unlocked_at_ms = now_ms;
        for it in r.base {
            if e.base.insert(*it.item_id(), it).is_some() {
                return Err(Error::Malformed("base"));
            }
        }
        e.items = e.base.clone();
        let mut stored_log = BTreeSet::new();
        let mut expected = Vec::with_capacity(r.log.len());
        for rec in &r.log {
            let (d, s, _) = split_record(rec).map_err(|_| Error::Malformed("stored record"))?;
            stored_log.insert((d, s));
            expected.push(((d, s), rec));
        }
        let mut all = r.log.clone();
        all.extend(r.pending.iter().cloned());
        let rep = e.receive_inner(&all, now_ms, true);
        // Re-absorbing remote HLCs above used a different `now` than when they first arrived;
        // the stored clock is the truth.
        e.clock = Clock::resume(r.state.clock);
        if rep.invalid > 0 || rep.no_key > 0 {
            return Err(Error::Malformed("stored record"));
        }
        for (k, rec) in expected {
            if e.log.get(&k).is_none_or(|h| h.record != *rec) {
                return Err(Error::Malformed("stored record"));
            }
        }
        if e.pending.iter().any(|p| p.seq <= e.vv.get(&p.device_id)) {
            return Err(Error::Malformed("stored record"));
        }
        e.saved_log = stored_log;
        e.saved_pending = r.pending.iter().map(|p| record_hash(p)).collect();
        Ok(e)
    }

    /// This device's id.
    pub fn device_id(&self) -> &DeviceId {
        &self.id
    }

    /// This device's keys (the Ed25519 half of a q-chain `HSig`, ADR 0013 step 3e).
    pub fn device_keys(&self) -> &DeviceKeys {
        &self.keys
    }

    /// The server the mailbox state is bound to ([`Engine::mailbox_bind_server`]), if any.
    pub fn mailbox_server(&self) -> Option<[u8; 32]> {
        self.mailbox_server
    }

    /// The vault id.
    pub fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// Our public device record (what a sponsor would pass to [`Engine::add_device`]).
    pub fn own_record(&self, kdf: Value, meta: Vec<u8>) -> DeviceRecord {
        DeviceRecord {
            device_id: self.id,
            dpk: self.keys.dpk(),
            dkpk: self.keys.dkpk().as_bytes().to_vec(),
            npk: self.keys.npk(),
            kdf,
            meta,
            ext: Default::default(),
        }
    }

    // ---- local ops -------------------------------------------------------------------

    pub(crate) fn require_active(&self) -> Result<(), Error> {
        if !self.registry.is_active(&self.id) {
            Err(Error::NotActive)
        } else if self.registry.dpk(&self.id) != Some(self.keys.dpk()) {
            Err(Error::KeyMismatch)
        } else {
            Ok(())
        }
    }

    /// The log key of the write key, for sealing exports.
    pub(crate) fn olk(&self) -> Olk {
        Olk::derive(self.write_vk(), &self.vault_id, self.write_key.0)
    }

    /// Every key this device holds.
    pub fn key_ring(&self) -> &KeyRing {
        &self.ring
    }

    /// The key this device seals new records with.
    pub fn write_key(&self) -> KeyId {
        self.write_key
    }

    /// The write key itself.
    pub fn write_vk(&self) -> &VaultKey {
        self.ring
            .get(&self.write_key)
            .expect("the write key is always in the ring")
    }

    /// Signs with this device's DSK.
    pub(crate) fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.keys.sign(msg)
    }

    /// True if this device is active and its keys match its registered key, so local edits
    /// can be authored.
    pub fn can_author(&self) -> bool {
        self.require_active().is_ok()
    }

    /// Signs, seals, logs and applies a local op; returns its record.
    fn author(&mut self, body: OpBody, now_ms: u64) -> Result<Vec<u8>, Error> {
        self.author_with(body, self.write_key, None, now_ms)
    }

    /// Like [`Engine::author`], sealed under ring key `key` (key ops use the genesis key).
    fn author_under(&mut self, body: OpBody, key: KeyId, now_ms: u64) -> Result<Vec<u8>, Error> {
        self.author_with(body, key, None, now_ms)
    }

    /// Authors an op; a device op is signed with `admin` once its seq and HLC are fixed.
    fn author_with(
        &mut self,
        body: OpBody,
        key: KeyId,
        admin: Option<&AdminKey>,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        let olk = self.ring.olk(&key).ok_or(Error::Malformed("key"))?;
        let seq = self
            .vv
            .get(&self.id)
            .checked_add(1)
            .ok_or(Error::SeqOverflow)?;
        let clock_before = self.clock;
        let mut hlc = self.clock.tick(now_ms);
        if matches!(body, OpBody::PasswordChange { .. }) {
            // Concurrent changes resolve by key, so a change must sort above every change we
            // hold (ADR 0003 §13). The clock itself is untouched.
            let top = self
                .log
                .values()
                .filter_map(|h| h.op.as_ref())
                .filter(|o| matches!(o.body, OpBody::PasswordChange { .. }))
                .map(|o| o.hlc)
                .max();
            if let Some(top) = top {
                hlc = hlc.max(Hlc(top.0.saturating_add(1)));
            }
        }
        if body.is_device_op() {
            // Registry replay orders adds by HLC, but absorption of remote clocks is
            // capped, so a device op must sort after every device op we hold. Only device ops
            // get the bump; the clock (and so item HLCs) is untouched.
            let top = self
                .log
                .values()
                .filter_map(|h| h.op.as_ref())
                .filter(|o| o.body.is_device_op())
                .map(|o| o.hlc)
                .max();
            if let Some(top) = top {
                hlc = hlc.max(Hlc(top.0.saturating_add(1)));
            }
        }
        let mut op = Op {
            vault_id: self.vault_id,
            epoch: key.0,
            device_id: self.id,
            seq,
            hlc,
            body,
        };
        if let OpBody::HistoryPurge { scope, .. } = &mut op.body {
            // The floor is the op's own HLC (ADR 0010 C review, fix 3); a field floor names a
            // write we already hold, so it is below the HLC just issued.
            match scope {
                PurgeScope::All { floor } | PurgeScope::Items { floor, .. } => *floor = hlc,
                PurgeScope::Field { .. } => {}
            }
        }
        if let (Some(admin), Some(msg)) = (admin, op.admin_message()) {
            let sig = Some(admin.sign(&msg));
            if let OpBody::DeviceAdd { admin_sig, .. }
            | OpBody::DeviceRemove { admin_sig, .. }
            | OpBody::DeviceWipe { admin_sig, .. }
            | OpBody::PasswordChange { admin_sig, .. }
            | OpBody::HistoryPurge { admin_sig, .. } = &mut op.body
            {
                *admin_sig = sig;
            }
        }
        // Op v2 only once every active device reads it (ADR 0013 P2-3).
        let version = self.op_write_version();
        let record = match seal_record_v(&olk, &self.keys, &op, version) {
            Ok(r) if r.len() <= MAX_RECORD => r,
            Ok(_) => {
                self.clock = clock_before;
                return Err(Error::RecordTooLarge);
            }
            Err(e) => {
                self.clock = clock_before;
                return Err(e);
            }
        };
        let opened = OpenedRecord {
            record: record.clone(),
            device_id: self.id,
            seq,
            epoch: key.0,
            op_bytes: op.encode_v(version),
            sig: if version == OP_VERSION_2 {
                OpSig::V2(keylet_crypto::SigBlock::ed25519([0; 64]))
            } else {
                OpSig::V1([0; 64])
            },
        };
        let mut rep = ReceiveReport::default();
        self.accept(opened, Some(op), self.keys.dpk(), 0, false, &mut rep);
        Ok(record)
    }

    /// Writes fields of an item (`Null` clears). Returns the new record.
    pub fn put(
        &mut self,
        item_id: ItemId,
        writes: Vec<(u64, Value)>,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        self.require_live()?;
        if writes.is_empty() {
            return Err(Error::Malformed("empty item_put"));
        }
        let mut writes = writes;
        writes.sort_by_key(|(f, _)| *f);
        if writes.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::Malformed("duplicate field"));
        }
        for (_, v) in &writes {
            // Peers must be able to decode what we send.
            if keylet_cbor::decode(&keylet_cbor::encode(v)).as_ref() != Ok(v) {
                return Err(Error::Malformed("value"));
            }
        }
        let writes = writes
            .into_iter()
            .map(|(f, v)| (f, SecretValue::new(v)))
            .collect();
        self.author(OpBody::ItemPut { item_id, writes }, now_ms)
    }

    /// Purges an item everywhere.
    pub fn purge(&mut self, item_id: ItemId, now_ms: u64) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        self.require_live()?;
        self.author(OpBody::ItemPurge { item_id }, now_ms)
    }

    /// Removes replaced values from the history of every item (ADR 0010 C): everything that
    /// was already replaced at this op's own HLC. Needs the admin key. Current values and the
    /// settings item are untouched.
    pub fn history_purge_all(&mut self, admin: &AdminKey, now_ms: u64) -> Result<Vec<u8>, Error> {
        self.purge_history(PurgeScope::All { floor: Hlc(0) }, admin, now_ms)
    }

    /// Like [`Engine::history_purge_all`] for 1 to [`MAX_PURGE_ITEMS`] items.
    pub fn history_purge_items(
        &mut self,
        ids: &[ItemId],
        admin: &AdminKey,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        let mut ids = ids.to_vec();
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() || ids.len() > MAX_PURGE_ITEMS || ids.contains(&SETTINGS_ITEM_ID) {
            return Err(Error::Malformed("purge items"));
        }
        self.purge_history(PurgeScope::Items { floor: Hlc(0), ids }, admin, now_ms)
    }

    /// Removes from one field's history the write `write` and every older replaced write
    /// (ADR 0010 D). `write` must be a write this device holds for that field.
    pub fn history_purge_field(
        &mut self,
        item: ItemId,
        field: u64,
        write: WriteId,
        admin: &AdminKey,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        if item == SETTINGS_ITEM_ID || field < HISTORY_FIELD_MIN {
            return Err(Error::Malformed("purge field"));
        }
        let held = self
            .items
            .get(&item)
            .and_then(|s| s.field(field))
            .is_some_and(|r| r.writes().iter().any(|w| w.id() == write));
        if !held {
            return Err(Error::Malformed("purge write"));
        }
        // The floor may not lie above the op's own id (ADR 0010 review, fix 3): a write from a
        // device whose clock runs more than a day ahead of ours can't be named until our clock
        // catches up, so the app says so instead of authoring an op nobody honours.
        let next = Hlc(self.clock.last().0.saturating_add(1)).max(Hlc::from_ms(now_ms));
        if write > (next, self.id) {
            return Err(Error::Malformed("purge write ahead of this clock"));
        }
        self.purge_history(
            PurgeScope::Field {
                floor: write,
                item,
                field,
            },
            admin,
            now_ms,
        )
    }

    fn purge_history(
        &mut self,
        scope: PurgeScope,
        admin: &AdminKey,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        self.require_live()?;
        self.check_admin(admin)?;
        self.author_with(
            OpBody::HistoryPurge {
                scope,
                admin_sig: None,
            },
            self.write_key,
            Some(admin),
            now_ms,
        )
    }

    /// Checks that `admin` is this vault's admin key.
    fn check_admin(&self, admin: &AdminKey) -> Result<(), Error> {
        match self.anchor.admin_pk {
            None => Err(Error::NoAdminKey),
            Some(apk) if apk != admin.public() => Err(Error::WrongAdminKey),
            Some(_) => Ok(()),
        }
    }

    /// Adds a device (the sponsor side of pairing), signed with the admin key.
    pub fn add_device(
        &mut self,
        record: DeviceRecord,
        admin: &AdminKey,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        self.check_admin(admin)?;
        record.validate()?;
        if self.registry.get(&record.device_id).is_some() {
            return Err(Error::AlreadyKnown);
        }
        self.author_with(
            OpBody::DeviceAdd {
                record,
                admin_sig: None,
            },
            self.write_key,
            Some(admin),
            now_ms,
        )
    }

    /// Removes (or marks lost) a known device other than this one that has no `cut` yet,
    /// accepting its ops up to our version-vector entry for it. Signed with the admin key.
    pub fn remove_device(
        &mut self,
        id: DeviceId,
        lost: bool,
        admin: &AdminKey,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        if id == self.id {
            return Err(Error::SelfRemoval);
        }
        self.require_active()?;
        self.check_admin(admin)?;
        if !self.registry.is_known(&id) || self.registry.cut(&id).is_some() {
            return Err(Error::UnknownDevice);
        }
        let cutoff = self.vv.get(&id);
        self.author_with(
            OpBody::DeviceRemove {
                device_id: id,
                cutoff,
                lost,
                admin_sig: None,
            },
            self.write_key,
            Some(admin),
            now_ms,
        )
    }

    // ---- remote wipe and lock all (ADR 0008) ---------------------------------------------

    /// Removes each of `ids` and orders it to wipe (ADR 0008 §3): per device a `device_remove`
    /// and a `device_wipe` naming it, both admin-signed, then one rotation. The removes and
    /// wipes are sealed under the genesis key, which every member holds, so a target that is
    /// behind on keys can still open them. Every id must be a known device other than this one
    /// with no `cut` yet, without duplicates; otherwise nothing is authored. Returns every
    /// record, in order.
    pub fn remove_and_wipe(
        &mut self,
        ids: &[DeviceId],
        admin: &AdminKey,
        now_ms: u64,
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.require_active()?;
        self.check_admin(admin)?;
        if ids.is_empty() || ids.len() > MAX_DELIVERIES {
            return Err(Error::Malformed("wipe list"));
        }
        let mut seen = BTreeSet::new();
        for id in ids {
            if *id == self.id {
                return Err(Error::SelfRemoval);
            }
            if !seen.insert(*id) {
                return Err(Error::Malformed("duplicate device"));
            }
            if !self.registry.is_known(id) || self.registry.cut(id).is_some() {
                return Err(Error::UnknownDevice);
            }
        }
        let g = self.genesis_key();
        let mut out = Vec::with_capacity(ids.len() * 2 + 1);
        for id in ids {
            let cutoff = self.vv.get(id);
            out.push(self.author_with(
                OpBody::DeviceRemove {
                    device_id: *id,
                    cutoff,
                    lost: false,
                    admin_sig: None,
                },
                g,
                Some(admin),
                now_ms,
            )?);
            let remove = (self.id, self.vv.get(&self.id));
            out.push(self.author_with(
                OpBody::DeviceWipe {
                    device_id: *id,
                    remove,
                    admin_sig: None,
                },
                g,
                Some(admin),
                now_ms,
            )?);
        }
        out.push(self.rotate(now_ms)?);
        Ok(out)
    }

    /// Every wipe order that counts in `registry`, over `ops` (device ops with the DPK each
    /// was verified against).
    fn wipe_orders_in(
        anchor: &Anchor,
        registry: &Registry,
        ops: &[(&Op, &[u8; ED25519_PK_LEN])],
    ) -> Vec<WipeOrder> {
        let Some(apk) = anchor.admin_pk.as_ref() else {
            return Vec::new();
        };
        let signed = |op: &Op, sig: &Option<[u8; 64]>| matches!((sig, op.admin_message()), (Some(sig), Some(msg)) if verify_admin(apk, &msg, sig));
        let removes: BTreeMap<(DeviceId, u64), (&Op, &[u8; ED25519_PK_LEN])> = ops
            .iter()
            .filter(|(o, _)| matches!(o.body, OpBody::DeviceRemove { .. }))
            .map(|(o, d)| ((o.device_id, o.seq), (*o, *d)))
            .collect();
        let mut out = Vec::new();
        for (w, wdpk) in ops {
            let OpBody::DeviceWipe {
                device_id,
                remove,
                admin_sig,
            } = &w.body
            else {
                continue;
            };
            // The wipe's own author must be in too: a removed device that knows the password
            // must not be able to turn the owner's plain removal of another device into a wipe.
            if !signed(w, admin_sig) || !registry.accepts_strict(&w.device_id, wdpk, w.seq) {
                continue;
            }
            let Some((r, rdpk)) = removes.get(remove) else {
                continue;
            };
            let OpBody::DeviceRemove {
                device_id: target,
                admin_sig: rsig,
                ..
            } = &r.body
            else {
                continue;
            };
            if target != device_id
                || !signed(r, rsig)
                || !registry.accepts_strict(&r.device_id, rdpk, r.seq)
            {
                continue;
            }
            out.push(WipeOrder {
                target: *device_id,
                remove: *remove,
                wipe: (w.device_id, w.seq),
                hlc: w.hlc,
            });
        }
        out
    }

    /// Device ops in the log with the DPK each was verified against.
    fn device_ops(&self) -> Vec<(&Op, &[u8; ED25519_PK_LEN])> {
        self.log
            .values()
            .filter_map(|h| h.op.as_ref().map(|o| (o, &h.dpk)))
            .filter(|(o, _)| o.body.is_device_op())
            .collect()
    }

    /// Every wipe order that counts in this device's registry (from the log).
    pub fn wipe_orders(&self) -> Vec<WipeOrder> {
        if self.legacy_wipe {
            return Vec::new();
        }
        Self::wipe_orders_in(&self.anchor, &self.registry, &self.device_ops())
    }

    /// Where the wipe of `id` stands in this device's view.
    pub fn wipe_status(&self, id: &DeviceId) -> WipeStatus {
        if let Some(w) = self.control.wiped.get(id) {
            return WipeStatus::Reported { at_ms: w.at_ms };
        }
        self.wipe_orders()
            .iter()
            .filter(|o| o.target == *id)
            .map(|o| o.hlc.ms())
            .min()
            .map_or(WipeStatus::None, |since_ms| WipeStatus::Pending {
                since_ms,
            })
    }

    /// The wipe order for this device, if one counts (ADR 0008 §3). Device ops still waiting
    /// behind a gap in their author's seqs count too, once their signature verifies: a removed
    /// device is sent device ops only, never the item records between them. Their registry is
    /// the same order-free function over a superset of the log's device ops.
    ///
    /// ADR 0013 V4: once this device has crossed to a q-chain ([`Archive::read_only`]), no
    /// old-chain wipe order counts for it any more (its wipes come from the new chain).
    pub fn wipe_order(&self) -> Option<WipeOrder> {
        if self.legacy_wipe || !self.honours_old_control() {
            return None;
        }
        let mut extra: Vec<(Op, [u8; ED25519_PK_LEN])> = Vec::new();
        let mut used = vec![false; self.pending.len()];
        loop {
            let mut ops = self.device_ops();
            ops.extend(extra.iter().map(|(o, d)| (o, d)));
            let reg = Registry::replay(&self.anchor, &ops);
            let mut found = Vec::new();
            for (i, c) in self.pending.iter().enumerate() {
                if used[i] {
                    continue;
                }
                let Some(dpk) = reg.dpk(&c.device_id) else {
                    continue;
                };
                used[i] = true;
                if !self.verify_rec(c, &dpk) {
                    continue;
                }
                if let Ok(op) = self.decode(c)
                    && op.body.is_device_op()
                {
                    found.push((op, dpk));
                }
            }
            if found.is_empty() {
                return Self::wipe_orders_in(&self.anchor, &reg, &ops)
                    .into_iter()
                    .filter(|o| o.target == self.id)
                    .min_by_key(|o| (o.hlc, o.wipe));
            }
            extra.extend(found);
        }
    }

    /// Queues a `LockAll` for every other active device (ADR 0008 §2); the next mailbox plan
    /// uploads it. No master password: any active device may ask. One per 30 s.
    pub fn lock_all(&mut self, now_ms: u64) -> Result<LockAllQueued, Error> {
        self.require_active()?;
        if let Some(last) = self.last_lock_sent_ms {
            let next = last.saturating_add(LOCK_ALL_INTERVAL_MS);
            if now_ms < next {
                return Err(Error::RateLimited {
                    retry_after_ms: next - now_ms,
                });
            }
        }
        let hlc = self.clock.tick(now_ms);
        let msg = Control::LockAll {
            vault_id: self.vault_id,
            sender: self.id,
            hlc,
            nonce: keylet_crypto::random_bytes::<16>()?,
        };
        let wire = msg.seal(|m| self.sign(m));
        let peers: BTreeSet<DeviceId> = self
            .registry
            .active()
            .into_iter()
            .filter(|d| *d != self.id)
            .collect();
        let recipients = peers
            .iter()
            .filter(|d| self.control.v2_peers.contains(*d))
            .count();
        let unconfirmed = peers.len() - recipients;
        if !peers.is_empty() {
            self.outbox.push(Outgoing {
                wire,
                hlc,
                pending: peers,
            });
        }
        self.last_lock_sent_ms = Some(now_ms);
        Ok(LockAllQueued {
            recipients,
            unconfirmed,
        })
    }

    /// True if `id` is confirmed to read control segments (it sent us one).
    pub fn understands_control(&self, id: &DeviceId) -> bool {
        self.control.v2_peers.contains(id)
    }

    /// The persisted control and wipe state.
    pub fn control_state(&self) -> &ControlState {
        &self.control
    }

    /// Sets the time this engine was unlocked (restore sets it already).
    pub fn set_unlocked_at(&mut self, now_ms: u64) {
        self.unlocked_at_ms = now_ms;
    }

    /// Builds the signed `wiped` report for `order` (ADR 0008 §3 step 4), as uploads to the
    /// genesis mailbox addressed to every device this one still counts as active. Call it
    /// before the device keys are deleted; the uploads are self-contained.
    pub fn wiped_uploads(
        &mut self,
        order: &WipeOrder,
        now_ms: u64,
    ) -> Result<Vec<PlannedUpload>, Error> {
        let hlc = self.clock.tick(now_ms);
        let msg = Control::Wiped {
            vault_id: self.vault_id,
            device_id: self.id,
            hlc,
            remove: order.remove,
        };
        let wire = msg.seal(|m| self.sign(m));
        let g = self.genesis_key();
        let (olk, mbid, mbt) = self.mailbox_creds(&g).ok_or(Error::Malformed("key"))?;
        // Our own registry says we are removed; whoever is still active there gets the report.
        let readers: Vec<DeviceId> = self
            .registry
            .active()
            .into_iter()
            .filter(|d| *d != self.id)
            .collect();
        let mut out = Vec::new();
        for group in readers.chunks(MAX_READERS) {
            let seg = seal_control_segment(
                &olk,
                &self.vault_id,
                g,
                self.id,
                &self.vv,
                std::slice::from_ref(&wire),
                |m| self.sign(m),
            )?;
            out.push(PlannedUpload {
                ticket: 0,
                key: g,
                mbid: mbid.0,
                token: Zeroizing::new(*mbt.as_bytes()),
                writer: mailbox_reader_id(&mbt, &self.id),
                readers: group.iter().map(|d| mailbox_reader_id(&mbt, d)).collect(),
                segment: seg,
            });
        }
        Ok(out)
    }

    /// Checks one control message from a v2 segment and applies it (ADR 0008 §2, §3).
    fn take_control(&mut self, bytes: &[u8], now_ms: u64, rep: &mut ReceiveReport) {
        let Ok(sc) = SignedControl::decode(bytes) else {
            return;
        };
        if sc.msg.vault_id() != &self.vault_id || sc.msg.signer() == self.id {
            return;
        }
        match sc.msg {
            Control::LockAll { sender, hlc, .. } => {
                // ADR 0013 V4: a crossed device ignores the old chain's LockAll.
                if !self.honours_old_control() || !self.registry.is_active(&sender) {
                    return;
                }
                let Some(dpk) = self.registry.dpk(&sender) else {
                    return;
                };
                if !sc.verify(&dpk) {
                    return;
                }
                if let Some(h) = self.control.lock_hwm.get(&sender)
                    && (hlc <= *h || hlc.ms() < h.ms().saturating_add(LOCK_ALL_INTERVAL_MS))
                {
                    return;
                }
                if hlc.ms().saturating_add(LOCK_ALL_WINDOW_MS) < self.unlocked_at_ms
                    || hlc.ms() > now_ms.saturating_add(DRIFT_LIMIT_MS)
                {
                    return;
                }
                self.control.lock_hwm.insert(sender, hlc);
                rep.lock_from = Some(sender);
            }
            Control::Wiped {
                device_id,
                hlc,
                remove,
                ..
            } => {
                if self.control.wiped.contains_key(&device_id)
                    || !self
                        .wipe_orders()
                        .iter()
                        .any(|o| o.target == device_id && o.remove == remove)
                {
                    return;
                }
                let Some(dpk) = self.registry.dpk(&device_id) else {
                    return;
                };
                if !sc.verify(&dpk) {
                    return;
                }
                self.control.wiped.insert(
                    device_id,
                    WipedReport {
                        at_ms: hlc.ms().min(now_ms),
                        remove,
                    },
                );
                rep.wiped.push(device_id);
            }
        }
    }

    /// Strict-decodes a verified record's op, as this build understands it.
    fn decode(&self, c: &OpenedRecord) -> Result<Op, Error> {
        let mut op = c.decode_op(&self.vault_id)?;
        if self.legacy_wipe && matches!(op.body, OpBody::DeviceWipe { .. }) {
            let raw = op.body.encode().to_vec();
            op.body = OpBody::Other { kind: 0x18, raw };
        }
        if self.legacy_purge && matches!(op.body, OpBody::HistoryPurge { .. }) {
            let raw = op.body.encode().to_vec();
            op.body = OpBody::Other { kind: 0x17, raw };
        }
        if self.legacy_caps {
            match &op.body {
                OpBody::DeviceCaps { .. } => {
                    let raw = op.body.encode().to_vec();
                    op.body = OpBody::Other { kind: 0x1C, raw };
                }
                // The old decoder took `device_add` only as an exact 6- or 7-key map.
                OpBody::DeviceAdd { record, .. } if record.ext != RecordExt::default() => {
                    return Err(Error::Malformed("map size"));
                }
                _ => {}
            }
        }
        Ok(op)
    }

    /// Verifies a record's signature as this build does (see `legacy_caps`).
    fn verify_rec(&self, c: &OpenedRecord, dpk: &[u8; ED25519_PK_LEN]) -> bool {
        if self.legacy_caps && matches!(c.sig, OpSig::V2(_)) {
            return false;
        }
        c.verify(dpk)
    }

    /// Test hook: from now on behave like a build from before ADR 0013 Phase 2. Call it on a
    /// fresh engine.
    #[doc(hidden)]
    pub fn emulate_pre_caps(&mut self) {
        self.legacy_caps = true;
        self.caps.clear();
    }

    /// Test hook: publish `(protocol, suites, algs)` instead of this build's own caps.
    #[doc(hidden)]
    pub fn override_caps(&mut self, protocol: u16, suites: Vec<u8>, algs: Vec<u8>) {
        self.caps_override = Some((protocol, suites, algs));
    }

    // ---- published capabilities (ADR 0013 §4.7 rule 3, B3) ------------------------------

    fn recompute_caps(&mut self) {
        if self.legacy_caps {
            return;
        }
        self.caps = caps::derive(
            &self.registry,
            self.log
                .values()
                .filter_map(|h| h.op.as_ref().map(|o| (o, &h.dpk))),
        );
    }

    /// Every device's published caps that count, by device id.
    pub fn device_caps(&self) -> &BTreeMap<DeviceId, DeviceCaps> {
        &self.caps
    }

    /// True if `id` has published support for `cap` (a device that published nothing is
    /// protocol 1).
    pub fn supports(&self, id: &DeviceId, cap: Capability) -> bool {
        cap.supported_by(self.caps.get(id))
    }

    /// Active devices that support `cap`, ascending.
    pub fn devices_supporting(&self, cap: Capability) -> Vec<DeviceId> {
        self.registry
            .active()
            .into_iter()
            .filter(|d| self.supports(d, cap))
            .collect()
    }

    /// True if every active device has published protocol `v` or higher. Every replica with
    /// the same log computes the same answer.
    pub fn all_active_at_least(&self, v: u16) -> bool {
        self.registry.active().iter().all(|d| {
            self.caps
                .get(d)
                .map_or(caps::UNPUBLISHED_PROTOCOL, |c| c.protocol)
                >= v
        })
    }

    /// The op format this device writes: v2 only once every active device has published
    /// protocol [`OP_V2_MIN_PROTOCOL`] or higher (ADR 0013 P2-3).
    pub fn op_write_version(&self) -> u64 {
        if !self.legacy_caps && self.all_active_at_least(OP_V2_MIN_PROTOCOL) {
            OP_VERSION_2
        } else {
            OP_VERSION
        }
    }

    fn active_readers(&self) -> Vec<Option<&DeviceCaps>> {
        self.registry
            .active()
            .iter()
            .map(|d| self.caps.get(d))
            .collect()
    }

    /// The newest suite this build and every active device can open: what a writer seals
    /// with (ADR 0013 §4.7 rule 3). Comes only from the signed caps table.
    pub fn write_suite(&self) -> u8 {
        caps::common_suite(&self.active_readers())
    }

    /// The signature algorithm a writer uses for `obj` today: the strongest one the policy
    /// accepts, this build signs and every active device verifies. Comes only from the
    /// signed caps table.
    pub fn write_sig_alg(&self, obj: keylet_crypto::SigObject) -> Option<keylet_crypto::SigAlg> {
        keylet_crypto::agility::write_alg(
            obj,
            keylet_crypto::PolicyState::Classic,
            &caps::common_algs(&self.active_readers()),
        )
    }

    /// What this device publishes.
    fn wanted_caps(&self) -> (u16, Vec<u8>, Vec<u8>) {
        self.caps_override.clone().unwrap_or_else(caps::own)
    }

    /// Publishes this device's caps if the log doesn't hold them yet: on the first unlock
    /// after an upgrade and after any capability change (ADR 0013 §4.7 rule 3). Returns the
    /// record, or `None` when nothing changed. A lower protocol than the one already published
    /// is not authored (it would be ignored).
    pub fn publish_caps(&mut self, now_ms: u64) -> Result<Option<Vec<u8>>, Error> {
        if self.legacy_caps {
            return Ok(None);
        }
        self.require_active()?;
        let (protocol, suites, algs) = self.wanted_caps();
        if let Some(c) = self.caps.get(&self.id)
            && (c.protocol > protocol
                || (c.protocol == protocol && c.suites == suites && c.algs == algs))
        {
            return Ok(None);
        }
        let rec = self.author(
            OpBody::DeviceCaps {
                protocol,
                suites,
                algs,
                unknown: Vec::new(),
            },
            now_ms,
        )?;
        Ok(Some(rec))
    }

    /// Test hook: from now on behave like a build from before ADR 0008, which keeps `device_wipe`
    /// as an unknown kind and can't decode v2 (control) segments. Call it on a fresh engine.
    #[doc(hidden)]
    pub fn emulate_pre_wipe(&mut self) {
        self.legacy_wipe = true;
    }

    // ---- password change (ADR 0003 §13) -------------------------------------------------

    /// Every other active device with its device record's `kdf` value, ascending by id.
    pub fn password_recipients(&self) -> Vec<(DeviceId, Value)> {
        let mut out: Vec<(DeviceId, Value)> = self
            .registry
            .active()
            .into_iter()
            .filter(|d| *d != self.id)
            .filter_map(|d| {
                let kdf = self.registry.get(&d)?.record.as_ref()?.kdf.clone();
                Some((d, kdf))
            })
            .collect();
        out.sort_by_key(|(d, _)| *d);
        out
    }

    fn pw_ctx(&self, recipient: &DeviceId, author: &DeviceId, seq: u64) -> Vec<u8> {
        [
            b"keylet/v1/pw-delivery".as_slice(),
            &self.vault_id,
            recipient,
            author,
            &seq.to_be_bytes(),
        ]
        .concat()
    }

    /// Authors a `password_change` op delivering one sealed payload to each named device,
    /// signed with the admin key and sealed under the write key. Recipients must be active
    /// devices other than this one, without duplicates. Marks the change as applied here.
    pub fn change_password(
        &mut self,
        payloads: Vec<(DeviceId, Zeroizing<Vec<u8>>)>,
        admin: &AdminKey,
        now_ms: u64,
    ) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        self.check_admin(admin)?;
        let mut payloads = payloads;
        payloads.sort_by_key(|(d, _)| *d);
        if payloads.len() > MAX_DELIVERIES {
            return Err(Error::Malformed("deliveries"));
        }
        if payloads.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::Malformed("duplicate recipient"));
        }
        let seq = self.next_seq()?;
        let mut deliveries = Vec::with_capacity(payloads.len());
        for (r, payload) in &payloads {
            if *r == self.id {
                return Err(Error::Malformed("self recipient"));
            }
            if !self.registry.is_active(r) {
                return Err(Error::UnknownDevice);
            }
            let pk = self.dkpk_of(r).ok_or(Error::UnknownDevice)?;
            let ctx = self.pw_ctx(r, &self.id, seq);
            let d = seal_to(SealedKind::PasswordWrapDelivery, &pk, payload, &ctx)?;
            deliveries.push((*r, d));
        }
        let record = self.author_with(
            OpBody::PasswordChange {
                deliveries,
                admin_sig: None,
            },
            self.write_key,
            Some(admin),
            now_ms,
        )?;
        if let Some(op) = self.log.get(&(self.id, seq)).and_then(|h| h.op.as_ref()) {
            self.mark_password_change((op.hlc, self.id, seq));
        }
        Ok(record)
    }

    /// True if a history purge counts (ADR 0010 C/D): its admin signature verifies under the
    /// admin key, and its author is known with that DPK and its seq is within the author's
    /// `cut`, which is the rule item ops follow, so a late remove can't void a stable purge.
    fn purge_counts(&self, op: &Op, dpk: &[u8; ED25519_PK_LEN]) -> bool {
        let OpBody::HistoryPurge {
            admin_sig: Some(sig),
            ..
        } = &op.body
        else {
            return false;
        };
        let (Some(apk), Some(msg)) = (self.anchor.admin_pk.as_ref(), op.admin_message()) else {
            return false;
        };
        verify_admin(apk, &msg, sig) && self.registry.accepts(&op.device_id, dpk, op.seq)
    }

    /// Whether a held op that tracks the registry counts now.
    fn counts_now(&self, k: &(DeviceId, u64), h: &Held) -> bool {
        match h.op.as_ref() {
            Some(o) if o.body.is_item_op() => self.registry.accepts(&k.0, &h.dpk, k.1),
            Some(o) if o.body.is_history_purge() => self.purge_counts(o, &h.dpk),
            _ => false,
        }
    }

    /// True if a held password change counts: admin-signed under APK and its author's seq is
    /// within `cut_all` (a trusted author).
    fn pw_valid(&self, h: &Held, op: &Op) -> bool {
        let OpBody::PasswordChange {
            admin_sig: Some(sig),
            ..
        } = &op.body
        else {
            return false;
        };
        let (Some(apk), Some(msg)) = (self.anchor.admin_pk.as_ref(), op.admin_message()) else {
            return false;
        };
        verify_admin(apk, &msg, sig) && self.registry.accepts_strict(&op.device_id, &h.dpk, op.seq)
    }

    /// The password change that counts, lists this device and has the highest key, if that key
    /// is above the marker.
    pub fn pending_password_change(&self) -> Option<PendingPasswordChange> {
        let mut best: Option<(ChangeKey, &[u8])> = None;
        for h in self.log.values() {
            let Some(op) = &h.op else { continue };
            let OpBody::PasswordChange { deliveries, .. } = &op.body else {
                continue;
            };
            let Some((_, d)) = deliveries.iter().find(|(r, _)| *r == self.id) else {
                continue;
            };
            if !self.pw_valid(h, op) {
                continue;
            }
            let key = (op.hlc, op.device_id, op.seq);
            if best.is_none_or(|(k, _)| key > k) {
                best = Some((key, d));
            }
        }
        let (key, delivery) = best?;
        if self.pw_marker.is_some_and(|m| key <= m) {
            return None;
        }
        let ctx = self.pw_ctx(&self.id, &key.1, key.2);
        let payload = open_sealed(
            SealedKind::PasswordWrapDelivery,
            self.keys.dkpk_pair(),
            delivery,
            &ctx,
        )
        .ok();
        Some(PendingPasswordChange {
            key,
            author: key.1,
            payload,
        })
    }

    /// Records that the change `key` was applied (or skipped): the marker never goes down.
    pub fn mark_password_change(&mut self, key: ChangeKey) {
        self.pw_marker = Some(self.pw_marker.map_or(key, |m| m.max(key)));
    }

    /// The vault's admin public key, if it has one.
    pub fn admin_pk(&self) -> Option<[u8; ED25519_PK_LEN]> {
        self.anchor.admin_pk
    }

    /// Sets the admin public key of a vault that has none (a migrated vault). Fails if one is
    /// set. Rebuilds the registry.
    pub fn set_admin_pk(&mut self, apk: [u8; ED25519_PK_LEN]) -> Result<(), Error> {
        if self.anchor.admin_pk.is_some() {
            return Err(Error::AdminKeyAlreadySet);
        }
        self.anchor.admin_pk = Some(apk);
        self.refresh_registry(&mut ReceiveReport::default());
        if self
            .log
            .values()
            .any(|h| h.op.as_ref().is_some_and(|o| o.body.is_history_purge()))
        {
            // Purges signed under this key can count now.
            self.rebuild_items();
        }
        Ok(())
    }

    // ---- keys (ADR 0003 §12) -----------------------------------------------------------

    /// The genesis key: the ring's key at its lowest epoch.
    fn genesis_key(&self) -> KeyId {
        self.ring.genesis().unwrap_or(self.write_key)
    }

    /// The delivery in a key op sealed at the genesis epoch that is addressed to us.
    fn key_op(&self, op: &Op) -> Option<KeyOp> {
        if op.epoch != self.genesis_key().0 {
            return None;
        }
        let (delivery, expected): (&[u8], Vec<KeyId>) = match &op.body {
            OpBody::VkRotate {
                epoch,
                commit,
                deliveries,
            } => {
                let (_, b) = deliveries.iter().find(|(d, _)| *d == self.id)?;
                (b, vec![(*epoch, *commit)])
            }
            OpBody::VkGrant {
                device_id,
                keys,
                delivery,
            } if *device_id == self.id => (delivery, keys.clone()),
            _ => return None,
        };
        Some(KeyOp {
            author: op.device_id,
            seq: op.seq,
            delivery: delivery.to_vec(),
            expected,
        })
    }

    /// Opens a delivery addressed to us in a verified key op and takes the keys that are
    /// admitted (ADR 0003 §12): named by a `vk_rotate` in the log, and either valid or within
    /// the unsure budget. The op is marked opened only once every entry is held, or on a
    /// permanent failure; otherwise it is remembered in `skipped` for a retry. `retry` false
    /// leaves an op already in `skipped` alone.
    fn absorb(&mut self, ko: KeyOp, view: &KeyView, retry: bool, rep: &mut ReceiveReport) {
        let slot = (ko.author, ko.seq);
        if self.opened.contains(&slot) || (!retry && self.skipped.contains_key(&slot)) {
            return;
        }
        let g = self.genesis_key();
        let mut unsure = self.unsure_taken.get(&ko.author).copied().unwrap_or(0);
        let admit = |id: &KeyId, ring_len: usize, unsure: usize| -> Option<bool> {
            let c = view.candidates.get(id)?;
            if c.valid {
                (ring_len < MAX_RING).then_some(true)
            } else {
                (unsure < MAX_UNSURE_PER_DELIVERER && ring_len < MAX_RING).then_some(false)
            }
        };
        let mut missing = ko.expected.iter().filter(|id| !self.ring.contains(id));
        let Some(first) = missing.next() else {
            self.skipped.remove(&slot);
            self.opened.insert(slot);
            return;
        };
        let any_admissible = std::iter::once(first)
            .chain(missing)
            .any(|id| admit(id, self.ring.len(), unsure).is_some());
        if !any_admissible {
            self.note_skip(slot, &ko.expected, view);
            return;
        }
        let ctx = aad::vk_delivery(&self.vault_id, &self.id, &ko.author, ko.seq);
        let fail = |this: &mut Self| {
            this.skipped.remove(&slot);
            this.opened.insert(slot);
        };
        let Ok(entries) = open_vk_delivery(self.keys.dkpk_pair(), &ko.delivery, &ctx) else {
            return fail(self);
        };
        if entries.len() != ko.expected.len() {
            return fail(self);
        }
        for ((e, vk), want) in entries.iter().zip(&ko.expected) {
            if *e != want.0
                || vk_commit(vk, &self.vault_id, *e) != want.1
                || (*e <= g.0 && *want != g)
            {
                return fail(self);
            }
        }
        let mut sk = Skip::default();
        for ((e, vk), want) in entries.into_iter().zip(&ko.expected) {
            if self.ring.contains(want) {
                continue;
            }
            if !view.candidates.contains_key(want) {
                sk.unnamed.insert(*want);
                continue;
            }
            match admit(want, self.ring.len(), unsure) {
                Some(valid) if self.ring.insert(e, vk).is_ok() => {
                    rep.keys_added += 1;
                    if !valid {
                        unsure += 1;
                    }
                }
                _ => sk.budget = true,
            }
        }
        self.unsure_taken.insert(ko.author, unsure);
        if sk.unnamed.is_empty() && !sk.budget {
            self.skipped.remove(&slot);
            self.opened.insert(slot);
        } else {
            self.skipped.insert(slot, sk);
        }
    }

    fn note_skip(&mut self, slot: (DeviceId, u64), expected: &[KeyId], view: &KeyView) {
        let mut sk = Skip::default();
        for id in expected.iter().filter(|id| !self.ring.contains(id)) {
            if view.candidates.contains_key(id) {
                sk.budget = true;
            } else {
                sk.unnamed.insert(*id);
            }
        }
        self.skipped.insert(slot, sk);
    }

    /// Re-absorbs logged key ops that were skipped for `named` (just named by a `vk_rotate`)
    /// or for budget (when `named` is `None`, after a registry change).
    fn retry_skipped(&mut self, named: Option<KeyId>, rep: &mut ReceiveReport) {
        let slots: Vec<(DeviceId, u64)> = self
            .skipped
            .iter()
            .filter(|(_, sk)| sk.budget || named.is_some_and(|n| sk.unnamed.contains(&n)))
            .map(|(k, _)| *k)
            .collect();
        if slots.is_empty() {
            return;
        }
        let view = self.key_view();
        for slot in slots {
            let ko = self
                .log
                .get(&slot)
                .and_then(|h| h.op.as_ref())
                .and_then(|o| self.key_op(o));
            match ko {
                Some(ko) => self.absorb(ko, &view, true, rep),
                // Not in the log: a record waiting behind a gap. Forget the skip so its next
                // step looks again.
                None if !self.log.contains_key(&slot) => {
                    self.skipped.remove(&slot);
                }
                None => {}
            }
        }
    }

    /// The key candidates derived from the log (identical on devices holding the same log).
    pub fn key_view(&self) -> KeyView {
        let g = self.genesis_key();
        struct Acc {
            best: (Hlc, DeviceId, u64),
            ok: bool,
            holders: BTreeSet<DeviceId>,
        }
        let mut accs: BTreeMap<KeyId, Acc> = BTreeMap::new();
        let mut grants: Vec<(DeviceId, &[KeyId])> = Vec::new();
        for h in self.log.values() {
            let Some(op) = &h.op else { continue };
            if op.epoch != g.0 {
                continue;
            }
            match &op.body {
                OpBody::VkRotate {
                    epoch,
                    commit,
                    deliveries,
                } => {
                    let acc = self.registry.accepts_strict(&op.device_id, &h.dpk, op.seq);
                    let ok = *epoch > g.0 && acc;
                    let key = (op.hlc, op.device_id, op.seq);
                    let a = accs.entry((*epoch, *commit)).or_insert_with(|| Acc {
                        best: key,
                        ok: false,
                        holders: BTreeSet::new(),
                    });
                    a.best = a.best.min(key);
                    a.ok |= ok;
                    if acc {
                        a.holders.insert(op.device_id);
                        a.holders.extend(deliveries.iter().map(|(d, _)| *d));
                    }
                }
                OpBody::VkGrant {
                    device_id, keys, ..
                } if self.registry.accepts_strict(&op.device_id, &h.dpk, op.seq) => {
                    grants.push((*device_id, keys));
                }
                _ => {}
            }
        }
        let mut cands: BTreeMap<KeyId, Candidate> = BTreeMap::new();
        let mut gholders: BTreeSet<DeviceId> = self.registry.known().map(|(d, _)| *d).collect();
        if let Some(a) = accs.remove(&g) {
            gholders.extend(a.holders);
        }
        cands.insert(
            g,
            Candidate {
                author: self.anchor.genesis_id,
                seq: 0,
                hlc: Hlc(0),
                valid: true,
                held: true,
                live: false,
                holders: gholders,
            },
        );
        let mut valid_epochs: BTreeSet<u32> = BTreeSet::from([g.0]);
        for (id, a) in accs {
            let valid =
                a.ok && (g.0.checked_add(1) == Some(id.0) || valid_epochs.contains(&(id.0 - 1)));
            if valid {
                valid_epochs.insert(id.0);
            }
            cands.insert(
                id,
                Candidate {
                    author: a.best.1,
                    seq: a.best.2,
                    hlc: a.best.0,
                    valid,
                    held: false,
                    live: false,
                    holders: a.holders,
                },
            );
        }
        for (dev, keys) in grants {
            for k in keys {
                if let Some(c) = cands.get_mut(k) {
                    c.holders.insert(dev);
                }
            }
        }
        let mut e_max = g.0;
        for (id, c) in &mut cands {
            c.held = self.ring.contains(id);
            c.live = c.valid && c.holders.iter().any(|d| self.registry.is_active(d));
            if c.live {
                e_max = e_max.max(id.0);
            }
        }
        let tainted = cands.iter().any(|(id, c)| {
            c.live
                && id.0 == e_max
                && c.holders
                    .iter()
                    .any(|d| self.registry.dpk(d).is_some() && !self.registry.is_active(d))
        });
        KeyView {
            genesis: g,
            candidates: cands,
            e_max,
            tainted,
        }
    }

    /// Picks the write key: the held, valid candidate with the highest
    /// `(epoch, hlc, author, commit)`; the genesis key is the fallback.
    fn refresh_write_key(&mut self) {
        let view = self.key_view();
        self.write_key = view
            .candidates
            .iter()
            .filter(|(_, c)| c.held && c.valid)
            .max_by_key(|(id, c)| (id.0, c.hlc, c.author, id.1))
            .map_or(view.genesis, |(id, _)| *id);
    }

    fn next_seq(&self) -> Result<u64, Error> {
        self.vv
            .get(&self.id)
            .checked_add(1)
            .ok_or(Error::SeqOverflow)
    }

    fn dkpk_of(&self, id: &DeviceId) -> Option<XWingPublicKey> {
        let rec = self.registry.get(id)?.record.as_ref()?;
        XWingPublicKey::from_bytes(&rec.dkpk).ok()
    }

    /// Rotates the vault key: a fresh key one epoch above the highest valid one, delivered to
    /// every other active device and sealed under the genesis key. Returns the record.
    pub fn rotate(&mut self, now_ms: u64) -> Result<Vec<u8>, Error> {
        self.require_active()?;
        let view = self.key_view();
        let top = view
            .candidates
            .iter()
            .filter(|(_, c)| c.valid)
            .map(|(id, _)| id.0)
            .max()
            .unwrap_or(view.genesis.0);
        let epoch = top
            .checked_add(1)
            .ok_or(Error::Malformed("epoch overflow"))?;
        let recipients: Vec<DeviceId> = self
            .registry
            .active()
            .into_iter()
            .filter(|d| *d != self.id)
            .collect();
        if recipients.len() > MAX_DELIVERIES {
            return Err(Error::Malformed("deliveries"));
        }
        if self.ring.len() >= MAX_RING {
            return Err(Error::Malformed("key ring size"));
        }
        let seq = self.next_seq()?;
        let vk = VaultKey::generate()?;
        let commit = vk_commit(&vk, &self.vault_id, epoch);
        let mut deliveries = Vec::with_capacity(recipients.len());
        for r in &recipients {
            // A recipient we can't seal to is skipped; maintenance never blocks on it.
            let Some(pk) = self.dkpk_of(r) else { continue };
            let ctx = aad::vk_delivery(&self.vault_id, r, &self.id, seq);
            if let Ok(d) = seal_vk_delivery(&pk, &[(epoch, &vk)], &ctx) {
                deliveries.push((*r, d));
            }
        }
        let g = self.genesis_key();
        let record = self.author_under(
            OpBody::VkRotate {
                epoch,
                commit,
                deliveries,
            },
            g,
            now_ms,
        )?;
        // Only now: a failed authoring leaves no stray key behind. Never refused for the
        // unsure budget, and the ring had room above.
        self.ring.insert(epoch, vk)?;
        self.refresh_write_key();
        // A held candidate above `epoch` that our rotation just made valid may win instead.
        debug_assert!(self.write_key.0 >= epoch);
        Ok(record)
    }

    /// Key maintenance (ADR 0003 §12): rotate if the top epoch is tainted and we hold it, then
    /// grant every other active device the keys it is not known to hold. Does nothing if this
    /// device can't author.
    pub fn maintain_keys(&mut self, now_ms: u64) -> Result<KeyActions, Error> {
        let mut acts = KeyActions::default();
        if !self.can_author() {
            return Ok(acts);
        }
        let view = self.key_view();
        if view.tainted
            && view
                .candidates
                .iter()
                .any(|(id, c)| id.0 == view.e_max && c.live && c.held)
        {
            acts.records.push(self.rotate(now_ms)?);
            acts.rotated = true;
        }
        let view = self.key_view();
        let g = view.genesis;
        for d in self.registry.active() {
            if d == self.id {
                continue;
            }
            let keys: Vec<KeyId> = view
                .candidates
                .iter()
                .filter(|(_, c)| c.held && !c.holders.contains(&d))
                .map(|(id, _)| *id)
                .take(MAX_DELIVERY_KEYS)
                .collect();
            if keys.is_empty() {
                continue;
            }
            let Some(pk) = self.dkpk_of(&d) else { continue };
            let seq = self.next_seq()?;
            let entries: Vec<(u32, &VaultKey)> = keys
                .iter()
                .filter_map(|id| self.ring.get(id).map(|vk| (id.0, vk)))
                .collect();
            if entries.len() != keys.len() {
                continue;
            }
            let ctx = aad::vk_delivery(&self.vault_id, &d, &self.id, seq);
            let Ok(delivery) = seal_vk_delivery(&pk, &entries, &ctx) else {
                continue;
            };
            let record = self.author_under(
                OpBody::VkGrant {
                    device_id: d,
                    keys,
                    delivery,
                },
                g,
                now_ms,
            )?;
            acts.grants += 1;
            acts.records.push(record);
        }
        self.refresh_write_key();
        Ok(acts)
    }

    // ---- receipt ---------------------------------------------------------------------

    /// Processes records from a peer. Never panics on bad input; bad records are counted.
    pub fn receive(&mut self, records: &[Vec<u8>], now_ms: u64) -> ReceiveReport {
        self.receive_inner(records, now_ms, false)
    }

    fn receive_inner(
        &mut self,
        records: &[Vec<u8>],
        now_ms: u64,
        bootstrap: bool,
    ) -> ReceiveReport {
        let mut rep = ReceiveReport::default();
        let mut work = std::mem::take(&mut self.pending);
        let mut set_aside: Vec<&Vec<u8>> = Vec::new();
        for r in records {
            match open_record_ring(&self.ring, &self.vault_id, r) {
                Ok(o) => work.push(o),
                Err(OpenError::NoKey) => set_aside.push(r),
                Err(OpenError::Invalid) => rep.invalid += 1,
            }
        }
        let mut tried_at = 0;
        loop {
            loop {
                work.sort_by_key(|c| (c.device_id, c.seq));
                let mut next = Vec::new();
                let mut progress = false;
                for c in work {
                    match self.step(c, now_ms, bootstrap, &mut rep) {
                        Step::Accepted => progress = true,
                        Step::Done => {}
                        Step::Wait(c) => next.push(c),
                    }
                }
                work = next;
                if !progress {
                    break;
                }
            }
            if set_aside.is_empty() || rep.keys_added == tried_at {
                break;
            }
            tried_at = rep.keys_added;
            let mut still = Vec::new();
            for r in set_aside {
                match open_record_ring(&self.ring, &self.vault_id, r) {
                    Ok(o) => work.push(o),
                    Err(OpenError::NoKey) => still.push(r),
                    Err(OpenError::Invalid) => rep.invalid += 1,
                }
            }
            set_aside = still;
        }
        rep.no_key += set_aside.len();
        work.sort_by(|a, b| a.record.cmp(&b.record));
        let before = work.len();
        work.dedup_by(|a, b| a.record == b.record);
        rep.duplicates += before - work.len();
        if work.len() > MAX_PENDING {
            rep.invalid += work.len() - MAX_PENDING;
            work.truncate(MAX_PENDING);
        }
        rep.pending = work.len();
        self.pending = work;
        self.refresh_write_key();
        rep
    }

    fn step(
        &mut self,
        c: OpenedRecord,
        now_ms: u64,
        bootstrap: bool,
        rep: &mut ReceiveReport,
    ) -> Step {
        let (d, s) = (c.device_id, c.seq);
        let cur = self.vv.get(&d);
        if s <= cur {
            if let Some(h) = self.log.get(&(d, s)) {
                if h.record == c.record {
                    rep.duplicates += 1;
                } else if self.verify_rec(&c, &h.dpk) {
                    let f = self.flags.entry(d).or_default();
                    if !f.equivocation {
                        f.equivocation = true;
                        rep.equivocations.push(d);
                    }
                } else {
                    rep.invalid += 1;
                }
                return Step::Done;
            }
            if !bootstrap {
                rep.duplicates += 1; // folded into the base by compaction
                return Step::Done;
            }
            // A sponsor's retained record below its VV: verify against the registry.
            let Some(dpk) = self.registry.dpk(&d) else {
                return Step::Wait(c);
            };
            if !self.verify_rec(&c, &dpk) {
                rep.invalid += 1;
                return Step::Done;
            }
            let op = self.decode(&c).ok();
            self.accept(c, op, dpk, now_ms, true, rep);
            return Step::Accepted;
        }
        let Some(dpk) = self.registry.dpk(&d) else {
            return Step::Wait(c);
        };
        if s != cur.saturating_add(1) {
            // A key op stuck behind a gap still delivers its keys (ADR 0003 §12).
            if self.verify_rec(&c, &dpk)
                && let Ok(op) = self.decode(&c)
                && let Some(ko) = self.key_op(&op)
            {
                let view = self.key_view();
                self.absorb(ko, &view, false, rep);
            }
            return Step::Wait(c);
        }
        if !self.verify_rec(&c, &dpk) {
            rep.invalid += 1;
            return Step::Done;
        }
        let op = self.decode(&c).ok();
        self.accept(c, op, dpk, now_ms, false, rep);
        Step::Accepted
    }

    /// Adds a verified record. `late` = below our VV (bootstrap), so the VV is untouched.
    fn accept(
        &mut self,
        c: OpenedRecord,
        op: Option<Op>,
        dpk: [u8; ED25519_PK_LEN],
        now_ms: u64,
        late: bool,
        rep: &mut ReceiveReport,
    ) {
        let (d, s) = (c.device_id, c.seq);
        let record = c.record;
        if let Some(op) = &op
            && d != self.id
        {
            self.clock.observe(op.hlc, now_ms);
            if op.hlc.is_too_far_ahead(now_ms) {
                let f = self.flags.entry(d).or_default();
                if !f.clock_drift {
                    f.clock_drift = true;
                    rep.clock_drift.push(d);
                }
            }
        }
        rep.accepted += 1;
        let is_device = op.as_ref().is_some_and(|o| o.body.is_device_op());
        let is_item = op.as_ref().is_some_and(|o| o.body.is_item_op());
        let is_purge = op.as_ref().is_some_and(|o| o.body.is_history_purge());
        let is_caps = op
            .as_ref()
            .is_some_and(|o| matches!(o.body, OpBody::DeviceCaps { .. }));
        let effective = (is_item && self.registry.accepts(&d, &dpk, s))
            || (is_purge && op.as_ref().is_some_and(|o| self.purge_counts(o, &dpk)));
        let mut policy_changed = false;
        if effective
            && is_item
            && let Some(op) = &op
        {
            let policy = self.history_policy();
            apply_op(&mut self.items, op, &policy);
            policy_changed = touches_settings(op) && self.history_policy() != policy;
        }
        let named = match op.as_ref().map(|o| (&o.body, o.epoch)) {
            Some((OpBody::VkRotate { epoch, commit, .. }, e)) if e == self.genesis_key().0 => {
                Some((*epoch, *commit))
            }
            _ => None,
        };
        self.log.insert(
            (d, s),
            Held {
                record,
                op,
                dpk,
                effective,
            },
        );
        if !late {
            self.vv.set(d, s);
        }
        if policy_changed || (is_purge && effective) {
            // The toggle timeline or the floors moved: re-derive every register under them
            // (ADR 0010 B, C).
            self.rebuild_items();
            rep.items_rebuilt = true;
        }
        if let Some(id) = named {
            self.retry_skipped(Some(id), rep);
        }
        if let Some(ko) = self
            .log
            .get(&(d, s))
            .and_then(|h| h.op.as_ref())
            .and_then(|o| self.key_op(o))
        {
            let view = self.key_view();
            self.absorb(ko, &view, true, rep);
        }
        if is_device {
            self.refresh_registry(rep);
        }
        if is_caps {
            self.recompute_caps();
        }
    }

    fn refresh_registry(&mut self, rep: &mut ReceiveReport) {
        let ops: Vec<(&Op, &[u8; ED25519_PK_LEN])> = self
            .log
            .values()
            .filter_map(|h| h.op.as_ref().map(|o| (o, &h.dpk)))
            .filter(|(o, _)| o.body.is_device_op())
            .collect();
        let new = Registry::replay(&self.anchor, &ops);
        if new == self.registry {
            return;
        }
        self.registry = new;
        rep.registry_changed = true;
        self.recompute_caps();
        self.retry_skipped(None, rep);
        let stale = self
            .log
            .iter()
            .any(|(k, h)| h.tracks_effect() && self.counts_now(k, h) != h.effective);
        if stale {
            self.rebuild_items();
            rep.items_rebuilt = true;
        }
    }

    /// Items = base ⊔ every valid op still in the log, under the history policy that the
    /// settings item in that same union describes (two passes, so the result does not depend
    /// on the order ops are applied in).
    fn rebuild_items(&mut self) {
        let counted: Vec<((DeviceId, u64), bool)> = self
            .log
            .iter()
            .filter(|(_, h)| h.tracks_effect())
            .map(|(k, h)| (*k, self.counts_now(k, h)))
            .collect();
        for (k, now) in counted {
            if let Some(h) = self.log.get_mut(&k) {
                h.effective = now;
            }
        }
        self.floors = if self.legacy_history {
            Floors::none()
        } else {
            self.purge_floors(|_| true)
        };
        let valid = || {
            self.log
                .values()
                .filter(|h| h.effective)
                .filter_map(|h| h.op.as_ref())
                .filter(|o| o.body.is_item_op())
        };
        let mut settings: BTreeMap<ItemId, ItemState> = self
            .base
            .get(&SETTINGS_ITEM_ID)
            .map(|s| (SETTINGS_ITEM_ID, s.clone()))
            .into_iter()
            .collect();
        for op in valid().filter(|o| touches_settings(o)) {
            apply_op(&mut settings, op, &HistoryPolicy::keep_all());
        }
        let policy = if self.legacy_history {
            HistoryPolicy::keep_all()
        } else {
            HistoryPolicy::from_settings(settings.get(&SETTINGS_ITEM_ID))
        };
        let policy = policy.with_floors(self.floors.clone());
        let mut items = self.base.clone();
        for op in valid() {
            apply_op(&mut items, op, &policy);
        }
        // A purge reaches registers no op touches: normalize every register in scope.
        for it in items.values_mut() {
            it.normalize(&policy);
        }
        self.items = items;
    }

    /// The floors of the counting purges in the log that `pick` selects (by their
    /// `(author, seq)`).
    fn purge_floors(&self, pick: impl Fn(&(DeviceId, u64)) -> bool) -> Floors {
        let mut floors = Floors::none();
        for (k, h) in &self.log {
            if !h.effective || !pick(k) {
                continue;
            }
            if let Some(Op {
                body: OpBody::HistoryPurge { scope, .. },
                ..
            }) = &h.op
            {
                match scope {
                    PurgeScope::All { floor } => floors.raise_all(*floor),
                    PurgeScope::Items { floor, ids } => {
                        for id in ids {
                            floors.raise_item(*id, *floor);
                        }
                    }
                    PurgeScope::Field { floor, item, field } => {
                        floors.raise_field(*item, *field, *floor)
                    }
                }
            }
        }
        floors
    }

    /// The history policy the current items describe (ADR 0010 B).
    pub fn history_policy(&self) -> HistoryPolicy {
        if self.legacy_history {
            return HistoryPolicy::keep_all();
        }
        HistoryPolicy::from_settings(self.items.get(&SETTINGS_ITEM_ID))
            .with_floors(self.floors.clone())
    }

    /// Test hook: from now on behave like a build from before ADR 0010 B, which keeps every
    /// replaced write and treats the settings item as an ordinary unknown item.
    #[doc(hidden)]
    pub fn emulate_pre_history_setting(&mut self) {
        self.legacy_history = true;
        self.legacy_purge = true;
        self.rebuild_items();
    }

    /// Test hook: from now on behave like a build from before ADR 0010 C/D, which stores and
    /// forwards `history_purge` (0x17) as an unknown kind with no effect. Call it on a fresh
    /// engine; the ops it already holds are re-read as unknown.
    #[doc(hidden)]
    pub fn emulate_pre_history_purge(&mut self) {
        self.legacy_purge = true;
        for h in self.log.values_mut() {
            if let Some(op) = h.op.as_mut()
                && matches!(op.body, OpBody::HistoryPurge { .. })
            {
                let raw = op.body.encode().to_vec();
                op.body = OpBody::Other { kind: 0x17, raw };
                h.effective = false;
            }
        }
        self.rebuild_items();
    }

    /// The floors of the purges in effect (what the view applies).
    pub fn purge_floors_in_effect(&self) -> &Floors {
        &self.floors
    }

    /// True once, after rows were rewritten or records dropped under a purge: the store should
    /// run `wal_checkpoint(TRUNCATE)` after the write that carries them (ADR 0010 C).
    pub fn take_checkpoint_due(&mut self) -> bool {
        std::mem::take(&mut self.checkpoint_due)
    }

    /// Owes the checkpoint again (the store could not truncate its log yet).
    pub fn set_checkpoint_due(&mut self) {
        self.checkpoint_due = true;
    }

    // ---- sync ------------------------------------------------------------------------

    /// What we have verified (and so will forward).
    pub fn version_vector(&self) -> &VersionVector {
        &self.vv
    }

    /// Verified records the peer lacks, per device in ascending seq.
    pub fn records_missing_from(&self, peer: &VersionVector) -> Vec<Vec<u8>> {
        self.log
            .iter()
            .filter(|((d, s), _)| *s > peer.get(d))
            .map(|(_, h)| h.record.clone())
            .collect()
    }

    /// The version vector `device` last acknowledged holding, if any.
    pub fn ack_of(&self, device: &DeviceId) -> Option<&VersionVector> {
        self.acks.get(device)
    }

    /// Records that `device` acknowledged holding `vv` (merged; acks only grow).
    pub fn record_ack(&mut self, device: DeviceId, vv: &VersionVector) {
        self.acks.entry(device).or_default().merge(vv);
    }

    /// The highest HLC of any purge that counts (0 if none).
    fn last_purge_hlc(&self) -> Hlc {
        self.log
            .values()
            .filter(|h| h.effective)
            .filter_map(|h| h.op.as_ref())
            .filter(|o| o.body.is_history_purge())
            .map(|o| o.hlc)
            .max()
            .unwrap_or_default()
    }

    /// Folds stable, valid item ops into the base and drops their records (ADR §6). Device ops
    /// and unknown kinds are never dropped. Returns how many records were folded.
    pub fn compact(&mut self) -> usize {
        if !self.registry.is_active(&self.id) {
            return 0;
        }
        // Per trusted device Y other than us (ADR 0003 §6): either Y is removed and we hold
        // its ops up to `cut_all(Y)` (satisfied for every op), or Y's ack covers the op and
        // we hold Y's own ops up to that ack.
        let mut views: Vec<&VersionVector> = Vec::new();
        for (y, _) in self.registry.trusted() {
            if *y == self.id {
                continue;
            }
            if self.registry.is_removed(y)
                && self
                    .registry
                    .cut_all(y)
                    .is_some_and(|c| self.vv.get(y) >= c)
            {
                continue;
            }
            match self.acks.get(y) {
                Some(v) if self.vv.get(y) >= v.get(y) => views.push(v),
                _ => return 0,
            }
        }
        // Our own view always covers our own ops.
        views.push(&self.vv);
        let stable: Vec<(DeviceId, u64)> = self
            .log
            .iter()
            .filter(|((d, s), h)| {
                h.effective && h.is_item_op() && views.iter().all(|v| v.get(d) >= *s)
            })
            .map(|(k, _)| *k)
            .collect();
        // The base takes floors only from causally stable purges (ADR 0010 C review, fix 5):
        // an unstable purge can still be voided by a late in-remove of its author.
        let stable_floors = if self.legacy_history {
            Floors::none()
        } else {
            self.purge_floors(|k| views.iter().all(|v| v.get(&k.0) >= k.1))
        };
        // A stable op's past is complete here (every op with a lower HLC from any trusted
        // device is held), so the timeline at its id is final when it is folded.
        let policy = self.history_policy().with_floors(stable_floors.clone());
        let purge_hlc = self.last_purge_hlc();
        for k in &stable {
            if let Some(h) = self.log.remove(k)
                && let Some(op) = &h.op
            {
                apply_op(&mut self.base, op, &policy);
                if let OpBody::ItemPut { item_id, .. } | OpBody::ItemPurge { item_id } = &op.body {
                    self.dirty_base.insert(*item_id);
                }
                if op.hlc <= purge_hlc {
                    // Records that may carry purged values are gone: shrink the WAL.
                    self.checkpoint_due = true;
                }
            }
        }
        if stable_floors != self.base_floors {
            // A full pass over every base register in scope, not only the ones an op touched.
            for it in self.base.values_mut() {
                if it.normalize(&policy) {
                    self.dirty_base.insert(*it.item_id());
                    self.checkpoint_due = true;
                }
            }
            self.base_floors = stable_floors;
        }
        stable.len()
    }

    // ---- persistence -----------------------------------------------------------------

    /// What changed since the last [`Engine::mark_persisted`] (or since restore). Does not
    /// drain: an unsaved delta is simply carried by the next call.
    pub fn delta(&self) -> Delta {
        let log_added = self
            .log
            .iter()
            .filter(|(k, _)| !self.saved_log.contains(*k))
            .map(|(k, h)| (k.0, k.1, h.record.clone()))
            .collect();
        let log_removed = self
            .saved_log
            .iter()
            .filter(|k| !self.log.contains_key(*k))
            .copied()
            .collect();
        let hashes: BTreeSet<[u8; 32]> = self
            .pending
            .iter()
            .map(|p| record_hash(&p.record))
            .collect();
        let pending = (hashes != self.saved_pending).then(|| {
            self.pending
                .iter()
                .map(|p| (p.device_id, p.seq, p.record.clone()))
                .collect()
        });
        let base_changed = self
            .dirty_base
            .iter()
            .filter_map(|id| self.base.get(id).cloned())
            .collect();
        Delta {
            log_added,
            log_removed,
            pending,
            base_changed,
            state: self.sync_state(),
        }
    }

    /// Records that `d` was durably written. Call it right after the write committed, before
    /// any other engine call.
    pub fn mark_persisted(&mut self, d: &Delta) {
        for (dev, seq, _) in &d.log_added {
            self.saved_log.insert((*dev, *seq));
        }
        for k in &d.log_removed {
            self.saved_log.remove(k);
        }
        if let Some(p) = &d.pending {
            self.saved_pending = p.iter().map(|(_, _, r)| record_hash(r)).collect();
        }
        for it in &d.base_changed {
            self.dirty_base.remove(it.item_id());
        }
    }

    /// The part of the engine state that is not derived from records: version vector, clock,
    /// acknowledgements and device flags.
    pub fn sync_state(&self) -> SyncState {
        SyncState {
            vv: self.vv.clone(),
            clock: self.clock.last(),
            acks: self.acks.clone(),
            flags: self.flags.clone(),
            ring: Some(self.ring.clone()),
            pw_marker: self.pw_marker,
            mailboxes: self.mailboxes.clone(),
            mailbox_server: self.mailbox_server,
            control: self.control.clone(),
        }
    }

    /// The compacted base items.
    pub fn base_items(&self) -> impl Iterator<Item = &ItemState> {
        self.base.values()
    }

    /// The vault's genesis device id and DPK.
    pub fn genesis(&self) -> (DeviceId, [u8; ED25519_PK_LEN]) {
        (self.anchor.genesis_id, self.anchor.genesis_dpk)
    }

    /// The trust anchor: genesis id, genesis DPK and admin public key.
    pub fn anchor(&self) -> Anchor {
        self.anchor
    }

    /// The key epoch this engine works in.
    pub fn epoch(&self) -> u32 {
        self.write_key.0
    }

    /// Everything a joining device needs.
    pub fn export(&self) -> Export {
        let mut records: Vec<Vec<u8>> = self.log.values().map(|h| h.record.clone()).collect();
        records.extend(self.pending.iter().map(|p| p.record.clone()));
        Export {
            base_vv: self.vv.clone(),
            base_items: self.base.values().cloned().collect(),
            records,
            ring: self.ring.clone(),
            anchor: self.anchor,
        }
    }

    // ---- views -----------------------------------------------------------------------

    /// One item (including a purge tombstone).
    pub fn item(&self, id: &ItemId) -> Option<&ItemState> {
        self.items.get(id)
    }

    /// Every item including tombstones and partial items, by id.
    pub fn items(&self) -> impl Iterator<Item = &ItemState> {
        self.items.values()
    }

    /// Items to show: type set, not purged.
    pub fn visible_items(&self) -> Vec<&ItemState> {
        self.items.values().filter(|i| i.visible()).collect()
    }

    /// Canonical encoding of the whole item state (an array of items by id), for comparing
    /// devices byte for byte. Contains secrets.
    pub fn state_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let mut v = Value::Array(self.items.values().map(ItemState::to_value).collect());
        let out = keylet_cbor::encode(&v);
        v.zeroize();
        zeroize::Zeroizing::new(out)
    }

    /// The device registry as currently replayed.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Devices flagged for equivocation or clock drift.
    pub fn flagged_devices(&self) -> &BTreeMap<DeviceId, DeviceFlags> {
        &self.flags
    }

    /// Number of records waiting for a gap or an unknown device.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Number of records held in the log (not folded into the base).
    pub fn log_len(&self) -> usize {
        self.log.len()
    }

    /// The highest HLC this device has issued or seen.
    pub fn last_hlc(&self) -> Hlc {
        self.clock.last()
    }
}

// ---- Keylet Sync mailbox (ADR 0003 §14) -----------------------------------------------------

impl Engine {
    /// The OLK, address and token of the mailbox of `key`, if the ring holds it.
    fn mailbox_creds(&self, key: &KeyId) -> Option<(Olk, Mbid, Mbt)> {
        let vk = self.ring.get(key)?;
        Some((
            Olk::derive(vk, &self.vault_id, key.0),
            Mbid::derive(vk, &self.vault_id, key.0),
            Mbt::derive(vk, &self.vault_id, key.0),
        ))
    }

    /// One mailbox per key in the ring: every one must be read, because an uploader chooses a
    /// mailbox by its own view of what we hold.
    pub fn mailbox_reads(&self) -> Vec<MailboxRef> {
        self.ring
            .ids()
            .filter_map(|key| {
                let (_, mbid, mbt) = self.mailbox_creds(key)?;
                Some(MailboxRef {
                    key: *key,
                    mbid: mbid.0,
                    token: Zeroizing::new(*mbt.as_bytes()),
                    rid: mailbox_reader_id(&mbt, &self.id),
                    after: self.mailboxes.get(key).map_or(0, |m| m.after),
                })
            })
            .collect()
    }

    /// Consumes mailbox downloads: refreshes the held lists, opens every segment, feeds all
    /// their records to one [`Engine::receive`] and records the acks of writers that are active
    /// and signed their segment. Returns the report and, per mailbox, the highest id among
    /// the segments that opened, which the platform acks (then calls [`Engine::mailbox_acked`]).
    /// A segment that fails to open is skipped and never moves the cursor.
    pub fn mailbox_receive(
        &mut self,
        downloads: Vec<Download>,
        now_ms: u64,
    ) -> (ReceiveReport, Vec<(KeyId, u64)>) {
        let mut records: Vec<Vec<u8>> = Vec::new();
        let mut opened = Vec::new();
        let mut seen = Vec::new();
        let legacy = self.legacy_wipe;
        for d in downloads {
            let Some((olk, _, _)) = self.mailbox_creds(&d.key) else {
                continue;
            };
            let held: BTreeSet<u64> = d.held.iter().copied().collect();
            if let Some(m) = self.mailboxes.get_mut(&d.key) {
                m.held.retain(|h| held.contains(&h.id));
            }
            let mut top = 0;
            for (id, bytes) in &d.segments {
                if let Ok(seg) = open_segment(&olk, &self.vault_id, d.key, bytes) {
                    // A build from before ADR 0008 can't decode a v2 segment.
                    if legacy && seg.v2 {
                        continue;
                    }
                    top = top.max(*id);
                    // A deleted archive takes no more old-chain content (ADR 0013 V5): only
                    // the control messages of authentic segments (wipe reports).
                    if !self.archive.deleted {
                        records.extend(seg.records.iter().cloned());
                    }
                    opened.push(seg);
                }
            }
            if top > 0 {
                seen.push((d.key, top));
            }
        }
        let mut rep = self.receive(&records, now_ms);
        for seg in opened {
            let Some(dpk) = self.registry.dpk(&seg.writer) else {
                continue;
            };
            if !seg.verify(&dpk) {
                continue;
            }
            if self.registry.is_active(&seg.writer) {
                self.record_ack(seg.writer, &seg.vv);
                if seg.v2 {
                    self.control.v2_peers.insert(seg.writer);
                }
            }
            // Control messages are signed one by one; the segment only had to be authentic.
            for c in &seg.controls {
                self.take_control(c, now_ms, &mut rep);
            }
        }
        (rep, seen)
    }

    /// Binds the mailbox state to the server whose normalized URL hashes to `server`. Cursors
    /// and held segments belong to one server: if it differs from the recorded one (or none was
    /// recorded), every mailbox's `after`, held segments and announced VV are dropped, as are
    /// uploads in flight. Persisted by the next save.
    pub fn mailbox_bind_server(&mut self, server: [u8; 32]) {
        if self.mailbox_server == Some(server) {
            return;
        }
        for m in self.mailboxes.values_mut() {
            *m = MailboxState::default();
        }
        self.mailboxes.retain(|_, m| *m != MailboxState::default());
        self.uploads.clear();
        // Announcements and wipe deliveries went to the old server.
        self.control.hello_sent.clear();
        self.control.wipe_sent.clear();
        self.mailbox_server = Some(server);
    }

    /// The server accepted our ack up to `upto`: advance the mailbox's `after`.
    pub fn mailbox_acked(&mut self, key: KeyId, upto: u64) {
        let m = self.mailboxes.entry(key).or_default();
        m.after = m.after.max(upto);
    }

    /// `(key, author, seq)` of every key op that makes a device a holder, from valid key ops.
    /// An author counts with seq 0, so it is always confirmed.
    fn key_proofs(&self, genesis_epoch: u32) -> BTreeMap<DeviceId, Vec<(KeyId, DeviceId, u64)>> {
        let mut out: BTreeMap<DeviceId, Vec<(KeyId, DeviceId, u64)>> = BTreeMap::new();
        for h in self.log.values() {
            let Some(op) = &h.op else { continue };
            if op.epoch != genesis_epoch
                || !self.registry.accepts_strict(&op.device_id, &h.dpk, op.seq)
            {
                continue;
            }
            match &op.body {
                OpBody::VkRotate {
                    epoch,
                    commit,
                    deliveries,
                } => {
                    let k = (*epoch, *commit);
                    out.entry(op.device_id)
                        .or_default()
                        .push((k, op.device_id, 0));
                    for (d, _) in deliveries {
                        out.entry(*d).or_default().push((k, op.device_id, op.seq));
                    }
                }
                OpBody::VkGrant {
                    device_id, keys, ..
                } => {
                    for k in keys {
                        out.entry(*device_id)
                            .or_default()
                            .push((*k, op.device_id, op.seq));
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// The log records `peer` lacks per its last acknowledged VV, minus what our held segments
    /// in mailbox `t` that list it already cover (ranges chained from the ack). Empty while
    /// the peer has not spoken.
    fn mailbox_needs(&self, peer: &DeviceId, t: &KeyId) -> BTreeSet<(DeviceId, u64)> {
        let mut out = BTreeSet::new();
        let Some(ack) = self.acks.get(peer) else {
            return out;
        };
        let held: Vec<&HeldSegment> = self.mailboxes.get(t).map_or_else(Vec::new, |m| {
            m.held.iter().filter(|h| h.readers.contains(peer)).collect()
        });
        let devices: BTreeSet<DeviceId> = self
            .log
            .keys()
            .map(|(d, _)| *d)
            .filter(|d| d != peer)
            .collect();
        for d in devices {
            let mut cur = ack.get(&d);
            loop {
                let next = held
                    .iter()
                    .filter_map(|h| h.ranges.get(&d))
                    .filter(|(lo, hi)| *lo <= cur.saturating_add(1) && *hi > cur)
                    .map(|(_, hi)| *hi)
                    .max();
                match next {
                    Some(hi) => cur = hi,
                    None => break,
                }
            }
            out.extend(
                self.log
                    .range((d, cur.saturating_add(1))..=(d, u64::MAX))
                    .map(|(k, _)| *k),
            );
        }
        out
    }

    /// Splits `need` (in `(device, seq)` order) into groups whose sealed segments stay within
    /// [`MAX_SEGMENT`]: a conservative budget that allows for Padmé padding. Always at least one
    /// group, possibly empty (an announcement).
    fn split_for_segments(&self, need: &BTreeSet<(DeviceId, u64)>) -> Vec<Vec<(DeviceId, u64)>> {
        let overhead = 512 + 40 * self.vv.iter().count();
        let budget = MAX_SEGMENT.saturating_sub(overhead) / 9 * 8;
        let mut out = Vec::new();
        let mut cur = Vec::new();
        let mut size = 0usize;
        for k in need {
            let len = self.log.get(k).map_or(0, |h| h.record.len()) + 9;
            if !cur.is_empty() && size + len > budget {
                out.push(core::mem::take(&mut cur));
                size = 0;
            }
            cur.push(*k);
            size += len;
        }
        out.push(cur);
        out
    }

    /// Plans this round's uploads (ADR 0003 §14, steps 5 and 6). Supersedes any earlier plan:
    /// uploads not confirmed with [`Engine::mailbox_uploaded`] are simply planned again.
    ///
    /// Each active peer is written to in the newest mailbox whose key it is confirmed to hold:
    /// it holds the key per the log *and* its acknowledged VV covers the key op that gave it
    /// the key (the author counts at once). Otherwise a peer addressed by a rotation could not
    /// yet open the mailbox that carries the rotation.
    pub fn mailbox_plan(&mut self) -> Result<Vec<PlannedUpload>, Error> {
        self.uploads.clear();
        if !self.can_author() {
            return Ok(Vec::new());
        }
        let genesis = self.genesis_key();
        let proofs = self.key_proofs(genesis.0);
        let ring_ids: Vec<KeyId> = self.ring.ids().copied().collect();
        // T(P): the newest key P is confirmed to hold (ADR 0003 §14).
        let target_of = |p: &DeviceId| -> KeyId {
            let ack = self.acks.get(p);
            ring_ids
                .iter()
                .rev()
                .find(|k| {
                    proofs.get(p).is_some_and(|v| {
                        v.iter().any(|(pk, author, seq)| {
                            pk == *k && (*seq == 0 || ack.is_some_and(|vv| vv.get(author) >= *seq))
                        })
                    })
                })
                .copied()
                .unwrap_or(genesis)
        };
        let peers: Vec<DeviceId> = self
            .registry
            .active()
            .into_iter()
            .filter(|d| *d != self.id)
            .collect();
        type Needs = BTreeSet<(DeviceId, u64)>;
        let mut boxes: BTreeMap<KeyId, Vec<(DeviceId, Needs)>> = BTreeMap::new();
        // A retired old mailbox (ADR 0013 V5) carries only wipe-pending deliveries.
        let peers = if self.archive.retired {
            Vec::new()
        } else {
            peers
        };
        for p in peers {
            let t = target_of(&p);
            let needs = self.mailbox_needs(&p, &t);
            boxes.entry(t).or_default().push((p, needs));
        }
        // Wipe-pending devices (ADR 0008 §3): device ops only, at a key they hold.
        let now_ms = self.clock.last().ms();
        let mut wipe_boxes: Vec<(KeyId, DeviceId, Needs)> = Vec::new();
        let mut targets: BTreeMap<DeviceId, u64> = BTreeMap::new();
        // `wipe_orders` is empty for a build from before ADR 0008.
        for o in self.wipe_orders() {
            let since = targets.entry(o.target).or_insert(o.hlc.ms());
            *since = (*since).min(o.hlc.ms());
        }
        for (w, since) in targets {
            if w == self.id
                || self.control.wiped.contains_key(&w)
                || now_ms > since.saturating_add(WIPE_DELIVERY_MS)
            {
                continue;
            }
            let t = target_of(&w);
            let ack = self.acks.get(&w);
            let sent = self.control.wipe_sent.get(&w);
            let floor = |d: &DeviceId| {
                ack.map_or(0, |v| v.get(d))
                    .max(sent.map_or(0, |v| v.get(d)))
            };
            let needs: Needs = self
                .log
                .iter()
                .filter(|((d, s), h)| {
                    *d != w
                        && *s > floor(d)
                        && h.op
                            .as_ref()
                            .is_some_and(|o| o.body.is_device_op() && o.epoch <= t.0)
                })
                .map(|(k, _)| *k)
                .collect();
            if !needs.is_empty() {
                wipe_boxes.push((t, w, needs));
            }
        }
        let mut out = Vec::new();
        let mut inflight = Vec::new();
        let mut ticket = self.next_ticket;
        for (m, entries) in &boxes {
            let announce =
                self.mailboxes.get(m).and_then(|s| s.announced.as_ref()) != Some(&self.vv);
            let readers: Vec<_> = entries
                .iter()
                .filter(|(_, n)| announce || !n.is_empty())
                .collect();
            let Some((olk, mbid, mbt)) = self.mailbox_creds(m) else {
                continue;
            };
            for group in readers.chunks(MAX_READERS) {
                let need: Needs = group.iter().flat_map(|(_, n)| n.iter().copied()).collect();
                let rids: Vec<[u8; 16]> = group
                    .iter()
                    .map(|(d, _)| mailbox_reader_id(&mbt, d))
                    .collect();
                for chunk in self.split_for_segments(&need) {
                    let (wire, ranges) = self.records_segment(&olk, *m, &chunk)?;
                    ticket += 1;
                    inflight.push((
                        ticket,
                        InFlight {
                            key: *m,
                            readers: group.iter().map(|(d, _)| *d).collect(),
                            ranges,
                            vv: self.vv.clone(),
                            what: Flight::Records,
                        },
                    ));
                    out.push(PlannedUpload {
                        ticket,
                        key: *m,
                        mbid: mbid.0,
                        token: Zeroizing::new(*mbt.as_bytes()),
                        writer: mailbox_reader_id(&mbt, &self.id),
                        readers: rids.clone(),
                        segment: wire,
                    });
                }
            }
        }
        // Control segments (ADR 0008 §2): the v2 announcement to peers that haven't had it,
        // and queued LockAlls to peers confirmed to read them (or getting the announcement).
        self.outbox
            .retain(|o| !o.pending.is_empty() && o.hlc.ms().saturating_add(OUTBOX_TTL_MS) > now_ms);
        for (m, entries) in boxes.iter().filter(|_| !self.legacy_wipe) {
            let hello: BTreeSet<DeviceId> = entries
                .iter()
                .map(|(d, _)| *d)
                .filter(|d| !self.control.hello_sent.contains(d))
                .collect();
            let mut readers = hello.clone();
            let mut controls: Vec<(Hlc, Vec<u8>, BTreeSet<DeviceId>)> = Vec::new();
            for o in self.outbox.iter().take(MAX_CONTROLS) {
                let to: BTreeSet<DeviceId> = entries
                    .iter()
                    .map(|(d, _)| *d)
                    .filter(|d| {
                        o.pending.contains(d)
                            && (self.control.v2_peers.contains(d) || hello.contains(d))
                    })
                    .collect();
                if !to.is_empty() {
                    readers.extend(to.iter().copied());
                    controls.push((o.hlc, o.wire.clone(), to));
                }
            }
            if readers.is_empty() {
                continue;
            }
            let Some((olk, mbid, mbt)) = self.mailbox_creds(m) else {
                continue;
            };
            let wires: Vec<Vec<u8>> = controls.iter().map(|(_, w, _)| w.clone()).collect();
            let readers: Vec<DeviceId> = readers.into_iter().collect();
            for group in readers.chunks(MAX_READERS) {
                let seg = seal_control_segment(
                    &olk,
                    &self.vault_id,
                    *m,
                    self.id,
                    &self.vv,
                    &wires,
                    |msg| self.sign(msg),
                )?;
                ticket += 1;
                inflight.push((
                    ticket,
                    InFlight {
                        key: *m,
                        readers: group.to_vec(),
                        ranges: BTreeMap::new(),
                        vv: self.vv.clone(),
                        what: Flight::Control {
                            hello: group
                                .iter()
                                .filter(|d| hello.contains(*d))
                                .copied()
                                .collect(),
                            controls: controls
                                .iter()
                                .map(|(h, _, to)| {
                                    (
                                        *h,
                                        group.iter().filter(|d| to.contains(*d)).copied().collect(),
                                    )
                                })
                                .collect(),
                        },
                    },
                ));
                out.push(PlannedUpload {
                    ticket,
                    key: *m,
                    mbid: mbid.0,
                    token: Zeroizing::new(*mbt.as_bytes()),
                    writer: mailbox_reader_id(&mbt, &self.id),
                    readers: group.iter().map(|d| mailbox_reader_id(&mbt, d)).collect(),
                    segment: seg,
                });
            }
        }
        for (m, w, needs) in wipe_boxes {
            let Some((olk, mbid, mbt)) = self.mailbox_creds(&m) else {
                continue;
            };
            for chunk in self.split_for_segments(&needs) {
                let (wire, ranges) = self.records_segment(&olk, m, &chunk)?;
                ticket += 1;
                inflight.push((
                    ticket,
                    InFlight {
                        key: m,
                        readers: vec![w],
                        ranges,
                        vv: self.vv.clone(),
                        what: Flight::Wipe { target: w },
                    },
                ));
                out.push(PlannedUpload {
                    ticket,
                    key: m,
                    mbid: mbid.0,
                    token: Zeroizing::new(*mbt.as_bytes()),
                    writer: mailbox_reader_id(&mbt, &self.id),
                    readers: vec![mailbox_reader_id(&mbt, &w)],
                    segment: wire,
                });
            }
        }
        self.next_ticket = ticket;
        self.uploads.extend(inflight);
        Ok(out)
    }

    /// Seals a v1 segment with the log records `chunk` names; returns it with the per-device
    /// seq ranges it covers.
    fn records_segment(
        &self,
        olk: &Olk,
        key: KeyId,
        chunk: &[(DeviceId, u64)],
    ) -> Result<(Vec<u8>, Ranges), Error> {
        let records = chunk
            .iter()
            .filter_map(|k| self.log.get(k).map(|h| h.record.clone()))
            .collect();
        let seg = Segment {
            writer: self.id,
            vv: self.vv.clone(),
            records,
        };
        let wire = seal_segment(olk, &self.vault_id, key, &seg, |msg| self.sign(msg))?;
        let mut ranges: BTreeMap<DeviceId, (u64, u64)> = BTreeMap::new();
        for (d, s) in chunk {
            let r = ranges.entry(*d).or_insert((*s, *s));
            r.0 = r.0.min(*s);
            r.1 = r.1.max(*s);
        }
        Ok((wire, ranges))
    }

    /// The server stored the planned upload `ticket` as segment `id`: remember it as held and
    /// the VV it carried as announced (or what a control or wipe upload delivered). An unknown
    /// ticket does nothing.
    pub fn mailbox_uploaded(&mut self, ticket: u64, id: u64) {
        let Some(up) = self.uploads.remove(&ticket) else {
            return;
        };
        match up.what {
            Flight::Records => {
                let m = self.mailboxes.entry(up.key).or_default();
                m.held.push(HeldSegment {
                    id,
                    readers: up.readers,
                    ranges: up.ranges,
                });
                m.announced = Some(up.vv);
            }
            Flight::Control { hello, controls } => {
                self.control.hello_sent.extend(hello);
                for (h, to) in controls {
                    if let Some(o) = self.outbox.iter_mut().find(|o| o.hlc == h) {
                        for d in &to {
                            o.pending.remove(d);
                        }
                    }
                }
                self.outbox.retain(|o| !o.pending.is_empty());
            }
            Flight::Wipe { target } => {
                let sent = self.control.wipe_sent.entry(target).or_default();
                for (d, (_, hi)) in up.ranges {
                    if sent.get(&d) < hi {
                        sent.set(d, hi);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::op::test_util::{keys, record_for, vk};
    use crate::op::{OpKind, seal_record};

    const V: VaultId = [7; 16];
    const T0: u64 = 1_700_000_000_000;
    const IDS: [DeviceId; 3] = [[1; 16], [2; 16], [3; 16]];

    fn admin() -> AdminKey {
        AdminKey::from_bytes([7; 32])
    }

    fn anchor() -> Anchor {
        Anchor {
            genesis_id: IDS[0],
            genesis_dpk: keys(1).dpk(),
            admin_pk: Some(admin().public()),
        }
    }

    fn item(n: u8) -> ItemId {
        [n; 16]
    }

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    /// G (index 0) creates the vault and adds B (1) and C (2), who join from its export.
    fn trio() -> [Engine; 3] {
        let mut g = Engine::create_vault_with_id(
            V,
            IDS[0],
            keys(1),
            vk(9),
            1,
            Some(admin().public()),
            Value::Map(vec![]),
            T0,
        )
        .unwrap();
        g.add_device(record_for(&keys(2), IDS[1]), &admin(), T0 + 1)
            .unwrap();
        g.add_device(record_for(&keys(3), IDS[2]), &admin(), T0 + 2)
            .unwrap();
        let ex = g.export();
        let b = Engine::join(V, anchor(), keys(2), vk(9), 1, &ex, T0 + 3).unwrap();
        let c = Engine::join(V, anchor(), keys(3), vk(9), 1, &ex, T0 + 3).unwrap();
        [g, b, c]
    }

    fn sync(a: &mut Engine, b: &mut Engine, now: u64) {
        let ra = a.records_missing_from(b.version_vector());
        let rb = b.records_missing_from(a.version_vector());
        b.receive(&ra, now);
        a.receive(&rb, now);
        let (va, vb) = (a.version_vector().clone(), b.version_vector().clone());
        a.record_ack(*b.device_id(), &vb);
        b.record_ack(*a.device_id(), &va);
    }

    fn sync_all(e: &mut [Engine; 3], now: u64) {
        for _ in 0..3 {
            for (i, j) in [(0, 1), (0, 2), (1, 2)] {
                let (x, y) = e.split_at_mut(j);
                sync(&mut x[i], &mut y[0], now);
            }
        }
    }

    fn login(e: &mut Engine, id: u8, title: &str, now: u64) -> Vec<u8> {
        e.put(item(id), vec![(0, Value::Int(0)), (16, text(title))], now)
            .unwrap()
    }

    #[test]
    fn create_vault_emits_device_add_at_seq_1() {
        let g = Engine::create_vault_with_id(
            V,
            IDS[0],
            keys(1),
            vk(9),
            1,
            Some(admin().public()),
            Value::Map(vec![]),
            T0,
        )
        .unwrap();
        assert_eq!(g.version_vector().get(&IDS[0]), 1);
        assert!(g.registry().is_active(&IDS[0]));
        assert_eq!(g.log_len(), 1);
        let r = Engine::create_vault(V, keys(1), vk(9), 1, None, Value::Map(vec![]), T0).unwrap();
        assert!(r.registry().is_active(r.device_id()));
    }

    #[test]
    fn join_requires_own_add_and_syncs_items() {
        let mut g = Engine::create_vault_with_id(
            V,
            IDS[0],
            keys(1),
            vk(9),
            1,
            Some(admin().public()),
            Value::Map(vec![]),
            T0,
        )
        .unwrap();
        login(&mut g, 1, "pre", T0 + 1);
        assert_eq!(
            Engine::join(V, anchor(), keys(2), vk(9), 1, &g.export(), T0).unwrap_err(),
            Error::NotAdded
        );
        g.add_device(record_for(&keys(2), IDS[1]), &admin(), T0 + 2)
            .unwrap();
        let b = Engine::join(V, anchor(), keys(2), vk(9), 1, &g.export(), T0 + 3).unwrap();
        assert_eq!(b.device_id(), &IDS[1]);
        assert_eq!(b.visible_items().len(), 1);
        assert_eq!(b.state_bytes(), g.state_bytes());
        assert_eq!(b.version_vector(), g.version_vector());
        // A wrong genesis anchor cannot be joined under.
        assert!(
            Engine::join(
                V,
                Anchor {
                    genesis_dpk: keys(5).dpk(),
                    ..anchor()
                },
                keys(2),
                vk(9),
                1,
                &g.export(),
                T0,
            )
            .is_err()
        );
    }

    #[test]
    fn local_ops_are_gapless_and_clock_is_monotonic() {
        let [mut g, ..] = trio();
        let mut last = g.last_hlc();
        for i in 0..5u8 {
            login(&mut g, i, "x", T0); // time standing still
            assert!(g.last_hlc() > last);
            last = g.last_hlc();
        }
        assert_eq!(g.version_vector().get(&IDS[0]), 3 + 5);
    }

    #[test]
    fn duplicates_and_out_of_order_receipt() {
        let [mut g, mut b, _] = trio();
        let r1 = login(&mut g, 1, "a", T0 + 10);
        let r2 = g.put(item(1), vec![(16, text("b"))], T0 + 11).unwrap();
        let r3 = g.put(item(1), vec![(16, text("c"))], T0 + 12).unwrap();
        // 3 then 1 then 2 then 2 again then 1 again.
        let rep = b.receive(std::slice::from_ref(&r3), T0 + 20);
        assert_eq!((rep.accepted, rep.pending), (0, 1));
        assert_eq!(b.version_vector().get(&IDS[0]), 3, "gap: not counted");
        let rep = b.receive(&[r1.clone(), r2.clone(), r2.clone(), r1.clone()], T0 + 20);
        assert_eq!(rep.accepted, 3);
        assert_eq!(rep.duplicates, 2);
        assert_eq!(rep.pending, 0);
        assert_eq!(b.version_vector().get(&IDS[0]), 6);
        let again = b.receive(&[r1, r2, r3], T0 + 21);
        assert_eq!((again.accepted, again.duplicates), (0, 3));
        assert_eq!(b.state_bytes(), g.state_bytes());
        // pending is deduplicated too
        let [mut g2, mut b2, _] = trio();
        login(&mut g2, 1, "a", T0 + 10);
        let r2 = g2.put(item(1), vec![(16, text("b"))], T0 + 11).unwrap();
        b2.receive(&[r2.clone(), r2.clone()], T0);
        assert_eq!(b2.pending_len(), 1);
    }

    #[test]
    fn unknown_device_waits_then_resolves() {
        let mut g = Engine::create_vault_with_id(
            V,
            IDS[0],
            keys(1),
            vk(9),
            1,
            Some(admin().public()),
            Value::Map(vec![]),
            T0,
        )
        .unwrap();
        g.add_device(record_for(&keys(2), IDS[1]), &admin(), T0 + 1)
            .unwrap();
        let mut b = Engine::join(V, anchor(), keys(2), vk(9), 1, &g.export(), T0 + 2).unwrap();
        let add_c = g
            .add_device(record_for(&keys(3), IDS[2]), &admin(), T0 + 3)
            .unwrap();
        let mut c = Engine::join(V, anchor(), keys(3), vk(9), 1, &g.export(), T0 + 4).unwrap();
        let rc = login(&mut c, 1, "from c", T0 + 5);
        let rep = b.receive(&[rc], T0 + 6);
        assert_eq!((rep.accepted, rep.pending), (0, 1));
        assert_eq!(b.version_vector().get(&IDS[2]), 0);
        assert!(b.visible_items().is_empty());
        let rep = b.receive(&[add_c], T0 + 7);
        assert_eq!(rep.accepted, 2);
        assert_eq!(rep.pending, 0);
        assert!(rep.registry_changed);
        assert_eq!(b.version_vector().get(&IDS[2]), 1);
        assert_eq!(b.visible_items().len(), 1);
    }

    #[test]
    fn forged_signature_is_dropped_and_not_counted() {
        let [mut g, b, _] = trio();
        let op = Op {
            vault_id: V,
            epoch: 1,
            device_id: IDS[1],
            seq: b.version_vector().get(&IDS[1]) + 1,
            hlc: Hlc::from_ms(T0 + 50),
            body: OpBody::ItemPurge { item_id: item(1) },
        };
        let forged = seal_record(&Olk::derive(&vk(9), &V, 1), &keys(77), &op).unwrap();
        let rep = g.receive(&[forged], T0 + 60);
        assert_eq!((rep.accepted, rep.invalid), (0, 1));
        assert_eq!(g.version_vector().get(&IDS[1]), 0);
        assert!(g.item(&item(1)).is_none());
        assert!(g.flagged_devices().is_empty());
    }

    #[test]
    fn garbage_and_wrong_key_records_never_panic() {
        let [mut g, ..] = trio();
        let good = login(&mut g, 1, "a", T0 + 5);
        let mut recs: Vec<Vec<u8>> = vec![
            vec![],
            vec![0; 5],
            vec![0xff; 100],
            good[..good.len() - 1].to_vec(),
        ];
        for i in (0..good.len()).step_by(7) {
            let mut t = good.clone();
            t[i] ^= 0x40;
            recs.push(t);
        }
        let mut other = Engine::create_vault_with_id(
            V,
            IDS[0],
            keys(1),
            vk(10),
            1,
            Some(admin().public()),
            Value::Map(vec![]),
            T0,
        )
        .unwrap();
        recs.push(login(&mut other, 1, "other olk", T0 + 5));
        let [_, mut b, _] = trio();
        let n = recs.len();
        let rep = b.receive(&recs, T0 + 9);
        // Wrong-key records and a flipped epoch byte are "no key"; the rest is invalid.
        assert_eq!(rep.invalid + rep.no_key, n);
        assert!(rep.no_key >= 1);
        assert_eq!(rep.accepted, 0);
    }

    #[test]
    fn equivocation_keeps_first_and_flags() {
        let [mut g, mut b, _] = trio();
        let r = login(&mut b, 1, "first", T0 + 5);
        g.receive(std::slice::from_ref(&r), T0 + 6);
        let seq = b.version_vector().get(&IDS[1]);
        let evil = Op {
            vault_id: V,
            epoch: 1,
            device_id: IDS[1],
            seq,
            hlc: Hlc::from_ms(T0 + 9),
            body: OpBody::ItemPut {
                item_id: item(1),
                writes: vec![(16, SecretValue::new(text("second")))],
            },
        };
        let second = seal_record(&Olk::derive(&vk(9), &V, 1), &keys(2), &evil).unwrap();
        let rep = g.receive(&[second], T0 + 10);
        assert_eq!(rep.equivocations, vec![IDS[1]]);
        assert!(g.flagged_devices()[&IDS[1]].equivocation);
        assert_eq!(g.item(&item(1)).unwrap().value(16), Some(&text("first")));
        // Re-sending the same equivocation does not re-report; the first record is still served.
        assert!(
            g.receive(std::slice::from_ref(&r), T0 + 11)
                .equivocations
                .is_empty()
        );
        assert!(g.records_missing_from(&VersionVector::new()).contains(&r));
    }

    #[test]
    fn clock_drift_flags_the_sender_but_state_uses_signed_hlc() {
        let [mut g, mut b, _] = trio();
        let two_days = 2 * 24 * 3600 * 1000;
        let r = login(&mut b, 1, "future", T0 + two_days);
        let rep = g.receive(&[r], T0);
        assert_eq!(rep.clock_drift, vec![IDS[1]]);
        assert!(g.flagged_devices()[&IDS[1]].clock_drift);
        let w = g
            .item(&item(1))
            .unwrap()
            .field(16)
            .unwrap()
            .winner()
            .unwrap()
            .hlc;
        assert_eq!(w.ms(), T0 + two_days);
        // Absorption is capped at 24 h ahead, so G's edit does not beat the 2-days-ahead write
        // yet, but it is kept in history and the clock is not poisoned.
        g.put(item(1), vec![(16, text("later"))], T0 + 10).unwrap();
        let reg = g.item(&item(1)).unwrap().field(16).unwrap();
        assert_eq!(reg.winner().unwrap().value.get(), &text("future"));
        assert_eq!(reg.history()[0].value.get(), &text("later"));
        assert!(g.last_hlc().ms() <= T0 + 10 + crate::DRIFT_LIMIT_MS + 1);
    }

    #[test]
    fn unknown_kinds_are_kept_and_forwarded() {
        let [mut g, b, mut c] = trio();
        let op = Op {
            vault_id: V,
            epoch: 1,
            device_id: IDS[1],
            seq: b.version_vector().get(&IDS[1]) + 1,
            hlc: Hlc::from_ms(T0 + 5),
            body: OpBody::Other {
                kind: 0x14,
                raw: vec![1, 2, 3],
            },
        };
        assert_eq!(op.kind(), OpKind::Other(0x14));
        let r = seal_record(&Olk::derive(&vk(9), &V, 1), &keys(2), &op).unwrap();
        let rep = g.receive(std::slice::from_ref(&r), T0 + 6);
        assert_eq!(rep.accepted, 1);
        assert_eq!(g.version_vector().get(&IDS[1]), 1);
        assert!(g.items().next().is_none());
        c.receive(&g.records_missing_from(c.version_vector()), T0 + 7);
        assert_eq!(c.version_vector().get(&IDS[1]), 1);
    }

    #[test]
    fn purge_wins_against_concurrent_edit() {
        let mut e = trio();
        login(&mut e[0], 1, "a", T0 + 10);
        sync_all(&mut e, T0 + 11);
        e[1].put(item(1), vec![(16, text("edit"))], T0 + 20)
            .unwrap();
        e[2].purge(item(1), T0 + 15).unwrap();
        sync_all(&mut e, T0 + 30);
        for x in &e {
            assert!(x.item(&item(1)).unwrap().is_purged());
            assert!(x.visible_items().is_empty());
            assert_eq!(x.state_bytes(), e[0].state_bytes());
        }
    }

    #[test]
    fn removal_cutoff_retracts_ops_past_it_and_rebuilds() {
        let mut e = trio();
        sync_all(&mut e, T0 + 5);
        let c1 = login(&mut e[2], 1, "c1", T0 + 10);
        let c2 = login(&mut e[2], 2, "c2", T0 + 11);
        let c3 = e[2].put(item(1), vec![(16, text("c3"))], T0 + 12).unwrap();
        // B gets all of C's ops; G gets only the first, then removes C.
        e[1].receive(&[c1.clone(), c2.clone(), c3.clone()], T0 + 13);
        e[0].receive(std::slice::from_ref(&c1), T0 + 13);
        assert_eq!(e[1].visible_items().len(), 2);
        let rm = e[0]
            .remove_device(IDS[2], false, &admin(), T0 + 14)
            .unwrap();
        assert_eq!(e[0].registry().cut(&IDS[2]), Some(1));
        // G still accepts (verifies, counts) later ops from C, with no effect.
        e[0].receive(&[c2, c3], T0 + 15);
        assert_eq!(e[0].version_vector().get(&IDS[2]), 3);
        assert_eq!(e[0].visible_items().len(), 1);
        // B sees the removal late: retraction rebuild.
        let rep = e[1].receive(&[rm], T0 + 16);
        assert!(rep.registry_changed && rep.items_rebuilt);
        assert_eq!(e[1].visible_items().len(), 1);
        assert_eq!(e[1].state_bytes(), e[0].state_bytes());
        assert_eq!(e[1].item(&item(1)).unwrap().value(16), Some(&text("c1")));
        // C is not active any more and cannot be removed twice.
        assert_eq!(
            e[0].remove_device(IDS[2], true, &admin(), T0 + 17),
            Err(Error::UnknownDevice)
        );
        assert_eq!(
            e[0].add_device(record_for(&keys(3), IDS[2]), &admin(), T0 + 18),
            Err(Error::AlreadyKnown)
        );
        e[2].receive(&e[0].records_missing_from(e[2].version_vector()), T0 + 19);
        assert_eq!(
            e[2].put(item(3), vec![(0, Value::Int(0))], T0 + 20),
            Err(Error::NotActive)
        );
    }

    #[test]
    fn concurrent_removes_take_the_min_cutoff() {
        let mut e = trio();
        sync_all(&mut e, T0 + 5);
        let c1 = login(&mut e[2], 1, "c1", T0 + 10);
        let c2 = login(&mut e[2], 2, "c2", T0 + 11);
        e[0].receive(std::slice::from_ref(&c1), T0 + 12);
        e[1].receive(&[c1, c2], T0 + 12);
        let r0 = e[0]
            .remove_device(IDS[2], false, &admin(), T0 + 13)
            .unwrap();
        let r1 = e[1].remove_device(IDS[2], true, &admin(), T0 + 13).unwrap();
        e[0].receive(&[r1], T0 + 14);
        e[1].receive(&[r0], T0 + 14);
        sync_all(&mut e, T0 + 20);
        assert_eq!(e[0].registry().cut(&IDS[2]), Some(1));
        assert_eq!(e[1].registry().cut(&IDS[2]), Some(1));
        assert_eq!(e[0].visible_items().len(), 1);
        assert_eq!(e[0].state_bytes(), e[1].state_bytes());
        assert!(e[0].registry().lost(&IDS[2]));
    }

    #[test]
    fn compaction_needs_acks_and_keeps_state_and_device_ops() {
        let mut e = trio();
        for i in 0..4u8 {
            login(&mut e[0], i, "x", T0 + 10 + u64::from(i));
        }
        assert_eq!(e[0].compact(), 0, "no acks yet");
        sync_all(&mut e, T0 + 20);
        let before = e[0].state_bytes();
        let log = e[0].log_len();
        let n = e[0].compact();
        assert_eq!(n, 4);
        assert_eq!(e[0].log_len(), log - 4);
        assert_eq!(e[0].state_bytes(), before);
        // A sponsor's export now carries a base; the joiner gets the same state.
        e[0].add_device(record_for(&keys(4), [4; 16]), &admin(), T0 + 30)
            .unwrap();
        let j = Engine::join(V, anchor(), keys(4), vk(9), 1, &e[0].export(), T0 + 31).unwrap();
        assert_eq!(j.state_bytes(), e[0].state_bytes());
        assert_eq!(j.version_vector(), e[0].version_vector());
        // The joiner can read the device list and keep syncing.
        assert!(j.registry().is_active(&IDS[2]));
        // Later ops from the others still arrive after compaction.
        login(&mut e[1], 9, "after", T0 + 40);
        sync_all(&mut e, T0 + 41);
        assert_eq!(e[0].visible_items().len(), 5);
        assert_eq!(e[0].state_bytes(), e[2].state_bytes());
        // A stale peer blocks compaction: an unacked op is never folded.
        let r = login(&mut e[2], 10, "unacked", T0 + 50);
        e[0].receive(&[r], T0 + 51);
        let c = e[0].compact();
        assert_eq!(c, 0, "C's op is not acked by B");
    }

    /// Four devices `[A, B, X, Y]` (ids 1..4), fully synced and acked.
    fn quad() -> Vec<Engine> {
        let mut g = Engine::create_vault_with_id(
            V,
            IDS[0],
            keys(1),
            vk(9),
            1,
            Some(admin().public()),
            Value::Map(vec![]),
            T0,
        )
        .unwrap();
        for (k, id) in [(2u8, [2; 16]), (3, [3; 16]), (4, [4; 16])] {
            g.add_device(record_for(&keys(k), id), &admin(), T0 + u64::from(k))
                .unwrap();
        }
        let ex = g.export();
        let mut e = vec![g];
        for k in 2..=4u8 {
            e.push(Engine::join(V, anchor(), keys(k), vk(9), 1, &ex, T0 + 10).unwrap());
        }
        for _ in 0..3 {
            for i in 0..4 {
                for j in (i + 1)..4 {
                    pull(&mut e, i, j, T0 + 11);
                    pull(&mut e, j, i, T0 + 11);
                }
            }
        }
        e
    }

    /// Delivers everything `from` has that `to` lacks, then acks `from`'s view at `to`.
    fn pull(e: &mut [Engine], from: usize, to: usize, now: u64) {
        let recs = e[from].records_missing_from(e[to].version_vector());
        e[to].receive(&recs, now);
        let (id, vv) = (*e[from].device_id(), e[from].version_vector().clone());
        e[to].record_ack(id, &vv);
    }

    #[test]
    fn removed_devices_in_cutoff_removal_arriving_late_does_not_diverge() {
        // e = [A, B, X, Y]
        let mut e = quad();
        let t = T0 + 100;
        let rx = login(&mut e[2], 1, "x-op", t); // X's item op (X, seq 1)
        // Y removes X with cutoff 0, so X's op is void. Only A hears of it.
        let ry = e[3].remove_device(IDS[2], false, &admin(), t + 1).unwrap();
        e[0].receive(&[ry], t + 2);
        assert!(e[0].registry().cut(&IDS[2]).is_some());
        // A removes Y; the cutoff covers Y's remove. B hears only A's remove.
        let ra = e[0].remove_device([4; 16], false, &admin(), t + 3).unwrap();
        e[1].receive(&[ra], t + 4);
        assert!(e[1].registry().is_removed(&[4; 16]));
        assert_eq!(e[1].version_vector().get(&[4; 16]), 0);
        // B gets X's op and everyone acks it, including past Y's cutoff on X.
        e[1].receive(std::slice::from_ref(&rx), t + 5);
        e[0].receive(std::slice::from_ref(&rx), t + 5);
        let (vx, va) = (e[2].version_vector().clone(), e[0].version_vector().clone());
        e[1].record_ack(IDS[2], &vx);
        e[1].record_ack(IDS[0], &va);
        e[0].record_ack(IDS[2], &vx);
        assert_eq!(
            e[1].compact(),
            0,
            "B does not yet hold Y's removal of X, so it must not fold X's op"
        );
        // Full sync: A, B and X agree.
        for _ in 0..3 {
            for i in 0..4 {
                for j in 0..4 {
                    if i != j {
                        pull(&mut e, i, j, t + 10);
                    }
                }
            }
        }
        assert_eq!(*e[0].state_bytes(), *e[1].state_bytes());
        assert_eq!(*e[0].state_bytes(), *e[2].state_bytes());
    }

    #[test]
    fn concurrent_mutual_removal_then_compaction_converges() {
        // e = [A, B, C, E]
        let mut e = quad();
        let t = T0 + 100;
        // A removes E while E removes A; neither has seen the other.
        let ra = e[0].remove_device([4; 16], false, &admin(), t).unwrap();
        let re = e[3].remove_device(IDS[0], false, &admin(), t).unwrap();
        // B and C get A's remove first, and A's later item op.
        let rput = login(&mut e[0], 1, "a-later", t + 1);
        for i in [1, 2] {
            e[i].receive(&[ra.clone(), rput.clone()], t + 2);
        }
        let va = e[0].version_vector().clone();
        for i in [1, 2] {
            e[i].record_ack(IDS[0], &va);
        }
        pull(&mut e, 1, 2, t + 3);
        pull(&mut e, 2, 1, t + 3);
        assert_eq!(e[1].compact(), 1, "A's op is stable for B and C");
        // E's remove now arrives everywhere.
        for d in e.iter_mut().take(3) {
            d.receive(std::slice::from_ref(&re), t + 4);
        }
        for _ in 0..3 {
            for i in 0..4 {
                for j in 0..4 {
                    if i != j {
                        pull(&mut e, i, j, t + 5);
                    }
                }
            }
        }
        assert_eq!(*e[1].state_bytes(), *e[2].state_bytes());
        for i in [1, 2] {
            assert!(e[i].registry().is_removed(&IDS[0]));
            assert!(e[i].registry().is_removed(&[4; 16]));
            assert!(e[i].registry().cut(&IDS[0]).is_none());
            assert_eq!(e[i].visible_items().len(), 1, "A's item op still counts");
        }
    }

    #[test]
    fn record_ack_only_grows() {
        let [mut g, ..] = trio();
        let mut hi = VersionVector::new();
        hi.set(IDS[0], 5);
        let mut lo = VersionVector::new();
        lo.set(IDS[0], 2);
        g.record_ack(IDS[1], &hi);
        g.record_ack(IDS[1], &lo);
        assert_eq!(g.acks[&IDS[1]].get(&IDS[0]), 5);
    }

    #[test]
    fn rejects_bad_put_input() {
        let [mut g, ..] = trio();
        assert!(g.put(item(1), vec![], T0).is_err());
        assert!(
            g.put(item(1), vec![(1, Value::Null), (1, Value::Null)], T0)
                .is_err()
        );
        let mut deep = Value::Null;
        for _ in 0..40 {
            deep = Value::Array(vec![deep]);
        }
        assert!(g.put(item(1), vec![(16, deep)], T0).is_err());
        assert!(
            g.put(item(1), vec![(16, Value::Int(i128::MAX))], T0)
                .is_err()
        );
    }

    /// A record signed by `signer` over arbitrary `op_bytes`, labelled `(device, seq)`.
    fn signed_record(signer: &DeviceKeys, device: DeviceId, seq: u64, op_bytes: &[u8]) -> Vec<u8> {
        use keylet_crypto::{Kind, aad, padding, seal};
        let mut signed = op_bytes.to_vec();
        signed.extend_from_slice(&signer.sign(&crate::op::signing_message(op_bytes)));
        let padded = padding::pad(&signed, crate::op::PAD_FLOOR);
        let env = seal(
            Kind::OpLog,
            &Olk::derive(&vk(9), &V, 1),
            1,
            &padded,
            &aad::op(&V, &device, seq),
        )
        .unwrap();
        let mut rec = device.to_vec();
        rec.extend_from_slice(&seq.to_be_bytes());
        rec.extend_from_slice(&env);
        rec
    }

    #[test]
    fn signed_but_undecodable_op_is_counted_and_does_not_stall() {
        let [mut g, mut b, _] = trio();
        let n = b.version_vector().get(&IDS[1]) + 1;
        let junk = signed_record(&keys(2), IDS[1], n, &keylet_cbor::encode(&Value::Int(5)));
        let _ = login(&mut b, 1, "real-1", T0 + 5); // seq n, replaced by junk on the wire
        let r2 = login(&mut b, 2, "real-2", T0 + 6); // seq n + 1
        let before = g.last_hlc();
        let rep = g.receive(&[r2, junk.clone()], T0 + 7);
        assert_eq!((rep.accepted, rep.invalid, rep.pending), (2, 0, 0));
        assert_eq!(g.version_vector().get(&IDS[1]), n + 1);
        assert_eq!(
            g.visible_items().len(),
            1,
            "only the decodable op has effect"
        );
        assert!(g.last_hlc() <= before.max(b.last_hlc()));
        // Forwarded and exported, no state effect.
        assert!(
            g.records_missing_from(&VersionVector::new())
                .contains(&junk)
        );
        assert!(g.export().records.contains(&junk));
        // Bad signature over junk is still dropped, never counted.
        let forged = signed_record(&keys(77), IDS[1], n + 2, &[0xff]);
        assert_eq!(g.receive(&[forged], T0 + 8).invalid, 1);
        assert_eq!(g.version_vector().get(&IDS[1]), n + 1);
    }

    #[test]
    fn signed_header_mismatch_is_counted_without_effect() {
        let [mut g, b, _] = trio();
        let n = b.version_vector().get(&IDS[1]) + 1;
        let inner = Op {
            vault_id: V,
            epoch: 2, // disagrees with the record epoch
            device_id: IDS[1],
            seq: n,
            hlc: Hlc::from_ms(T0 + 1_000_000),
            body: OpBody::ItemPurge { item_id: item(1) },
        };
        let rec = signed_record(&keys(2), IDS[1], n, &inner.encode());
        let before = g.last_hlc();
        let rep = g.receive(&[rec], T0 + 9);
        assert_eq!((rep.accepted, rep.invalid), (1, 0));
        assert_eq!(g.version_vector().get(&IDS[1]), n);
        assert!(g.item(&item(1)).is_none());
        assert_eq!(g.last_hlc(), before, "unknown HLC is not observed");
    }

    #[test]
    fn device_ops_sort_after_those_they_depend_on_despite_a_fast_clock() {
        let day = 24 * 3600 * 1000;
        let mut g = Engine::create_vault_with_id(
            V,
            IDS[0],
            keys(1),
            vk(9),
            1,
            Some(admin().public()),
            Value::Map(vec![]),
            T0 + 2 * day,
        )
        .unwrap();
        g.add_device(record_for(&keys(2), IDS[1]), &admin(), T0 + 2 * day + 1)
            .unwrap();
        let mut b = Engine::join(V, anchor(), keys(2), vk(9), 1, &g.export(), T0).unwrap();
        // B's clock is 2 days behind G's, and absorption of G's HLCs is capped at +24 h.
        b.add_device(record_for(&keys(3), IDS[2]), &admin(), T0 + 5)
            .unwrap();
        let c = Engine::join(V, anchor(), keys(3), vk(9), 1, &b.export(), T0 + 6)
            .expect("C joins from B's export");
        let mut e = [g, b, c];
        login(&mut e[1], 1, "b item", T0 + 7);
        e[1].remove_device(IDS[2], false, &admin(), T0 + 8).unwrap();
        sync_all(&mut e, T0 + 9);
        for x in &e {
            assert!(x.registry().is_active(&IDS[1]));
            assert!(!x.registry().is_active(&IDS[2]));
            assert_eq!(x.registry().cut(&IDS[2]), Some(0));
        }
        assert_eq!(e[0].state_bytes(), e[1].state_bytes());
        assert_eq!(e[0].version_vector(), e[1].version_vector());
        // The bump leaves the clock (and item HLCs) alone.
        assert!(e[1].last_hlc().ms() < T0 + 2 * day);
    }

    #[test]
    fn debug_hides_state() {
        let [mut g, ..] = trio();
        login(&mut g, 1, "hunter2", T0);
        assert!(!format!("{g:?}").contains("hunter2"));
    }

    #[test]
    fn vk_rotate_with_a_wrong_epoch_is_counted_but_changes_nothing() {
        let [mut g, b, _] = trio();
        let n = b.version_vector().get(&IDS[1]) + 1;
        // A genesis-epoch rotation jumping to epoch 5: it decodes, but no valid candidate
        // sits at epoch 4, so it is an invalid candidate and changes nothing.
        let op = Op {
            vault_id: V,
            epoch: 1,
            device_id: IDS[1],
            seq: n,
            hlc: Hlc::from_ms(T0 + 20),
            body: OpBody::VkRotate {
                epoch: 5,
                commit: [1; 32],
                deliveries: vec![],
            },
        };
        let rec = seal_record(&Olk::derive(&vk(9), &V, 1), &keys(2), &op).unwrap();
        let (ring, key, epoch) = (g.key_ring().clone(), g.write_key(), g.epoch());
        let items = g.state_bytes().to_vec();
        let rep = g.receive(std::slice::from_ref(&rec), T0 + 30);
        assert_eq!(
            (rep.accepted, rep.invalid, rep.no_key, rep.pending),
            (1, 0, 0, 0)
        );
        assert_eq!(g.version_vector().get(&IDS[1]), n);
        assert_eq!(g.key_ring(), &ring);
        assert_eq!((g.write_key(), g.epoch()), (key, epoch));
        assert_eq!(g.state_bytes().to_vec(), items);
        assert!(!rep.registry_changed);
        // It is kept and forwarded.
        assert!(g.records_missing_from(&VersionVector::new()).contains(&rec));
    }

    #[test]
    fn record_at_an_epoch_without_a_key_is_no_key_not_invalid() {
        let [mut g, ..] = trio();
        let other = Olk::derive(&vk(9), &V, 2);
        let op = Op {
            vault_id: V,
            epoch: 2,
            device_id: IDS[1],
            seq: 1,
            hlc: Hlc::from_ms(T0 + 20),
            body: OpBody::ItemPurge { item_id: item(1) },
        };
        let rec = seal_record(&other, &keys(2), &op).unwrap();
        let rep = g.receive(&[rec], T0 + 30);
        assert_eq!(
            (rep.accepted, rep.invalid, rep.no_key, rep.pending),
            (0, 0, 1, 0)
        );
    }

    #[test]
    fn engine_exposes_its_ring_and_write_key() {
        let [g, ..] = trio();
        assert_eq!(g.key_ring().len(), 1);
        assert_eq!(g.write_key().0, 1);
        assert_eq!(g.write_vk().expose(), &[9; 32]);
        assert_eq!(g.epoch(), 1);
        assert_eq!(g.sync_state().ring.as_ref(), Some(g.key_ring()));
    }

    /// A record by `author`, hand-made under the old (genesis-epoch) key, optionally carrying an
    /// admin signature made with `admin`.
    fn forged(
        author: &DeviceKeys,
        device: DeviceId,
        seq: u64,
        ms: u64,
        body: OpBody,
        admin: Option<&AdminKey>,
    ) -> Vec<u8> {
        let mut op = Op {
            vault_id: V,
            epoch: 1,
            device_id: device,
            seq,
            hlc: Hlc::from_ms(ms),
            body,
        };
        if let Some(a) = admin {
            let sig = Some(a.sign(&op.admin_message().unwrap()));
            if let OpBody::DeviceAdd { admin_sig, .. }
            | OpBody::DeviceRemove { admin_sig, .. }
            | OpBody::PasswordChange { admin_sig, .. } = &mut op.body
            {
                *admin_sig = sig;
            }
        }
        seal_record(&Olk::derive(&vk(9), &V, 1), author, &op).unwrap()
    }

    const X: DeviceId = [4; 16];

    /// G removes E (the third device) and rotates; B syncs with G only. Returns the engines.
    fn removed_e_scenario() -> [Engine; 3] {
        let mut e = trio();
        sync_all(&mut e, T0 + 5);
        e[0].remove_device(IDS[2], false, &admin(), T0 + 30)
            .unwrap();
        e[0].rotate(T0 + 31).unwrap();
        let (g, rest) = e.split_at_mut(1);
        sync(&mut g[0], &mut rest[0], T0 + 40);
        assert_eq!(e[1].write_key(), e[0].write_key());
        assert_eq!(e[1].write_key().0, 2, "B writes under G's rotation key");
        e
    }

    #[test]
    fn removed_device_backdated_counter_removal_loses() {
        let mut e = removed_e_scenario();
        let rot = e[0].write_key();
        let seq = e[1].version_vector().get(&IDS[2]) + 1;
        let e_keys = keys(3);
        let random = AdminKey::from_bytes([99; 32]);
        let remove_g = || OpBody::DeviceRemove {
            device_id: IDS[0],
            cutoff: 0,
            lost: false,
            admin_sig: None,
        };
        // Back-dated below G's remove (T0 + 30), signed by E's DSK, sealed under the old key.
        let recs = vec![
            forged(&e_keys, IDS[2], seq, T0 + 20, remove_g(), None),
            forged(&e_keys, IDS[2], seq + 1, T0 + 21, remove_g(), Some(&random)),
            forged(
                &e_keys,
                IDS[2],
                seq + 2,
                T0 + 22,
                OpBody::DeviceAdd {
                    record: record_for(&keys(4), X),
                    admin_sig: None,
                },
                Some(&random),
            ),
        ];
        let rep = e[1].receive(&recs, T0 + 50);
        assert_eq!(rep.accepted, 3, "verified and kept, like any op");
        let b = &e[1];
        assert!(b.registry().is_active(&IDS[0]));
        assert!(!b.registry().is_removed(&IDS[0]));
        assert!(b.registry().is_removed(&IDS[2]) && !b.registry().is_active(&IDS[2]));
        assert!(!b.registry().is_trusted(&X) && !b.registry().is_known(&X));
        assert_eq!(b.write_key(), rot, "B keeps G's rotation key");
        assert!(b.key_view().candidates[&rot].valid);
        // E, who never saw the removal, cannot open the new epoch.
        let all = e[0].records_missing_from(&VersionVector::new());
        e[2].receive(&all, T0 + 60);
        assert!(!e[2].key_ring().contains(&rot));
    }

    #[test]
    fn password_holder_counter_removal_only_deactivates() {
        let mut e = removed_e_scenario();
        // G keeps editing; B has it all.
        login(&mut e[0], 1, "g1", T0 + 41);
        login(&mut e[0], 2, "g2", T0 + 42);
        let (g, rest) = e.split_at_mut(1);
        sync(&mut g[0], &mut rest[0], T0 + 43);
        assert_eq!(e[1].visible_items().len(), 2);
        let before = e[1].state_bytes().to_vec();
        // E (who never saw its removal) holds the admin key and acts below G's remove (T0 + 30):
        // a rotation delivered to B, a removal of G, and an add of X.
        let seq0 = e[1].version_vector().get(&IDS[2]);
        e[2].rotate(T0 + 20).unwrap();
        let e_key = e[2].write_key();
        assert_eq!(e_key.0, 2);
        e[2].remove_device(IDS[0], false, &admin(), T0 + 21)
            .unwrap();
        e[2].add_device(record_for(&keys(4), X), &admin(), T0 + 22)
            .unwrap();
        let recs = e[2].records_missing_from(e[1].version_vector());
        assert_eq!(recs.len(), 3);
        assert_eq!(seq0, 0);
        e[1].receive(&recs, T0 + 50);
        let b = &e[1];
        let reg = b.registry();
        // E stays removed and inactive; G is removed too, but the remove is late: no cut.
        assert!(reg.is_removed(&IDS[2]) && !reg.is_active(&IDS[2]));
        assert!(reg.is_removed(&IDS[0]) && !reg.is_active(&IDS[0]));
        assert_eq!(reg.cut(&IDS[0]), None);
        assert!(reg.cut_all(&IDS[0]).is_some());
        // All of G's item ops still count.
        assert_eq!(b.visible_items().len(), 2);
        assert_eq!(b.state_bytes().to_vec(), before);
        // E's key ops are invalid, and X is not trusted.
        let view = b.key_view();
        assert!(view.candidates.get(&e_key).is_none_or(|c| !c.valid));
        assert_ne!(b.write_key(), e_key);
        assert!(!reg.is_trusted(&X) && !reg.is_active(&X));
    }

    // ---- password change (ADR 0003 §13) ----------------------------------------------

    fn pw(b: u8) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(vec![b; 40])
    }

    fn pw_op(
        author: &DeviceKeys,
        device: DeviceId,
        seq: u64,
        ms: u64,
        admin: Option<&AdminKey>,
    ) -> Vec<u8> {
        forged(
            author,
            device,
            seq,
            ms,
            OpBody::PasswordChange {
                deliveries: vec![(IDS[1], vec![1; 50]), (IDS[2], vec![2; 50])],
                admin_sig: None,
            },
            admin,
        )
    }

    #[test]
    fn password_change_reaches_every_listed_device() {
        let mut e = trio();
        e[0].change_password(vec![(IDS[2], pw(3)), (IDS[1], pw(2))], &admin(), T0 + 10)
            .unwrap();
        sync_all(&mut e, T0 + 20);
        let pb = e[1].pending_password_change().unwrap();
        let pc = e[2].pending_password_change().unwrap();
        assert_eq!(pb.author, IDS[0]);
        assert_eq!(pb.payload.as_deref(), Some(&vec![2; 40]));
        assert_eq!(pc.payload.as_deref(), Some(&vec![3; 40]));
        assert!(e[0].pending_password_change().is_none());
        assert!(!format!("{pb:?}").contains("[2, 2"));
        e[1].mark_password_change(pb.key);
        assert!(e[1].pending_password_change().is_none());
        assert!(e[2].pending_password_change().is_some());
    }

    #[test]
    fn unsigned_or_wrongly_signed_change_does_nothing() {
        let mut e = trio();
        let seq = e[0].version_vector().get(&IDS[0]) + 1;
        let wrong = AdminKey::from_bytes([8; 32]);
        for (n, sig) in [None, Some(&wrong)].into_iter().enumerate() {
            let rec = pw_op(&keys(1), IDS[0], seq, T0 + 50 + n as u64, sig);
            let mut x = trio();
            let [_, b, c] = &mut x;
            for g in [b, c] {
                assert_eq!(g.receive(std::slice::from_ref(&rec), T0 + 62).accepted, 1);
                assert!(g.pending_password_change().is_none());
            }
        }
        assert_eq!(
            e[0].change_password(vec![(IDS[1], pw(1))], &wrong, T0 + 70)
                .unwrap_err(),
            Error::WrongAdminKey
        );
    }

    #[test]
    fn removed_authors_change_past_its_cutoff_is_void() {
        let mut e = trio();
        e[0].change_password(vec![(IDS[1], pw(2)), (IDS[2], pw(3))], &admin(), T0 + 10)
            .unwrap();
        // C never saw the change, so its cutoff for A is below it.
        e[2].remove_device(IDS[0], false, &admin(), T0 + 20)
            .unwrap();
        let [a, b, c] = &mut e;
        sync(c, b, T0 + 30);
        sync(a, b, T0 + 31);
        assert!(b.registry().is_removed(&IDS[0]));
        assert!(b.pending_password_change().is_none());
    }

    #[test]
    fn concurrent_changes_resolve_to_the_highest_key() {
        let mut e = trio();
        e[0].change_password(vec![(IDS[1], pw(1)), (IDS[2], pw(2))], &admin(), T0 + 100)
            .unwrap();
        e[2].change_password(vec![(IDS[0], pw(3)), (IDS[1], pw(4))], &admin(), T0 + 200)
            .unwrap();
        sync_all(&mut e, T0 + 300);
        let top = e[2].pw_marker.unwrap();
        assert!(top > e[0].pw_marker.unwrap());
        let pb = e[1].pending_password_change().unwrap();
        assert_eq!(pb.key, top);
        assert_eq!(pb.payload.as_deref(), Some(&vec![4; 40]));
        let pa = e[0].pending_password_change().unwrap();
        assert_eq!(pa.key, top);
        assert_eq!(pa.payload.as_deref(), Some(&vec![3; 40]));
        assert!(e[2].pending_password_change().is_none());
    }

    #[test]
    fn a_lifted_delivery_does_not_open() {
        let mut e = trio();
        e[0].change_password(vec![(IDS[2], pw(3))], &admin(), T0 + 10)
            .unwrap();
        let lifted = match &e[0].log[&(IDS[0], 4)].op.as_ref().unwrap().body {
            OpBody::PasswordChange { deliveries, .. } => deliveries[0].1.clone(),
            _ => panic!("not a password change"),
        };
        let rec = forged(
            &keys(2),
            IDS[1],
            1,
            T0 + 500,
            OpBody::PasswordChange {
                deliveries: vec![(IDS[2], lifted)],
                admin_sig: None,
            },
            Some(&admin()),
        );
        assert_eq!(e[2].receive(&[rec], T0 + 510).accepted, 1);
        let p = e[2].pending_password_change().unwrap();
        assert_eq!(p.author, IDS[1]);
        assert!(p.payload.is_none());
    }

    #[test]
    fn marker_survives_state_encoding_and_restore() {
        let mut e = trio();
        e[0].change_password(vec![(IDS[1], pw(2))], &admin(), T0 + 10)
            .unwrap();
        sync_all(&mut e, T0 + 20);
        let key = e[1].pending_password_change().unwrap().key;
        e[1].mark_password_change(key);
        let st = e[1].sync_state();
        assert_eq!(st.pw_marker, Some(key));
        assert_eq!(SyncState::decode(&st.encode(), &V).unwrap(), st);
        let mut old = st.clone();
        old.pw_marker = None;
        assert_eq!(
            SyncState::decode(&old.encode(), &V).unwrap().pw_marker,
            None
        );
        let b = &e[1];
        let r = Restore {
            vault_id: V,
            epoch: 1,
            device_id: IDS[1],
            anchor: anchor(),
            base: b.base_items().cloned().collect(),
            log: b.log.values().map(|h| h.record.clone()).collect(),
            pending: b.pending.iter().map(|p| p.record.clone()).collect(),
            state: st,
        };
        let back = Engine::restore(r, keys(2), vk(9), T0 + 30).unwrap();
        assert_eq!(back.pw_marker, Some(key));
        assert!(back.pending_password_change().is_none());
    }

    #[test]
    fn a_change_made_after_seeing_another_sorts_above_it() {
        let day = 24 * 3600 * 1000;
        let mut e = trio();
        e[0].change_password(vec![(IDS[1], pw(1))], &admin(), T0 + 3 * day)
            .unwrap();
        let [a, b, _] = &mut e;
        sync(a, b, T0 + 100);
        b.change_password(vec![(IDS[0], pw(2))], &admin(), T0 + 200)
            .unwrap();
        assert!(b.pw_marker.unwrap() > a.pw_marker.unwrap());
        assert!(b.last_hlc() < a.pw_marker.unwrap().0, "clock not bumped");
        sync(a, b, T0 + 300);
        assert_eq!(
            a.pending_password_change().unwrap().key,
            b.pw_marker.unwrap()
        );
        assert!(b.pending_password_change().is_none());
    }

    #[test]
    fn recipients_exclude_removed_devices_and_self() {
        let mut e = trio();
        let ids = |e: &Engine| -> Vec<DeviceId> {
            e.password_recipients()
                .into_iter()
                .map(|(d, _)| d)
                .collect()
        };
        assert_eq!(ids(&e[0]), vec![IDS[1], IDS[2]]);
        e[0].remove_device(IDS[2], false, &admin(), T0 + 10)
            .unwrap();
        assert_eq!(ids(&e[0]), vec![IDS[1]]);
        assert!(
            e[0].change_password(vec![(IDS[2], pw(1))], &admin(), T0 + 20)
                .is_err()
        );
        assert!(
            e[0].change_password(vec![(IDS[0], pw(1))], &admin(), T0 + 20)
                .is_err()
        );
        assert!(
            e[0].change_password(vec![(IDS[1], pw(1)), (IDS[1], pw(2))], &admin(), T0 + 20)
                .is_err()
        );
        assert!(
            e[0].change_password(vec![(IDS[1], pw(1))], &admin(), T0 + 20)
                .is_ok()
        );
    }
}

//! The sync engine: an encrypted, signed op-log with field-level registers on hybrid logical
//! clocks, a device registry with removal cutoffs, version-vector sync and compaction
//! (ADR 0003 §2-§7). Transports sit outside this crate; all time is passed in.

#![forbid(unsafe_code)]

pub mod caps;
mod codec;
pub mod control;
pub mod cutover;
pub mod engine;
pub mod error;
pub mod hlc;
pub mod mailbox;
pub mod op;
pub mod persist;
pub mod qbody;
pub mod qchain;
pub mod qcontrol;
pub mod qreg;
pub mod qring;
pub mod qsync;
pub mod registry;
pub mod ring;
pub mod snapshot;
pub mod state;
pub mod vv;

pub use caps::{Capability, DeviceCaps};
pub use control::{Control, ControlState, SignedControl, WipedReport};
pub use engine::{
    Candidate, ChangeKey, DeviceFlags, Download, Engine, Export, KeyActions, KeyView,
    LOCK_ALL_INTERVAL_MS, LOCK_ALL_WINDOW_MS, LockAllQueued, MailboxRef, PendingPasswordChange,
    PlannedUpload, ReceiveReport, WIPE_DELIVERY_MS, WipeOrder, WipeStatus,
};
pub use error::Error;
pub use hlc::{Clock, DRIFT_LIMIT_MS, Hlc};
pub use mailbox::{HeldSegment, MailboxState};
pub use op::{
    DeviceRecord, MAX_PURGE_ITEMS, MAX_RECORD, Op, OpBody, OpKind, OpSig, OpenError, OpenedRecord,
    PurgeScope, RecordExt, open_record, open_record_ring,
};
pub use persist::{Delta, Restore, SyncState};
pub use registry::{Anchor, DeviceEntry, Registry};
pub use ring::{KeyId, KeyRing, MAX_RING};
pub use snapshot::{SNAPSHOT_SIG_LABEL, SealedExport};
pub use state::{
    Floors, HISTORY_CAP, HISTORY_FIELD_MIN, HistoryPolicy, ItemState, Register,
    SETTING_ACCOUNT_HISTORY, SETTINGS_ITEM_ID, SETTINGS_ITEM_TYPE, SecretValue, Write, WriteId,
    hlc_floor,
};
pub use vv::VersionVector;

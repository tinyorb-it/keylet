//! The UniFFI boundary that exposes the core to Swift and Kotlin. It is the only place where
//! foreign-function glue is allowed. Secrets stay in Rust where possible: TOTP codes are
//! computed here from the stored secret, and the vault key never crosses the boundary.

// UniFFI's scaffolding (`setup_scaffolding!`, `#[uniffi::export]`) expands to `extern "C"`
// functions, which need `unsafe` under edition 2024. The macros add their own scoped
// `#[allow(unsafe_code)]` on the generated items, so this deny stays crate-wide and nothing
// hand-written here may use `unsafe`.
#![deny(unsafe_code)]

#[cfg(unix)]
mod big_alloc;
/// Large blocks (Argon2's working memory) go straight to mmap/munmap so they are returned to the OS at once.
#[cfg(unix)]
#[global_allocator]
static GLOBAL: big_alloc::BigAlloc = big_alloc::BigAlloc;

mod agent;
mod cutover;
mod items;
mod pairing;
mod remote;
pub use agent::{
    AgentAccessPrompt, AgentAuditRecord, AgentBroker, AgentClient, AgentConnectionInfo,
    AgentConsentPrompt, AgentDecision, AgentEffect, AgentFillKind, AgentFillOrder, AgentFillSecret,
    AgentGrantInfo, AgentInfo, AgentPeer, AgentReleaseResult, AgentScope,
};
pub use cutover::{
    AddedDeviceRecord, AdminKeyWarningRecord, ChainDeviceRecord, CutoverPhaseRecord,
    CutoverStatusRecord, DeviceChainRecord, MemoryPqKeyStore, PendingInviteeRecord, PqKeySlot,
    PqKeyStore, UpgradeBlockRecord, UpgradePreviewRecord, joiner_record_pq,
};
pub use remote::{DeviceWipeRecord, LockAllReport, RemoteLockRecord, WipeExecutor, wipe_marker};

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use keylet_vault::{
    DeviceKeys, DeviceMeta, DeviceStatus, DeviceSummary, HttpMethod, HttpResponse, ItemData,
    LockedVault, Login, SyncRound, UnlockedVault, Vault, Welcome,
};
use zeroize::Zeroizing;

mod account_history;
pub use account_history::{
    GeneratorEntryRecord, GeneratorKindRecord, HistoryEntryRecord, HistoryFieldRecord,
};
pub use items::{
    CardInput, CardRecord, CollectionRecord, IdentityInput, IdentityRecord, ItemKind, NoteInput,
    NoteRecord, SshKeyRecord,
};

uniffi::setup_scaffolding!();

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// The one error type that crosses the boundary. Messages never contain secrets or item content.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KeyletError {
    /// The password did not unlock the vault.
    #[error("wrong password")]
    WrongPassword,
    /// Too many wrong passwords on the unlocked vault; try again after `retry_after_ms`.
    #[error("too many wrong passwords; retry in {retry_after_ms} ms")]
    TooManyAttempts { retry_after_ms: u64 },
    /// The vault is locked.
    #[error("vault is locked")]
    Locked,
    /// No such item.
    #[error("not found")]
    NotFound,
    /// Stored data failed authentication or could not be parsed.
    #[error("vault data is corrupt")]
    Corrupt,
    /// The Recovery Kit is well-formed but is not this vault's. Distinct from `WrongPassword`.
    #[error("wrong recovery key")]
    WrongRecoveryKey,
    /// The Recovery Kit text is malformed; `check_recovery_kit` says how.
    #[error("invalid recovery key")]
    InvalidRecoveryKey,
    /// This vault has no Recovery Key yet; `begin_recovery_rotation` (while unlocked) starts one.
    #[error("no recovery key")]
    NoRecovery,
    /// Starting a Recovery Key rotation needs the master password (the vault has an admin key).
    #[error("the master password is required")]
    PasswordRequired,
    /// `commit_recovery_rotation` was called with nothing pending.
    #[error("no recovery rotation in progress")]
    NoPendingRecovery,
    /// This device's keys don't match the vault: items can be read, edits fail.
    #[error("this device can't make changes to this vault")]
    ReadOnly,
    /// The passkey request is not allowed for this origin or relying party.
    #[error("passkey not allowed for this site")]
    PasskeyNotAllowed,
    /// None of the relying party's passkey algorithms is supported.
    #[error("passkey algorithm not supported")]
    PasskeyUnsupported,
    /// The relying party requires user verification and it was not performed.
    #[error("user verification required")]
    PasskeyUserVerificationRequired,
    /// A passkey from the relying party's exclude list already exists.
    #[error("a passkey for this account already exists")]
    PasskeyExcluded,
    /// The chosen login already holds a passkey for another account.
    #[error("this login already has a passkey for another account")]
    PasskeyOccupied,
    /// The import file is larger than Keylet reads.
    #[error("the import file is too large")]
    ImportTooLarge,
    /// The import file is not in a format Keylet reads.
    #[error("the import file is not in a supported format")]
    ImportUnrecognized,
    /// The import file looks like a supported format but is broken; `message` is a fixed
    /// description from the core and never contains file content.
    #[error("the import file is malformed: {message}")]
    ImportMalformed { message: String },
    /// A Bitwarden export that is encrypted; export it again without encryption.
    #[error("the Bitwarden export is encrypted")]
    ImportEncryptedBitwarden { password_protected: bool },
    /// The file is an encrypted `.keylet` archive and needs its export password.
    #[error("this archive needs its export password")]
    ArchivePasswordRequired,
    /// The archive's export password is wrong, or the file is damaged. Deliberately not
    /// `WrongPassword`: apps feed that one into the master-password back-off.
    #[error("wrong archive password or damaged file")]
    ArchiveWrongPassword,
    /// The export password for a `.keylet` archive is missing or too weak.
    #[error("the export password is too weak")]
    WeakExportPassword,
    /// The export destination already exists; nothing was written.
    #[error("the export file already exists")]
    FileExists,
    /// A browser-extension channel frame failed authentication, or the session is closed.
    #[error("extension channel failure")]
    ExtChannel,
    /// The caller passed something invalid.
    #[error("invalid input: {message}")]
    InvalidInput { message: String },
    /// An item is over a limit or breaks a rule of its kind (a card number that is not 8 to 19
    /// digits, an SSH key that does not parse, a note over 64 KiB). `message` is a fixed
    /// description from the core and never contains item content.
    #[error("invalid item: {message}")]
    InvalidItem { message: String },
    /// The call is for another kind of item (an item never changes its kind).
    #[error("this item is of another kind")]
    WrongItemKind,
    /// The vault already holds the most collections it allows (500).
    #[error("too many collections")]
    TooManyCollections,
    /// An item is already in the most collections it may be in (100).
    #[error("the item is in too many collections")]
    TooManyMemberships,
    /// The SSH key file is protected by a passphrase; call again with it.
    #[error("the SSH key needs its passphrase")]
    SshPassphraseRequired,
    /// The passphrase does not open the SSH key.
    #[error("wrong SSH key passphrase")]
    SshWrongPassphrase,
    /// A file-system or database problem.
    #[error("storage error: {message}")]
    Io { message: String },
    /// This device was removed from the vault and has wiped itself (ADR 0008): show "This
    /// device was removed from the vault".
    #[error("this device was removed from the vault")]
    DeviceRemoved,
    /// Anything else (including an internal lock failure).
    #[error("internal error: {message}")]
    Internal { message: String },
}

fn internal(message: &str) -> KeyletError {
    KeyletError::Internal {
        message: message.into(),
    }
}

impl From<keylet_vault::Error> for KeyletError {
    fn from(e: keylet_vault::Error) -> Self {
        use keylet_vault::Error as E;
        match e {
            E::WrongPassword => Self::WrongPassword,
            E::TooManyAttempts { retry_after_ms } => Self::TooManyAttempts { retry_after_ms },
            E::Corrupt => Self::Corrupt,
            E::WrongRecoveryKey => Self::WrongRecoveryKey,
            E::RecoveryKey(_) => Self::InvalidRecoveryKey,
            E::NoRecovery => Self::NoRecovery,
            E::NoPendingRecovery => Self::NoPendingRecovery,
            E::PasswordRequired => Self::PasswordRequired,
            E::NotFound => Self::NotFound,
            E::ReadOnly => Self::ReadOnly,
            E::SelfRemoval => Self::InvalidInput {
                message: "a device can't remove itself".into(),
            },
            E::ItemTooLarge => Self::InvalidInput {
                message: "this item is too large to sync".into(),
            },
            E::InvalidItem(m) => Self::InvalidItem { message: m.into() },
            E::WrongKind => Self::WrongItemKind,
            E::TooManyCollections => Self::TooManyCollections,
            E::TooManyMemberships => Self::TooManyMemberships,
            E::InvalidWelcome => Self::InvalidInput {
                message: "invalid welcome".into(),
            },
            // ADR 0013 V10: pairing across the clean cutover gives a clear message.
            E::WelcomeNewer | E::ChainWelcome => Self::InvalidInput {
                message: "Update Keylet on this device first.".into(),
            },
            E::JoinerOutdated => Self::InvalidInput {
                message: "Update Keylet on the other device first.".into(),
            },
            E::UpgradePending => Self::InvalidInput {
                message: "This device has a vault upgrade waiting. Unlock it with your master \
                          password to finish the upgrade, then pair."
                    .into(),
            },
            // ADR 0013 3g (O1b): same wording on every app.
            E::UpgradeUnfinished => Self::InvalidInput {
                message: "Finish the upgrade on this device first: unlock it with your master \
                          password, then change the password."
                    .into(),
            },
            E::ChainSponsorRequired => Self::InvalidInput {
                message: "This vault was upgraded. Update Keylet on this device to pair new \
                          devices."
                    .into(),
            },
            // ADR 0013 3e: the upgrade needs this device's PQ keys in a real keystore (C10).
            E::QKeysUnavailable => Self::InvalidInput {
                message: "This device can't keep post-quantum keys in a secure keystore.".into(),
            },
            E::UpgradeUnavailable(m) => Self::InvalidInput { message: m.into() },
            E::DeviceListChanged => Self::InvalidInput {
                message: "The device list changed. Review it again before upgrading.".into(),
            },
            E::KdfMismatch => Self::InvalidInput {
                message: "the sponsor's record states other KDF parameters".into(),
            },
            // The sync error's text never carries secrets, but nothing here needs it either.
            E::Passkey(pe) => pe.into(),
            E::PasskeyExcluded => Self::PasskeyExcluded,
            E::PasskeyOccupied => Self::PasskeyOccupied,
            E::Sync(_) => internal("sync engine failure"),
            E::InvalidServerUrl => Self::InvalidInput {
                message: "invalid sync server url".into(),
            },
            E::SyncServer { status } => Self::Io {
                message: format!("sync server answered {status}"),
            },
            // These Display impls are secret-free by contract (see keylet-vault::Error).
            E::Store(e) => Self::Io {
                message: e.to_string(),
            },
            E::Io(message) => Self::Io { message },
            E::Crypto(e) => Self::Internal {
                message: e.to_string(),
            },
        }
    }
}

impl From<keylet_import::ImportError> for KeyletError {
    fn from(e: keylet_import::ImportError) -> Self {
        use keylet_import::ImportError as I;
        match e {
            I::TooLarge => Self::ImportTooLarge,
            I::Unrecognized => Self::ImportUnrecognized,
            I::EncryptedBitwarden { password_protected } => {
                Self::ImportEncryptedBitwarden { password_protected }
            }
            I::Malformed(m) => Self::ImportMalformed { message: m.into() },
            I::PasswordRequired => Self::ArchivePasswordRequired,
            I::WrongPassword => Self::ArchiveWrongPassword,
            I::WeakPassword => Self::WeakExportPassword,
        }
    }
}

impl From<keylet_vault::keylet_passkey::Error> for KeyletError {
    fn from(e: keylet_vault::keylet_passkey::Error) -> Self {
        use keylet_vault::keylet_passkey::Error as P;
        match e {
            P::InvalidOrigin
            | P::InvalidRpId
            | P::RpIdNotAllowed
            | P::PublicSuffix
            | P::CrossOriginNotAllowed
            | P::WrongRelyingParty => Self::PasskeyNotAllowed,
            P::UnsupportedAlgorithm => Self::PasskeyUnsupported,
            P::UserVerificationRequired => Self::PasskeyUserVerificationRequired,
            P::InvalidUserHandle => Self::InvalidInput {
                message: "invalid user handle".into(),
            },
            P::EmptyChallenge => Self::InvalidInput {
                message: "empty challenge".into(),
            },
            P::InvalidPasskey(_) => Self::Corrupt,
            P::Random => internal("random source unavailable"),
        }
    }
}

fn parse_id(id: &str) -> Result<[u8; 16], KeyletError> {
    let bad = || KeyletError::InvalidInput {
        message: "malformed item id".into(),
    };
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&id[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

fn parse_device_id(id: Vec<u8>) -> Result<[u8; 16], KeyletError> {
    id.try_into().map_err(|_| KeyletError::InvalidInput {
        message: "malformed device id".into(),
    })
}

fn hex_id(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// A fresh random vault id (32 lowercase hex characters). The platform picks the id and stores
/// the device keys under it before calling `KeyletVault::create`.
#[uniffi::export]
pub fn new_vault_id() -> Result<String, KeyletError> {
    let id: [u8; 16] =
        keylet_crypto::random_bytes().map_err(|_| internal("random source unavailable"))?;
    Ok(hex_id(&id))
}

/// Length of the device-keys secret blob.
const DEVICE_KEYS_LEN: usize = 96;

fn device_keys(bytes: Vec<u8>) -> Result<DeviceKeys, KeyletError> {
    let bytes = Zeroizing::new(bytes);
    let arr: &[u8; DEVICE_KEYS_LEN] =
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| KeyletError::InvalidInput {
                message: "device keys must be 96 bytes".into(),
            })?;
    Ok(DeviceKeys::from_secret_bytes(arr))
}

// ---------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------

/// Argon2id parameter class, chosen per device (CRYPTO §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KdfClass {
    Desktop,
    Phone,
    Constrained,
}

impl From<KdfClass> for keylet_crypto::KdfClass {
    fn from(c: KdfClass) -> Self {
        match c {
            KdfClass::Desktop => Self::Desktop,
            KdfClass::Phone => Self::Phone,
            KdfClass::Constrained => Self::Constrained,
        }
    }
}

/// Live feedback on Recovery Kit text while the user types or pastes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RecoveryKitCheck {
    /// 29 valid symbols with a matching checksum.
    Valid,
    /// Fewer than 29 symbols so far.
    Incomplete,
    /// This symbol is not allowed (`position` counts symbols only, from 0; `-` and spaces are
    /// not counted).
    BadCharacter { position: u32 },
    /// Everything is valid but the checksum differs: there is a typo somewhere.
    BadChecksum,
    /// More than 29 symbols.
    TooLong,
}

/// Check Recovery Kit text without touching any vault. Case, spaces and hyphens do not matter;
/// `I`/`L` read as `1` and `O` as `0`.
#[uniffi::export]
pub fn check_recovery_kit(text: String) -> RecoveryKitCheck {
    use keylet_crypto::RecoveryKeyError as E;
    match keylet_crypto::RecoveryKey::parse(&text) {
        Ok(_) => RecoveryKitCheck::Valid,
        Err(E::Incomplete) => RecoveryKitCheck::Incomplete,
        Err(E::BadCharacter { position }) => RecoveryKitCheck::BadCharacter {
            position: u32::try_from(position).unwrap_or(u32::MAX),
        },
        Err(E::BadChecksum) => RecoveryKitCheck::BadChecksum,
        Err(E::TooLong) => RecoveryKitCheck::TooLong,
    }
}

/// What a device says about itself (name, platform, hardware model).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceMetaRecord {
    pub name: String,
    pub platform: String,
    pub model: String,
}

impl From<DeviceMetaRecord> for DeviceMeta {
    fn from(m: DeviceMetaRecord) -> Self {
        Self {
            name: m.name,
            platform: m.platform,
            model: m.model,
        }
    }
}

impl From<DeviceMeta> for DeviceMetaRecord {
    fn from(m: DeviceMeta) -> Self {
        Self {
            name: m.name,
            platform: m.platform,
            model: m.model,
        }
    }
}

/// Where a device stands in the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceStatusRecord {
    Active,
    Removed,
    Lost,
}

/// One row of the device list.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceSummaryRecord {
    pub id: Vec<u8>,
    pub this_device: bool,
    pub status: DeviceStatusRecord,
    pub trusted: bool,
    pub meta: Option<DeviceMetaRecord>,
    pub clock_drift: bool,
    pub equivocation: bool,
    pub up_to_date: bool,
    /// Its remote wipe (ADR 0008 §3).
    pub wipe: DeviceWipeRecord,
    /// It can receive "Lock all devices"; false shows "can't receive Lock all yet".
    pub receives_lock_all: bool,
    /// Protocol version from its signed `device_caps` (ADR 0013 B3); `None` = never published
    /// (a build from before ADR 0013 Phase 2).
    pub protocol: Option<u16>,
}

/// A capability apps can ask about with `devices_supporting` / `devices_lacking` (ADR 0013
/// B3). Answers come only from signed `device_caps` records; a device that published none
/// counts as not supporting any of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CapabilityRecord {
    /// Receives "Lock all devices" (ADR 0008).
    LockAll,
    /// Applies history purges (ADR 0010).
    HistoryPurge,
    /// Shows the ADR 0011 item types and collections.
    ItemTypes,
    /// Keeps algorithm-tagged keys in device records.
    RecordKeys,
    /// Reads quantum-safe hybrid signatures (ADR 0013 Phase 3).
    HybridSignatures,
    /// Can join "Upgrade vault protection" (ADR 0013 clean cutover, protocol 3).
    CleanCutover,
}

impl From<CapabilityRecord> for keylet_vault::keylet_sync::Capability {
    fn from(c: CapabilityRecord) -> Self {
        use keylet_vault::keylet_sync::Capability as C;
        match c {
            CapabilityRecord::LockAll => C::LockAll,
            CapabilityRecord::HistoryPurge => C::HistoryPurge,
            CapabilityRecord::ItemTypes => C::ItemTypes,
            CapabilityRecord::RecordKeys => C::RecordKeys,
            CapabilityRecord::HybridSignatures => C::HybridOps,
            CapabilityRecord::CleanCutover => C::CleanCutover,
        }
    }
}

impl From<DeviceSummary> for DeviceSummaryRecord {
    fn from(d: DeviceSummary) -> Self {
        Self {
            id: d.id.to_vec(),
            this_device: d.this_device,
            status: match d.status {
                DeviceStatus::Active => DeviceStatusRecord::Active,
                DeviceStatus::Removed => DeviceStatusRecord::Removed,
                DeviceStatus::Lost => DeviceStatusRecord::Lost,
            },
            trusted: d.trusted,
            meta: d.meta.map(Into::into),
            clock_drift: d.clock_drift,
            equivocation: d.equivocation,
            up_to_date: d.up_to_date,
            wipe: d.wipe.into(),
            receives_lock_all: d.receives_lock_all,
            protocol: d.protocol,
        }
    }
}

/// A login for the menu bar's site section: its summary, URLs and whether it holds a passkey.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SiteCandidateRecord {
    pub summary: ItemSummary,
    pub urls: Vec<String>,
    pub has_passkey: bool,
}

/// A one-line view of an item for lists and search results.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemSummary {
    pub id: String,
    pub kind: ItemKind,
    pub title: String,
    /// One line under the title, by kind, never a secret: a login's username, a card's
    /// "Visa •••• 4242", an identity's name or email, an SSH key's "ED25519 · SHA256:…", a
    /// note's first line (or, in search results, the part of the body that matched).
    pub subtitle: String,
    pub username: String,
    pub primary_host: Option<String>,
    pub has_totp: bool,
    pub favorite: bool,
    pub modified_ms: i64,
    pub trashed: bool,
    /// The collections the item is in (collection item ids, hex), in sidebar order.
    pub collections: Vec<String>,
}

impl From<keylet_vault::ItemSummary> for ItemSummary {
    fn from(s: keylet_vault::ItemSummary) -> Self {
        Self {
            id: hex_id(&s.id),
            kind: s.kind.into(),
            title: s.title,
            subtitle: s.subtitle,
            collections: s.collections.iter().map(hex_id).collect(),
            username: s.username,
            primary_host: s.primary_host,
            has_totp: s.has_totp,
            favorite: s.favorite,
            modified_ms: s.modified_ms,
            trashed: s.trashed,
        }
    }
}

/// A full login, including the password. Only returned by [`KeyletVault::get`].
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct LoginRecord {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub notes: String,
    pub totp: Option<String>,
    pub favorite: bool,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub trashed_ms: Option<i64>,
    /// Public facts about the passkey stored on this login, if any. Never the private key.
    #[uniffi(default = None)]
    pub passkey: Option<PasskeyInfo>,
}

impl std::fmt::Debug for LoginRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginRecord { [redacted] }")
    }
}

/// Who is calling a passkey operation.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyCaller {
    /// A web page; Rust validates the origin against the relying party ID.
    Web {
        origin: String,
        top_origin: Option<String>,
        cross_origin_allowed: bool,
    },
    /// The platform already verified the relying party. Only for OS credential-provider entry
    /// points (Apple AutoFill, Android Credential Manager), never for web content.
    OsVerified,
}

impl PasskeyCaller {
    fn as_core(&self) -> keylet_vault::keylet_passkey::Caller<'_> {
        match self {
            Self::Web {
                origin,
                top_origin,
                cross_origin_allowed,
            } => keylet_vault::keylet_passkey::Caller::Web {
                origin,
                top_origin: top_origin.as_deref(),
                cross_origin_allowed: *cross_origin_allowed,
            },
            Self::OsVerified => keylet_vault::keylet_passkey::Caller::OsVerified,
        }
    }
}

/// Which WebAuthn ceremony a client data JSON belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyCeremony {
    Create,
    Get,
}

/// Public facts about a stored passkey. Carries neither the private key nor the user handle.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyInfo {
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: String,
    pub credential_id: Vec<u8>,
    pub algorithm: i64,
    pub created_ms: i64,
}

/// A stored passkey's public facts for an OS credential list (the Windows plugin needs the user
/// handle). Carries no key material.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyDirectoryEntry {
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub credential_id: Vec<u8>,
}

/// A stored passkey that may answer a request.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyCandidate {
    /// Hex id of the login holding the passkey.
    pub item_id: String,
    pub credential_id: Vec<u8>,
    pub title: String,
    pub user_name: String,
    pub user_display_name: String,
}

/// Everything needed to create a passkey.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyCreateInput {
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub algorithms: Vec<i64>,
    /// SHA-256 of the client data JSON; exactly 32 bytes.
    pub client_data_hash: Vec<u8>,
    pub user_verified: bool,
    pub user_verification_required: bool,
    pub exclude_credentials: Vec<Vec<u8>>,
    /// Hex id of a login to attach the passkey to; `None` makes or reuses one.
    pub attach_to: Option<String>,
}

/// The registration data that goes back to the relying party.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyRegistration {
    /// Hex id of the login holding the new passkey.
    pub item_id: String,
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub public_key_spki_der: Vec<u8>,
    pub algorithm: i64,
}

/// The assertion data that goes back to the relying party.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyAssertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

fn hash32(b: &[u8]) -> Result<[u8; 32], KeyletError> {
    b.try_into().map_err(|_| KeyletError::InvalidInput {
        message: "client data hash must be 32 bytes".into(),
    })
}

/// Builds the `clientDataJSON` for a web caller; the caller hashes it with SHA-256.
#[uniffi::export]
pub fn passkey_client_data_json(
    ceremony: PasskeyCeremony,
    challenge: Vec<u8>,
    caller: PasskeyCaller,
) -> Result<String, KeyletError> {
    use keylet_vault::keylet_passkey::Ceremony as C;
    let c = match ceremony {
        PasskeyCeremony::Create => C::Create,
        PasskeyCeremony::Get => C::Get,
    };
    Ok(keylet_vault::keylet_passkey::client_data_json(
        c,
        &challenge,
        &caller.as_core(),
    )?)
}

/// The editable fields of a login.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct LoginInput {
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub notes: String,
    pub totp: Option<String>,
    pub favorite: bool,
}

impl std::fmt::Debug for LoginInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginInput { [redacted] }")
    }
}

/// A TOTP code and its remaining validity.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TotpCode {
    pub code: String,
    pub seconds_remaining: u32,
    pub period: u32,
}

/// Public facts about an OTP secret or `otpauth://` URI. The secret itself is not returned.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OtpInfo {
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub digits: u32,
    pub period: u32,
    pub algorithm: String,
}

/// Password generator options.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasswordOptions {
    pub length: u32,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

/// Passphrase generator options.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PassphraseOptions {
    pub words: u32,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

/// A generated secret and its exact entropy.
#[derive(Clone, PartialEq, uniffi::Record)]
pub struct Generated {
    pub text: String,
    pub entropy_bits: f64,
}

impl std::fmt::Debug for Generated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Generated { [redacted] }")
    }
}

/// zxcvbn-based strength of a typed password.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Strength {
    pub score: u8,
    pub guesses_log10: f64,
    pub crack_time: String,
}

/// Rating of generator entropy.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EntropyRating {
    pub level: u8,
    pub label: String,
}

/// One HTTP header. `Debug` hides the value of `authorization` (a mailbox token).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

impl core::fmt::Debug for HttpHeader {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let value = if self.name.eq_ignore_ascii_case("authorization") {
            "[redacted]"
        } else {
            self.value.as_str()
        };
        f.debug_struct("HttpHeader")
            .field("name", &self.name)
            .field("value", &value)
            .finish()
    }
}

/// A request the platform performs for a sync round.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct HttpRequestRecord {
    /// `"GET"` or `"POST"`.
    pub method: String,
    pub url: String,
    pub headers: Vec<HttpHeader>,
    pub body: Vec<u8>,
}

impl core::fmt::Debug for HttpRequestRecord {
    /// Never prints the body or an `authorization` value.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpRequestRecord")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// The server's answer to an [`HttpRequestRecord`].
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct HttpResponseRecord {
    pub status: u16,
    pub headers: Vec<HttpHeader>,
    pub body: Vec<u8>,
}

impl core::fmt::Debug for HttpResponseRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpResponseRecord")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// What a master-password change did to the other devices. Counts only; no device ids cross the
/// FFI. `sent` is true when the change went out as a password-change op (both counts may be 0
/// on a single-device vault) and false when only this device changed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasswordChangeReport {
    pub delivered: u32,
    pub skipped: u32,
    pub sent: bool,
}

/// What a sync round has done so far.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncReportRecord {
    pub segments_downloaded: u32,
    pub records_received: u32,
    pub segments_uploaded: u32,
    pub finished: bool,
    /// Another device asked this one to lock and it did (or will, once the admin sheet
    /// closes): lock the UI and show "Locked from <device>" at the next unlock.
    pub locked_from: Option<RemoteLockRecord>,
    /// The round ended and this vault locked itself, as `lock_all_devices(include_self)` asked.
    pub locked_self: bool,
    /// This device holds a wipe order (it wiped if `wiped_self`).
    pub wipe_ordered: bool,
    /// This device wiped itself in this round: show "This device was removed from the vault",
    /// then post `take_wiped_report`.
    pub wiped_self: bool,
    /// Removed devices that reported they wiped themselves in this round.
    pub wiped_reports: u32,
}

/// What a sponsor hands the joiner over the pairing channel.
#[derive(Clone, uniffi::Record)]
pub struct SponsorBundle {
    /// The encoded Welcome (carries the vault key).
    pub welcome: Vec<u8>,
    /// The sealed export the Welcome pins.
    pub export: Vec<u8>,
}

impl core::fmt::Debug for SponsorBundle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SponsorBundle { [redacted] }")
    }
}

// ---------------------------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------------------------

/// True if a vault database exists at `path`.
#[uniffi::export]
pub fn vault_exists(path: String) -> bool {
    Path::new(&path).is_file()
}

/// Make fresh device keys and return their 96-byte secret blob. The platform stores it in its
/// secure store (ADR 0003 §1) and hands it back to `create`, `unlock` and `recover`.
#[uniffi::export]
pub fn generate_device_keys() -> Result<Vec<u8>, KeyletError> {
    let keys = DeviceKeys::generate().map_err(|_| internal("random source unavailable"))?;
    Ok(keys.secret_bytes().to_vec())
}

fn decode_welcome(welcome: &[u8]) -> Result<Welcome, KeyletError> {
    Ok(Welcome::decode(welcome)?)
}

/// The joiner's public device record, to hand to the sponsor: a fresh random device id plus
/// the keys' public halves and the Argon2 class this device will join with.
#[uniffi::export(default(meta = None))]
pub fn joiner_record(
    device_keys: Vec<u8>,
    class: KdfClass,
    meta: Option<DeviceMetaRecord>,
) -> Result<Vec<u8>, KeyletError> {
    let keys = self::device_keys(device_keys)?;
    let id: [u8; 16] =
        keylet_crypto::random_bytes().map_err(|_| internal("random source unavailable"))?;
    let class: keylet_crypto::KdfClass = class.into();
    let meta: Option<DeviceMeta> = meta.map(Into::into);
    Ok(keylet_vault::device_record_with_meta(&keys, id, class.params(), meta.as_ref()).encode())
}

/// The 16-byte vault id inside a Welcome, so the joiner can store its device keys under that
/// id before calling `KeyletVault::join`.
#[uniffi::export]
pub fn welcome_vault_id(welcome: Vec<u8>) -> Result<Vec<u8>, KeyletError> {
    let welcome = Zeroizing::new(welcome);
    Ok(decode_welcome(&welcome)?.vault_id.to_vec())
}

/// Whether `password` is the sponsor's master password (one Argon2 run).
#[uniffi::export]
pub fn welcome_check_password(welcome: Vec<u8>, password: String) -> Result<bool, KeyletError> {
    let welcome = Zeroizing::new(welcome);
    Ok(decode_welcome(&welcome)?.check_password(&password))
}

/// Validate a TOTP secret or `otpauth://` URI for the editor, without returning the secret.
#[uniffi::export]
pub fn parse_otp(input: String) -> Result<OtpInfo, KeyletError> {
    let e = keylet_otp::parse(&input).map_err(|e| KeyletError::InvalidInput {
        message: e.to_string(),
    })?;
    let algorithm = match e.params.algorithm {
        keylet_otp::Algorithm::Sha1 => "SHA1",
        keylet_otp::Algorithm::Sha256 => "SHA256",
        keylet_otp::Algorithm::Sha512 => "SHA512",
    };
    Ok(OtpInfo {
        issuer: e.issuer,
        account: e.account,
        digits: e.params.digits,
        period: e.params.period,
        algorithm: algorithm.into(),
    })
}

fn gen_err(e: keylet_gen::GenError) -> KeyletError {
    match e {
        keylet_gen::GenError::Random => internal("random source unavailable"),
        other => KeyletError::InvalidInput {
            message: other.to_string(),
        },
    }
}

/// The registrable domain ("eTLD+1", public suffix list) of a host, e.g. `github.com` for `gist.github.com`.
/// `None` for IP addresses, single-label hosts and bare public suffixes. The host is lowercased first.
#[uniffi::export]
pub fn registrable_domain(host: String) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_lowercase();
    keylet_vault::registrable_domain(&h).map(str::to_owned)
}

/// Generate a random password.
#[uniffi::export]
pub fn generate_password(options: PasswordOptions) -> Result<Generated, KeyletError> {
    let o = keylet_gen::PasswordOptions {
        length: options.length as usize,
        lowercase: options.lowercase,
        uppercase: options.uppercase,
        digits: options.digits,
        symbols: options.symbols,
        avoid_ambiguous: options.avoid_ambiguous,
    };
    let g = keylet_gen::generate_password(&o).map_err(gen_err)?;
    Ok(Generated {
        text: g.text,
        entropy_bits: g.entropy_bits,
    })
}

/// Generate a random passphrase from the EFF large word list.
#[uniffi::export]
pub fn generate_passphrase(options: PassphraseOptions) -> Result<Generated, KeyletError> {
    let o = keylet_gen::PassphraseOptions {
        words: options.words as usize,
        separator: options.separator,
        capitalize: options.capitalize,
        include_number: options.include_number,
    };
    let g = keylet_gen::generate_passphrase(&o).map_err(gen_err)?;
    Ok(Generated {
        text: g.text,
        entropy_bits: g.entropy_bits,
    })
}

/// Estimate the strength of a typed password.
#[uniffi::export]
pub fn estimate_strength(password: String) -> Strength {
    let s = keylet_gen::estimate_strength(&password);
    Strength {
        score: s.score,
        guesses_log10: s.guesses_log10,
        crack_time: s.crack_time,
    }
}

/// Rate generator entropy into five levels.
#[uniffi::export]
pub fn rate_entropy(bits: f64) -> EntropyRating {
    let r = keylet_gen::rate_entropy(bits);
    EntropyRating {
        level: r.level,
        label: r.label.into(),
    }
}

// ---------------------------------------------------------------------------------------------
// KeyletVault
// ---------------------------------------------------------------------------------------------

enum State {
    Locked(LockedVault),
    Unlocked(Box<UnlockedVault>),
    /// This device was removed and wiped itself (ADR 0008): every key is gone, the database
    /// deleted. Nothing opens again.
    Wiped {
        vault_id: [u8; 16],
        path: std::path::PathBuf,
    },
    /// Only visible inside a transition; never observable after a call returns.
    Transitioning,
}

/// A vault handle, safe to share between threads. Every call serialises on one mutex.
#[derive(uniffi::Object)]
pub struct KeyletVault {
    state: Mutex<State>,
    /// The kit text from `create`, held until `take_recovery_kit` hands it out
    /// once. Zeroized on drop.
    pending_kit: Mutex<Option<Zeroizing<String>>>,
    /// Remote lock and wipe state (ADR 0008).
    remote: Mutex<remote::RemoteState>,
    /// This device's post-quantum key store (ADR 0013 C10), from `set_key_store`.
    key_store: Mutex<Option<Arc<dyn PqKeyStore>>>,
    /// The chain Recovery Kit from `begin_chain_recovery_kit`, until committed (V6).
    pending_q_kit: Mutex<Option<keylet_crypto::RecoveryKey>>,
}

impl KeyletVault {
    /// After an unlock: a device holding a wipe order wipes now (ADR 0008 §3) and the unlock
    /// reports `DeviceRemoved`; a wiped device stays wiped.
    fn after_unlock(&self, g: &mut State) -> Result<(), KeyletError> {
        if matches!(g, State::Wiped { .. }) || self.wipe_if_ordered(g)? {
            return Err(KeyletError::DeviceRemoved);
        }
        Ok(())
    }

    fn guard(&self) -> Result<MutexGuard<'_, State>, KeyletError> {
        self.state
            .lock()
            .map_err(|_| internal("vault state unavailable"))
    }

    fn with_unlocked<T>(
        &self,
        f: impl FnOnce(&mut UnlockedVault) -> Result<T, keylet_vault::Error>,
    ) -> Result<T, KeyletError> {
        match &mut *self.guard()? {
            State::Unlocked(v) => f(v.as_mut()).map_err(Into::into),
            _ => Err(KeyletError::Locked),
        }
    }
}

fn to_login(input: LoginInput, base: Login) -> Login {
    let mut l = base;
    l.title = input.title;
    l.username = input.username;
    l.password = input.password;
    l.urls = input.urls;
    l.notes = input.notes;
    l.totp = input.totp.filter(|t| !t.trim().is_empty());
    l.favorite = input.favorite;
    l
}

fn validate_totp(totp: &Option<String>) -> Result<(), KeyletError> {
    match totp.as_deref().filter(|t| !t.trim().is_empty()) {
        Some(t) => keylet_otp::parse(t)
            .map(|_| ())
            .map_err(|e| KeyletError::InvalidInput {
                message: e.to_string(),
            }),
        None => Ok(()),
    }
}

#[uniffi::export]
impl KeyletVault {
    /// Create a new vault at `path`. The returned vault is unlocked and has a Recovery Key; call
    /// `take_recovery_kit` right away to get its text, which is shown once and never stored.
    #[uniffi::constructor(default(meta = None))]
    pub fn create(
        path: String,
        password: String,
        kdf_class: KdfClass,
        device_keys: Vec<u8>,
        vault_id: String,
        meta: Option<DeviceMetaRecord>,
    ) -> Result<Arc<Self>, KeyletError> {
        let keys = self::device_keys(device_keys)?;
        let id = parse_id(&vault_id).map_err(|_| KeyletError::InvalidInput {
            message: "malformed vault id".into(),
        })?;
        let c = Vault::create_with_id(
            Path::new(&path),
            &password,
            kdf_class.into(),
            keys,
            id,
            meta.map(Into::into),
        )?;
        Ok(Arc::new(Self {
            state: Mutex::new(State::Unlocked(Box::new(c.vault))),
            pending_kit: Mutex::new(Some(c.recovery_kit)),
            remote: Mutex::default(),
            key_store: Mutex::new(None),
            pending_q_kit: Mutex::new(None),
        }))
    }

    /// The Recovery Kit text (`XXXX-XXXX-…`) made by `create`, returned
    /// exactly once; later calls return `None`. Keylet never stores the kit.
    pub fn take_recovery_kit(&self) -> Option<String> {
        let mut g = self.pending_kit.lock().ok()?;
        g.take().map(|k| (*k).clone())
    }

    /// Open an existing vault. The returned vault is locked.
    #[uniffi::constructor]
    pub fn open(path: String) -> Result<Arc<Self>, KeyletError> {
        let v = LockedVault::open(Path::new(&path))?;
        Ok(Arc::new(Self {
            state: Mutex::new(State::Locked(v)),
            pending_kit: Mutex::new(None),
            remote: Mutex::default(),
            key_store: Mutex::new(None),
            pending_q_kit: Mutex::new(None),
        }))
    }

    /// Unlock with the master password. A no-op error-free call if already unlocked.
    pub fn unlock(&self, password: String, device_keys: Vec<u8>) -> Result<(), KeyletError> {
        let keys = self::device_keys(device_keys)?;
        let mut g = self.guard()?;
        if let State::Locked(l) = &*g {
            let mut u = l.unlock(&password, keys)?;
            cutover::after_unlock_q(&mut u, self.key_store().as_ref(), Some(&password));
            *g = State::Unlocked(Box::new(u));
        }
        self.after_unlock(&mut g)
    }

    /// This device's unlock secret (32 bytes), for the platform to wrap under a biometric-bound
    /// key (ADR 0004 §1). `Locked` while locked. Treat it like a key: never store it in the
    /// clear. A password change makes the old secret stale.
    pub fn unlock_secret(&self) -> Result<Vec<u8>, KeyletError> {
        self.with_unlocked(|v| Ok(v.unlock_secret().to_vec()))
    }

    /// Unlock with the secret from `unlock_secret`, skipping the password. A no-op if already
    /// unlocked. A length other than 32 gives `InvalidInput`. A stale secret (the password was
    /// changed since) gives `WrongPassword`. A vault that still needs migration gives
    /// `PasswordRequired`: unlock with the password once. The secret is wiped after use.
    pub fn unlock_with_secret(
        &self,
        secret: Vec<u8>,
        device_keys: Vec<u8>,
    ) -> Result<(), KeyletError> {
        let secret = zeroize::Zeroizing::new(secret);
        let bytes: [u8; 32] =
            secret
                .as_slice()
                .try_into()
                .map_err(|_| KeyletError::InvalidInput {
                    message: "unlock secret must be 32 bytes".into(),
                })?;
        let bytes = zeroize::Zeroizing::new(bytes);
        let keys = self::device_keys(device_keys)?;
        let mut g = self.guard()?;
        if let State::Locked(l) = &*g {
            let mut u = l.unlock_with_luk(keylet_vault::Luk::from_bytes(*bytes), keys)?;
            cutover::after_unlock_q(&mut u, self.key_store().as_ref(), None);
            *g = State::Unlocked(Box::new(u));
        }
        self.after_unlock(&mut g)
    }

    /// Forgot the master password: unlock with the Recovery Kit text and set `new_password` for
    /// this device. Only valid while locked (`InvalidInput` otherwise). Errors:
    /// `InvalidRecoveryKey` (malformed, see `check_recovery_kit`), `WrongRecoveryKey`,
    /// `NoRecovery`.
    pub fn recover(
        &self,
        kit_text: String,
        new_password: String,
        device_keys: Vec<u8>,
    ) -> Result<(), KeyletError> {
        let keys = self::device_keys(device_keys)?;
        let mut g = self.guard()?;
        match &*g {
            State::Locked(l) => {
                let mut u = l.recover(&kit_text, &new_password, keys)?;
                cutover::after_unlock_q(&mut u, self.key_store().as_ref(), None);
                // ADR 0013 build note 3e-4: the recovered password reaches the chain's members.
                let _ = u.q_after_recovery(&new_password);
                *g = State::Unlocked(Box::new(u));
                self.after_unlock(&mut g)
            }
            _ => Err(KeyletError::InvalidInput {
                message: "vault is not locked".into(),
            }),
        }
    }

    /// The vault id as 32 lowercase hex characters (works locked or unlocked). The platform
    /// uses it to find this vault's device keys before unlocking.
    pub fn vault_id(&self) -> Result<String, KeyletError> {
        match &*self.guard()? {
            State::Locked(l) => Ok(hex_id(&l.vault_id()?)),
            State::Unlocked(u) => Ok(hex_id(&u.vault_id())),
            State::Wiped { vault_id, .. } => Ok(hex_id(vault_id)),
            State::Transitioning => Err(internal("vault state unavailable")),
        }
    }

    /// Whether this device can make changes: false when locked or when its device keys don't
    /// match the vault (then items can be read but edits fail with `ReadOnly`).
    pub fn can_edit(&self) -> bool {
        matches!(self.state.lock().as_deref(), Ok(State::Unlocked(u)) if u.can_edit())
    }

    /// Whether this vault has a Recovery Key (works locked or unlocked). Vaults made before
    /// recovery existed return `false`; offer `begin_recovery_rotation` to make one.
    pub fn has_recovery(&self) -> bool {
        match self.state.lock().as_deref() {
            Ok(State::Locked(l)) => l.has_recovery(),
            Ok(State::Unlocked(u)) => u.has_recovery(),
            _ => false,
        }
    }

    /// Start a Recovery Key rotation: make a new key, keep it in memory only and return its kit
    /// text, to be shown once. Nothing is written, so the current kit keeps working. Calling it
    /// again replaces the pending key. Also how a vault without recovery gets one. `password`
    /// is the master password; `None` is allowed only right after a recovery (or on a vault
    /// without an admin key), otherwise `PasswordRequired`. A wrong password gives `WrongPassword`.
    pub fn begin_recovery_rotation(&self, password: Option<String>) -> Result<String, KeyletError> {
        self.with_unlocked(|v| {
            v.begin_recovery_rotation(password.as_deref())
                .map(|k| (*k).clone())
        })
    }

    /// Finish the rotation: seal the vault key to the pending key and replace the stored recovery
    /// data in one transaction. Only now does the old kit stop working. Errors with
    /// `NoPendingRecovery` if nothing is pending (for example after a lock).
    pub fn commit_recovery_rotation(&self) -> Result<(), KeyletError> {
        self.with_unlocked(UnlockedVault::commit_recovery_rotation)
    }

    /// Drop the pending Recovery Key. The current kit is untouched. Fine to call with nothing pending.
    pub fn cancel_recovery_rotation(&self) -> Result<(), KeyletError> {
        self.with_unlocked(|v| {
            v.cancel_recovery_rotation();
            Ok(())
        })
    }

    /// Whether `password` is this vault's master password. Changes nothing; takes about as long
    /// as an unlock (Argon2), so call it off the main thread.
    pub fn verify_password(&self, password: String) -> Result<bool, KeyletError> {
        match &*self.guard()? {
            State::Unlocked(v) => Ok(v.verify_password(&password)?),
            _ => Err(KeyletError::Locked),
        }
    }

    /// Lock the vault, zeroizing every key and decrypted item. Locking twice is fine.
    pub fn lock(&self) -> Result<(), KeyletError> {
        let mut g = self.guard()?;
        *g = match std::mem::replace(&mut *g, State::Transitioning) {
            State::Unlocked(u) => State::Locked((*u).lock()),
            other => other,
        };
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self.state.lock().as_deref(), Ok(State::Unlocked(_)))
    }

    pub fn change_password(
        &self,
        old: String,
        new: String,
    ) -> Result<PasswordChangeReport, KeyletError> {
        self.with_unlocked(|v| {
            v.change_password(&old, &new).map(|r| PasswordChangeReport {
                delivered: u32::try_from(r.delivered.len()).unwrap_or(u32::MAX),
                skipped: u32::try_from(r.skipped.len()).unwrap_or(u32::MAX),
                sent: r.sent,
            })
        })
    }

    pub fn list(&self) -> Result<Vec<ItemSummary>, KeyletError> {
        self.with_unlocked(|v| Ok(v.list().into_iter().map(Into::into).collect()))
    }

    /// Every device the vault knows, this device first.
    pub fn devices(&self) -> Result<Vec<DeviceSummaryRecord>, KeyletError> {
        self.with_unlocked(|v| Ok(v.devices().into_iter().map(Into::into).collect()))
    }

    /// Ids of the active devices that published support for `capability` in a signed
    /// `device_caps` op (ADR 0013 B3), ascending.
    pub fn devices_supporting(
        &self,
        capability: CapabilityRecord,
    ) -> Result<Vec<Vec<u8>>, KeyletError> {
        self.with_unlocked(|v| {
            Ok(v.engine()
                .devices_supporting(capability.into())
                .into_iter()
                .map(|d| d.to_vec())
                .collect())
        })
    }

    /// Ids of the active devices that have not published support for `capability` (for "N
    /// devices can't … yet"), ascending.
    pub fn devices_lacking(
        &self,
        capability: CapabilityRecord,
    ) -> Result<Vec<Vec<u8>>, KeyletError> {
        self.with_unlocked(|v| {
            let e = v.engine();
            let cap = capability.into();
            Ok(e.registry()
                .active()
                .into_iter()
                .filter(|d| !e.supports(d, cap))
                .map(|d| d.to_vec())
                .collect())
        })
    }

    /// Remove a device (`lost` marks it lost) and rotate the vault key. Needs the master
    /// password. Removing this device is `InvalidInput`; an unknown or already removed device
    /// is `NotFound`.
    pub fn remove_device(
        &self,
        password: String,
        device_id: Vec<u8>,
        lost: bool,
    ) -> Result<(), KeyletError> {
        let id: [u8; 16] = device_id
            .try_into()
            .map_err(|_| KeyletError::InvalidInput {
                message: "malformed device id".into(),
            })?;
        self.with_unlocked(|v| {
            v.remove_device(&password, id, lost).map_err(|e| match e {
                keylet_vault::Error::Sync(keylet_vault::keylet_sync::Error::UnknownDevice) => {
                    keylet_vault::Error::NotFound
                }
                other => other,
            })
        })
    }

    pub fn search(&self, query: String) -> Result<Vec<ItemSummary>, KeyletError> {
        self.with_unlocked(|v| Ok(v.search(&query).into_iter().map(Into::into).collect()))
    }

    /// Candidates for the menu bar's site section in one call (see `UnlockedVault::site_candidates`):
    /// summaries with URLs and the passkey flag, never passwords.
    pub fn site_candidates(
        &self,
        host: String,
        label: String,
    ) -> Result<Vec<SiteCandidateRecord>, KeyletError> {
        self.with_unlocked(|v| {
            Ok(v.site_candidates(&host, &label)
                .into_iter()
                .map(|(summary, urls, has_passkey)| SiteCandidateRecord {
                    summary: summary.into(),
                    urls,
                    has_passkey,
                })
                .collect())
        })
    }

    pub fn matches_for_host(&self, host: String) -> Result<Vec<ItemSummary>, KeyletError> {
        self.with_unlocked(|v| {
            Ok(v.matches_for_host(&host)
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    pub fn get(&self, id: String) -> Result<LoginRecord, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let item = v.get(&raw)?;
            let ItemData::Login(l) = &item.data else {
                return Err(keylet_vault::Error::WrongKind);
            };
            Ok(LoginRecord {
                id: hex_id(&item.id),
                title: l.title.clone(),
                username: l.username.clone(),
                password: l.password.clone(),
                urls: l.urls.clone(),
                notes: l.notes.clone(),
                totp: l.totp.clone(),
                favorite: l.favorite,
                created_ms: l.created_ms,
                modified_ms: l.modified_ms,
                trashed_ms: l.trashed_ms,
                passkey: l.passkey.as_ref().map(|p| PasskeyInfo {
                    rp_id: p.rp_id.clone(),
                    user_name: p.user_name.clone(),
                    user_display_name: p.user_display_name.clone(),
                    credential_id: p.credential_id.clone(),
                    algorithm: p.algorithm().cose_alg(),
                    created_ms: p.created_ms,
                }),
            })
        })
    }

    /// Every live passkey's public facts, in one call, for an OS credential list.
    pub fn passkey_directory(&self) -> Result<Vec<PasskeyDirectoryEntry>, KeyletError> {
        self.with_unlocked(|v| {
            Ok(v.passkey_directory()
                .into_iter()
                .map(|e| PasskeyDirectoryEntry {
                    rp_id: e.rp_id,
                    user_handle: e.user_handle,
                    user_name: e.user_name,
                    user_display_name: e.user_display_name,
                    credential_id: e.credential_id,
                })
                .collect())
        })
    }

    /// Passkeys that can answer a request for `rp_id` (empty `allow_credentials` allows all).
    pub fn passkey_candidates(
        &self,
        caller: PasskeyCaller,
        rp_id: String,
        allow_credentials: Vec<Vec<u8>>,
    ) -> Result<Vec<PasskeyCandidate>, KeyletError> {
        self.with_unlocked(|v| {
            Ok(
                v.passkey_candidates(&caller.as_core(), &rp_id, &allow_credentials)?
                    .into_iter()
                    .map(|c| PasskeyCandidate {
                        item_id: hex_id(&c.item_id),
                        credential_id: c.credential_id,
                        title: c.title,
                        user_name: c.user_name,
                        user_display_name: c.user_display_name,
                    })
                    .collect(),
            )
        })
    }

    /// Creates a passkey and stores it on a login.
    pub fn passkey_register(
        &self,
        caller: PasskeyCaller,
        input: PasskeyCreateInput,
    ) -> Result<PasskeyRegistration, KeyletError> {
        let hash = hash32(&input.client_data_hash)?;
        let attach = input.attach_to.as_deref().map(parse_id).transpose()?;
        self.with_unlocked(|v| {
            let req = keylet_vault::keylet_passkey::CreateRequest {
                rp_id: &input.rp_id,
                user_handle: &input.user_handle,
                user_name: &input.user_name,
                user_display_name: &input.user_display_name,
                algorithms: &input.algorithms,
                client_data_hash: hash,
                user_verified: input.user_verified,
                user_verification_required: input.user_verification_required,
            };
            let (id, r) = v.passkey_register(
                &caller.as_core(),
                &req,
                &input.rp_name,
                &input.exclude_credentials,
                attach,
            )?;
            Ok(PasskeyRegistration {
                item_id: hex_id(&id),
                credential_id: r.credential_id,
                authenticator_data: r.authenticator_data,
                attestation_object: r.attestation_object,
                public_key_spki_der: r.public_key_spki_der,
                algorithm: r.algorithm,
            })
        })
    }

    /// Signs an assertion with the passkey on login `item_id`.
    pub fn passkey_assert(
        &self,
        caller: PasskeyCaller,
        rp_id: String,
        item_id: String,
        client_data_hash: Vec<u8>,
        user_verified: bool,
        user_verification_required: bool,
    ) -> Result<PasskeyAssertion, KeyletError> {
        let hash = hash32(&client_data_hash)?;
        let raw = parse_id(&item_id)?;
        self.with_unlocked(|v| {
            let a = v.passkey_assert(
                &caller.as_core(),
                &rp_id,
                &raw,
                hash,
                user_verified,
                user_verification_required,
            )?;
            Ok(PasskeyAssertion {
                credential_id: a.credential_id,
                authenticator_data: a.authenticator_data,
                signature: a.signature,
                user_handle: a.user_handle,
            })
        })
    }

    /// Removes the passkey from login `item_id`, keeping the login.
    pub fn passkey_remove(&self, item_id: String) -> Result<(), KeyletError> {
        let raw = parse_id(&item_id)?;
        self.with_unlocked(|v| v.passkey_remove(&raw))
    }

    /// Add a login and return its id.
    pub fn add(&self, input: LoginInput) -> Result<String, KeyletError> {
        validate_totp(&input.totp)?;
        let login = to_login(input, Login::new("", "", ""));
        self.with_unlocked(|v| v.add(login).map(|id| hex_id(&id)))
    }

    /// Replace the editable fields of a login. Timestamps and trash state are kept.
    pub fn update(&self, id: String, input: LoginInput) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        validate_totp(&input.totp)?;
        self.with_unlocked(|v| {
            let base = v
                .get(&raw)?
                .as_login()
                .cloned()
                .ok_or(keylet_vault::Error::WrongKind)?;
            v.update(&raw, to_login(input, base))
        })
    }

    pub fn trash(&self, id: String) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| v.trash(&raw))
    }

    pub fn restore(&self, id: String) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| v.restore(&raw))
    }

    /// Permanently deletes an item on every device. Needs the master password (ADR 0010 R2): a
    /// wrong one is `WrongPassword` and counts toward the same back-off as unlocking.
    pub fn delete_forever(&self, id: String, password: String) -> Result<(), KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| v.delete_forever(&raw, &password))
    }

    /// `delete_forever` for several items under one password check ("Empty Trash"). Nothing is
    /// deleted if the password is wrong or an id is unknown.
    pub fn delete_forever_many(
        &self,
        ids: Vec<String>,
        password: String,
    ) -> Result<(), KeyletError> {
        let raw = ids
            .iter()
            .map(|i| parse_id(i))
            .collect::<Result<Vec<_>, _>>()?;
        self.with_unlocked(|v| v.delete_forever_many(&raw, &password))
    }

    /// Current TOTP code for an item, computed in Rust. `None` if the item has no TOTP secret.
    pub fn totp(&self, id: String, unix_time_secs: u64) -> Result<Option<TotpCode>, KeyletError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let item = v.get(&raw)?;
            let ItemData::Login(l) = &item.data else {
                return Ok(None);
            };
            let Some(src) = l.totp.as_deref().filter(|t| !t.trim().is_empty()) else {
                return Ok(None);
            };
            // A stored value that no longer parses means the data is damaged.
            let entry = keylet_otp::parse(src).map_err(|_| keylet_vault::Error::Corrupt)?;
            let c = keylet_otp::totp(&entry.params, unix_time_secs);
            Ok(Some(TotpCode {
                code: c.code,
                seconds_remaining: c.seconds_remaining,
                period: c.period,
            }))
        })
    }
}

#[uniffi::export]
impl KeyletVault {
    /// Join an existing vault from a sponsor's `welcome` and `export`. `device_keys` are the
    /// keys whose public record `joiner_record` made, and `class` the same class. Writes the
    /// vault at `path` and returns it unlocked. A wrong password gives `WrongPassword`.
    #[uniffi::constructor]
    pub fn join(
        path: String,
        welcome: Vec<u8>,
        password: String,
        class: KdfClass,
        device_keys: Vec<u8>,
        export: Vec<u8>,
    ) -> Result<Arc<Self>, KeyletError> {
        let keys = self::device_keys(device_keys)?;
        let welcome = Zeroizing::new(welcome);
        let welcome = decode_welcome(&welcome)?;
        let v = Vault::join(
            Path::new(&path),
            &welcome,
            &password,
            class.into(),
            keys,
            &export,
        )?;
        Ok(Arc::new(Self {
            state: Mutex::new(State::Unlocked(Box::new(v))),
            pending_kit: Mutex::new(None),
            remote: Mutex::default(),
            key_store: Mutex::new(None),
            pending_q_kit: Mutex::new(None),
        }))
    }

    /// Add the device behind `joiner_record` (from its `joiner_record` or `joiner_record_pq`
    /// call) and build the Welcome and export for it. Needs the unlocked vault and the master
    /// password (`WrongPassword` otherwise). On an upgraded vault it pairs onto the
    /// post-quantum chain (ADR 0013 V10); the joiner then needs a `joiner_record_pq` record and
    /// `join_with_key_store`.
    pub fn sponsor(
        &self,
        password: String,
        joiner_record: Vec<u8>,
    ) -> Result<SponsorBundle, KeyletError> {
        let record = cutover::decode_record(&joiner_record)?;
        self.with_unlocked(|v| match v.sponsor(&password, record.clone()) {
            Ok(s) => Ok(SponsorBundle {
                welcome: s.welcome.to_vec(),
                export: s.export.wire,
            }),
            Err(keylet_vault::Error::ChainSponsorRequired) => {
                let s = v.sponsor_q(&password, &record)?;
                Ok(SponsorBundle {
                    welcome: s.welcome.to_vec(),
                    export: s.export.to_vec(),
                })
            }
            Err(e) => Err(e),
        })
    }

    /// Start a mailbox sync round against `server_url` (`http://` or `https://`). The vault
    /// must be unlocked now and at every step.
    pub fn begin_sync(
        self: Arc<Self>,
        server_url: String,
    ) -> Result<Arc<SyncSession>, KeyletError> {
        let round = SyncRound::new(&server_url)?;
        if !self.is_unlocked() {
            return Err(KeyletError::Locked);
        }
        Ok(Arc::new(SyncSession {
            vault: self,
            round: Mutex::new(round),
            outcome: Mutex::default(),
        }))
    }
}

/// What a round did beyond moving records (ADR 0008).
#[derive(Default)]
struct Outcome {
    /// No more requests: the vault locked or wiped mid-round, or the round ended.
    ended: bool,
    /// `finish` ran.
    finished: bool,
    locked_from: Option<RemoteLockRecord>,
    locked_self: bool,
    wiped_self: bool,
}

/// One sync round. The platform performs each request `next_request` returns and feeds the
/// answer to `handle_response`, until `next_request` returns `None`.
#[derive(uniffi::Object)]
pub struct SyncSession {
    vault: Arc<KeyletVault>,
    round: Mutex<SyncRound>,
    outcome: Mutex<Outcome>,
}

impl SyncSession {
    fn round(&self) -> Result<MutexGuard<'_, SyncRound>, KeyletError> {
        self.round
            .lock()
            .map_err(|_| internal("sync state unavailable"))
    }

    fn outcome(&self) -> Result<MutexGuard<'_, Outcome>, KeyletError> {
        self.outcome
            .lock()
            .map_err(|_| internal("sync state unavailable"))
    }

    /// After a step: wipe if this device holds a wipe order, obey an accepted LockAll.
    fn after_step(&self, rep: &keylet_vault::SyncReport) -> Result<(), KeyletError> {
        if rep.wipe_ordered && !self.outcome()?.wiped_self {
            let wiped = {
                let mut g = self.vault.guard()?;
                self.vault.wipe_if_ordered(&mut g)?
            };
            if wiped {
                let mut o = self.outcome()?;
                o.wiped_self = true;
                o.ended = true;
                return Ok(());
            }
        }
        if let Some(sender) = rep.lock_from
            && self.outcome()?.locked_from.is_none()
        {
            let locked = self.vault.obey_remote_lock(sender)?;
            let rec = {
                let r = self.vault.remote()?;
                r.notice.clone().or_else(|| r.deferred.clone())
            };
            let mut o = self.outcome()?;
            o.locked_from = rec;
            o.ended |= locked;
        }
        Ok(())
    }

    /// The round is over: lock if `lock_all_devices(include_self)` asked for it.
    fn finish(&self) -> Result<(), KeyletError> {
        let mut o = self.outcome()?;
        o.ended = true;
        if !std::mem::replace(&mut o.finished, true) {
            drop(o);
            let locked = self.vault.lock_if_asked()?;
            self.outcome()?.locked_self = locked;
        }
        Ok(())
    }
}

fn to_headers(h: Vec<(String, String)>) -> Vec<HttpHeader> {
    h.into_iter()
        .map(|(name, value)| HttpHeader { name, value })
        .collect()
}

#[uniffi::export]
impl SyncSession {
    /// The next request to perform, or `None` when the round is over (including when another
    /// device's "Lock all" just locked this vault, or this device wiped itself: see `report`).
    pub fn next_request(&self) -> Result<Option<HttpRequestRecord>, KeyletError> {
        if self.outcome()?.ended {
            self.finish()?;
            return Ok(None);
        }
        let mut round = self.round()?;
        let q = match self.vault.with_unlocked(|v| round.next_request(v)) {
            Ok(Some(q)) => q,
            Ok(None) => {
                drop(round);
                self.finish()?;
                return Ok(None);
            }
            Err(e) => {
                drop(round);
                self.finish()?;
                return Err(e);
            }
        };
        Ok(Some(HttpRequestRecord {
            method: match q.method {
                HttpMethod::Get => "GET",
                HttpMethod::Post => "POST",
            }
            .into(),
            url: q.url,
            headers: to_headers(q.headers),
            body: q.body,
        }))
    }

    /// Feed the server's answer to the request last returned. A server answer the round
    /// can't use ends it with an error (`Io` for an unexpected status).
    pub fn handle_response(&self, response: HttpResponseRecord) -> Result<(), KeyletError> {
        let mut round = self.round()?;
        let r = HttpResponse {
            status: response.status,
            headers: response
                .headers
                .into_iter()
                .map(|h| (h.name, h.value))
                .collect(),
            body: response.body,
        };
        let res = self.vault.with_unlocked(|v| round.handle_response(v, r));
        let rep = round.report();
        drop(round);
        if let Err(e) = res {
            self.after_step(&rep)?;
            self.finish()?;
            return Err(e);
        }
        self.after_step(&rep)
    }

    /// What the round has done so far.
    pub fn report(&self) -> SyncReportRecord {
        let r = self.round().map(|r| r.report()).unwrap_or_default();
        let (locked_from, locked_self, wiped_self) = self
            .outcome()
            .map(|o| (o.locked_from.clone(), o.locked_self, o.wiped_self))
            .unwrap_or_default();
        SyncReportRecord {
            segments_downloaded: r.segments_downloaded,
            records_received: r.records_received,
            segments_uploaded: r.segments_uploaded,
            finished: r.finished,
            locked_from,
            locked_self,
            wipe_ordered: r.wipe_ordered,
            wiped_self,
            wiped_reports: r.wiped_reports,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Import and export
// ---------------------------------------------------------------------------------------------

/// A file format Keylet can import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportFormat {
    BitwardenJson,
    BitwardenCsv,
    ChromeCsv,
    FirefoxCsv,
    AppleCsv,
    KeyletArchive,
    /// Bitwarden's password-protected encrypted JSON export.
    BitwardenJsonProtected,
}

impl From<keylet_import::Format> for ImportFormat {
    fn from(f: keylet_import::Format) -> Self {
        use keylet_import::Format as F;
        match f {
            F::BitwardenJson => Self::BitwardenJson,
            F::BitwardenCsv => Self::BitwardenCsv,
            F::ChromeCsv => Self::ChromeCsv,
            F::FirefoxCsv => Self::FirefoxCsv,
            F::AppleCsv => Self::AppleCsv,
            F::KeyletArchive => Self::KeyletArchive,
            F::BitwardenJsonProtected => Self::BitwardenJsonProtected,
        }
    }
}

/// How many entries of the file were left out, by reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ImportSkipped {
    pub notes: u32,
    pub cards: u32,
    pub identities: u32,
    pub ssh_keys: u32,
    pub other_types: u32,
    pub empty: u32,
    pub too_large: u32,
    pub passkeys_unsupported: u32,
    /// Entries whose own data is unusable: a card number that is not 8 to 19 digits, an SSH key
    /// that does not parse, is passphrase-protected or does not match its public key.
    pub invalid: u32,
    /// Single values dropped from entries that were kept (a card expiry that is not a month and
    /// a four-digit year).
    pub fields_dropped: u32,
}

impl From<keylet_import::Skipped> for ImportSkipped {
    fn from(s: keylet_import::Skipped) -> Self {
        Self {
            notes: s.notes,
            cards: s.cards,
            identities: s.identities,
            ssh_keys: s.ssh_keys,
            other_types: s.other_types,
            empty: s.empty,
            too_large: s.too_large,
            passkeys_unsupported: s.passkeys_unsupported,
            invalid: s.invalid,
            fields_dropped: s.fields_dropped,
        }
    }
}

/// A parsed import file waiting for the user to confirm. The entries stay in Rust (zeroized on
/// `discard`, on commit and on drop) and never cross the boundary.
#[derive(uniffi::Object)]
pub struct PendingImport {
    format: ImportFormat,
    skipped: ImportSkipped,
    parsed: Mutex<Option<keylet_import::Imported>>,
}

impl std::fmt::Debug for PendingImport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PendingImport { [redacted] }")
    }
}

impl PendingImport {
    fn count(&self, f: impl Fn(&keylet_import::Imported) -> usize) -> u32 {
        let g = self.parsed.lock().unwrap_or_else(|e| e.into_inner());
        count_u32(g.as_ref().map_or(0, f))
    }

    fn of_kind(&self, kind: keylet_vault::ItemKind) -> u32 {
        self.count(|i| i.items.iter().filter(|d| d.kind() == kind).count())
    }

    fn take(&self) -> Option<keylet_import::Imported> {
        self.parsed.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

#[uniffi::export]
impl PendingImport {
    pub fn format(&self) -> ImportFormat {
        self.format
    }

    pub fn skipped(&self) -> ImportSkipped {
        self.skipped
    }

    /// Logins still waiting to be committed; 0 after `discard` or a commit.
    pub fn login_count(&self) -> u32 {
        self.count(|i| i.logins.len())
    }

    /// Of those, how many carry a passkey.
    pub fn passkey_count(&self) -> u32 {
        self.count(|i| i.logins.iter().filter(|l| l.passkey.is_some()).count())
    }

    /// Secure notes waiting to be committed.
    pub fn note_count(&self) -> u32 {
        self.of_kind(keylet_vault::ItemKind::Note)
    }

    /// Cards waiting to be committed.
    pub fn card_count(&self) -> u32 {
        self.of_kind(keylet_vault::ItemKind::Card)
    }

    /// Identities waiting to be committed.
    pub fn identity_count(&self) -> u32 {
        self.of_kind(keylet_vault::ItemKind::Identity)
    }

    /// SSH keys waiting to be committed.
    pub fn ssh_key_count(&self) -> u32 {
        self.of_kind(keylet_vault::ItemKind::SshKey)
    }

    /// Folders and collections of the file (Bitwarden folders and organisation collections
    /// become collections). One named like a collection the vault already has joins it.
    pub fn collection_count(&self) -> u32 {
        self.count(|i| i.collections.len())
    }

    /// Drops (and zeroizes) the parsed entries now.
    pub fn discard(&self) {
        drop(self.take());
    }
}

/// What a committed import did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ImportResult {
    /// Logins added.
    pub added: u32,
    /// Imported passkeys dropped because the vault already had one for that account.
    pub passkeys_already_present: u32,
    /// Logins not added because the vault already holds an exact copy.
    pub duplicates_skipped: u32,
    /// Notes, cards, identities and SSH keys added.
    pub other_items_added: u32,
    /// Collections created.
    pub collections_added: u32,
    /// Collections not created (the vault holds 500, or the name was empty); their memberships
    /// were dropped.
    pub collections_skipped: u32,
    /// Entries the vault refused for a limit or rule of their kind.
    pub invalid_skipped: u32,
}

/// A format Keylet can export to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ExportFormat {
    /// Encrypted `.keylet` archive, with passkeys.
    KeyletArchive,
    /// Unencrypted Bitwarden JSON, with passkeys.
    BitwardenJson,
    /// Unencrypted CSV; passkeys cannot be represented.
    Csv,
}

/// What an export wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ExportSummary {
    pub logins: u32,
    pub passkeys: u32,
    /// Passkeys the chosen format cannot carry (CSV only).
    pub passkeys_left_out: u32,
    pub notes: u32,
    pub cards: u32,
    pub identities: u32,
    pub ssh_keys: u32,
    /// Collections written (Bitwarden JSON writes them as folders).
    pub collections: u32,
    /// Items the format cannot hold at all (CSV: cards, identities and SSH keys).
    pub items_left_out: u32,
    /// Memberships the format cannot hold: Bitwarden keeps one folder per item, the first by
    /// sidebar order.
    pub memberships_left_out: u32,
    /// Items carrying fields this version does not know, which plain-text formats never write.
    pub unknown_fields_left_out: u32,
    /// Trashed items and collections, which no export carries.
    pub trashed_left_out: u32,
}

impl From<keylet_import::ExportReport> for ExportSummary {
    fn from(r: keylet_import::ExportReport) -> Self {
        Self {
            logins: r.logins,
            passkeys: r.passkeys,
            passkeys_left_out: r.passkeys_left_out,
            notes: r.notes,
            cards: r.cards,
            identities: r.identities,
            ssh_keys: r.ssh_keys,
            collections: r.collections,
            items_left_out: r.items_left_out,
            memberships_left_out: r.memberships_left_out,
            unknown_fields_left_out: r.unknown_fields_left_out,
            trashed_left_out: r.trashed_left_out,
        }
    }
}

fn count_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn io_error(message: &str) -> KeyletError {
    KeyletError::Io {
        message: message.into(),
    }
}

/// Reads and parses an import file. For a `.keylet` archive `password` is its export password.
/// Reads at most `MAX_INPUT` bytes; errors never include file content. Slow for archives
/// (Argon2), so call it off the main thread.
#[uniffi::export]
pub fn read_import_file(
    path: String,
    password: Option<String>,
) -> Result<Arc<PendingImport>, KeyletError> {
    use std::io::Read;
    let max = keylet_import::MAX_INPUT as u64;
    let password = password.map(Zeroizing::new);
    // Only regular files: opening a FIFO or device would block or read without end.
    let meta = std::fs::metadata(&path).map_err(|_| io_error("could not open the file"))?;
    if !meta.is_file() {
        return Err(io_error("not a regular file"));
    }
    let file = std::fs::File::open(&path).map_err(|_| io_error("could not open the file"))?;
    let len = file
        .metadata()
        .map_err(|_| io_error("could not read the file"))?
        .len();
    if len > max {
        return Err(KeyletError::ImportTooLarge);
    }
    // Sized up front so the buffer never reallocates (a realloc would leave an unzeroized copy).
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        usize::try_from(len.saturating_add(1)).unwrap_or(0),
    ));
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| io_error("could not read the file"))?;
    if bytes.len() as u64 > max {
        return Err(KeyletError::ImportTooLarge);
    }
    let protected = matches!(
        keylet_import::detect(&bytes)?,
        keylet_import::Format::KeyletArchive | keylet_import::Format::BitwardenJsonProtected
    );
    let imported = if protected {
        match password.as_deref().map(String::as_str) {
            None | Some("") => return Err(KeyletError::ArchivePasswordRequired),
            Some(pw) => keylet_import::import_with_password(&bytes, pw)?,
        }
    } else {
        keylet_import::import(&bytes)?
    };
    Ok(Arc::new(PendingImport {
        format: imported.format.into(),
        skipped: imported.skipped.into(),
        parsed: Mutex::new(Some(imported)),
    }))
}

#[uniffi::export]
impl KeyletVault {
    /// Adds the pending import's entries (logins, notes, cards, identities, SSH keys) and its
    /// collections to this vault. The pending import is used up whatever the outcome: a second
    /// commit fails with `InvalidInput`, and a locked vault drops (zeroizes) the entries.
    pub fn import_commit(&self, pending: Arc<PendingImport>) -> Result<ImportResult, KeyletError> {
        let imported = pending.take().ok_or_else(|| KeyletError::InvalidInput {
            message: "import already used".into(),
        })?;
        let bundle = imported.into_bundle();
        let out = self.with_unlocked(|v| v.import_bundle(bundle))?;
        Ok(ImportResult {
            added: out.added,
            passkeys_already_present: out.passkeys_already_present,
            duplicates_skipped: out.duplicates_skipped,
            other_items_added: out.other_added,
            collections_added: out.collections_added,
            collections_skipped: out.collections_skipped,
            invalid_skipped: out.invalid_skipped,
        })
    }

    /// Writes every non-trashed item to a new file at `path` (mode 0600; an existing file is
    /// never touched: `FileExists`). `master_password` is checked like any password check
    /// (`WrongPassword`, `TooManyAttempts`). A `.keylet` archive (version 2: every item type and
    /// the collections with every membership) needs a strong `export_password`
    /// (`WeakExportPassword`) and is encrypted; Bitwarden JSON holds every type and writes
    /// collections as folders; CSV holds logins and notes. The summary says what each format
    /// left out. Slow for archives (Argon2), so call it off the main thread.
    pub fn export_to_file(
        &self,
        path: String,
        format: ExportFormat,
        master_password: String,
        export_password: Option<String>,
    ) -> Result<ExportSummary, KeyletError> {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let master_password = Zeroizing::new(master_password);
        let export_password = export_password.map(Zeroizing::new);
        if format == ExportFormat::KeyletArchive
            && export_password.as_ref().is_none_or(|p| p.is_empty())
        {
            return Err(KeyletError::WeakExportPassword);
        }
        let bundle = match &*self.guard()? {
            State::Unlocked(v) => v.export_bundle(&master_password)?,
            _ => return Err(KeyletError::Locked),
        };
        let (data, report): (Zeroizing<Vec<u8>>, keylet_import::ExportReport) = match format {
            ExportFormat::KeyletArchive => keylet_import::export_keylet_bundle(
                &bundle,
                export_password.as_deref().map_or("", String::as_str),
            )?,
            ExportFormat::BitwardenJson => {
                let e = keylet_import::export_bitwarden_json_bundle(&bundle);
                (Zeroizing::new(e.json.as_bytes().to_vec()), e.report)
            }
            ExportFormat::Csv => {
                let e = keylet_import::export_csv_bundle(&bundle);
                (Zeroizing::new(e.csv.as_bytes().to_vec()), e.report)
            }
        };
        drop(bundle);
        let summary = ExportSummary::from(report);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        // Windows: the file inherits the per-user folder's ACL (ADR 0007 §5).
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => KeyletError::FileExists,
            _ => io_error("could not create the export file"),
        })?;
        let written = file.write_all(&data).and_then(|()| file.sync_all());
        drop(file);
        if written.is_err() {
            let _ = std::fs::remove_file(&path);
            return Err(io_error("could not write the export file"));
        }
        Ok(summary)
    }
}

// ---------------------------------------------------------------------------------------------
// Browser-extension channel (ADR 0006)
// ---------------------------------------------------------------------------------------------

impl From<keylet_ext::Error> for KeyletError {
    fn from(e: keylet_ext::Error) -> Self {
        match e {
            keylet_ext::Error::LowOrderPoint => KeyletError::InvalidInput {
                message: "low-order public key".into(),
            },
            keylet_ext::Error::Authentication | keylet_ext::Error::Poisoned => {
                KeyletError::ExtChannel
            }
            keylet_ext::Error::Random => internal("random source unavailable"),
            keylet_ext::Error::Kem => KeyletError::InvalidInput {
                message: "invalid ML-KEM key or ciphertext".into(),
            },
        }
    }
}

fn ext_len<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], KeyletError> {
    b.try_into().map_err(|_| KeyletError::InvalidInput {
        message: format!("{what} must be {N} bytes"),
    })
}

fn ext_static(secret: Vec<u8>) -> Result<keylet_ext::StaticKey, KeyletError> {
    let secret = Zeroizing::new(secret);
    let arr = Zeroizing::new(ext_len::<32>(&secret, "key")?);
    Ok(keylet_ext::StaticKey::from_bytes(&arr))
}

/// A fresh app static key for the extension channel: 32 secret bytes. The caller stores them.
#[uniffi::export]
pub fn ext_static_generate() -> Result<Vec<u8>, KeyletError> {
    Ok(keylet_ext::StaticKey::generate()?.to_bytes().to_vec())
}

/// The public key (`A_s`) for an app static key.
#[uniffi::export]
pub fn ext_static_public(secret: Vec<u8>) -> Result<Vec<u8>, KeyletError> {
    Ok(ext_static(secret)?.public().to_vec())
}

/// The pairing number, `0..1_000_000`, for the app's key, the extension's public key and the
/// two 16-byte pairing nonces.
#[uniffi::export]
pub fn ext_pair_sas(
    app_secret: Vec<u8>,
    ext_pub: Vec<u8>,
    n_e: Vec<u8>,
    n_a: Vec<u8>,
) -> Result<u32, KeyletError> {
    let app = ext_static(app_secret)?;
    Ok(keylet_ext::pair_sas(
        &app,
        &ext_len(&ext_pub, "extension key")?,
        &ext_len(&n_e, "n_e")?,
        &ext_len(&n_a, "n_a")?,
    )?)
}

/// An established extension session. `seal` and `open` serialise on one mutex.
#[derive(uniffi::Object)]
pub struct ExtSession {
    inner: Mutex<keylet_ext::Session>,
}

#[uniffi::export]
impl ExtSession {
    /// Seals a message for the extension (counters from 1).
    pub fn seal(&self, pt: Vec<u8>) -> Result<Vec<u8>, KeyletError> {
        let pt = Zeroizing::new(pt);
        let mut s = self
            .inner
            .lock()
            .map_err(|_| internal("session unavailable"))?;
        Ok(s.seal(&pt)?)
    }

    /// Opens the extension's next message. Any failure closes the session for good.
    pub fn open(&self, ct: Vec<u8>) -> Result<Vec<u8>, KeyletError> {
        let mut s = self
            .inner
            .lock()
            .map_err(|_| internal("session unavailable"))?;
        Ok(s.open(&ct)?)
    }
}

/// The result of `ext_open`: the session, the app's ephemeral public key for `open2`, and the
/// confirmation bytes (`ct || tag`).
#[derive(uniffi::Record)]
pub struct ExtOpenResult {
    pub session: Arc<ExtSession>,
    pub app_eph_pub: Vec<u8>,
    pub conf: Vec<u8>,
}

/// Handles the extension's `open`: the app's static secret, the extension's `E_s`, its
/// ephemeral `E_e` (32 bytes each) and the 16-byte session nonce.
#[uniffi::export]
pub fn ext_open(
    app_secret: Vec<u8>,
    ext_pub: Vec<u8>,
    eph_pub: Vec<u8>,
    n: Vec<u8>,
) -> Result<ExtOpenResult, KeyletError> {
    let app = ext_static(app_secret)?;
    let (session, app_eph_pub, conf) = keylet_ext::Responder::open(
        &app,
        &ext_len(&ext_pub, "extension key")?,
        &ext_len(&eph_pub, "ephemeral key")?,
        &ext_len(&n, "nonce")?,
    )?;
    Ok(ExtOpenResult {
        session: Arc::new(ExtSession {
            inner: Mutex::new(session),
        }),
        app_eph_pub: app_eph_pub.to_vec(),
        conf,
    })
}

/// Whether the app accepts an extension `open` with this `v` (ADR 0013 section 4.2): `2`
/// always, `1` only during the one-release-cycle window ([`keylet_ext::V1_ACCEPTED`]).
#[uniffi::export]
pub fn ext_version_accepted(v: i64) -> bool {
    keylet_ext::version_accepted(v)
}

/// Whether the app accepts an extension `open` with this `v` from a paired extension whose
/// pairing is (or is not) pinned to v2 (ADR 0013 Phase 5b): a pinned pairing never gets v1.
#[uniffi::export]
pub fn ext_open_accepted(v: i64, v2_pinned: bool) -> bool {
    keylet_ext::open_accepted(v, v2_pinned)
}

/// The result of `ext_open_v2`: as [`ExtOpenResult`], plus `kem_ct` (1088 bytes) for `open2`.
#[derive(uniffi::Record)]
pub struct ExtOpenV2Result {
    pub session: Arc<ExtSession>,
    pub app_eph_pub: Vec<u8>,
    pub kem_ct: Vec<u8>,
    pub conf: Vec<u8>,
}

/// Handles the extension's `open` v2 (ADR 0013 section 4.2): as `ext_open`, plus the
/// extension's ML-KEM-768 encapsulation key `kem_pk` (1184 bytes, FIPS 203 checked).
#[uniffi::export]
pub fn ext_open_v2(
    app_secret: Vec<u8>,
    ext_pub: Vec<u8>,
    eph_pub: Vec<u8>,
    n: Vec<u8>,
    kem_pk: Vec<u8>,
) -> Result<ExtOpenV2Result, KeyletError> {
    let app = ext_static(app_secret)?;
    let o = keylet_ext::Responder::open_v2(
        &app,
        &ext_len(&ext_pub, "extension key")?,
        &ext_len(&eph_pub, "ephemeral key")?,
        &ext_len(&n, "nonce")?,
        &kem_pk,
    )?;
    Ok(ExtOpenV2Result {
        session: Arc::new(ExtSession {
            inner: Mutex::new(o.session),
        }),
        app_eph_pub: o.app_eph.to_vec(),
        kem_ct: o.kem_ct,
        conf: o.conf,
    })
}

#[cfg(test)]
mod items_tests;

#[cfg(test)]
mod remote_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn input(title: &str) -> LoginInput {
        LoginInput {
            title: title.into(),
            username: "me@example.com".into(),
            password: "hunter2-hunter2".into(),
            urls: vec!["https://example.com/login".into()],
            notes: String::new(),
            totp: None,
            favorite: false,
        }
    }

    /// Fixed keys so every test can unlock what it created.
    fn keys() -> Vec<u8> {
        vec![7u8; 96]
    }

    #[test]
    fn device_list_and_removal() {
        let (_d, _p, v) = new_vault();
        let list = v.devices().unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].this_device && list[0].meta.is_none());
        let me = list[0].id.clone();
        assert!(matches!(
            v.remove_device("correct horse".into(), me, false),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert!(matches!(
            v.remove_device("x".into(), vec![1; 3], false),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert!(matches!(
            v.remove_device("correct horse".into(), vec![9; 16], false),
            Err(KeyletError::NotFound)
        ));
        let meta = DeviceMetaRecord {
            name: "Sam's Mac".into(),
            platform: "macOS".into(),
            model: "Mac14,2".into(),
        };
        let record = joiner_record(
            generate_device_keys().unwrap(),
            KdfClass::Constrained,
            Some(meta.clone()),
        )
        .unwrap();
        v.sponsor("correct horse".into(), record).unwrap();
        let list = v.devices().unwrap();
        assert_eq!(list.len(), 2);
        let peer = list.iter().find(|d| !d.this_device).unwrap();
        assert_eq!(peer.meta.as_ref(), Some(&meta));
        assert!(matches!(
            v.remove_device("wrong".into(), peer.id.clone(), true),
            Err(KeyletError::WrongPassword)
        ));
        v.remove_device("correct horse".into(), peer.id.clone(), true)
            .unwrap();
        let list = v.devices().unwrap();
        let peer = list.iter().find(|d| !d.this_device).unwrap();
        assert_eq!(peer.status, DeviceStatusRecord::Lost);
    }

    fn new_vault() -> (tempfile::TempDir, String, Arc<KeyletVault>) {
        let (d, p, v, _) = new_vault_with_id();
        (d, p, v)
    }

    fn new_vault_with_id() -> (tempfile::TempDir, String, Arc<KeyletVault>, String) {
        let id = new_vault_id().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.keyletdb").to_string_lossy().into_owned();
        // Class floors still apply to real vaults, so use the cheapest class.
        let v = KeyletVault::create(
            path.clone(),
            "correct horse".into(),
            KdfClass::Constrained,
            keys(),
            id.clone(),
            None,
        )
        .unwrap();
        (dir, path, v, id)
    }

    fn create_input(rp: &str) -> PasskeyCreateInput {
        PasskeyCreateInput {
            rp_id: rp.into(),
            rp_name: "Example".into(),
            user_handle: vec![1; 8],
            user_name: "sam".into(),
            user_display_name: "Sam".into(),
            algorithms: vec![-7],
            client_data_hash: vec![5; 32],
            user_verified: true,
            user_verification_required: false,
            exclude_credentials: vec![],
            attach_to: None,
        }
    }

    #[test]
    fn passkey_flow() {
        use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
        use p256::pkcs8::DecodePublicKey;
        let (_d, _p, v) = new_vault();
        let reg = v
            .passkey_register(PasskeyCaller::OsVerified, create_input("example.com"))
            .unwrap();
        let c = v
            .passkey_candidates(PasskeyCaller::OsVerified, "example.com".into(), vec![])
            .unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].item_id, reg.item_id);
        assert_eq!(c[0].credential_id, reg.credential_id);
        let a = v
            .passkey_assert(
                PasskeyCaller::OsVerified,
                "example.com".into(),
                reg.item_id.clone(),
                vec![5; 32],
                true,
                false,
            )
            .unwrap();
        let mut msg = a.authenticator_data.clone();
        msg.extend_from_slice(&[5; 32]);
        let key = VerifyingKey::from_public_key_der(&reg.public_key_spki_der).unwrap();
        let sig = Signature::from_der(&a.signature).unwrap();
        key.verify(&msg, &sig).unwrap();

        // The record shows public facts only.
        let rec = v.get(reg.item_id.clone()).unwrap();
        let info = rec.passkey.clone().unwrap();
        assert_eq!(info.rp_id, "example.com");
        assert_eq!(info.credential_id, reg.credential_id);
        assert_eq!(info.algorithm, -7);

        // Updating the login keeps the passkey.
        let mut i = input("Renamed");
        i.password = "new-password-123".into();
        v.update(reg.item_id.clone(), i).unwrap();
        let rec = v.get(reg.item_id.clone()).unwrap();
        assert_eq!(rec.title, "Renamed");
        assert_eq!(rec.passkey, Some(info));

        v.passkey_remove(reg.item_id.clone()).unwrap();
        assert!(v.get(reg.item_id).unwrap().passkey.is_none());
    }

    #[test]
    fn passkey_errors() {
        let (_d, _p, v) = new_vault();
        let web = PasskeyCaller::Web {
            origin: "https://evil.example".into(),
            top_origin: None,
            cross_origin_allowed: false,
        };
        assert!(matches!(
            v.passkey_register(web.clone(), create_input("example.com")),
            Err(KeyletError::PasskeyNotAllowed)
        ));
        assert!(matches!(
            v.passkey_candidates(web, "example.com".into(), vec![]),
            Err(KeyletError::PasskeyNotAllowed)
        ));
        let mut bad = create_input("example.com");
        bad.client_data_hash = vec![0; 31];
        assert!(matches!(
            v.passkey_register(PasskeyCaller::OsVerified, bad),
            Err(KeyletError::InvalidInput { .. })
        ));
        let mut uv = create_input("example.com");
        uv.user_verified = false;
        uv.user_verification_required = true;
        assert!(matches!(
            v.passkey_register(PasskeyCaller::OsVerified, uv),
            Err(KeyletError::PasskeyUserVerificationRequired)
        ));
        let mut alg = create_input("example.com");
        alg.algorithms = vec![-257];
        assert!(matches!(
            v.passkey_register(PasskeyCaller::OsVerified, alg),
            Err(KeyletError::PasskeyUnsupported)
        ));
        assert!(matches!(
            passkey_client_data_json(PasskeyCeremony::Get, vec![], PasskeyCaller::OsVerified),
            Err(KeyletError::InvalidInput { .. } | KeyletError::PasskeyNotAllowed)
        ));
    }

    #[test]
    fn state_machine() {
        let (_d, path, v) = new_vault();
        assert!(vault_exists(path.clone()));
        assert!(v.is_unlocked());
        let id = v.add(input("Example")).unwrap();
        assert_eq!(id.len(), 32);

        v.lock().unwrap();
        v.lock().unwrap();
        assert!(!v.is_unlocked());
        assert!(matches!(v.list(), Err(KeyletError::Locked)));
        assert!(matches!(v.get(id.clone()), Err(KeyletError::Locked)));
        assert!(matches!(v.add(input("x")), Err(KeyletError::Locked)));
        assert!(matches!(v.totp(id.clone(), 0), Err(KeyletError::Locked)));

        assert!(matches!(
            v.unlock("nope".into(), keys()),
            Err(KeyletError::WrongPassword)
        ));
        assert!(!v.is_unlocked());
        v.unlock("correct horse".into(), keys()).unwrap();
        assert_eq!(v.get(id).unwrap().title, "Example");

        // A freshly opened handle starts locked.
        let again = KeyletVault::open(path).unwrap();
        assert!(!again.is_unlocked());
        again.unlock("correct horse".into(), keys()).unwrap();
        assert_eq!(again.list().unwrap().len(), 1);
    }

    #[test]
    fn recovery_flow() {
        let (_d, path, v) = new_vault();
        assert!(v.has_recovery());
        let kit = v.take_recovery_kit().unwrap();
        assert!(
            v.take_recovery_kit().is_none(),
            "the kit is handed out once"
        );
        assert_eq!(check_recovery_kit(kit.clone()), RecoveryKitCheck::Valid);
        let id = v.add(input("Example")).unwrap();

        // recover() is only for a locked vault.
        assert!(matches!(
            v.recover(kit.clone(), "x".into(), keys()),
            Err(KeyletError::InvalidInput { .. })
        ));
        v.lock().unwrap();
        assert!(v.has_recovery());
        let other = {
            let (_d2, _p2, v2) = new_vault();
            v2.take_recovery_kit().unwrap()
        };
        assert!(matches!(
            v.recover(other, "x".into(), keys()),
            Err(KeyletError::WrongRecoveryKey)
        ));
        assert!(matches!(
            v.recover(kit[..12].into(), "x".into(), keys()),
            Err(KeyletError::InvalidRecoveryKey)
        ));
        assert!(!v.is_unlocked());
        v.recover(kit.to_lowercase(), "new password".into(), keys())
            .unwrap();
        assert!(v.is_unlocked());
        assert_eq!(v.get(id.clone()).unwrap().title, "Example");
        v.lock().unwrap();
        assert!(matches!(
            v.unlock("correct horse".into(), keys()),
            Err(KeyletError::WrongPassword)
        ));
        v.unlock("new password".into(), keys()).unwrap();

        // Rotation: new kit works, old kit does not; locked handles refuse.
        assert!(matches!(
            v.begin_recovery_rotation(None),
            Err(KeyletError::PasswordRequired)
        ));
        assert!(matches!(
            v.begin_recovery_rotation(Some("wrong".into())),
            Err(KeyletError::WrongPassword)
        ));
        let kit2 = v
            .begin_recovery_rotation(Some("new password".into()))
            .unwrap();
        assert!(matches!(v.verify_password("wrong".into()), Ok(false)));
        assert!(matches!(v.verify_password("new password".into()), Ok(true)));
        v.commit_recovery_rotation().unwrap();
        assert!(matches!(
            v.commit_recovery_rotation(),
            Err(KeyletError::NoPendingRecovery)
        ));
        v.begin_recovery_rotation(Some("new password".into()))
            .unwrap();
        v.cancel_recovery_rotation().unwrap();
        assert!(matches!(
            v.commit_recovery_rotation(),
            Err(KeyletError::NoPendingRecovery)
        ));
        assert_ne!(kit, kit2);
        assert!(v.take_recovery_kit().is_none());
        v.lock().unwrap();
        assert!(matches!(
            v.begin_recovery_rotation(None),
            Err(KeyletError::Locked)
        ));
        assert!(matches!(
            v.commit_recovery_rotation(),
            Err(KeyletError::Locked)
        ));
        assert!(matches!(
            v.verify_password("x".into()),
            Err(KeyletError::Locked)
        ));
        assert!(matches!(
            v.recover(kit, "x".into(), keys()),
            Err(KeyletError::WrongRecoveryKey)
        ));
        v.recover(kit2, "third password".into(), keys()).unwrap();
        // A fresh handle sees the recovery state too.
        let again = KeyletVault::open(path).unwrap();
        assert!(again.has_recovery());
        again.unlock("third password".into(), keys()).unwrap();
    }

    #[test]
    fn check_recovery_kit_gives_live_feedback() {
        use RecoveryKitCheck as C;
        let (_d, _p, v) = new_vault();
        let kit = v.take_recovery_kit().unwrap();
        assert_eq!(check_recovery_kit(String::new()), C::Incomplete);
        assert_eq!(check_recovery_kit(kit[..9].into()), C::Incomplete);
        assert_eq!(check_recovery_kit(format!("{kit}0")), C::TooLong);
        let mut bad = kit.clone();
        bad.replace_range(2..3, "U");
        assert_eq!(check_recovery_kit(bad), C::BadCharacter { position: 2 });
        // A hyphen before the bad symbol is not counted in `position`.
        let mut bad = kit.clone();
        bad.replace_range(5..6, "U");
        assert_eq!(check_recovery_kit(bad), C::BadCharacter { position: 4 });
        let mut typo = kit.clone().into_bytes();
        typo[0] = if typo[0] == b'2' { b'3' } else { b'2' };
        assert_eq!(
            check_recovery_kit(String::from_utf8(typo).unwrap()),
            C::BadChecksum
        );
    }

    #[test]
    fn vault_without_recovery_reports_and_gains_one() {
        let (_d, path, v) = new_vault();
        drop(v);
        let s = keylet_store::Store::open(Path::new(&path)).unwrap();
        let m = s.meta().unwrap();
        s.update_meta(&keylet_store::Meta {
            rpk: None,
            recovery_wrap: None,
            ..m
        })
        .unwrap();
        drop(s);
        let v = KeyletVault::open(path).unwrap();
        assert!(!v.has_recovery());
        assert!(matches!(
            v.recover(
                "0000-0000-0000-0000-0000-0000-01N0-M".into(),
                "x".into(),
                keys()
            ),
            Err(KeyletError::NoRecovery)
        ));
        v.unlock("correct horse".into(), keys()).unwrap();
        assert!(!v.has_recovery());
        let kit = v
            .begin_recovery_rotation(Some("correct horse".into()))
            .unwrap();
        v.commit_recovery_rotation().unwrap();
        assert!(v.has_recovery());
        v.lock().unwrap();
        v.recover(kit, "again".into(), keys()).unwrap();
    }

    #[test]
    fn crud_search_and_trash() {
        let (_d, _p, v) = new_vault();
        let id = v.add(input("Example")).unwrap();
        let mut edit = input("Renamed");
        edit.favorite = true;
        v.update(id.clone(), edit).unwrap();
        let rec = v.get(id.clone()).unwrap();
        assert_eq!(rec.title, "Renamed");
        assert!(rec.favorite);
        assert_eq!(v.search("renamed".into()).unwrap().len(), 1);
        assert_eq!(v.matches_for_host("example.com".into()).unwrap().len(), 1);
        v.trash(id.clone()).unwrap();
        assert!(v.list().unwrap()[0].trashed);
        v.restore(id.clone()).unwrap();
        assert!(matches!(
            v.delete_forever(id.clone(), "nope".into()),
            Err(KeyletError::WrongPassword)
        ));
        assert_eq!(v.get(id.clone()).unwrap().title, "Renamed");
        v.delete_forever(id.clone(), "correct horse".into())
            .unwrap();
        assert!(matches!(v.get(id), Err(KeyletError::NotFound)));
        assert!(matches!(
            v.get("zz".into()),
            Err(KeyletError::InvalidInput { .. })
        ));
        // `from_str_radix` alone would accept a sign; ids are bare hex.
        assert!(matches!(
            v.get(format!("+f{}", "0".repeat(30))),
            Err(KeyletError::InvalidInput { .. })
        ));
    }

    #[test]
    fn totp_computed_in_rust() {
        let (_d, _p, v) = new_vault();
        let mut i = input("OTP");
        i.totp = Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
        let id = v.add(i).unwrap();
        let c = v.totp(id, 59).unwrap().unwrap();
        assert_eq!(c.code, "287082");
        assert_eq!(c.period, 30);
        let none = v.add(input("Plain")).unwrap();
        assert!(v.totp(none, 59).unwrap().is_none());
        let mut bad = input("Bad");
        bad.totp = Some("!!!".into());
        assert!(matches!(v.add(bad), Err(KeyletError::InvalidInput { .. })));
    }

    #[test]
    fn unlock_secret_round_trip_and_errors() {
        let (_d, _p, v) = new_vault();
        let id = v.add(input("A")).unwrap();
        let secret = v.unlock_secret().unwrap();
        assert_eq!(secret.len(), 32);
        v.lock().unwrap();
        assert!(matches!(v.unlock_secret(), Err(KeyletError::Locked)));
        assert!(matches!(
            v.unlock_with_secret(vec![1u8; 32], keys()),
            Err(KeyletError::WrongPassword)
        ));
        assert!(matches!(
            v.unlock_with_secret(vec![1u8; 31], keys()),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert!(matches!(
            v.unlock_with_secret(Vec::new(), keys()),
            Err(KeyletError::InvalidInput { .. })
        ));
        v.unlock_with_secret(secret.clone(), keys()).unwrap();
        v.unlock_with_secret(secret.clone(), keys()).unwrap();
        assert_eq!(v.get(id).unwrap().title, "A");

        v.change_password("correct horse".into(), "battery staple".into())
            .unwrap();
        let fresh = v.unlock_secret().unwrap();
        v.lock().unwrap();
        assert!(matches!(
            v.unlock_with_secret(secret, keys()),
            Err(KeyletError::WrongPassword)
        ));
        v.unlock_with_secret(fresh, keys()).unwrap();
    }

    #[test]
    fn change_password_and_helpers() {
        let (_d, _p, v) = new_vault();
        let r = v
            .change_password("correct horse".into(), "battery staple".into())
            .unwrap();
        assert_eq!(
            r,
            PasswordChangeReport {
                delivered: 0,
                skipped: 0,
                sent: true
            }
        );
        v.lock().unwrap();
        assert!(v.unlock("correct horse".into(), keys()).is_err());
        v.unlock("battery staple".into(), keys()).unwrap();

        let g = generate_password(PasswordOptions {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: false,
            avoid_ambiguous: true,
        })
        .unwrap();
        assert_eq!(g.text.chars().count(), 24);
        assert!(matches!(
            generate_password(PasswordOptions {
                length: 24,
                lowercase: false,
                uppercase: false,
                digits: false,
                symbols: false,
                avoid_ambiguous: false
            }),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert!(
            parse_otp("otpauth://totp/Acme:bob?secret=GEZDGNBVGY3TQOJQ&issuer=Acme".into()).is_ok()
        );
        assert_eq!(rate_entropy(10.0).level, 1);
    }

    #[test]
    fn generated_device_keys_are_96_distinct_bytes() {
        let a = generate_device_keys().unwrap();
        let b = generate_device_keys().unwrap();
        assert_eq!(a.len(), 96);
        assert_eq!(b.len(), 96);
        assert_ne!(a, b);
    }

    #[test]
    fn vault_id_is_hex_and_stable_across_lock() {
        let (_d, path, v) = new_vault();
        let id = v.vault_id().unwrap();
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        v.lock().unwrap();
        assert_eq!(v.vault_id().unwrap(), id);
        assert_eq!(KeyletVault::open(path).unwrap().vault_id().unwrap(), id);
    }

    #[test]
    fn create_uses_the_chosen_vault_id() {
        let (_d, path, v, id) = new_vault_with_id();
        assert_eq!(id.len(), 32);
        assert_ne!(id, new_vault_id().unwrap());
        assert_eq!(v.vault_id().unwrap(), id);
        assert_eq!(KeyletVault::open(path).unwrap().vault_id().unwrap(), id);
    }

    #[test]
    fn malformed_vault_id_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.keyletdb").to_string_lossy().into_owned();
        for bad in ["", "abc", &"g".repeat(32), &"a".repeat(33)] {
            assert!(matches!(
                KeyletVault::create(
                    path.clone(),
                    "pw".into(),
                    KdfClass::Constrained,
                    keys(),
                    bad.to_string(),
                    None
                ),
                Err(KeyletError::InvalidInput { .. })
            ));
        }
        assert!(!vault_exists(path));
    }

    #[test]
    fn wrong_length_device_keys_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.keyletdb").to_string_lossy().into_owned();
        assert!(matches!(
            KeyletVault::create(
                path.clone(),
                "pw".into(),
                KdfClass::Constrained,
                vec![0; 95],
                new_vault_id().unwrap(),
                None
            ),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert!(!vault_exists(path.clone()));
        let (_d, _p, v) = new_vault();
        v.lock().unwrap();
        assert!(matches!(
            v.unlock("correct horse".into(), vec![0; 97]),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert!(matches!(
            v.recover("x".into(), "y".into(), Vec::new()),
            Err(KeyletError::InvalidInput { .. })
        ));
    }

    #[test]
    fn other_device_keys_open_read_only() {
        let (_d, _p, v) = new_vault();
        assert!(v.can_edit());
        v.add(input("Example")).unwrap();
        v.lock().unwrap();
        assert!(!v.can_edit());
        v.unlock("correct horse".into(), generate_device_keys().unwrap())
            .unwrap();
        assert!(v.is_unlocked());
        assert!(!v.can_edit());
        assert_eq!(v.list().unwrap().len(), 1);
        assert!(matches!(v.add(input("x")), Err(KeyletError::ReadOnly)));
    }

    #[test]
    fn pairing_adds_a_second_device_that_sees_the_items() {
        let (_d, _p, a) = new_vault();
        a.add(input("Shared")).unwrap();
        let b_keys = generate_device_keys().unwrap();
        let record = joiner_record(b_keys.clone(), KdfClass::Constrained, None).unwrap();
        assert!(joiner_record(vec![0; 5], KdfClass::Constrained, None).is_err());
        assert!(matches!(
            a.sponsor("wrong password".into(), record.clone()),
            Err(KeyletError::WrongPassword)
        ));
        assert!(matches!(
            a.sponsor("correct horse".into(), vec![1, 2, 3]),
            Err(KeyletError::InvalidInput { .. })
        ));
        let bundle = a.sponsor("correct horse".into(), record).unwrap();

        let id = welcome_vault_id(bundle.welcome.clone()).unwrap();
        assert_eq!(id, parse_id(&a.vault_id().unwrap()).unwrap().to_vec());
        assert!(welcome_check_password(bundle.welcome.clone(), "correct horse".into()).unwrap());
        assert!(!welcome_check_password(bundle.welcome.clone(), "nope".into()).unwrap());
        assert!(welcome_vault_id(vec![0; 4]).is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.keyletdb").to_string_lossy().into_owned();
        let b = KeyletVault::join(
            path,
            bundle.welcome,
            "correct horse".into(),
            KdfClass::Constrained,
            b_keys,
            bundle.export,
        )
        .unwrap();
        assert!(b.is_unlocked());
        assert_eq!(b.vault_id().unwrap(), a.vault_id().unwrap());
        let list = b.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].title, "Shared");
    }

    /// A scripted server: 404 for GETs, 403 then pow then 200 for uploads, 204 acks.
    fn fake_server(q: &HttpRequestRecord) -> HttpResponseRecord {
        let h = |name: &str| q.headers.iter().any(|h| h.name.eq_ignore_ascii_case(name));
        let (status, body) = if q.url.ends_with("/v1/pow") {
            (200, vec![9u8; 16])
        } else if q.method == "GET" {
            (404, Vec::new())
        } else if q.url.ends_with("/ack") {
            (204, Vec::new())
        } else if h("keylet-pow") {
            (200, 1u64.to_be_bytes().to_vec())
        } else {
            (403, Vec::new())
        };
        HttpResponseRecord {
            status,
            headers: Vec::new(),
            body,
        }
    }

    #[test]
    fn a_sync_session_runs_to_the_end() {
        let (_d, _p, v) = new_vault();
        // A paired peer gives the vault a mailbox to upload to.
        let record =
            joiner_record(generate_device_keys().unwrap(), KdfClass::Constrained, None).unwrap();
        v.sponsor("correct horse".into(), record).unwrap();
        v.add(input("To upload")).unwrap();
        let s = v.clone().begin_sync("http://sync.test/".into()).unwrap();
        let mut n = 0;
        while let Some(q) = s.next_request().unwrap() {
            assert!(q.url.starts_with("http://sync.test/v1/"));
            s.handle_response(fake_server(&q)).unwrap();
            n += 1;
            assert!(n < 50);
        }
        let r = s.report();
        assert!(r.finished);
        assert!(r.segments_uploaded >= 1);
        assert!(s.next_request().unwrap().is_none());
    }

    #[test]
    fn a_server_error_surfaces_and_a_bad_url_is_rejected() {
        let (_d, _p, v) = new_vault();
        assert!(matches!(
            v.clone().begin_sync("ftp://x".into()),
            Err(KeyletError::InvalidInput { .. })
        ));
        let s = v.clone().begin_sync("http://sync.test".into()).unwrap();
        assert!(s.next_request().unwrap().is_some());
        let err = s
            .handle_response(HttpResponseRecord {
                status: 500,
                headers: Vec::new(),
                body: Vec::new(),
            })
            .unwrap_err();
        assert!(matches!(err, KeyletError::Io { .. }));
        assert!(!s.report().finished);
        // A locked vault refuses to sync.
        let s = v.clone().begin_sync("http://sync.test".into()).unwrap();
        v.lock().unwrap();
        assert!(matches!(s.next_request(), Err(KeyletError::Locked)));
        assert!(matches!(
            v.begin_sync("http://sync.test".into()),
            Err(KeyletError::Locked)
        ));
    }

    #[test]
    fn request_debug_hides_the_authorization_value() {
        let q = HttpRequestRecord {
            method: "GET".into(),
            url: "http://x/v1".into(),
            headers: vec![
                HttpHeader {
                    name: "Authorization".into(),
                    value: "Bearer s3cr3t-token".into(),
                },
                HttpHeader {
                    name: "accept".into(),
                    value: "*/*".into(),
                },
            ],
            body: vec![1, 2, 3],
        };
        let shown = format!("{q:?}");
        assert!(!shown.contains("s3cr3t-token"));
        assert!(shown.contains("[redacted]"));
        assert!(shown.contains("*/*"));
    }

    // ---- import / export ----

    const STRONG: &str = "purple-giraffe-skates-over-9-moons";

    fn path_in(d: &tempfile::TempDir, name: &str) -> String {
        d.path().join(name).to_string_lossy().into_owned()
    }

    fn export(
        v: &KeyletVault,
        path: &str,
        f: ExportFormat,
        pw: Option<&str>,
    ) -> Result<ExportSummary, KeyletError> {
        v.export_to_file(path.into(), f, "correct horse".into(), pw.map(Into::into))
    }

    #[cfg(unix)]
    #[test]
    fn csv_export_is_private_once_only_and_password_gated() {
        use std::os::unix::fs::PermissionsExt;
        let (d, _p, v) = new_vault();
        v.add(input("a")).unwrap();
        v.add(input("b")).unwrap();
        let out = path_in(&d, "out.csv");
        let s = export(&v, &out, ExportFormat::Csv, None).unwrap();
        assert_eq!((s.logins, s.passkeys, s.passkeys_left_out), (2, 0, 0));
        let meta = std::fs::metadata(&out).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(meta.len() > 0);
        let before = std::fs::read(&out).unwrap();
        assert!(matches!(
            export(&v, &out, ExportFormat::Csv, None),
            Err(KeyletError::FileExists)
        ));
        assert_eq!(std::fs::read(&out).unwrap(), before);

        let other = path_in(&d, "other.csv");
        assert!(matches!(
            v.export_to_file(other.clone(), ExportFormat::Csv, "wrong".into(), None),
            Err(KeyletError::WrongPassword)
        ));
        assert!(!Path::new(&other).exists());
    }

    #[test]
    fn archive_round_trip_into_a_second_vault() {
        let (d, _p, v) = new_vault();
        v.add(input("a")).unwrap();
        v.add(input("b")).unwrap();
        let reg = v
            .passkey_register(PasskeyCaller::OsVerified, create_input("example.com"))
            .unwrap();
        let out = path_in(&d, "out.keylet");

        assert!(matches!(
            export(&v, &out, ExportFormat::KeyletArchive, Some("weak")),
            Err(KeyletError::WeakExportPassword)
        ));
        assert!(matches!(
            export(&v, &out, ExportFormat::KeyletArchive, None),
            Err(KeyletError::WeakExportPassword)
        ));
        assert!(!Path::new(&out).exists());
        let s = export(&v, &out, ExportFormat::KeyletArchive, Some(STRONG)).unwrap();
        assert_eq!((s.logins, s.passkeys, s.passkeys_left_out), (3, 1, 0));

        assert!(matches!(
            read_import_file(out.clone(), None),
            Err(KeyletError::ArchivePasswordRequired)
        ));
        assert!(matches!(
            read_import_file(out.clone(), Some("not the password".into())),
            Err(KeyletError::ArchiveWrongPassword)
        ));
        let pending = read_import_file(out.clone(), Some(STRONG.into())).unwrap();
        assert_eq!(pending.format(), ImportFormat::KeyletArchive);
        assert_eq!((pending.login_count(), pending.passkey_count()), (3, 1));
        assert_eq!(format!("{pending:?}"), "PendingImport { [redacted] }");

        let (_d2, _p2, v2) = new_vault();
        let r = v2.import_commit(pending.clone()).unwrap();
        assert_eq!((r.added, r.passkeys_already_present), (3, 0));
        assert_eq!(v2.list().unwrap().len(), 3);
        assert_eq!(pending.login_count(), 0);
        assert!(matches!(
            v2.import_commit(pending),
            Err(KeyletError::InvalidInput { .. })
        ));
        let rec = v2
            .list()
            .unwrap()
            .into_iter()
            .map(|s| v2.get(s.id).unwrap())
            .find(|l| l.passkey.is_some())
            .unwrap();
        assert!(rec.passkey.is_some());
        let _ = reg;

        // Importing the same file into the first vault adds nothing: every login is an exact
        // copy, and its one passkey per account stays the only one.
        let again = read_import_file(out, Some(STRONG.into())).unwrap();
        let r = v.import_commit(again).unwrap();
        assert_eq!(
            (r.added, r.passkeys_already_present, r.duplicates_skipped),
            (0, 1, 3)
        );
    }

    #[test]
    fn locked_vault_drops_the_pending_logins() {
        let (d, _p, v) = new_vault();
        v.add(input("a")).unwrap();
        let out = path_in(&d, "out.csv");
        export(&v, &out, ExportFormat::Csv, None).unwrap();
        let pending = read_import_file(out, None).unwrap();
        v.lock().unwrap();
        assert!(matches!(
            v.import_commit(pending.clone()),
            Err(KeyletError::Locked)
        ));
        assert_eq!(pending.login_count(), 0);
    }

    #[test]
    fn plain_csv_formats_are_detected() {
        let (d, _p, _v) = new_vault();
        let bw = path_in(&d, "bw.csv");
        std::fs::write(
            &bw,
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
             ,1,login,Example,,,0,https://example.com,me,secret,\n\
             ,0,login,Other,,,0,https://other.org,me2,secret2,\n",
        )
        .unwrap();
        let p = read_import_file(bw, None).unwrap();
        assert_eq!(p.format(), ImportFormat::BitwardenCsv);
        assert_eq!(p.login_count(), 2);

        let ch = path_in(&d, "chrome.csv");
        std::fs::write(
            &ch,
            "name,url,username,password,note\nExample,https://example.com,me,secret,\n",
        )
        .unwrap();
        let p = read_import_file(ch, None).unwrap();
        assert_eq!(p.format(), ImportFormat::ChromeCsv);
        assert_eq!(p.login_count(), 1);
        p.discard();
        assert_eq!(p.login_count(), 0);

        let junk = path_in(&d, "junk.txt");
        std::fs::write(&junk, "hello world\nthis is not a password export\n").unwrap();
        assert!(matches!(
            read_import_file(junk, None),
            Err(KeyletError::ImportUnrecognized)
        ));
        assert!(matches!(
            read_import_file(path_in(&d, "missing"), None),
            Err(KeyletError::Io { .. })
        ));
    }

    #[test]
    fn password_protected_bitwarden_json_needs_its_password() {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../keylet-import/tests/fixtures/bitwarden_protected_pbkdf2.json"
        )
        .to_string();
        assert!(matches!(
            read_import_file(fixture.clone(), None),
            Err(KeyletError::ArchivePasswordRequired)
        ));
        assert!(matches!(
            read_import_file(fixture.clone(), Some("not it".into())),
            Err(KeyletError::ArchiveWrongPassword)
        ));
        let p = read_import_file(fixture, Some("correct horse battery staple".into())).unwrap();
        assert_eq!(p.format(), ImportFormat::BitwardenJsonProtected);
        assert!(p.login_count() > 0);
    }

    #[test]
    fn a_directory_is_not_an_import_file() {
        let (d, _p, _v) = new_vault();
        assert!(matches!(
            read_import_file(d.path().to_string_lossy().into_owned(), None),
            Err(KeyletError::Io { .. })
        ));
    }

    #[test]
    fn ext_channel_round_trip_and_length_checks() {
        use keylet_ext::{Initiator, StaticKey};
        let app = ext_static_generate().unwrap();
        let app_pub = ext_static_public(app.clone()).unwrap();
        let ext = StaticKey::generate().unwrap();
        let eph = StaticKey::generate().unwrap();
        let n = [9u8; 16];
        let r = ext_open(
            app,
            ext.public().to_vec(),
            eph.public().to_vec(),
            n.to_vec(),
        )
        .unwrap();
        let mut i = Initiator::finish(
            &ext,
            &eph,
            &app_pub.try_into().unwrap(),
            &r.app_eph_pub.clone().try_into().unwrap(),
            &n,
            &r.conf,
        )
        .unwrap();
        let ct = i.seal(b"ping").unwrap();
        assert_eq!(r.session.open(ct.clone()).unwrap(), b"ping");
        assert!(matches!(r.session.open(ct), Err(KeyletError::ExtChannel)));
        assert!(matches!(
            r.session.seal(b"x".to_vec()),
            Err(KeyletError::ExtChannel)
        ));
        assert!(matches!(
            ext_static_public(vec![0; 31]),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert!(matches!(
            ext_pair_sas(vec![1; 32], vec![0; 32], vec![0; 16], vec![0; 16]),
            Err(KeyletError::InvalidInput { .. })
        ));
    }

    #[test]
    fn ext_channel_v2_round_trip_and_checks() {
        use keylet_ext::{Initiator, KemKeyPair, StaticKey};
        assert!(ext_version_accepted(2));
        assert_eq!(ext_version_accepted(1), keylet_ext::V1_ACCEPTED);
        assert!(!ext_version_accepted(3));
        assert_eq!(ext_open_accepted(1, false), keylet_ext::V1_ACCEPTED);
        assert!(!ext_open_accepted(1, true));
        assert!(ext_open_accepted(2, true));
        let app = ext_static_generate().unwrap();
        let app_pub = ext_static_public(app.clone()).unwrap();
        let ext = StaticKey::generate().unwrap();
        let eph = StaticKey::generate().unwrap();
        let kem = KemKeyPair::generate().unwrap();
        let n = [9u8; 16];
        let r = ext_open_v2(
            app.clone(),
            ext.public().to_vec(),
            eph.public().to_vec(),
            n.to_vec(),
            kem.public(),
        )
        .unwrap();
        assert_eq!(r.kem_ct.len(), keylet_ext::KEM_CT_LEN);
        let mut i = Initiator::finish_v2(
            &ext,
            &eph,
            &kem,
            &app_pub.try_into().unwrap(),
            &r.app_eph_pub.clone().try_into().unwrap(),
            &n,
            &r.kem_ct,
            &r.conf,
        )
        .unwrap();
        let ct = i.seal(b"ping").unwrap();
        assert_eq!(r.session.open(ct).unwrap(), b"ping");
        let mut short = kem.public();
        short.pop();
        assert!(matches!(
            ext_open_v2(
                app,
                ext.public().to_vec(),
                eph.public().to_vec(),
                n.to_vec(),
                short
            ),
            Err(KeyletError::InvalidInput { .. })
        ));
    }
}

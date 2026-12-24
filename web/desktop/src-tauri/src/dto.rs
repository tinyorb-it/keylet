//! The JSON shapes of `web/desktop/API.md` / `src/api.ts` (camelCase), and the mapping from the
//! core's records. The core crates stay serde-free (ADR 0007 section 1). No DTO carries a password.

use keylet_ffi as core;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------- quick unlock ids
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuickMethodId {
    Hello,
    Session,
    Keyring,
    Polkit,
}

impl QuickMethodId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::Session => "session",
            Self::Keyring => "keyring",
            Self::Polkit => "polkit",
        }
    }
}

// ---------------------------------------------------------------- vault
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultState {
    None,
    Locked,
    Unlocked,
    /// Another device removed this one and it erased its copy (ADR 0008): the window shows
    /// "This device was removed from the vault" until `removal_ack`.
    Removed,
}

/// "Locked from <device> at <time>" (ADR 0008 section 2): another device locked this one. Shown on
/// the unlock screen until the next unlock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteLockNotice {
    /// The sender's name as this device knew it; `None` if it had none.
    pub device_name: Option<String>,
    /// Unix ms, this device's clock.
    pub at_ms: i64,
}

impl RemoteLockNotice {
    pub fn from_core(r: &core::RemoteLockRecord) -> Self {
        Self {
            device_name: r.device_name.clone(),
            at_ms: i64::try_from(r.at_ms).unwrap_or(i64::MAX),
        }
    }
}

/// What "Lock all devices" did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LockAllOutcome {
    /// One sentence for the line under the button.
    pub message: String,
    /// This device locked too ("Lock this device too").
    pub locked_self: bool,
    /// Other devices confirmed to understand the message.
    pub recipients: u32,
    /// Other devices that can't receive it yet (an older version).
    pub unconfirmed: u32,
    /// A sync round carried the request out.
    pub sent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatus {
    pub state: VaultState,
    pub vault_id: Option<String>,
    pub quick: Vec<QuickMethodId>,
    /// Quick unlock is turned on but waits for the master password: the computer restarted and
    /// "Require master password after restart" is on (ADR 0005 section 8). `quick` is empty then.
    pub quick_needs_password: bool,
    /// Linux with no keyring: the device keys are in a private file (Settings warns).
    pub keyring_warning: bool,
    /// Another device locked this one (state `locked`); `None` once unlocked.
    pub remote_lock: Option<RemoteLockNotice>,
}

/// One device of the vault (the Devices view).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    /// The 16-byte device id, hex. Pass it back to `device_remove`.
    pub id: String,
    pub this_device: bool,
    pub status: DeviceStatus,
    pub trusted: bool,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub model: Option<String>,
    /// The device sent a clock more than 24 hours ahead of this one.
    pub clock_drift: bool,
    /// The device signed two different records for one position; it may be compromised.
    pub equivocation: bool,
    /// This device holds everything the other device has acknowledged.
    pub up_to_date: bool,
    /// Its remote wipe (ADR 0008 section 3): "Removed — wipe pending", then "reported wiped".
    pub wipe: WipeInfo,
    /// It can receive "Lock all devices"; false shows "Can't receive Lock all yet".
    pub receives_lock_all: bool,
}

/// Where a removed device's remote wipe stands. Times are Unix ms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum WipeInfo {
    /// No wipe was ordered.
    None,
    /// Ordered at `since_ms`, no report yet.
    Pending { since_ms: i64 },
    /// The device reported it wiped itself at `at_ms`. A report, not proof.
    Reported { at_ms: i64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceStatus {
    Active,
    Removed,
    Lost,
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

impl DeviceInfo {
    pub fn from_core(d: core::DeviceSummaryRecord) -> Self {
        Self {
            id: hex(&d.id),
            this_device: d.this_device,
            status: device_status(d.status),
            trusted: d.trusted,
            name: d.meta.as_ref().map(|m| m.name.clone()),
            platform: d.meta.as_ref().map(|m| m.platform.clone()),
            model: d.meta.map(|m| m.model),
            clock_drift: d.clock_drift,
            equivocation: d.equivocation,
            up_to_date: d.up_to_date,
            wipe: WipeInfo::from_core(d.wipe),
            receives_lock_all: d.receives_lock_all,
        }
    }
}

impl WipeInfo {
    pub fn from_core(w: core::DeviceWipeRecord) -> Self {
        match w {
            core::DeviceWipeRecord::None => Self::None,
            core::DeviceWipeRecord::Pending { since_ms } => Self::Pending {
                since_ms: ms(since_ms),
            },
            core::DeviceWipeRecord::Reported { at_ms } => Self::Reported { at_ms: ms(at_ms) },
        }
    }
}

fn ms(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn device_status(s: core::DeviceStatusRecord) -> DeviceStatus {
    match s {
        core::DeviceStatusRecord::Active => DeviceStatus::Active,
        core::DeviceStatusRecord::Removed => DeviceStatus::Removed,
        core::DeviceStatusRecord::Lost => DeviceStatus::Lost,
    }
}

// ---------------------------------------------------------------- history (round 8 #35, #26)
/// A login field that keeps history. Lowercase, like `Field`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryField {
    Title,
    Username,
    Password,
    Urls,
    Notes,
    Totp,
}

impl HistoryField {
    pub fn from_core(f: core::HistoryFieldRecord) -> Self {
        match f {
            core::HistoryFieldRecord::Title => Self::Title,
            core::HistoryFieldRecord::Username => Self::Username,
            core::HistoryFieldRecord::Password => Self::Password,
            core::HistoryFieldRecord::Urls => Self::Urls,
            core::HistoryFieldRecord::Notes => Self::Notes,
            core::HistoryFieldRecord::Totp => Self::Totp,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Username => "username",
            Self::Password => "password",
            Self::Urls => "urls",
            Self::Notes => "notes",
            Self::Totp => "totp",
        }
    }
    /// A secret value stays in Rust until the person asks to see or copy it.
    pub fn is_secret(self) -> bool {
        matches!(self, Self::Password | Self::Totp)
    }
}

/// One past value of a field. A secret field's `value` is always empty here: `history_reveal` and
/// `history_copy` read it from the vault by `key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRow {
    /// Names this value for `history_reveal`, `history_copy` and `history_restore`.
    pub key: String,
    pub field: HistoryField,
    pub secret: bool,
    /// The field was empty then.
    pub empty: bool,
    /// The old value (empty for a secret: ask for it).
    pub value: String,
    /// Unix ms.
    pub at_ms: i64,
    pub device_name: Option<String>,
    pub this_device: bool,
}

impl HistoryRow {
    /// `field:write_hlc:device` is unique per write (`at_ms` is not: two edits can share a
    /// millisecond), and it survives a reload or a sync round (an index would shift when a new
    /// value arrives).
    pub fn key_of(e: &core::HistoryEntryRecord) -> String {
        format!(
            "{}:{}:{}",
            HistoryField::from_core(e.field).name(),
            e.write_hlc,
            e.device_id
        )
    }
    pub fn from_core(e: &core::HistoryEntryRecord) -> Self {
        let field = HistoryField::from_core(e.field);
        let secret = field.is_secret();
        Self {
            key: Self::key_of(e),
            field,
            secret,
            empty: e.value.is_empty(),
            value: if secret {
                String::new()
            } else {
                e.value.clone()
            },
            at_ms: e.at_ms,
            device_name: e.device_name.clone(),
            this_device: e.this_device,
        }
    }
}

/// What the History card in a login's detail shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemHistory {
    /// The vault-wide "Save account history" setting.
    pub enabled: bool,
    /// This device can write, so a value can be restored (false on a read-only device).
    pub can_restore: bool,
    /// Grouped by field in reading order, newest first inside a field.
    pub rows: Vec<HistoryRow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GeneratorKind {
    Password,
    Passphrase,
}

/// One remembered generated value. The value stays in Rust: `generator_reveal` and
/// `generator_copy` read it by `at_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratorRow {
    /// Unix ms. Names the value (the core keeps one entry per value, so it is unique).
    pub at_ms: i64,
    pub kind: GeneratorKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryKit {
    pub key: String,
    pub vault_id: String,
    pub created_at: String,
}

// ---------------------------------------------------------------- items
/// The five kinds of item (ADR 0011). On the wire: `login`, `note`, `card`, `identity`, `sshKey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ItemKind {
    Login,
    Note,
    Card,
    Identity,
    SshKey,
}

impl ItemKind {
    pub fn from_core(k: core::ItemKind) -> Self {
        match k {
            core::ItemKind::Login => Self::Login,
            core::ItemKind::Note => Self::Note,
            core::ItemKind::Card => Self::Card,
            core::ItemKind::Identity => Self::Identity,
            core::ItemKind::SshKey => Self::SshKey,
        }
    }

    pub fn to_core(self) -> core::ItemKind {
        match self {
            Self::Login => core::ItemKind::Login,
            Self::Note => core::ItemKind::Note,
            Self::Card => core::ItemKind::Card,
            Self::Identity => core::ItemKind::Identity,
            Self::SshKey => core::ItemKind::SshKey,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub kind: ItemKind,
    pub has_totp: bool,
    pub has_passkey: bool,
    pub favorite: bool,
    pub updated_at: i64,
    /// The first website's host, for the site icon (`site_icon`) and the monogram colour.
    pub host: Option<String>,
    /// The collections the item is in (collection item ids, hex), in sidebar order.
    pub collections: Vec<String>,
    pub trashed: bool,
}

/// The host of a saved website ("https://mail.example.com/x" → "mail.example.com").
pub fn host_of(url: &str) -> Option<String> {
    let u = url.trim();
    if u.is_empty() {
        return None;
    }
    let full = if u.contains("://") {
        u.to_owned()
    } else {
        format!("https://{u}")
    };
    url::Url::parse(&full)
        .ok()?
        .host_str()
        .map(|h| h.trim_start_matches("www.").to_ascii_lowercase())
}

impl ItemSummary {
    /// The list row. A login: the user name, or the site when there is none. Any other kind: the
    /// core's own line ("Visa \u{2022}\u{2022}\u{2022}\u{2022} 4242", an identity's name), never a secret.
    pub fn from_core(s: &core::ItemSummary, has_passkey: bool) -> Self {
        let kind = ItemKind::from_core(s.kind);
        let subtitle = if kind != ItemKind::Login {
            s.subtitle.clone()
        } else if s.username.is_empty() {
            s.primary_host.clone().unwrap_or_default()
        } else {
            s.username.clone()
        };
        Self {
            id: s.id.clone(),
            title: s.title.clone(),
            subtitle,
            kind,
            has_totp: s.has_totp,
            has_passkey,
            favorite: s.favorite,
            updated_at: s.modified_ms,
            host: s.primary_host.clone(),
            collections: s.collections.clone(),
            trashed: s.trashed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemDetail {
    #[serde(flatten)]
    pub summary: ItemSummary,
    pub username: String,
    pub urls: Vec<String>,
    /// A login's notes; a secure note's text; any other kind's notes.
    pub notes: String,
    pub has_password: bool,
    /// Set for a card, an identity and an SSH key (see `kinds.rs`); none holds a secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<crate::kinds::CardView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::kinds::IdentityView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh: Option<crate::kinds::SshView>,
}

impl ItemDetail {
    /// The same detail, in these collections (a login's own record doesn't carry them).
    pub fn in_collections(mut self, collections: Vec<String>) -> Self {
        self.summary.collections = collections;
        self
    }

    /// Never copies the password: only whether one is set.
    pub fn from_record(r: &core::LoginRecord) -> Self {
        let subtitle = if r.username.is_empty() {
            r.urls.first().cloned().unwrap_or_default()
        } else {
            r.username.clone()
        };
        Self {
            summary: ItemSummary {
                id: r.id.clone(),
                title: r.title.clone(),
                subtitle,
                kind: ItemKind::Login,
                has_totp: r.totp.as_deref().is_some_and(|t| !t.trim().is_empty()),
                has_passkey: r.passkey.is_some(),
                favorite: r.favorite,
                updated_at: r.modified_ms,
                host: r.urls.first().and_then(|u| host_of(u)),
                collections: Vec::new(),
                trashed: r.trashed_ms.is_some(),
            },
            username: r.username.clone(),
            urls: r.urls.clone(),
            notes: r.notes.clone(),
            has_password: !r.password.is_empty(),
            card: None,
            identity: None,
            ssh: None,
        }
    }
}

/// Input for add/update. `password`/`totp_secret`: omitted = keep (update) / none (add); "" = clear.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ItemDraft {
    pub title: String,
    pub username: Option<String>,
    pub urls: Option<Vec<String>>,
    pub notes: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    /// Omitted = keep (update) / not a favorite (add).
    pub favorite: Option<bool>,
}

impl std::fmt::Debug for ItemDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemDraft { [redacted] }")
    }
}

impl ItemDraft {
    /// The core input. `base` is the stored login for an update (omitted fields keep its values).
    pub fn into_input(self, base: Option<&core::LoginRecord>) -> core::LoginInput {
        let keep = |new: Option<String>, old: Option<&str>| {
            new.unwrap_or_else(|| old.unwrap_or("").to_owned())
        };
        let totp = match self.totp_secret {
            Some(s) => Some(s).filter(|s| !s.trim().is_empty()),
            None => base.and_then(|b| b.totp.clone()),
        };
        core::LoginInput {
            title: self.title.trim().to_owned(),
            username: keep(self.username, base.map(|b| b.username.as_str())),
            password: keep(self.password, base.map(|b| b.password.as_str())),
            urls: self
                .urls
                .map(|u| {
                    u.into_iter()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_else(|| base.map(|b| b.urls.clone()).unwrap_or_default()),
            notes: keep(self.notes, base.map(|b| b.notes.as_str())),
            totp,
            favorite: self
                .favorite
                .unwrap_or_else(|| base.is_some_and(|b| b.favorite)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub item_id: String,
    pub title: String,
    pub host: Option<String>,
    pub code: String,
    pub remaining: u32,
    pub period: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Field {
    Username,
    Password,
    Totp,
    Url,
    Notes,
    /// A secure note's text.
    Body,
    /// A card's number and security code, an identity's ID numbers (ADR 0011 section 4: secret).
    CardNumber,
    CardCode,
    NationalId,
    Passport,
    License,
}

// ---------------------------------------------------------------- generators
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct PasswordOptions {
    pub length: Option<u32>,
    pub lower: Option<bool>,
    pub upper: Option<bool>,
    pub digits: Option<bool>,
    pub symbols: Option<bool>,
    pub avoid_ambiguous: Option<bool>,
}

impl PasswordOptions {
    pub fn into_core(self) -> core::PasswordOptions {
        core::PasswordOptions {
            length: self.length.unwrap_or(20),
            lowercase: self.lower.unwrap_or(true),
            uppercase: self.upper.unwrap_or(true),
            digits: self.digits.unwrap_or(true),
            symbols: self.symbols.unwrap_or(true),
            avoid_ambiguous: self.avoid_ambiguous.unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct PassphraseOptions {
    pub words: Option<u32>,
    pub separator: Option<String>,
    pub capitalize: Option<bool>,
    pub include_number: Option<bool>,
}

impl PassphraseOptions {
    pub fn into_core(self) -> core::PassphraseOptions {
        core::PassphraseOptions {
            words: self.words.unwrap_or(5),
            separator: self.separator.unwrap_or_else(|| "-".into()),
            capitalize: self.capitalize.unwrap_or(false),
            include_number: self.include_number.unwrap_or(false),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Strength {
    pub score: u8,
    pub label: &'static str,
    pub crack_time: String,
}

impl Strength {
    pub fn from_core(s: core::Strength) -> Self {
        let score = s.score.min(4);
        Self {
            score,
            label: ["Very weak", "Weak", "Fair", "Good", "Strong"][usize::from(score)],
            crack_time: s.crack_time,
        }
    }
}

// ---------------------------------------------------------------- import / export
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub import_id: String,
    pub source: String,
    /// Logins in the file.
    pub count: u32,
    pub duplicates: u32,
    /// Plain sentences for what the file holds that won't be imported.
    pub warnings: Vec<String>,
    /// What the file holds, by kind.
    pub counts: crate::transfer::TransferCounts,
    /// "12 logins, 3 secure notes and 4 collections".
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    /// Logins added.
    pub added: u32,
    /// Entries in the file that Keylet doesn't import.
    pub skipped: u32,
    /// Logins not added because Keylet already holds an exact copy.
    pub duplicates: u32,
    /// Notes, cards, identities and SSH keys added.
    pub other_added: u32,
    pub collections_added: u32,
    /// "Added 12 logins, 3 secure notes and 4 collections."
    pub summary: String,
    /// Duplicates, refused entries and collections that weren't created.
    pub notes: Vec<String>,
}

/// What an export wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReport {
    /// Items written.
    pub count: u32,
    /// "Exported 12 logins (2 with a passkey), 3 secure notes and 4 collections."
    pub summary: String,
    /// One sentence for what the format couldn't include, or null.
    pub left_out: Option<String>,
}

pub fn format_name(f: core::ImportFormat) -> &'static str {
    use core::ImportFormat as F;
    match f {
        F::BitwardenJson | F::BitwardenJsonProtected => "Bitwarden (JSON)",
        F::BitwardenCsv => "Bitwarden (CSV)",
        F::ChromeCsv => "Chrome, Edge or Brave (CSV)",
        F::FirefoxCsv => "Firefox (CSV)",
        F::AppleCsv => "Apple Passwords (CSV)",
        F::KeyletArchive => "Keylet archive",
    }
}

pub fn skip_total(s: &core::ImportSkipped) -> u32 {
    s.notes
        + s.cards
        + s.identities
        + s.ssh_keys
        + s.other_types
        + s.empty
        + s.too_large
        + s.passkeys_unsupported
        + s.invalid
}

// ---------------------------------------------------------------- quick unlock, extension, browsers
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuickMethodInfo {
    pub method: QuickMethodId,
    pub label: &'static str,
    pub description: &'static str,
    pub available: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtDevice {
    pub id: String,
    pub name: String,
    pub paired_at: i64,
    pub last_seen: Option<i64>,
    /// The app refused an old (v1) handshake from this extension since its last v2 session:
    /// Settings > Browser asks the owner to update it (ADR 0013 Phase 5b).
    pub needs_update: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NmBrowser {
    pub browser: String,
    pub installed: bool,
    pub detail: Option<String>,
}

// ---------------------------------------------------------------- time
/// `2026-11-28T12:00:00Z` for a Unix time in seconds (UTC, no leap seconds).
pub fn iso8601(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(username: &str, host: Option<&str>) -> core::ItemSummary {
        core::ItemSummary {
            id: "ab".into(),
            kind: core::ItemKind::Login,
            title: "Example".into(),
            subtitle: username.into(),
            collections: Vec::new(),
            username: username.into(),
            primary_host: host.map(Into::into),
            has_totp: true,
            favorite: false,
            modified_ms: 42,
            trashed: false,
        }
    }

    fn record() -> core::LoginRecord {
        core::LoginRecord {
            id: "ab".into(),
            title: "Example".into(),
            username: "sam".into(),
            password: "hunter2".into(),
            urls: vec!["https://example.com".into()],
            notes: "n".into(),
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            favorite: true,
            created_ms: 1,
            modified_ms: 2,
            trashed_ms: None,
            passkey: None,
        }
    }

    /// Two edits can land in the same millisecond; reveal, restore and remove go by the key.
    #[test]
    fn history_keys_tell_writes_in_the_same_millisecond_apart() {
        let entry = |write_hlc| core::HistoryEntryRecord {
            field: core::HistoryFieldRecord::Password,
            value: "x".into(),
            at_ms: 1_700_000_000_000,
            write_hlc,
            device_id: "ab".repeat(16),
            device_name: None,
            this_device: true,
        };
        assert_ne!(HistoryRow::key_of(&entry(7)), HistoryRow::key_of(&entry(8)));
        assert_eq!(HistoryRow::key_of(&entry(7)), HistoryRow::key_of(&entry(7)));
    }

    #[test]
    fn summary_maps_and_serialises_camel_case() {
        let s = ItemSummary::from_core(&summary("", Some("example.com")), true);
        assert_eq!(s.subtitle, "example.com");
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["hasTotp"], true);
        assert_eq!(v["hasPasskey"], true);
        assert_eq!(v["updatedAt"], 42);
        assert_eq!(v["kind"], "login");
        assert_eq!(
            ItemSummary::from_core(&summary("sam", None), false).subtitle,
            "sam"
        );
    }

    #[test]
    fn detail_never_carries_the_password() {
        let d = ItemDetail::from_record(&record());
        let v = serde_json::to_value(&d).unwrap();
        assert_eq!(v["hasPassword"], true);
        assert_eq!(v["username"], "sam");
        assert_eq!(v["id"], "ab", "summary fields are flattened");
        assert!(!v.to_string().contains("hunter2"));
        assert!(!v.to_string().contains("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn draft_keeps_clears_and_replaces() {
        let base = record();
        let keep = ItemDraft {
            title: " T ".into(),
            ..Default::default()
        }
        .into_input(Some(&base));
        assert_eq!(keep.title, "T");
        assert_eq!(keep.password, "hunter2");
        assert_eq!(keep.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert!(keep.favorite);

        let clear = ItemDraft {
            title: "T".into(),
            password: Some(String::new()),
            totp_secret: Some(String::new()),
            urls: Some(vec![" https://a.test ".into(), " ".into()]),
            ..Default::default()
        }
        .into_input(Some(&base));
        assert_eq!(clear.password, "");
        assert_eq!(clear.totp, None);
        assert_eq!(clear.urls, vec!["https://a.test".to_string()]);

        let add = ItemDraft {
            title: "N".into(),
            password: Some("p".into()),
            ..Default::default()
        }
        .into_input(None);
        assert_eq!(
            (add.password.as_str(), add.username.as_str(), add.favorite),
            ("p", "", false)
        );

        let unfav = ItemDraft {
            title: "T".into(),
            favorite: Some(false),
            ..Default::default()
        }
        .into_input(Some(&base));
        assert!(
            !unfav.favorite,
            "an explicit favorite wins over the stored one"
        );
        let fav = ItemDraft {
            title: "N".into(),
            favorite: Some(true),
            ..Default::default()
        }
        .into_input(None);
        assert!(fav.favorite);
    }

    #[test]
    fn draft_parses_from_the_ui_json() {
        let d: ItemDraft =
            serde_json::from_str(r#"{"title":"x","totpSecret":"ABC","urls":["u"]}"#).unwrap();
        assert_eq!(d.totp_secret.as_deref(), Some("ABC"));
        assert!(d.password.is_none());
    }

    #[test]
    fn options_default_and_parse() {
        let o: PasswordOptions =
            serde_json::from_str(r#"{"length":12,"avoidAmbiguous":true}"#).unwrap();
        let c = o.into_core();
        assert_eq!((c.length, c.lowercase, c.avoid_ambiguous), (12, true, true));
        let p = PassphraseOptions::default().into_core();
        assert_eq!((p.words, p.separator.as_str()), (5, "-"));
    }

    #[test]
    fn strength_labels() {
        let s = Strength::from_core(core::Strength {
            score: 9,
            guesses_log10: 1.0,
            crack_time: "x".into(),
        });
        assert_eq!((s.score, s.label), (4, "Strong"));
    }

    #[test]
    fn skipped_entries_add_up() {
        let s = core::ImportSkipped {
            notes: 2,
            cards: 1,
            identities: 0,
            ssh_keys: 0,
            other_types: 0,
            empty: 0,
            too_large: 0,
            passkeys_unsupported: 0,
            invalid: 0,
            fields_dropped: 0,
        };
        assert_eq!(skip_total(&s), 3);
    }

    #[test]
    fn kinds_are_camel_case_on_the_wire() {
        assert_eq!(
            serde_json::to_string(&ItemKind::SshKey).unwrap(),
            "\"sshKey\""
        );
        assert_eq!(
            serde_json::from_str::<ItemKind>("\"identity\"").unwrap(),
            ItemKind::Identity
        );
        for k in [
            ItemKind::Login,
            ItemKind::Note,
            ItemKind::Card,
            ItemKind::Identity,
            ItemKind::SshKey,
        ] {
            assert_eq!(ItemKind::from_core(k.to_core()), k);
        }
        let f: Field = serde_json::from_str("\"cardnumber\"").unwrap();
        assert_eq!(f, Field::CardNumber);
    }

    #[test]
    fn iso_dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601(1_800_000_000), "2027-01-15T08:00:00Z");
    }

    #[test]
    fn quick_ids_are_lowercase() {
        assert_eq!(
            serde_json::to_string(&QuickMethodId::Polkit).unwrap(),
            "\"polkit\""
        );
        let f: Field = serde_json::from_str("\"notes\"").unwrap();
        assert_eq!(f, Field::Notes);
    }
}

// ---------------------------------------------------------------- vault protection (ADR 0013 3e)
/// Where this device is in the move to post-quantum protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ProtectionPhase {
    NotStarted,
    JoinPending,
    Upgraded,
    Paused,
    Removed,
    Unreadable,
}

/// A device with 90 days to join the upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingInvitee {
    pub device_id: String,
    /// Unix ms when its 90 days end.
    pub deadline_ms: i64,
}

/// A device added by a removed admin-key holder (the O8 detail).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddedDevice {
    pub device_id: String,
    pub sponsor: String,
    pub at_ms: i64,
    pub name: Option<String>,
}

/// O8: "Admin key held only by <device>".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminKeyWarning {
    pub removed_holders: Vec<String>,
    pub added_by_them: Vec<AddedDevice>,
}

/// ADR 0013 F6: a device the upgrade invites that this device doesn't know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnknownInvitee {
    pub device_id: String,
    pub name: Option<String>,
    /// The device that added or invited it.
    pub added_by: String,
    pub added_by_name: Option<String>,
}

/// ADR 0013 F6: "Unknown device in this upgrade".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnknownInvitees {
    pub chain_id: String,
    pub devices: Vec<UnknownInvitee>,
    /// ADR 0013 F6b: "Remove this device" is offered (`remove_unknown_invitee`).
    pub can_remove: bool,
}

/// `cutover_status`: everything the vault-protection rows show. Device ids are hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionStatus {
    pub phase: ProtectionPhase,
    pub chain_id: Option<String>,
    pub upgrade_available: bool,
    pub needs_update: Vec<String>,
    pub pending: Vec<PendingInvitee>,
    pub due_for_removal: Vec<String>,
    pub expired_removed: Vec<String>,
    /// ADR 0013 3g (O1): upgrade invites (chain ids, hex) the current password didn't open.
    pub earlier_password_invites: Vec<String>,
    /// ADR 0013 F6: answer with `answer_unknown_invitees` before this device joins.
    pub unknown_invitees: Option<UnknownInvitees>,
    pub needs_new_recovery_kit: bool,
    pub admin_key_warning: Option<AdminKeyWarning>,
    pub has_admin_key: bool,
    pub protection_paused: bool,
    pub has_device_keys: bool,
}

fn hexes(v: &[Vec<u8>]) -> Vec<String> {
    v.iter().map(|i| hex(i)).collect()
}

impl ProtectionStatus {
    pub fn from_core(s: core::CutoverStatusRecord) -> Self {
        use core::CutoverPhaseRecord as P;
        Self {
            phase: match s.phase {
                P::NotStarted => ProtectionPhase::NotStarted,
                P::JoinPending => ProtectionPhase::JoinPending,
                P::Upgraded => ProtectionPhase::Upgraded,
                P::Paused => ProtectionPhase::Paused,
                P::Removed => ProtectionPhase::Removed,
                P::Unreadable => ProtectionPhase::Unreadable,
            },
            chain_id: s.chain_id.as_deref().map(hex),
            upgrade_available: s.upgrade_available,
            needs_update: hexes(&s.needs_update),
            pending: s
                .pending
                .iter()
                .map(|p| PendingInvitee {
                    device_id: hex(&p.device_id),
                    deadline_ms: ms(p.deadline_ms),
                })
                .collect(),
            due_for_removal: hexes(&s.due_for_removal),
            expired_removed: hexes(&s.expired_removed),
            earlier_password_invites: hexes(&s.earlier_password_invites),
            unknown_invitees: s.unknown_invitees.map(|q| UnknownInvitees {
                chain_id: hex(&q.chain_id),
                devices: q
                    .devices
                    .into_iter()
                    .map(|d| UnknownInvitee {
                        device_id: hex(&d.device_id),
                        name: d.meta.map(|m| m.name),
                        added_by: hex(&d.added_by),
                        added_by_name: d.added_by_meta.map(|m| m.name),
                    })
                    .collect(),
                can_remove: q.can_remove,
            }),
            needs_new_recovery_kit: s.needs_new_recovery_kit,
            admin_key_warning: s.admin_key_warning.map(|w| AdminKeyWarning {
                removed_holders: hexes(&w.removed_holders),
                added_by_them: w
                    .added_by_them
                    .into_iter()
                    .map(|a| AddedDevice {
                        device_id: hex(&a.device_id),
                        sponsor: hex(&a.sponsor),
                        at_ms: ms(a.at_ms),
                        name: a.meta.map(|m| m.name),
                    })
                    .collect(),
            }),
            has_admin_key: s.has_admin_key,
            protection_paused: s.protection_paused,
            has_device_keys: s.has_device_keys,
        }
    }
}

/// Why "Upgrade vault protection" or "Reset vault keys" can't run now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ProtectionBlock {
    AlreadyUpgraded,
    NotUpgraded,
    JoinPending,
    DevicesNeedUpdate,
    ReadOnly,
    NoKeys,
}

/// `upgrade_preview` / `reset_preview`: the device list the owner confirms. Pass `invitees` back
/// to `upgrade_start` / `reset_start` as `confirmed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionPreview {
    pub blocked: Option<ProtectionBlock>,
    pub invitees: Vec<String>,
    pub must_repair: Vec<String>,
    pub needs_update: Vec<String>,
}

impl ProtectionPreview {
    pub fn from_core(p: core::UpgradePreviewRecord) -> Self {
        use core::UpgradeBlockRecord as B;
        Self {
            blocked: p.blocked.map(|b| match b {
                B::AlreadyUpgraded => ProtectionBlock::AlreadyUpgraded,
                B::NotUpgraded => ProtectionBlock::NotUpgraded,
                B::JoinPending => ProtectionBlock::JoinPending,
                B::DevicesNeedUpdate => ProtectionBlock::DevicesNeedUpdate,
                B::ReadOnly => ProtectionBlock::ReadOnly,
                B::NoKeys => ProtectionBlock::NoKeys,
            }),
            invitees: hexes(&p.invitees),
            must_repair: hexes(&p.must_repair),
            needs_update: hexes(&p.needs_update),
        }
    }
}

/// Where a device sits relative to this device's chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChainPlace {
    Here,
    Elsewhere,
    Unknown,
}

/// One row of `chain_devices`, the post-quantum device list (empty before the upgrade).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainDevice {
    pub id: String,
    pub this_device: bool,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub model: Option<String>,
    pub status: DeviceStatus,
    /// False: invited, not yet joined.
    pub joined: bool,
    pub chain: ChainPlace,
    pub added_by: Option<String>,
    pub added_at_ms: Option<i64>,
    pub wipe: WipeInfo,
}

impl ChainDevice {
    pub fn from_core(d: core::ChainDeviceRecord) -> Self {
        Self {
            id: hex(&d.id),
            this_device: d.this_device,
            name: d.meta.as_ref().map(|m| m.name.clone()),
            platform: d.meta.as_ref().map(|m| m.platform.clone()),
            model: d.meta.map(|m| m.model),
            status: device_status(d.status),
            joined: d.joined,
            chain: match d.chain {
                core::DeviceChainRecord::Here => ChainPlace::Here,
                core::DeviceChainRecord::Elsewhere { .. } => ChainPlace::Elsewhere,
                core::DeviceChainRecord::Unknown => ChainPlace::Unknown,
            },
            added_by: d.added_by.as_deref().map(hex),
            added_at_ms: d.added_at_ms.map(ms),
            wipe: WipeInfo::from_core(d.wipe),
        }
    }
}

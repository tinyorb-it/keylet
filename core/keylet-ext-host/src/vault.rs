//! What the bridge needs from the vault. The app implements [`BridgeVault`] with thin adapters over
//! `keylet_ffi::KeyletVault` (ids are the core's hex ids; every method maps to one `KeyletVault` call).

use zeroize::Zeroizing;

/// Why a vault call failed. Mirrors the cases `KeyletError` has that the bridge maps to a request error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BridgeError {
    #[error("vault is locked")]
    Locked,
    #[error("not found")]
    NotFound,
    #[error("invalid input")]
    InvalidInput,
    #[error("read only")]
    ReadOnly,
    #[error("passkey not allowed for this site")]
    PasskeyNotAllowed,
    #[error("passkey excluded")]
    PasskeyExcluded,
    #[error("passkey algorithm not supported")]
    PasskeyUnsupported,
    #[error("user verification required")]
    PasskeyUserVerificationRequired,
    #[error("login already has a passkey")]
    PasskeyOccupied,
    /// Anything else (storage, corrupt data, internal). The bridge answers `busy`.
    #[error("vault error")]
    Other,
}

pub type VaultResult<T> = Result<T, BridgeError>;

/// `KeyletVault`'s `ItemSummary`, without the fields the bridge never uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub has_totp: bool,
    pub favorite: bool,
    pub trashed: bool,
}

/// A login for the Pocket's site section: summary, URLs and the passkey flag. Never a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteCandidate {
    pub summary: ItemSummary,
    pub urls: Vec<String>,
    pub has_passkey: bool,
}

/// A full login (`KeyletVault::get`).
#[derive(Clone)]
pub struct LoginRecord {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub urls: Vec<String>,
    pub notes: String,
    pub totp: Option<String>,
    pub favorite: bool,
    pub has_passkey: bool,
}

impl std::fmt::Debug for LoginRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginRecord { [redacted] }")
    }
}

/// The editable fields of a login (`KeyletVault::add` / `update`).
#[derive(Clone)]
pub struct LoginInput {
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub seconds_remaining: u32,
    pub period: u32,
}

/// The web caller of a passkey operation. The adapter builds
/// `PasskeyCaller::Web { origin, top_origin, cross_origin_allowed: false }` from it: the bridge
/// never allows cross-origin use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCaller {
    pub origin: String,
    pub top_origin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCandidate {
    pub item_id: String,
    pub credential_id: Vec<u8>,
    pub title: String,
    pub user_name: String,
    pub user_display_name: String,
}

/// `KeyletVault::passkey_register` input; `attach_to` is always `None` from the bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCreateInput {
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub algorithms: Vec<i64>,
    pub client_data_hash: Vec<u8>,
    pub user_verified: bool,
    pub user_verification_required: bool,
    pub exclude_credentials: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyRegistration {
    pub item_id: String,
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub public_key_spki_der: Vec<u8>,
    pub algorithm: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyAssertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

/// The vault as the bridge sees it. Methods are synchronous and quick (no KDF); the app's adapter
/// takes its own lock. Every method but `is_unlocked` fails with `Locked` while the vault is locked.
pub trait BridgeVault: Send + Sync + 'static {
    fn is_unlocked(&self) -> bool;
    /// `KeyletVault::list`. The bridge drops trashed items itself.
    fn list(&self) -> VaultResult<Vec<ItemSummary>>;
    fn search(&self, query: &str) -> VaultResult<Vec<ItemSummary>>;
    /// `KeyletVault::matches_for_host`.
    fn matches_for_host(&self, host: &str) -> VaultResult<Vec<ItemSummary>>;
    /// `KeyletVault::site_candidates`.
    fn site_candidates(&self, host: &str, label: &str) -> VaultResult<Vec<SiteCandidate>>;
    /// `KeyletVault::get`.
    fn get(&self, id: &str) -> VaultResult<LoginRecord>;
    /// `KeyletVault::totp`.
    fn totp(&self, id: &str, unix_secs: u64) -> VaultResult<Option<TotpCode>>;
    fn add(&self, input: LoginInput) -> VaultResult<String>;
    fn update(&self, id: &str, input: LoginInput) -> VaultResult<()>;
    /// A 20-character password with the standard options (`generate_password`).
    fn generate_password(&self) -> VaultResult<Zeroizing<String>>;
    fn passkey_candidates(
        &self,
        caller: &PasskeyCaller,
        rp_id: &str,
        allow_credentials: &[Vec<u8>],
    ) -> VaultResult<Vec<PasskeyCandidate>>;
    fn passkey_register(
        &self,
        caller: &PasskeyCaller,
        input: PasskeyCreateInput,
    ) -> VaultResult<PasskeyRegistration>;
    fn passkey_assert(
        &self,
        caller: &PasskeyCaller,
        rp_id: &str,
        item_id: &str,
        client_data_hash: &[u8],
        user_verified: bool,
        user_verification_required: bool,
    ) -> VaultResult<PasskeyAssertion>;
}

/// What the bridge asks of the app's UI.
pub trait BridgeUi: Send + Sync + 'static {
    /// "Does `name` show `sas`?" (`sas` is `123 456`). Returns whether the owner allowed the pairing.
    fn confirm_pairing(
        &self,
        name: String,
        sas: String,
    ) -> impl std::future::Future<Output = bool> + Send;
    /// Copies `value` through the app's concealed, auto-clearing clipboard path.
    fn copy(&self, field: CopyField, value: Zeroizing<String>);
    /// Brings the app's unlock UI forward (the `unlock` op).
    fn show_unlock(&self);
    /// A browser reported its active site; the Pocket may refresh (`BridgeCore::current_site`).
    fn active_site_changed(&self) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyField {
    Username,
    Password,
    Totp,
}

impl CopyField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Password => "password",
            Self::Totp => "totp",
        }
    }
}

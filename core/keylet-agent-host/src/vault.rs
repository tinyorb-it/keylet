//! What the broker needs from the vault. The app implements it over `keylet_ffi::KeyletVault`;
//! tests use a fake. Nothing here hands the broker a password except [`AgentVault::fill_secret`],
//! which is only called for a fill the extension asked for under a valid grant.

use zeroize::{Zeroize, ZeroizeOnDrop};

/// A login as the broker sees it: metadata only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginMeta {
    pub id: String,
    pub title: String,
    pub username: String,
    pub urls: Vec<String>,
    pub has_totp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultFault {
    Locked,
    NotFound,
    Failed,
}

/// What a fill puts in the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FillKind {
    /// Username and password (`fill_in_browser`).
    Login,
    /// The current one-time code only (`totp_fill`).
    Totp,
}

impl FillKind {
    pub fn wire(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Totp => "totp",
        }
    }
}

/// The secret for one fill. Only the fields the grant covers are set; the rest are empty.
/// Zeroized on drop; never printed.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FillSecret {
    pub username: String,
    pub password: String,
    pub totp: String,
}

impl core::fmt::Debug for FillSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FillSecret { [redacted] }")
    }
}

pub trait AgentVault {
    fn is_unlocked(&self) -> bool;
    /// Every live (not trashed) login.
    fn logins(&self) -> Result<Vec<LoginMeta>, VaultFault>;
    /// One live login. `NotFound` for another kind or a trashed one.
    fn login(&self, id: &str) -> Result<LoginMeta, VaultFault>;
    /// Ids of the logins core matches for `host` (exact host, `www.`, registrable domain).
    fn matching_ids(&self, host: &str) -> Result<Vec<String>, VaultFault>;
    /// The registrable domain (public suffix list, the one the rest of Keylet uses) of a lowercased
    /// host, `None` for IPs, single labels and bare suffixes. Decides "same site" for a form's
    /// submit target (ADR 0012 review S5); the extension never guesses it.
    fn registrable_domain(&self, host: &str) -> Option<String>;
    /// The secret for one fill: username + password for [`FillKind::Login`], the current code
    /// for [`FillKind::Totp`]. Nothing else.
    fn fill_secret(&self, id: &str, kind: FillKind, now_ms: u64) -> Result<FillSecret, VaultFault>;
    /// A local-only record's plaintext (CRYPTO §5.7), `None` if absent or unreadable.
    fn read_record(&self, name: &str, floor: usize) -> Result<Option<Vec<u8>>, VaultFault>;
    fn write_record(&self, name: &str, bytes: &[u8], floor: usize) -> Result<(), VaultFault>;
}

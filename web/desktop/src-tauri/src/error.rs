//! Errors as the UI sees them: `{code, message}` (API.md). Messages never hold secrets.

use keylet_ffi::KeyletError;
use keylet_platform::Error as PlatformError;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApiError {
    pub code: &'static str,
    pub message: String,
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub fn locked() -> Self {
        Self::new("locked", "Keylet is locked.")
    }
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new("bad_request", message)
    }
    pub fn not_found() -> Self {
        Self::new("not_found", "Not found.")
    }
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new("unsupported", message)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", message)
    }
}

/// "notes too long" becomes "Notes too long."
fn sentence(s: &str) -> String {
    let mut c = s.trim().chars();
    let mut out: String = c
        .next()
        .map(|f| f.to_uppercase().collect())
        .unwrap_or_default();
    out.push_str(c.as_str());
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

impl From<KeyletError> for ApiError {
    fn from(e: KeyletError) -> Self {
        let msg = e.to_string();
        match e {
            KeyletError::WrongPassword => Self::new("wrong_password", "Wrong password."),
            KeyletError::TooManyAttempts { retry_after_ms } => Self::new(
                "rate_limited",
                format!(
                    "Too many wrong passwords. Try again in {} seconds.",
                    retry_after_ms.div_ceil(1000)
                ),
            ),
            // Their own codes (CRYPTO section 11): a wrong archive password must never reach the
            // master-password back-off, so it is not `wrong_password`.
            KeyletError::ArchivePasswordRequired
            | KeyletError::ImportEncryptedBitwarden {
                password_protected: true,
            } => Self::new("archive_password_required", msg),
            KeyletError::ArchiveWrongPassword => Self::new("archive_wrong_password", msg),
            KeyletError::Locked => Self::locked(),
            KeyletError::NotFound => Self::not_found(),
            KeyletError::WrongRecoveryKey
            | KeyletError::InvalidRecoveryKey
            | KeyletError::NoRecovery => Self::new("bad_recovery_key", msg),
            // A migrating vault needs the password once; the UI falls back to the password field.
            KeyletError::PasswordRequired => Self::new("wrong_password", msg),
            KeyletError::ReadOnly => Self::unsupported(msg),
            // Another device removed this one and the core erased the vault (ADR 0008 §3).
            KeyletError::DeviceRemoved => Self::new("device_removed", msg),
            KeyletError::Io { .. } => Self::new("io", msg),
            // The key file needs its passphrase: the page asks for it and tries again.
            KeyletError::SshPassphraseRequired => Self::new(
                "ssh_passphrase_required",
                "That key is protected by a passphrase. Enter it to import the key.",
            ),
            KeyletError::SshWrongPassphrase => Self::new(
                "ssh_wrong_passphrase",
                "That passphrase doesn't open the key.",
            ),
            // The core's fixed words ("notes too long") as a sentence.
            KeyletError::InvalidItem { message } => Self::bad_request(sentence(&message)),
            KeyletError::TooManyCollections => {
                Self::bad_request("A vault holds at most 500 collections.")
            }
            KeyletError::TooManyMemberships => {
                Self::bad_request("An item can be in at most 100 collections.")
            }
            KeyletError::WrongItemKind => {
                Self::bad_request("That doesn't work for this kind of item.")
            }
            KeyletError::NoPendingRecovery
            | KeyletError::InvalidInput { .. }
            | KeyletError::PasskeyNotAllowed
            | KeyletError::PasskeyUnsupported
            | KeyletError::PasskeyUserVerificationRequired
            | KeyletError::PasskeyExcluded
            | KeyletError::PasskeyOccupied
            | KeyletError::ImportTooLarge
            | KeyletError::ImportUnrecognized
            | KeyletError::ImportMalformed { .. }
            | KeyletError::ImportEncryptedBitwarden { .. }
            | KeyletError::WeakExportPassword
            | KeyletError::FileExists => Self::bad_request(msg),
            KeyletError::Corrupt | KeyletError::ExtChannel | KeyletError::Internal { .. } => {
                Self::internal(msg)
            }
        }
    }
}

impl From<PlatformError> for ApiError {
    fn from(e: PlatformError) -> Self {
        match e {
            PlatformError::Unavailable | PlatformError::NotSet => {
                Self::unsupported("Quick unlock is not available.")
            }
            PlatformError::Cancelled => Self::new("cancelled", "Cancelled."),
            PlatformError::Invalidated => Self::new(
                "wrong_password",
                "Quick unlock is no longer valid. Use your password.",
            ),
            PlatformError::Io(_) => Self::new("io", "A file could not be read or written."),
            PlatformError::InvalidVaultId
            | PlatformError::Occupied
            | PlatformError::Platform(_) => Self::internal(e.to_string()),
        }
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        Self::new("io", e.kind().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_core_errors_to_codes() {
        assert_eq!(
            ApiError::from(KeyletError::WrongPassword).code,
            "wrong_password"
        );
        assert_eq!(ApiError::from(KeyletError::Locked).code, "locked");
        assert_eq!(
            ApiError::from(KeyletError::WrongRecoveryKey).code,
            "bad_recovery_key"
        );
        let r = ApiError::from(KeyletError::TooManyAttempts {
            retry_after_ms: 1500,
        });
        assert_eq!(r.code, "rate_limited");
        assert!(r.message.contains("2 seconds"));
        assert_eq!(ApiError::from(KeyletError::FileExists).code, "bad_request");
        assert_eq!(
            ApiError::from(KeyletError::ArchiveWrongPassword).code,
            "archive_wrong_password"
        );
        assert_eq!(
            ApiError::from(KeyletError::ArchivePasswordRequired).code,
            "archive_password_required"
        );
        assert_eq!(ApiError::from(PlatformError::Cancelled).code, "cancelled");
        assert_eq!(
            ApiError::from(KeyletError::SshPassphraseRequired).code,
            "ssh_passphrase_required"
        );
        assert_eq!(
            ApiError::from(KeyletError::InvalidItem {
                message: "notes too long".into()
            })
            .message,
            "Notes too long."
        );
        assert_eq!(
            ApiError::from(PlatformError::Invalidated).code,
            "wrong_password"
        );
    }

    #[test]
    fn serialises_as_code_and_message() {
        let v = serde_json::to_value(ApiError::not_found()).unwrap();
        assert_eq!(v["code"], "not_found");
        assert!(v["message"].is_string());
    }
}

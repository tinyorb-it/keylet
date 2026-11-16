//! The UniFFI boundary that exposes the core to Swift and Kotlin. It is the only place where
//! foreign-function glue is allowed. Secrets stay in Rust where possible: TOTP codes are
//! computed here from the stored secret, and the vault key never crosses the boundary.

// UniFFI's scaffolding (`setup_scaffolding!`, `#[uniffi::export]`) expands to `extern "C"`
// functions, which need `unsafe` under edition 2024. The macros add their own scoped
// `#[allow(unsafe_code)]` on the generated items, so this deny stays crate-wide and nothing
// hand-written here may use `unsafe`.
#![deny(unsafe_code)]

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use tuck_vault::{ItemData, LockedVault, Login, UnlockedVault, Vault};

uniffi::setup_scaffolding!();

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// The one error type that crosses the boundary. Messages never contain secrets or item content.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum TuckError {
    /// The password did not unlock the vault.
    #[error("wrong password")]
    WrongPassword,
    /// The vault is locked.
    #[error("vault is locked")]
    Locked,
    /// No such item.
    #[error("not found")]
    NotFound,
    /// Stored data failed authentication or could not be parsed.
    #[error("vault data is corrupt")]
    Corrupt,
    /// The caller passed something invalid.
    #[error("invalid input: {message}")]
    InvalidInput { message: String },
    /// A file-system or database problem.
    #[error("storage error: {message}")]
    Io { message: String },
    /// Anything else (including an internal lock failure).
    #[error("internal error: {message}")]
    Internal { message: String },
}

fn internal(message: &str) -> TuckError {
    TuckError::Internal {
        message: message.into(),
    }
}

impl From<tuck_vault::Error> for TuckError {
    fn from(e: tuck_vault::Error) -> Self {
        use tuck_vault::Error as E;
        match e {
            E::WrongPassword => Self::WrongPassword,
            E::Corrupt => Self::Corrupt,
            E::NotFound => Self::NotFound,
            // These Display impls are secret-free by contract (see tuck-vault::Error).
            E::Store(e) => Self::Io {
                message: e.to_string(),
            },
            E::Crypto(e) => Self::Internal {
                message: e.to_string(),
            },
        }
    }
}

fn parse_id(id: &str) -> Result<[u8; 16], TuckError> {
    let bad = || TuckError::InvalidInput {
        message: "malformed item id".into(),
    };
    if id.len() != 32 || !id.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&id[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(out)
}

fn hex_id(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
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

impl From<KdfClass> for tuck_crypto::KdfClass {
    fn from(c: KdfClass) -> Self {
        match c {
            KdfClass::Desktop => Self::Desktop,
            KdfClass::Phone => Self::Phone,
            KdfClass::Constrained => Self::Constrained,
        }
    }
}

/// A one-line view of an item for lists and search results.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub primary_host: Option<String>,
    pub has_totp: bool,
    pub favorite: bool,
    pub modified_ms: i64,
    pub trashed: bool,
}

impl From<tuck_vault::ItemSummary> for ItemSummary {
    fn from(s: tuck_vault::ItemSummary) -> Self {
        Self {
            id: hex_id(&s.id),
            title: s.title,
            username: s.username,
            primary_host: s.primary_host,
            has_totp: s.has_totp,
            favorite: s.favorite,
            modified_ms: s.modified_ms,
            trashed: s.trashed,
        }
    }
}

/// A full login, including the password. Only returned by [`TuckVault::get`].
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
}

impl std::fmt::Debug for LoginRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginRecord { [redacted] }")
    }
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

// ---------------------------------------------------------------------------------------------
// Free functions
// ---------------------------------------------------------------------------------------------

/// True if a vault database exists at `path`.
#[uniffi::export]
pub fn vault_exists(path: String) -> bool {
    Path::new(&path).is_file()
}

/// Validate a TOTP secret or `otpauth://` URI for the editor, without returning the secret.
#[uniffi::export]
pub fn parse_otp(input: String) -> Result<OtpInfo, TuckError> {
    let e = tuck_otp::parse(&input).map_err(|e| TuckError::InvalidInput {
        message: e.to_string(),
    })?;
    let algorithm = match e.params.algorithm {
        tuck_otp::Algorithm::Sha1 => "SHA1",
        tuck_otp::Algorithm::Sha256 => "SHA256",
        tuck_otp::Algorithm::Sha512 => "SHA512",
    };
    Ok(OtpInfo {
        issuer: e.issuer,
        account: e.account,
        digits: e.params.digits,
        period: e.params.period,
        algorithm: algorithm.into(),
    })
}

fn gen_err(e: tuck_gen::GenError) -> TuckError {
    match e {
        tuck_gen::GenError::Random => internal("random source unavailable"),
        other => TuckError::InvalidInput {
            message: other.to_string(),
        },
    }
}

/// Generate a random password.
#[uniffi::export]
pub fn generate_password(options: PasswordOptions) -> Result<Generated, TuckError> {
    let o = tuck_gen::PasswordOptions {
        length: options.length as usize,
        lowercase: options.lowercase,
        uppercase: options.uppercase,
        digits: options.digits,
        symbols: options.symbols,
        avoid_ambiguous: options.avoid_ambiguous,
    };
    let g = tuck_gen::generate_password(&o).map_err(gen_err)?;
    Ok(Generated {
        text: g.text,
        entropy_bits: g.entropy_bits,
    })
}

/// Generate a random passphrase from the EFF large word list.
#[uniffi::export]
pub fn generate_passphrase(options: PassphraseOptions) -> Result<Generated, TuckError> {
    let o = tuck_gen::PassphraseOptions {
        words: options.words as usize,
        separator: options.separator,
        capitalize: options.capitalize,
        include_number: options.include_number,
    };
    let g = tuck_gen::generate_passphrase(&o).map_err(gen_err)?;
    Ok(Generated {
        text: g.text,
        entropy_bits: g.entropy_bits,
    })
}

/// Estimate the strength of a typed password.
#[uniffi::export]
pub fn estimate_strength(password: String) -> Strength {
    let s = tuck_gen::estimate_strength(&password);
    Strength {
        score: s.score,
        guesses_log10: s.guesses_log10,
        crack_time: s.crack_time,
    }
}

/// Rate generator entropy into five levels.
#[uniffi::export]
pub fn rate_entropy(bits: f64) -> EntropyRating {
    let r = tuck_gen::rate_entropy(bits);
    EntropyRating {
        level: r.level,
        label: r.label.into(),
    }
}

// ---------------------------------------------------------------------------------------------
// TuckVault
// ---------------------------------------------------------------------------------------------

enum State {
    Locked(LockedVault),
    Unlocked(Box<UnlockedVault>),
    /// Only visible inside a transition; never observable after a call returns.
    Transitioning,
}

/// A vault handle, safe to share between threads. Every call serialises on one mutex.
#[derive(uniffi::Object)]
pub struct TuckVault {
    state: Mutex<State>,
}

impl TuckVault {
    fn guard(&self) -> Result<MutexGuard<'_, State>, TuckError> {
        self.state
            .lock()
            .map_err(|_| internal("vault state unavailable"))
    }

    fn with_unlocked<T>(
        &self,
        f: impl FnOnce(&mut UnlockedVault) -> Result<T, tuck_vault::Error>,
    ) -> Result<T, TuckError> {
        match &mut *self.guard()? {
            State::Unlocked(v) => f(v.as_mut()).map_err(Into::into),
            _ => Err(TuckError::Locked),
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

fn validate_totp(totp: &Option<String>) -> Result<(), TuckError> {
    match totp.as_deref().filter(|t| !t.trim().is_empty()) {
        Some(t) => tuck_otp::parse(t)
            .map(|_| ())
            .map_err(|e| TuckError::InvalidInput {
                message: e.to_string(),
            }),
        None => Ok(()),
    }
}

#[uniffi::export]
impl TuckVault {
    /// Create a new vault at `path`. The returned vault is unlocked.
    #[uniffi::constructor]
    pub fn create(
        path: String,
        password: String,
        kdf_class: KdfClass,
    ) -> Result<Arc<Self>, TuckError> {
        let v = Vault::create(Path::new(&path), &password, kdf_class.into())?;
        Ok(Arc::new(Self {
            state: Mutex::new(State::Unlocked(Box::new(v))),
        }))
    }

    /// Open an existing vault. The returned vault is locked.
    #[uniffi::constructor]
    pub fn open(path: String) -> Result<Arc<Self>, TuckError> {
        let v = LockedVault::open(Path::new(&path))?;
        Ok(Arc::new(Self {
            state: Mutex::new(State::Locked(v)),
        }))
    }

    /// Unlock with the master password. A no-op error-free call if already unlocked.
    pub fn unlock(&self, password: String) -> Result<(), TuckError> {
        let mut g = self.guard()?;
        if let State::Locked(l) = &*g {
            let u = l.unlock(&password)?;
            *g = State::Unlocked(Box::new(u));
        }
        Ok(())
    }

    /// Lock the vault, zeroizing every key and decrypted item. Locking twice is fine.
    pub fn lock(&self) -> Result<(), TuckError> {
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

    pub fn change_password(&self, old: String, new: String) -> Result<(), TuckError> {
        self.with_unlocked(|v| v.change_password(&old, &new))
    }

    pub fn list(&self) -> Result<Vec<ItemSummary>, TuckError> {
        self.with_unlocked(|v| Ok(v.list().into_iter().map(Into::into).collect()))
    }

    pub fn search(&self, query: String) -> Result<Vec<ItemSummary>, TuckError> {
        self.with_unlocked(|v| Ok(v.search(&query).into_iter().map(Into::into).collect()))
    }

    pub fn matches_for_host(&self, host: String) -> Result<Vec<ItemSummary>, TuckError> {
        self.with_unlocked(|v| {
            Ok(v.matches_for_host(&host)
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    pub fn get(&self, id: String) -> Result<LoginRecord, TuckError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let item = v.get(&raw)?;
            let ItemData::Login(l) = &item.data;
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
            })
        })
    }

    /// Add a login and return its id.
    pub fn add(&self, input: LoginInput) -> Result<String, TuckError> {
        validate_totp(&input.totp)?;
        let login = to_login(input, Login::new("", "", ""));
        self.with_unlocked(|v| v.add(login).map(|id| hex_id(&id)))
    }

    /// Replace the editable fields of a login. Timestamps and trash state are kept.
    pub fn update(&self, id: String, input: LoginInput) -> Result<(), TuckError> {
        let raw = parse_id(&id)?;
        validate_totp(&input.totp)?;
        self.with_unlocked(|v| {
            let base = v
                .get(&raw)?
                .as_login()
                .cloned()
                .ok_or(tuck_vault::Error::Corrupt)?;
            v.update(&raw, to_login(input, base))
        })
    }

    pub fn trash(&self, id: String) -> Result<(), TuckError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| v.trash(&raw))
    }

    pub fn restore(&self, id: String) -> Result<(), TuckError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| v.restore(&raw))
    }

    pub fn delete_forever(&self, id: String) -> Result<(), TuckError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| v.delete_forever(&raw))
    }

    /// Current TOTP code for an item, computed in Rust. `None` if the item has no TOTP secret.
    pub fn totp(&self, id: String, unix_time_secs: u64) -> Result<Option<TotpCode>, TuckError> {
        let raw = parse_id(&id)?;
        self.with_unlocked(|v| {
            let item = v.get(&raw)?;
            let ItemData::Login(l) = &item.data;
            let Some(src) = l.totp.as_deref().filter(|t| !t.trim().is_empty()) else {
                return Ok(None);
            };
            // A stored value that no longer parses means the data is damaged.
            let entry = tuck_otp::parse(src).map_err(|_| tuck_vault::Error::Corrupt)?;
            let c = tuck_otp::totp(&entry.params, unix_time_secs);
            Ok(Some(TotpCode {
                code: c.code,
                seconds_remaining: c.seconds_remaining,
                period: c.period,
            }))
        })
    }
}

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

    fn new_vault() -> (tempfile::TempDir, String, Arc<TuckVault>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.tuckdb").to_string_lossy().into_owned();
        // Class floors still apply to real vaults, so use the cheapest class.
        let v =
            TuckVault::create(path.clone(), "correct horse".into(), KdfClass::Constrained).unwrap();
        (dir, path, v)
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
        assert!(matches!(v.list(), Err(TuckError::Locked)));
        assert!(matches!(v.get(id.clone()), Err(TuckError::Locked)));
        assert!(matches!(v.add(input("x")), Err(TuckError::Locked)));
        assert!(matches!(v.totp(id.clone(), 0), Err(TuckError::Locked)));

        assert!(matches!(
            v.unlock("nope".into()),
            Err(TuckError::WrongPassword)
        ));
        assert!(!v.is_unlocked());
        v.unlock("correct horse".into()).unwrap();
        assert_eq!(v.get(id).unwrap().title, "Example");

        // A freshly opened handle starts locked.
        let again = TuckVault::open(path).unwrap();
        assert!(!again.is_unlocked());
        again.unlock("correct horse".into()).unwrap();
        assert_eq!(again.list().unwrap().len(), 1);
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
        v.delete_forever(id.clone()).unwrap();
        assert!(matches!(v.get(id), Err(TuckError::NotFound)));
        assert!(matches!(
            v.get("zz".into()),
            Err(TuckError::InvalidInput { .. })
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
        assert!(matches!(v.add(bad), Err(TuckError::InvalidInput { .. })));
    }

    #[test]
    fn change_password_and_helpers() {
        let (_d, _p, v) = new_vault();
        v.change_password("correct horse".into(), "battery staple".into())
            .unwrap();
        v.lock().unwrap();
        assert!(v.unlock("correct horse".into()).is_err());
        v.unlock("battery staple".into()).unwrap();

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
            Err(TuckError::InvalidInput { .. })
        ));
        assert!(
            parse_otp("otpauth://totp/Acme:bob?secret=GEZDGNBVGY3TQOJQ&issuer=Acme".into()).is_ok()
        );
        assert_eq!(rate_entropy(10.0).level, 1);
    }
}

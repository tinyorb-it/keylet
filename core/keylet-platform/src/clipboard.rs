//! Clipboard copy that stays out of clipboard history, with auto-clear (ADR 0007 §6).
//!
//! - Windows: `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`
//!   and `CanUploadToCloudClipboard = 0` (arboard's `exclude_from_*`).
//! - Linux: `x-kde-passwordManagerHint: secret`.
//! - Auto-clear compares SHA-256 hashes, so no copy of the value is kept.

use crate::{Error, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// SHA-256 of a clipboard value.
pub fn hash(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

/// What the clipboard code needs from the OS. Faked in tests.
pub trait Backend {
    /// Put `value` on the clipboard, excluded from history and cloud sync where the OS allows.
    fn set_secret(&mut self, value: &str) -> Result<()>;
    /// The current text, if any.
    fn get_text(&mut self) -> Option<Zeroizing<String>>;
    fn clear(&mut self) -> Result<()>;
}

/// The real clipboard (arboard).
pub struct SystemClipboard(arboard::Clipboard);

impl SystemClipboard {
    pub fn new() -> Result<Self> {
        arboard::Clipboard::new().map(Self).map_err(plat)
    }
}

fn plat(e: arboard::Error) -> Error {
    Error::Platform(format!("clipboard: {e}"))
}

impl Backend for SystemClipboard {
    fn set_secret(&mut self, value: &str) -> Result<()> {
        let set = self.0.set();
        #[cfg(windows)]
        let set = {
            use arboard::SetExtWindows;
            set.exclude_from_monitoring()
                .exclude_from_cloud()
                .exclude_from_history()
        };
        #[cfg(target_os = "linux")]
        let set = {
            use arboard::SetExtLinux;
            set.exclude_from_history()
        };
        #[cfg(target_os = "macos")]
        let set = {
            use arboard::SetExtApple;
            set.exclude_from_history()
        };
        set.text(value.to_owned()).map_err(plat)
    }

    fn get_text(&mut self) -> Option<Zeroizing<String>> {
        self.0.get_text().ok().map(Zeroizing::new)
    }

    fn clear(&mut self) -> Result<()> {
        self.0.clear().map_err(plat)
    }
}

/// Copies secrets and clears them later if, and only if, they are still there.
pub struct SecretClipboard<B: Backend = SystemClipboard> {
    backend: B,
    last: Option<[u8; 32]>,
}

impl SecretClipboard<SystemClipboard> {
    pub fn system() -> Result<Self> {
        Ok(Self::new(SystemClipboard::new()?))
    }
}

impl<B: Backend> SecretClipboard<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            last: None,
        }
    }

    /// Copy `value` and remember only its hash.
    pub fn copy(&mut self, value: &str) -> Result<()> {
        self.backend.set_secret(value)?;
        self.last = Some(hash(value));
        Ok(())
    }

    /// Clear the clipboard if it still holds the value we copied. Returns whether it cleared.
    /// Call this after the auto-clear delay (default 90 s).
    pub fn clear_if_unchanged(&mut self) -> Result<bool> {
        let Some(last) = self.last else {
            return Ok(false);
        };
        let still_ours = self.backend.get_text().is_some_and(|t| hash(&t) == last);
        self.last = None;
        if still_ours {
            self.backend.clear()?;
        }
        Ok(still_ours)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        text: Option<String>,
        cleared: u32,
    }
    impl Backend for Fake {
        fn set_secret(&mut self, v: &str) -> Result<()> {
            self.text = Some(v.to_owned());
            Ok(())
        }
        fn get_text(&mut self) -> Option<Zeroizing<String>> {
            self.text.clone().map(Zeroizing::new)
        }
        fn clear(&mut self) -> Result<()> {
            self.text = None;
            self.cleared += 1;
            Ok(())
        }
    }

    #[test]
    fn hash_is_sha256() {
        // SHA-256("abc")
        assert_eq!(
            hash("abc")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn clears_only_our_value() {
        let mut c = SecretClipboard::new(Fake::default());
        c.copy("hunter2").unwrap();
        assert!(c.clear_if_unchanged().unwrap());
        assert_eq!(c.backend.cleared, 1);
        assert!(c.backend.text.is_none());
    }

    #[test]
    fn leaves_a_value_the_user_copied_since() {
        let mut c = SecretClipboard::new(Fake::default());
        c.copy("hunter2").unwrap();
        c.backend.text = Some("something else".into());
        assert!(!c.clear_if_unchanged().unwrap());
        assert_eq!(c.backend.cleared, 0);
        assert_eq!(c.backend.text.as_deref(), Some("something else"));
        // Nothing pending any more.
        assert!(!c.clear_if_unchanged().unwrap());
    }
}

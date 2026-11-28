//! Which quick-unlock methods exist on this OS and the `keylet-platform` backend for each. Thin on
//! purpose: all the crypto and OS calls live in `keylet-platform` (ADR 0007 section 5).

use crate::dto::{QuickMethodId, QuickMethodInfo};
#[cfg(any(windows, target_os = "linux"))]
use keylet_platform::quick::QuickUnlock;
use std::path::Path;

/// The methods this OS can offer in Settings.
pub fn offered() -> Vec<QuickMethodId> {
    #[cfg(windows)]
    {
        vec![QuickMethodId::Hello, QuickMethodId::Session]
    }
    #[cfg(target_os = "linux")]
    {
        let mut v = vec![QuickMethodId::Keyring];
        if keylet_platform::quick::LinuxKeyring::polkit_available() {
            v.push(QuickMethodId::Polkit);
        }
        v
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Vec::new()
    }
}

use keylet_platform::{Error, Result};
use zeroize::Zeroizing;

/// The backend for `method`, or `None` when this OS has none.
#[cfg(windows)]
fn backend(method: QuickMethodId, dir: &Path) -> Option<Box<dyn QuickUnlock>> {
    use keylet_platform::quick::{WinHello, WinSession};
    match method {
        QuickMethodId::Hello => Some(Box::new(WinHello::new(dir.to_path_buf()))),
        QuickMethodId::Session => Some(Box::new(WinSession::new(dir.to_path_buf()))),
        QuickMethodId::Keyring | QuickMethodId::Polkit => None,
    }
}

#[cfg(target_os = "linux")]
fn backend(method: QuickMethodId, _dir: &Path) -> Option<Box<dyn QuickUnlock>> {
    use keylet_platform::quick::LinuxKeyring;
    match method {
        QuickMethodId::Keyring => Some(Box::new(LinuxKeyring::new(false))),
        QuickMethodId::Polkit => Some(Box::new(LinuxKeyring::new(true))),
        QuickMethodId::Hello | QuickMethodId::Session => None,
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn with<T>(
    method: QuickMethodId,
    dir: &Path,
    f: impl FnOnce(&dyn QuickUnlock) -> Result<T>,
) -> Result<T> {
    f(backend(method, dir).ok_or(Error::Unavailable)?.as_ref())
}

#[cfg(any(windows, target_os = "linux"))]
mod real {
    use super::*;
    pub fn available(method: QuickMethodId, dir: &Path) -> bool {
        with(method, dir, |b| Ok(b.available())).unwrap_or(false)
    }

    pub fn enable(method: QuickMethodId, dir: &Path, vault_id: &str, luk: &[u8; 32]) -> Result<()> {
        with(method, dir, |b| b.enable(vault_id, luk))
    }

    pub fn unlock(
        method: QuickMethodId,
        dir: &Path,
        vault_id: &str,
        hwnd: Option<isize>,
    ) -> Result<Zeroizing<[u8; 32]>> {
        with(method, dir, |b| b.unlock(vault_id, hwnd))
    }

    pub fn disable(method: QuickMethodId, dir: &Path, vault_id: &str) -> Result<()> {
        with(method, dir, |b| b.disable(vault_id))
    }
}
#[cfg(any(windows, target_os = "linux"))]
pub use real::*;

#[cfg(not(any(windows, target_os = "linux")))]
mod real {
    use super::*;
    pub fn available(_m: QuickMethodId, _d: &Path) -> bool {
        false
    }
    pub fn enable(_m: QuickMethodId, _d: &Path, _id: &str, _luk: &[u8; 32]) -> Result<()> {
        Err(Error::Unavailable)
    }
    pub fn unlock(
        _m: QuickMethodId,
        _d: &Path,
        _id: &str,
        _h: Option<isize>,
    ) -> Result<Zeroizing<[u8; 32]>> {
        Err(Error::Unavailable)
    }
    pub fn disable(_m: QuickMethodId, _d: &Path, _id: &str) -> Result<()> {
        Err(Error::Unavailable)
    }
}
#[cfg(not(any(windows, target_os = "linux")))]
pub use real::*;

/// Both Linux methods share one keyring item, so turning one on turns the other off.
pub fn excludes(method: QuickMethodId) -> Option<QuickMethodId> {
    match method {
        QuickMethodId::Keyring => Some(QuickMethodId::Polkit),
        QuickMethodId::Polkit => Some(QuickMethodId::Keyring),
        _ => None,
    }
}

pub fn info(method: QuickMethodId, available: bool, enabled: bool) -> QuickMethodInfo {
    let (label, description) = match method {
        QuickMethodId::Hello => (
            "Windows Hello",
            "Unlock with your face, fingerprint or Windows PIN.",
        ),
        QuickMethodId::Session => (
            "Windows sign-in",
            "Unlock without a prompt while you are signed in to Windows. Anyone signed in as you can open Keylet.",
        ),
        QuickMethodId::Keyring => (
            "Login keyring",
            "Unlock with your system login keyring. Anyone signed in as you can open Keylet.",
        ),
        QuickMethodId::Polkit => (
            "System password or fingerprint",
            "Ask for your system password or fingerprint before the keyring unlocks Keylet.",
        ),
    };
    QuickMethodInfo {
        method,
        label,
        description,
        available,
        enabled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_methods_exclude_each_other() {
        assert_eq!(
            excludes(QuickMethodId::Keyring),
            Some(QuickMethodId::Polkit)
        );
        assert_eq!(
            excludes(QuickMethodId::Polkit),
            Some(QuickMethodId::Keyring)
        );
        assert_eq!(excludes(QuickMethodId::Hello), None);
    }

    #[test]
    fn nothing_is_offered_on_a_dev_mac() {
        if cfg!(not(any(windows, target_os = "linux"))) {
            assert!(offered().is_empty());
        }
        let i = info(QuickMethodId::Hello, true, false);
        assert!(i.available && !i.enabled && !i.label.is_empty());
    }
}

//! Where things live (ADR 0007 §1, §4).

use std::path::{Path, PathBuf};

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn home() -> Option<PathBuf> {
    env_path("HOME").or_else(|| env_path("USERPROFILE"))
}

/// Vault folder: `%APPDATA%\Keylet\vault` on Windows, `$XDG_DATA_HOME/keylet/vault` on Linux
/// (in a Flatpak `XDG_DATA_HOME` is the sandbox data dir). Elsewhere `~/.keylet/vault`.
pub fn vault_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        env_path("APPDATA").map(|p| windows_vault_dir(&p))
    } else {
        unix_vault_dir(env_path("XDG_DATA_HOME").as_deref(), home().as_deref())
    }
}

fn windows_vault_dir(appdata: &Path) -> PathBuf {
    appdata.join("Keylet").join("vault")
}

fn unix_vault_dir(xdg_data_home: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    if cfg!(target_os = "linux") {
        let base = match xdg_data_home {
            Some(x) if x.is_absolute() => x.to_path_buf(),
            _ => home?.join(".local").join("share"),
        };
        Some(base.join("keylet").join("vault"))
    } else {
        Some(home?.join(".keylet").join("vault"))
    }
}

/// Folder that holds the canonical `app.keylet.nm.json`: `%LOCALAPPDATA%\Keylet` on Windows
/// (the registry keys point at it). On Linux the manifests are copied into each browser's own
/// folder (see [`crate::nmhost`]), and this is `$XDG_DATA_HOME/keylet`.
pub fn nm_manifest_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        env_path("LOCALAPPDATA").map(|p| p.join("Keylet"))
    } else {
        let base = match env_path("XDG_DATA_HOME") {
            Some(x) if x.is_absolute() => x,
            _ => home()?.join(".local").join("share"),
        };
        Some(base.join("keylet"))
    }
}

/// The extension channel's local socket: `$XDG_RUNTIME_DIR/keylet/kx.sock` on Linux (falls back
/// to `~/.local/state/keylet/kx.sock`), `\\.\pipe\keylet-kx-<user SID>` on Windows.
pub fn runtime_socket() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        crate::paths::win::current_user_sid().map(|sid| PathBuf::from(pipe_name(&sid)))
    }
    #[cfg(not(windows))]
    {
        unix_socket(env_path("XDG_RUNTIME_DIR").as_deref(), home().as_deref())
    }
}

#[cfg_attr(windows, allow(dead_code))]
fn unix_socket(xdg_runtime_dir: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    match xdg_runtime_dir {
        Some(x) if x.is_absolute() => Some(x.join("keylet").join("kx.sock")),
        _ => Some(
            home?
                .join(".local")
                .join("state")
                .join("keylet")
                .join("kx.sock"),
        ),
    }
}

/// Windows pipe name for a user SID string.
pub fn pipe_name(sid: &str) -> String {
    format!(r"\\.\pipe\keylet-kx-{sid}")
}

#[cfg(windows)]
pub(crate) mod win {
    #![allow(unsafe_code)]

    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// The current user's SID as a string such as `S-1-5-21-...`.
    pub fn current_user_sid() -> Option<String> {
        // SAFETY: plain Win32 calls with correctly sized, owned buffers. The token handle is
        // closed on every path, and the string from ConvertSidToStringSidW is freed with LocalFree.
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
            let mut len = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
            let mut buf = vec![0u8; len as usize];
            let got = GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                len,
                &mut len,
            );
            let _ = CloseHandle(token);
            got.ok()?;
            let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
            let mut pwstr = windows::core::PWSTR::null();
            ConvertSidToStringSidW(user.User.Sid, &mut pwstr).ok()?;
            let sid = pwstr.to_string().ok();
            let _ = LocalFree(Some(HLOCAL(pwstr.0.cast())));
            sid
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_layout() {
        assert_eq!(
            windows_vault_dir(Path::new(r"C:\Users\a\AppData\Roaming")),
            Path::new(r"C:\Users\a\AppData\Roaming")
                .join("Keylet")
                .join("vault")
        );
        assert_eq!(pipe_name("S-1-5-21-1"), r"\\.\pipe\keylet-kx-S-1-5-21-1");
    }

    // Unix paths: `/run/user/1000` is not absolute on Windows (no drive), so this is Unix-only.
    #[cfg(unix)]
    #[test]
    fn unix_socket_prefers_runtime_dir() {
        assert_eq!(
            unix_socket(
                Some(Path::new("/run/user/1000")),
                Some(Path::new("/home/a"))
            ),
            Some(PathBuf::from("/run/user/1000/keylet/kx.sock"))
        );
        assert_eq!(
            unix_socket(None, Some(Path::new("/home/a"))),
            Some(PathBuf::from("/home/a/.local/state/keylet/kx.sock"))
        );
        // A relative XDG_RUNTIME_DIR is ignored.
        assert_eq!(
            unix_socket(Some(Path::new("rel")), Some(Path::new("/home/a"))),
            Some(PathBuf::from("/home/a/.local/state/keylet/kx.sock"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_vault_dir() {
        assert_eq!(
            unix_vault_dir(Some(Path::new("/x")), Some(Path::new("/home/a"))),
            Some(PathBuf::from("/x/keylet/vault"))
        );
        assert_eq!(
            unix_vault_dir(None, Some(Path::new("/home/a"))),
            Some(PathBuf::from("/home/a/.local/share/keylet/vault"))
        );
    }
}

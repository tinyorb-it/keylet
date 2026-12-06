//! Where the app listens and where `keylet-nm` connects (ADR 0007 section 4).
//!
//! - Unix: `$XDG_RUNTIME_DIR/keylet/kx.sock`, or `~/.local/state/keylet/kx.sock` when the runtime
//!   directory is unset.
//! - Windows: the named pipe `keylet-kx-<user SID>` (shown as `\\.\pipe\keylet-kx-<SID>`).
//!
//! Both sides call [`default_name`], so they can never disagree.

use interprocess::local_socket::{GenericFilePath, GenericNamespaced, Name, ToFsName, ToNsName};
use std::io;
use std::path::PathBuf;

/// A local socket address, before it is turned into an `interprocess` name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketName {
    /// A socket file (Unix).
    File(PathBuf),
    /// A named pipe, without the `\\.\pipe\` prefix (Windows).
    Pipe(String),
}

impl SocketName {
    /// The `interprocess` name for this address.
    pub fn to_name(&self) -> io::Result<Name<'static>> {
        match self {
            Self::File(p) => p.clone().to_fs_name::<GenericFilePath>(),
            Self::Pipe(n) => n.clone().to_ns_name::<GenericNamespaced>(),
        }
    }

    /// The socket file, if this is one.
    pub fn path(&self) -> Option<&std::path::Path> {
        match self {
            Self::File(p) => Some(p),
            Self::Pipe(_) => None,
        }
    }
}

/// DEBUG builds only (end-to-end tests): `NAME` is `[a-z0-9-]{1,12}`. Release builds ignore it.
pub fn namespace_ok(ns: &str) -> bool {
    cfg!(debug_assertions)
        && (1..=12).contains(&ns.len())
        && ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The address the app listens on and the native-messaging host connects to.
///
/// `namespace` is for tests: in a debug build, `Some("abc")` selects `abc-kx.sock` (Unix) or
/// `keylet-kx-abc-<SID>` (Windows). A release build ignores it.
pub fn default_name(namespace: Option<&str>) -> io::Result<SocketName> {
    let ns = namespace.filter(|n| namespace_ok(n));
    default_name_impl(ns)
}

/// Where the app listens for `keylet-agent` (ADR 0009): `ag.sock` next to `kx.sock`, or the
/// named pipe `keylet-ag-<SID>`. On macOS it is the Mac app's container, where its Swift server
/// listens (`~/Library/Containers/app.keylet.Keylet/Data/Library/Application Support/ag.sock`).
pub fn agent_name(namespace: Option<&str>) -> io::Result<SocketName> {
    let ns = namespace.filter(|n| namespace_ok(n));
    agent_name_impl(ns)
}

#[cfg(target_os = "macos")]
fn agent_name_impl(ns: Option<&str>) -> io::Result<SocketName> {
    let file = ns.map_or_else(|| "ag.sock".to_owned(), |n| format!("{n}-ag.sock"));
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no HOME"))?;
    // A sandboxed helper may already have the container as its home.
    let container = std::path::Path::new("Library/Containers/app.keylet.Keylet/Data");
    let data = if home.ends_with(container) {
        home
    } else {
        home.join(container)
    };
    Ok(SocketName::File(
        data.join("Library").join("Application Support").join(file),
    ))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn agent_name_impl(ns: Option<&str>) -> io::Result<SocketName> {
    let file = ns.map_or_else(|| "ag.sock".to_owned(), |n| format!("{n}-ag.sock"));
    Ok(SocketName::File(runtime_dir()?.join(file)))
}

#[cfg(windows)]
fn agent_name_impl(ns: Option<&str>) -> io::Result<SocketName> {
    let sid = sid::current_user_sid()?;
    Ok(SocketName::Pipe(match ns {
        Some(n) => format!("keylet-ag-{n}-{sid}"),
        None => format!("keylet-ag-{sid}"),
    }))
}

#[cfg(unix)]
fn default_name_impl(ns: Option<&str>) -> io::Result<SocketName> {
    let file = ns.map_or_else(|| "kx.sock".to_owned(), |n| format!("{n}-kx.sock"));
    Ok(SocketName::File(runtime_dir()?.join(file)))
}

/// `$XDG_RUNTIME_DIR/keylet`, else `~/.local/state/keylet`.
#[cfg(unix)]
fn runtime_dir() -> io::Result<PathBuf> {
    use std::ffi::OsString;
    let abs = |v: Option<OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    let dir = match abs(std::env::var_os("XDG_RUNTIME_DIR")).filter(|p| !p.as_os_str().is_empty()) {
        Some(run) => run.join("keylet"),
        None => {
            let home = abs(std::env::var_os("HOME")).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no runtime directory and no HOME")
            })?;
            home.join(".local").join("state").join("keylet")
        }
    };
    Ok(dir)
}

#[cfg(windows)]
fn default_name_impl(ns: Option<&str>) -> io::Result<SocketName> {
    let sid = sid::current_user_sid()?;
    Ok(SocketName::Pipe(match ns {
        Some(n) => format!("keylet-kx-{n}-{sid}"),
        None => format!("keylet-kx-{sid}"),
    }))
}

/// The current user's SID as a string (`S-1-5-21-...`).
#[cfg(windows)]
pub use sid::current_user_sid;

#[cfg(windows)]
#[allow(unsafe_code)]
mod sid {
    use std::io;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful OpenProcessToken and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    pub fn current_user_sid() -> io::Result<String> {
        let mut raw: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess is a pseudo-handle; `raw` is a valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(raw);
        let mut len = 0u32;
        // SAFETY: a null buffer with length 0 asks for the required size; failure is expected.
        unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        // u64 elements keep the buffer 8-byte aligned for TOKEN_USER.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` is at least `len` bytes, as the first call reported.
        let ok = unsafe {
            GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the buffer now holds a TOKEN_USER whose SID points inside the same buffer.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let mut wide: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is valid for this call; `wide` receives a LocalAlloc'd string.
        if unsafe { ConvertSidToStringSidW(sid, &mut wide) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `wide` is a NUL-terminated UTF-16 string we own until LocalFree.
        let s = unsafe {
            let mut n = 0usize;
            while *wide.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide, n));
            LocalFree(wide.cast());
            s
        };
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_rules() {
        assert!(namespace_ok("abc-1"));
        assert!(!namespace_ok(""));
        assert!(!namespace_ok("ABC"));
        assert!(!namespace_ok("a/b"));
        assert!(!namespace_ok("abcdefghijklm"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_name_uses_runtime_dir_then_home() {
        // Process-wide env: this is the only test that touches it.
        // SAFETY: no other thread in this test binary reads or writes these variables.
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var("XDG_RUNTIME_DIR", "/run/user/1000");
            std::env::set_var("HOME", "/home/u");
        }
        assert_eq!(
            default_name(None).unwrap(),
            SocketName::File("/run/user/1000/keylet/kx.sock".into())
        );
        assert_eq!(
            default_name(Some("t1")).unwrap(),
            SocketName::File("/run/user/1000/keylet/t1-kx.sock".into())
        );
        #[allow(unsafe_code)]
        unsafe {
            std::env::remove_var("XDG_RUNTIME_DIR");
        }
        assert_eq!(
            default_name(None).unwrap(),
            SocketName::File("/home/u/.local/state/keylet/kx.sock".into())
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            agent_name(None).unwrap(),
            SocketName::File(
                "/home/u/Library/Containers/app.keylet.Keylet/Data/Library/Application Support/ag.sock".into()
            )
        );
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            agent_name(Some("t1")).unwrap(),
            SocketName::File("/home/u/.local/state/keylet/t1-ag.sock".into())
        );
    }
}

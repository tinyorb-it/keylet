//! Native-messaging manifests for the browsers (ADR 0007 §4).
//!
//! Linux writes one `app.keylet.nm.json` per browser whose config folder exists. Windows writes
//! the manifest to `%LOCALAPPDATA%\Keylet` and points an `HKCU` key of each browser at it.

use crate::{Error, Result};
use std::path::{Path, PathBuf};

/// The native-messaging host name.
pub const HOST_NAME: &str = "app.keylet.nm";

/// What happened for one browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserReport {
    pub browser: &'static str,
    /// The browser is present, and its manifest is now written (or removed, for `uninstall`).
    pub done: bool,
    /// Where the manifest (Linux) or registry key (Windows) is.
    pub location: String,
    /// Why nothing was done, if that is so.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub browsers: Vec<BrowserReport>,
}

impl Report {
    /// True when at least one browser is set up.
    pub fn any_done(&self) -> bool {
        self.browsers.iter().any(|b| b.done)
    }
}

/// The manifest JSON. `ext_id` is the 32-character extension id.
pub fn manifest_json(host_path: &Path, ext_id: &str) -> Result<String> {
    if ext_id.len() != 32 || !ext_id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(Error::Platform("invalid extension id".into()));
    }
    let v = serde_json::json!({
        "name": HOST_NAME,
        "description": "Keylet browser connection",
        "path": host_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{ext_id}/")],
    });
    Ok(serde_json::to_string_pretty(&v).expect("json") + "\n")
}

/// `(browser, config folder relative to ~/.config)` for the Linux browsers.
#[cfg_attr(windows, allow(dead_code))]
const LINUX_BROWSERS: [(&str, &str); 5] = [
    ("Google Chrome", "google-chrome"),
    ("Chromium", "chromium"),
    ("Microsoft Edge", "microsoft-edge"),
    ("Brave", "BraveSoftware/Brave-Browser"),
    ("Vivaldi", "vivaldi"),
];

#[cfg_attr(windows, allow(dead_code))]
fn linux_manifest_path(config_home: &Path, rel: &str) -> PathBuf {
    config_home
        .join(rel)
        .join("NativeMessagingHosts")
        .join(format!("{HOST_NAME}.json"))
}

#[cfg_attr(windows, allow(dead_code))]
fn install_in(config_home: &Path, json: &str) -> Report {
    let mut browsers = Vec::new();
    for (name, rel) in LINUX_BROWSERS {
        if !config_home.join(rel).is_dir() {
            continue;
        }
        let path = linux_manifest_path(config_home, rel);
        let r = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&path, json));
        browsers.push(BrowserReport {
            browser: name,
            done: r.is_ok(),
            location: path.display().to_string(),
            error: r.err().map(|e| e.to_string()),
        });
    }
    Report { browsers }
}

#[cfg_attr(windows, allow(dead_code))]
fn uninstall_in(config_home: &Path) -> Report {
    let mut browsers = Vec::new();
    for (name, rel) in LINUX_BROWSERS {
        let path = linux_manifest_path(config_home, rel);
        if !path.exists() {
            continue;
        }
        let r = std::fs::remove_file(&path);
        browsers.push(BrowserReport {
            browser: name,
            done: r.is_ok(),
            location: path.display().to_string(),
            error: r.err().map(|e| e.to_string()),
        });
    }
    Report { browsers }
}

#[cfg_attr(windows, allow(dead_code))]
fn config_home() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    xdg.or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
}

/// Write the manifest for every installed browser. `host_path` is the absolute path of
/// `keylet-nm(.exe)`.
#[cfg(not(windows))]
pub fn install(host_path: &Path, ext_id: &str) -> Result<Report> {
    let json = manifest_json(host_path, ext_id)?;
    let home = config_home().ok_or(Error::Unavailable)?;
    Ok(install_in(&home, &json))
}

/// Remove the manifests that [`install`] wrote.
#[cfg(not(windows))]
pub fn uninstall() -> Result<Report> {
    let home = config_home().ok_or(Error::Unavailable)?;
    Ok(uninstall_in(&home))
}

/// The registry key (under `HKCU`) for each Windows browser.
#[cfg_attr(not(windows), allow(dead_code))]
const WINDOWS_KEYS: [(&str, &str); 4] = [
    (
        "Google Chrome",
        r"Software\Google\Chrome\NativeMessagingHosts",
    ),
    (
        "Microsoft Edge",
        r"Software\Microsoft\Edge\NativeMessagingHosts",
    ),
    ("Chromium", r"Software\Chromium\NativeMessagingHosts"),
    (
        "Brave",
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    ),
];

/// Write the manifest to `%LOCALAPPDATA%\Keylet` and register it for each browser.
#[cfg(windows)]
pub fn install(host_path: &Path, ext_id: &str) -> Result<Report> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let json = manifest_json(host_path, ext_id)?;
    let dir = crate::paths::nm_manifest_dir().ok_or(Error::Unavailable)?;
    std::fs::create_dir_all(&dir)?;
    let manifest = dir.join(format!("{HOST_NAME}.json"));
    std::fs::write(&manifest, json)?;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut browsers = Vec::new();
    for (name, key) in WINDOWS_KEYS {
        let full = format!(r"{key}\{HOST_NAME}");
        let r = hkcu
            .create_subkey(&full)
            .and_then(|(k, _)| k.set_value("", &manifest.to_string_lossy().as_ref()));
        browsers.push(BrowserReport {
            browser: name,
            done: r.is_ok(),
            location: format!(r"HKCU\{full}"),
            error: r.err().map(|e| e.to_string()),
        });
    }
    Ok(Report { browsers })
}

/// Remove the registry keys and the manifest.
#[cfg(windows)]
pub fn uninstall() -> Result<Report> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut browsers = Vec::new();
    for (name, key) in WINDOWS_KEYS {
        let full = format!(r"{key}\{HOST_NAME}");
        let r = hkcu.delete_subkey(&full);
        let missing = r
            .as_ref()
            .err()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound);
        browsers.push(BrowserReport {
            browser: name,
            done: r.is_ok(),
            location: format!(r"HKCU\{full}"),
            error: if missing {
                None
            } else {
                r.err().map(|e| e.to_string())
            },
        });
    }
    if let Some(dir) = crate::paths::nm_manifest_dir() {
        let _ = std::fs::remove_file(dir.join(format!("{HOST_NAME}.json")));
    }
    Ok(Report { browsers })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "abcdefghijklmnopabcdefghijklmnop";

    #[test]
    fn manifest_content() {
        let j = manifest_json(Path::new("/opt/keylet/keylet-nm"), ID).unwrap();
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["name"], "app.keylet.nm");
        assert_eq!(v["type"], "stdio");
        assert_eq!(v["path"], "/opt/keylet/keylet-nm");
        assert_eq!(
            v["allowed_origins"],
            serde_json::json!([format!("chrome-extension://{ID}/")])
        );
    }

    #[test]
    fn rejects_a_bad_extension_id() {
        assert!(manifest_json(Path::new("/x"), "short").is_err());
        assert!(manifest_json(Path::new("/x"), &"z".repeat(32)).is_err());
    }

    #[test]
    fn install_writes_only_for_existing_browsers_and_uninstall_removes() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("google-chrome")).unwrap();
        std::fs::create_dir_all(d.path().join("BraveSoftware/Brave-Browser")).unwrap();
        let json = manifest_json(Path::new("/x/keylet-nm"), ID).unwrap();
        let r = install_in(d.path(), &json);
        assert_eq!(r.browsers.len(), 2);
        assert!(r.browsers.iter().all(|b| b.done));
        let f = d
            .path()
            .join("google-chrome/NativeMessagingHosts/app.keylet.nm.json");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), json);
        assert!(!d.path().join("chromium").exists());

        let r = uninstall_in(d.path());
        assert_eq!(r.browsers.len(), 2);
        assert!(!f.exists());
    }
}

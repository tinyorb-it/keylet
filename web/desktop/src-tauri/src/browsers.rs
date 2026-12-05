//! The browsers Keylet can connect to (round 8, #8): which are on this computer, whether the native
//! messaging helper is registered for each, and whether an extension from it is paired. Settings >
//! Browser shows one row per detected browser from this.
//!
//! Registering the helper needs no admin rights: on Windows it is an `HKCU` key per browser plus one
//! manifest file; on Linux a manifest file in the browser's own config folder (ADR 0007 section 4).

use crate::dto::{ExtDevice, NmBrowser};
use crate::error::{ApiError, ApiResult};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// The native-messaging host name (the same string the extension asks for).
const HOST_NAME: &str = "app.keylet.nm";

struct Def {
    id: &'static str,
    name: &'static str,
    /// Where `chrome://extensions` is for this browser.
    extensions_url: &'static str,
    /// `HKCU` key that lists this browser's native messaging hosts (Windows).
    #[cfg_attr(not(windows), allow(dead_code))]
    reg_key: &'static str,
    /// `App Paths` file name (Windows), when the browser registers one.
    #[cfg_attr(not(windows), allow(dead_code))]
    app_path: Option<&'static str>,
    /// Install locations under these environment folders (Windows).
    #[cfg_attr(not(windows), allow(dead_code))]
    exe_in: &'static [(&'static str, &'static str)],
    /// Config folder under `~/.config` (Linux).
    #[cfg_attr(windows, allow(dead_code))]
    linux_config: &'static str,
    /// Commands that start the browser (Linux).
    #[cfg_attr(windows, allow(dead_code))]
    linux_bins: &'static [&'static str],
}

const DEFS: [Def; 5] = [
    Def {
        id: "chrome",
        name: "Google Chrome",
        extensions_url: "chrome://extensions",
        reg_key: r"Software\Google\Chrome\NativeMessagingHosts",
        app_path: Some("chrome.exe"),
        exe_in: &[
            ("ProgramFiles", r"Google\Chrome\Application\chrome.exe"),
            ("ProgramFiles(x86)", r"Google\Chrome\Application\chrome.exe"),
            ("LOCALAPPDATA", r"Google\Chrome\Application\chrome.exe"),
        ],
        linux_config: "google-chrome",
        linux_bins: &["google-chrome", "google-chrome-stable"],
    },
    Def {
        id: "edge",
        name: "Microsoft Edge",
        extensions_url: "edge://extensions",
        reg_key: r"Software\Microsoft\Edge\NativeMessagingHosts",
        app_path: Some("msedge.exe"),
        exe_in: &[
            (
                "ProgramFiles(x86)",
                r"Microsoft\Edge\Application\msedge.exe",
            ),
            ("ProgramFiles", r"Microsoft\Edge\Application\msedge.exe"),
        ],
        linux_config: "microsoft-edge",
        linux_bins: &["microsoft-edge", "microsoft-edge-stable"],
    },
    Def {
        id: "brave",
        name: "Brave",
        extensions_url: "brave://extensions",
        reg_key: r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
        app_path: Some("brave.exe"),
        exe_in: &[
            (
                "ProgramFiles",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
            ),
            (
                "LOCALAPPDATA",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
            ),
        ],
        linux_config: "BraveSoftware/Brave-Browser",
        linux_bins: &["brave-browser", "brave"],
    },
    Def {
        id: "chromium",
        name: "Chromium",
        extensions_url: "chrome://extensions",
        reg_key: r"Software\Chromium\NativeMessagingHosts",
        app_path: None,
        exe_in: &[
            ("LOCALAPPDATA", r"Chromium\Application\chrome.exe"),
            ("ProgramFiles", r"Chromium\Application\chrome.exe"),
        ],
        linux_config: "chromium",
        linux_bins: &["chromium", "chromium-browser"],
    },
    Def {
        id: "vivaldi",
        name: "Vivaldi",
        extensions_url: "vivaldi://extensions",
        // UNVERIFIED: Vivaldi reads its own key on Windows (not tested; no Vivaldi on the test PC).
        reg_key: r"Software\Vivaldi\NativeMessagingHosts",
        app_path: Some("vivaldi.exe"),
        exe_in: &[
            ("LOCALAPPDATA", r"Vivaldi\Application\vivaldi.exe"),
            ("ProgramFiles", r"Vivaldi\Application\vivaldi.exe"),
        ],
        linux_config: "vivaldi",
        linux_bins: &["vivaldi", "vivaldi-stable"],
    },
];

/// One browser, as Settings shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserRow {
    pub id: &'static str,
    pub name: &'static str,
    /// The browser is installed on this computer.
    pub detected: bool,
    /// Keylet's helper is registered for it, so the extension can reach this app.
    pub helper_installed: bool,
    /// An extension from this browser is paired.
    pub connected: bool,
    /// Why something is missing, in words for the person.
    pub detail: Option<String>,
}

fn def(id: &str) -> ApiResult<&'static Def> {
    DEFS.iter()
        .find(|d| d.id == id)
        .ok_or_else(|| ApiError::bad_request("That browser isn't supported."))
}

/// The helper `keylet-nm(.exe)`, which sits next to this app.
pub fn host_path() -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "keylet-nm.exe"
    } else {
        "keylet-nm"
    };
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(name)))
        .filter(|h| h.is_file())
}

/// Which browser a paired extension came from, by the name it gave when pairing. The extension says
/// "Chrome", "Microsoft Edge", "Brave" or "Vivaldi", and plain "Browser" for Chromium builds that
/// do not identify themselves.
pub fn device_browser(name: &str) -> Option<&'static str> {
    let n = name.to_lowercase();
    if n.contains("edge") {
        Some("edge")
    } else if n.contains("brave") {
        Some("brave")
    } else if n.contains("vivaldi") {
        Some("vivaldi")
    } else if n.contains("chromium") || n.trim() == "browser" {
        Some("chromium")
    } else if n.contains("chrome") {
        Some("chrome")
    } else {
        None
    }
}

/// The manifest file content for `host`, as `keylet-platform` writes it.
fn manifest(host: &Path, ext_id: &str) -> ApiResult<String> {
    keylet_platform::nmhost::manifest_json(host, ext_id).map_err(Into::into)
}

/// True when `file` is a manifest that points at `host` and allows this extension.
fn manifest_ok(file: &Path, host: &Path, ext_id: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(file) else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let path_ok = v["path"]
        .as_str()
        .is_some_and(|p| Path::new(p) == host || p.eq_ignore_ascii_case(&host.to_string_lossy()));
    let origin = format!("chrome-extension://{ext_id}/");
    let origin_ok = v["allowed_origins"]
        .as_array()
        .is_some_and(|a| a.iter().any(|o| o.as_str() == Some(origin.as_str())));
    path_ok && origin_ok && host.is_file()
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
mod sys {
    use super::*;
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    /// The browser's program, from `App Paths` or its usual install folders.
    pub fn exe(d: &Def) -> Option<PathBuf> {
        if let Some(app) = d.app_path {
            let sub = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{app}");
            for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
                if let Ok(k) = RegKey::predef(root).open_subkey(&sub)
                    && let Ok(p) = k.get_value::<String, _>("")
                {
                    let p = PathBuf::from(p.trim_matches('"'));
                    if p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
        d.exe_in.iter().find_map(|(var, rel)| {
            let base = std::env::var_os(var)?;
            let p = PathBuf::from(base).join(rel);
            p.is_file().then_some(p)
        })
    }

    fn manifest_file() -> Option<PathBuf> {
        keylet_platform::paths::nm_manifest_dir().map(|d| d.join(format!("{HOST_NAME}.json")))
    }

    pub fn registered(d: &Def, host: &Path, ext_id: &str) -> bool {
        let key = format!(r"{}\{HOST_NAME}", d.reg_key);
        let Ok(k) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(key) else {
            return false;
        };
        let Ok(v) = k.get_value::<String, _>("") else {
            return false;
        };
        let file = PathBuf::from(v);
        manifest_file().is_some_and(|m| m == file) && manifest_ok(&file, host, ext_id)
    }

    pub fn register(d: &Def, host: &Path, ext_id: &str) -> ApiResult<()> {
        let file = manifest_file().ok_or_else(|| ApiError::unsupported("No per-user folder."))?;
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&file, manifest(host, ext_id)?)?;
        let key = format!(r"{}\{HOST_NAME}", d.reg_key);
        let (k, _) = RegKey::predef(HKEY_CURRENT_USER)
            .create_subkey(key)
            .map_err(|e| ApiError::internal(format!("Couldn't register the helper: {e}")))?;
        k.set_value("", &file.to_string_lossy().as_ref())
            .map_err(|e| ApiError::internal(format!("Couldn't register the helper: {e}")))?;
        Ok(())
    }

    pub fn start(d: &Def, url: &str) -> ApiResult<()> {
        let exe = exe(d).ok_or_else(|| ApiError::unsupported("Couldn't find that browser."))?;
        std::process::Command::new(exe)
            .arg(url)
            .spawn()
            .map(|_| ())
            .map_err(|e| ApiError::internal(format!("Couldn't open the browser: {e}")))
    }
}

// ---------------------------------------------------------------- Linux and others

#[cfg(not(windows))]
mod sys {
    use super::*;

    fn config_home() -> Option<PathBuf> {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }

    fn manifest_file(d: &Def) -> Option<PathBuf> {
        config_home().map(|h| {
            h.join(d.linux_config)
                .join("NativeMessagingHosts")
                .join(format!("{HOST_NAME}.json"))
        })
    }

    /// There is no list of installed programs to ask, so the browser's config folder says it was used.
    pub fn exe(d: &Def) -> Option<PathBuf> {
        config_home()
            .filter(|h| h.join(d.linux_config).is_dir())
            .map(|_| PathBuf::from(d.linux_bins[0]))
    }

    pub fn registered(d: &Def, host: &Path, ext_id: &str) -> bool {
        manifest_file(d).is_some_and(|f| manifest_ok(&f, host, ext_id))
    }

    pub fn register(d: &Def, host: &Path, ext_id: &str) -> ApiResult<()> {
        let file = manifest_file(d).ok_or_else(|| ApiError::unsupported("No config folder."))?;
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&file, manifest(host, ext_id)?)?;
        Ok(())
    }

    pub fn start(d: &Def, url: &str) -> ApiResult<()> {
        for bin in d.linux_bins {
            if std::process::Command::new(bin).arg(url).spawn().is_ok() {
                return Ok(());
            }
        }
        Err(ApiError::unsupported("Couldn't start that browser."))
    }
}

// ---------------------------------------------------------------- the public face

/// Every supported browser with its state. `host` is the helper's path (`None` when it is missing).
pub fn rows(host: Option<&Path>, ext_id: &str, devices: &[ExtDevice]) -> Vec<BrowserRow> {
    DEFS.iter()
        .map(|d| {
            let detected = sys::exe(d).is_some();
            let helper_installed = detected && host.is_some_and(|h| sys::registered(d, h, ext_id));
            let connected = devices
                .iter()
                .any(|dev| device_browser(&dev.name) == Some(d.id));
            let detail = if !detected {
                Some("Not found on this computer.".to_owned())
            } else if host.is_none() {
                Some("The keylet-nm helper was not found next to Keylet.".to_owned())
            } else {
                None
            };
            BrowserRow {
                id: d.id,
                name: d.name,
                detected,
                helper_installed,
                connected,
                detail,
            }
        })
        .collect()
}

/// Registers the helper for one browser.
pub fn install(id: &str, host: Option<&Path>, ext_id: &str) -> ApiResult<()> {
    let d = def(id)?;
    let host = host.ok_or_else(|| {
        ApiError::unsupported(
            "The keylet-nm helper was not found next to Keylet. Reinstall Keylet.",
        )
    })?;
    if sys::exe(d).is_none() {
        return Err(ApiError::unsupported(format!(
            "{} isn't installed.",
            d.name
        )));
    }
    sys::register(d, host, ext_id)
}

/// Registers the helper for every browser that is here (what Keylet does at start).
pub fn install_detected(host: &Path, ext_id: &str) -> Vec<NmBrowser> {
    DEFS.iter()
        .filter(|d| sys::exe(d).is_some())
        .map(|d| {
            let r = sys::register(d, host, ext_id);
            NmBrowser {
                browser: d.name.to_owned(),
                installed: r.is_ok(),
                detail: r.err().map(|e| e.message),
            }
        })
        .collect()
}

/// Where to look for the extension in a browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    /// The store page of the extension.
    Store,
    /// The browser's extensions page (to load the extension by hand while it is not in the store).
    Extensions,
}

/// The store page for the extension (the Chrome Web Store, which Edge, Brave and Vivaldi also use).
pub fn store_url(ext_id: &str) -> String {
    format!("https://chromewebstore.google.com/detail/{ext_id}")
}

/// Opens the store page or the extensions page in that browser. The addresses are fixed here; the
/// page never passes one.
pub fn open(id: &str, target: Target, ext_id: &str) -> ApiResult<()> {
    let d = def(id)?;
    match target {
        Target::Store => sys::start(d, &store_url(ext_id)),
        Target::Extensions => sys::start(d, d.extensions_url),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "abcdefghijklmnopabcdefghijklmnop";

    #[test]
    fn a_paired_extension_is_matched_to_its_browser_by_name() {
        assert_eq!(device_browser("Chrome"), Some("chrome"));
        assert_eq!(device_browser("Microsoft Edge"), Some("edge"));
        assert_eq!(device_browser("Brave"), Some("brave"));
        assert_eq!(device_browser("Vivaldi"), Some("vivaldi"));
        // A Chromium build that doesn't name itself.
        assert_eq!(device_browser("Browser"), Some("chromium"));
        assert_eq!(device_browser("Firefox"), None);
    }

    #[test]
    fn a_manifest_counts_only_when_it_points_at_this_helper_and_extension() {
        let d = tempfile::tempdir().unwrap();
        let host = d.path().join("keylet-nm.exe");
        std::fs::write(&host, b"x").unwrap();
        let file = d.path().join("m.json");
        std::fs::write(&file, manifest(&host, ID).unwrap()).unwrap();
        assert!(manifest_ok(&file, &host, ID));
        // Another extension id, or a helper that moved: not registered any more.
        assert!(!manifest_ok(
            &file,
            &host,
            "ponmlkjihgfedcbaponmlkjihgfedcba"
        ));
        let moved = d.path().join("other").join("keylet-nm.exe");
        assert!(!manifest_ok(&file, &moved, ID));
        assert!(!manifest_ok(&d.path().join("missing.json"), &host, ID));
    }

    #[test]
    fn rows_list_every_browser_and_the_ids_are_unique() {
        let r = rows(None, ID, &[]);
        assert_eq!(r.len(), 5);
        let mut ids: Vec<_> = r.iter().map(|b| b.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 5);
        assert!(
            r.iter().all(|b| !b.helper_installed),
            "no helper, none installed"
        );
        assert!(def("netscape").is_err());
    }

    #[test]
    fn the_store_link_carries_the_extension_id() {
        assert_eq!(
            store_url(ID),
            format!("https://chromewebstore.google.com/detail/{ID}")
        );
    }
}

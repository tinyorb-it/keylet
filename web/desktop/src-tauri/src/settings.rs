//! App settings: one JSON file in the config dir. They hold no secrets.

use crate::error::{ApiError, ApiResult};
use keylet_ext_host::blocked_sites;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const DEFAULT_SHORTCUT: &str = "Ctrl+Shift+Space";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

/// How long an unlock lasts (round 8, #9). One unlock covers the window, the Pocket and the browser
/// extension, because they share the one vault in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum StayUnlocked {
    /// While the owner is using this computer: locks on Win+L, sleep and sign-out, and after the
    /// idle time (`auto_lock_minutes`) with no keyboard or mouse use.
    #[default]
    #[serde(rename = "session")]
    Session,
    /// A fixed time after the unlock. Win+L and sleep do not lock; only the clock (or Lock) does.
    #[serde(rename = "1h")]
    Hours1,
    #[serde(rename = "4h")]
    Hours4,
    #[serde(rename = "8h")]
    Hours8,
}

impl StayUnlocked {
    /// The fixed lifetime in minutes, or `None` for "while I'm using this PC".
    pub fn fixed_minutes(self) -> Option<i64> {
        match self {
            Self::Session => None,
            Self::Hours1 => Some(60),
            Self::Hours4 => Some(4 * 60),
            Self::Hours8 => Some(8 * 60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub auto_lock_minutes: u32,
    pub lock_on_screen_lock: bool,
    /// How long one unlock lasts. See [`StayUnlocked`].
    pub stay_unlocked: StayUnlocked,
    /// The one-time "Keylet is still running in the tray" hint was shown (round 8, #41).
    pub tray_hint_shown: bool,
    /// The one-time "other devices may not show this yet" notice was shown (ADR 0011 section 7).
    pub new_types_notice_shown: bool,
    pub clipboard_clear_seconds: u32,
    pub shortcut: String,
    pub open_at_login: bool,
    pub theme: Theme,
    /// Windows only: Keylet is registered as a passkey provider in Windows (ADR 0007 section 7).
    pub windows_passkeys: bool,
    /// Show each site's own icon in the lists (fetched from that site, cached on this PC).
    pub site_icons: bool,
    /// After Windows restarts, Windows Hello and Windows sign-in wait until the master password has
    /// been typed once (ADR 0005 section 8). Off by default.
    pub require_master_after_restart: bool,
    /// Websites where the extension shows no icon, no list and no save offer (ADR 0006 section 9).
    /// Normalised domains; each covers its subdomains. Changed through [`Settings::with_blocked`].
    pub blocked_sites: Vec<String>,
    /// Open the extension's list when a login field is focused (ADR 0006 section 9). On by default.
    pub show_list_on_focus: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 15,
            lock_on_screen_lock: true,
            stay_unlocked: StayUnlocked::Session,
            tray_hint_shown: false,
            new_types_notice_shown: false,
            clipboard_clear_seconds: 90,
            shortcut: DEFAULT_SHORTCUT.into(),
            open_at_login: false,
            theme: Theme::System,
            windows_passkeys: false,
            site_icons: true,
            require_master_after_restart: false,
            blocked_sites: Vec::new(),
            show_list_on_focus: true,
        }
    }
}

/// `settings_set`'s argument: only the fields that are present change.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SettingsPatch {
    pub auto_lock_minutes: Option<u32>,
    pub lock_on_screen_lock: Option<bool>,
    pub stay_unlocked: Option<StayUnlocked>,
    pub tray_hint_shown: Option<bool>,
    pub new_types_notice_shown: Option<bool>,
    pub clipboard_clear_seconds: Option<u32>,
    pub shortcut: Option<String>,
    pub open_at_login: Option<bool>,
    pub theme: Option<Theme>,
    pub windows_passkeys: Option<bool>,
    pub site_icons: Option<bool>,
    pub require_master_after_restart: Option<bool>,
    pub show_list_on_focus: Option<bool>,
}

impl Settings {
    /// What the browser extension is told (the `prefs` op).
    pub fn extension_prefs(&self) -> keylet_ext_host::ExtensionPreferences {
        keylet_ext_host::ExtensionPreferences {
            blocked_sites: self.blocked_sites.clone(),
            show_list_on_focus: self.show_list_on_focus,
        }
    }

    /// The settings with `input` (what the owner typed: an address or a domain) added to the blocked
    /// websites. The messages are the Mac's.
    pub fn with_blocked(&self, input: &str) -> ApiResult<Self> {
        let Some(next) = blocked_sites::adding(input, &self.blocked_sites) else {
            return Err(ApiError::bad_request(
                if self.blocked_sites.len() >= blocked_sites::LIMIT {
                    "That's the most Keylet can hold."
                } else {
                    "Enter a website, like example.com."
                },
            ));
        };
        if next == self.blocked_sites {
            return Err(ApiError::bad_request("Already blocked."));
        }
        Ok(Self {
            blocked_sites: next,
            ..self.clone()
        })
    }

    /// The settings with `site` allowed again.
    pub fn without_blocked(&self, site: &str) -> Self {
        Self {
            blocked_sites: self
                .blocked_sites
                .iter()
                .filter(|s| *s != site)
                .cloned()
                .collect(),
            ..self.clone()
        }
    }

    /// A missing or unreadable file gives the defaults.
    pub fn load(path: &Path) -> Self {
        let mut s: Self = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        // A hand-edited file never feeds the extension a list the app would not have made.
        s.blocked_sites = blocked_sites::sanitized(&s.blocked_sites);
        s
    }

    pub fn save(&self, path: &Path) -> ApiResult<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json =
            serde_json::to_vec_pretty(self).map_err(|e| ApiError::internal(e.to_string()))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// The settings with `patch` applied, or `bad_request` for a value out of range.
    pub fn patched(&self, patch: &SettingsPatch) -> ApiResult<Self> {
        let mut s = self.clone();
        if let Some(v) = patch.auto_lock_minutes {
            if v > 24 * 60 {
                return Err(ApiError::bad_request("Auto-lock is at most 24 hours."));
            }
            s.auto_lock_minutes = v;
        }
        if let Some(v) = patch.clipboard_clear_seconds {
            if v > 3600 {
                return Err(ApiError::bad_request("Clipboard clear is at most an hour."));
            }
            s.clipboard_clear_seconds = v;
        }
        if let Some(v) = patch.lock_on_screen_lock {
            s.lock_on_screen_lock = v;
        }
        if let Some(v) = patch.stay_unlocked {
            s.stay_unlocked = v;
        }
        if let Some(v) = patch.tray_hint_shown {
            s.tray_hint_shown = v;
        }
        if let Some(v) = patch.new_types_notice_shown {
            s.new_types_notice_shown = v;
        }
        if let Some(v) = &patch.shortcut {
            let v = v.trim();
            if v.is_empty() || v.len() > 64 {
                return Err(ApiError::bad_request("That shortcut isn't valid."));
            }
            s.shortcut = v.to_owned();
        }
        if let Some(v) = patch.open_at_login {
            s.open_at_login = v;
        }
        if let Some(v) = patch.theme {
            s.theme = v;
        }
        if let Some(v) = patch.windows_passkeys {
            s.windows_passkeys = v;
        }
        if let Some(v) = patch.site_icons {
            s.site_icons = v;
        }
        if let Some(v) = patch.require_master_after_restart {
            s.require_master_after_restart = v;
        }
        if let Some(v) = patch.show_list_on_focus {
            s.show_list_on_focus = v;
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_adr() {
        let s = Settings::default();
        assert_eq!(s.auto_lock_minutes, 15);
        assert_eq!(s.clipboard_clear_seconds, 90);
        assert_eq!(s.shortcut, "Ctrl+Shift+Space");
        assert!(!s.open_at_login);
        assert!(s.lock_on_screen_lock);
        assert_eq!(s.stay_unlocked, StayUnlocked::Session);
        assert!(!s.tray_hint_shown);
        // Round 8 #34: password after restart off, list on focus on, nothing blocked.
        assert!(!s.require_master_after_restart);
        assert!(s.show_list_on_focus);
        assert!(s.blocked_sites.is_empty());
    }

    #[test]
    fn blocked_sites_are_cleaned_added_and_removed_with_the_mac_messages() {
        let base = Settings::default();
        let a = base.with_blocked("https://www.Example.com/login").unwrap();
        assert_eq!(a.blocked_sites, ["example.com"]);
        assert_eq!(
            a.with_blocked("shop.example.com").unwrap_err().message,
            "Already blocked."
        );
        assert_eq!(
            base.with_blocked("nope").unwrap_err().message,
            "Enter a website, like example.com."
        );
        let b = a.with_blocked("zed.org").unwrap();
        assert_eq!(b.blocked_sites, ["example.com", "zed.org"]);
        assert_eq!(b.without_blocked("example.com").blocked_sites, ["zed.org"]);
        let full = Settings {
            blocked_sites: (0..blocked_sites::LIMIT)
                .map(|i| format!("a{i}.com"))
                .collect(),
            ..Settings::default()
        };
        assert_eq!(
            full.with_blocked("new.com").unwrap_err().message,
            "That's the most Keylet can hold."
        );
        assert!(!a.extension_prefs().blocked_sites.is_empty());
        assert!(a.extension_prefs().show_list_on_focus);
    }

    #[test]
    fn a_hand_edited_blocked_list_is_cleaned_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(
            &path,
            br#"{"blockedSites":["WWW.A.com","x.a.com","bad entry","b.org"],"showListOnFocus":false}"#,
        )
        .unwrap();
        let s = Settings::load(&path);
        assert_eq!(s.blocked_sites, ["a.com", "b.org"]);
        assert!(!s.show_list_on_focus);
    }

    #[test]
    fn stay_unlocked_round_trips_and_old_files_get_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        // A settings file from before round 8 has no such key.
        std::fs::write(&path, br#"{"autoLockMinutes":5}"#).unwrap();
        let old = Settings::load(&path);
        assert_eq!(old.stay_unlocked, StayUnlocked::Session);
        assert_eq!(old.auto_lock_minutes, 5);
        let p: SettingsPatch = serde_json::from_str(r#"{"stayUnlocked":"4h"}"#).unwrap();
        let s = old.patched(&p).unwrap();
        assert_eq!(s.stay_unlocked, StayUnlocked::Hours4);
        assert_eq!(s.stay_unlocked.fixed_minutes(), Some(240));
        s.save(&path).unwrap();
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(json["stayUnlocked"], "4h");
        assert_eq!(StayUnlocked::Session.fixed_minutes(), None);
    }

    #[test]
    fn round_trips_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cfg").join("settings.json");
        assert_eq!(Settings::load(&path), Settings::default());
        let s = Settings {
            auto_lock_minutes: 5,
            shortcut: "Ctrl+Alt+K".into(),
            theme: Theme::Dark,
            open_at_login: true,
            ..Settings::default()
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), s);
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(json["autoLockMinutes"], 5);
        assert_eq!(json["theme"], "dark");
    }

    #[test]
    fn a_corrupt_file_falls_back_and_unknown_keys_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, b"{nope").unwrap();
        assert_eq!(Settings::load(&path), Settings::default());
        std::fs::write(&path, br#"{"theme":"light","future":1}"#).unwrap();
        assert_eq!(Settings::load(&path).theme, Theme::Light);
    }

    #[test]
    fn patch_changes_only_what_is_present_and_checks_ranges() {
        let base = Settings::default();
        let p: SettingsPatch =
            serde_json::from_str(r#"{"theme":"dark","shortcut":"Ctrl+Shift+Space"}"#).unwrap();
        let s = base.patched(&p).unwrap();
        assert_eq!(s.theme, Theme::Dark);
        assert_eq!(s.auto_lock_minutes, 15);
        let bad = SettingsPatch {
            auto_lock_minutes: Some(100_000),
            ..Default::default()
        };
        assert_eq!(base.patched(&bad).unwrap_err().code, "bad_request");
        let empty = SettingsPatch {
            shortcut: Some("  ".into()),
            ..Default::default()
        };
        assert!(base.patched(&empty).is_err());
    }
}

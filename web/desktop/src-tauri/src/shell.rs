//! The app's windows and OS hooks behind one trait, so the state and the bridge are testable
//! without a window system. `TauriShell` is the real one.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

pub trait Shell: Send + Sync + 'static {
    /// Emits an event to every window.
    fn emit(&self, event: &str, payload: serde_json::Value);
    /// Shows and focuses the full window.
    fn show_main(&self);
    fn show_pocket(&self);
    fn hide_pocket(&self);
    /// The main window's HWND (Windows), so Hello's prompt opens in front of it.
    fn main_hwnd(&self) -> Option<isize>;
    /// Moves the global shortcut from `old` to `new`. `Err` carries a user-facing reason.
    fn apply_shortcut(&self, old: &str, new: &str) -> Result<(), String>;
    fn set_autostart(&self, on: bool);
}

/// For tests: does nothing.
pub struct NullShell;

impl Shell for NullShell {
    fn emit(&self, _event: &str, _payload: serde_json::Value) {}
    fn show_main(&self) {}
    fn show_pocket(&self) {}
    fn hide_pocket(&self) {}
    fn main_hwnd(&self) -> Option<isize> {
        None
    }
    fn apply_shortcut(&self, _old: &str, _new: &str) -> Result<(), String> {
        Ok(())
    }
    fn set_autostart(&self, _on: bool) {}
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// When the Pocket last hid. A tray click that arrives right after a blur-hide is the same click
/// that took focus away, and must not re-open the Pocket.
static POCKET_HIDDEN_MS: AtomicI64 = AtomicI64::new(0);
const REOPEN_GUARD_MS: i64 = 300;

pub struct TauriShell(pub AppHandle);

impl TauriShell {
    fn pocket_visible(&self) -> bool {
        self.0
            .get_webview_window("pocket")
            .and_then(|w| w.is_visible().ok())
            .unwrap_or(false)
    }

    /// Tray click and global shortcut.
    pub fn toggle_pocket(&self) {
        if self.pocket_visible() {
            self.hide_pocket();
        } else if now_ms() - POCKET_HIDDEN_MS.load(Ordering::Relaxed) > REOPEN_GUARD_MS {
            self.show_pocket();
        }
    }

    fn position_pocket(&self, w: &tauri::WebviewWindow) {
        use tauri_plugin_positioner::{Position, WindowExt};
        let tray = if cfg!(windows) {
            Position::TrayBottomCenter
        } else {
            Position::TrayCenter
        };
        // The tray position is only known after the pointer has touched the icon (and never on
        // some Linux desktops), so fall back to the screen corner.
        if w.move_window(tray).is_err() {
            let _ = w.move_window(Position::BottomRight);
        }
    }
}

impl Shell for TauriShell {
    fn emit(&self, event: &str, payload: serde_json::Value) {
        let _ = self.0.emit(event, payload);
    }

    fn show_main(&self) {
        self.hide_pocket();
        if let Some(w) = self.0.get_webview_window("main") {
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.set_focus();
        }
    }

    fn show_pocket(&self) {
        if let Some(w) = self.0.get_webview_window("pocket") {
            self.position_pocket(&w);
            let _ = w.show();
            let _ = w.set_focus();
            let _ = self.0.emit("pocket-shown", ());
        }
    }

    fn hide_pocket(&self) {
        if let Some(w) = self.0.get_webview_window("pocket") {
            let _ = w.hide();
        }
        POCKET_HIDDEN_MS.store(now_ms(), Ordering::Relaxed);
    }

    #[cfg(windows)]
    fn main_hwnd(&self) -> Option<isize> {
        self.0
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize)
    }

    #[cfg(not(windows))]
    fn main_hwnd(&self) -> Option<isize> {
        None
    }

    fn apply_shortcut(&self, old: &str, new: &str) -> Result<(), String> {
        use tauri_plugin_global_shortcut::GlobalShortcutExt;
        let next = parse_shortcut(new)?;
        let gs = self.0.global_shortcut();
        let prev = parse_shortcut(old).ok();
        if let Some(p) = prev {
            let _ = gs.unregister(p);
        }
        if gs.register(next).is_err() {
            if let Some(p) = prev {
                let _ = gs.register(p);
            }
            return Err("That shortcut can't be used. Another app may own it.".into());
        }
        Ok(())
    }

    fn set_autostart(&self, on: bool) {
        use tauri_plugin_autostart::ManagerExt;
        let al = self.0.autolaunch();
        let _ = if on { al.enable() } else { al.disable() };
    }
}

pub fn parse_shortcut(s: &str) -> Result<tauri_plugin_global_shortcut::Shortcut, String> {
    s.parse()
        .map_err(|_| "That isn't a valid shortcut. Try something like Ctrl+Shift+Space.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_default_and_rejects_nonsense() {
        assert!(parse_shortcut(crate::settings::DEFAULT_SHORTCUT).is_ok());
        assert!(parse_shortcut("Ctrl+Alt+K").is_ok());
        assert!(parse_shortcut("Ctrl+").is_err());
        assert!(parse_shortcut("banana").is_err());
    }
}

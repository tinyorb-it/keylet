//! The app's windows and OS hooks behind one trait, so the state and the bridge are testable
//! without a window system. `TauriShell` is the real one.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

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

/// A hidden Pocket is destroyed after this long, so idle Keylet holds no WebView2 processes
/// (~180 MB private on Windows). Reopening within it stays instant.
const POCKET_KEEP: Duration = Duration::from_secs(60);

/// Builds a window. Neither exists at startup: each is created on first show (see [`POCKET_KEEP`]
/// and the main window's close handler in `lib.rs`).
fn build_window(app: &AppHandle, label: &str) -> tauri::Result<WebviewWindow> {
    let w = if label == "pocket" {
        WebviewWindowBuilder::new(app, "pocket", WebviewUrl::App("index.html#/pocket".into()))
            .title("Keylet Pocket")
            .inner_size(360.0, 560.0)
            .resizable(false)
            .decorations(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .shadow(true)
            .maximizable(false)
            .minimizable(false)
            .visible(false)
            .build()?
    } else {
        WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html#/main".into()))
            .title("Keylet")
            .inner_size(1100.0, 720.0)
            .min_inner_size(760.0, 520.0)
            .center()
            // On Windows the app draws its own title bar (toolbars are the drag area, caption
            // buttons in `Caption.svelte`), so the window blends with the content like the Mac's
            // unified toolbar. The frame keeps its resize borders and shadow. Linux keeps the
            // window manager's title bar.
            .decorations(!cfg!(windows))
            .shadow(true)
            .visible(false)
            .build()?
    };
    apply_material(&w);
    Ok(w)
}

/// Mica on Windows 11, Acrylic on Windows 10. Errors are ignored: the window stays opaque.
#[cfg(windows)]
fn apply_material(w: &WebviewWindow) {
    if window_vibrancy::apply_mica(w, None).is_err() {
        let _ = window_vibrancy::apply_acrylic(w, Some((18, 18, 18, 125)));
    }
}

#[cfg(not(windows))]
fn apply_material(_w: &WebviewWindow) {}

pub struct TauriShell(pub AppHandle);

impl TauriShell {
    /// The window, created if it does not exist yet.
    fn window(&self, label: &str) -> Option<WebviewWindow> {
        if let Some(w) = self.0.get_webview_window(label) {
            return Some(w);
        }
        match build_window(&self.0, label) {
            Ok(w) => Some(w),
            Err(e) => {
                eprintln!("keylet: could not open the {label} window: {e}");
                None
            }
        }
    }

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
        if let Some(w) = self.window("main") {
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.set_focus();
        }
    }

    fn show_pocket(&self) {
        if let Some(w) = self.window("pocket") {
            self.position_pocket(&w);
            POCKET_HIDDEN_MS.store(now_ms(), Ordering::Relaxed);
            let _ = w.show();
            let _ = w.set_focus();
            let _ = self.0.emit("pocket-shown", ());
        }
    }

    fn hide_pocket(&self) {
        let Some(w) = self.0.get_webview_window("pocket") else {
            return;
        };
        let _ = w.hide();
        let hidden_at = now_ms();
        POCKET_HIDDEN_MS.store(hidden_at, Ordering::Relaxed);
        // Destroy it if it stays hidden (no later hide or show in between).
        let app = self.0.clone();
        std::thread::spawn(move || {
            std::thread::sleep(POCKET_KEEP);
            if POCKET_HIDDEN_MS.load(Ordering::Relaxed) != hidden_at {
                return;
            }
            if let Some(w) = app.get_webview_window("pocket")
                && !w.is_visible().unwrap_or(true)
            {
                let _ = w.destroy();
            }
        });
    }

    #[cfg(windows)]
    fn main_hwnd(&self) -> Option<isize> {
        // The window the owner is looking at: the main window if it is open, else the Pocket.
        ["main", "pocket"]
            .into_iter()
            .filter_map(|l| self.0.get_webview_window(l))
            .find(|w| w.is_visible().unwrap_or(false))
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

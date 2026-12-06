//! The app's windows and OS hooks behind one trait, so the state and the bridge are testable
//! without a window system. `TauriShell` is the real one.

use crate::placement::{self, Rect};
use crate::settings::Theme;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

pub trait Shell: Send + Sync + 'static {
    /// Emits an event to every window.
    fn emit(&self, event: &str, payload: serde_json::Value);
    /// Shows and focuses the full window.
    fn show_main(&self);
    fn show_pocket(&self);
    fn hide_pocket(&self);
    /// Hides the full window (it stays alive, so the tray keeps Keylet running).
    fn hide_main(&self);
    /// The window theme the Settings choice asks for (dark title bar, Mica and the page's
    /// `prefers-color-scheme` follow it).
    fn set_theme(&self, theme: Theme);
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
    fn hide_main(&self) {}
    fn set_theme(&self, _theme: Theme) {}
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

/// When the Pocket last showed. A Pocket built a moment ago (first use, or after it was dropped to
/// free memory) gets a `Focused(false)` while WebView2 takes the focus over from its host window,
/// about 15 ms after it shows. Hiding on that blur made the first shortcut press or tray click
/// after start-up flash and vanish (round 8, #4).
static POCKET_SHOWN_MS: AtomicI64 = AtomicI64::new(0);
const SHOW_SETTLE_MS: i64 = 500;

/// The Pocket lost the focus: hide it, unless it only just showed. Then it is checked again once
/// the focus has settled, and hidden only if it still has none (a real click elsewhere).
pub fn pocket_blurred(app: &AppHandle) {
    let since = now_ms() - POCKET_SHOWN_MS.load(Ordering::Relaxed);
    if since >= SHOW_SETTLE_MS {
        TauriShell(app.clone()).hide_pocket();
        return;
    }
    let app = app.clone();
    let shown = POCKET_SHOWN_MS.load(Ordering::Relaxed);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(
            u64::try_from(SHOW_SETTLE_MS - since + 50).unwrap_or(50),
        ));
        if POCKET_SHOWN_MS.load(Ordering::Relaxed) != shown {
            return; // shown again meanwhile
        }
        if let Some(w) = app.get_webview_window("pocket")
            && w.is_visible().unwrap_or(false)
            && !w.is_focused().unwrap_or(true)
        {
            TauriShell(app.clone()).hide_pocket();
        }
    });
}

/// A hidden Pocket is destroyed after this long, so idle Keylet holds no WebView2 processes
/// (~180 MB private on Windows). Reopening within it stays instant.
const POCKET_KEEP: Duration = Duration::from_secs(60);

/// Builds a window. Neither exists at startup: each is created on first show (see [`POCKET_KEEP`]
/// and the main window's close handler in `lib.rs`).
fn build_window(app: &AppHandle, label: &str) -> tauri::Result<WebviewWindow> {
    let theme = app
        .try_state::<crate::state::AppState>()
        .map(|s| s.settings().theme);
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
            // Three columns now (the scopes, the list, the item): wider than the two-column window it was.
            .inner_size(1040.0, 620.0)
            .min_inner_size(820.0, 520.0)
            // Drag items onto a collection: without this the window takes every drag for a file drop and
            // the page's HTML5 drag and drop never fires on Windows.
            .disable_drag_drop_handler()
            .center()
            // On Windows the app draws its own title bar (toolbars are the drag area, caption
            // buttons in `Caption.svelte`), so the window blends with the content like the Mac's
            // unified toolbar. The frame keeps its resize borders and shadow. Linux keeps the
            // window manager's title bar.
            .decorations(!cfg!(windows))
            .shadow(true)
            // Mica shows through a transparent web view; the page paints everything it wants
            // opaque (see `html.material` in app.css). Windows 10 and Linux get a solid window.
            .transparent(mica_possible())
            .visible(false)
            .build()?
    };
    if let Some(t) = theme {
        let _ = w.set_theme(theme_of(t));
    }
    if label == "main" {
        MATERIAL.store(apply_material(&w), Ordering::Relaxed);
        // The page asks (`window_material`), but it may have loaded before this ran.
        let _ = w.emit("material", MATERIAL.load(Ordering::Relaxed));
    }
    Ok(w)
}

fn theme_of(t: Theme) -> Option<tauri::Theme> {
    match t {
        Theme::System => None,
        Theme::Light => Some(tauri::Theme::Light),
        Theme::Dark => Some(tauri::Theme::Dark),
    }
}

/// True once the main window has a Mica backdrop. The page turns its sidebar translucent only then;
/// Windows 10, Linux and high contrast keep the solid look.
static MATERIAL: AtomicBool = AtomicBool::new(false);

pub fn material_active() -> bool {
    MATERIAL.load(Ordering::Relaxed)
}

/// Windows 11 starts at build 22000. Mica exists only there; Windows 10 and Linux keep a solid
/// window (Acrylic on Windows 10 lags while dragging and looks different; round 8, #31).
#[cfg(windows)]
fn mica_possible() -> bool {
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|k| k.get_value::<String, _>("CurrentBuildNumber"))
        .ok()
        .and_then(|b| b.trim().parse::<u32>().ok())
        .is_some_and(|b| b >= 22000)
}

#[cfg(not(windows))]
fn mica_possible() -> bool {
    false
}

/// Mica on Windows 11, with the window's own light or dark setting.
fn apply_material(w: &WebviewWindow) -> bool {
    #[cfg(windows)]
    {
        mica_possible() && window_vibrancy::apply_mica(w, None).is_ok()
    }
    #[cfg(not(windows))]
    {
        let _ = w;
        false
    }
}

/// Where the tray icon was when it was last clicked, for the shortcut and for desktops that can't
/// say where the icon is on demand.
static LAST_TRAY: Mutex<Option<Rect>> = Mutex::new(None);

/// Remembers a tray event's icon rectangle (physical pixels).
pub fn remember_tray_rect(r: &tauri::Rect) {
    let rect = tauri_rect(r, 1.0);
    if placement::usable(rect) {
        *LAST_TRAY.lock().unwrap_or_else(|e| e.into_inner()) = Some(rect);
    }
}

fn tauri_rect(r: &tauri::Rect, scale: f64) -> Rect {
    let p = r.position.to_physical::<i32>(scale);
    let s = r.size.to_physical::<u32>(scale);
    Rect::new(
        p.x,
        p.y,
        i32::try_from(s.width).unwrap_or(i32::MAX),
        i32::try_from(s.height).unwrap_or(i32::MAX),
    )
}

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

    /// The tray icon's rectangle in physical pixels: asked from the icon now, else the last click.
    fn tray_rect(&self) -> Option<Rect> {
        let live = self
            .0
            .tray_by_id("keylet")
            .and_then(|t| t.rect().ok().flatten())
            .map(|r| tauri_rect(&r, 1.0))
            .filter(|r| placement::usable(*r));
        live.or_else(|| *LAST_TRAY.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Places the Pocket next to the tray icon on whichever monitor the icon is on, inside that
    /// monitor's work area, at that monitor's scale; or around the pointer when the icon's position
    /// is unknown (round 8, #4; the geometry is in `placement.rs`).
    fn position_pocket(&self, w: &tauri::WebviewWindow) {
        let app = &self.0;
        let icon = self.tray_rect();
        let pointer = app
            .cursor_position()
            .ok()
            .map(|p| (p.x.round() as i32, p.y.round() as i32));
        let probe = icon.map(|r| r.center()).or(pointer);
        let monitor = probe
            .and_then(|(x, y)| {
                app.monitor_from_point(f64::from(x), f64::from(y))
                    .ok()
                    .flatten()
            })
            .or_else(|| app.primary_monitor().ok().flatten())
            .or_else(|| {
                app.available_monitors()
                    .ok()
                    .and_then(|m| m.into_iter().next())
            });
        let Some(m) = monitor else { return };
        let scale = m.scale_factor();
        let mon = Rect::new(
            m.position().x,
            m.position().y,
            i32::try_from(m.size().width).unwrap_or(i32::MAX),
            i32::try_from(m.size().height).unwrap_or(i32::MAX),
        );
        let wa = m.work_area();
        let work = Rect::new(
            wa.position.x,
            wa.position.y,
            i32::try_from(wa.size.width).unwrap_or(i32::MAX),
            i32::try_from(wa.size.height).unwrap_or(i32::MAX),
        );
        let gap = (8.0 * scale).round() as i32;
        let mut size = (
            (POCKET_W * scale).round() as i32,
            (POCKET_H * scale).round() as i32,
        );
        let at = |size: (i32, i32)| match (icon, pointer) {
            (Some(i), _) => placement::beside_tray_icon(i, size, mon, work, gap),
            (None, Some(p)) => placement::around_pointer(p, size, work, gap),
            (None, None) => placement::around_pointer(work.center(), size, work, gap),
        };
        // Move first, so the window is on the target monitor (and at its scale) when it is sized;
        // then place it again by the size it really got.
        let (x, y) = at(size);
        let _ = w.set_position(tauri::PhysicalPosition::new(x, y));
        let _ = w.set_size(tauri::PhysicalSize::new(
            u32::try_from(size.0).unwrap_or(0),
            u32::try_from(size.1).unwrap_or(0),
        ));
        if let Ok(actual) = w.outer_size() {
            size = (
                i32::try_from(actual.width).unwrap_or(size.0),
                i32::try_from(actual.height).unwrap_or(size.1),
            );
        }
        let (x, y) = at(size);
        let _ = w.set_position(tauri::PhysicalPosition::new(x, y));
    }
}

const POCKET_W: f64 = 360.0;
const POCKET_H: f64 = 560.0;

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
            POCKET_SHOWN_MS.store(now_ms(), Ordering::Relaxed);
            let _ = w.show();
            let _ = w.set_focus();
            let _ = self.0.emit("pocket-shown", ());
        }
    }

    fn hide_main(&self) {
        if let Some(w) = self.0.get_webview_window("main") {
            let _ = w.hide();
        }
    }

    fn set_theme(&self, theme: Theme) {
        for label in ["main", "pocket"] {
            if let Some(w) = self.0.get_webview_window(label) {
                let _ = w.set_theme(theme_of(theme));
            }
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

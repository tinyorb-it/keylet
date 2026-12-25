//! Keylet for Windows and Linux: the Tauri 2 shell (docs/adr/0007-windows-linux-desktop.md).
//!
//! - `state`: every command's logic over `keylet_ffi::KeyletVault`, with no window types.
//! - `commands`: the thin Tauri wrappers (`web/desktop/API.md`).
//! - `bridge`: the extension bridge's vault and UI plugs (`keylet-ext-host`).
//! - `agents`, `agent_config`: the Agent Bridge (ADR 0009): `keylet-agent`'s pipe, the approval
//!   prompts, the route of a fill to the browser, and the MCP config Connect writes.
//! - `shell`: windows, Pocket placement, global shortcut, autostart.
//! - `passkeys`, `plugin`: the Windows passkey plugin's vault backend and its registration calls.
//! - `sync`, `pair`: the sync driver (reqwest over the core's sans-IO rounds) and adding a device
//!   with the 6-word code over the LAN.
//! - `quick`, `clip`, `files`: thin glue to `keylet-platform`.
#![deny(unsafe_code)]

pub mod agent_config;
pub mod agents;
pub mod boot;
pub mod bridge;
pub mod browsers;
pub mod clip;
pub mod commands;
pub mod dto;
pub mod error;
pub mod files;
pub mod icons;
pub mod idle;
pub mod kinds;
pub mod mdns;
pub mod pair;
pub mod passkeys;
pub mod placement;
pub mod plugin;
pub mod pqkeys;
pub mod quick;
pub mod settings;
pub mod shell;
pub mod state;
pub mod sync;
pub mod transfer;
pub mod wipe;

use shell::{Shell, TauriShell};
use state::{AppState, Paths};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Listener, Manager, RunEvent, WindowEvent};
use tauri_plugin_autostart::MacosLauncher;
use tauri_plugin_global_shortcut::ShortcutState;

/// `--vault-path <file>`: DEBUG builds only, so end-to-end tests never touch the real vault. A
/// release build ignores it, as the Mac app does.
fn debug_vault_path(args: &[String]) -> Option<PathBuf> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let i = args.iter().position(|a| a == "--vault-path")?;
    args.get(i + 1).map(PathBuf::from)
}

fn tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open Keylet", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?;
    // Off while locked: only an unlocked device can send "Lock all" (ADR 0008 section 2).
    let lock_all = MenuItem::with_id(app, "lock_all", "Lock all devices…", false, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Keylet", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &lock, &lock_all, &sep, &quit])?;
    for (event, on) in [
        ("vault-unlocked", true),
        ("vault-locked", false),
        ("vault-removed", false),
    ] {
        let item = lock_all.clone();
        app.listen(event, move |_| {
            let _ = item.set_enabled(on);
        });
    }
    let icon = tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?;
    TrayIconBuilder::with_id("keylet")
        .icon(icon)
        .tooltip("Keylet")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => TauriShell(app.clone()).show_main(),
            "lock" => {
                if let Some(s) = app.try_state::<AppState>() {
                    let _ = s.lock();
                }
            }
            "lock_all" => {
                if let Some(s) = app.try_state::<AppState>()
                    && s.is_unlocked()
                {
                    TauriShell(app.clone()).show_main();
                    s.hub().ask_lock_all();
                }
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            let app = tray.app_handle();
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                rect,
                ..
            } = event
            {
                // Where the icon is right now: the Pocket opens beside it (shell.rs).
                shell::remember_tray_rect(&rect);
                TauriShell(app.clone()).toggle_pocket();
            }
        })
        .build(app)?;
    Ok(())
}

fn setup(app: &mut tauri::App, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let handle = app.handle().clone();
    let vault_file = match debug_vault_path(args) {
        Some(p) => p,
        None => keylet_platform::paths::vault_dir()
            .ok_or("no per-user data folder")?
            .join("vault.keyletdb"),
    };
    // A debug run with --vault-path keeps its settings next to that vault, so tests never change
    // the real settings of this PC.
    let (config_dir, cache_dir) = match debug_vault_path(args) {
        Some(v) => {
            let base = v.parent().map_or_else(|| PathBuf::from("."), PathBuf::from);
            (base.join("config"), base.join("cache"))
        }
        None => (app.path().app_config_dir()?, app.path().app_cache_dir()?),
    };
    // The favicon cache is in the cache folder; a remote wipe deletes it with everything else.
    let paths = Paths::new(vault_file, &config_dir).with_icons_dir(cache_dir.join("site-icons"));
    std::fs::create_dir_all(&paths.dir)?;
    let shell: Arc<dyn Shell> = Arc::new(TauriShell(handle.clone()));
    let state = AppState::new(paths, Arc::clone(&shell));
    app.manage(state.clone());
    let icons = Arc::new(crate::icons::IconCache::new(
        state.icons_dir().to_path_buf(),
    ));
    app.manage(Arc::clone(&icons));
    // A lock drops the icon cache's keys and everything it decrypted.
    app.listen("vault-locked", move |_| icons.lock());

    // Windows starts the app with `--plugin-activate` to serve a passkey request. It stays hidden;
    // a locked vault shows the Pocket unlock (`AppState::plugin_vault`). The class object is
    // registered on every Windows start, so a running Keylet answers Windows itself.
    let plugin_activate = args
        .iter()
        .any(|a| a == keylet_platform::win_passkey::PLUGIN_ACTIVATE_ARG);
    #[cfg(windows)]
    passkeys::start_com(&state);

    state.start_ext();
    match sync::ReqwestTransport::new() {
        Ok(t) => state.start_sync(Arc::new(t), sync::ROUND_INTERVAL, sync::DEBOUNCE),
        Err(e) => eprintln!("keylet: sync is off: {}", e.message),
    }
    {
        let s = state.clone();
        std::thread::spawn(move || {
            s.nm_install();
        });
        let s = state.clone();
        std::thread::spawn(move || s.resume_wipes());
    }

    tray(&handle)?;
    let _ = shell.apply_shortcut("", &state.settings().shortcut);

    match keylet_platform::session::SessionWatcher::start() {
        Ok(watcher) => {
            let s = state.clone();
            std::thread::spawn(move || {
                while watcher.events().recv().is_ok() {
                    s.session_lock();
                }
            });
        }
        Err(e) => eprintln!("keylet: lock on screen lock is off: {e}"),
    }
    {
        let s = state.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(10));
                s.idle_tick();
            }
        });
    }

    if !plugin_activate && !args.iter().any(|a| a == "--hidden") {
        shell.show_main();
    }
    Ok(())
}

pub fn run() {
    // reqwest is built without a TLS provider (ADR 0007): install ours (aws-lc-rs, hybrid
    // X25519MLKEM768 first, ADR 0013) before any client exists.
    sync::install_tls_provider();
    let args: Vec<String> = std::env::args().collect();
    let setup_args = args.clone();
    let app = tauri::Builder::default()
        // Registered first, as the plugin requires: a second launch shows the running app.
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            TauriShell(app.clone()).show_main();
        }))
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--hidden"]),
        ))
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        TauriShell(app.clone()).toggle_pocket();
                    }
                })
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| setup(app, &setup_args))
        .on_window_event(|window, event| match (window.label(), event) {
            // Closing the full window hides it: Keylet keeps running in the tray (Quit Keylet in
            // the tray menu ends it). The first time the page shows a hint, then hides it.
            ("main", WindowEvent::CloseRequested { api, .. }) => {
                api.prevent_close();
                if let Some(s) = window.app_handle().try_state::<AppState>() {
                    s.close_main();
                } else {
                    TauriShell(window.app_handle().clone()).hide_main();
                }
            }
            ("pocket", WindowEvent::CloseRequested { api, .. }) => {
                api.prevent_close();
                TauriShell(window.app_handle().clone()).hide_pocket();
            }
            // Blur hides the Pocket.
            ("pocket", WindowEvent::Focused(false)) => shell::pocket_blurred(window.app_handle()),
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault_status,
            commands::create_vault,
            commands::unlock,
            commands::unlock_quick,
            commands::lock,
            commands::recover,
            commands::change_password,
            commands::has_recovery,
            commands::recovery_begin,
            commands::recovery_commit,
            commands::recovery_cancel,
            commands::cutover_status,
            commands::chain_devices,
            commands::upgrade_preview,
            commands::upgrade_start,
            commands::reset_preview,
            commands::reset_start,
            commands::open_invite_earlier,
            commands::answer_unknown_invitees,
            commands::remove_unknown_invitee,
            commands::chain_kit_begin,
            commands::chain_kit_commit,
            commands::chain_kit_cancel,
            commands::verify_password,
            commands::list,
            commands::search,
            commands::get_item,
            commands::add_item,
            commands::update_item,
            commands::add_other,
            commands::update_other,
            commands::ssh_key_generate,
            commands::ssh_key_import,
            commands::ssh_private_copy,
            commands::scopes,
            commands::collection_create,
            commands::collection_update,
            commands::collection_move,
            commands::collection_trash,
            commands::collection_restore,
            commands::collection_delete_forever,
            commands::set_collections,
            commands::new_types_notice,
            commands::trash,
            commands::restore,
            commands::delete_forever,
            commands::empty_trash,
            commands::copy_field,
            commands::copy_secret,
            commands::site_icon,
            commands::reveal_field,
            commands::item_history,
            commands::history_reveal,
            commands::history_copy,
            commands::history_restore,
            commands::history_delete_all,
            commands::history_remove_older,
            commands::generator_history,
            commands::generator_reveal,
            commands::generator_copy,
            commands::generator_record,
            commands::generator_clear,
            commands::totp_codes,
            commands::generate_password,
            commands::generate_passphrase,
            commands::estimate_strength,
            commands::import_begin,
            commands::import_commit,
            commands::export,
            commands::quick_methods,
            commands::quick_enable,
            commands::quick_disable,
            commands::ext_list,
            commands::ext_remove,
            commands::nm_install_status,
            commands::nm_install,
            commands::browsers,
            commands::browser_install,
            commands::browser_open,
            commands::settings_get,
            commands::settings_set,
            commands::blocked_site_add,
            commands::blocked_site_remove,
            commands::account_history_get,
            commands::account_history_set,
            commands::trash_many,
            commands::favorite_many,
            commands::ext_pair_respond,
            commands::pending_prompts,
            commands::passkey_confirm_respond,
            commands::passkey_choose_respond,
            commands::hide_pocket,
            commands::open_main,
            commands::tray_hint_done,
            commands::window_material,
            commands::sync_status,
            commands::sync_set_server,
            commands::sync_now,
            commands::devices,
            commands::device_remove,
            commands::device_wipe,
            commands::lock_all_devices,
            commands::admin_sheet,
            commands::removal_ack,
            commands::pair_start,
            commands::pair_qr,
            commands::pair_join,
            commands::pair_confirm,
            commands::pair_cancel,
            commands::agents_overview,
            commands::agents_audit,
            commands::agent_connect,
            commands::agent_connect_info,
            commands::agent_config_write,
            commands::agent_disconnect,
            commands::agent_set_may_list_all,
            commands::agent_resume,
            commands::agent_revoke,
            commands::agent_clear_log,
            commands::agent_prompt_respond,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Keylet");

    app.run(|app, event| {
        // The last window closing asks to exit with no code; only Quit (`app.exit`) has one.
        if let RunEvent::ExitRequested {
            code: None, api, ..
        } = &event
        {
            api.prevent_exit();
            return;
        }
        if let RunEvent::Exit = event
            && let Some(s) = app.try_state::<AppState>()
        {
            let _ = s.lock();
            s.stop_ext();
            s.stop_sync();
        }
    });
}

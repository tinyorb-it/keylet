// Every app command is listed here, so Tauri generates an `allow-<command>` permission for each and
// the files in `capabilities/` grant exactly these (ADR 0007 section 2: least privilege).
const COMMANDS: &[&str] = &[
    "vault_status",
    "create_vault",
    "unlock",
    "unlock_quick",
    "lock",
    "recover",
    "change_password",
    "has_recovery",
    "recovery_begin",
    "recovery_commit",
    "recovery_cancel",
    "cutover_status",
    "chain_devices",
    "upgrade_preview",
    "upgrade_start",
    "reset_preview",
    "reset_start",
    "chain_kit_begin",
    "chain_kit_commit",
    "chain_kit_cancel",
    "verify_password",
    "item_history",
    "history_reveal",
    "history_copy",
    "history_restore",
    "history_delete_all",
    "history_remove_older",
    "generator_history",
    "generator_reveal",
    "generator_copy",
    "generator_record",
    "generator_clear",
    "list",
    "search",
    "get_item",
    "add_item",
    "update_item",
    "add_other",
    "update_other",
    "ssh_key_generate",
    "ssh_key_import",
    "ssh_private_copy",
    "scopes",
    "collection_create",
    "collection_update",
    "collection_move",
    "collection_trash",
    "collection_restore",
    "collection_delete_forever",
    "set_collections",
    "new_types_notice",
    "trash",
    "restore",
    "delete_forever",
    "empty_trash",
    "copy_field",
    "copy_secret",
    "site_icon",
    "reveal_field",
    "totp_codes",
    "generate_password",
    "generate_passphrase",
    "estimate_strength",
    "import_begin",
    "import_commit",
    "export",
    "quick_methods",
    "quick_enable",
    "quick_disable",
    "ext_list",
    "ext_remove",
    "nm_install_status",
    "nm_install",
    "browsers",
    "browser_install",
    "browser_open",
    "settings_get",
    "settings_set",
    "blocked_site_add",
    "blocked_site_remove",
    "account_history_get",
    "account_history_set",
    "trash_many",
    "favorite_many",
    "ext_pair_respond",
    "pending_prompts",
    "passkey_confirm_respond",
    "passkey_choose_respond",
    "hide_pocket",
    "open_main",
    "tray_hint_done",
    "window_material",
    "sync_status",
    "sync_set_server",
    "sync_now",
    "devices",
    "device_remove",
    "device_wipe",
    "lock_all_devices",
    "admin_sheet",
    "removal_ack",
    "pair_start",
    "pair_qr",
    "pair_join",
    "pair_confirm",
    "pair_cancel",
    "agents_overview",
    "agents_audit",
    "agent_connect",
    "agent_connect_info",
    "agent_config_write",
    "agent_disconnect",
    "agent_set_may_list_all",
    "agent_resume",
    "agent_revoke",
    "agent_clear_log",
    "agent_prompt_respond",
];

/// The helpers `bundle.externalBin` names, staged by `scripts/stage-sidecar.mjs`.
const HELPERS: &[&str] = &["keylet-nm", "keylet-agent"];

/// Lets a fresh checkout run `cargo test` and `cargo clippy` before the frontend and the helpers
/// are built: a debug build leaves out of the config what isn't there yet. A release build, or one
/// that serves the embedded frontend, still fails, so nothing incomplete can ship.
fn skip_what_is_not_built_yet() {
    println!("cargo:rerun-if-env-changed=TAURI_CONFIG");
    if var("PROFILE") != "debug"
        || std::env::var_os("CARGO_FEATURE_CUSTOM_PROTOCOL").is_some()
        || std::env::var_os("TAURI_CONFIG").is_some()
    {
        return;
    }
    let target = var("TARGET");
    let exe = if target.contains("windows") {
        ".exe"
    } else {
        ""
    };
    // Cargo runs this script again for as long as a file named here is missing.
    let missing = |path: &str| {
        let gone = !std::path::Path::new(path).exists();
        if gone {
            println!("cargo:rerun-if-changed={path}");
        }
        gone
    };
    let mut skip = Vec::new();
    // `null` removes the key (JSON merge patch).
    if missing("../dist") {
        println!("cargo:warning=no ../dist: this build has no frontend (run `pnpm run build`)");
        skip.push(r#""build":{"frontendDist":null}"#);
    }
    if HELPERS
        .iter()
        .any(|h| missing(&format!("binaries/{h}-{target}{exe}")))
    {
        println!("cargo:warning=no helpers in binaries/ (run `node scripts/stage-sidecar.mjs`)");
        skip.push(r#""bundle":{"externalBin":null}"#);
    }
    if skip.is_empty() {
        return;
    }
    let config = format!("{{{}}}", skip.join(","));
    // For `tauri::generate_context!`, then for `tauri_build` below.
    println!("cargo:rustc-env=TAURI_CONFIG={config}");
    // SAFETY: the build script has only this thread.
    unsafe { std::env::set_var("TAURI_CONFIG", config) };
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

fn main() {
    skip_what_is_not_built_yet();
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri build failed");
}

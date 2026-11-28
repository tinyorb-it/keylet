// Every app command is listed here, so Tauri generates an `allow-<command>` permission for each and
// `capabilities/default.json` grants exactly these (ADR 0007 section 2: least privilege).
const COMMANDS: &[&str] = &[
    "vault_status",
    "create_vault",
    "unlock",
    "unlock_quick",
    "lock",
    "recover",
    "change_password",
    "recovery_kit",
    "verify_password",
    "list",
    "search",
    "get_item",
    "add_item",
    "update_item",
    "trash",
    "restore",
    "delete_forever",
    "empty_trash",
    "copy_field",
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
    "settings_get",
    "settings_set",
    "ext_pair_respond",
    "hide_pocket",
    "open_main",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri build failed");
}

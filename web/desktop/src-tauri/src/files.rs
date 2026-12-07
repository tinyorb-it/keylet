//! Small files next to the vault: this device's keys (ADR 0003 section 1) and the list of enabled
//! quick-unlock methods. Both are named by the vault id, which is checked first (no path tricks).

use crate::dto::QuickMethodId;
use crate::error::{ApiError, ApiResult};
use keylet_platform::devkeys;
use keylet_platform::quick::{validate_vault_id, write_atomic};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

fn checked(vault_id: &str) -> ApiResult<()> {
    validate_vault_id(vault_id).map_err(|_| ApiError::internal("bad vault id"))
}

fn keys_error(e: keylet_platform::Error) -> ApiError {
    match e {
        keylet_platform::Error::Invalidated => {
            ApiError::internal("The device key store is damaged or cannot be opened.")
        }
        other => other.into(),
    }
}

/// This device's 96-byte key blob for the vault, made and saved on first use. It lives in the
/// platform's secure store (ADR 0007 section 5a): DPAPI on Windows, the Secret Service on Linux
/// (0600 file when none answers), a 0600 file elsewhere (development).
pub fn load_or_create_device_keys(dir: &Path, vault_id: &str) -> ApiResult<Zeroizing<Vec<u8>>> {
    checked(vault_id)?;
    if let Some(k) = devkeys::load(dir, vault_id).map_err(keys_error)? {
        return Ok(k);
    }
    let keys = Zeroizing::new(keylet_ffi::generate_device_keys()?);
    std::fs::create_dir_all(dir)?;
    devkeys::save(dir, vault_id, &keys).map_err(keys_error)?;
    Ok(keys)
}

/// True when the keys sit in the private-file fallback because this system has no keyring.
pub fn device_keys_in_file(dir: &Path, vault_id: &str) -> bool {
    devkeys::plain_file_in_use(dir, vault_id)
}

fn quick_state_path(dir: &Path, vault_id: &str) -> ApiResult<PathBuf> {
    checked(vault_id)?;
    Ok(dir.join(format!(".keylet-quick-state-{vault_id}.json")))
}

/// The methods turned on for this vault. A missing or unreadable file means none.
pub fn enabled_quick(dir: &Path, vault_id: &str) -> Vec<QuickMethodId> {
    quick_state_path(dir, vault_id)
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn set_enabled_quick(dir: &Path, vault_id: &str, methods: &[QuickMethodId]) -> ApiResult<()> {
    let path = quick_state_path(dir, vault_id)?;
    if methods.is_empty() {
        let _ = std::fs::remove_file(path);
        return Ok(());
    }
    let json = serde_json::to_vec(methods).map_err(|e| ApiError::internal(e.to_string()))?;
    write_atomic(&path, &json)?;
    Ok(())
}

fn pw_boot_path(dir: &Path, vault_id: &str) -> ApiResult<PathBuf> {
    checked(vault_id)?;
    Ok(dir.join(format!(".keylet-pw-boot-{vault_id}.json")))
}

/// The boot time (Unix ms) at which the master password was last typed correctly on this computer,
/// or `None` (never recorded, unreadable). Not a secret: it says when Windows started.
pub fn password_boot(dir: &Path, vault_id: &str) -> Option<i64> {
    let bytes = std::fs::read(pw_boot_path(dir, vault_id).ok()?).ok()?;
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()?
        .get("bootMs")?
        .as_i64()
}

pub fn set_password_boot(dir: &Path, vault_id: &str, boot_ms: i64) -> ApiResult<()> {
    let json = serde_json::to_vec(&serde_json::json!({ "bootMs": boot_ms }))
        .map_err(|e| ApiError::internal(e.to_string()))?;
    write_atomic(&pw_boot_path(dir, vault_id)?, &json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_password_boot_time_round_trips_and_a_bad_id_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(password_boot(dir.path(), ID), None);
        set_password_boot(dir.path(), ID, 1_700_000_000_123).unwrap();
        assert_eq!(password_boot(dir.path(), ID), Some(1_700_000_000_123));
        std::fs::write(
            dir.path().join(format!(".keylet-pw-boot-{ID}.json")),
            b"junk",
        )
        .unwrap();
        assert_eq!(password_boot(dir.path(), ID), None);
        assert!(set_password_boot(dir.path(), "../x", 1).is_err());
    }

    const ID: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn device_keys_are_made_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let a = load_or_create_device_keys(dir.path(), ID).unwrap();
        let b = load_or_create_device_keys(dir.path(), ID).unwrap();
        assert_eq!(a.len(), 96);
        assert_eq!(*a, *b);
    }

    #[test]
    fn rejects_a_vault_id_that_is_a_path() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_or_create_device_keys(dir.path(), "../evil").is_err());
        assert!(enabled_quick(dir.path(), "../evil").is_empty());
    }

    #[test]
    fn quick_state_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        assert!(enabled_quick(dir.path(), ID).is_empty());
        set_enabled_quick(
            dir.path(),
            ID,
            &[QuickMethodId::Hello, QuickMethodId::Session],
        )
        .unwrap();
        assert_eq!(
            enabled_quick(dir.path(), ID),
            vec![QuickMethodId::Hello, QuickMethodId::Session]
        );
        set_enabled_quick(dir.path(), ID, &[]).unwrap();
        assert!(enabled_quick(dir.path(), ID).is_empty());
    }
}

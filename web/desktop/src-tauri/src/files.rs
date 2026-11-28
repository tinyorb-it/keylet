//! Small files next to the vault: this device's keys (ADR 0003 section 1) and the list of enabled
//! quick-unlock methods. Both are named by the vault id, which is checked first (no path tricks).

use crate::dto::QuickMethodId;
use crate::error::{ApiError, ApiResult};
use keylet_platform::quick::{validate_vault_id, write_atomic};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const DEVICE_KEYS_LEN: usize = 96;

fn checked(vault_id: &str) -> ApiResult<()> {
    validate_vault_id(vault_id).map_err(|_| ApiError::internal("bad vault id"))
}

pub fn device_keys_path(dir: &Path, vault_id: &str) -> ApiResult<PathBuf> {
    checked(vault_id)?;
    Ok(dir.join(format!(".tuck-device-keys-{vault_id}.bin")))
}

/// This device's 96-byte key blob for the vault, made and saved on first use (0600, atomic).
///
/// TODO(device-keys): wrap this file with DPAPI / the Secret Service like the quick-unlock blobs.
/// Today it is a plain 0600 file in the vault folder, as the ADRs leave the desktop storage open.
pub fn load_or_create_device_keys(dir: &Path, vault_id: &str) -> ApiResult<Zeroizing<Vec<u8>>> {
    let path = device_keys_path(dir, vault_id)?;
    match std::fs::read(&path) {
        Ok(b) if b.len() == DEVICE_KEYS_LEN => return Ok(Zeroizing::new(b)),
        Ok(_) => return Err(ApiError::internal("The device key file is damaged.")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let keys = Zeroizing::new(tuck_ffi::generate_device_keys()?);
    std::fs::create_dir_all(dir)?;
    write_atomic(&path, &keys)?;
    Ok(keys)
}

fn quick_state_path(dir: &Path, vault_id: &str) -> ApiResult<PathBuf> {
    checked(vault_id)?;
    Ok(dir.join(format!(".tuck-quick-state-{vault_id}.json")))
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

#[cfg(test)]
mod tests {
    use super::*;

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

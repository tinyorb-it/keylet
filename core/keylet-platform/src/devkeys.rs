//! This device's keys for a vault (ADR 0003 section 1, ADR 0007 section 5a): the 96-byte secret blob
//! from `generate_device_keys`, kept in the platform's secure store, never in a plain file when a
//! store exists.
//!
//! - **Windows:** `<dir>/.keylet-device-keys-<vault_id>.bin` = `0x01 || u16be len || DPAPI(keys)`
//!   (user scope, no UI), the same layout as the quick-unlock `session` blob. A raw 96-byte file
//!   is never accepted on Windows.
//! - **Linux:** a Secret Service item `{app: "app.keylet.Keylet", vault, kind: "device-keys"}` (the
//!   Secret portal in a Flatpak). With no Secret Service the keys fall back to a 0600 file at the
//!   same path holding the raw keys; [`plain_file_in_use`] says so, and Settings warns.
//! - **Other systems (development only):** the same 0600 raw file.

use crate::quick::{decode_session, validate_vault_id, write_atomic};
use crate::{Error, Result};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Size of the device-key secret blob.
pub const KEYS_LEN: usize = 96;

/// `<dir>/.keylet-device-keys-<vault_id>.bin` (checks the vault id first, so no path tricks).
pub fn file_path(dir: &Path, vault_id: &str) -> Result<PathBuf> {
    validate_vault_id(vault_id)?;
    Ok(dir.join(format!(".keylet-device-keys-{vault_id}.bin")))
}

fn check_len(keys: &[u8]) -> Result<()> {
    if keys.len() == KEYS_LEN {
        Ok(())
    } else {
        Err(Error::Invalidated)
    }
}

/// The keys for `vault_id`, or `None` if this device has none yet. A damaged store is
/// [`Error::Invalidated`] (the caller must not silently replace keys that may still matter).
pub fn load(dir: &Path, vault_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let path = file_path(dir, vault_id)?;
    #[cfg(target_os = "linux")]
    if let Some(k) = keyring::load(vault_id)? {
        check_len(&k)?;
        return Ok(Some(k));
    }
    let raw = match std::fs::read(&path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    // On Windows a raw 96-byte file is never accepted (no old builds wrote one): only the DPAPI blob.
    let keys = if cfg!(not(windows)) && raw.len() == KEYS_LEN {
        // A plain file: a development machine or a Linux box with no keyring.
        let keys = raw;
        migrate(dir, vault_id, &keys);
        keys
    } else {
        #[cfg(windows)]
        {
            let wrapped = decode_session(&raw)?;
            crate::quick::dpapi_unprotect(wrapped)?
        }
        #[cfg(not(windows))]
        {
            let _ = decode_session(&raw)?;
            return Err(Error::Invalidated);
        }
    };
    check_len(&keys)?;
    Ok(Some(keys))
}

/// Moves a plain file into the secure store where one exists (best effort, never fails a load).
fn migrate(dir: &Path, vault_id: &str, keys: &[u8]) {
    #[cfg(any(windows, target_os = "linux"))]
    {
        let _ = save(dir, vault_id, keys);
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (dir, vault_id, keys);
    }
}

/// Saves the keys (replacing any earlier ones) in the best store this system has.
pub fn save(dir: &Path, vault_id: &str, keys: &[u8]) -> Result<()> {
    let path = file_path(dir, vault_id)?;
    check_len(keys)?;
    #[cfg(windows)]
    {
        let wrapped = crate::quick::dpapi_protect(keys)?;
        write_atomic(&path, &crate::quick::encode_session(&wrapped)?)
    }
    #[cfg(target_os = "linux")]
    {
        match keyring::save(vault_id, keys) {
            Ok(()) => {
                let _ = std::fs::remove_file(&path);
                Ok(())
            }
            // No Secret Service (a bare window manager): the 0600 file is the fallback.
            Err(_) => write_atomic(&path, keys),
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        write_atomic(&path, keys)
    }
}

/// Removes the keys from every store (a vault that was never finished, or removed).
pub fn delete(dir: &Path, vault_id: &str) -> Result<()> {
    let path = file_path(dir, vault_id)?;
    #[cfg(target_os = "linux")]
    let _ = keyring::delete(vault_id);
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// True on Linux when the keys sit in the 0600 fallback file because no keyring answered.
/// Settings shows "Your system has no keyring; device keys are stored in a private file."
pub fn plain_file_in_use(dir: &Path, vault_id: &str) -> bool {
    cfg!(target_os = "linux")
        && file_path(dir, vault_id)
            .and_then(|p| std::fs::metadata(p).map_err(Into::into))
            .is_ok_and(|m| m.len() == KEYS_LEN as u64)
}

/// Attributes of the Secret Service item: `{app, vault, kind: "device-keys"}`.
pub fn keyring_attributes(vault_id: &str) -> [(&'static str, String); 3] {
    [
        ("app", crate::quick::KEYRING_APP.into()),
        ("vault", vault_id.into()),
        ("kind", "device-keys".into()),
    ]
}

#[cfg(target_os = "linux")]
mod keyring {
    use super::keyring_attributes;
    use crate::{Error, Result};
    use std::future::Future;
    use zeroize::Zeroizing;

    const LABEL: &str = "Keylet device keys";

    fn run<T: Send>(f: impl Future<Output = Result<T>> + Send) -> Result<T> {
        std::thread::scope(|s| {
            s.spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(Error::Io)?
                    .block_on(f)
            })
            .join()
            .unwrap_or_else(|_| Err(Error::Platform("keyring thread panicked".into())))
        })
    }

    fn kr<E: std::fmt::Display>(e: E) -> Error {
        Error::Platform(format!("keyring: {e}"))
    }

    /// `Ok(None)` when no keyring answers or the item is missing.
    pub fn load(vault_id: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let attrs = keyring_attributes(vault_id);
        let found = run(async move {
            let Ok(ring) = oo7::Keyring::new().await else {
                return Ok(None);
            };
            ring.unlock().await.map_err(kr)?;
            let items = ring.search_items(&attrs).await.map_err(kr)?;
            let Some(item) = items.first() else {
                return Ok(None);
            };
            Ok(Some(Zeroizing::new(
                item.secret().await.map_err(kr)?.to_vec(),
            )))
        });
        // A locked or broken keyring is "not here": the file fallback is then tried.
        Ok(found.unwrap_or(None))
    }

    pub fn save(vault_id: &str, keys: &[u8]) -> Result<()> {
        let attrs = keyring_attributes(vault_id);
        let keys = Zeroizing::new(keys.to_vec());
        run(async move {
            let ring = oo7::Keyring::new().await.map_err(kr)?;
            ring.unlock().await.map_err(kr)?;
            ring.create_item(LABEL, &attrs, keys, true)
                .await
                .map_err(kr)
        })
    }

    pub fn delete(vault_id: &str) -> Result<()> {
        let attrs = keyring_attributes(vault_id);
        run(async move {
            let ring = oo7::Keyring::new().await.map_err(kr)?;
            ring.delete(&attrs).await.map_err(kr)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VID: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

    #[test]
    fn rejects_bad_vault_ids_and_sizes() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            load(dir.path(), "../evil"),
            Err(Error::InvalidVaultId)
        ));
        assert!(save(dir.path(), "../evil", &[0; KEYS_LEN]).is_err());
        assert!(matches!(
            save(dir.path(), VID, &[0; 10]),
            Err(Error::Invalidated)
        ));
    }

    #[test]
    fn path_is_named_by_the_vault_id() {
        let p = file_path(Path::new("d"), VID).unwrap();
        assert_eq!(
            p,
            Path::new("d").join(format!(".keylet-device-keys-{VID}.bin"))
        );
    }

    // On macOS (and a Linux box without a keyring) the store is the 0600 file, so the whole
    // lifecycle runs here. A Linux machine with a keyring uses the keyring instead; the lifecycle
    // is the same.
    #[cfg(not(any(windows, target_os = "linux")))]
    #[test]
    fn file_store_round_trips_with_0600_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(dir.path(), VID).unwrap().is_none());
        let keys = [7u8; KEYS_LEN];
        save(dir.path(), VID, &keys).unwrap();
        assert_eq!(&**load(dir.path(), VID).unwrap().unwrap(), &keys);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(file_path(dir.path(), VID).unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(!plain_file_in_use(dir.path(), VID), "only Linux warns");
        delete(dir.path(), VID).unwrap();
        assert!(load(dir.path(), VID).unwrap().is_none());
        delete(dir.path(), VID).unwrap();
    }

    #[test]
    fn a_damaged_file_is_invalidated_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(file_path(dir.path(), VID).unwrap(), b"junk").unwrap();
        assert!(matches!(load(dir.path(), VID), Err(Error::Invalidated)));
    }

    #[test]
    fn wrapped_layout_matches_the_session_blob() {
        let b = crate::quick::encode_session(&[1, 2, 3]).unwrap();
        assert_eq!(b, [1, 0, 3, 1, 2, 3]);
        assert_eq!(decode_session(&b).unwrap(), &[1, 2, 3]);
    }
}

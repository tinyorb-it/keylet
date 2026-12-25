//! This device's post-quantum seeds (ADR 0013 C10) as the core's [`PqKeyStore`], kept by
//! `keylet_platform::pqkeys` next to the device keys: DPAPI blobs on Windows, the same as the
//! device keys there.
//!
//! Only a real keystore makes seeds. That is Windows (DPAPI), Linux with a Secret Service (the
//! seeds are keyring items, as the device keys; ADR 0013 build note 3e-4), and macOS debug builds,
//! which are for development only and keep 0600 files like their device keys. A Linux system with
//! no Secret Service keeps files and counts as no keystore: an upgrade there says "no secure
//! keystore".

use keylet_ffi::{KeyletError, PqKeySlot, PqKeyStore};
use keylet_platform::pqkeys::{self, Slot};
use std::path::PathBuf;
use std::sync::Mutex;

/// Whether this system's store counts as a real keystore.
pub fn real() -> bool {
    pqkeys::secure() || cfg!(all(target_os = "macos", debug_assertions))
}

fn slot(s: PqKeySlot) -> Slot {
    match s {
        PqKeySlot::MlDsaSeed => Slot::MlDsa,
        PqKeySlot::XWingSeed => Slot::XWing,
    }
}

fn err(e: keylet_platform::Error) -> KeyletError {
    match e {
        keylet_platform::Error::Occupied => KeyletError::InvalidInput {
            message: "key slot already holds a seed".into(),
        },
        other => KeyletError::Io {
            message: other.to_string(),
        },
    }
}

/// The seeds for one vault (or one joiner, under a pending name until it knows the vault id).
pub struct DesktopPqKeyStore {
    dir: PathBuf,
    ns: Mutex<String>,
    real: bool,
}

impl DesktopPqKeyStore {
    /// The seeds of the vault `vault_id` in `dir`.
    pub fn for_vault(dir: PathBuf, vault_id: &str) -> Self {
        Self {
            dir,
            ns: Mutex::new(vault_id.to_owned()),
            real: real(),
        }
    }

    /// A joiner's seeds under a fresh pending name; earlier pending seeds in `dir` are deleted.
    pub fn pending(dir: PathBuf) -> Result<Self, KeyletError> {
        pqkeys::delete_pending(&dir);
        Ok(Self {
            ns: Mutex::new(pqkeys::pending_ns().map_err(err)?),
            dir,
            real: real(),
        })
    }

    /// Tests: the same store, saying it is (not) a real keystore.
    #[cfg(test)]
    pub fn with_real(mut self, real: bool) -> Self {
        self.real = real;
        self
    }

    fn ns(&self) -> String {
        self.ns.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// After a join: moves the pending seeds under the vault id and keeps using them there.
    pub fn adopt(&self, vault_id: &str) -> Result<(), KeyletError> {
        let mut ns = self.ns.lock().unwrap_or_else(|e| e.into_inner());
        if *ns != vault_id {
            pqkeys::adopt(&self.dir, &ns, vault_id).map_err(err)?;
            vault_id.clone_into(&mut ns);
        }
        Ok(())
    }

    /// Deletes both seeds (a join that failed or was cancelled).
    pub fn discard(&self) {
        let _ = pqkeys::delete(&self.dir, &self.ns());
    }
}

impl PqKeyStore for DesktopPqKeyStore {
    fn is_real_keystore(&self) -> bool {
        self.real
    }

    fn load(&self, s: PqKeySlot) -> Result<Option<Vec<u8>>, KeyletError> {
        Ok(pqkeys::load(&self.dir, &self.ns(), slot(s))
            .map_err(err)?
            .map(|v| v.to_vec()))
    }

    fn store(&self, s: PqKeySlot, secret: Vec<u8>) -> Result<(), KeyletError> {
        let secret = zeroize::Zeroizing::new(secret);
        pqkeys::store(&self.dir, &self.ns(), slot(s), &secret).map_err(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // One id per test: on Linux every test shares the keyring of the session.
    #[test]
    fn round_trip_and_no_overwrite() {
        const VID: &str = "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
        let dir = tempfile::tempdir().unwrap();
        let s = DesktopPqKeyStore::for_vault(dir.path().to_path_buf(), VID);
        assert_eq!(s.load(PqKeySlot::MlDsaSeed).unwrap(), None);
        s.store(PqKeySlot::MlDsaSeed, vec![7; 32]).unwrap();
        assert_eq!(s.load(PqKeySlot::MlDsaSeed).unwrap(), Some(vec![7; 32]));
        assert_eq!(s.load(PqKeySlot::XWingSeed).unwrap(), None);
        assert!(matches!(
            s.store(PqKeySlot::MlDsaSeed, vec![8; 32]),
            Err(KeyletError::InvalidInput { .. })
        ));
        assert_eq!(s.load(PqKeySlot::MlDsaSeed).unwrap(), Some(vec![7; 32]));
        // A second handle on the same vault sees the same seed.
        let again = DesktopPqKeyStore::for_vault(dir.path().to_path_buf(), VID);
        assert_eq!(again.load(PqKeySlot::MlDsaSeed).unwrap(), Some(vec![7; 32]));
        assert_eq!(s.is_real_keystore(), real());
        s.discard();
    }

    #[test]
    fn a_pending_store_moves_under_the_vault_id_or_is_discarded() {
        const VID: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";
        let dir = tempfile::tempdir().unwrap();
        let p = DesktopPqKeyStore::pending(dir.path().to_path_buf()).unwrap();
        p.store(PqKeySlot::XWingSeed, vec![1; 32]).unwrap();
        p.adopt(VID).unwrap();
        assert_eq!(p.load(PqKeySlot::XWingSeed).unwrap(), Some(vec![1; 32]));
        let v = DesktopPqKeyStore::for_vault(dir.path().to_path_buf(), VID);
        assert_eq!(v.load(PqKeySlot::XWingSeed).unwrap(), Some(vec![1; 32]));

        let q = DesktopPqKeyStore::pending(dir.path().to_path_buf()).unwrap();
        q.store(PqKeySlot::MlDsaSeed, vec![2; 32]).unwrap();
        q.discard();
        assert_eq!(q.load(PqKeySlot::MlDsaSeed).unwrap(), None);
        v.discard();
    }
}

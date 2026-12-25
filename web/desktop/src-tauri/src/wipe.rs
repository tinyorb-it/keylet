//! The Windows half of "remove and wipe" (ADR 0008 section 3, step 2).
//!
//! The core deletes the vault database and its SQLite side files, then calls [`Eraser`] with the
//! vault id. The eraser deletes what lives outside the database:
//!
//! - **the Windows Hello key credential** (`KeyCredentialManager.DeleteAsync`). Its key is
//!   deterministic: while the credential exists, a copied quick-unlock blob still opens. Deleting
//!   only the wrapped blob is not enough (ADR 0008 review S1), so the credential goes first and a
//!   second look checks it is really gone;
//! - the quick-unlock blobs (Windows Hello, Windows sign-in) and the file that says which are on;
//! - the DPAPI device-key file;
//! - the favicon cache;
//! - the extension pairing (`ext-paired.json`), its key (`ext-key.bin`) and usage counters;
//! - the "password typed since boot" file, and anything else Keylet named after this vault;
//! - on Linux, last, everything of this vault in the login keyring (ADR 0013, roadmap 1.4e).
//!
//! The wrap headers (`wrap_pw`, `recovery_wrap`, `admin_wrap`), the generator history and the
//! Agent Bridge's records live inside the database, so they go with it. The Agent Bridge (ADR 0009,
//! built for Windows in `agents.rs`) keeps its agent list and its encrypted activity log only as
//! local-only vault records (CRYPTO 5.7) and its grants and connections only in memory, so the
//! eraser has nothing of its own to delete for it: `AppState::after_wipe` drops the in-memory half
//! (connections, prompts, grants), and `state/wipe_tests.rs` asserts that and that a new vault
//! starts with no agents.
//!
//! Every step is idempotent and a missing file is fine: the core runs the whole eraser again
//! from `wipe_this_device` if one step failed. A failure never stops the other steps. If the app
//! closes before that, the marker the core wrote (`.keylet-wipe-<id>`) is still in the folder, and
//! `AppState::resume_wipes` finishes the job at the next start ([`Eraser::resume`]).

use keylet_ffi::{KeyletError, WipeExecutor, wipe_marker};
use keylet_platform::quick::{Method, blob_path, validate_vault_id};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The Windows Hello key credential, behind a trait so the eraser is testable on a PC with no
/// Hello (and so a test can see which credential it was asked to delete).
pub trait HelloKey: Send + Sync {
    /// Deletes the credential called `credential_name`. Deleting one that doesn't exist is fine.
    /// `Err` carries a short reason, never a secret.
    fn delete(&self, credential_name: &str) -> Result<(), String>;
}

/// The name of this vault's Hello credential. It must stay equal to `credential_name` in
/// `keylet-platform` (`quick/windows.rs`), which names the credential when quick unlock is turned
/// on; a test below pins the format.
pub fn hello_credential_name(vault_id: &str) -> String {
    format!("Keylet-{vault_id}")
}

/// The real thing: Windows' `KeyCredentialManager`.
pub struct SystemHello;

#[cfg(windows)]
impl HelloKey for SystemHello {
    fn delete(&self, credential_name: &str) -> Result<(), String> {
        use windows::Security::Credentials::{KeyCredentialManager, KeyCredentialStatus};
        use windows::core::HSTRING;
        let name = HSTRING::from(credential_name);
        let deleted = KeyCredentialManager::DeleteAsync(&name).and_then(|op| op.join());
        // Hello isn't set up on this PC: there is no credential to keep, whatever the call said.
        let supported = KeyCredentialManager::IsSupportedAsync()
            .and_then(|op| op.join())
            .unwrap_or(false);
        if let Err(e) = deleted
            && supported
        {
            return Err(format!("delete: {e}"));
        }
        // A second look: the credential must not open any more. Opening doesn't prompt.
        if supported {
            let opened = KeyCredentialManager::OpenAsync(&name).and_then(|op| op.join());
            if let Ok(r) = opened
                && r.Status().is_ok_and(|s| s == KeyCredentialStatus::Success)
            {
                return Err("the credential still opens".to_owned());
            }
        }
        Ok(())
    }
}

#[cfg(not(windows))]
impl HelloKey for SystemHello {
    fn delete(&self, _credential_name: &str) -> Result<(), String> {
        Ok(())
    }
}

/// Deletes this device's local state for one vault.
pub struct Eraser {
    /// The vault's folder: device keys, quick-unlock blobs and state, extension files.
    dir: PathBuf,
    /// The favicon cache's folder (it lives in the app's cache folder, not in the vault's).
    icons_dir: PathBuf,
    hello: Arc<dyn HelloKey>,
}

/// The files the extension bridge keeps in the vault's folder (`keylet-ext-host` `ExtStore`, and
/// `ext-usage.json` from the app).
const EXTENSION_FILES: [&str; 3] = ["ext-paired.json", "ext-key.bin", "ext-usage.json"];

impl Eraser {
    pub fn new(dir: PathBuf, icons_dir: PathBuf, hello: Arc<dyn HelloKey>) -> Self {
        Self {
            dir,
            icons_dir,
            hello,
        }
    }

    /// Runs every step; returns the names of the steps that failed (empty = all gone).
    pub fn erase(&self, vault_id: &str, vault_path: &Path) -> Vec<String> {
        self.run(vault_id, Some(vault_path))
    }

    /// Finishes a wipe that an earlier run of the app started (its marker is still there).
    /// `vault_path`: only when no vault is there now. With another vault in the folder it is
    /// `None`, and only things named after `vault_id` go. The marker goes when all else is gone.
    pub fn resume(&self, vault_id: &str, vault_path: Option<&Path>) -> Vec<String> {
        if validate_vault_id(vault_id).is_err() {
            return vec!["bad vault id".to_owned()];
        }
        let mut failed = self.run(vault_id, vault_path);
        if failed.is_empty() {
            remove(
                &wipe_marker(&self.dir, vault_id),
                "wipe marker",
                &mut failed,
            );
        }
        failed
    }

    /// A wipe ran while keys of `vault_id` were being saved, so they may be new: deletes the
    /// things named after it again. What is left is marked for the next start.
    pub fn finish(&self, vault_id: &str) -> Vec<String> {
        if validate_vault_id(vault_id).is_err() {
            return vec!["bad vault id".to_owned()];
        }
        let marker = wipe_marker(&self.dir, vault_id);
        // A marker that is there belongs to the wipe that wrote it, which may have more to do.
        let ours = !marker.exists();
        if ours {
            let _ = std::fs::write(&marker, b"");
        }
        let mut failed = self.run(vault_id, None);
        if ours && failed.is_empty() {
            remove(&marker, "wipe marker", &mut failed);
        }
        failed
    }

    fn run(&self, vault_id: &str, vault_path: Option<&Path>) -> Vec<String> {
        let mut failed: Vec<String> = Vec::new();
        self.named(vault_id, &mut failed);
        if let Some(p) = vault_path {
            self.shared(p, &mut failed);
        }
        // Last: it can take seconds, and an app that is killed meanwhile has deleted the rest.
        if keylet_platform::keyring_wipe::delete_vault(vault_id).is_err() {
            failed.push("login keyring".to_owned());
        }
        failed.sort();
        failed.dedup();
        failed
    }

    /// Everything outside the login keyring that carries this vault's id.
    fn named(&self, vault_id: &str, failed: &mut Vec<String>) {
        // The key first: with it gone, no copy of a Hello blob can be opened again.
        if self.hello.delete(&hello_credential_name(vault_id)).is_err() {
            failed.push("Windows Hello key".to_owned());
        }
        for (method, what) in [
            (Method::Hello, "Windows Hello unlock"),
            (Method::Session, "Windows sign-in unlock"),
        ] {
            match blob_path(&self.dir, method, vault_id) {
                Ok(p) => remove(&p, what, failed),
                Err(_) => failed.push(what.to_owned()),
            }
        }
        remove(
            &self
                .dir
                .join(format!(".keylet-quick-state-{vault_id}.json")),
            "quick unlock settings",
            failed,
        );
        remove(
            &self.dir.join(format!(".keylet-pw-boot-{vault_id}.json")),
            "password record",
            failed,
        );
        match keylet_platform::devkeys::file_path(&self.dir, vault_id) {
            Ok(p) => remove(&p, "device keys", failed),
            Err(_) => failed.push("device keys".to_owned()),
        }
        // Both post-quantum seeds (ADR 0013 C10); on Linux they are in the login keyring.
        if keylet_platform::pqkeys::delete_files(&self.dir, vault_id).is_err() {
            failed.push("post-quantum keys".to_owned());
        }
        // Anything else Keylet named after this vault in its folder, but not the marker that says
        // this wipe isn't finished.
        let marker = wipe_marker(&self.dir, vault_id);
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with(".keylet-") && n.contains(vault_id) && e.path() != marker {
                    remove(&e.path(), "device files", failed);
                }
            }
        }
    }

    /// What belongs to whichever vault is in the folder: only when that is the wiped one.
    fn shared(&self, vault_path: &Path, failed: &mut Vec<String>) {
        // The database again: the core did it, but a retry after a failed first run starts here.
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut p = vault_path.as_os_str().to_owned();
            p.push(suffix);
            remove(Path::new(&p), "vault file", failed);
        }
        for name in EXTENSION_FILES {
            remove(&self.dir.join(name), "extension pairing", failed);
        }
        match std::fs::remove_dir_all(&self.icons_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => failed.push("website icons".to_owned()),
        }
    }
}

/// The vault ids of the wipes that did not finish, from the markers in the vault's folder.
pub fn unfinished(dir: &Path) -> Vec<String> {
    let mut ids: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            Some(n.strip_prefix(".keylet-wipe-")?.to_owned())
        })
        .filter(|id| validate_vault_id(id).is_ok())
        .collect();
    ids.sort();
    ids
}

/// Deletes one file; a missing file is fine, anything else is a failure of step `what`.
fn remove(path: &Path, what: &str, failed: &mut Vec<String>) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => failed.push(what.to_owned()),
    }
}

impl WipeExecutor for Eraser {
    fn wipe(&self, vault_id: String, vault_path: String) -> Result<(), KeyletError> {
        validate_vault_id(&vault_id).map_err(|_| KeyletError::Internal {
            message: "bad vault id".into(),
        })?;
        let failed = self.erase(&vault_id, Path::new(&vault_path));
        if failed.is_empty() {
            Ok(())
        } else {
            Err(KeyletError::Io {
                message: format!("couldn't delete {}", failed.join(", ")),
            })
        }
    }
}

/// A stand-in for Windows Hello that records what it is asked to delete.
#[cfg(test)]
pub(crate) mod fake {
    use super::HelloKey;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct FakeHello {
        pub asked: Mutex<Vec<String>>,
        pub fail: bool,
    }
    impl HelloKey for FakeHello {
        fn delete(&self, credential_name: &str) -> Result<(), String> {
            self.asked.lock().unwrap().push(credential_name.to_owned());
            if self.fail { Err("no".into()) } else { Ok(()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeHello;
    use super::*;

    const ID: &str = "00112233445566778899aabbccddeeff";

    /// A vault folder with every file the app can leave behind for `ID`, and an unrelated file.
    fn litter(dir: &Path, icons: &Path) -> Vec<PathBuf> {
        let mut made = vec![
            dir.join("vault.keyletdb"),
            dir.join("vault.keyletdb-wal"),
            dir.join("vault.keyletdb-shm"),
            dir.join(format!(".keylet-device-keys-{ID}.bin")),
            dir.join(format!(".keylet-quick-hello-{ID}.bin")),
            dir.join(format!(".keylet-quick-session-{ID}.bin")),
            dir.join(format!(".keylet-quick-state-{ID}.json")),
            dir.join(format!(".keylet-pw-boot-{ID}.json")),
            dir.join(format!(".keylet-future-thing-{ID}.dat")),
            dir.join("ext-paired.json"),
            dir.join("ext-key.bin"),
            dir.join("ext-usage.json"),
            icons.join("0011.icon"),
            icons.join("check"),
        ];
        std::fs::create_dir_all(icons).unwrap();
        for p in &made {
            std::fs::write(p, b"secret").unwrap();
        }
        made.sort();
        made
    }

    #[test]
    fn the_credential_name_is_the_one_quick_unlock_makes() {
        assert_eq!(hello_credential_name(ID), format!("Keylet-{ID}"));
    }

    #[test]
    fn it_deletes_everything_and_deletes_the_hello_credential_by_name() {
        let d = tempfile::tempdir().unwrap();
        let icons = d.path().join("cache").join("site-icons");
        let vault = d.path().join("vault.keyletdb");
        let made = litter(d.path(), &icons);
        // Another vault's files and the settings stay.
        let other = d
            .path()
            .join(".keylet-device-keys-ffeeddccbbaa99887766554433221100.bin");
        std::fs::write(&other, b"x").unwrap();
        let hello = Arc::new(FakeHello::default());
        let e = Eraser::new(d.path().to_path_buf(), icons.clone(), hello.clone());
        e.wipe(ID.into(), vault.to_string_lossy().into_owned())
            .unwrap();
        for p in &made {
            assert!(!p.exists(), "{} is still there", p.display());
        }
        assert!(!icons.exists(), "the icon folder is gone");
        assert!(other.exists(), "another vault's files are not touched");
        assert_eq!(
            *hello.asked.lock().unwrap(),
            vec![format!("Keylet-{ID}")],
            "the Hello credential was deleted, by this vault's name"
        );
        // Again: nothing left, still fine (the core retries a failed run).
        e.wipe(ID.into(), vault.to_string_lossy().into_owned())
            .unwrap();
    }

    #[test]
    fn a_hello_failure_is_reported_and_the_rest_is_still_deleted() {
        let d = tempfile::tempdir().unwrap();
        let icons = d.path().join("site-icons");
        let vault = d.path().join("vault.keyletdb");
        let made = litter(d.path(), &icons);
        let hello = Arc::new(FakeHello {
            fail: true,
            ..FakeHello::default()
        });
        let e = Eraser::new(d.path().to_path_buf(), icons, hello);
        let err = e
            .wipe(ID.into(), vault.to_string_lossy().into_owned())
            .unwrap_err();
        assert!(
            matches!(&err, KeyletError::Io { message } if message.contains("Windows Hello key")),
            "{err:?}"
        );
        for p in &made {
            assert!(!p.exists(), "{} is still there", p.display());
        }
    }

    #[test]
    fn a_bad_vault_id_deletes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let hello = Arc::new(FakeHello::default());
        let e = Eraser::new(d.path().to_path_buf(), d.path().join("i"), hello.clone());
        assert!(e.wipe("../evil".into(), "x".into()).is_err());
        assert!(hello.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn resume_next_to_another_vault_touches_only_named_things_and_drops_the_marker() {
        let d = tempfile::tempdir().unwrap();
        let icons = d.path().join("site-icons");
        let made = litter(d.path(), &icons);
        let marker = wipe_marker(d.path(), ID);
        std::fs::write(&marker, b"").unwrap();
        let e = Eraser::new(
            d.path().to_path_buf(),
            icons,
            Arc::new(FakeHello::default()),
        );
        assert_eq!(e.resume(ID, None), Vec::<String>::new());
        for p in &made {
            let named = p.to_string_lossy().contains(ID);
            assert_eq!(p.exists(), !named, "{}", p.display());
        }
        assert!(!marker.exists());
    }

    #[test]
    fn a_resume_that_fails_keeps_the_marker_and_finish_keeps_one_it_did_not_write() {
        let d = tempfile::tempdir().unwrap();
        let eraser = |fail| {
            Eraser::new(
                d.path().to_path_buf(),
                d.path().join("i"),
                Arc::new(FakeHello {
                    fail,
                    ..FakeHello::default()
                }),
            )
        };
        let marker = wipe_marker(d.path(), ID);
        // `finish` writes the marker itself when keys may be left, and clears only its own.
        assert!(!eraser(true).finish(ID).is_empty());
        assert_eq!(unfinished(d.path()), vec![ID.to_owned()]);
        assert!(eraser(false).finish(ID).is_empty());
        assert!(marker.exists(), "the earlier wipe may have more to do");
        assert!(!eraser(true).resume(ID, None).is_empty());
        assert!(marker.exists());
        assert!(eraser(false).resume(ID, None).is_empty());
        assert!(eraser(false).finish(ID).is_empty());
        assert!(!marker.exists());
    }

    #[test]
    fn a_marker_with_a_bad_name_is_never_acted_on() {
        let d = tempfile::tempdir().unwrap();
        for n in [".keylet-wipe-", ".keylet-wipe-..", ".keylet-wipe-a b", "x"] {
            std::fs::write(d.path().join(n), b"").unwrap();
        }
        assert!(unfinished(d.path()).is_empty());
        assert!(unfinished(&d.path().join("missing")).is_empty());
    }

    /// On a PC with no Windows Hello (or with it), deleting a credential that was never made is
    /// not an error, and the real call path runs.
    #[cfg(windows)]
    #[test]
    fn the_real_hello_delete_accepts_a_credential_that_does_not_exist() {
        SystemHello
            .delete(&hello_credential_name("0123456789abcdef0123456789abcdef"))
            .unwrap();
    }
}

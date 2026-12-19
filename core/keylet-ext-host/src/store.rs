//! The app's static key (`ext-key.bin`) and the paired list (`ext-paired.json`), both 0600
//! (Windows: the per-user profile ACL). Same-user malware is out of scope (ADR 0006 section 2).

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

/// Serialises every read-modify-write of `ext-paired.json` in this process. Pairing (`add`),
/// Settings (`remove`) and the v2 pin (`pin_v2`, on a connection task) run on different threads;
/// without it a stale read could write a removed pairing back (ADR 0013 Phase 5 review, S1).
static LIST_LOCK: Mutex<()> = Mutex::new(());

fn list_lock() -> MutexGuard<'static, ()> {
    LIST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A browser the owner approved in the pairing dialog. The JSON keys match the Swift app's file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedBrowser {
    pub name: String,
    #[serde(rename = "pairedMs")]
    pub paired_ms: i64,
    /// The extension's static public key `E_s`, base64url without padding.
    #[serde(rename = "pub")]
    pub pub_key: String,
    /// This pairing has completed a v2 (hybrid) session, so `open` v1 from it is refused (ADR 0013
    /// Phase 5b). Written only after the extension's first valid v2 frame. Absent in files from
    /// before Phase 5b and while unpinned, so older pairings start unpinned.
    #[serde(default, skip_serializing_if = "is_false")]
    pub v2: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the key file is damaged")]
    BadKeyFile,
    #[error("could not write {0}")]
    Io(&'static str),
}

/// Base64url without padding (ADR 0006 section 3).
pub fn b64_encode(d: &[u8]) -> String {
    BASE64URL_NOPAD.encode(d)
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    BASE64URL_NOPAD.decode(s.as_bytes()).ok()
}

#[derive(Debug, Clone)]
pub struct ExtStore {
    dir: PathBuf,
    prefix: String,
}

impl ExtStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            prefix: String::new(),
        }
    }

    /// Test namespace (`NAME-ext-key.bin`); the caller applies `address::namespace_ok`.
    #[must_use]
    pub fn with_prefix(mut self, prefix: &str) -> Self {
        self.prefix = format!("{prefix}-");
        self
    }

    pub fn key_path(&self) -> PathBuf {
        self.dir.join(format!("{}ext-key.bin", self.prefix))
    }

    pub fn paired_path(&self) -> PathBuf {
        self.dir.join(format!("{}ext-paired.json", self.prefix))
    }

    /// The 32-byte app secret, made on first use.
    pub fn app_secret(&self) -> Result<Zeroizing<[u8; 32]>, StoreError> {
        if let Ok(existing) = std::fs::read(self.key_path()) {
            let existing = Zeroizing::new(existing);
            let arr: [u8; 32] = existing
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::BadKeyFile)?;
            return Ok(Zeroizing::new(arr));
        }
        let key = keylet_ext::StaticKey::generate().map_err(|_| StoreError::Io("key"))?;
        let bytes = key.to_bytes();
        write_atomically(&*bytes, &self.key_path())?;
        Ok(bytes)
    }

    pub fn paired(&self) -> Vec<PairedBrowser> {
        std::fs::read(self.paired_path())
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default()
    }

    pub fn is_paired(&self, pub_key: &[u8]) -> bool {
        self.find(pub_key).is_some()
    }

    /// The pairing for this extension key, if any.
    pub fn find(&self, pub_key: &[u8]) -> Option<PairedBrowser> {
        let k = b64_encode(pub_key);
        self.paired().into_iter().find(|p| p.pub_key == k)
    }

    /// Records that this pairing completed a v2 session (ADR 0013 Phase 5b). The caller does this
    /// only after the v2 confirmation, never for an unauthenticated peer. Writes only when the
    /// pairing exists and was not pinned; a removed pairing stays removed.
    pub fn pin_v2(&self, pub_key: &[u8]) -> Result<(), StoreError> {
        let k = b64_encode(pub_key);
        let _guard = list_lock();
        let mut list = self.paired();
        let Some(p) = list.iter_mut().find(|p| p.pub_key == k) else {
            return Ok(());
        };
        if p.v2 {
            return Ok(());
        }
        p.v2 = true;
        self.save(&list)
    }

    pub fn add(&self, pub_key: &[u8], name: &str, at_ms: i64) -> Result<(), StoreError> {
        let k = b64_encode(pub_key);
        let _guard = list_lock();
        let mut list: Vec<_> = self
            .paired()
            .into_iter()
            .filter(|p| p.pub_key != k)
            .collect();
        list.push(PairedBrowser {
            name: name.to_owned(),
            paired_ms: at_ms,
            pub_key: k,
            v2: false,
        });
        self.save(&list)
    }

    pub fn remove(&self, pub_key: &str) -> Result<(), StoreError> {
        let _guard = list_lock();
        let list: Vec<_> = self
            .paired()
            .into_iter()
            .filter(|p| p.pub_key != pub_key)
            .collect();
        self.save(&list)
    }

    fn save(&self, list: &[PairedBrowser]) -> Result<(), StoreError> {
        let data = serde_json::to_vec(list).map_err(|_| StoreError::Io("list"))?;
        write_atomically(&data, &self.paired_path())
    }
}

/// Writes a new 0600 temp file next to `path`, syncs it and renames it over `path`.
pub(crate) fn write_atomically(data: &[u8], path: &Path) -> Result<(), StoreError> {
    let err = StoreError::Io("file");
    let dir = path.parent().ok_or(StoreError::Io("dir"))?;
    std::fs::create_dir_all(dir).map_err(|_| StoreError::Io("dir"))?;
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| StoreError::Io("random"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("f");
    let tmp = dir.join(format!(".{name}.{}.tmp", b64_encode(&rnd)));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_and_list_round_trip_0600() {
        let dir = tempfile::tempdir().unwrap();
        let s = ExtStore::new(dir.path().join("bridge"));
        let k1 = s.app_secret().unwrap();
        assert_eq!(*k1, *s.app_secret().unwrap());
        s.add(&[7; 32], "Yab", 1234).unwrap();
        s.add(&[7; 32], "Yab2", 5678).unwrap();
        assert!(s.is_paired(&[7; 32]));
        assert!(!s.is_paired(&[8; 32]));
        assert_eq!(s.paired().len(), 1);
        // Same bytes as the Swift app's sorted-keys JSON.
        let raw = std::fs::read_to_string(s.paired_path()).unwrap();
        assert!(
            raw.starts_with(r#"[{"name":"Yab2","pairedMs":5678,"pub":""#),
            "{raw}"
        );
        #[cfg(unix)]
        for p in [s.key_path(), s.paired_path()] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        s.remove(&b64_encode(&[7; 32])).unwrap();
        assert!(s.paired().is_empty());
    }

    #[test]
    fn v2_pin_is_stored_on_the_pairing_and_old_files_load_unpinned() {
        let dir = tempfile::tempdir().unwrap();
        let s = ExtStore::new(dir.path());
        // A file written before Phase 5b (no "v2" key): loads unpinned.
        let old = format!(
            r#"[{{"name":"Yab","pairedMs":5,"pub":"{}"}}]"#,
            b64_encode(&[7; 32])
        );
        std::fs::write(s.paired_path(), &old).unwrap();
        assert!(!s.find(&[7; 32]).unwrap().v2);
        // Saving an unpinned list keeps the old bytes (the Swift app reads the same file).
        s.add(&[8; 32], "Ice", 6).unwrap();
        assert!(
            !std::fs::read_to_string(s.paired_path())
                .unwrap()
                .contains("v2")
        );
        s.pin_v2(&[7; 32]).unwrap();
        assert!(s.find(&[7; 32]).unwrap().v2);
        assert!(!s.find(&[8; 32]).unwrap().v2);
        let raw = std::fs::read_to_string(s.paired_path()).unwrap();
        assert!(
            raw.contains(r#""pub":""#) && raw.contains(r#","v2":true}"#),
            "{raw}"
        );
        // Pinning an unknown key adds nothing.
        s.pin_v2(&[9; 32]).unwrap();
        assert_eq!(s.paired().len(), 2);
        // Unpairing removes the pin with the pairing; pairing again starts unpinned.
        s.remove(&b64_encode(&[7; 32])).unwrap();
        assert!(s.find(&[7; 32]).is_none());
        s.add(&[7; 32], "Yab", 7).unwrap();
        assert!(!s.find(&[7; 32]).unwrap().v2);
    }

    /// ADR 0013 Phase 5 review, S1: `pin_v2` runs on a connection task while Settings removes
    /// another pairing. Without one lock around each read-modify-write of the list, the pin's
    /// stale read brought the removed pairing back.
    #[test]
    fn concurrent_pin_and_remove_never_resurrect_a_pairing() {
        let dir = tempfile::tempdir().unwrap();
        let s = ExtStore::new(dir.path());
        for _ in 0..300 {
            s.add(&[1; 32], "Gone", 1).unwrap();
            s.add(&[2; 32], "Kept", 2).unwrap();
            let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
            let (s1, g1) = (s.clone(), gate.clone());
            let pin = std::thread::spawn(move || {
                g1.wait();
                s1.pin_v2(&[2; 32]).unwrap();
            });
            gate.wait();
            s.remove(&b64_encode(&[1; 32])).unwrap();
            pin.join().unwrap();
            assert!(s.find(&[1; 32]).is_none(), "a removed pairing came back");
            assert!(s.find(&[2; 32]).unwrap().v2);
            s.remove(&b64_encode(&[2; 32])).unwrap();
        }
    }

    #[test]
    fn bad_key_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let s = ExtStore::new(dir.path());
        std::fs::write(s.key_path(), [1u8; 5]).unwrap();
        assert!(matches!(s.app_secret(), Err(StoreError::BadKeyFile)));
    }

    #[test]
    fn base64url_rules() {
        assert_eq!(b64_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(b64_decode("-_8"), Some(vec![0xfb, 0xff]));
        assert!(b64_decode("-_8=").is_none());
        assert!(b64_decode("a+b").is_none());
    }
}

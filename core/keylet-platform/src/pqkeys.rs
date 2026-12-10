//! This device's two post-quantum seeds for a vault (ADR 0013 C10): ξ for ML-DSA-65 and the seed
//! of the q-chain X-Wing key, 32 bytes each, one file per seed next to the device keys.
//!
//! - **Windows:** `<dir>/.keylet-pq-<slot>-<ns>.bin` = `0x01 || u16be len || DPAPI(seed)` (user
//!   scope, no UI), the same layout and protection as the device keys ([`crate::devkeys`]). A raw
//!   seed file is never accepted on Windows.
//! - **Other systems:** the same path holding the raw 32 bytes, 0600. Only Windows counts this
//!   store as a secure keystore ([`SECURE`]); the app decides what to do elsewhere.
//!
//! `ns` is the vault id, or a `pending-<32 hex>` name for a joiner that doesn't know the vault id
//! yet ([`pending_ns`]); [`adopt`] moves the seeds under the vault id after the join.
//!
//! A seed is never overwritten: [`store`] writes a temp file and links it into place, which fails
//! if the slot is full, so a crash can't leave half a seed and a race can't replace one.

use crate::quick::{decode_session, validate_vault_id};
use crate::{Error, Result};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Size of each seed.
pub const SEED_LEN: usize = 32;

/// True where this store is OS-protected (DPAPI). Elsewhere it is a plain 0600 file.
pub const SECURE: bool = cfg!(windows);

/// Which seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// ξ, the ML-DSA-65 signing seed.
    MlDsa,
    /// The seed of the post-quantum chain X-Wing key.
    XWing,
}

impl Slot {
    pub const ALL: [Slot; 2] = [Slot::MlDsa, Slot::XWing];

    pub fn as_str(self) -> &'static str {
        match self {
            Slot::MlDsa => "mldsa",
            Slot::XWing => "xwing",
        }
    }
}

const PENDING: &str = "pending-";

/// A vault id, or `pending-` followed by 32 lowercase hex characters.
pub fn validate_ns(ns: &str) -> Result<()> {
    validate_vault_id(ns.strip_prefix(PENDING).unwrap_or(ns))
}

/// A fresh `pending-<32 hex>` name for a joiner's seeds.
pub fn pending_ns() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| Error::Platform("no random source".into()))?;
    let mut s = String::from(PENDING);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    Ok(s)
}

/// `<dir>/.keylet-pq-<slot>-<ns>.bin` (checks `ns` first, so no path tricks).
pub fn file_path(dir: &Path, ns: &str, slot: Slot) -> Result<PathBuf> {
    validate_ns(ns)?;
    Ok(dir.join(format!(".keylet-pq-{}-{ns}.bin", slot.as_str())))
}

/// The seed in `slot`, or `None` if it is empty. A damaged file is [`Error::Invalidated`] (never
/// replaced: the seed may still matter).
pub fn load(dir: &Path, ns: &str, slot: Slot) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let path = file_path(dir, ns, slot)?;
    let raw = match std::fs::read(&path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let seed = unwrap(&raw)?;
    if seed.len() != SEED_LEN {
        return Err(Error::Invalidated);
    }
    Ok(Some(seed))
}

#[cfg(windows)]
fn unwrap(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    crate::quick::dpapi_unprotect(decode_session(raw)?)
}

#[cfg(not(windows))]
fn unwrap(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if raw.len() == SEED_LEN {
        Ok(Zeroizing::new(raw.to_vec()))
    } else {
        // A Windows blob copied here, or junk.
        let _ = decode_session(raw);
        Err(Error::Invalidated)
    }
}

#[cfg(windows)]
fn wrap(seed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let w = crate::quick::dpapi_protect(seed)?;
    Ok(Zeroizing::new(crate::quick::encode_session(&w)?))
}

#[cfg(not(windows))]
fn wrap(seed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(seed.to_vec()))
}

/// Writes `seed` into an empty slot. A full slot is [`Error::Occupied`] and is left as it is.
pub fn store(dir: &Path, ns: &str, slot: Slot, seed: &[u8]) -> Result<()> {
    let path = file_path(dir, ns, slot)?;
    if seed.len() != SEED_LEN {
        return Err(Error::Invalidated);
    }
    if path.exists() {
        return Err(Error::Occupied);
    }
    let bytes = wrap(seed)?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let r = write_new(&tmp, &bytes).and_then(|()| link_new(&tmp, &path));
    let _ = std::fs::remove_file(&tmp);
    r
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Links `from` to `to`, failing with [`Error::Occupied`] if `to` exists (never replaces it).
fn link_new(from: &Path, to: &Path) -> Result<()> {
    match std::fs::hard_link(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::Occupied),
        Err(e) => Err(e.into()),
    }
}

/// Moves the seeds of `from` (a pending name) under `to` (the vault id). A slot already full
/// under `to` is [`Error::Occupied`]: nothing there is replaced, and `from` keeps its seed.
pub fn adopt(dir: &Path, from: &str, to: &str) -> Result<()> {
    for slot in Slot::ALL {
        let src = file_path(dir, from, slot)?;
        let dst = file_path(dir, to, slot)?;
        if !src.exists() {
            continue;
        }
        link_new(&src, &dst)?;
        std::fs::remove_file(&src)?;
    }
    Ok(())
}

/// Deletes both seeds of `ns` (a removed device, a join that failed). Missing files are fine.
pub fn delete(dir: &Path, ns: &str) -> Result<()> {
    for slot in Slot::ALL {
        match std::fs::remove_file(file_path(dir, ns, slot)?) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Deletes every pending joiner's seeds in `dir` (left by a pairing that never finished).
pub fn delete_pending(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with(".keylet-pq-") && n.contains(PENDING) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VID: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

    #[test]
    fn round_trip_never_overwrites_and_delete_clears_both() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        assert!(load(d, VID, Slot::MlDsa).unwrap().is_none());
        store(d, VID, Slot::MlDsa, &[1; 32]).unwrap();
        store(d, VID, Slot::XWing, &[2; 32]).unwrap();
        assert_eq!(&**load(d, VID, Slot::MlDsa).unwrap().unwrap(), &[1; 32]);
        assert_eq!(&**load(d, VID, Slot::XWing).unwrap().unwrap(), &[2; 32]);
        assert!(matches!(
            store(d, VID, Slot::MlDsa, &[9; 32]),
            Err(Error::Occupied)
        ));
        assert_eq!(
            &**load(d, VID, Slot::MlDsa).unwrap().unwrap(),
            &[1; 32],
            "the first seed stays"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(file_path(d, VID, Slot::XWing).unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }
        let leftovers: Vec<_> = std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no temp files are left");
        delete(d, VID).unwrap();
        assert!(load(d, VID, Slot::MlDsa).unwrap().is_none());
        assert!(load(d, VID, Slot::XWing).unwrap().is_none());
        delete(d, VID).unwrap();
    }

    #[test]
    fn bad_names_sizes_and_damage_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        assert!(matches!(
            load(d, "../x", Slot::MlDsa),
            Err(Error::InvalidVaultId)
        ));
        assert!(validate_ns("pending-../x").is_err());
        assert!(store(d, VID, Slot::MlDsa, &[0; 31]).is_err());
        std::fs::write(file_path(d, VID, Slot::XWing).unwrap(), b"junk").unwrap();
        assert!(matches!(
            load(d, VID, Slot::XWing),
            Err(Error::Invalidated)
        ));
        assert!(matches!(
            store(d, VID, Slot::XWing, &[3; 32]),
            Err(Error::Occupied)
        ));
    }

    #[test]
    fn a_joiners_pending_seeds_move_under_the_vault_id() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let p = pending_ns().unwrap();
        validate_ns(&p).unwrap();
        store(d, &p, Slot::MlDsa, &[4; 32]).unwrap();
        store(d, &p, Slot::XWing, &[5; 32]).unwrap();
        adopt(d, &p, VID).unwrap();
        assert!(load(d, &p, Slot::MlDsa).unwrap().is_none());
        assert_eq!(&**load(d, VID, Slot::XWing).unwrap().unwrap(), &[5; 32]);

        // Adopting onto a full slot replaces nothing.
        let q = pending_ns().unwrap();
        store(d, &q, Slot::MlDsa, &[6; 32]).unwrap();
        assert!(matches!(adopt(d, &q, VID), Err(Error::Occupied)));
        assert_eq!(&**load(d, VID, Slot::MlDsa).unwrap().unwrap(), &[4; 32]);
        delete_pending(d);
        assert!(load(d, &q, Slot::MlDsa).unwrap().is_none());
        assert!(load(d, VID, Slot::MlDsa).unwrap().is_some(), "only pending ones");
    }
}

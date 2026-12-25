//! This device's two post-quantum seeds for a vault (ADR 0013 C10): ξ for ML-DSA-65 and the seed
//! of the q-chain X-Wing key, 32 bytes each, one file per seed next to the device keys.
//!
//! - **Windows:** `<dir>/.keylet-pq-<slot>-<ns>.bin` = `0x01 || u16be len || DPAPI(seed)` (user
//!   scope, no UI), the same layout and protection as the device keys ([`crate::devkeys`]). A raw
//!   seed file is never accepted on Windows.
//! - **Linux:** a Secret Service item per seed, `{app: "app.keylet.Keylet", vault: <ns>, kind:
//!   "pq-mldsa" | "pq-xwing"}`, as the device keys ([`crate::devkeys`]; ADR 0013 build note
//!   3e-4). With no Secret Service the seeds fall back to the 0600 file below, and the store is
//!   not a secure keystore ([`secure`] is false), so the core never makes seeds there.
//! - **Other systems:** the same path holding the raw 32 bytes, 0600. Only Windows and a Linux
//!   system with a Secret Service count as a secure keystore ([`secure`]); the app decides what
//!   to do elsewhere.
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

/// True where this store is always OS-protected (DPAPI). See [`secure`] for Linux.
pub const SECURE: bool = cfg!(windows);

/// True if seeds stored now are OS-protected: DPAPI on Windows; on Linux, a Secret Service that
/// answers and unlocks (checked once per process). Elsewhere a plain 0600 file.
pub fn secure() -> bool {
    #[cfg(target_os = "linux")]
    {
        static UP: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *UP.get_or_init(keyring::available)
    }
    #[cfg(not(target_os = "linux"))]
    {
        SECURE
    }
}

/// Attributes of a seed's Secret Service item: `{app, vault: ns, kind: "pq-<slot>"}`.
pub fn keyring_attributes(ns: &str, slot: Slot) -> [(&'static str, String); 3] {
    [
        ("app", crate::quick::KEYRING_APP.into()),
        ("vault", ns.into()),
        ("kind", format!("pq-{}", slot.as_str())),
    ]
}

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
    #[cfg(target_os = "linux")]
    if let Some(seed) = keyring::load(ns, slot)? {
        if seed.len() != SEED_LEN {
            return Err(Error::Invalidated);
        }
        return Ok(Some(seed));
    }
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
    #[cfg(target_os = "linux")]
    if secure() {
        // The Secret Service has no create-if-absent: check, then create (a race between two
        // writers of one slot is the only gap; the core reads the seed back before use, C10).
        if !matches!(keyring::load(ns, slot), Ok(None)) {
            return Err(Error::Occupied);
        }
        return keyring::save(ns, slot, seed);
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
    #[cfg(target_os = "linux")]
    for slot in Slot::ALL {
        // Keyring items move by copy then delete (a full slot under `to` is left alone).
        if let Some(seed) = keyring::load(from, slot)? {
            store(dir, to, slot, &seed)?;
            keyring::delete(from, slot)?;
        }
    }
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

/// Deletes the seed files of `ns` only. For the wipe, which deletes the Linux keyring items
/// itself, with a time limit ([`crate::keyring_wipe`]). Tries both; missing files are fine.
pub fn delete_files(dir: &Path, ns: &str) -> Result<()> {
    validate_ns(ns)?;
    let mut first = Ok(());
    for slot in Slot::ALL {
        match std::fs::remove_file(file_path(dir, ns, slot)?) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => first = first.and(Err(e.into())),
        }
    }
    first
}

/// Deletes both seeds of `ns` (a removed device, a join that failed). Missing files are fine.
///
/// Linux (ADR 0013 3g, N7): the Secret Service items go too. When no Secret Service answers and
/// no seed file existed (so the seeds, if any, were in the Secret Service), the files are still
/// removed but the call fails: a wipe must not report success with the seeds possibly left.
pub fn delete(dir: &Path, ns: &str) -> Result<()> {
    validate_ns(ns)?;
    #[cfg(target_os = "linux")]
    let unanswered = {
        let had_files = Slot::ALL
            .iter()
            .any(|s| file_path(dir, ns, *s).is_ok_and(|p| p.exists()));
        let mut answered = true;
        for slot in Slot::ALL {
            answered &= keyring::delete(ns, slot)?;
        }
        !answered && !had_files
    };
    delete_files(dir, ns)?;
    #[cfg(target_os = "linux")]
    if unanswered {
        return Err(Error::Platform(
            "keyring: no Secret Service answered; post-quantum keys may remain".into(),
        ));
    }
    Ok(())
}

/// Deletes every pending joiner's seeds in `dir` (left by a pairing that never finished).
pub fn delete_pending(dir: &Path) {
    #[cfg(target_os = "linux")]
    keyring::delete_pending();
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

#[cfg(target_os = "linux")]
mod keyring {
    use super::{PENDING, Slot, keyring_attributes};
    use crate::{Error, Result};
    use std::future::Future;
    use zeroize::Zeroizing;

    const LABEL: &str = "Keylet post-quantum key";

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

    /// A Secret Service answers and unlocks.
    pub fn available() -> bool {
        run(async {
            let ring = oo7::Keyring::new().await.map_err(kr)?;
            ring.unlock().await.map_err(kr)?;
            Ok(())
        })
        .is_ok()
    }

    enum Found {
        None,
        One(Zeroizing<Vec<u8>>),
        Many,
    }

    /// `Ok(None)` when no keyring answers or the item is missing (the file is then tried).
    /// ADR 0013 3g: more than one matching item is refused (a check-then-create race could
    /// otherwise flip which seed is read later), never resolved by taking the first.
    pub fn load(ns: &str, slot: Slot) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let attrs = keyring_attributes(ns, slot);
        let found = run(async move {
            let Ok(ring) = oo7::Keyring::new().await else {
                return Ok(Found::None);
            };
            ring.unlock().await.map_err(kr)?;
            let items = ring.search_items(&attrs).await.map_err(kr)?;
            match items.as_slice() {
                [] => Ok(Found::None),
                [item] => Ok(Found::One(Zeroizing::new(
                    item.secret().await.map_err(kr)?.to_vec(),
                ))),
                _ => Ok(Found::Many),
            }
        });
        match found {
            Ok(Found::One(seed)) => Ok(Some(seed)),
            Ok(Found::Many) => Err(Error::Platform(
                "keyring: more than one post-quantum key item matches; refusing".into(),
            )),
            Ok(Found::None) | Err(_) => Ok(None),
        }
    }

    pub fn save(ns: &str, slot: Slot, seed: &[u8]) -> Result<()> {
        let attrs = keyring_attributes(ns, slot);
        let seed = Zeroizing::new(seed.to_vec());
        run(async move {
            let ring = oo7::Keyring::new().await.map_err(kr)?;
            ring.unlock().await.map_err(kr)?;
            ring.create_item(LABEL, &attrs, seed, false)
                .await
                .map_err(kr)
        })
    }

    /// Deletes every matching item. `Ok(false)` when no keyring answers (the caller decides
    /// whether that is a failure); no item is fine.
    pub fn delete(ns: &str, slot: Slot) -> Result<bool> {
        let attrs = keyring_attributes(ns, slot);
        run(async move {
            let Ok(ring) = oo7::Keyring::new().await else {
                return Ok(false);
            };
            ring.delete(&attrs).await.map_err(kr)?;
            Ok(true)
        })
    }

    /// Deletes every pending joiner's seed items (best effort).
    pub fn delete_pending() {
        let _ = run(async {
            let Ok(ring) = oo7::Keyring::new().await else {
                return Ok(());
            };
            ring.unlock().await.map_err(kr)?;
            let app = [("app", crate::quick::KEYRING_APP)];
            for item in ring.search_items(&app).await.map_err(kr)? {
                let attrs = item.attributes().await.map_err(kr)?;
                let pending = attrs.get("vault").is_some_and(|v| v.starts_with(PENDING))
                    && attrs.get("kind").is_some_and(|k| k.starts_with("pq-"));
                if pending {
                    item.delete().await.map_err(kr)?;
                }
            }
            Ok(())
        });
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
        // Nothing left: fine, unless Linux has no Secret Service to ask (ADR 0013 3g, N7).
        #[cfg(target_os = "linux")]
        if !keyring::available() {
            assert!(matches!(delete(d, VID), Err(Error::Platform(_))));
            return;
        }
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
        assert!(matches!(load(d, VID, Slot::XWing), Err(Error::Invalidated)));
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
        assert!(
            load(d, VID, Slot::MlDsa).unwrap().is_some(),
            "only pending ones"
        );
    }
}

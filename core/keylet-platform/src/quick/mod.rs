//! Quick unlock (ADR 0007 §5, format per ADR 0005). It wraps the 32-byte unlock secret (LUK),
//! never the password.
//!
//! Blob file `<vault dir>/.keylet-quick-<method>-<vault_id>.bin`, 0600:
//! - `hello`: `0x01 ‖ u16be 32 ‖ chal (32) ‖ nonce (12) ‖ ct (32) ‖ tag (16)`, then the whole
//!   blob wrapped with DPAPI (user scope). The slot ADR 0005 calls `se_key_data` holds `chal`;
//!   there is no ephemeral public key and no salt.
//! - `session`: `0x01 ‖ u16be len ‖ DPAPI(LUK)` (DPAPI only).
//!
//! Linux `session` has no blob: the LUK is a Secret Service item.

use crate::{Error, Result};
use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut, KeyInit},
};
use hkdf::Hkdf;
use sha2::Sha256;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::LinuxKeyring;
#[cfg(windows)]
pub use windows::{WinHello, WinSession, verify_user};
#[cfg(windows)]
pub(crate) use windows::{dpapi_protect, dpapi_unprotect};

/// A fresh user-verification prompt (Windows Hello). Only Windows has one.
#[cfg(not(windows))]
pub fn verify_user(_message: &str, _hwnd: Option<isize>) -> Result<bool> {
    Err(Error::Unavailable)
}

pub const VERSION: u8 = 1;
pub const POLKIT_ACTION: &str = "app.keylet.Keylet.unlock";
pub const KEYRING_APP: &str = "app.keylet.Keylet";
pub const KEYRING_LABEL: &str = "Keylet quick unlock";

/// A quick-unlock method on Windows and Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Windows Hello (KeyCredentialManager) + DPAPI.
    Hello,
    /// DPAPI only, or the Linux login keyring.
    Session,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Hello => "hello",
            Method::Session => "session",
        }
    }
}

/// A native window handle (HWND), so a system prompt opens in front of the app. `None` = no parent.
pub type WindowHandle = Option<isize>;

pub trait QuickUnlock {
    /// Whether this method can be offered on this machine.
    fn available(&self) -> bool;
    /// Wrap `luk` for `vault_id` (replaces any earlier wrap).
    fn enable(&self, vault_id: &str, luk: &[u8; 32]) -> Result<()>;
    /// Unwrap the LUK. May prompt the user. A corrupt or stale wrap is deleted and
    /// [`Error::Invalidated`] returned; a cancelled prompt deletes nothing.
    fn unlock(&self, vault_id: &str, hwnd: WindowHandle) -> Result<Zeroizing<[u8; 32]>>;
    /// Remove the wrap for `vault_id`.
    fn disable(&self, vault_id: &str) -> Result<()>;
}

/// 32 lowercase hex characters.
pub fn validate_vault_id(id: &str) -> Result<()> {
    if id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(Error::InvalidVaultId)
    }
}

pub fn blob_path(dir: &Path, method: Method, vault_id: &str) -> Result<PathBuf> {
    validate_vault_id(vault_id)?;
    Ok(dir.join(format!(
        ".keylet-quick-{}-{}.bin",
        method.as_str(),
        vault_id
    )))
}

/// AAD of the AES-GCM wrap: `"keylet/v1/win-quick" ‖ method ‖ vault_id`.
pub fn aad(method: Method, vault_id: &str) -> Vec<u8> {
    [
        b"keylet/v1/win-quick".as_slice(),
        method.as_str().as_bytes(),
        vault_id.as_bytes(),
    ]
    .concat()
}

/// `HKDF-SHA256(ikm = sig, salt = chal, info = "keylet/v1/win-hello/" ‖ vault_id, 32)`.
pub fn hello_key(sig: &[u8], chal: &[u8; 32], vault_id: &str) -> Zeroizing<[u8; 32]> {
    let info = [b"keylet/v1/win-hello/".as_slice(), vault_id.as_bytes()].concat();
    let mut k = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(chal), sig)
        .expand(&info, &mut *k)
        .expect("32 bytes");
    k
}

const NONCE: usize = 12;
const SECRET: usize = 32;
const TAG: usize = 16;

/// A parsed `hello` blob (before the DPAPI layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloBlob {
    pub chal: [u8; 32],
    pub nonce: [u8; NONCE],
    pub ct: [u8; SECRET],
    pub tag: [u8; TAG],
}

impl HelloBlob {
    /// Encrypt `luk` under `key`, with a fresh nonce.
    pub fn seal(key: &[u8; 32], chal: [u8; 32], luk: &[u8; 32], vault_id: &str) -> Result<Self> {
        let mut nonce = [0u8; NONCE];
        getrandom::fill(&mut nonce).map_err(|e| Error::Platform(format!("random: {e}")))?;
        Self::seal_with_nonce(key, chal, nonce, luk, vault_id)
    }

    fn seal_with_nonce(
        key: &[u8; 32],
        chal: [u8; 32],
        nonce: [u8; NONCE],
        luk: &[u8; 32],
        vault_id: &str,
    ) -> Result<Self> {
        let cipher = Aes256Gcm::new(key.into());
        let mut buf = Zeroizing::new(luk.to_vec());
        let tag = cipher
            .encrypt_inout_detached(
                &nonce.into(),
                &aad(Method::Hello, vault_id),
                buf.as_mut_slice().into(),
            )
            .map_err(|_| Error::Platform("aead".into()))?;
        let mut ct = [0u8; SECRET];
        ct.copy_from_slice(&buf);
        Ok(Self {
            chal,
            nonce,
            ct,
            tag: tag.into(),
        })
    }

    /// Decrypt. A wrong key, vault id or any changed byte gives [`Error::Invalidated`].
    pub fn open(&self, key: &[u8; 32], vault_id: &str) -> Result<Zeroizing<[u8; 32]>> {
        let cipher = Aes256Gcm::new(key.into());
        let mut buf = Zeroizing::new(self.ct);
        cipher
            .decrypt_inout_detached(
                &self.nonce.into(),
                &aad(Method::Hello, vault_id),
                buf.as_mut_slice().into(),
                &self.tag.into(),
            )
            .map_err(|_| Error::Invalidated)?;
        Ok(buf)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![VERSION, 0, 32];
        v.extend_from_slice(&self.chal);
        v.extend_from_slice(&self.nonce);
        v.extend_from_slice(&self.ct);
        v.extend_from_slice(&self.tag);
        v
    }

    /// Strict parse: version byte, length 32, exact total size.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let expected = 3 + 32 + NONCE + SECRET + TAG;
        if b.len() != expected || b[0] != VERSION || u16::from_be_bytes([b[1], b[2]]) != 32 {
            return Err(Error::Invalidated);
        }
        let take = |from: usize, n: usize| &b[from..from + n];
        Ok(Self {
            chal: take(3, 32).try_into().expect("len"),
            nonce: take(35, NONCE).try_into().expect("len"),
            ct: take(35 + NONCE, SECRET).try_into().expect("len"),
            tag: take(35 + NONCE + SECRET, TAG).try_into().expect("len"),
        })
    }
}

/// `0x01 ‖ u16be len ‖ data` (the `session` blob; `data` is DPAPI output).
pub fn encode_session(data: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(data.len()).map_err(|_| Error::Invalidated)?;
    let mut v = vec![VERSION];
    v.extend_from_slice(&len.to_be_bytes());
    v.extend_from_slice(data);
    Ok(v)
}

pub fn decode_session(b: &[u8]) -> Result<&[u8]> {
    if b.len() < 4 || b[0] != VERSION {
        return Err(Error::Invalidated);
    }
    let len = usize::from(u16::from_be_bytes([b[1], b[2]]));
    if len == 0 || b.len() != 3 + len {
        return Err(Error::Invalidated);
    }
    Ok(&b[3..])
}

/// Write via a temp file and rename, 0600 on Unix (Windows inherits the per-user %APPDATA% ACL).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or(Error::Unavailable)?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Arguments for `pkcheck`, the optional polkit gate.
pub fn pkcheck_args(pid: u32) -> Vec<String> {
    vec![
        "--action-id".into(),
        POLKIT_ACTION.into(),
        "--process".into(),
        pid.to_string(),
        "--allow-user-interaction".into(),
    ]
}

/// Attributes of the Secret Service item: `{app, vault, kind: "luk"}`.
pub fn keyring_attributes(vault_id: &str) -> [(&'static str, String); 3] {
    [
        ("app", KEYRING_APP.into()),
        ("vault", vault_id.into()),
        ("kind", "luk".into()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const VID: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

    #[test]
    fn labels() {
        assert_eq!(
            aad(Method::Hello, VID),
            format!("keylet/v1/win-quickhello{VID}").into_bytes()
        );
        assert_eq!(
            aad(Method::Session, VID),
            format!("keylet/v1/win-quicksession{VID}").into_bytes()
        );
        // Different vault id or method gives a different key/AAD.
        assert_ne!(
            hello_key(b"sig", &[1; 32], VID).as_slice(),
            hello_key(b"sig", &[1; 32], &VID.replace('a', "b")).as_slice()
        );
        assert_eq!(
            hello_key(b"sig", &[1; 32], VID).as_slice(),
            hello_key(b"sig", &[1; 32], VID).as_slice()
        );
        assert_ne!(
            hello_key(b"sig", &[1; 32], VID).as_slice(),
            hello_key(b"sig", &[2; 32], VID).as_slice()
        );
    }

    #[test]
    fn hkdf_known_answer() {
        // RFC 5869-style check of our wiring against the hkdf crate with the same inputs.
        let mut want = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&[7u8; 32]), &[9u8; 256])
            .expand(format!("keylet/v1/win-hello/{VID}").as_bytes(), &mut want)
            .unwrap();
        assert_eq!(hello_key(&[9u8; 256], &[7; 32], VID).as_slice(), &want);
    }

    #[test]
    fn hello_round_trip() {
        let luk = [0x42u8; 32];
        let key = hello_key(b"signature", &[3; 32], VID);
        let blob = HelloBlob::seal(&key, [3; 32], &luk, VID).unwrap();
        let bytes = blob.encode();
        assert_eq!(bytes.len(), 3 + 32 + 12 + 32 + 16);
        assert_eq!(&bytes[..3], &[1, 0, 32]);
        let back = HelloBlob::decode(&bytes).unwrap();
        assert_eq!(back, blob);
        assert_eq!(*back.open(&key, VID).unwrap(), luk);
    }

    #[test]
    fn hello_rejects_tampering_wrong_key_and_wrong_vault() {
        let luk = [0x42u8; 32];
        let key = hello_key(b"signature", &[3; 32], VID);
        let blob = HelloBlob::seal(&key, [3; 32], &luk, VID).unwrap();
        let other = hello_key(b"other", &[3; 32], VID);
        assert!(matches!(blob.open(&other, VID), Err(Error::Invalidated)));
        assert!(matches!(
            blob.open(&key, "b0a1a2a3a4a5a6a7a8a9aaabacadaeaf"),
            Err(Error::Invalidated)
        ));
        let mut bad = blob.clone();
        bad.ct[0] ^= 1;
        assert!(matches!(bad.open(&key, VID), Err(Error::Invalidated)));
        let mut bytes = blob.encode();
        bytes.push(0);
        assert!(matches!(HelloBlob::decode(&bytes), Err(Error::Invalidated)));
        bytes.pop();
        bytes[0] = 2;
        assert!(matches!(HelloBlob::decode(&bytes), Err(Error::Invalidated)));
        assert!(matches!(
            HelloBlob::decode(&bytes[..10]),
            Err(Error::Invalidated)
        ));
    }

    #[test]
    fn session_blob() {
        let b = encode_session(&[5, 6, 7]).unwrap();
        assert_eq!(b, [1, 0, 3, 5, 6, 7]);
        assert_eq!(decode_session(&b).unwrap(), &[5, 6, 7]);
        assert!(decode_session(&[1, 0, 0]).is_err());
        assert!(decode_session(&[1, 0, 4, 1]).is_err());
        assert!(decode_session(&[2, 0, 1, 1]).is_err());
    }

    #[test]
    fn paths_ids_and_polkit() {
        assert!(validate_vault_id(VID).is_ok());
        assert!(validate_vault_id("../etc").is_err());
        assert!(validate_vault_id(&VID.to_uppercase()).is_err());
        assert_eq!(
            blob_path(Path::new("/v"), Method::Hello, VID).unwrap(),
            PathBuf::from(format!("/v/.keylet-quick-hello-{VID}.bin"))
        );
        assert!(blob_path(Path::new("/v"), Method::Hello, "x").is_err());
        assert_eq!(
            pkcheck_args(7)[..4],
            ["--action-id", "app.keylet.Keylet.unlock", "--process", "7"]
        );
        let a = keyring_attributes(VID);
        assert_eq!(a[0], ("app", "app.keylet.Keylet".to_string()));
        assert_eq!(a[2], ("kind", "luk".to_string()));
    }

    #[test]
    fn atomic_write() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub").join("f.bin");
        write_atomic(&p, b"x").unwrap();
        write_atomic(&p, b"yz").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"yz");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}

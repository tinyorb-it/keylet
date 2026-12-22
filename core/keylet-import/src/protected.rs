//! Bitwarden password-protected encrypted JSON export: KDF (PBKDF2 or Argon2id), HKDF-Expand
//! stretch, then EncString type 2 (AES-256-CBC + HMAC-SHA256).

use crate::{ImportError, MAX_INPUT};
use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use data_encoding::BASE64;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

const BAD_KDF: ImportError = ImportError::Malformed("unsupported key settings");
const BAD_DOC: ImportError = ImportError::Malformed("malformed encrypted export");

enum Kdf {
    Pbkdf2 { iterations: u32 },
    Argon2id { t: u32, m_kib: u32, p: u32 },
}

fn uint(v: &Value, k: &str) -> Option<u32> {
    u32::try_from(v.get(k)?.as_u64()?).ok()
}

/// Reads and range-checks the KDF settings before any key derivation runs.
fn kdf_settings(v: &Value) -> Result<Kdf, ImportError> {
    match v.get("kdfType").and_then(Value::as_u64) {
        Some(0) => {
            let iterations = uint(v, "kdfIterations").ok_or(BAD_KDF)?;
            if !(5_000..=2_000_000).contains(&iterations) {
                return Err(BAD_KDF);
            }
            Ok(Kdf::Pbkdf2 { iterations })
        }
        Some(1) => {
            let t = uint(v, "kdfIterations").ok_or(BAD_KDF)?;
            let m = uint(v, "kdfMemory").ok_or(BAD_KDF)?;
            let p = uint(v, "kdfParallelism").ok_or(BAD_KDF)?;
            if !(2..=10).contains(&t) || !(16..=512).contains(&m) || !(1..=16).contains(&p) {
                return Err(BAD_KDF);
            }
            Ok(Kdf::Argon2id {
                t,
                m_kib: m * 1024,
                p,
            })
        }
        _ => Err(BAD_KDF),
    }
}

fn derive(kdf: &Kdf, password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    let mut key = Zeroizing::new([0u8; 32]);
    match *kdf {
        Kdf::Pbkdf2 { iterations } => {
            pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut *key);
        }
        Kdf::Argon2id { t, m_kib, p } => {
            let params = Params::new(m_kib, t, p, Some(32)).map_err(|_| BAD_KDF)?;
            let hashed_salt = Sha256::digest(salt);
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(password, &hashed_salt, &mut *key)
                .map_err(|_| BAD_KDF)?;
        }
    }
    Ok(key)
}

/// HKDF-Expand only (no Extract), as the Bitwarden clients do.
type Key = Zeroizing<[u8; 32]>;

fn stretch(key: &[u8; 32]) -> Result<(Key, Key), ImportError> {
    let hk = Hkdf::<Sha256>::from_prk(key).map_err(|_| BAD_DOC)?;
    let mut enc = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 32]);
    hk.expand(b"enc", &mut *enc).map_err(|_| BAD_DOC)?;
    hk.expand(b"mac", &mut *mac).map_err(|_| BAD_DOC)?;
    Ok((enc, mac))
}

enum DecryptError {
    /// Not a well-formed type 2 EncString.
    Format,
    /// The MAC did not verify.
    Mac,
}

fn decrypt_enc_string(
    s: &str,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, DecryptError> {
    let rest = s.strip_prefix("2.").ok_or(DecryptError::Format)?;
    let mut parts = rest.split('|');
    let (Some(iv), Some(ct), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DecryptError::Format);
    };
    let dec = |p: &str| {
        BASE64
            .decode(p.as_bytes())
            .map_err(|_| DecryptError::Format)
    };
    let (iv, ct, mac) = (dec(iv)?, dec(ct)?, dec(mac)?);
    if iv.len() != 16 || mac.len() != 32 || ct.is_empty() || ct.len() % 16 != 0 {
        return Err(DecryptError::Format);
    }
    let mut hm = HmacSha256::new_from_slice(mac_key).map_err(|_| DecryptError::Format)?;
    hm.update(&iv);
    hm.update(&ct);
    let expected = hm.finalize().into_bytes();
    if !bool::from(expected.as_slice().ct_eq(&mac)) {
        return Err(DecryptError::Mac);
    }
    let mut buf = Zeroizing::new(ct);
    let n = Aes256CbcDec::new_from_slices(enc_key, &iv)
        .map_err(|_| DecryptError::Format)?
        .decrypt_padded::<Pkcs7>(&mut buf)
        .map_err(|_| DecryptError::Format)?
        .len();
    buf.truncate(n);
    Ok(buf)
}

/// Decrypts the `data` of a password-protected Bitwarden export to its JSON text.
pub(crate) fn decrypt(doc: &Value, password: &str) -> Result<Zeroizing<String>, ImportError> {
    let kdf = kdf_settings(doc)?;
    let salt = doc.get("salt").and_then(Value::as_str).ok_or(BAD_DOC)?;
    let validation = doc
        .get("encKeyValidation_DO_NOT_EDIT")
        .and_then(Value::as_str)
        .ok_or(BAD_DOC)?;
    let data = doc.get("data").and_then(Value::as_str).ok_or(BAD_DOC)?;
    if data.len() > MAX_INPUT {
        return Err(ImportError::TooLarge);
    }
    let key = derive(&kdf, password.as_bytes(), salt.as_bytes())?;
    let (enc, mac) = stretch(&key)?;
    // Only a MAC failure on the validation string means the key is wrong; a string that is not
    // a valid EncString at all is a broken file.
    decrypt_enc_string(validation, &enc, &mac).map_err(|e| match e {
        DecryptError::Mac => ImportError::WrongPassword,
        DecryptError::Format => BAD_DOC,
    })?;
    let plain = decrypt_enc_string(data, &enc, &mac).map_err(|_| BAD_DOC)?;
    if plain.len() > MAX_INPUT {
        return Err(ImportError::TooLarge);
    }
    let text = std::str::from_utf8(&plain).map_err(|_| ImportError::Malformed("not UTF-8"))?;
    Ok(Zeroizing::new(text.to_owned()))
}

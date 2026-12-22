//! §5.1: master password -> Argon2id -> LUK -> `wrap_pw`.

use crate::{
    DeviceId, Error, ExportKey, Kind, Luk, MKey, VaultId, VaultKey, aad, keys::hkdf32, labels,
    open, seal,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac, digest::KeyInit};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// Argon2id parameters, stored per device in the local header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Iterations.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

/// Device class selecting the default (and minimum) Argon2id parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfClass {
    /// Mac, Windows, Linux: 256 MiB, t=3, p=4.
    Desktop,
    /// Android phone/tablet: 64 MiB, t=3, p=2.
    Phone,
    /// iPhone/iPad (AutoFill memory cap): 32 MiB, t=6, p=1.
    Constrained,
}

impl KdfClass {
    /// The §5.1 table row for this class, which is also its floor.
    pub const fn params(self) -> KdfParams {
        match self {
            Self::Desktop => KdfParams {
                m_kib: 256 * 1024,
                t: 3,
                p: 4,
            },
            Self::Phone => KdfParams {
                m_kib: 64 * 1024,
                t: 3,
                p: 2,
            },
            Self::Constrained => KdfParams {
                m_kib: 32 * 1024,
                t: 6,
                p: 1,
            },
        }
    }
}

/// True only in debug builds with the `insecure-test-kdf` feature: release builds ignore it.
const ALLOW_INSECURE: bool = cfg!(all(feature = "insecure-test-kdf", debug_assertions));

impl KdfParams {
    /// Tiny parameters for fast tests. Only exists with the `insecure-test-kdf` feature, and
    /// [`KdfParams::validate`] still rejects them in release builds.
    #[cfg(feature = "insecure-test-kdf")]
    pub const INSECURE_TEST: Self = Self {
        m_kib: 8,
        t: 1,
        p: 1,
    };

    /// Upper bounds: a tampered header must not be able to make unlock allocate gigabytes
    /// or spin for minutes (the device benchmark may raise `t`, never past these).
    const CEILING: Self = Self {
        m_kib: 1024 * 1024,
        t: 64,
        p: 16,
    };

    /// The `.keylet` export parameters: 256 MiB, t = 4, p = 4 (CRYPTO §11).
    pub const EXPORT: Self = Self {
        m_kib: 256 * 1024,
        t: 4,
        p: 4,
    };

    /// Builds parameters from stored integers (for example a file header), validating them as
    /// [`KdfParams::validate`] does.
    pub fn from_parts(m_kib: u32, t: u32, p: u32) -> Result<Self, Error> {
        let params = Self { m_kib, t, p };
        params.validate()?;
        Ok(params)
    }

    fn within_ceiling(self) -> bool {
        self.m_kib <= Self::CEILING.m_kib && self.t <= Self::CEILING.t && self.p <= Self::CEILING.p
    }

    fn at_least(self, floor: Self) -> bool {
        self.m_kib >= floor.m_kib && self.t >= floor.t && self.p >= floor.p
    }

    /// Checks these parameters are not below `class`'s floor.
    pub fn validate_for(self, class: KdfClass) -> Result<(), Error> {
        if !self.within_ceiling() {
            return Err(Error::InvalidKdfParams);
        }
        if ALLOW_INSECURE || self.at_least(class.params()) {
            self.to_argon2().map(|_| ())
        } else {
            Err(Error::InvalidKdfParams)
        }
    }

    /// Checks these parameters meet the floor of at least one class (used when reading a stored
    /// header, where the class itself is not recorded).
    pub fn validate(self) -> Result<(), Error> {
        [KdfClass::Desktop, KdfClass::Phone, KdfClass::Constrained]
            .into_iter()
            .find(|c| self.validate_for(*c).is_ok())
            .map(|_| ())
            .ok_or(Error::InvalidKdfParams)
    }

    fn to_argon2(self) -> Result<Params, Error> {
        Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|_| Error::InvalidKdfParams)
    }
}

/// NFKC + Argon2id (v0x13, 32-byte output) after validating `params`; shared by every
/// password-derived key.
fn argon2id_32(
    password: &str,
    salt: &[u8; 16],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    params.validate()?;
    let pw: Zeroizing<Vec<u8>> = Zeroizing::new(password.nfkc().collect::<String>().into_bytes());
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.to_argon2()?);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(&pw, salt, &mut *out)
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}

/// `MKey = Argon2id(NFKC(password), salt_pw, m, t, p, out = 32)`. Validates `params` first.
pub fn derive_mkey(password: &str, salt_pw: &[u8; 16], params: KdfParams) -> Result<MKey, Error> {
    Ok(MKey::from_bytes(*argon2id_32(password, salt_pw, params)?))
}

/// `EK = Argon2id(NFKC(password), salt, m, t, p, out = 32)` for a `.keylet` export (CRYPTO §11).
/// Validates `params` first. The function is the same as [`derive_mkey`]; the same password,
/// salt and parameters give the same bytes, and it is the fresh random per-file `salt` that keeps
/// an export key apart from any master key.
pub fn derive_export_key(
    password: &str,
    salt: &[u8; 16],
    params: KdfParams,
) -> Result<ExportKey, Error> {
    Ok(ExportKey::from_bytes(*argon2id_32(password, salt, params)?))
}

/// `LUK = HKDF(MKey, salt = vault_id, info = "keylet/v1/luk" ‖ device_id, 32)`.
pub fn derive_luk(mkey: &MKey, vault_id: &VaultId, device_id: &DeviceId) -> Luk {
    let info = [labels::LUK, device_id].concat();
    Luk::from_bytes(*hkdf32(mkey.expose(), vault_id, &info))
}

/// Builds `wrap_pw = Envelope(0x05, LUK, VK ‖ u32(epoch))` (the envelope epoch is `epoch` too).
pub fn wrap_vk(
    luk: &Luk,
    vk: &VaultKey,
    epoch: u32,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<Vec<u8>, Error> {
    let mut pt = Zeroizing::new(Vec::with_capacity(36));
    pt.extend_from_slice(vk.expose());
    pt.extend_from_slice(&epoch.to_be_bytes());
    seal(
        Kind::LocalPasswordWrap,
        luk,
        epoch,
        &pt,
        &aad::local_pw_wrap(vault_id, device_id),
    )
}

/// Opens `wrap_pw`, returning `(VK, epoch)`. A wrong LUK (wrong password) yields
/// [`Error::WrongPassword`]. `epoch` is read from the envelope header and cross-checked with the
/// epoch inside the plaintext.
pub fn unwrap_vk(
    luk: &Luk,
    wrap_pw: &[u8],
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<(VaultKey, u32), Error> {
    let (kind, epoch) = crate::peek_header(wrap_pw)?;
    if kind != Kind::LocalPasswordWrap {
        return Err(Error::WrongKind);
    }
    let pt = open(
        Kind::LocalPasswordWrap,
        luk,
        epoch,
        wrap_pw,
        &aad::local_pw_wrap(vault_id, device_id),
    )
    .map_err(|e| {
        if e == Error::Decrypt {
            Error::WrongPassword
        } else {
            e
        }
    })?;
    if pt.len() != 36 || pt[32..] != epoch.to_be_bytes() {
        return Err(Error::Malformed);
    }
    let mut vk = [0u8; 32];
    vk.copy_from_slice(&pt[..32]);
    let key = VaultKey::from_bytes(vk);
    zeroize::Zeroize::zeroize(&mut vk);
    Ok((key, epoch))
}

/// The password-check tag a sponsor puts in the Welcome (ADR 0003 §11):
/// `HMAC-SHA256(HKDF-SHA256(ikm = MKey, salt = ∅, info = "keylet/v1/pw-verify", 32), vault_id)`.
pub fn pw_verify_tag(mkey: &MKey, vault_id: &VaultId) -> [u8; 32] {
    let key = hkdf32(mkey.expose(), &[], labels::PW_VERIFY);
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*key).expect("hmac key length");
    mac.update(vault_id);
    mac.finalize().into_bytes().into()
}

/// True if `tag` is the [`pw_verify_tag`] for this password and vault (constant-time compare).
pub fn pw_verify_matches(mkey: &MKey, vault_id: &VaultId, tag: &[u8; 32]) -> bool {
    let expected = Zeroizing::new(pw_verify_tag(mkey, vault_id));
    bool::from(expected.ct_eq(tag))
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_params_above_ceiling() {
        let huge = KdfParams {
            m_kib: 4 * 1024 * 1024,
            t: 3,
            p: 4,
        };
        assert_eq!(huge.validate(), Err(Error::InvalidKdfParams));
        let slow = KdfParams {
            m_kib: 256 * 1024,
            t: 1000,
            p: 4,
        };
        assert_eq!(slow.validate(), Err(Error::InvalidKdfParams));
    }

    use super::*;
    use argon2::{AssociatedData, ParamsBuilder};
    use hkdf::Hkdf;
    use sha2::Sha256;

    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut okm = [0u8; 42];
        Hkdf::<Sha256>::new(Some(&salt), &ikm)
            .expand(&info, &mut okm)
            .unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn argon2id_rfc9106_section_5_3() {
        let secret = [3u8; 8];
        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(AssociatedData::new(&[4u8; 12]).unwrap())
            .output_len(32)
            .build()
            .unwrap();
        let a =
            Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut out = [0u8; 32];
        a.hash_password_into(&[1u8; 32], &[2u8; 16], &mut out)
            .unwrap();
        assert_eq!(
            hex::encode(out),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn class_table_and_floors() {
        assert_eq!(
            KdfClass::Desktop.params(),
            KdfParams {
                m_kib: 262144,
                t: 3,
                p: 4
            }
        );
        assert_eq!(
            KdfClass::Phone.params(),
            KdfParams {
                m_kib: 65536,
                t: 3,
                p: 2
            }
        );
        assert_eq!(
            KdfClass::Constrained.params(),
            KdfParams {
                m_kib: 32768,
                t: 6,
                p: 1
            }
        );
        if !ALLOW_INSECURE {
            let low = KdfParams {
                m_kib: 32768,
                t: 5,
                p: 1,
            };
            assert_eq!(low.validate(), Err(Error::InvalidKdfParams));
            assert!(
                KdfClass::Phone
                    .params()
                    .validate_for(KdfClass::Constrained)
                    .is_err()
            );
        }
        assert!(KdfClass::Constrained.params().validate().is_ok());
        assert!(
            KdfParams {
                m_kib: 32768,
                t: 7,
                p: 1
            }
            .validate_for(KdfClass::Constrained)
            .is_ok()
        );
    }

    #[test]
    fn wrap_roundtrip_and_wrong_password() {
        let (vid, did) = ([1u8; 16], [2u8; 16]);
        let salt = [9u8; 16];
        let p = KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        // Tiny params only work when the insecure test feature is on.
        let Ok(mk) = derive_mkey("correct horse", &salt, p) else {
            return;
        };
        let luk = derive_luk(&mk, &vid, &did);
        let vk = VaultKey::from_bytes([5; 32]);
        let w = wrap_vk(&luk, &vk, 2, &vid, &did).unwrap();
        let (vk2, ep) = unwrap_vk(&luk, &w, &vid, &did).unwrap();
        assert_eq!((vk2.expose(), ep), (vk.expose(), 2));
        let bad = derive_luk(&derive_mkey("wrong", &salt, p).unwrap(), &vid, &did);
        assert_eq!(
            unwrap_vk(&bad, &w, &vid, &did).err(),
            Some(Error::WrongPassword)
        );
        assert_eq!(
            unwrap_vk(&luk, &w, &[0; 16], &did).err(),
            Some(Error::WrongPassword)
        );
    }

    #[test]
    fn nfkc_normalisation() {
        let salt = [9u8; 16];
        let p = KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        let (Ok(a), Ok(b)) = (
            derive_mkey("e\u{301}", &salt, p),
            derive_mkey("\u{e9}", &salt, p),
        ) else {
            return;
        };
        assert_eq!(a.expose(), b.expose());
        let c = derive_mkey("E\u{301}", &salt, p).unwrap(); // no case folding
        assert_ne!(a.expose(), c.expose());
    }

    #[test]
    fn pw_verify_tag_known_answer_and_sensitivity() {
        // Computed independently (Python hmac/hashlib with a hand-written RFC 5869 HKDF).
        let kat = "bbb154a052bd5c8682388372a38115c434aca27677d5ae3b6b11f86421ae68a0";
        let mk = MKey::from_bytes([1; 32]);
        let tag = pw_verify_tag(&mk, &[2; 16]);
        assert_eq!(hex::encode(tag), kat);
        assert_eq!(tag, pw_verify_tag(&mk, &[2; 16]));
        assert_ne!(tag, pw_verify_tag(&MKey::from_bytes([3; 32]), &[2; 16]));
        assert_ne!(tag, pw_verify_tag(&mk, &[4; 16]));
    }

    #[test]
    fn pw_verify_matches_is_exact() {
        let mk = MKey::from_bytes([1; 32]);
        let tag = pw_verify_tag(&mk, &[2; 16]);
        assert!(pw_verify_matches(&mk, &[2; 16], &tag));
        for bit in [0usize, 7, 128, 255] {
            let mut bad = tag;
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(!pw_verify_matches(&mk, &[2; 16], &bad));
        }
        assert!(!pw_verify_matches(
            &MKey::from_bytes([3; 32]),
            &[2; 16],
            &tag
        ));
        assert!(!pw_verify_matches(&mk, &[4; 16], &tag));
    }
}

#[cfg(all(test, feature = "insecure-test-kdf"))]
mod export_key_tests {
    use crate::{AeadKey, Error, KdfParams, derive_export_key};

    #[test]
    fn export_key_is_deterministic_per_salt_and_password() {
        let p = KdfParams::INSECURE_TEST;
        let a = derive_export_key("correct horse", &[1; 16], p).unwrap();
        let b = derive_export_key("correct horse", &[1; 16], p).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        let c = derive_export_key("correct horse", &[2; 16], p).unwrap();
        assert_ne!(a.as_bytes(), c.as_bytes());
        let d = derive_export_key("correct horsE", &[1; 16], p).unwrap();
        assert_ne!(a.as_bytes(), d.as_bytes());
        assert_eq!(format!("{a:?}"), "[redacted]");
    }

    #[test]
    fn export_key_normalises_and_validates() {
        let p = KdfParams::INSECURE_TEST;
        // NFKC: the "fi" ligature equals "fi".
        let a = derive_export_key("\u{FB01}x", &[3; 16], p).unwrap();
        let b = derive_export_key("fix", &[3; 16], p).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        let huge = KdfParams {
            m_kib: 4 * 1024 * 1024,
            t: 1,
            p: 1,
        };
        assert!(matches!(
            derive_export_key("x", &[0; 16], huge),
            Err(Error::InvalidKdfParams)
        ));
        assert_eq!(KdfParams::from_parts(8, 0, 1), Err(Error::InvalidKdfParams));
        assert_eq!(KdfParams::from_parts(8, 1, 1), Ok(p));
        assert!(KdfParams::EXPORT.validate().is_ok());
    }
}

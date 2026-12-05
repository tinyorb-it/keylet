//! The stored passkey record and its keys.

use crate::Error;
use ed25519_dalek::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _};
use keylet_cbor::Value;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// A signature algorithm supported for passkeys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// ECDSA P-256 with SHA-256 (COSE -7).
    Es256,
    /// Ed25519 (COSE -8).
    EdDsa,
}

impl Algorithm {
    /// The COSE algorithm identifier.
    #[must_use]
    pub fn cose_alg(self) -> i64 {
        match self {
            Algorithm::Es256 => -7,
            Algorithm::EdDsa => -8,
        }
    }

    /// The algorithm for a COSE identifier, if supported.
    #[must_use]
    pub fn from_cose(alg: i64) -> Option<Self> {
        match alg {
            -7 => Some(Algorithm::Es256),
            -8 => Some(Algorithm::EdDsa),
            _ => None,
        }
    }
}

/// A passkey: the credential metadata plus its private key (PKCS#8 DER), stored as a `passkey`
/// field in the item payload. The private key is zeroized on drop.
#[derive(Clone)]
pub struct Passkey {
    /// The credential ID (1..=1023 bytes; 16 random bytes when created here).
    pub credential_id: Vec<u8>,
    /// The normalized relying party ID.
    pub rp_id: String,
    /// The user handle (1..=64 bytes).
    pub user_handle: Vec<u8>,
    /// The user name shown to the user.
    pub user_name: String,
    /// The user display name shown to the user.
    pub user_display_name: String,
    /// The key algorithm; private so it can never drift from the key (read with [`Self::algorithm`]).
    pub(crate) algorithm: Algorithm,
    pub(crate) private_key: Zeroizing<Vec<u8>>,
    /// Creation time, Unix milliseconds.
    pub created_ms: i64,
    /// Unknown record keys (>= 8) from a newer version, preserved on write-back.
    pub extra: Vec<(u64, Value)>,
}

impl PartialEq for Passkey {
    fn eq(&self, other: &Self) -> bool {
        self.credential_id == other.credential_id
            && self.rp_id == other.rp_id
            && self.user_handle == other.user_handle
            && self.user_name == other.user_name
            && self.user_display_name == other.user_display_name
            && self.algorithm == other.algorithm
            && self.private_key.as_slice() == other.private_key.as_slice()
            && self.created_ms == other.created_ms
            && self.extra == other.extra
    }
}

impl Eq for Passkey {}

impl Zeroize for Passkey {
    fn zeroize(&mut self) {
        self.credential_id.zeroize();
        self.rp_id.zeroize();
        self.user_handle.zeroize();
        self.user_name.zeroize();
        self.user_display_name.zeroize();
        self.private_key.zeroize();
        self.created_ms.zeroize();
        for (k, v) in &mut self.extra {
            k.zeroize();
            v.zeroize();
        }
        self.extra.clear();
    }
}

impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkey")
            .field("rp_id", &self.rp_id)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

enum Key {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
}

fn parse_key(alg: Algorithm, der: &[u8]) -> Result<Key, Error> {
    let bad = Error::InvalidPasskey("private key does not match algorithm");
    match alg {
        Algorithm::Es256 => p256::ecdsa::SigningKey::from_pkcs8_der(der)
            .map(Key::Es256)
            .map_err(|_| bad),
        Algorithm::EdDsa => ed25519_dalek::SigningKey::from_pkcs8_der(der)
            .map(Key::EdDsa)
            .map_err(|_| bad),
    }
}

/// Generates a fresh key pair; returns its PKCS#8 DER.
pub(crate) fn generate_pkcs8(
    alg: Algorithm,
    random: &mut dyn FnMut(&mut [u8]) -> Result<(), Error>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut seed = Zeroizing::new([0u8; 32]);
    match alg {
        Algorithm::Es256 => {
            for _ in 0..64 {
                random(&mut *seed)?;
                if let Ok(sk) = p256::SecretKey::from_slice(&*seed) {
                    let doc = sk
                        .to_pkcs8_der()
                        .map_err(|_| Error::InvalidPasskey("pkcs8 encoding"))?;
                    return Ok(Zeroizing::new(doc.as_bytes().to_vec()));
                }
            }
            Err(Error::Random)
        }
        Algorithm::EdDsa => {
            random(&mut *seed)?;
            let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
            let doc = sk
                .to_pkcs8_der()
                .map_err(|_| Error::InvalidPasskey("pkcs8 encoding"))?;
            Ok(Zeroizing::new(doc.as_bytes().to_vec()))
        }
    }
}

fn int_key(v: i128) -> Value {
    Value::Int(v)
}

impl Passkey {
    /// Signs `msg` (authenticatorData || clientDataHash): ES256 gives a DER ECDSA signature,
    /// EdDSA a raw 64-byte Ed25519 signature.
    pub(crate) fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        match parse_key(self.algorithm, &self.private_key)? {
            Key::Es256(sk) => {
                let sig: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&sk, msg);
                Ok(sig.to_der().as_bytes().to_vec())
            }
            Key::EdDsa(sk) => Ok(ed25519_dalek::Signer::sign(&sk, msg).to_bytes().to_vec()),
        }
    }

    /// The key algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The public key as a COSE_Key map in canonical CBOR (RFC 9053): ES256 is
    /// `{1:2, 3:-7, -1:1, -2:x, -3:y}`, EdDSA is `{1:1, 3:-8, -1:6, -2:x}`.
    #[must_use]
    pub fn public_key_cose(&self) -> Vec<u8> {
        let key =
            parse_key(self.algorithm, &self.private_key).expect("key validated at construction");
        let m = match key {
            Key::Es256(sk) => {
                let pt = sk.verifying_key().to_sec1_point(false);
                vec![
                    (int_key(1), int_key(2)),
                    (int_key(3), int_key(-7)),
                    (int_key(-1), int_key(1)),
                    (
                        int_key(-2),
                        Value::Bytes(pt.x().expect("uncompressed").to_vec()),
                    ),
                    (
                        int_key(-3),
                        Value::Bytes(pt.y().expect("uncompressed").to_vec()),
                    ),
                ]
            }
            Key::EdDsa(sk) => vec![
                (int_key(1), int_key(1)),
                (int_key(3), int_key(-8)),
                (int_key(-1), int_key(6)),
                (
                    int_key(-2),
                    Value::Bytes(sk.verifying_key().to_bytes().to_vec()),
                ),
            ],
        };
        keylet_cbor::encode(&Value::Map(m))
    }

    /// The public key as a DER `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn public_key_spki_der(&self) -> Vec<u8> {
        let key =
            parse_key(self.algorithm, &self.private_key).expect("key validated at construction");
        let doc = match key {
            Key::Es256(sk) => sk.verifying_key().to_public_key_der(),
            Key::EdDsa(sk) => sk.verifying_key().to_public_key_der(),
        };
        doc.expect("SPKI encoding of a valid key")
            .as_bytes()
            .to_vec()
    }

    /// The record as a canonical CBOR map `{0: credential_id, 1: rp_id, 2: user_handle,
    /// 3: user_name, 4: user_display_name, 5: alg, 6: pkcs8, 7: created_ms}` plus `extra`. The
    /// result contains the private key; the caller must zeroize it (`Value: Zeroize`).
    #[must_use]
    pub fn to_cbor(&self) -> Value {
        let mut m = vec![
            (int_key(0), Value::Bytes(self.credential_id.clone())),
            (int_key(1), Value::Text(self.rp_id.clone())),
            (int_key(2), Value::Bytes(self.user_handle.clone())),
            (int_key(3), Value::Text(self.user_name.clone())),
            (int_key(4), Value::Text(self.user_display_name.clone())),
            (
                int_key(5),
                Value::Int(i128::from(self.algorithm.cose_alg())),
            ),
            (int_key(6), Value::Bytes(self.private_key.to_vec())),
            (int_key(7), Value::Int(i128::from(self.created_ms))),
        ];
        m.extend(
            self.extra
                .iter()
                .map(|(k, v)| (int_key(i128::from(*k)), v.clone())),
        );
        Value::Map(m)
    }

    /// Builds a passkey from an imported PKCS#8 private key (for example from another password
    /// manager's export). The algorithm is inferred: P-256 (ES256) first, else Ed25519 (EdDSA).
    /// The RP ID is lowercased, then validated exactly as [`Passkey::from_cbor`] does.
    ///
    /// # Errors
    /// [`Error::InvalidPasskey`] when the credential id is not 1..=1023 bytes, the user handle
    /// is not 1..=64 bytes, the RP ID is not a valid hostname, or the key is neither a P-256 nor
    /// an Ed25519 PKCS#8 key.
    pub fn from_pkcs8(
        credential_id: Vec<u8>,
        rp_id: &str,
        user_handle: Vec<u8>,
        user_name: &str,
        user_display_name: &str,
        pkcs8_der: &[u8],
        created_ms: i64,
    ) -> Result<Self, Error> {
        let rp_id = rp_id.to_ascii_lowercase();
        if !crate::rp::valid_hostname(&rp_id) {
            return Err(Error::InvalidPasskey("rp id"));
        }
        if !(1..=1023).contains(&credential_id.len()) {
            return Err(Error::InvalidPasskey("credential id length"));
        }
        if !(1..=64).contains(&user_handle.len()) {
            return Err(Error::InvalidPasskey("user handle length"));
        }
        let algorithm = if parse_key(Algorithm::Es256, pkcs8_der).is_ok() {
            Algorithm::Es256
        } else if parse_key(Algorithm::EdDsa, pkcs8_der).is_ok() {
            Algorithm::EdDsa
        } else {
            return Err(Error::InvalidPasskey("unsupported private key"));
        };
        Ok(Passkey {
            credential_id,
            rp_id,
            user_handle,
            user_name: user_name.to_owned(),
            user_display_name: user_display_name.to_owned(),
            algorithm,
            private_key: Zeroizing::new(pkcs8_der.to_vec()),
            created_ms,
            extra: Vec::new(),
        })
    }

    /// The private key as PKCS#8 DER. Only for a user-requested export; never log or store it
    /// outside the vault.
    #[must_use]
    pub fn export_private_key_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        self.private_key.clone()
    }

    /// Parses a record written by [`Passkey::to_cbor`].
    ///
    /// # Errors
    /// [`Error::InvalidPasskey`] when keys 0-7 are missing or mistyped, a length is out of range,
    /// the algorithm is unknown, or the PKCS#8 key is not a key of that algorithm.
    pub fn from_cbor(v: &Value) -> Result<Self, Error> {
        let Value::Map(entries) = v else {
            return Err(Error::InvalidPasskey("not a map"));
        };
        let mut slots: [Option<&Value>; 8] = [None; 8];
        let mut extra: Vec<(u64, Value)> = Vec::new();
        let mut seen: Vec<u64> = Vec::new();
        for (k, val) in entries {
            let Value::Int(k) = k else {
                return Err(Error::InvalidPasskey("non-integer key"));
            };
            let k = u64::try_from(*k).map_err(|_| Error::InvalidPasskey("unknown key"))?;
            if seen.contains(&k) {
                return Err(Error::InvalidPasskey("duplicate key"));
            }
            seen.push(k);
            match usize::try_from(k).ok().filter(|i| *i < 8) {
                Some(i) => slots[i] = Some(val),
                None => extra.push((k, val.clone())),
            }
        }
        let get = |i: usize| slots[i].ok_or(Error::InvalidPasskey("missing field"));
        let bytes = |i: usize| match get(i)? {
            Value::Bytes(b) => Ok(b.clone()),
            _ => Err(Error::InvalidPasskey("wrong field type")),
        };
        let text = |i: usize| match get(i)? {
            Value::Text(t) => Ok(t.clone()),
            _ => Err(Error::InvalidPasskey("wrong field type")),
        };
        let int = |i: usize| match get(i)? {
            Value::Int(n) => {
                i64::try_from(*n).map_err(|_| Error::InvalidPasskey("integer out of range"))
            }
            _ => Err(Error::InvalidPasskey("wrong field type")),
        };
        let rp_id = text(1)?;
        if !crate::rp::valid_hostname(&rp_id) {
            return Err(Error::InvalidPasskey("rp id"));
        }
        let credential_id = bytes(0)?;
        let user_handle = bytes(2)?;
        let private_key = Zeroizing::new(bytes(6)?);
        if !(1..=1023).contains(&credential_id.len()) {
            return Err(Error::InvalidPasskey("credential id length"));
        }
        if !(1..=64).contains(&user_handle.len()) {
            return Err(Error::InvalidPasskey("user handle length"));
        }
        let algorithm =
            Algorithm::from_cose(int(5)?).ok_or(Error::InvalidPasskey("unknown algorithm"))?;
        parse_key(algorithm, &private_key)?;
        extra.sort_by_key(|(k, _)| *k);
        Ok(Passkey {
            credential_id,
            rp_id,
            user_handle,
            user_name: text(3)?,
            user_display_name: text(4)?,
            algorithm,
            private_key,
            created_ms: int(7)?,
            extra,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticator::test_passkey;

    #[test]
    fn round_trip_with_unknown_key() {
        for alg in [Algorithm::Es256, Algorithm::EdDsa] {
            let mut p = test_passkey(alg);
            p.extra = vec![(9, Value::Text("future".into()))];
            let enc = keylet_cbor::encode(&p.to_cbor());
            let back = Passkey::from_cbor(&keylet_cbor::decode(&enc).unwrap()).unwrap();
            assert_eq!(back.credential_id, p.credential_id);
            assert_eq!(back.algorithm, alg);
            assert_eq!(back.extra, p.extra);
            assert_eq!(back.public_key_cose(), p.public_key_cose());
            assert_eq!(keylet_cbor::encode(&back.to_cbor()), enc);
        }
    }

    fn with(p: &Passkey, key: i128, val: Option<Value>) -> Value {
        let Value::Map(m) = p.to_cbor() else {
            unreachable!()
        };
        let mut m: Vec<_> = m
            .into_iter()
            .filter(|(k, _)| *k != Value::Int(key))
            .collect();
        if let Some(v) = val {
            m.push((Value::Int(key), v));
        }
        Value::Map(m)
    }

    #[test]
    fn rejects_bad_records() {
        let p = test_passkey(Algorithm::Es256);
        let ed = test_passkey(Algorithm::EdDsa);
        let Value::Map(edm) = ed.to_cbor() else {
            unreachable!()
        };
        let ed_key = edm
            .iter()
            .find(|(k, _)| *k == Value::Int(6))
            .unwrap()
            .1
            .clone();
        let bad = [
            with(&p, 5, Some(Value::Int(-8))), // alg/key mismatch
            with(&p, 6, Some(ed_key)),
            with(&p, 5, Some(Value::Int(-257))),
            with(&p, 0, Some(Value::Text("x".into()))),
            with(&p, 0, Some(Value::Bytes(vec![]))),
            with(&p, 2, Some(Value::Bytes(vec![0; 65]))),
            with(&p, 1, Some(Value::Bytes(vec![]))),
            with(&p, 7, Some(Value::Text("x".into()))),
            with(&p, 3, None),
            with(&p, -1, Some(Value::Int(0))),
            with(&p, 6, Some(Value::Bytes(vec![1, 2, 3]))),
            Value::Null,
        ];
        for b in &bad {
            assert!(
                matches!(Passkey::from_cbor(b), Err(Error::InvalidPasskey(_))),
                "{b:?}"
            );
        }
    }

    #[test]
    fn rejects_bad_rp_id_but_not_public_suffixes() {
        let p = test_passkey(Algorithm::Es256);
        for bad in [
            "Example.com",
            "exa mple.com",
            "",
            "-a.com",
            "é.com",
            "a..com",
        ] {
            assert!(
                matches!(
                    Passkey::from_cbor(&with(&p, 1, Some(Value::Text(bad.into())))),
                    Err(Error::InvalidPasskey(_))
                ),
                "{bad}"
            );
        }
        // A public suffix still decodes, so a PSL update can never strand a stored record.
        let ok = with(&p, 1, Some(Value::Text("co.uk".into())));
        assert_eq!(Passkey::from_cbor(&ok).unwrap().rp_id, "co.uk");
    }

    #[test]
    fn equality_covers_every_field_and_zeroize_clears() {
        let a = test_passkey(Algorithm::Es256);
        assert_eq!(a, a.clone());
        let mut b = a.clone();
        b.rp_id = "other.com".into();
        assert_ne!(a, b);
        let mut b = a.clone();
        b.created_ms += 1;
        assert_ne!(a, b);
        let mut b = a.clone();
        b.extra = vec![(9, Value::Int(1))];
        assert_ne!(a, b);
        let mut b = a.clone();
        b.private_key = test_passkey(Algorithm::EdDsa).private_key.clone();
        assert_ne!(a, b);
        let mut z = a.clone();
        z.extra = vec![(9, Value::Text("x".into()))];
        z.zeroize();
        assert!(z.credential_id.iter().all(|x| *x == 0));
        assert!(z.private_key.iter().all(|x| *x == 0));
        assert!(z.rp_id.is_empty() && z.user_name.is_empty() && z.extra.is_empty());
    }

    #[test]
    fn debug_is_redacted() {
        let p = test_passkey(Algorithm::Es256);
        let d = format!("{p:?}");
        assert!(d.contains("example.com") && d.contains("Es256"));
        assert!(!d.contains("private") && !d.contains("user_handle") && !d.contains("credential"));
    }

    #[test]
    fn from_pkcs8_round_trips_and_validates() {
        for alg in [Algorithm::Es256, Algorithm::EdDsa] {
            let p = test_passkey(alg);
            let der = p.export_private_key_pkcs8();
            let q = Passkey::from_pkcs8(
                p.credential_id.clone(),
                "EXAMPLE.com",
                p.user_handle.clone(),
                &p.user_name,
                &p.user_display_name,
                &der,
                p.created_ms,
            )
            .unwrap();
            assert_eq!(q, p);
            assert_eq!(q.algorithm(), alg);
        }
        let p = test_passkey(Algorithm::Es256);
        let der = p.export_private_key_pkcs8();
        let mk = |id: Vec<u8>, rp: &str, h: Vec<u8>, k: &[u8]| {
            Passkey::from_pkcs8(id, rp, h, "u", "U", k, 0)
        };
        let ok = || (vec![1u8], vec![1u8]);
        let (id, h) = ok();
        assert!(mk(id, "example.com", h, &der).is_ok());
        assert!(mk(vec![], "example.com", vec![1], &der).is_err());
        assert!(mk(vec![0; 1024], "example.com", vec![1], &der).is_err());
        assert!(mk(vec![0; 1023], "example.com", vec![1], &der).is_ok());
        assert!(mk(vec![1], "example.com", vec![], &der).is_err());
        assert!(mk(vec![1], "example.com", vec![0; 65], &der).is_err());
        assert!(mk(vec![1], "exa mple.com", vec![1], &der).is_err());
        assert!(mk(vec![1], "", vec![1], &der).is_err());
        assert!(mk(vec![1], "example.com", vec![1], &[1, 2, 3]).is_err());
    }

    #[test]
    fn algorithm_ids() {
        assert_eq!(Algorithm::from_cose(-7), Some(Algorithm::Es256));
        assert_eq!(Algorithm::from_cose(-8), Some(Algorithm::EdDsa));
        assert_eq!(Algorithm::from_cose(-257), None);
        assert_eq!(Algorithm::EdDsa.cose_alg(), -8);
    }
}

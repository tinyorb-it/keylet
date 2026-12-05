//! Passkey creation and assertion.

use crate::passkey::generate_pkcs8;
use crate::{AAGUID, Algorithm, Caller, Error, Passkey, check_rp_id};
use keylet_cbor::Value;
use sha2::{Digest, Sha256};

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const MAX_NAME: usize = 256;

/// Input for [`create`].
#[derive(Debug, Clone)]
pub struct CreateRequest<'a> {
    /// The RP ID requested by the relying party.
    pub rp_id: &'a str,
    /// The user handle (1..=64 bytes).
    pub user_handle: &'a [u8],
    /// The user name.
    pub user_name: &'a str,
    /// The user display name.
    pub user_display_name: &'a str,
    /// The `pubKeyCredParams` algorithm identifiers, in the relying party's order.
    pub algorithms: &'a [i64],
    /// SHA-256 of the client data JSON.
    pub client_data_hash: [u8; 32],
    /// Whether the user was verified locally (unlock or biometric).
    pub user_verified: bool,
    /// Whether the relying party requires user verification.
    pub user_verification_required: bool,
}

/// The result of [`create`] that goes back to the relying party.
#[derive(Debug, Clone)]
pub struct Registration {
    /// The new credential ID.
    pub credential_id: Vec<u8>,
    /// The authenticator data, including attested credential data.
    pub authenticator_data: Vec<u8>,
    /// CBOR `{"fmt":"none","attStmt":{},"authData":...}`.
    pub attestation_object: Vec<u8>,
    /// The public key as DER `SubjectPublicKeyInfo`.
    pub public_key_spki_der: Vec<u8>,
    /// The COSE algorithm identifier of the key.
    pub algorithm: i64,
}

/// The result of [`get`].
#[derive(Debug, Clone)]
pub struct Assertion {
    /// The credential ID.
    pub credential_id: Vec<u8>,
    /// The authenticator data (no attested credential data).
    pub authenticator_data: Vec<u8>,
    /// Signature over `authenticator_data || client_data_hash`.
    pub signature: Vec<u8>,
    /// The user handle.
    pub user_handle: Vec<u8>,
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn flags(user_verified: bool, attested: bool) -> u8 {
    let mut f = FLAG_UP | FLAG_BE | FLAG_BS;
    if user_verified {
        f |= FLAG_UV;
    }
    if attested {
        f |= FLAG_AT;
    }
    f
}

fn auth_data_head(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut d = Sha256::digest(rp_id.as_bytes()).to_vec();
    d.push(flags);
    d.extend_from_slice(&0u32.to_be_bytes());
    d
}

fn os_random(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

/// Creates a new passkey for `req` after checking the caller against the RP ID. ES256 is the
/// default; the first of ES256/EdDSA in `req.algorithms` wins.
///
/// # Errors
/// Any [`Error`] from [`check_rp_id`], plus `UserVerificationRequired`, `InvalidUserHandle`,
/// `UnsupportedAlgorithm` and `Random`.
pub fn create(
    caller: &Caller,
    req: &CreateRequest,
    now_ms: i64,
) -> Result<(Passkey, Registration), Error> {
    create_with(caller, req, now_ms, &mut os_random)
}

pub(crate) fn create_with(
    caller: &Caller,
    req: &CreateRequest,
    now_ms: i64,
    random: &mut dyn FnMut(&mut [u8]) -> Result<(), Error>,
) -> Result<(Passkey, Registration), Error> {
    let rp_id = check_rp_id(caller, req.rp_id)?;
    if req.user_verification_required && !req.user_verified {
        return Err(Error::UserVerificationRequired);
    }
    if !(1..=64).contains(&req.user_handle.len()) {
        return Err(Error::InvalidUserHandle);
    }
    let algorithm = if req.algorithms.is_empty() {
        Algorithm::Es256
    } else {
        req.algorithms
            .iter()
            .find_map(|a| Algorithm::from_cose(*a))
            .ok_or(Error::UnsupportedAlgorithm)?
    };
    let mut credential_id = vec![0u8; 16];
    random(&mut credential_id)?;
    let private_key = generate_pkcs8(algorithm, random)?;
    let passkey = Passkey {
        credential_id,
        rp_id,
        user_handle: req.user_handle.to_vec(),
        user_name: truncate(req.user_name, MAX_NAME),
        user_display_name: truncate(req.user_display_name, MAX_NAME),
        algorithm,
        private_key,
        created_ms: now_ms,
        extra: Vec::new(),
    };

    let mut auth = auth_data_head(&passkey.rp_id, flags(req.user_verified, true));
    auth.extend_from_slice(&AAGUID);
    let id_len = u16::try_from(passkey.credential_id.len())
        .map_err(|_| Error::InvalidPasskey("credential id length"))?;
    auth.extend_from_slice(&id_len.to_be_bytes());
    auth.extend_from_slice(&passkey.credential_id);
    auth.extend_from_slice(&passkey.public_key_cose());

    let attestation_object = keylet_cbor::encode(&Value::Map(vec![
        (Value::Text("fmt".into()), Value::Text("none".into())),
        (Value::Text("attStmt".into()), Value::Map(vec![])),
        (Value::Text("authData".into()), Value::Bytes(auth.clone())),
    ]));
    let reg = Registration {
        credential_id: passkey.credential_id.clone(),
        authenticator_data: auth,
        attestation_object,
        public_key_spki_der: passkey.public_key_spki_der(),
        algorithm: algorithm.cose_alg(),
    };
    Ok((passkey, reg))
}

/// Signs an assertion with `passkey` after checking the caller against `rp_id`.
///
/// # Errors
/// Any [`Error`] from [`check_rp_id`], plus `UserVerificationRequired` and `WrongRelyingParty`
/// when the normalized `rp_id` differs from the passkey's.
pub fn get(
    caller: &Caller,
    rp_id: &str,
    passkey: &Passkey,
    client_data_hash: [u8; 32],
    user_verified: bool,
    user_verification_required: bool,
) -> Result<Assertion, Error> {
    let rp_id = check_rp_id(caller, rp_id)?;
    if user_verification_required && !user_verified {
        return Err(Error::UserVerificationRequired);
    }
    if rp_id != passkey.rp_id {
        return Err(Error::WrongRelyingParty);
    }
    let auth = auth_data_head(&rp_id, flags(user_verified, false));
    let mut msg = auth.clone();
    msg.extend_from_slice(&client_data_hash);
    let signature = passkey.sign(&msg)?;
    Ok(Assertion {
        credential_id: passkey.credential_id.clone(),
        authenticator_data: auth,
        signature,
        user_handle: passkey.user_handle.clone(),
    })
}

/// A deterministic passkey for unit tests.
#[cfg(test)]
pub(crate) fn test_passkey(alg: Algorithm) -> Passkey {
    let mut n = 0u8;
    let mut rnd = |b: &mut [u8]| {
        for x in b.iter_mut() {
            n = n.wrapping_mul(31).wrapping_add(7);
            *x = n;
        }
        Ok(())
    };
    let req = CreateRequest {
        rp_id: "example.com",
        user_handle: &[1, 2, 3, 4],
        user_name: "alice",
        user_display_name: "Alice",
        algorithms: &[alg.cose_alg()],
        client_data_hash: [0; 32],
        user_verified: true,
        user_verification_required: false,
    };
    create_with(&Caller::OsVerified, &req, 1_700_000_000_000, &mut rnd)
        .unwrap()
        .0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_respects_char_boundary() {
        let s = "é".repeat(200); // 400 bytes
        let t = truncate(&s, 256);
        assert_eq!(t.len(), 256);
        let s = format!("a{}", "é".repeat(200));
        assert_eq!(truncate(&s, 256).len(), 255);
        assert_eq!(truncate("abc", 256), "abc");
    }

    #[test]
    fn random_failure_maps() {
        let req = CreateRequest {
            rp_id: "example.com",
            user_handle: &[1],
            user_name: "",
            user_display_name: "",
            algorithms: &[],
            client_data_hash: [0; 32],
            user_verified: false,
            user_verification_required: false,
        };
        let mut fail = |_: &mut [u8]| Err(Error::Random);
        assert_eq!(
            create_with(&Caller::OsVerified, &req, 0, &mut fail).unwrap_err(),
            Error::Random
        );
    }

    #[test]
    fn deterministic_with_fixed_random() {
        let a = test_passkey(Algorithm::Es256);
        let b = test_passkey(Algorithm::Es256);
        assert_eq!(a.credential_id, b.credential_id);
        assert_eq!(a.public_key_cose(), b.public_key_cose());
    }
}

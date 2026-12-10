//! `clientDataJSON` construction and hashing.

use crate::{Caller, Error, rp::normalize_origin};
use sha2::{Digest, Sha256};

/// Which WebAuthn ceremony the client data belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceremony {
    /// `navigator.credentials.create` (`webauthn.create`).
    Create,
    /// `navigator.credentials.get` (`webauthn.get`).
    Get,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            out.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

fn json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Builds the `clientDataJSON` string for a web caller, in the fixed key order
/// `type, challenge, origin, crossOrigin[, topOrigin]`, with no spaces.
///
/// # Errors
/// [`Error::EmptyChallenge`] for an empty challenge; [`Error::InvalidOrigin`] for an invalid
/// origin or for [`Caller::OsVerified`] (the OS builds client data itself).
pub fn client_data_json(
    ceremony: Ceremony,
    challenge: &[u8],
    caller: &Caller,
) -> Result<String, Error> {
    let Caller::Web {
        origin, top_origin, ..
    } = caller
    else {
        return Err(Error::InvalidOrigin);
    };
    if challenge.is_empty() {
        return Err(Error::EmptyChallenge);
    }
    let origin = normalize_origin(origin)?;
    let top = match top_origin {
        Some(t) => Some(normalize_origin(t)?).filter(|t| *t != origin),
        None => None,
    };
    let mut s = String::from(r#"{"type":"#);
    json_string(
        &mut s,
        if ceremony == Ceremony::Create {
            "webauthn.create"
        } else {
            "webauthn.get"
        },
    );
    s.push_str(r#","challenge":"#);
    json_string(&mut s, &base64url(challenge));
    s.push_str(r#","origin":"#);
    json_string(&mut s, &origin);
    match top {
        None => s.push_str(r#","crossOrigin":false}"#),
        Some(t) => {
            s.push_str(r#","crossOrigin":true,"topOrigin":"#);
            json_string(&mut s, &t);
            s.push('}');
        }
    }
    Ok(s)
}

/// SHA-256 of the client data JSON, the value signed over by the authenticator.
#[must_use]
pub fn client_data_hash(json: &str) -> [u8; 32] {
    Sha256::digest(json.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_json() {
        let c = Caller::Web {
            origin: "https://Example.com/",
            top_origin: None,
            cross_origin_allowed: false,
        };
        assert_eq!(
            client_data_json(Ceremony::Create, &[0xfb, 0xff, 0x01, 0x02], &c).unwrap(),
            r#"{"type":"webauthn.create","challenge":"-_8BAg","origin":"https://example.com","crossOrigin":false}"#
        );
        let x = Caller::Web {
            origin: "https://a.example.com",
            top_origin: Some("https://top.org:8443"),
            cross_origin_allowed: true,
        };
        assert_eq!(
            client_data_json(Ceremony::Get, b"abcd", &x).unwrap(),
            r#"{"type":"webauthn.get","challenge":"YWJjZA","origin":"https://a.example.com","crossOrigin":true,"topOrigin":"https://top.org:8443"}"#
        );
    }

    #[test]
    fn errors_and_helpers() {
        assert_eq!(
            client_data_json(Ceremony::Get, b"x", &Caller::OsVerified),
            Err(Error::InvalidOrigin)
        );
        let c = Caller::Web {
            origin: "https://a.com",
            top_origin: None,
            cross_origin_allowed: false,
        };
        assert_eq!(
            client_data_json(Ceremony::Get, b"", &c),
            Err(Error::EmptyChallenge)
        );
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(client_data_hash("")[0], 0xe3);
        let mut s = String::new();
        json_string(&mut s, "a\"b\\c\n");
        assert_eq!(s, r#""a\"b\\c\u000a""#);
    }
}

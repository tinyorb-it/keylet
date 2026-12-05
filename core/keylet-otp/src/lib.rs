//! TOTP and HOTP code generation, `otpauth://` URI parsing and the authenticator features
//! that ship free on every device. Parsers here are fuzzed.
//!
//! Implements RFC 4226 (HOTP) and RFC 6238 (TOTP) with SHA-1, SHA-256 and SHA-512.
//! `core/fuzz` is not yet a cargo-fuzz project, so the `otpauth_parse` target is pending;
//! a `proptest` test covers the never-panics property meanwhile.

#![forbid(unsafe_code)]

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Default number of code digits.
pub const DEFAULT_DIGITS: u32 = 6;
/// Default TOTP period in seconds.
pub const DEFAULT_PERIOD: u32 = 30;

/// Errors from building parameters or parsing `otpauth://` input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OtpError {
    /// The input was empty or whitespace only.
    #[error("input is empty")]
    Empty,
    /// The URI scheme was not `otpauth`.
    #[error("not an otpauth:// URI")]
    BadScheme,
    /// The OTP type was neither `totp` nor `hotp`.
    #[error("unknown OTP type")]
    BadType,
    /// The `secret` parameter is missing.
    #[error("missing secret")]
    MissingSecret,
    /// The secret is not valid base32 or decodes to no bytes.
    #[error("secret is not valid base32")]
    BadSecret,
    /// Unknown `algorithm` value.
    #[error("unsupported algorithm")]
    BadAlgorithm,
    /// `digits` outside 6..=8 or not a number.
    #[error("digits must be 6, 7 or 8")]
    BadDigits,
    /// `period` zero or not a number.
    #[error("period must be a positive integer")]
    BadPeriod,
    /// `counter` missing for HOTP or not a number.
    #[error("counter missing or invalid")]
    BadCounter,
    /// Invalid percent-encoding or non-UTF-8 text.
    #[error("invalid percent-encoding")]
    BadEncoding,
}

/// HMAC hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Algorithm {
    /// HMAC-SHA-1 (the common default).
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

/// Parameters for generating codes. The secret is zeroized on drop and never printed by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpParams {
    /// HMAC algorithm.
    pub algorithm: Algorithm,
    /// Number of digits, 6..=8.
    pub digits: u32,
    /// Time step in seconds (> 0).
    pub period: u32,
    secret: Vec<u8>,
}

impl TotpParams {
    /// Build parameters from raw secret bytes, validating digits and period.
    pub fn new(
        algorithm: Algorithm,
        digits: u32,
        period: u32,
        secret: Vec<u8>,
    ) -> Result<Self, OtpError> {
        let secret = Zeroizing::new(secret);
        if !(6..=8).contains(&digits) {
            return Err(OtpError::BadDigits);
        }
        if period == 0 {
            return Err(OtpError::BadPeriod);
        }
        if secret.is_empty() {
            return Err(OtpError::BadSecret);
        }
        Ok(Self {
            algorithm,
            digits,
            period,
            secret: secret.to_vec(),
        })
    }

    /// SHA-1, 6 digits, 30 s defaults with the given secret bytes.
    pub fn with_defaults(secret: Vec<u8>) -> Result<Self, OtpError> {
        Self::new(Algorithm::Sha1, DEFAULT_DIGITS, DEFAULT_PERIOD, secret)
    }

    /// The raw secret bytes.
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }
}

impl Drop for TotpParams {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for TotpParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpParams")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// A generated TOTP code and its remaining validity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    /// Zero-padded code.
    pub code: String,
    /// Seconds until the code rolls over (1..=period).
    pub seconds_remaining: u32,
    /// The period used.
    pub period: u32,
}

fn hmac_bytes(alg: Algorithm, key: &[u8], msg: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length, so `new_from_slice` cannot fail; the fallback keeps
    // the function total without a panic path.
    macro_rules! run {
        ($h:ty) => {
            match Hmac::<$h>::new_from_slice(key) {
                Ok(mut m) => {
                    m.update(msg);
                    m.finalize().into_bytes().to_vec()
                }
                Err(_) => Vec::new(),
            }
        };
    }
    match alg {
        Algorithm::Sha1 => run!(Sha1),
        Algorithm::Sha256 => run!(Sha256),
        Algorithm::Sha512 => run!(Sha512),
    }
}

/// HOTP (RFC 4226) for the given counter. Uses `params.algorithm`, `digits` and `secret`.
pub fn hotp(params: &TotpParams, counter: u64) -> String {
    let mac = Zeroizing::new(hmac_bytes(
        params.algorithm,
        &params.secret,
        &counter.to_be_bytes(),
    ));
    let Some(&last) = mac.last() else {
        return String::new();
    };
    let off = (last & 0x0f) as usize;
    let bin = mac
        .get(off..off + 4)
        .map(|b| u32::from_be_bytes([b[0] & 0x7f, b[1], b[2], b[3]]))
        .unwrap_or(0);
    let modulus = 10u32.pow(params.digits);
    format!("{:0width$}", bin % modulus, width = params.digits as usize)
}

/// TOTP (RFC 6238) at `unix_time_secs`.
pub fn totp(params: &TotpParams, unix_time_secs: u64) -> TotpCode {
    let period = u64::from(params.period);
    let counter = unix_time_secs / period;
    let remaining = period - unix_time_secs % period;
    TotpCode {
        code: hotp(params, counter),
        seconds_remaining: remaining as u32,
        period: params.period,
    }
}

/// OTP kind carried by a URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpKind {
    /// Time based.
    Totp,
    /// Counter based, with the initial counter.
    Hotp {
        /// Counter from the URI.
        counter: u64,
    },
}

/// A parsed OTP entry: generation parameters plus display metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpEntry {
    /// TOTP or HOTP.
    pub kind: OtpKind,
    /// Issuer, from the `issuer` parameter or the label prefix.
    pub issuer: Option<String>,
    /// Account name, from the label.
    pub account: Option<String>,
    /// Generation parameters.
    pub params: TotpParams,
}

fn percent_decode(s: &str) -> Result<String, OtpError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hex = b.get(i + 1..i + 3).ok_or(OtpError::BadEncoding)?;
                let hex = std::str::from_utf8(hex).map_err(|_| OtpError::BadEncoding)?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| OtpError::BadEncoding)?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| OtpError::BadEncoding)
}

fn decode_secret(s: &str) -> Result<Vec<u8>, OtpError> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(OtpError::BadSecret);
    }
    BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| OtpError::BadSecret)
}

fn parse_alg(s: &str) -> Result<Algorithm, OtpError> {
    match s.to_ascii_uppercase().as_str() {
        "SHA1" => Ok(Algorithm::Sha1),
        "SHA256" => Ok(Algorithm::Sha256),
        "SHA512" => Ok(Algorithm::Sha512),
        _ => Err(OtpError::BadAlgorithm),
    }
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// Parse an `otpauth://totp/...` or `otpauth://hotp/...` URI, or a bare base32 secret
/// (SHA-1, 6 digits, 30 s). Never panics.
pub fn parse(input: &str) -> Result<OtpEntry, OtpError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(OtpError::Empty);
    }
    let Some((scheme, rest)) = input.split_once("://") else {
        let secret = decode_secret(input)?;
        return Ok(OtpEntry {
            kind: OtpKind::Totp,
            issuer: None,
            account: None,
            params: TotpParams::with_defaults(secret)?,
        });
    };
    if !scheme.eq_ignore_ascii_case("otpauth") {
        return Err(OtpError::BadScheme);
    }
    let rest = rest.split('#').next().unwrap_or("");
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (typ, label) = path.split_once('/').unwrap_or((path, ""));
    let is_hotp = if typ.eq_ignore_ascii_case("totp") {
        false
    } else if typ.eq_ignore_ascii_case("hotp") {
        true
    } else {
        return Err(OtpError::BadType);
    };

    let label = percent_decode(label)?;
    let (mut issuer, account) = match label.split_once(':') {
        Some((i, a)) => (non_empty(i), non_empty(a)),
        None => (None, non_empty(&label)),
    };

    let (mut secret, mut alg, mut digits, mut period, mut counter) =
        (None, Algorithm::Sha1, DEFAULT_DIGITS, DEFAULT_PERIOD, None);
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = percent_decode(v)?;
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(Zeroizing::new(decode_secret(&v)?)),
            "issuer" => {
                if let Some(i) = non_empty(&v) {
                    issuer = Some(i);
                }
            }
            "algorithm" => alg = parse_alg(v.trim())?,
            "digits" => digits = v.trim().parse().map_err(|_| OtpError::BadDigits)?,
            "period" => period = v.trim().parse().map_err(|_| OtpError::BadPeriod)?,
            "counter" => counter = Some(v.trim().parse().map_err(|_| OtpError::BadCounter)?),
            _ => {}
        }
    }
    let secret = secret.ok_or(OtpError::MissingSecret)?;
    let kind = if is_hotp {
        OtpKind::Hotp {
            counter: counter.ok_or(OtpError::BadCounter)?,
        }
    } else {
        OtpKind::Totp
    };
    Ok(OtpEntry {
        kind,
        issuer,
        account,
        params: TotpParams::new(alg, digits, period, secret.to_vec())?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn p(alg: Algorithm, digits: u32, secret: &[u8]) -> TotpParams {
        TotpParams::new(alg, digits, 30, secret.to_vec()).unwrap()
    }

    #[test]
    fn rfc4226_appendix_d() {
        let params = p(Algorithm::Sha1, 6, b"12345678901234567890");
        let want = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(hotp(&params, i as u64), *w);
        }
    }

    #[test]
    fn rfc6238_appendix_b() {
        let s1 = b"12345678901234567890".to_vec();
        let s256 = b"12345678901234567890123456789012".to_vec();
        let s512 = b"1234567890123456789012345678901234567890123456789012345678901234".to_vec();
        let cases: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, a, b, c) in cases {
            assert_eq!(totp(&p(Algorithm::Sha1, 8, &s1), t).code, a);
            assert_eq!(totp(&p(Algorithm::Sha256, 8, &s256), t).code, b);
            assert_eq!(totp(&p(Algorithm::Sha512, 8, &s512), t).code, c);
        }
    }

    #[test]
    fn remaining_time() {
        let params = p(Algorithm::Sha1, 6, b"12345678901234567890");
        let c = totp(&params, 59);
        assert_eq!((c.seconds_remaining, c.period), (1, 30));
        assert_eq!(totp(&params, 60).seconds_remaining, 30);
    }

    #[test]
    fn debug_hides_secret() {
        let s = format!("{:?}", p(Algorithm::Sha1, 6, b"supersecretvalue"));
        assert!(s.contains("redacted"));
        assert!(!s.contains("115")); // no byte dump of 's' (115)
    }

    #[test]
    fn google_style_uri() {
        let e =
            parse("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
                .unwrap();
        assert_eq!(e.issuer.as_deref(), Some("Example"));
        assert_eq!(e.account.as_deref(), Some("alice@google.com"));
        assert_eq!(e.kind, OtpKind::Totp);
        assert_eq!(e.params.secret(), b"Hello!\xde\xad\xbe\xef");
        assert_eq!((e.params.digits, e.params.period), (6, 30));
    }

    #[test]
    fn issuer_in_label_only_and_param_wins() {
        let e =
            parse("otpauth://totp/ACME%20Co:john.doe%40email.com?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(e.issuer.as_deref(), Some("ACME Co"));
        assert_eq!(e.account.as_deref(), Some("john.doe@email.com"));
        let e = parse("otpauth://totp/Old:bob?secret=JBSWY3DPEHPK3PXP&issuer=New").unwrap();
        assert_eq!(e.issuer.as_deref(), Some("New"));
        let e = parse("otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!((e.issuer, e.account.as_deref()), (None, Some("bob")));
    }

    #[test]
    fn lowercase_padding_spaces() {
        let a = parse("otpauth://totp/x?secret=jbswy3dpehpk3pxp").unwrap();
        let b = parse("otpauth://totp/x?secret=JBSW%20Y3DP%20EHPK%203PXP").unwrap();
        let c = parse("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(a.params.secret(), b.params.secret());
        assert_eq!(a.params.secret(), c.params.secret());
        // 5 bytes -> 8 chars with no padding; 4 bytes -> 7 chars + "=" padding
        let d = parse("MFRGGZA=").unwrap();
        let e = parse("MFRGGZA").unwrap();
        assert_eq!(d.params.secret(), e.params.secret());
        assert_eq!(e.params.secret(), b"abcd");
    }

    #[test]
    fn options_and_hotp() {
        let e = parse(
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=sha256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(
            (e.params.algorithm, e.params.digits, e.params.period),
            (Algorithm::Sha256, 8, 60)
        );
        let h =
            parse("otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=5").unwrap();
        assert_eq!(h.kind, OtpKind::Hotp { counter: 5 });
        assert_eq!(hotp(&h.params, 5), "254676");
    }

    #[test]
    fn rejects_bad_input() {
        let bad = [
            ("", OtpError::Empty),
            ("http://x", OtpError::BadScheme),
            ("otpauth://foo/x?secret=AAAA", OtpError::BadType),
            ("otpauth://totp/x", OtpError::MissingSecret),
            ("otpauth://totp/x?secret=!!!", OtpError::BadSecret),
            (
                "otpauth://totp/x?secret=MFRGGZA&algorithm=md5",
                OtpError::BadAlgorithm,
            ),
            (
                "otpauth://totp/x?secret=MFRGGZA&digits=9",
                OtpError::BadDigits,
            ),
            (
                "otpauth://totp/x?secret=MFRGGZA&period=0",
                OtpError::BadPeriod,
            ),
            ("otpauth://hotp/x?secret=MFRGGZA", OtpError::BadCounter),
            ("otpauth://totp/%zz?secret=MFRGGZA", OtpError::BadEncoding),
            ("not base32 at all 1", OtpError::BadSecret),
        ];
        for (i, e) in bad {
            assert_eq!(parse(i).unwrap_err(), e, "{i}");
        }
    }

    proptest! {
        #[test]
        fn parse_never_panics(s in any::<String>()) {
            let _ = parse(&s);
        }
        #[test]
        fn parse_never_panics_uri_like(s in "otpauth://(totp|hotp)/[ -~]{0,40}\\?[ -~]{0,80}") {
            let _ = parse(&s);
        }
    }
}

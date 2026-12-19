//! RP ID and origin checks (`docs/CRYPTO.md` §12).

use crate::Error;

/// Who is calling the authenticator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller<'a> {
    /// A web page, as reported by the browser extension shim.
    Web {
        /// The serialized origin of the calling frame, for example `https://login.example.com`.
        origin: &'a str,
        /// The serialized origin of the top-level page, when the caller is in a frame.
        top_origin: Option<&'a str>,
        /// Whether the user has allowed this cross-origin use.
        cross_origin_allowed: bool,
    },
    /// A call that arrives through an OS credential-provider entry point (Apple AutoFill, Android
    /// Credential Manager with a verified app), where the OS already bound the RP ID to the
    /// caller. Use ONLY for such entry points; only the RP ID syntax and public-suffix checks run.
    OsVerified,
}

/// A parsed, normalized origin.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    https: bool,
    host: String,
    port: Option<u16>,
}

impl Origin {
    fn serialize(&self) -> String {
        let mut s = String::from(if self.https { "https://" } else { "http://" });
        s.push_str(&self.host);
        if let Some(p) = self.port {
            s.push(':');
            s.push_str(&p.to_string());
        }
        s
    }
}

/// Syntax check for a lowercase ASCII host name (also used for RP IDs).
pub(crate) fn valid_hostname(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 || !h.is_ascii() {
        return false;
    }
    let mut last_numeric = false;
    for label in h.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
            return false;
        }
        if !b
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return false;
        }
        last_numeric = b.iter().all(u8::is_ascii_digit);
    }
    // IPv4 literals (and anything ending in a numeric label) are not domain names.
    !last_numeric
}

fn parse_origin(s: &str) -> Result<Origin, Error> {
    let s = s.strip_suffix('/').unwrap_or(s);
    let (scheme, rest) = s.split_once("://").ok_or(Error::InvalidOrigin)?;
    let https = match scheme {
        "https" => true,
        "http" => false,
        _ => return Err(Error::InvalidOrigin),
    };
    if rest.is_empty()
        || !rest.is_ascii()
        || rest
            .bytes()
            .any(|c| matches!(c, b'/' | b'?' | b'#' | b'@' | b'\\' | b'[' | b']') || c <= b' ')
    {
        return Err(Error::InvalidOrigin);
    }
    let (host, port) = match rest.split_once(':') {
        None => (rest, None),
        Some((h, p)) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) {
                return Err(Error::InvalidOrigin);
            }
            let n: u32 = p.parse().map_err(|_| Error::InvalidOrigin)?;
            if n == 0 || n > 65535 {
                return Err(Error::InvalidOrigin);
            }
            #[allow(clippy::cast_possible_truncation)]
            (h, Some(n as u16))
        }
    };
    let host = host.to_ascii_lowercase();
    if !valid_hostname(&host) {
        return Err(Error::InvalidOrigin);
    }
    if !https && host != "localhost" {
        return Err(Error::InvalidOrigin);
    }
    // The default port is not part of the serialized origin.
    let port = match (https, port) {
        (true, Some(443)) | (false, Some(80)) => None,
        (_, p) => p,
    };
    Ok(Origin { https, host, port })
}

/// The serialized origin used in `clientDataJSON`: `scheme://host[:port]`, lowercase host, no
/// trailing slash, default port omitted. Accepts only `https`, or `http` for `localhost`.
///
/// # Errors
/// [`Error::InvalidOrigin`] when the string is not exactly an origin.
pub fn normalize_origin(origin: &str) -> Result<String, Error> {
    parse_origin(origin).map(|o| o.serialize())
}

/// Checks that `caller` may use `rp_id` and returns the normalized (ASCII-lowercased) RP ID.
///
/// The RP ID must be a valid ASCII domain (punycode for international names), must not be a
/// public suffix, and for web callers must equal the origin's host or be a registrable suffix of
/// it. A cross-origin frame needs `cross_origin_allowed`.
///
/// # Errors
/// See [`Error`]: `InvalidRpId`, `PublicSuffix`, `InvalidOrigin`, `RpIdNotAllowed`,
/// `CrossOriginNotAllowed`.
pub fn check_rp_id(caller: &Caller, rp_id: &str) -> Result<String, Error> {
    if !rp_id.is_ascii() {
        return Err(Error::InvalidRpId);
    }
    let rp = rp_id.to_ascii_lowercase();
    if !valid_hostname(&rp) {
        return Err(Error::InvalidRpId);
    }
    if rp != "localhost" && psl::domain(rp.as_bytes()).is_none() {
        return Err(Error::PublicSuffix);
    }
    if let Caller::Web {
        origin,
        top_origin,
        cross_origin_allowed,
    } = caller
    {
        let o = parse_origin(origin)?;
        let matches = o.host == rp
            || (o.host.len() > rp.len()
                && o.host.ends_with(rp.as_str())
                && o.host.as_bytes()[o.host.len() - rp.len() - 1] == b'.');
        if !matches {
            return Err(Error::RpIdNotAllowed);
        }
        if let Some(t) = top_origin
            && parse_origin(t)? != o
            && !cross_origin_allowed
        {
            return Err(Error::CrossOriginNotAllowed);
        }
    }
    Ok(rp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn web(origin: &str) -> Caller<'_> {
        Caller::Web {
            origin,
            top_origin: None,
            cross_origin_allowed: false,
        }
    }

    #[test]
    fn matrix() {
        let ok = |o, r: &str| check_rp_id(&web(o), r);
        assert_eq!(
            ok("https://login.example.com", "example.com").unwrap(),
            "example.com"
        );
        assert!(ok("https://login.example.com", "login.example.com").is_ok());
        assert_eq!(
            ok("https://login.example.com", "other.com"),
            Err(Error::RpIdNotAllowed)
        );
        assert_eq!(ok("https://evil.co.uk", "co.uk"), Err(Error::PublicSuffix));
        assert_eq!(
            ok("https://x.github.io", "github.io"),
            Err(Error::PublicSuffix)
        );
        assert!(ok("https://user.github.io", "user.github.io").is_ok());
        assert_eq!(
            ok("http://example.com", "example.com"),
            Err(Error::InvalidOrigin)
        );
        assert!(ok("http://localhost:8080", "localhost").is_ok());
        assert!(ok("https://a.b.example.com/", "EXAMPLE.com").is_ok());
        assert_eq!(
            ok("https://notexample.com", "example.com"),
            Err(Error::RpIdNotAllowed)
        );
        for bad in [
            "https://[::1]",
            "https://127.0.0.1",
            "https://example.com/path",
            "https://example.com?q=1",
            "https://u@example.com",
            "https://example.com#f",
            "https://example.com:+80",
            "https://example.com:0",
            "https://example.com:65536",
            "https://example.com//",
            "ftp://example.com",
        ] {
            assert_eq!(ok(bad, "example.com"), Err(Error::InvalidOrigin), "{bad}");
        }
        assert_eq!(
            ok("https://example.com", "exämple.com"),
            Err(Error::InvalidRpId)
        );
        assert_eq!(
            ok("https://example.com", "127.0.0.1"),
            Err(Error::InvalidRpId)
        );
        assert_eq!(ok("https://example.com", "-a.com"), Err(Error::InvalidRpId));
        assert_eq!(ok("https://example.com", "a..com"), Err(Error::InvalidRpId));
        assert_eq!(ok("https://example.com", ""), Err(Error::InvalidRpId));
        assert_eq!(ok("https://example.com", "com"), Err(Error::PublicSuffix));
        assert_eq!(
            ok("https://x.unknowntld", "unknowntld"),
            Err(Error::PublicSuffix)
        );
        assert!(ok("https://foo.unknowntld", "foo.unknowntld").is_ok());
    }

    #[test]
    fn cross_origin() {
        let c = |allowed| Caller::Web {
            origin: "https://a.example.com",
            top_origin: Some("https://other.org"),
            cross_origin_allowed: allowed,
        };
        assert_eq!(
            check_rp_id(&c(false), "example.com"),
            Err(Error::CrossOriginNotAllowed)
        );
        assert!(check_rp_id(&c(true), "example.com").is_ok());
        let same = Caller::Web {
            origin: "https://a.example.com:443",
            top_origin: Some("https://a.example.com"),
            cross_origin_allowed: false,
        };
        assert!(check_rp_id(&same, "example.com").is_ok());
    }

    #[test]
    fn os_verified_checks_syntax_only() {
        assert_eq!(
            check_rp_id(&Caller::OsVerified, "Example.COM").unwrap(),
            "example.com"
        );
        assert_eq!(
            check_rp_id(&Caller::OsVerified, "co.uk"),
            Err(Error::PublicSuffix)
        );
        assert_eq!(
            check_rp_id(&Caller::OsVerified, "é.com"),
            Err(Error::InvalidRpId)
        );
    }

    #[test]
    fn normalize() {
        assert_eq!(
            normalize_origin("HTTPS://X.com:443/").unwrap_err(),
            Error::InvalidOrigin
        );
        assert_eq!(
            normalize_origin("https://X.com:8443/").unwrap(),
            "https://x.com:8443"
        );
        assert_eq!(
            normalize_origin("https://x.com:443").unwrap(),
            "https://x.com"
        );
    }
}

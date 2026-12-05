//! A web origin as the browser extension reports it (ADR 0006 section 4): `http` or `https` only.

/// `http` or `https` origin: scheme, lowercase host, optional non-default port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionOrigin {
    pub scheme: String,
    /// Lowercased, without brackets for IPv6.
    pub host: String,
    pub port: Option<u16>,
}

/// Host and optional port from a URL's authority; `None` when it has credentials or no host.
fn split_authority(rest: &str) -> Option<(String, Option<u16>)> {
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, after) = r.split_once(']')?;
        (
            h,
            after.strip_prefix(':').or(after.is_empty().then_some(""))?,
        )
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p),
            None => (authority, ""),
        }
    };
    if host.is_empty() || host.contains(['[', ']', '\\']) {
        return None;
    }
    let port = if port.is_empty() {
        None
    } else {
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(port.parse::<u16>().ok()?)
    };
    Some((host.to_lowercase(), port))
}

impl ExtensionOrigin {
    /// `None` unless `text` is an http or https URL with a host and no credentials. A path, query or
    /// fragment is dropped. The scheme's default port is dropped.
    pub fn parse(text: &str) -> Option<Self> {
        let (scheme, rest) = text.split_once("://")?;
        let scheme = scheme.to_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let (host, port) = split_authority(rest)?;
        let default = if scheme == "https" { 443 } else { 80 };
        Some(Self {
            scheme,
            host,
            port: port.filter(|p| *p != default),
        })
    }

    /// `scheme://host[:port]`, the form stored as a login's URL.
    pub fn string(&self) -> String {
        let h = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(p) => format!("{}://{h}:{p}", self.scheme),
            None => format!("{}://{h}", self.scheme),
        }
    }

    pub fn is_secure(&self) -> bool {
        self.scheme == "https"
    }

    /// Same scheme and the same registrable domain (public suffix list); never for IPs or single labels.
    pub fn is_same_site(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && registrable_domain(&self.host)
                .is_some_and(|a| Some(a) == registrable_domain(&other.host))
    }
}

/// The registrable domain of a host (lowercased, trailing dot dropped), as the core computes it.
pub fn registrable_domain(host: &str) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_lowercase();
    keylet_vault::registrable_domain(&h).map(str::to_owned)
}

/// Is `text` a stored URL that is explicitly `http://` and has exactly `host`?
pub(crate) fn is_http_url(text: &str, host: &str) -> bool {
    let t = text.trim();
    let Some(rest) = t
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &t[7..])
    else {
        return false;
    };
    // A stored URL may carry credentials; only its host matters here.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    split_authority(hostport).is_some_and(|(h, _)| h == host.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(t: &str) -> Option<String> {
        ExtensionOrigin::parse(t).map(|o| o.string())
    }

    #[test]
    fn origin_parsing() {
        assert_eq!(
            s("https://Example.COM/path?q=1").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            s("http://192.168.1.1:8080").as_deref(),
            Some("http://192.168.1.1:8080")
        );
        assert_eq!(
            s("https://example.com:443").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            s("https://[::1]:3000/x").as_deref(),
            Some("https://[::1]:3000")
        );
        for bad in [
            "ftp://example.com",
            "chrome-extension://abc",
            "javascript:alert(1)",
            "https://u:p@example.com",
            "example.com",
            "",
            "https://",
            "https://example.com:99999",
            "https://exa mple.com",
        ] {
            assert!(ExtensionOrigin::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn http_url_check() {
        assert!(is_http_url("http://Router3.test/admin", "router3.test"));
        assert!(is_http_url("  http://router3.test:8080 ", "router3.test"));
        assert!(!is_http_url("https://router3.test", "router3.test"));
        assert!(!is_http_url("router3.test", "router3.test"));
        assert!(!is_http_url("http://other.test", "router3.test"));
    }

    #[test]
    fn same_site() {
        let a = ExtensionOrigin::parse("https://example.com").unwrap();
        let b = ExtensionOrigin::parse("https://login.example.com").unwrap();
        let c = ExtensionOrigin::parse("http://login.example.com").unwrap();
        let d = ExtensionOrigin::parse("https://example.com.evil.test").unwrap();
        assert!(a.is_same_site(&b));
        assert!(!a.is_same_site(&c));
        assert!(!a.is_same_site(&d));
    }
}

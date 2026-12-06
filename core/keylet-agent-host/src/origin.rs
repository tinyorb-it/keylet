//! Exact origins for agent fills (ADR 0009 §2 as amended by review S1): scheme + host + port,
//! `https` only, no registrable-domain or `www.` fallback. Hosts must be ASCII (an IDN arrives as
//! punycode from the browser). The default port 443 is dropped, so `https://a.com:443` and
//! `https://a.com/` both normalise to `https://a.com`, as `URL.origin` does in the extension.

/// Splits `rest` (what follows `scheme://`) into the authority and what comes after it.
fn split_authority(rest: &str) -> (&str, &str) {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest.split_at(end)
}

/// `host[:port]` normalised: lowercase ASCII host, port 443 dropped. `None` for userinfo, an
/// empty or non-ASCII host, IPv6 literals, or a bad port.
fn authority(auth: &str) -> Option<String> {
    if auth.is_empty() || auth.contains('@') || auth.starts_with('[') {
        return None;
    }
    let (host, port) = match auth.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (auth, None),
    };
    let host = host.to_ascii_lowercase();
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if !host_ok {
        return None;
    }
    match port {
        None => Some(host),
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            match p.parse::<u16>().ok()? {
                0 => None,
                443 => Some(host),
                n => Some(format!("{host}:{n}")),
            }
        }
    }
}

/// An `https` origin given by an agent or the extension: `https://host[:port]`, optionally with a
/// single trailing `/`. A path, query, fragment, another scheme or userinfo is refused.
pub fn parse_https_origin(raw: &str) -> Option<String> {
    let s = raw.trim();
    let scheme_end = s.find("://")?;
    if !s[..scheme_end].eq_ignore_ascii_case("https") {
        return None;
    }
    let (auth, tail) = split_authority(&s[scheme_end + 3..]);
    if !(tail.is_empty() || tail == "/") {
        return None;
    }
    Some(format!("https://{}", authority(auth)?))
}

/// True when `raw` names an origin with a scheme other than https (so the error can say so).
pub fn is_insecure(raw: &str) -> bool {
    let s = raw.trim();
    s.find("://")
        .is_some_and(|i| !s[..i].eq_ignore_ascii_case("https"))
}

/// The https origin of a URL stored on a login. Scheme-less URLs count as https (ADR 0006 §4);
/// `http://` and other schemes give `None`. The path is ignored.
pub fn item_url_origin(url: &str) -> Option<String> {
    let s = url.trim();
    let rest = match s.find("://") {
        Some(i) if s[..i].eq_ignore_ascii_case("https") => &s[i + 3..],
        Some(_) => return None,
        None => s,
    };
    let (auth, _) = split_authority(rest);
    Some(format!("https://{}", authority(auth)?))
}

/// The distinct https origins of a login's URLs, in the order stored.
pub fn item_origins(urls: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for u in urls {
        if let Some(o) = item_url_origin(u)
            && !out.contains(&o)
        {
            out.push(o);
        }
    }
    out
}

/// The host a `list_credentials(site)` argument names: a bare host (`github.com`) or any URL.
pub fn site_host(raw: &str) -> Option<String> {
    let s = raw.trim();
    let rest = match s.find("://") {
        Some(i) => &s[i + 3..],
        None => s,
    };
    let (auth, _) = split_authority(rest);
    let host = authority(auth)?;
    Some(host.split(':').next().unwrap_or_default().to_owned())
}

/// The host shown as a login's site in lists: the host of its first URL, any scheme.
pub fn display_site(urls: &[String]) -> String {
    urls.iter().find_map(|u| site_host(u)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_origins_are_exact() {
        assert_eq!(
            parse_https_origin("https://GitHub.com").as_deref(),
            Some("https://github.com")
        );
        assert_eq!(
            parse_https_origin("https://github.com/").as_deref(),
            Some("https://github.com")
        );
        assert_eq!(
            parse_https_origin("https://a.com:443").as_deref(),
            Some("https://a.com")
        );
        assert_eq!(
            parse_https_origin("https://a.com:8443").as_deref(),
            Some("https://a.com:8443")
        );
        for bad in [
            "http://github.com",
            "github.com",
            "https://github.com/login",
            "https://github.com?x",
            "https://user@github.com",
            "https://",
            "https://a..com",
            "https://ä.com",
            "https://[::1]",
            "https://a.com:0",
            "https://a.com:99999",
            "javascript://a.com",
        ] {
            assert_eq!(parse_https_origin(bad), None, "{bad}");
        }
        assert!(is_insecure("http://a.com"));
        assert!(!is_insecure("https://a.com"));
    }

    #[test]
    fn item_urls_give_https_origins_only() {
        let urls = [
            "github.com/login".to_owned(),
            "https://github.com/settings".to_owned(),
            "http://router.local".to_owned(),
            "https://gist.github.com".to_owned(),
            "ftp://x.com".to_owned(),
        ];
        assert_eq!(
            item_origins(&urls),
            ["https://github.com", "https://gist.github.com"]
        );
    }

    #[test]
    fn site_hosts() {
        assert_eq!(site_host("GitHub.com").as_deref(), Some("github.com"));
        assert_eq!(
            site_host("https://github.com/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(site_host("http://a.com:8080").as_deref(), Some("a.com"));
        assert_eq!(site_host("").as_deref(), None);
        assert_eq!(display_site(&["https://www.x.com/a".into()]), "www.x.com");
    }
}

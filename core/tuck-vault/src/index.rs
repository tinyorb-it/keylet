//! In-memory search index, built on unlock and zeroized on lock.

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Lowercased searchable text for one item.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct IndexEntry {
    title: String,
    username: String,
    /// Normalised hosts of the item's URLs, in URL order.
    pub hosts: Vec<String>,
}

/// Extracts the lowercase host from a URL or bare host string: scheme, userinfo, port, path,
/// query and fragment are dropped. Returns `None` if nothing host-like remains.
pub fn host_of(url: &str) -> Option<String> {
    let s = url.trim();
    let s = s.split_once("://").map_or(s, |(_, rest)| rest);
    let authority = s.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next()? // IPv6 literal
    } else {
        hostport.split(':').next()?
    };
    let host = host.trim_end_matches('.').to_lowercase();
    (!host.is_empty()).then_some(host)
}

fn strip_www(h: &str) -> &str {
    h.strip_prefix("www.").unwrap_or(h)
}

/// Host match used for AutoFill and the browser extension:
/// 3 exact host, 2 the same host ignoring a leading `www.`, 1 the same registrable domain
/// (public suffix list, private section included, so `a.github.io` and `b.github.io` never match), 0 none.
/// IP addresses and single-label hosts (`localhost`) only match exactly.
pub fn host_match(item_host: &str, query_host: &str) -> u8 {
    if item_host == query_host {
        3
    } else if strip_www(item_host) == strip_www(query_host) {
        2
    } else if registrable_domain(item_host)
        .is_some_and(|d| Some(d) == registrable_domain(query_host))
    {
        1
    } else {
        0
    }
}

/// The registrable domain ("eTLD+1") of a lowercased host, or `None` for IPs, single labels and bare suffixes.
pub fn registrable_domain(host: &str) -> Option<&str> {
    if host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') || !host.contains('.') {
        return None;
    }
    let d = psl::domain(host.as_bytes())?;
    std::str::from_utf8(d.as_bytes()).ok()
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
}

impl IndexEntry {
    pub(crate) fn new(title: &str, username: &str, urls: &[String]) -> Self {
        let mut hosts: Vec<String> = urls.iter().filter_map(|u| host_of(u)).collect();
        hosts.dedup();
        Self {
            title: title.to_lowercase(),
            username: username.to_lowercase(),
            hosts,
        }
    }

    pub(crate) fn title_lc(&self) -> &str {
        &self.title
    }

    pub(crate) fn primary_host(&self) -> Option<&str> {
        self.hosts.first().map(String::as_str)
    }

    /// Best host match (see [`host_match`]) of this entry against `host`.
    pub(crate) fn host_score(&self, host: &str) -> u8 {
        self.hosts
            .iter()
            .map(|h| host_match(h, host))
            .max()
            .unwrap_or(0)
    }

    /// Rank for a lowercased, trimmed, non-empty query: 5 exact host (or `www.`), 4 same registrable domain, 3 title prefix,
    /// 2 word prefix, 1 substring, 0 no match.
    pub(crate) fn score(&self, q: &str, q_host: Option<&str>) -> u8 {
        // A typed host ranks its own logins first (exact or `www.`); the rest of the same site comes next,
        // so searching one subdomain doesn't put the whole registrable domain on top.
        match q_host.map(|qh| self.host_score(qh)) {
            Some(3 | 2) => return 5,
            Some(1) => return 4,
            _ => {}
        }
        if self.title.starts_with(q) {
            return 3;
        }
        let fields = || {
            std::iter::once(self.title.as_str())
                .chain(std::iter::once(self.username.as_str()))
                .chain(self.hosts.iter().map(String::as_str))
        };
        if fields().any(|f| words(f).any(|w| w.starts_with(q))) {
            return 2;
        }
        if fields().any(|f| f.contains(q)) {
            return 1;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(
            host_of("https://User:pw@WWW.Example.com:8443/a?b#c").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(host_of("example.com/login").as_deref(), Some("example.com"));
        assert_eq!(host_of("http://[::1]:80/").as_deref(), Some("::1"));
        assert_eq!(host_of("  "), None);
        assert_eq!(host_of("https:///x"), None);
        assert_eq!(host_match("www.a.com", "a.com"), 2);
        assert_eq!(host_match("a.com", "a.com"), 3);
        assert_eq!(host_match("evil-a.com", "a.com"), 0);
        assert_eq!(host_match("login.a.com", "a.com"), 1);
        assert_eq!(host_match("web.facebook.com", "www.facebook.com"), 1);
        assert_eq!(host_match("a.co.uk", "b.co.uk"), 0);
        assert_eq!(host_match("x.a.co.uk", "a.co.uk"), 1);
        assert_eq!(host_match("alice.github.io", "bob.github.io"), 0);
        assert_eq!(host_match("10.0.0.1", "10.0.0.2"), 0);
        assert_eq!(host_match("localhost", "other"), 0);
        assert_eq!(registrable_domain("gist.github.com"), Some("github.com"));
        assert_eq!(registrable_domain("co.uk"), None);
    }
}

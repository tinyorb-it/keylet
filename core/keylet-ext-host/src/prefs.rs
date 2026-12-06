//! What the owner tells the browser extension to do on web pages (Settings > Autofill, ADR 0006
//! section 9). Port of `ExtensionPreferences.swift`: the app owns these, the extension asks for them
//! over the sealed channel (`prefs`) and enforces them in the browser.

/// Domains where Keylet stays quiet, and whether the inline list opens by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionPreferences {
    /// Normalised domains: lowercase, no scheme, path, port or `www.`; each covers its subdomains too.
    pub blocked_sites: Vec<String>,
    /// Open the inline list as soon as a login field is focused (default). Off: only the field icon shows.
    pub show_list_on_focus: bool,
}

impl Default for ExtensionPreferences {
    fn default() -> Self {
        Self {
            blocked_sites: Vec::new(),
            show_list_on_focus: true,
        }
    }
}

/// The list of websites where Keylet stays out of the way. Same rules as the Mac
/// (`BlockedSites` in `ExtensionPreferences.swift`) and the extension (`prefs.ts`); all three read
/// `core/vectors/blocked-sites.json` in their tests.
pub mod blocked_sites {
    /// At most this many entries (the list travels in every session's first reply).
    pub const LIMIT: usize = 200;

    /// A domain from what the owner typed or pasted: `https://www.Example.com/login?x=1` and
    /// `*.example.com` both become `example.com`. `None` when nothing usable is left (empty, no dot,
    /// spaces, odd characters).
    pub fn normalize(input: &str) -> Option<String> {
        let mut s = input.trim().to_lowercase();
        if let Some(i) = s.find("://") {
            s = s[i + 3..].to_owned();
        }
        if let Some(i) = s.find(['/', '?', '#']) {
            s.truncate(i);
        }
        if let Some(i) = s.rfind('@') {
            s = s[i + 1..].to_owned();
        }
        // A port, but not the colons of an IPv6 literal.
        if s.matches(':').count() == 1
            && let Some(i) = s.find(':')
        {
            s.truncate(i);
        }
        while let Some(rest) = s.strip_prefix("*.") {
            s = rest.to_owned();
        }
        if let Some(rest) = s.strip_prefix("www.") {
            s = rest.to_owned();
        }
        while s.ends_with('.') {
            s.pop();
        }
        if s.is_empty() || s.chars().count() > 253 || s.starts_with('.') || s.contains("..") {
            return None;
        }
        // Letters, digits, dash, underscore and dots. Non-ASCII letters pass (internationalised names).
        let ok = s
            .chars()
            .all(|c| c == '.' || c == '-' || c == '_' || c.is_alphabetic() || c.is_ascii_digit());
        if !ok || !(s.contains('.') || s == "localhost") {
            return None;
        }
        Some(s)
    }

    /// Whether `host` is one of `list` or a subdomain of one. `notexample.com` is not `example.com`.
    pub fn is_blocked(host: &str, list: &[String]) -> bool {
        let mut h = host.to_lowercase();
        while h.ends_with('.') {
            h.pop();
        }
        list.iter()
            .any(|d| h == *d || h.strip_suffix(d.as_str()).is_some_and(|p| p.ends_with('.')))
    }

    /// `list` with `input` added (sorted, no duplicates, none that a shorter entry already covers),
    /// or `None` when `input` isn't a domain or the list is full.
    pub fn adding(input: &str, list: &[String]) -> Option<Vec<String>> {
        let domain = normalize(input)?;
        if list.len() >= LIMIT {
            return None;
        }
        if is_blocked(&domain, list) {
            return Some(list.to_vec());
        }
        // The new entry swallows any narrower ones already there.
        let dotted = format!(".{domain}");
        let mut out: Vec<String> = list
            .iter()
            .filter(|d| **d != domain && !d.ends_with(&dotted))
            .cloned()
            .collect();
        out.push(domain);
        out.sort();
        Some(out)
    }

    /// Cleans a stored list: normalised, de-duplicated, sorted, capped.
    pub fn sanitized(list: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for item in list {
            if let Some(next) = adding(item, &out) {
                out = next;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::blocked_sites::*;
    use serde_json::Value;

    fn vectors() -> Value {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/blocked-sites.json");
        serde_json::from_slice(&std::fs::read(path).expect("vector file")).expect("json")
    }

    #[test]
    fn normalize_matches_the_shared_vector() {
        let v = vectors();
        let rows = v["normalize"].as_array().unwrap();
        assert!(rows.len() >= 12);
        for row in rows {
            let input = row[0].as_str().unwrap();
            let want = row[1].as_str().map(str::to_owned);
            assert_eq!(normalize(input), want, "normalize({input:?})");
        }
    }

    #[test]
    fn matching_follows_the_shared_vector() {
        let v = vectors();
        let list: Vec<String> = v["match"]["list"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect();
        let cases = v["match"]["cases"].as_array().unwrap();
        assert!(cases.len() >= 9);
        for c in cases {
            let host = c[0].as_str().unwrap();
            assert_eq!(is_blocked(host, &list), c[1].as_bool().unwrap(), "{host}");
        }
    }

    #[test]
    fn adding_sorts_dedupes_and_lets_a_shorter_entry_swallow_longer_ones() {
        let l = adding("b.example.com", &[]).unwrap();
        let l = adding("https://Zed.org/x", &l).unwrap();
        assert_eq!(l, ["b.example.com", "zed.org"]);
        // Already covered: unchanged.
        assert_eq!(adding("sub.zed.org", &l).unwrap(), l);
        // A shorter entry replaces the narrower one.
        let l = adding("example.com", &l).unwrap();
        assert_eq!(l, ["example.com", "zed.org"]);
        assert_eq!(adding("nodot", &l), None);
        let full: Vec<String> = (0..LIMIT).map(|i| format!("a{i}.com")).collect();
        assert_eq!(adding("new.com", &full), None);
        // Sanitising a messy stored list.
        let messy = ["WWW.A.com", "a.com", "x.a.com", "bad entry", "b.org"].map(String::from);
        assert_eq!(sanitized(&messy), ["a.com", "b.org"]);
    }
}

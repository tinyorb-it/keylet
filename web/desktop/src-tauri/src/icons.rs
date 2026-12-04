//! Site icons: each website's own icon, fetched from that website and nowhere else (no third-party
//! favicon service, so no one else learns which sites are in the vault). The site's home page is
//! read for `<link rel="icon">` / `apple-touch-icon`, then `/favicon.ico` is tried.
//!
//! Only public host names over HTTPS: no IP addresses, no `localhost`, no `.local`/`.lan` names, so
//! opening the vault never probes the local network. Answers are checked by their first bytes
//! (PNG, JPEG, GIF, WebP, ICO, SVG) and capped in size; the UI shows them in an `<img>`, where an
//! SVG can't run scripts. Results, misses included, are cached under the config dir with the host
//! hashed in the file name.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use url::Url;

const MAX_HTML: u64 = 512 * 1024;
const MAX_IMAGE: u64 = 300 * 1024;
/// A miss is retried after this long.
const MISS_TTL: Duration = Duration::from_secs(3 * 24 * 3600);
/// A found icon is fetched again after this long (the old one is kept if that fails).
const HIT_TTL: Duration = Duration::from_secs(30 * 24 * 3600);

/// An icon ready for an `<img src>`; `full` when it is a full-bleed tile (apple-touch-icon).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteIcon {
    pub data_url: String,
    pub full: bool,
}

pub struct IconCache {
    dir: PathBuf,
    mem: Mutex<HashMap<String, Option<Arc<SiteIcon>>>>,
    /// One fetch per host at a time.
    inflight: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    client: OnceLock<Option<reqwest::blocking::Client>>,
}

impl IconCache {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            mem: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            client: OnceLock::new(),
        }
    }

    /// The icon of `host`, or `None` (not a public name, no icon, offline). Blocking.
    pub fn get(&self, host: &str) -> Option<Arc<SiteIcon>> {
        let host = public_host(host)?;
        if let Some(hit) = self
            .mem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host)
        {
            return hit.clone();
        }
        let gate = self
            .inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(host.clone())
            .or_default()
            .clone();
        let _one = gate.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = self
            .mem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host)
        {
            return hit.clone();
        }
        let found = self.load_or_fetch(&host).map(Arc::new);
        self.mem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host, found.clone());
        found
    }

    fn load_or_fetch(&self, host: &str) -> Option<SiteIcon> {
        let key = file_key(host);
        let hit = self.dir.join(format!("{key}.icon"));
        let miss = self.dir.join(format!("{key}.miss"));
        let age = |p: &PathBuf| {
            std::fs::metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
        };
        let cached = std::fs::read(&hit).ok().and_then(|b| decode_cached(&b));
        if let (Some(icon), Some(a)) = (&cached, age(&hit))
            && a < HIT_TTL
        {
            return Some(icon.clone());
        }
        if cached.is_none() && age(&miss).is_some_and(|a| a < MISS_TTL) {
            return None;
        }
        match self.fetch(host) {
            Some((mime, bytes, full)) => {
                let _ = std::fs::create_dir_all(&self.dir);
                let _ = std::fs::write(&hit, encode_cached(&mime, &bytes, full));
                let _ = std::fs::remove_file(&miss);
                Some(to_icon(&mime, &bytes, full))
            }
            None if cached.is_some() => cached,
            None => {
                let _ = std::fs::create_dir_all(&self.dir);
                let _ = std::fs::write(&miss, b"");
                None
            }
        }
    }

    fn client(&self) -> Option<&reqwest::blocking::Client> {
        self.client
            .get_or_init(|| {
                let _ = rustls::crypto::ring::default_provider().install_default();
                reqwest::blocking::Client::builder()
                    .timeout(Duration::from_secs(8))
                    .connect_timeout(Duration::from_secs(5))
                    // At most 4 hops, HTTPS only, public names only.
                    .redirect(reqwest::redirect::Policy::custom(|a| {
                        let ok = a.previous().len() < 4
                            && a.url().scheme() == "https"
                            && a.url().host_str().and_then(public_host).is_some();
                        if ok { a.follow() } else { a.stop() }
                    }))
                    .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Keylet/1.0")
                    .build()
                    .ok()
            })
            .as_ref()
    }

    /// (mime, bytes, full-bleed)
    fn fetch(&self, host: &str) -> Option<(String, Vec<u8>, bool)> {
        let client = self.client()?;
        let home = Url::parse(&format!("https://{host}/")).ok()?;
        let mut tries: Vec<(Url, bool)> = Vec::new();
        let mut base = home.clone();
        if let Ok(r) = client
            .get(home.clone())
            .header("accept", "text/html")
            .send()
            && r.status().is_success()
        {
            base = r.url().clone();
            let mut html = String::new();
            let _ = r.take(MAX_HTML).read_to_string(&mut html);
            tries.extend(icon_links(&html, &base));
        }
        for u in [
            base.join("/favicon.ico").ok(),
            home.join("/favicon.ico").ok(),
        ]
        .into_iter()
        .flatten()
        {
            if !tries.iter().any(|(t, _)| *t == u) {
                tries.push((u, false));
            }
        }
        for (url, full) in tries.into_iter().take(5) {
            if url.scheme() != "https" || url.host_str().and_then(public_host).is_none() {
                continue;
            }
            let Ok(r) = client.get(url).header("accept", "image/*").send() else {
                continue;
            };
            if !r.status().is_success() {
                continue;
            }
            let mut bytes = Vec::new();
            if r.take(MAX_IMAGE + 1).read_to_end(&mut bytes).is_err()
                || bytes.len() as u64 > MAX_IMAGE
            {
                continue;
            }
            if let Some(mime) = sniff(&bytes) {
                return Some((mime.to_owned(), bytes, full));
            }
        }
        None
    }
}

/// A host name worth asking: lowercase, has a dot, not an IP, not a local name.
pub fn public_host(host: &str) -> Option<String> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || !h.contains('.') {
        return None;
    }
    if !h
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    if h.parse::<IpAddr>().is_ok() || h.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        return None;
    }
    // A dotted number like 10.10.10 is not a public name either.
    if h.split('.').all(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    const LOCAL: [&str; 8] = [
        "localhost",
        "local",
        "lan",
        "home",
        "internal",
        "intranet",
        "corp",
        "home.arpa",
    ];
    if LOCAL
        .iter()
        .any(|s| h == *s || h.ends_with(&format!(".{s}")))
    {
        return None;
    }
    if h.split('.')
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return None;
    }
    Some(h)
}

/// Candidate icon URLs from a page's `<link>` tags, best first.
fn icon_links(html: &str, base: &Url) -> Vec<(Url, bool)> {
    let lower = html.to_ascii_lowercase();
    let mut found: Vec<(i32, Url, bool)> = Vec::new();
    let mut at = 0;
    while let Some(i) = lower[at..].find("<link") {
        let start = at + i;
        let Some(len) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..start + len];
        at = start + len;
        let rel = attr(tag, "rel").unwrap_or_default().to_ascii_lowercase();
        let tokens: Vec<&str> = rel.split_ascii_whitespace().collect();
        let touch = tokens.iter().any(|t| t.starts_with("apple-touch-icon"));
        if !touch && !tokens.contains(&"icon") {
            continue;
        }
        let Some(href) = attr(tag, "href") else {
            continue;
        };
        let href = href.replace("&amp;", "&");
        if href.starts_with("data:") {
            continue;
        }
        let Ok(url) = base.join(href.trim()) else {
            continue;
        };
        let svg =
            attr(tag, "type").is_some_and(|t| t.contains("svg")) || url.path().ends_with(".svg");
        let size = attr(tag, "sizes")
            .and_then(|s| {
                s.split_ascii_whitespace()
                    .filter_map(|wh| wh.split(['x', 'X']).next()?.parse::<i32>().ok())
                    .max()
            })
            .unwrap_or(if touch {
                180
            } else if svg {
                256
            } else {
                32
            });
        // Sharp at 56 px on a 2x screen: prefer 96–256, then bigger, then the biggest small one.
        let score = if (96..=256).contains(&size) {
            2000 + size
        } else if size > 256 {
            1500 - size / 8
        } else {
            size
        };
        found.push((score, url, touch));
    }
    found.sort_by_key(|f| std::cmp::Reverse(f.0));
    found.into_iter().map(|(_, u, t)| (u, t)).collect()
}

/// The value of attribute `name` in one tag (quoted or bare).
fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(name) {
        let s = from + i;
        from = s + name.len();
        let before = lower[..s].chars().last();
        if !before.is_some_and(|c| c.is_ascii_whitespace()) {
            continue;
        }
        let rest = tag[s + name.len()..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let v = match rest.chars().next()? {
            q @ ('"' | '\'') => rest[1..].split(q).next()?,
            _ => rest
                .split(|c: char| c.is_ascii_whitespace() || c == '>')
                .next()?,
        };
        return Some(v.to_owned());
    }
    None
}

/// The image type from the first bytes, or `None` when it isn't an image we show.
fn sniff(b: &[u8]) -> Option<&'static str> {
    if b.len() < 4 {
        return None;
    }
    if b.starts_with(b"\x89PNG") {
        return Some("image/png");
    }
    if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if b.starts_with(b"GIF8") {
        return Some("image/gif");
    }
    if b.len() > 12 && b.starts_with(b"RIFF") && &b[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if b.starts_with(&[0, 0, 1, 0]) {
        return Some("image/x-icon");
    }
    let head = String::from_utf8_lossy(&b[..b.len().min(1024)]).to_ascii_lowercase();
    if head.contains("<svg") && !head.contains("<html") {
        return Some("image/svg+xml");
    }
    None
}

fn file_key(host: &str) -> String {
    Sha256::digest(host.as_bytes())[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn to_icon(mime: &str, bytes: &[u8], full: bool) -> SiteIcon {
    SiteIcon {
        data_url: format!("data:{mime};base64,{}", base64(bytes)),
        full,
    }
}

/// Cache file: `<mime> <full 0|1>\n<bytes>`.
fn encode_cached(mime: &str, bytes: &[u8], full: bool) -> Vec<u8> {
    let mut out = format!("{mime} {}\n", u8::from(full)).into_bytes();
    out.extend_from_slice(bytes);
    out
}

fn decode_cached(b: &[u8]) -> Option<SiteIcon> {
    let nl = b.iter().position(|&c| c == b'\n')?;
    let head = std::str::from_utf8(&b[..nl]).ok()?;
    let (mime, full) = head.split_once(' ')?;
    let body = &b[nl + 1..];
    // Re-check: the cache folder is not trusted more than the network.
    (sniff(body)? == mime).then(|| to_icon(mime, body, full == "1"))
}

fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_names() {
        assert_eq!(public_host("GitHub.com").as_deref(), Some("github.com"));
        assert_eq!(
            public_host("mail.example.co.uk.").as_deref(),
            Some("mail.example.co.uk")
        );
        for bad in [
            "10.10.10.136",
            "192.168.100.100",
            "localhost",
            "nas.local",
            "router.lan",
            "printer",
            "::1",
            "[::1]",
            "a b.com",
            "x.internal",
            "10.10.10",
            "-a.com",
            "a..com",
        ] {
            assert_eq!(public_host(bad), None, "{bad}");
        }
    }

    #[test]
    fn picks_the_sharpest_link() {
        let base = Url::parse("https://example.com/login").unwrap();
        let html = r#"<head><link rel="shortcut icon" href="/favicon.ico">
            <LINK REL='icon' sizes='32x32' href='/i32.png'><link rel="icon" sizes="192x192" href="https://cdn.example.com/i192.png?a=1&amp;b=2">
            <link rel="apple-touch-icon" href="touch.png"><link rel="mask-icon" href="/mask.svg"><link rel="stylesheet" href="/x.css"></head>"#;
        let got: Vec<String> = icon_links(html, &base)
            .into_iter()
            .map(|(u, _)| u.to_string())
            .collect();
        assert_eq!(got[0], "https://cdn.example.com/i192.png?a=1&b=2");
        assert_eq!(got[1], "https://example.com/touch.png");
        assert!(got.contains(&"https://example.com/i32.png".to_owned()));
        assert!(
            !got.iter()
                .any(|u| u.contains("mask") || u.contains("x.css"))
        );
        assert!(
            icon_links(html, &base)
                .iter()
                .any(|(u, full)| u.path() == "/touch.png" && *full)
        );
    }

    #[test]
    fn sniffs_images_only() {
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(sniff(&[0, 0, 1, 0, 1, 0]), Some("image/x-icon"));
        assert_eq!(
            sniff(b"<?xml version='1.0'?><svg xmlns='http://www.w3.org/2000/svg'/>"),
            Some("image/svg+xml")
        );
        assert_eq!(sniff(b"<!doctype html><html><svg/></html>"), None);
        assert_eq!(sniff(b"hello world"), None);
    }

    #[test]
    fn cache_round_trip_and_base64() {
        let png = b"\x89PNG\r\n\x1a\nabc".to_vec();
        let icon = decode_cached(&encode_cached("image/png", &png, true)).unwrap();
        assert!(icon.full);
        assert_eq!(
            icon.data_url,
            format!("data:image/png;base64,{}", base64(&png))
        );
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        assert!(decode_cached(b"image/png 0\nnot a png").is_none());
    }

    #[test]
    fn misses_are_cached_without_network() {
        let d = tempfile::tempdir().unwrap();
        let c = IconCache::new(d.path().to_path_buf());
        assert!(c.get("10.0.0.1").is_none());
        assert!(c.get("printer").is_none());
        assert_eq!(
            std::fs::read_dir(d.path()).unwrap().count(),
            0,
            "local names are never asked or cached"
        );
    }
}

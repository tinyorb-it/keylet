//! Site icons: each website's own icon, fetched from that website and nowhere else (no third-party
//! favicon service, so no one else learns which sites are in the vault). The site's home page is
//! read for `<link rel="icon">` / `apple-touch-icon`, then `/favicon.ico` is tried.
//!
//! Only public host names over HTTPS: no IP addresses, no `localhost`, no `.local`/`.lan` names, so
//! opening the vault never probes the local network. Answers are checked by their first bytes
//! (PNG, JPEG, GIF, WebP, ICO, SVG) and capped in size; the UI shows them in an `<img>`, where an
//! SVG can't run scripts.
//!
//! The cache (round 8, #28) is per host, encrypted at rest, and works like the Mac's (CRYPTO §5.6):
//! the keys come from the vault's unlock secret (HKDF-SHA256, salt = vault id) and exist only while
//! the vault is unlocked; file names are an HMAC of the host, so the folder does not list which
//! sites are in the vault; each file is an XChaCha20-Poly1305 envelope (the cipher the vault itself
//! uses) with the vault id and file name as associated data. A password change makes a new unlock
//! secret, so old files stop opening and are deleted. An icon is fetched again after 30 days (the
//! old one shows meanwhile and is kept if the refresh fails); a host with no icon is asked again
//! after 3 days. A login whose address changes simply asks for the new host.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

const MAX_HTML: u64 = 512 * 1024;
const MAX_IMAGE: u64 = 300 * 1024;
/// A miss is retried after this long (also: a failed refresh waits this long before trying again).
const MISS_TTL: u64 = 3 * 24 * 3600;
/// A found icon is fetched again after this long (the old one is kept if that fails).
const HIT_TTL: u64 = 30 * 24 * 3600;
const FILE_VERSION: u8 = 1;
const CHECK_FILE: &str = "keys.check";
const NONCE_LEN: usize = 24;
const INFO_CONTENT: &[u8] = b"keylet/v1/desktop/site-icons/content";
const INFO_NAME: &[u8] = b"keylet/v1/desktop/site-icons/name";
const AAD_PREFIX: &[u8] = b"keylet/v1/desktop/site-icon|";

/// An icon ready for an `<img src>`; `full` when it is a full-bleed tile (apple-touch-icon).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteIcon {
    pub data_url: String,
    pub full: bool,
}

/// What the cache keeps for one host. A host with no icon is kept too (`bytes` empty), so it is not
/// asked again at once.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    /// When the icon was fetched (seconds since 1970); 0 when there is none.
    fetched_at: u64,
    /// When the site was last asked, successfully or not.
    checked_at: u64,
    full: bool,
    mime: String,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Freshness {
    Fresh,
    Stale,
    Missing,
}

impl Record {
    fn has_icon(&self) -> bool {
        !self.bytes.is_empty()
    }

    fn freshness(&self, now: u64) -> Freshness {
        let since = |t: u64| now.saturating_sub(t);
        if self.has_icon() {
            // Past the refresh age, but not asked again until the retry delay is over.
            if since(self.fetched_at) < HIT_TTL || since(self.checked_at) < MISS_TTL {
                Freshness::Fresh
            } else {
                Freshness::Stale
            }
        } else if since(self.checked_at) < MISS_TTL {
            Freshness::Fresh
        } else {
            Freshness::Missing
        }
    }

    fn icon(&self) -> Option<SiteIcon> {
        self.has_icon()
            .then(|| to_icon(&self.mime, &self.bytes, self.full))
    }

    /// `fetched u64 | checked u64 | full u8 | mime length u8 | mime | image bytes`
    fn encode(&self) -> Vec<u8> {
        // A MIME type is at most a few dozen bytes; cap it so the length fits its byte.
        let mime = &self.mime.as_bytes()[..self.mime.len().min(255)];
        let mut out = Vec::with_capacity(18 + mime.len() + self.bytes.len());
        out.extend_from_slice(&self.fetched_at.to_be_bytes());
        out.extend_from_slice(&self.checked_at.to_be_bytes());
        out.push(u8::from(self.full));
        out.push(mime.len() as u8);
        out.extend_from_slice(mime);
        out.extend_from_slice(&self.bytes);
        out
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let fetched_at = u64::from_be_bytes(b.get(..8)?.try_into().ok()?);
        let checked_at = u64::from_be_bytes(b.get(8..16)?.try_into().ok()?);
        let full = *b.get(16)? == 1;
        let n = usize::from(*b.get(17)?);
        let mime = std::str::from_utf8(b.get(18..18 + n)?).ok()?.to_owned();
        let bytes = b.get(18 + n..)?.to_vec();
        // Re-check: the cache folder is not trusted more than the network.
        if !bytes.is_empty() && sniff(&bytes) != Some(mime.as_str()) {
            return None;
        }
        Some(Self {
            fetched_at,
            checked_at,
            full,
            mime,
            bytes,
        })
    }
}

/// The two subkeys, kept only while the vault is unlocked.
struct Keys {
    content: Zeroizing<[u8; 32]>,
    name: Zeroizing<[u8; 32]>,
    vault_id: String,
}

impl Keys {
    fn derive(secret: &[u8; 32], vault_id: &str) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(vault_id.as_bytes()), secret);
        let mut content = Zeroizing::new([0u8; 32]);
        let mut name = Zeroizing::new([0u8; 32]);
        // 32 bytes is far below HKDF-SHA256's output limit.
        let _ = hk.expand(INFO_CONTENT, &mut *content);
        let _ = hk.expand(INFO_NAME, &mut *name);
        Self {
            content,
            name,
            vault_id: vault_id.to_owned(),
        }
    }

    /// `hex(HMAC-SHA256(name key, host)[..16]).icon`
    fn file_name(&self, host: &str) -> String {
        let mut mac = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(&*self.name)
            .expect("hmac accepts any key length");
        mac.update(host.as_bytes());
        let tag = mac.finalize().into_bytes();
        let hex: String = tag[..16].iter().map(|b| format!("{b:02x}")).collect();
        format!("{hex}.icon")
    }

    fn aad(&self, file_name: &str) -> Vec<u8> {
        [
            AAD_PREFIX,
            self.vault_id.as_bytes(),
            b"|",
            file_name.as_bytes(),
        ]
        .concat()
    }

    /// `0x01 | nonce | ciphertext | tag`
    fn seal(&self, file_name: &str, record: &Record) -> Option<Vec<u8>> {
        let nonce = keylet_crypto::random_bytes::<NONCE_LEN>().ok()?;
        let cipher = XChaCha20Poly1305::new((&*self.content).into());
        let mut buf = Zeroizing::new(record.encode());
        cipher
            .encrypt_in_place(&XNonce::from(nonce), &self.aad(file_name), &mut *buf)
            .ok()?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + buf.len());
        out.push(FILE_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&buf);
        Some(out)
    }

    fn open(&self, file_name: &str, bytes: &[u8]) -> Option<Record> {
        if bytes.first() != Some(&FILE_VERSION) || bytes.len() < 1 + NONCE_LEN + 16 {
            return None;
        }
        let (nonce, ct) = bytes[1..].split_at(NONCE_LEN);
        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(nonce);
        let cipher = XChaCha20Poly1305::new((&*self.content).into());
        let mut buf = Zeroizing::new(ct.to_vec());
        cipher
            .decrypt_in_place(&XNonce::from(nonce_arr), &self.aad(file_name), &mut *buf)
            .ok()?;
        Record::decode(&buf)
    }
}

/// What a fetch brings: (mime, bytes, full-bleed).
type Fetched = (String, Vec<u8>, bool);

pub struct IconCache {
    dir: PathBuf,
    /// Set while unlocked; cleared by `lock`.
    keys: Mutex<Option<Keys>>,
    mem: Mutex<HashMap<String, Record>>,
    /// One fetch per host at a time.
    inflight: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    client: OnceLock<Option<reqwest::blocking::Client>>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl IconCache {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            keys: Mutex::new(None),
            mem: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            client: OnceLock::new(),
        }
    }

    /// The vault locked: forget the keys and everything decrypted. Nothing is read or written until
    /// the next `get` brings the unlock secret again.
    pub fn lock(&self) {
        *self.keys.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.mem.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Settings › Show website icons went off: delete every saved icon.
    pub fn purge(&self) {
        self.lock();
        let _ = std::fs::remove_dir_all(&self.dir);
    }

    /// Derives the keys when they are not the current ones (the first call after an unlock, or after
    /// the secret changed with a password change), and clears what was kept under the old ones.
    fn unlock_with(&self, secret: &[u8; 32], vault_id: &str) {
        let fresh = Keys::derive(secret, vault_id);
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        if keys
            .as_ref()
            .is_some_and(|k| *k.content == *fresh.content && k.vault_id == vault_id)
        {
            return;
        }
        self.mem.lock().unwrap_or_else(|e| e.into_inner()).clear();
        *keys = Some(fresh);
        drop(keys);
        self.sweep_legacy();
        self.check_keys();
    }

    /// A small file sealed under the current content key. If it does not open, the keys are not the
    /// ones the icons here were saved under (another vault, or a password change made a new unlock
    /// secret): every saved icon is unreadable, so they are deleted and the check is written again.
    fn check_keys(&self) {
        let keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        let Some(keys) = keys.as_ref() else {
            return;
        };
        let path = self.dir.join(CHECK_FILE);
        if std::fs::read(&path)
            .ok()
            .and_then(|b| keys.open(CHECK_FILE, &b))
            .is_some()
        {
            return;
        }
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                if e.path().extension().and_then(|x| x.to_str()) == Some("icon") {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let empty = Record {
            fetched_at: 0,
            checked_at: 0,
            full: false,
            mime: String::new(),
            bytes: Vec::new(),
        };
        if let Some(sealed) = keys.seal(CHECK_FILE, &empty) {
            let _ = keylet_platform::quick::write_atomic(&path, &sealed);
        }
    }

    /// The first release kept unencrypted files (`<hash>.icon` as `mime flag\n bytes`, and `.miss`
    /// markers) in this folder. They name sites and are not read any more: delete them.
    fn sweep_legacy(&self) {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let ext = p.extension().and_then(|x| x.to_str());
            let legacy = match ext {
                Some("miss" | "tmp") => true,
                Some("icon") => std::fs::read(&p)
                    .map(|b| b.first() != Some(&FILE_VERSION))
                    .unwrap_or(false),
                _ => false,
            };
            if legacy {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    /// The icon of `host`, or `None` (locked, not a public name, no icon, offline). Blocking.
    pub fn get(&self, host: &str, secret: &[u8; 32], vault_id: &str) -> Option<Arc<SiteIcon>> {
        let host = public_host(host)?;
        self.unlock_with(secret, vault_id);
        self.get_with(&host, unix_now(), &|h| self.fetch(h))
    }

    /// `get` with the clock and the network passed in, so the rules can be tested.
    fn get_with(
        &self,
        host: &str,
        now: u64,
        fetch: &dyn Fn(&str) -> Option<Fetched>,
    ) -> Option<Arc<SiteIcon>> {
        let gate = self
            .inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(host.to_owned())
            .or_default()
            .clone();
        let _one = gate.lock().unwrap_or_else(|e| e.into_inner());
        let cached = self.read(host);
        match cached.as_ref().map(|r| r.freshness(now)) {
            Some(Freshness::Fresh) => return cached.and_then(|r| r.icon()).map(Arc::new),
            Some(Freshness::Stale | Freshness::Missing) | None => {}
        }
        let record = match fetch(host) {
            Some((mime, bytes, full)) => Record {
                fetched_at: now,
                checked_at: now,
                full,
                mime,
                bytes,
            },
            // The refresh failed: keep the old icon, and do not ask again for a while.
            None => match cached {
                Some(old) => Record {
                    checked_at: now,
                    ..old
                },
                None => Record {
                    fetched_at: 0,
                    checked_at: now,
                    full: false,
                    mime: String::new(),
                    bytes: Vec::new(),
                },
            },
        };
        self.write(host, &record);
        record.icon().map(Arc::new)
    }

    /// The record of `host`: from memory, else from its file (a file that does not open under the
    /// current keys is deleted).
    fn read(&self, host: &str) -> Option<Record> {
        if let Some(r) = self.mem.lock().unwrap_or_else(|e| e.into_inner()).get(host) {
            return Some(r.clone());
        }
        let record = {
            let guard = self.keys.lock().unwrap_or_else(|e| e.into_inner());
            let keys = guard.as_ref()?;
            let name = keys.file_name(host);
            let path = self.dir.join(&name);
            let bytes = std::fs::read(&path).ok()?;
            let Some(record) = keys.open(&name, &bytes) else {
                let _ = std::fs::remove_file(&path);
                return None;
            };
            record
        };
        self.mem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host.to_owned(), record.clone());
        Some(record)
    }

    fn write(&self, host: &str, record: &Record) {
        {
            let guard = self.keys.lock().unwrap_or_else(|e| e.into_inner());
            // Locked while the fetch ran: write nothing.
            let Some(keys) = guard.as_ref() else {
                return;
            };
            let name = keys.file_name(host);
            if let Some(sealed) = keys.seal(&name, record) {
                let _ = keylet_platform::quick::write_atomic(&self.dir.join(name), &sealed);
            }
        }
        self.mem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host.to_owned(), record.clone());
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
    fn fetch(&self, host: &str) -> Option<Fetched> {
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

fn to_icon(mime: &str, bytes: &[u8], full: bool) -> SiteIcon {
    SiteIcon {
        data_url: format!("data:{mime};base64,{}", base64(bytes)),
        full,
    }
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

    const SECRET: [u8; 32] = [7; 32];
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nabc";

    /// The saved icons in `dir` (not the key check).
    fn icon_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("icon"))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn cache() -> (tempfile::TempDir, IconCache) {
        let d = tempfile::tempdir().unwrap();
        let c = IconCache::new(d.path().join("site-icons"));
        c.unlock_with(&SECRET, "vault-a");
        (d, c)
    }
    fn png() -> Option<Fetched> {
        Some(("image/png".to_owned(), PNG.to_vec(), true))
    }
    const DAY: u64 = 24 * 3600;

    #[test]
    fn record_round_trip_and_base64() {
        let r = Record {
            fetched_at: 5,
            checked_at: 6,
            full: true,
            mime: "image/png".into(),
            bytes: PNG.to_vec(),
        };
        let back = Record::decode(&r.encode()).unwrap();
        assert_eq!(back, r);
        let icon = back.icon().unwrap();
        assert!(icon.full);
        assert_eq!(
            icon.data_url,
            format!("data:image/png;base64,{}", base64(PNG))
        );
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        // A record that claims to be a PNG but is not one is refused.
        let bad = Record {
            bytes: b"not a png".to_vec(),
            ..r
        };
        assert!(Record::decode(&bad.encode()).is_none());
    }

    #[test]
    fn local_names_are_never_asked_or_cached() {
        let (d, c) = cache();
        assert!(c.get("10.0.0.1", &SECRET, "vault-a").is_none());
        assert!(c.get("printer", &SECRET, "vault-a").is_none());
        assert!(icon_files(&d.path().join("site-icons")).is_empty());
    }

    #[test]
    fn files_are_encrypted_and_do_not_name_the_site() {
        let (d, c) = cache();
        let got = c.get_with("example.com", 1_000, &|_| png()).unwrap();
        assert!(got.full);
        let files = icon_files(&d.path().join("site-icons"));
        assert_eq!(files.len(), 1);
        let name = files[0].file_name().unwrap().to_string_lossy().into_owned();
        assert!(!name.contains("example"));
        let bytes = std::fs::read(&files[0]).unwrap();
        assert_eq!(bytes[0], FILE_VERSION);
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        assert!(!has(PNG) && !has(b"example.com") && !has(b"image/png"));
    }

    #[test]
    fn a_fresh_icon_is_not_fetched_again_and_survives_a_restart() {
        let (d, c) = cache();
        let n = std::cell::Cell::new(0);
        let fetch = |_: &str| {
            n.set(n.get() + 1);
            png()
        };
        assert!(c.get_with("example.com", 1_000, &fetch).is_some());
        assert!(
            c.get_with("example.com", 1_000 + 29 * DAY, &fetch)
                .is_some()
        );
        assert_eq!(n.get(), 1, "fresh for 30 days");
        // A new process (an empty memory, the same unlock secret) reads the file.
        let again = IconCache::new(d.path().join("site-icons"));
        again.unlock_with(&SECRET, "vault-a");
        assert!(again.get_with("example.com", 1_000 + DAY, &fetch).is_some());
        assert_eq!(n.get(), 1);
    }

    #[test]
    fn an_old_icon_is_refreshed_after_30_days_and_kept_when_that_fails() {
        let (_d, c) = cache();
        let t0 = 1_000;
        assert!(c.get_with("example.com", t0, &|_| png()).is_some());
        // Day 31: stale, the site answers with a new icon.
        let newer: &dyn Fn(&str) -> Option<Fetched> =
            &|_| Some(("image/png".to_owned(), b"\x89PNGnew".to_vec(), false));
        let got = c.get_with("example.com", t0 + 31 * DAY, newer).unwrap();
        assert!(!got.full, "the refreshed icon replaced the old one");
        // Day 62: stale again, the site is down: the old icon stays, and it is not asked for 3 days.
        let n = std::cell::Cell::new(0);
        let down = |_: &str| {
            n.set(n.get() + 1);
            None
        };
        assert!(c.get_with("example.com", t0 + 62 * DAY, &down).is_some());
        assert!(
            c.get_with("example.com", t0 + 62 * DAY + DAY, &down)
                .is_some()
        );
        assert_eq!(n.get(), 1, "a failed refresh waits 3 days");
        assert!(c.get_with("example.com", t0 + 66 * DAY, &down).is_some());
        assert_eq!(n.get(), 2);
    }

    #[test]
    fn a_site_without_an_icon_is_asked_again_after_3_days() {
        let (_d, c) = cache();
        let n = std::cell::Cell::new(0);
        let none = |_: &str| {
            n.set(n.get() + 1);
            None
        };
        assert!(c.get_with("example.com", 1_000, &none).is_none());
        assert!(c.get_with("example.com", 1_000 + 2 * DAY, &none).is_none());
        assert_eq!(n.get(), 1);
        assert!(c.get_with("example.com", 1_000 + 4 * DAY, &none).is_none());
        assert_eq!(n.get(), 2);
    }

    #[test]
    fn a_new_address_asks_for_the_new_host() {
        let (_d, c) = cache();
        let asked = std::cell::RefCell::new(Vec::new());
        let fetch = |h: &str| {
            asked.borrow_mut().push(h.to_owned());
            png()
        };
        c.get_with("old.example", 1_000, &fetch);
        c.get_with("new.example", 1_001, &fetch);
        assert_eq!(*asked.borrow(), ["old.example", "new.example"]);
    }

    #[test]
    fn locking_forgets_the_keys_and_a_password_change_drops_the_files() {
        let (d, c) = cache();
        c.get_with("example.com", 1_000, &|_| png());
        c.lock();
        // Locked: nothing is read, and a fetch that finishes now writes nothing.
        assert!(c.read("example.com").is_none());
        c.write(
            "late.example",
            &Record::decode(
                &Record {
                    fetched_at: 1,
                    checked_at: 1,
                    full: false,
                    mime: "image/png".into(),
                    bytes: PNG.to_vec(),
                }
                .encode(),
            )
            .unwrap(),
        );
        let dir = d.path().join("site-icons");
        assert_eq!(icon_files(&dir).len(), 1);
        // The same vault, a new unlock secret (the password changed): the old file does not open and is deleted.
        c.unlock_with(&[9; 32], "vault-a");
        assert!(c.read("example.com").is_none());
        assert!(icon_files(&dir).is_empty());
        // The same when the app starts after the change (nothing was in memory).
        c.get_with("example.com", 2_000, &|_| png());
        assert_eq!(icon_files(&dir).len(), 1);
        let restarted = IconCache::new(dir.clone());
        restarted.unlock_with(&SECRET, "vault-a");
        assert!(icon_files(&dir).is_empty());
    }

    #[test]
    fn a_file_cannot_be_moved_to_another_host_or_vault() {
        let (d, c) = cache();
        c.get_with("a.example", 1_000, &|_| png());
        let dir = d.path().join("site-icons");
        let from = icon_files(&dir).remove(0);
        // Another host's file name: the associated data no longer matches.
        let other = Keys::derive(&SECRET, "vault-a").file_name("b.example");
        std::fs::copy(&from, dir.join(&other)).unwrap();
        let fresh = IconCache::new(dir.clone());
        fresh.unlock_with(&SECRET, "vault-a");
        assert!(fresh.read("b.example").is_none());
        // Another vault id: different keys, nothing opens.
        let v2 = IconCache::new(dir.clone());
        v2.unlock_with(&SECRET, "vault-b");
        assert!(v2.read("a.example").is_none());
    }

    #[test]
    fn the_first_release_files_are_swept_on_unlock() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("site-icons");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("0011.icon"), b"image/png 0\n\x89PNGabc").unwrap();
        std::fs::write(dir.join("0022.miss"), b"").unwrap();
        let c = IconCache::new(dir.clone());
        c.unlock_with(&SECRET, "vault-a");
        assert!(icon_files(&dir).is_empty());
        assert!(!dir.join("0022.miss").exists());
    }

    #[test]
    fn turning_icons_off_deletes_the_folder() {
        let (d, c) = cache();
        c.get_with("example.com", 1_000, &|_| png());
        assert!(d.path().join("site-icons").exists());
        c.purge();
        assert!(!d.path().join("site-icons").exists());
    }
}

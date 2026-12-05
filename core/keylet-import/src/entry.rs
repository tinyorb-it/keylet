//! The format-neutral draft of one imported login and the rules every format shares.

use crate::{MAX_FIELD, Skipped};
use data_encoding::BASE64URL_NOPAD;
use keylet_vault::{Collection, ItemData, Login};
use std::collections::HashMap;
use zeroize::{Zeroize, Zeroizing};

/// The collections a file declares, deduplicated by name, with the index each entry joins.
#[derive(Default)]
pub(crate) struct Collections {
    list: Vec<Collection>,
    by_name: HashMap<String, usize>,
}

impl Collections {
    /// The index of the collection called `name` (created on first use); `None` for a blank
    /// name. Names longer than 64 characters are cut.
    pub(crate) fn intern(&mut self, name: &str) -> Option<usize> {
        let name: String = name
            .trim()
            .chars()
            .take(keylet_vault::MAX_COLLECTION_NAME)
            .collect();
        if name.is_empty() {
            return None;
        }
        if let Some(i) = self.by_name.get(&name) {
            return Some(*i);
        }
        let i = self.list.len();
        self.list.push(Collection::new(&name));
        self.by_name.insert(name, i);
        Some(i)
    }

    pub(crate) fn into_vec(self) -> Vec<Collection> {
        self.list
    }
}

/// Counts an item that failed the vault's checks: over a size limit, or unusable.
pub(crate) fn reject(e: &keylet_vault::Error, skipped: &mut Skipped) {
    match e {
        keylet_vault::Error::InvalidItem(m)
            if m.contains("too long") || m.contains("too large") =>
        {
            skipped.too_large += 1;
        }
        _ => skipped.invalid += 1,
    }
}

/// Checks `data` against the vault's limits; `None` and a count in `skipped` when it fails.
pub(crate) fn accept(mut data: ItemData, skipped: &mut Skipped) -> Option<ItemData> {
    match data.normalize_and_check() {
        Ok(()) => Some(data),
        Err(e) => {
            reject(&e, skipped);
            None
        }
    }
}

/// Appends the custom fields of an entry to its notes the way every import does.
pub(crate) fn notes_with_fields(notes: &mut String, fields: &[String]) {
    if fields.is_empty() {
        return;
    }
    let mut block: Vec<&str> = vec!["Imported fields:"];
    for f in fields {
        block.push("\n");
        block.push(f);
    }
    append_block(notes, &block);
}

/// A login as read from a file, before the shared rules are applied.
pub(crate) struct Draft {
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub notes: String,
    pub totp: Option<String>,
    pub favorite: bool,
    pub created_ms: i64,
    pub modified_ms: i64,
    pub trashed_ms: Option<i64>,
    /// Custom fields as ready-made `name: value` lines.
    pub fields: Vec<String>,
    pub passkey: Option<keylet_passkey::Passkey>,
}

impl Draft {
    /// A draft with the three main fields and everything else empty.
    pub(crate) fn new(title: String, username: String, password: String) -> Self {
        Self {
            title,
            username,
            password,
            urls: Vec::new(),
            notes: String::new(),
            totp: None,
            favorite: false,
            created_ms: 0,
            modified_ms: 0,
            trashed_ms: None,
            fields: Vec::new(),
            passkey: None,
        }
    }
}

impl Drop for Draft {
    fn drop(&mut self) {
        self.title.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.notes.zeroize();
        self.totp.zeroize();
        self.urls.zeroize();
        self.fields.zeroize();
    }
}

/// Appends `block` to `notes` after a blank line (no leading blank lines on empty notes).
fn append_block(notes: &mut String, block: &[&str]) {
    if !notes.is_empty() {
        notes.push_str("\n\n");
    }
    for b in block {
        notes.push_str(b);
    }
}

/// The host of a URL, lowercased and without a leading `www.`; `None` when there is none.
pub(crate) fn host_of(url: &str) -> Option<String> {
    let rest = url.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let host = if auth.starts_with('[') {
        auth.split_once(']')
            .map_or(auth, |(h, _)| &auth[..=h.len()])
    } else {
        auth.split(':').next().unwrap_or("")
    };
    let host = host.to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    (!host.is_empty()).then(|| host.to_owned())
}

impl Draft {
    /// Applies the size limit, TOTP validation, notes composition, the empty check and the
    /// title fallback. `None` means the entry was dropped and counted in `skipped`.
    pub(crate) fn finish(mut self, skipped: &mut Skipped) -> Option<Login> {
        let totp_raw = self.totp.take().filter(|t| !t.trim().is_empty());
        let too_long = |s: &str| s.len() > MAX_FIELD;
        if too_long(&self.title)
            || too_long(&self.username)
            || too_long(&self.password)
            || too_long(&self.notes)
            || self.urls.iter().any(|u| too_long(u))
            || self.fields.iter().any(|f| too_long(f))
            || totp_raw.as_deref().is_some_and(too_long)
        {
            skipped.too_large += 1;
            return None;
        }
        let mut totp = None;
        if let Some(t) = totp_raw {
            let t = t.trim();
            if keylet_otp::parse(t).is_ok() {
                totp = Some(t.to_owned());
            } else {
                append_block(&mut self.notes, &["TOTP (not recognised): ", t]);
            }
        }
        notes_with_fields(&mut self.notes, &self.fields);
        if too_long(&self.notes) {
            skipped.too_large += 1;
            return None;
        }
        if self.title.is_empty()
            && self.username.is_empty()
            && self.password.is_empty()
            && self.urls.is_empty()
            && self.notes.is_empty()
            && totp.is_none()
            && self.passkey.is_none()
        {
            skipped.empty += 1;
            return None;
        }
        let mut title = std::mem::take(&mut self.title);
        if title.is_empty() {
            title = self
                .urls
                .iter()
                .find_map(|u| host_of(u))
                .or_else(|| (!self.username.is_empty()).then(|| self.username.clone()))
                .unwrap_or_else(|| "Imported login".to_owned());
        }
        let mut login = Login::new("", "", "");
        login.title = title;
        login.username = std::mem::take(&mut self.username);
        login.password = std::mem::take(&mut self.password);
        login.urls = std::mem::take(&mut self.urls);
        login.notes = std::mem::take(&mut self.notes);
        login.totp = totp;
        login.favorite = self.favorite;
        login.created_ms = self.created_ms;
        login.modified_ms = self.modified_ms;
        login.trashed_ms = self.trashed_ms;
        login.passkey = self.passkey.take();
        Some(login)
    }
}

/// Decodes base64url or standard base64, padded or not. The result is zeroized on drop.
pub(crate) fn b64_decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let s = s.trim_end_matches('=');
    let mut t = Zeroizing::new(String::with_capacity(s.len()));
    for c in s.chars() {
        t.push(match c {
            '+' => '-',
            '/' => '_',
            c => c,
        });
    }
    BASE64URL_NOPAD
        .decode(t.as_bytes())
        .ok()
        .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(t: &str, u: &str, p: &str) -> Draft {
        Draft::new(t.into(), u.into(), p.into())
    }

    #[test]
    fn hosts() {
        assert_eq!(
            host_of("https://WWW.Example.com:8443/a?b#c").as_deref(),
            Some("example.com")
        );
        assert_eq!(host_of("example.com/login").as_deref(), Some("example.com"));
        assert_eq!(
            host_of("https://u:p@host.test/").as_deref(),
            Some("host.test")
        );
        assert_eq!(host_of("http://[::1]:80/").as_deref(), Some("[::1]"));
        assert_eq!(host_of("   "), None);
        assert_eq!(host_of("https:///x"), None);
    }

    #[test]
    fn title_fallbacks_and_empty() {
        let mut s = Skipped::default();
        let mut d = new("", "", "");
        d.urls = vec!["https://www.Example.org/x".into()];
        assert_eq!(d.finish(&mut s).unwrap().title, "example.org");
        let d = new("", "alice", "");
        assert_eq!(d.finish(&mut s).unwrap().title, "alice");
        let d = new("", "", "pw");
        assert_eq!(d.finish(&mut s).unwrap().title, "Imported login");
        assert!(new("", "", "").finish(&mut s).is_none());
        assert_eq!(s.empty, 1);
    }

    #[test]
    fn b64_variants() {
        for s in ["-_8", "+/8", "+/8=", "-_8="] {
            assert_eq!(b64_decode(s).unwrap().as_slice(), &[0xfb, 0xff]);
        }
        assert!(b64_decode("a").is_none());
        assert!(b64_decode("!!!!").is_none());
    }
}

//! The Pocket's site section: exact host matches, then "Similar" logins (ADR 0006 section 8).

use crate::origin::registrable_domain;
use crate::usage::{UsageEntry, frecency};
use crate::vault::{ItemSummary, SiteCandidate};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// "Similar" rows shown at most.
pub const MAX_SIMILAR: usize = 5;
/// Labels shorter than this never match by similarity.
pub const MIN_LABEL_LENGTH: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteRow {
    pub item: ItemSummary,
    pub has_passkey: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SiteSections {
    pub exact: Vec<SiteRow>,
    pub similar: Vec<SiteRow>,
}

impl SiteSections {
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.similar.is_empty()
    }
}

/// The registrable domain minus its public suffix, lowercased: `github` for `gist.github.com`.
/// `None` for IP addresses, single labels and anything with no label left.
pub fn main_label(host: &str) -> Option<String> {
    let h = host.to_lowercase();
    let h = h.trim_matches(|c| c == '.' || c == ' ');
    let domain = registrable_domain(h)?;
    domain.split('.').next().map(str::to_owned)
}

fn mentions(c: &SiteCandidate, label: &str) -> bool {
    c.summary.title.to_lowercase().contains(label)
        || c.urls.iter().any(|u| u.to_lowercase().contains(label))
}

/// Splits `candidates` into the site's sections. `exact_ids` are the logins that match `host`
/// (the caller computes them because they need the vault). Each section is ordered by frecency
/// (higher first), then favourites, then title. "Similar" excludes the exact ones and is cut to
/// [`MAX_SIMILAR`].
pub fn sections(
    host: &str,
    exact_ids: &HashSet<String>,
    candidates: &[SiteCandidate],
    usage: &HashMap<String, UsageEntry>,
    now_ms: i64,
) -> SiteSections {
    let order = |a: &&SiteCandidate, b: &&SiteCandidate| -> Ordering {
        let fa = frecency(usage.get(&a.summary.id), now_ms);
        let fb = frecency(usage.get(&b.summary.id), now_ms);
        fb.partial_cmp(&fa)
            .unwrap_or(Ordering::Equal)
            .then_with(|| b.summary.favorite.cmp(&a.summary.favorite))
            .then_with(|| {
                a.summary
                    .title
                    .to_lowercase()
                    .cmp(&b.summary.title.to_lowercase())
            })
            .then_with(|| a.summary.id.cmp(&b.summary.id))
    };
    let live: Vec<&SiteCandidate> = candidates.iter().filter(|c| !c.summary.trashed).collect();
    let mut exact: Vec<_> = live
        .iter()
        .filter(|c| exact_ids.contains(&c.summary.id))
        .copied()
        .collect();
    exact.sort_by(order);
    let mut similar: Vec<&SiteCandidate> = Vec::new();
    if let Some(label) = main_label(host).filter(|l| l.chars().count() >= MIN_LABEL_LENGTH) {
        similar = live
            .iter()
            .filter(|c| !exact_ids.contains(&c.summary.id) && mentions(c, &label))
            .copied()
            .collect();
        similar.sort_by(order);
        similar.truncate(MAX_SIMILAR);
    }
    let rows = |l: Vec<&SiteCandidate>| {
        l.into_iter()
            .map(|c| SiteRow {
                item: c.summary.clone(),
                has_passkey: c.has_passkey,
            })
            .collect()
    };
    SiteSections {
        exact: rows(exact),
        similar: rows(similar),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, title: &str, favorite: bool) -> ItemSummary {
        ItemSummary {
            id: id.into(),
            title: title.into(),
            username: "u".into(),
            has_totp: false,
            favorite,
            trashed: false,
        }
    }

    fn cand(id: &str, title: &str, urls: &[&str], favorite: bool) -> SiteCandidate {
        SiteCandidate {
            summary: item(id, title, favorite),
            urls: urls.iter().map(|s| (*s).to_owned()).collect(),
            has_passkey: false,
        }
    }

    fn ids(rows: &[SiteRow]) -> Vec<&str> {
        rows.iter().map(|r| r.item.id.as_str()).collect()
    }

    fn set(v: &[&str]) -> HashSet<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn main_labels() {
        let cases = [
            ("github.com", Some("github")),
            ("gist.github.com", Some("github")),
            ("amazon.de", Some("amazon")),
            ("www.amazon.co.uk", Some("amazon")),
            ("news.bbc.co.uk", Some("bbc")),
            ("shop.example.com.au", Some("example")),
            ("mysite.github.io", Some("mysite")),
            ("a.b.c.example.org", Some("example")),
            ("EXAMPLE.COM", Some("example")),
            ("localhost", None),
            ("192.168.1.1", None),
            ("[::1]", None),
            ("", None),
            ("co.uk", None),
            ("web.facebook.com", Some("facebook")),
        ];
        for (host, label) in cases {
            assert_eq!(main_label(host).as_deref(), label, "{host}");
        }
    }

    #[test]
    fn exact_then_similar_excluding_exact() {
        let all = [
            cand("1", "GitHub", &["https://github.com"], false),
            cand("2", "Work", &["https://gist.github.com/login"], false),
            cand("3", "Amazon", &["https://amazon.com"], false),
            cand("4", "Bank", &["https://bank.example"], false),
            cand("5", "My github token", &[], false),
        ];
        let s = sections("gist.github.com", &set(&["2"]), &all, &HashMap::new(), 0);
        assert_eq!(ids(&s.exact), ["2"]);
        assert_eq!(ids(&s.similar), ["1", "5"]);
        let de = sections("amazon.de", &set(&[]), &all, &HashMap::new(), 0);
        assert!(de.exact.is_empty());
        assert_eq!(ids(&de.similar), ["3"]);
    }

    #[test]
    fn short_labels_trashed_and_limit() {
        let short = [
            cand("1", "X marks", &["https://x.com"], false),
            cand("2", "Fiction", &["https://ft.com"], false),
        ];
        assert!(
            sections("x.com", &set(&[]), &short, &HashMap::new(), 0)
                .similar
                .is_empty()
        );
        assert!(
            sections("ft.com", &set(&[]), &short, &HashMap::new(), 0)
                .similar
                .is_empty()
        );
        let mut many: Vec<_> = (0..9)
            .map(|i| cand(&format!("m{i}"), &format!("Acme {i}"), &[], false))
            .collect();
        let mut gone = cand("t", "Acme trashed", &[], false);
        gone.summary.trashed = true;
        many.push(gone);
        let s = sections("acme.io", &set(&[]), &many, &HashMap::new(), 0);
        assert_eq!(s.similar.len(), MAX_SIMILAR);
        assert!(!ids(&s.similar).contains(&"t"));
    }

    #[test]
    fn order_is_frecency_then_favourite_then_title() {
        let now = 1_700_000_000_000i64;
        let day = 86_400_000i64;
        let all = [
            cand("a", "Alpha", &["https://s.test"], false),
            cand("b", "Bravo", &["https://s.test"], true),
            cand("c", "Charlie", &["https://s.test"], false),
            cand("d", "Delta", &["https://s.test"], false),
            cand("e", "Echo", &["https://s.test"], false),
        ];
        let usage: HashMap<_, _> = [
            (
                "c",
                UsageEntry {
                    last_used_ms: now,
                    count: 3,
                },
            ),
            (
                "d",
                UsageEntry {
                    last_used_ms: now - 28 * day,
                    count: 24,
                },
            ),
            (
                "e",
                UsageEntry {
                    last_used_ms: now,
                    count: 5,
                },
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
        let s = sections(
            "s.test",
            &set(&["a", "b", "c", "d", "e"]),
            &all,
            &usage,
            now,
        );
        assert_eq!(ids(&s.exact), ["d", "e", "c", "b", "a"]);
        let none = sections("s.test", &set(&["a", "b", "c"]), &all, &HashMap::new(), now);
        assert_eq!(ids(&none.exact), ["b", "a", "c"]);
    }

    #[test]
    fn passkey_flag_travels() {
        let mut c = cand("a", "A", &[], false);
        c.has_passkey = true;
        let s = sections("s.test", &set(&["a"]), &[c], &HashMap::new(), 0);
        assert!(s.exact[0].has_passkey);
    }
}

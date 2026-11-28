//! How often and how recently each login was used (ADR 0006 section 8). Only opaque item ids are kept.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageEntry {
    #[serde(rename = "lastUsedMs")]
    pub last_used_ms: i64,
    pub count: u32,
}

/// Counts stop growing here, so one old favourite cannot outrank everything forever.
pub const COUNT_CAP: u32 = 200;
const MAX_AGE_MS: i64 = 365 * 24 * 3600 * 1000;
const HALF_LIFE_S: f64 = 14.0 * 24.0 * 3600.0;

/// In memory, or persisted to a JSON file (`id -> {lastUsedMs, count}`) when given a path.
#[derive(Debug, Default)]
pub struct UsageStore {
    path: Option<PathBuf>,
    map: Mutex<HashMap<String, UsageEntry>>,
}

impl UsageStore {
    pub fn in_memory() -> Self {
        Self::default()
    }

    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let map = std::fs::read(&path)
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default();
        Self {
            path: Some(path),
            map: Mutex::new(map),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, UsageEntry>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn record(&self, id: &str, at_ms: i64) {
        let mut m = self.lock();
        let e = m.entry(id.to_owned()).or_insert(UsageEntry {
            last_used_ms: 0,
            count: 0,
        });
        e.count = (e.count + 1).min(COUNT_CAP);
        e.last_used_ms = e.last_used_ms.max(at_ms);
        let cutoff = at_ms - MAX_AGE_MS;
        m.retain(|_, v| v.last_used_ms >= cutoff);
        self.persist(&m);
    }

    pub fn entry(&self, id: &str) -> Option<UsageEntry> {
        self.lock().get(id).copied()
    }

    pub fn all(&self) -> HashMap<String, UsageEntry> {
        self.lock().clone()
    }

    /// Forgets ids that are no longer in the vault.
    pub fn prune(&self, keep: &std::collections::HashSet<String>) {
        let mut m = self.lock();
        let before = m.len();
        m.retain(|k, _| keep.contains(k));
        if m.len() != before {
            self.persist(&m);
        }
    }

    fn persist(&self, m: &HashMap<String, UsageEntry>) {
        if let (Some(p), Ok(d)) = (&self.path, serde_json::to_vec(m)) {
            let _ = crate::store::write_atomically(&d, p);
        }
    }
}

/// Frecency: the use count times `0.5^(age / 14 days)`, age counted from the last use.
pub fn frecency(e: Option<&UsageEntry>, now_ms: i64) -> f64 {
    let Some(e) = e else { return 0.0 };
    let age_s = ((now_ms - e.last_used_ms) as f64 / 1000.0).max(0.0);
    f64::from(e.count) * 0.5f64.powf(age_s / HALF_LIFE_S)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_count_and_recency() {
        let s = UsageStore::in_memory();
        let t0 = 1_700_000_000_000;
        s.record("a", t0);
        s.record("a", t0 + 10_000);
        s.record("b", t0);
        assert_eq!(s.entry("a").unwrap().count, 2);
        assert_eq!(s.entry("a").unwrap().last_used_ms, t0 + 10_000);
        assert!(s.entry("zzz").is_none());
        s.prune(&["a".to_owned()].into());
        assert_eq!(s.all().keys().collect::<Vec<_>>(), ["a"]);
    }

    #[test]
    fn frecency_halves_every_two_weeks() {
        let t0 = 1_700_000_000_000;
        let e = UsageEntry {
            last_used_ms: t0,
            count: 8,
        };
        let day = 86_400_000;
        assert_eq!(frecency(Some(&e), t0), 8.0);
        assert!((frecency(Some(&e), t0 + 14 * day) - 4.0).abs() < 1e-9);
        assert!((frecency(Some(&e), t0 + 28 * day) - 2.0).abs() < 1e-9);
        assert_eq!(frecency(None, t0), 0.0);
        assert_eq!(frecency(Some(&e), t0 - 1_000_000), 8.0);
    }

    #[test]
    fn persists_ids_only_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("usage.json");
        UsageStore::open(&p).record("item-123", 1_700_000_000_000);
        let again = UsageStore::open(&p);
        assert_eq!(again.entry("item-123").unwrap().count, 1);
        let raw = std::fs::read_to_string(&p).unwrap();
        assert_eq!(
            raw,
            r#"{"item-123":{"lastUsedMs":1700000000000,"count":1}}"#
        );

        let s = UsageStore::in_memory();
        let now = 1_700_000_000_000;
        s.record("old", now - 400 * 86_400_000);
        s.record("new", now);
        assert_eq!(s.all().keys().collect::<Vec<_>>(), ["new"]);
        for _ in 0..(COUNT_CAP + 50) {
            s.record("new", now);
        }
        assert_eq!(s.entry("new").unwrap().count, COUNT_CAP);
    }
}

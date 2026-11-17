//! Hybrid logical clock (ADR 0003 §3): `hlc = unix_ms << 16 | counter`.

/// A remote HLC more than this far ahead of local time flags its device.
pub const DRIFT_LIMIT_MS: u64 = 24 * 60 * 60 * 1000;

const MAX_MS: u64 = (1 << 48) - 1;

/// A hybrid logical clock value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hlc(pub u64);

impl Hlc {
    /// The HLC for the start of millisecond `ms` (counter 0).
    pub fn from_ms(ms: u64) -> Self {
        Self(ms.min(MAX_MS) << 16)
    }

    /// Wall-clock part in milliseconds.
    pub fn ms(self) -> u64 {
        self.0 >> 16
    }

    /// Logical counter part.
    pub fn counter(self) -> u16 {
        (self.0 & 0xffff) as u16
    }

    /// True if this HLC is more than [`DRIFT_LIMIT_MS`] ahead of `now_ms`.
    pub fn is_too_far_ahead(self, now_ms: u64) -> bool {
        self.ms() > now_ms.saturating_add(DRIFT_LIMIT_MS)
    }
}

/// A device's clock. Time is always passed in; nothing here reads the system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct Clock {
    last: Hlc,
}

impl Clock {
    /// A fresh clock.
    pub fn new() -> Self {
        Self::default()
    }

    /// A clock restored from storage: its [`Clock::last`] is exactly `last` (no cap).
    pub fn resume(last: Hlc) -> Self {
        Self { last }
    }

    /// The last HLC issued or observed.
    pub fn last(&self) -> Hlc {
        self.last
    }

    /// A local event: `max(last + 1, now_ms << 16)`, saturating.
    pub fn tick(&mut self, now_ms: u64) -> Hlc {
        let next = Hlc(self.last.0.saturating_add(1));
        self.last = next.max(Hlc::from_ms(now_ms));
        self.last
    }

    /// Absorbs a remote HLC so the next local event beats it, capped at 24 h ahead of `now_ms`
    /// so a poisoned clock cannot push everyone's HLC to the maximum. Merges still use the
    /// op's own signed HLC.
    pub fn observe(&mut self, remote: Hlc, now_ms: u64) {
        let cap_ms = now_ms.saturating_add(DRIFT_LIMIT_MS).min(MAX_MS);
        let cap = Hlc((cap_ms << 16) | 0xffff);
        self.last = self.last.max(remote.min(cap));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_is_monotonic_even_if_time_goes_back() {
        let mut c = Clock::new();
        let a = c.tick(1_000);
        let b = c.tick(500);
        let d = c.tick(1_000);
        assert!(a < b && b < d);
        assert_eq!(a.ms(), 1_000);
        assert_eq!(b.ms(), 1_000);
        assert_eq!(b.counter(), 1);
    }

    #[test]
    fn counter_rolls_into_ms() {
        let mut c = Clock::new();
        c.observe(Hlc((7 << 16) | 0xffff), 0);
        let n = c.tick(0);
        assert_eq!(n.ms(), 8);
        assert_eq!(n.counter(), 0);
    }

    #[test]
    fn observe_absorbs_fully_and_never_lowers() {
        let mut c = Clock::new();
        let far = Hlc::from_ms(5_000_000);
        c.observe(far, 5_000_000);
        assert!(c.tick(10) > far);
        c.observe(Hlc(1), 5_000_000);
        assert!(c.last() > far);
    }

    #[test]
    fn observe_is_capped_near_now() {
        let mut c = Clock::new();
        c.observe(Hlc(u64::MAX), 1_000);
        let n = c.tick(1_000);
        assert!(n < Hlc(u64::MAX));
        assert!(n.ms() <= 1_000 + DRIFT_LIMIT_MS + 1);
        // An in-limit remote is absorbed in full.
        let mut d = Clock::new();
        let r = Hlc::from_ms(1_000 + DRIFT_LIMIT_MS - 5);
        d.observe(r, 1_000);
        assert!(d.tick(1_000) > r);
        // The cap itself never overflows.
        let mut e = Clock::new();
        e.observe(Hlc(u64::MAX), u64::MAX);
        assert_eq!(e.last().ms(), (1 << 48) - 1);
    }

    #[test]
    fn drift_flag() {
        let now = 1_000_000_000;
        assert!(!Hlc::from_ms(now + DRIFT_LIMIT_MS).is_too_far_ahead(now));
        assert!(Hlc::from_ms(now + DRIFT_LIMIT_MS + 1).is_too_far_ahead(now));
        assert!(!Hlc::from_ms(now - 5).is_too_far_ahead(now));
        assert!(Hlc(u64::MAX).is_too_far_ahead(0));
    }
}

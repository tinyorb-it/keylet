//! P3-13: random histories against the registry model, with the rules as written
//! (C1–C10) and with the model fixes (M1–M7).
//!
//! `cargo test` runs `P3_13_CASES` cases per property (default 2 000);
//! `P3_13_CASES=200000 cargo test --release -- --nocapture` for the long run.

use proptest::prelude::*;
use registry_model_spike::sim::{Cfg, HOUR, Step, World};
use proptest::strategy::ValueTree;
use std::collections::BTreeMap;

fn cases() -> u32 {
    std::env::var("P3_13_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(2_000)
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        6 => (any::<u8>(), 0u8..8, any::<u8>()).prop_map(|(dev, act, arg)| Step::Honest { dev, act, arg }),
        5 => (any::<u8>(), any::<u8>(), any::<u32>()).prop_map(|(to, n, seed)| Step::Deliver { to, n, seed }),
        2 => (any::<u8>(), any::<u8>(), any::<u8>(), any::<u8>(), any::<u8>())
            .prop_map(|(kind, victim, target, to, slot)| Step::Forge { kind, victim, target, to, slot }),
        2 => (any::<u8>(), any::<u8>(), any::<bool>()).prop_map(|(kind, arg, big_hlc)| Step::Insider { kind, arg, big_hlc }),
        1 => (0u16..600).prop_map(|mins| Step::Tick { mins }),
    ]
}

#[derive(Clone, Debug)]
struct Case {
    n: u8,
    skews: Vec<i64>,
    /// 0: from scratch; 1: every device upgraded and synced; 2: also a first rotate.
    prologue: u8,
    steps: Vec<Step>,
    seed: u64,
}

fn case() -> impl Strategy<Value = Case> {
    (2u8..=4, prop::collection::vec(-24i64..=24, 4), 0u8..=2, prop::collection::vec(step(), 1..50), any::<u64>())
        .prop_map(|(n, sk, prologue, steps, seed)| Case { n, skews: sk.iter().map(|h| h * HOUR).collect(), prologue, steps, seed })
}

fn sync_all(w: &mut World) {
    let idx: Vec<usize> = (0..w.pool.len()).collect();
    let devs: Vec<u8> = w.reps.keys().copied().collect();
    for d in devs {
        w.deliver(d, &idx);
    }
}

fn run(cfg: Cfg, c: &Case) -> World {
    let mut w = World::new(cfg, c.n, &c.skews);
    if c.prologue >= 1 {
        for d in 0..c.n {
            w.run(&Step::Honest { dev: d, act: 1, arg: 0 });
        }
        sync_all(&mut w);
        for d in 0..c.n {
            w.run(&Step::Honest { dev: d, act: 1, arg: 0 });
        }
        sync_all(&mut w);
    }
    if c.prologue >= 2 {
        w.run(&Step::Honest { dev: (c.seed % c.n as u64) as u8, act: 4, arg: 0 });
    }
    for s in &c.steps {
        w.run(s);
    }
    w.quiesce(c.seed);
    w
}

/// Greedy delta debugging: drop steps, devices and the prologue while `k` still fails.
fn minimize(cfg: Cfg, c: &Case, k: &str) -> Case {
    let fails = |c: &Case| run(cfg, c).violations.iter().any(|v| kind(v) == k);
    let mut best = c.clone();
    loop {
        let mut improved = false;
        for i in (0..best.steps.len()).rev() {
            let mut t = best.clone();
            t.steps.remove(i);
            if fails(&t) {
                best = t;
                improved = true;
            }
        }
        if best.n > 2 {
            let mut t = best.clone();
            t.n -= 1;
            if fails(&t) {
                best = t;
                improved = true;
            }
        }
        if !improved {
            return best;
        }
    }
}

fn kind(v: &str) -> String {
    v.split(':').next().unwrap().to_string()
}

#[test]
fn p3_13_fixed_rules_hold() {
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig { rng_algorithm: proptest::test_runner::RngAlgorithm::ChaCha, ..ProptestConfig::default() });
    if let Ok(seed) = std::env::var("P3_13_SEED") {
        let s: u64 = seed.parse().unwrap();
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&s.to_le_bytes());
        runner = proptest::test_runner::TestRunner::new_with_rng(ProptestConfig::default(), proptest::test_runner::TestRng::from_seed(proptest::test_runner::RngAlgorithm::ChaCha, &b));
    }
    let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
    let mut notes: BTreeMap<String, u64> = BTreeMap::new();
    for _ in 0..cases() {
        let c = case().new_tree(&mut runner).unwrap().current();
        let w = run(Cfg::fixed(), &c);
        *tally.entry("cases").or_default() += 1;
        if w.reps.values().any(|r| !r.reg.chain.is_empty()) {
            *tally.entry("cases reaching a first rotate").or_default() += 1;
        }
        if w.reps.values().any(|r| r.reg.pq_on) {
            *tally.entry("cases reaching the switch").or_default() += 1;
        }
        if w.stats.removals > 1 {
            *tally.entry("cases with 2+ removals").or_default() += 1;
        }
        if w.stats.forged > 0 {
            *tally.entry("cases with forged records").or_default() += 1;
        }
        if w.stats.insider_ops > 0 {
            *tally.entry("cases with insider ops").or_default() += 1;
        }
        if w.stats.rotates > 1 {
            *tally.entry("cases with 2+ rotates").or_default() += 1;
        }
        if w.stats.joins > 0 {
            *tally.entry("cases with a joiner").or_default() += 1;
        }
        let mut nk: Vec<String> = w.notes.iter().map(|v| kind(v)).collect();
        nk.sort();
        nk.dedup();
        for k in nk {
            *notes.entry(k).or_default() += 1;
        }
        if !w.violations.is_empty() {
            let k = kind(&w.violations[0]);
            let m = minimize(Cfg::fixed(), &c, &k);
            let wm = run(Cfg::fixed(), &m);
            panic!("MINIMAL ({k}) after {} cases: {m:?}\n{}\n{:#?}", tally["cases"], wm.dump(), wm.violations);
        }
    }
    eprintln!("fixed rules: {tally:#?}\nnotes (accepted limits, not failures): {notes:#?}");
}

/// Each fix switched off on its own, on the same generator: which properties then fail, in
/// how many cases (each fix's counterexample class).
#[test]
fn p3_13_ablation_report() {
    let n = cases();
    let mut variants: Vec<(&str, Cfg)> = vec![("as written (C1-C10 only)", Cfg::as_written())];
    let f = Cfg::fixed();
    macro_rules! off {
        ($name:expr, $($path:tt)+) => {{
            let mut c = f;
            c.$($path)+ = false;
            variants.push(($name, c));
        }};
    }
    off!("without M1", rules.m1_removes_whoever);
    off!("without M2", rules.m2_final_judgement);
    off!("without M3", rules.m3_carry_by_content);
    off!("without M4", rules.m4_switch_whoever);
    off!("without M5", m5_hsig_wins_slot);
    off!("without M6", m6_rerotate_missing);
    off!("without M7", rules.m7_pin_pq);
    off!("without M8", rules.m8_live_holder);
    off!("without M9", rules.m9_ratchet_from_add);
    off!("without M10", rules.m10_pre_f_removes);
    off!("without M11", m11_follow_tip);
    off!("without M12", rules.m12_pq_without_cutoffs);
    off!("without M13", rules.m13_reader_gate);
    off!("without M14", m14_taint_joiners);
    off!("without M17", m17_void_hsig_equivocation);
    for (name, cfg) in variants {
        let mut runner = proptest::test_runner::TestRunner::deterministic();
        let mut tally: BTreeMap<String, u64> = BTreeMap::new();
        for _ in 0..n {
            let c = case().new_tree(&mut runner).unwrap().current();
            let w = run(cfg, &c);
            let mut kinds: Vec<String> = w.violations.iter().map(|v| kind(v)).collect();
            kinds.sort();
            kinds.dedup();
            for k in kinds {
                *tally.entry(k).or_default() += 1;
            }
        }
        eprintln!("ABLATION {name} ({n} cases): {tally:?}");
    }
}

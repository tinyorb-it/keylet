//! P3-13: random histories against the registry model, with the rules as written
//! (C1–C10) and with the model fixes (M1–M20, M16 rejected).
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
        if w.stats.folded > 0 {
            *tally.entry("cases with compaction").or_default() += 1;
        }
        if w.stats.forged_wipes > 0 {
            *tally.entry("cases with a forged wipe ahead of a gap").or_default() += 1;
        }
        if w.reps.keys().any(|d| w.wipe_path(*d).is_some()) {
            *tally.entry("cases where a device's wipe path fires").or_default() += 1;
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
    off!("without M18", rules.m18_pin_transitive);
    off!("without M19", rules.m19_pin_consistent);
    off!("without M20", m20_keep_f);
    off!("without C9", c9_wipe_rules);
    // P3_13_ABLATION="M5,M6" runs only the variants whose name ends with one of these.
    if let Ok(only) = std::env::var("P3_13_ABLATION") {
        let only: Vec<String> = only.split(',').map(|x| x.trim().to_string()).collect();
        variants.retain(|(name, _)| only.iter().any(|o| name.ends_with(&format!(" {o}")) || (o == "written" && name.starts_with("as written"))));
    }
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

/// X1 (seed 1, case 3 153), minimal: device 5 (added by 0) adds 6 before device 2, which saw
/// neither add, writes the first rotate. 2's pins hold 0–3 only; M7 as first written accepted
/// an `HSig` add only from a *pinned* author, so 6 got no `DPK_pq`, the M13 reader gate then
/// voided the first rotate, and 6's own password change counted only on itself. M18 fixes it.
fn x1_case() -> Case {
    Case {
        n: 4,
        skews: vec![86400000, -50400000, -7200000, 72000000],
        prologue: 1,
        steps: vec![
            Step::Honest { dev: 152, act: 5, arg: 66 },
            Step::Honest { dev: 89, act: 5, arg: 221 },
            Step::Honest { dev: 240, act: 5, arg: 247 },
            Step::Honest { dev: 219, act: 4, arg: 134 },
            Step::Honest { dev: 110, act: 3, arg: 219 },
        ],
        seed: 11292191767375328144,
    }
}

#[test]
fn x1_joiner_of_joiner_keeps_its_pq_key() {
    let w = run(Cfg::fixed(), &x1_case());
    assert!(w.violations.is_empty(), "{:#?}", w.violations);
    for r in w.reps.values() {
        assert_eq!(r.reg.dpk_pq.get(&6), Some(&Some(registry_model_spike::types::real_pq(6))));
        assert!(!r.reg.chain.is_empty());
    }
    // M18 off, M19 on: no divergence, but the first rotate is void everywhere (its pin
    // would leave 6 keyless), so the upgrade waits for another first rotate.
    let mut off = Cfg::fixed();
    off.rules.m18_pin_transitive = false;
    let w = run(off, &x1_case());
    assert!(w.violations.is_empty(), "{:#?}", w.violations);
    assert!(w.reps.values().all(|r| r.reg.chain.is_empty()));
    // Both off (the rules X1 ran under): the replicas diverge.
    off.rules.m19_pin_consistent = false;
    let w = run(off, &x1_case());
    assert!(w.violations.iter().any(|v| v.starts_with("CONVERGENCE")), "{:#?}", w.violations);
}

/// M19, minimal (seed 3 under M18): the insider (1) writes a gate-skipping first rotate before
/// it has seen device 0's bind, so its pin names 1 and 5 only. Under the pin 0 has no key, the
/// reader gate (M13) then voids that rotate, but the pin stayed in force: 0's key was erased
/// for good and 0's own password change counted only on itself (CONVERGENCE).
fn m19_case() -> Case {
    Case {
        n: 2,
        skews: vec![61200000, -54000000, 43200000, 0],
        prologue: 0,
        steps: vec![
            Step::Honest { dev: 238, act: 1, arg: 83 },
            Step::Honest { dev: 114, act: 3, arg: 232 },
            Step::Honest { dev: 21, act: 5, arg: 103 },
            Step::Honest { dev: 226, act: 1, arg: 144 },
            Step::Insider { kind: 115, arg: 61, big_hlc: false },
            Step::Honest { dev: 4, act: 0, arg: 173 },
        ],
        seed: 14685507371660675976,
    }
}

#[test]
fn m19_a_pin_that_unseats_its_rotate_never_applies() {
    let w = run(Cfg::fixed(), &m19_case());
    assert!(w.violations.is_empty(), "{:#?}", w.violations);
    for r in w.reps.values() {
        assert!(r.reg.dpk_pq.get(&0).copied().flatten().is_some(), "{}", w.dump());
    }
    let mut off = Cfg::fixed();
    off.rules.m19_pin_consistent = false;
    let w = run(off, &m19_case());
    assert!(!w.violations.is_empty());
}

/// M20, targeted: an upgraded device whose first `HSig` record is an item edit; device 0
/// compacts it (every device acknowledged it) before the switch, devices 1 and 2 don't yet.
/// Returns the world before quiescence.
fn m20_world(cfg: Cfg) -> World {
    let mut w = World::new(cfg, 3, &[0, 0, 0]);
    let h = |w: &mut World, dev: u8, act: u8, arg: u8| w.run(&Step::Honest { dev, act, arg });
    for d in 0..3 {
        h(&mut w, d, 1, 1); // bind, first HSig record = an item, caps
    }
    sync_all(&mut w);
    for d in 0..3 {
        h(&mut w, d, 1, 0); // caps acknowledging everyone
    }
    sync_all(&mut w);
    h(&mut w, 0, 7, 0); // device 0 compacts at a password unlock; 1 and 2 don't
    h(&mut w, 0, 4, 0); // first rotate
    sync_all(&mut w);
    for d in 0..3 {
        h(&mut w, d, 1, 0); // caps accepting the new key
    }
    sync_all(&mut w);
    h(&mut w, 0, 6, 0); // the switch, cut from 0's view
    sync_all(&mut w);
    w
}

#[test]
fn m20_compaction_keeps_first_hsig() {
    let mut w = m20_world(Cfg::fixed());
    assert!(w.reps.values().all(|r| r.reg.pq_on));
    assert_eq!(w.reps[&0].reg.digest(), w.reps[&2].reg.digest());
    w.quiesce(7);
    assert!(w.violations.is_empty(), "{:#?}", w.violations);
    // Without M20: device 0 folded the first HSig records, so its f_X (and every s_X) is one
    // later than on 1 and 2, which hold the same records: the registry is no longer one
    // function of the records held.
    let mut off = Cfg::fixed();
    off.m20_keep_f = false;
    let w = m20_world(off);
    assert!(w.stats.folded > 0);
    assert_ne!(w.reps[&0].reg.s, w.reps[&2].reg.s, "{}", w.dump());
}




/// M21 (rejected), minimal (seed 2, case 58 400 under M1–M20): the insider (1) writes a
/// gate-skipping first rotate and then a switch under the new key. M13 voids the rotate (0
/// never upgraded), but M4 counts the switch with no chain position: 0's later Ed25519-only
/// password change is dropped everywhere but on 0 itself (stranded: R13, a note).
fn r13_case() -> Case {
    Case {
        n: 2,
        skews: vec![-46800000, 86400000, -64800000, -43200000],
        prologue: 0,
        steps: vec![
            Step::Honest { dev: 35, act: 1, arg: 49 },
            Step::Insider { kind: 73, arg: 176, big_hlc: false },
            Step::Insider { kind: 15, arg: 251, big_hlc: false },
            Step::Honest { dev: 44, act: 3, arg: 137 },
            Step::Honest { dev: 247, act: 5, arg: 18 },
        ],
        seed: 50775640625606921,
    }
}

/// With M21 on, the same member equivocates its own removes of the never-updated device
/// (M17 voids the `HSig` slot), the device is active and unbound again, and the switch stops
/// counting on the replica that had it: a downgrade (seed 13, case 9 647).
fn m21_downgrade_case() -> Case {
    Case {
        n: 2,
        skews: vec![21600000, -28800000, -46800000, 10800000],
        prologue: 0,
        steps: vec![
            Step::Insider { kind: 150, arg: 58, big_hlc: true },
            Step::Forge { kind: 141, victim: 223, target: 238, to: 48, slot: 175 },
            Step::Honest { dev: 213, act: 1, arg: 67 },
            Step::Insider { kind: 219, arg: 239, big_hlc: true },
            Step::Honest { dev: 17, act: 4, arg: 202 },
            Step::Insider { kind: 18, arg: 244, big_hlc: true },
            Step::Deliver { to: 13, n: 227, seed: 1629216379 },
            Step::Insider { kind: 195, arg: 85, big_hlc: false },
            Step::Honest { dev: 215, act: 5, arg: 140 },
        ],
        seed: 17347062308762217484,
    }
}

#[test]
fn r13_member_strands_a_v2_device_and_m21_is_worse() {
    let w = run(Cfg::fixed(), &r13_case());
    assert!(w.violations.is_empty(), "{:#?}", w.violations);
    assert!(w.notes.iter().any(|n| n.starts_with("R13-")), "{:#?}", w.notes);
    let mut m21 = Cfg::fixed();
    m21.rules.m21_switch_gate = true;
    let w = run(m21, &r13_case());
    assert!(w.violations.is_empty() && w.reps.values().all(|r| !r.reg.pq_on));
    let w = run(m21, &m21_downgrade_case());
    assert!(w.violations.iter().any(|v| v.starts_with("DOWNGRADE")), "{:#?}", w.violations);
    let w = run(Cfg::fixed(), &m21_downgrade_case());
    assert!(w.violations.is_empty(), "{:#?}", w.violations);
}



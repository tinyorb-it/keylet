//! Random histories against the clean-cutover model.
//!
//! `CUT_CASES` cases (default 2 000) on `CUT_SEED` (default 1):
//! `CUT_CASES=100000 CUT_SEED=2 cargo test --release --test cutover cutover_rules_hold -- --nocapture`

use cutover_model_spike::*;

fn env(k: &str, d: u64) -> u64 {
    std::env::var(k).ok().and_then(|s| s.parse().ok()).unwrap_or(d)
}

fn run(rules: Rules, cases: u64, seed: u64) -> (Stats, Option<(u64, Case, String, String)>) {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D));
    let mut st = Stats::default();
    for i in 0..cases {
        let c = gen_case(&mut rng);
        let w = run_case(rules, &c);
        if let Some(f) = &w.fail {
            let m = minimise(rules, c);
            let wm = run_case(rules, &m);
            return (st, Some((i, m, wm.fail.clone().unwrap_or_else(|| f.clone()), wm.dump())));
        }
        tally(&mut st, &w);
    }
    (st, None)
}

#[test]
fn cutover_rules_hold() {
    let cases = env("CUT_CASES", 2_000);
    let seed = env("CUT_SEED", 1);
    let (st, fail) = run(Rules::fixed(), cases, seed);
    println!("seed {seed}: {st:#?}");
    if let Some((i, m, f, dump)) = fail {
        panic!("case {i} failed: {f}\nminimal: n={} thief={} steps={:#?}\n{dump}", m.n, m.thief, m.steps);
    }
}

#[test]
fn cutover_ablation_report() {
    let cases = env("CUT_CASES", 2_000);
    let seed = env("CUT_SEED", 1);
    let f = Rules::fixed();
    let variants: [(&str, Rules); 17] = [
        ("QK VK rotation off (step 3d: one key per chain)", Rules { vk_rotation: false, ..f }),
        ("QK5 strict write key off (old chain: best held key)", Rules { strict_write: false, ..f }),
        ("QK5 deps taint off (only seen holders taint)", Rules { deps_taint: false, ..f }),
        ("QK7 deps gate on grants off", Rules { deps_gate: false, ..f }),
        ("as designed before review (V1, V2, V4, V6, V7 off)", Rules::as_designed()),
        ("V1 invite keys from enrolments off", Rules { enrol_keys: false, ..f }),
        ("V2 frozen old view off", Rules { frozen_view: false, ..f }),
        ("V4 old wipe until crossing off (until invite seen)", Rules { wipe_until_cross: false, ..f }),
        ("V6 Kit under its own setter off", Rules { kit_owner: false, ..f }),
        ("V7 purge and wipe relay off", Rules { purge_relay: false, ..f }),
        ("CU6b old taint off", Rules { old_taint: false, ..f }),
        ("K1 invite as an old-chain op", Rules { invite_off_log: false, ..f }),
        ("CU5 own-only carry off", Rules { own_only_carry: false, ..f }),
        ("CU7 eligibility off", Rules { eligibility: false, ..f }),
        ("CU4/CU7 re-issue off", Rules { reissue: false, ..f }),
        ("CU6 list check off", Rules { list_check: false, ..f }),
        ("CU7 re-cut off", Rules { recut: false, ..f }),
    ];
    for (name, r) in variants {
        let (st, fail) = run(r, cases, seed);
        match fail {
            Some((i, m, f, _)) => println!("{name}: FAILS at case {i} ({} steps minimal): {f}", m.steps.len()),
            None => println!("{name}: no failure in {} cases", st.cases),
        }
    }
}

/// One rule switch on one seed (`CUT_SWITCH`: `deps_taint`, `deps_gate`, `strict_write`, `vk_rotation`).
#[test]
fn cutover_one_switch() {
    let cases = env("CUT_CASES", 2_000);
    let seed = env("CUT_SEED", 1);
    let f = Rules::fixed();
    let r = match std::env::var("CUT_SWITCH").unwrap_or_default().as_str() {
        "deps_taint" => Rules { deps_taint: false, ..f },
        "deps_gate" => Rules { deps_gate: false, ..f },
        "strict_write" => Rules { strict_write: false, ..f },
        "vk_rotation" => Rules { vk_rotation: false, ..f },
        _ => f,
    };
    match run(r, cases, seed).1 {
        Some((i, m, f, _)) => println!("seed {seed}: FAILS at case {i} ({} steps minimal): {f}", m.steps.len()),
        None => println!("seed {seed}: no failure in {cases} cases"),
    }
}

/// P1 convergence fix (ADR 0013): the two shrunk counterexamples found past 100,000 cases (seed 3
/// case 134,629; seed 4 case 170,332). A forged old removal reaches some devices before they
/// cross, the thief starts a chain that leaves that device out without embedding the removal,
/// and devices that never saw the forgery refuse it (CU6). Accepted (R1 legacy / insider, the 3b
/// oracle note); the split must be noted, never reported as a P1 failure, and the rest checked.
#[test]
fn p1_thief_chain_split_by_forged_removal() {
    let seed3 = Case {
        n: 4,
        thief: true,
        steps: vec![
            Step::Forge { kind: 154, author: 239, target: 97, to: 32 },
            Step::Forge { kind: 151, author: 4, target: 109, to: 196 },
            Step::Honest { dev: 11, act: 133, arg: 78 },
            Step::Deliver { to: 234, n: 79, seed: 604_900_260 },
            Step::Honest { dev: 119, act: 107, arg: 19 },
            Step::Thief { kind: 151, arg: 253, arg2: 253 },
        ],
    };
    let w = run_case(Rules::fixed(), &seed3);
    assert_eq!(w.fail, None, "{}", w.dump());
    assert!(w.notes.keys().any(|k| k.contains("a forged old removal let devices accept a thief chain")), "{:?}", w.notes);
    // Ground truth of the split: device 0 never saw the forged removal of 1 and refuses chain 1.
    assert!(w.thief_chain_split_by_forged_removal(0, 1));
    // Without the thief's chain nothing splits.
    let mut honest_only = seed3.clone();
    honest_only.thief = false;
    assert_eq!(run_case(Rules::fixed(), &honest_only).fail, None);

    // Seed 4: the forger removes 2 in some views and (in the thief's name) 0 in others; the
    // thief's chain leaves 0 out, so device 1, which never saw that removal, refuses it.
    let seed4 = Case {
        n: 5,
        thief: true,
        steps: vec![
            Step::Forge { kind: 19, author: 143, target: 17, to: 246 },
            Step::Forge { kind: 103, author: 100, target: 65, to: 123 },
            Step::Thief { kind: 51, arg: 134, arg2: 118 },
            Step::Honest { dev: 41, act: 121, arg: 40 },
            Step::Honest { dev: 106, act: 78, arg: 82 },
        ],
    };
    let w = run_case(Rules::fixed(), &seed4);
    assert_eq!(w.fail, None, "{}", w.dump());
    assert!(w.thief_chain_split_by_forged_removal(1, 0), "{}", w.dump());
}

/// Found by the long run once the P1 cases above were noted (seed 3 case 153,595): lost device 1
/// crossed onto its own chain before devices 0 and 2 removed and wiped it. The thief removed
/// wiper 2 (its relay of that removal into chain 1 has cutoff 0, so its wipe there is void, ADR
/// 0008), and a forgery left wiper 0 out of chain 1. Each limit alone is already noted; mixed,
/// they must be noted too, not reported as a P7 failure.
#[test]
fn p7_wipers_removed_or_left_out() {
    let c = Case {
        n: 4,
        thief: true,
        steps: vec![
            Step::Forge { kind: 247, author: 45, target: 128, to: 33 },
            Step::Thief { kind: 11, arg: 151, arg2: 180 },
            Step::Honest { dev: 88, act: 247, arg: 168 },
            Step::Thief { kind: 163, arg: 37, arg2: 110 },
            Step::Honest { dev: 212, act: 48, arg: 106 },
            Step::Honest { dev: 108, act: 104, arg: 180 },
        ],
    };
    let w = run_case(Rules::fixed(), &c);
    assert_eq!(w.fail, None, "{}", w.dump());
    assert!(w.notes.contains_key("R1 legacy / insider: each wiper is removed or left out of the lost device's chain"), "{:?}", w.notes);
}

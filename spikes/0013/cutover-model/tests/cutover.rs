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

# ADR 0013 P3-13: registry model (spike, never shipped)

Executable model of the Phase 3 device-registry rules (ADR 0013 §4.4, C1–C9) and the model
fixes M1–M23 found with it (M16 and M21 tried and rejected; M22, M23 and "C8 as written" from the
final re-check of 2026-12-08). Own Cargo workspace; not a member of `core/`.

**Status (final re-check, 2026-12-08): not passing.** The final re-check strengthened the forger
(forged re-adds of existing devices, SLH-DSA keys from its own void rotates, `HSig` under a key it
installed) and two properties (forgery is checked even after a first rotate stops counting; only
real equivocation excuses divergence). The M1–M20 rules then fail at random (X4); M22, M23 and C8
as written fix X2–X4, but open counterexample X5 (a downgrade, `x5_*`, ignored test) remains.

- `src/types.rs`: abstract records. The quantum forger can make any Ed25519 record signature
  and any genesis-key (`Ed01`) admin signature; ML-DSA and SLH-DSA only by their holders.
- `src/registry.rs`: the registry as a pure function of a log (eras, chain, C1, C2, C4, C5, C8,
  `pq_required`, the M7 pin with M18–M19), each fix behind a `Rules` flag.
- `src/sim.rs`: replicas (keep-first slots, seq order, pending records for authors whose key isn't
  known yet (ADR 0003 §6), C7 ratchet, switch drop, compaction of stable item ops with M20, the C9
  wipe path over log + pending), honest devices
  (upgrade, removal + rotation, password change = rotation, first rotate with the C3 gate,
  joiners, switch, taint re-rotation at a password unlock), an insider (a member with the
  password and ξ, acting arbitrarily) and a quantum forger (including a forged remove + wipe ahead
  of a gap, sent to the target); per-step and end-state properties.
- `tests/p3_13.rs`: `p3_13_fixed_rules_hold` (all fixes on; stops at the first failure and
  minimises it; `P3_13_VARIANT` = comma list of `r13`, `cut0`, `cutmax`, `readd`, `ownkey`),
  `p3_13_ablation_report` (the rules as written, and each fix off alone), and the minimal cases
  for X1 (M18), M19, M20, R13/M21, X2 (M22a), X3 (M22b), X4 (M23) and the open X5.

```
P3_13_CASES=10000 P3_13_SEED=2 cargo test --release --test p3_13 p3_13_fixed -- --nocapture
P3_13_CASES=3000 cargo test --release --test p3_13 p3_13_ablation -- --nocapture
P3_13_CASES=20000 P3_13_ABLATION="M5,M6" cargo test --release --test p3_13 p3_13_ablation -- --nocapture   # a subset
P3_13_VARIANT=readd,ownkey P3_13_CASES=100000 P3_13_SEED=1 cargo test --release --test p3_13 p3_13_fixed -- --nocapture
P3_13_VARIANT=r13 P3_13_CASES=100000 P3_13_SEED=1 cargo test --release --test p3_13 p3_13_fixed -- --nocapture  # R13 rule
cargo test --release --test p3_13 x5 -- --ignored --nocapture   # the open counterexample
```

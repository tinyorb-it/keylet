# ADR 0013 Phase 3 alternative: clean-cutover model

An abstract model of the clean cutover (ADR 0013, "Phase 3 alternative: clean cutover", rules
CU1–CU9 and K1). There's no cryptography and no product code here. Signatures are modelled as "who
can write which record", and only the ordering and concurrency matter. Several properties hold
partly by construction, for example "the forger can't open a wrap without the password". The value
of the model is the concurrency: chains started at the same time, removals racing the cutover,
lagging delivery, a quantum forger before the cutover and a thief who knows the password.

The model uses the registry model's actors:

- **Forger (device 9).** Writes any old-chain record under any name, at any seq, at any time
  (items, removes, adds, a fake chain invite). It can never open a password wrap.
- **Thief (the last device, 50% of cases).** A member who knows the password. It writes old ops,
  starts chains with any invite list, any hlc and a malicious snapshot, enrols anywhere, removes,
  edits, adds an accomplice (device 8), equivocates a slot and enrols twice.

Properties are checked per step and at quiescence:

- P1 convergence
- P2 removal permanence
- P3 no removed device holds the new admin key (or a note)
- P4 no downgrade (no device leaves the q-chains or opens a fake chain)
- P5 an active device holds the key
- P6 forgeries never count after a device crosses

Accepted limits are counted as notes, never silently.

```sh
CUT_CASES=100000 CUT_SEED=1 cargo test --release --test cutover cutover_rules_hold -- --nocapture
CUT_CASES=100000 CUT_SEED=1 cargo test --release --test cutover cutover_ablation_report -- --nocapture
```

Results (2026-12-09): 100,000 cases with no failure on each of seeds 1, 2 and 3. Each rule switch
in the ablation fails a property on at least one of seeds 1 and 2. Counts are in the ADR.

Review, 2026-12-09 (ADR 0013 "Review of the clean cutover"): the forger now also swaps DKPKs and
forges wipes, and a forged device counts in the list check like a real one (the owner misses it
at the genesis half the time). The thief also plants its own Recovery Kit. Wipe execution, purges and the
Kit (`kit_set`) are modelled, with properties P7 wipe liveness, P8 Kit and P9 purge permanence, and
V1/V2 checks inside P6. New rule switches: `enrol_keys` (V1), `frozen_view` (V2),
`wipe_until_cross` (V4), `kit_owner` (V6), `purge_relay` (V7); `Rules::as_designed()` is the
design before the review. Fixed rules: 100,000 cases with no failure on each of seeds 1–4; every
switch fails a property within 100,000 cases on seeds 1 and 2.

New-chain VK rotation, 2026-12-10 (ADR 0013 "New-chain VK rotation on removal", QK1–QK9): key ops
(`Rotate`, `Grant`), per-key visibility, the write key and maintenance, and property **P10** (a
removed device never holds the key of content an honest device wrote after it counted that device
removed, checked against every key op ever written). New rule switches: `vk_rotation`,
`strict_write`, `deps_gate`, `deps_taint`; `cutover_one_switch` runs one of them
(`CUT_SWITCH=deps_taint`). Fixed rules: 100,000 cases with no failure on each of seeds 1–3. Rotation
off and the old-chain write rule fail P10 on seed 1, the grant gate off fails quiescence on seed 1,
and the excluded-list exposure off fails P10 on seed 2 (case 163,242). Past 100,000 cases a P1
convergence failure with a thief appears on seeds 3 and 4 (cases 134,629 and 170,332); the 3d model
fails at the same cases, so it predates this change.

P1 convergence fix, 2026-12-10 (ADR 0013 "P1 convergence fix"): the seed 3/4 failures were an
accepted limit (a forged removal held by some devices, plus a thief chain that leaves that device
out without embedding it) that the real-code harness already noted but the model didn't. The model
now notes it (`thief_chain_split_by_forged_removal`). The mixed P7 case found next (one wiper
removed by the thief, another left out by a forgery) is noted per wiper. Targeted tests:
`p1_thief_chain_split_by_forged_removal` and `p7_wipers_removed_or_left_out`. Fixed rules: 200,000
cases with no failure on each of seeds 1–4, with every property checked, P10 included.


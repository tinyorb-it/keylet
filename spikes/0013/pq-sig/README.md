# ADR 0013 Phase 3 spike (throwaway)

Hybrid signatures for `docs/adr/0013-post-quantum-hardening.md` §4.4. **Not product code**: its own Cargo workspace, not a member of `core/`, never built or shipped. Results are in the ADR, section "Phase 3 spike results".

- `src/lib.rs`: the `HSig` block (alg 0x02 Ed25519 + ML-DSA-65, 0x03 Ed25519 + SLH-DSA-SHA2-128s, spike-only 0x04 with 128f), policy table, ASK2 derivation, fresh ML-DSA seed, `device_pq_bind` proof of possession.
- `src/main.rs`: measurements. `cargo run --release -- all`; `mem <what>` under `/usr/bin/time -l`; `stack <what> <KiB>`.
- `tests/hybrid.rs`: stripping, downgrade, swapping, cross-object and label tests.
- `tests/acvp.rs`: NIST ACVP vectors (`./fetch-acvp.sh <dir>`, then `ACVP_DIR=<dir> cargo test`) and cross-checks against `libcrux-ml-dsa` and `fips205`.
- `examples/`: `libcrux-ml-dsa` vs `ml-dsa` speed.

Put `CARGO_TARGET_DIR` outside the repo, or delete `target/` afterwards.

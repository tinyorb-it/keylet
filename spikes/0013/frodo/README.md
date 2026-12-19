# ADR 0013 Phase 4 spike (throwaway)

FrodoKEM-976-SHAKE for the Recovery seals (`docs/adr/0013-post-quantum-hardening.md` §4.6). **Not product code**: its own Cargo workspace, not a member of `core/`, never built or shipped. Results are in the ADR, section "Phase 4 spike results".

- `src/lib.rs`: the NIST AES-256 CTR_DRBG of the reference `PQCgenKAT_kem.c`, the KAT regenerator, and a fixed-seed RNG for seeded key generation.
- `tests/kat.rs`: all 100 reference KATs (SHA-256 of the regenerated file; line by line with `FRODO_KAT`), seeded key generation, exact sizes and ±1 length checks, implicit rejection.
- `src/main.rs`: `cargo run --release` (timings), `cargo run --release -- ct [n]` (dudect-style Welch t-test, valid vs rejected ciphertexts).
- `./fetch-kat.sh <dir>`: the reference KAT file at a pinned commit of microsoft/PQCrypto-LWEKE.

Put `CARGO_TARGET_DIR` outside the repo, or delete `target/` afterwards.

# vectors

Shared test vectors, stored as plain data files (JSON/CBOR/hex), that the Rust core and every FFI target (Swift, Kotlin) check against: key derivation, envelope encryption, HLC ordering and merge cases, OTP codes, PAKE transcripts, and import fixtures. The same bytes must produce the same results on every platform. They are generated once from the spec in `docs/CRYPTO.md` and then reviewed by hand.

## Files written by `tuck-crypto`

`hkdf-labels.json`, `envelope.json`, `wrap-pw.json`, `padme.json`, `argon2id.json`. All binary values are lowercase hex; ids, keys and nonces are fixed patterns, so every file is deterministic. Each file has a `description` that gives the construction.

Regenerate after a deliberate spec change, then review the diff by hand:

```
cd core
cargo test -p tuck-crypto --features test-vectors -- --ignored generate_vectors
```

The normal test `vectors::tests::checked_in_vectors_match` fails if the checked-in files differ from what the code generates, so an accidental change is caught.

## `ext-channel.json` (written by `tuck-ext`)

The browser-extension channel of ADR 0006 sections 2 and 3: fixed secrets `a_s`, `e_s`, `a_e`, `e_e` and nonces `n_e`, `n_a`, `n`, then the public keys `A_s`, `E_s`, `A_e`, `E_e`, the pairing `sas` (a number, not hex), the transcript hash `th`, the two direction keys, the confirmation `conf` (a2e counter 0, empty plaintext) and four `frames` (e2a counters 0 and 1, a2e counters 1 and 2) with plaintext and ciphertext (`ct || tag`). The `description` gives the construction. The extension's WebCrypto code must reproduce every output from the inputs.

```
cd core
cargo test -p tuck-ext -- --ignored generate_vectors
```

`tests::checked_in_vectors_match` in `tuck-ext` fails if the file differs from what the code generates.

## Who checks what

- **Rust:** `tuck-crypto` (`vectors::tests`), `tuck-pair` (CPace) and the recovery and X-Wing tests.
- **Swift:** `apple/TuckKit/Tests/TuckKitTests/SharedVectorTests.swift` re-derives every file except `argon2id.json` and `cpace-ristretto255.json` with CryptoKit and test-only helpers (HChaCha20, padme, Crockford Base32), so it is an independent implementation, not a call into the core.
- **Kotlin:** not yet (PLAN 1.1).

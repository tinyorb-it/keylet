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


## Who checks what

- **Rust:** `tuck-crypto` (`vectors::tests`), `tuck-pair` (CPace) and the recovery and X-Wing tests.
- **Swift:** `apple/TuckKit/Tests/TuckKitTests/SharedVectorTests.swift` re-derives every file except `argon2id.json` and `cpace-ristretto255.json` with CryptoKit and test-only helpers (HChaCha20, padme, Crockford Base32), so it is an independent implementation, not a call into the core.
- **Kotlin:** not yet (PLAN 1.1).

# vectors

Shared test vectors, stored as plain data files (JSON/CBOR/hex), that the Rust core and every FFI target (Swift, Kotlin) check against: key derivation, envelope encryption, HLC ordering and merge cases, OTP codes, PAKE transcripts, and import fixtures. The same bytes must produce the same results on every platform. They are generated once from the spec in `docs/CRYPTO.md` and then reviewed by hand.

## Files written by `keylet-crypto`

`hkdf-labels.json`, `envelope.json`, `wrap-pw.json`, `padme.json`, `argon2id.json`. All binary values are lowercase hex; ids, keys and nonces are fixed patterns, so every file is deterministic. Each file has a `description` that gives the construction.

Regenerate after a deliberate spec change, then review the diff by hand:

```
cd core
cargo test -p keylet-crypto --features test-vectors -- --ignored generate_vectors
```

The normal test `vectors::tests::checked_in_vectors_match` fails if the checked-in files differ from what the code generates, so an accidental change is caught.

## `ext-channel.json` (written by `keylet-ext`)

The browser-extension channel of ADR 0006 sections 2 and 3: fixed secrets `a_s`, `e_s`, `a_e`, `e_e` and nonces `n_e`, `n_a`, `n`, then the public keys `A_s`, `E_s`, `A_e`, `E_e`, the pairing `sas` (a number, not hex), the transcript hash `th`, the two direction keys, the confirmation `conf` (a2e counter 0, empty plaintext) and four `frames` (e2a counters 0 and 1, a2e counters 1 and 2) with plaintext and ciphertext (`ct || tag`). The `description` gives the construction. The extension's WebCrypto code must reproduce every output from the inputs.

```
cd core
cargo test -p keylet-ext -- --ignored generate_vectors
```

`tests::checked_in_vectors_match` in `keylet-ext` fails if the file differs from what the code generates.

## `ext-channel-v2.json` (written by `keylet-ext`)

The session handshake v2 of ADR 0013 §4.2 (X25519 + ML-KEM-768): the v1 inputs `a_s`, `e_s`, `a_e`, `e_e`, `n`, plus `kem_seed` (the FIPS 203 `d || z` of the extension's ephemeral ML-KEM-768 key) and `m` (the app's encapsulation randomness); then the public keys, `kem_pk`, `kem_ct`, `ss_mlkem`, `th`, the two direction keys, `conf` and four `frames` as in `ext-channel.json`, under the `keylet/v2/ext/` labels. The extension's tests reproduce every output with WebCrypto and `@noble/post-quantum`.

```
cd core
cargo test -p keylet-ext -- --ignored generate_vectors_v2
```

`tests::checked_in_vectors_v2_match` fails if the file differs from what the code generates.

## `mlkem768-acvp.json` (from NIST ACVP, not generated)

FIPS 203 ML-KEM-768 known answers taken from usnistgov/ACVP-Server (`gen-val/json-files/ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`, `internalProjection.json`): 5 keyGen and 5 encapsulation cases, and every ML-KEM-768 decapsulation (valid and modified ciphertext) and encapsulation-key-check case. Both ML-KEM implementations of the extension channel run them: `ml-kem` in `keylet-ext` (`tests::acvp_mlkem768_*`) and `@noble/post-quantum` in `web/extension/test/mlkem.test.mjs`.

## `pairing-v2.json` (written by `keylet-pair`)

Pairing protocol v2 (ADR 0013 §4.1, ADR 0003 §9): from fixed `K`, `T`, device ids and two byte-pattern Hellos, the Hello `commit`, `T_final`, the four SAS indices and the `ctx_aad` of sealed kinds 0x16 (Welcome) and 0x17 (joiner record). The `description` gives each construction.

```
cd core
cargo test -p keylet-pair -- --ignored generate_vectors
```

`handshake::tests::checked_in_vectors_match` fails if the file differs from what the code generates.

## `agility.json` (written by `keylet-sync`)

ADR 0013 Phase 2 crypto-agility formats (CRYPTO §6.3, §6.4): a `device_caps` (kind 0x1C) body; one op as SignedOp v1 and as SignedOp v2 (`Op_bytes(v = 2) ‖ 0x01 ‖ Ed25519("keylet/v2/op-sig" ‖ 0x01 ‖ SHA-256(Op_bytes))`) with both signing messages; and a device record with algorithm-tagged keys at key 7 and an unknown key 9. Fixed device keys; Ed25519 is deterministic.

```
cd core
cargo test -p keylet-sync --test agility_vectors -- --ignored generate_vectors
```

`checked_in_vectors_match` in `keylet-sync/tests/agility_vectors.rs` fails if the file differs from what the code generates.

## `qchain.json` (written by `keylet-sync`)

ADR 0013 clean cutover, step 3a (CRYPTO §6.7): the hybrid signature blocks 0x02 (Ed25519 + ML-DSA-65) and 0x03 (Ed25519 + SLH-DSA-SHA2-128s) over a `q_genesis` (body, `chain_id = SHA-256(body)`), a `q_enrol` and a `kit_set` as op v3, and a segment v3; the invite binding (`ctx_aad`, IWK from a fixed MKey, the inner Envelope 0x0C with a fixed nonce, the Sealed 0x18 plaintext layout). Fixed keys and the deterministic PQ variants (ML-DSA `rnd = 0`, SLH-DSA `opt_rand = PK.seed`), so the file is reproducible; the generator also checks every signed object with the product verifiers.

```
cd core
cargo test -p keylet-sync --test qchain_vectors -- --ignored generate_vectors
```

`checked_in_vectors_match` in `keylet-sync/tests/qchain_vectors.rs` fails if the file differs from what the code generates.

**NIST ACVP KATs** (ML-DSA-65 and SLH-DSA-SHA2-128s keyGen/sigGen/sigVer) are not stored here (about 80 MB): fetch them with `spikes/0013/pq-sig/fetch-acvp.sh <dir>` and run `ACVP_DIR=<dir> cargo test -p keylet-crypto --test acvp -- --nocapture`.

## Who checks what

- **Rust:** `keylet-crypto` (`vectors::tests`), `keylet-pair` (CPace) and the recovery and X-Wing tests.
- **Swift:** `apple/KeyletKit/Tests/KeyletKitTests/SharedVectorTests.swift` re-derives every file except `argon2id.json` and `cpace-ristretto255.json` with CryptoKit and test-only helpers (HChaCha20, padme, Crockford Base32), so it is an independent implementation, not a call into the core.
- **Kotlin:** not yet (PLAN 1.1).

## `blocked-sites.json` (hand-written)

Settings › Autofill › Blocked websites: `normalize` is how the Mac app cleans what the owner types (`BlockedSites.normalize`), `match` is the host test the app and the extension both run (`BlockedSites.isBlocked`, `web/extension/src/prefs.ts`). A blocked domain covers its subdomains and never a lookalike (`notexample.com`, `example.com.evil.org`). Swift (`ExtensionPreferencesTests`) and the extension (`prefs.test.mjs`) read this one file.

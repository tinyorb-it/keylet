# fuzz

`cargo-fuzz` targets for every parser that handles untrusted input: importers, `otpauth://` URIs, CXF, and sync messages. Targets arrive with the crates they cover from Phase 1 onwards, and a short fuzz run is meant to gate CI. This directory is deliberately outside the Cargo workspace so fuzz dependencies never leak into normal builds.

## Targets (`keylet-import`)

- `detect`: `detect(data)` must not panic.
- `import`: `import(data)` must not panic; on `Ok(imp)`, `detect(data)` must equal `Ok(imp.format)`.
- `import_with_password`: first byte is the mode. Even: raw `import_with_password(rest, PW)` (envelope parsing). Odd: `rest` is sealed as the inner plaintext of a valid PBKDF2 password-protected Bitwarden export; the result must not be `WrongPassword` or `Malformed("unsupported key settings" | "malformed encrypted export")`.
- `import_keylet`: same mode byte. Odd: `rest` is sealed as the CBOR plaintext of a valid `.keylet` archive (tiny Argon2id parameters); the result must not be `WrongPassword` or `Malformed("invalid KDF parameters" | "key derivation failed")` (the latter means debug assertions were lost and sealed mode tests nothing).

## Running

```
./run.sh 60        # smoke: all four targets in parallel, 60 s each
./run.sh           # 1 h each, in parallel
./run.sh 300 import_keylet detect   # chosen targets
```

`run.sh` seeds `corpus/<target>/` from `../keylet-import/tests/fixtures`, builds, runs, writes `logs/<target>.log`, and exits non-zero on a failed target or any file in `artifacts/<target>/`. Do not pass `-O` to `cargo fuzz`: sealed modes need debug assertions.

## insecure-test-kdf

The fuzz crate enables `keylet-crypto/insecure-test-kdf` so sealed `.keylet` inputs can be built cheaply (`KdfParams::INSECURE_TEST`). That is only allowed here because this crate is outside the workspace, so the feature never reaches normal builds; the tiny parameters are only accepted when debug assertions are on, which `cargo fuzz` enables by default.

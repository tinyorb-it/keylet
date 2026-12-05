# Bitwarden password-protected export fixtures

`gen.mjs` mirrors the Bitwarden clients' password-protected JSON export, written
independently of the Rust importer (`core/keylet-import/src/protected.rs`) so the two
cross-check each other. It needs Node 24 or newer and nothing else (`node:crypto` only).

Key derivation: PBKDF2-HMAC-SHA256 or Argon2id (salt = SHA-256 of the salt string) over the
UTF-8 password, then HKDF-Expand (no Extract) into an `enc` and a `mac` key, then
EncString type 2 (AES-256-CBC + HMAC-SHA256 over iv and ciphertext).

Regenerate the test fixtures (password `correct horse battery staple`):

```sh
cd core/keylet-import/tests/fixtures
node ../../../../tools/bitwarden-fixtures/gen.mjs bitwarden.json 'correct horse battery staple' pbkdf2 --iterations 5000 > bitwarden_protected_pbkdf2.json
node ../../../../tools/bitwarden-fixtures/gen.mjs bitwarden.json 'correct horse battery staple' argon2 --iterations 2 --memory 16 --parallelism 1 > bitwarden_protected_argon2.json
```

The salt and IVs are random, so regenerated files differ byte for byte but still decrypt.

`bitwarden.json` holds one or more of every Bitwarden item type (login, note, card, identity,
SSH key), folders, an organisation collection and a few deliberately broken entries (a card number
that is not digits, a garbage SSH key, a public key that does not match, an unreadable expiry), so
the protected fixtures above exercise every type. Whenever `bitwarden.json` changes, regenerate
both protected files with the commands above; `tests/protected.rs` compares what they import
with what the plain file imports.

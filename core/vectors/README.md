# vectors

Shared test vectors, stored as plain data files (JSON/CBOR/hex), that the Rust core and every FFI target (Swift, Kotlin) check against: key derivation, envelope encryption, HLC ordering and merge cases, OTP codes, PAKE transcripts, and import fixtures. The same bytes must produce the same results on every platform. They are generated once from the spec in `docs/CRYPTO.md` and then reviewed by hand.

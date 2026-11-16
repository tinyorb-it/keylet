# fuzz

`cargo-fuzz` targets for every parser that handles untrusted input: importers, `otpauth://` URIs, CXF, and sync messages. Targets arrive with the crates they cover from Phase 1 onwards, and a short fuzz run is meant to gate CI. This directory is deliberately outside the Cargo workspace so fuzz dependencies never leak into normal builds.

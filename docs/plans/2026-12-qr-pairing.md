# Goal
Adding a phone is: scan a Keylet-styled QR on the Mac, type the vault password on each device, done.
- The Mac shows a styled, scannable QR (light and dark) with the six words below as the fallback.
- The iPhone scans it with the camera; words still work, and the camera being refused still leaves words.
- After contact, each device has one screen (pictures + password + one button), no separate "They match" tap.
- Old and desktop joiners still pair with words. One attempt per session across QR and words.
- Each QR is good for 120 s, once.
## Decisions
- QR payload is the spec's own (CRYPTO.md §8.2). One TCP listener per secret, because msg1 does not say which code was used; wire format unchanged.
- LAN name for a QR: hex HKDF(secret, info "keylet/v1/pair/lan-qr", 8).
- Core rotates the QR every 60 s and accepts the previous one until it is 120 s old, so a shown code always has >= 60 s left.
- The picture check stays on both sides; the button that submits the password is the confirmation. Mismatch stays a visible button.
- Master password is still typed on both devices; it is never sent.
- Desktop (Windows/Linux) gets no QR this round.
## Steps
- [x] 1. Core: `code.rs` QR LAN name; `pairing.rs` listeners, rotation, `qr()`, joiner accepts `KEYLET1:`; tests; build-core
- [x] 2. Swift models: `PairingSession.qr`, merged confirm+password on both sides; tests
- [x] 3. Swift UI: styled QR, iOS scanner, camera usage text, copy; test that decodes the rendered QR in light and dark
- [x] 4. Docs: CRYPTO §8, THREAT_MODEL §5.3, ADR 0003 §9
- [x] 5. Look at the screens, independent checker, commit, install on Mac and iPhone (left: scan with the real iPhone camera, by the owner)
## Tried and failed

Verify: `cargo test -p keylet-pair -p keylet-ffi && swift test` in apple/KeyletKit, plus Mac and iOS builds

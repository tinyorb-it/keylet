# Goal
Roadmap 1.6a: an Android phone with no vault joins the vault of a Mac by scanning its QR code (or typing six words). Showing a code from Android is 1.6b.
Rules: `docs/adr/0004-android-platform-security.md` §2, §4, §9 (security-reviewed). They win over this file.

- Post-quantum seeds and device keys are stored as the ADR says; an unfinished join is cleaned up at start; cleanup never deletes the keys of a vault that exists.
- Wrong password asks again without re-pairing; cancel, lock and background end the pairing and drop secrets.
- Camera only on tap; without it the six words work. Other QR codes are refused.
- An emulator joins a throwaway vault shown by the Mac code (`LanPairingTests.sponsorARealDevice`), the login is there after a lock and unlock, and the phone can edit.

## Decisions
- Split 1.6: joining and showing are each a full flow; joining brings the key storage both need.
- The flow lives in its own class (`pairing/JoinModel.kt`), owned by `AppModel`, so it survives activity recreation.
- CameraX + ZXing core: no Play services, decodes in memory.
- The emulator reaches the Mac with the debug-only `pairHosts` = 10.0.2.2, as it sits behind NAT.

## Steps
- [x] 1. Storage and repository: durable blobs, seed store, marker, cleanup, `create` fix, key store on every open, join methods, tests.
- [x] 2. `JoinModel` + `AppModel` wiring (background, lock, cancel), tests.
- [ ] 3. Platform: manifest, permissions, NSD + MulticastLock, address filter, `pairHosts`, QR scanner, tests.
- [ ] 4. Compose screens and copy, Compose tests.
- [ ] 5. Emulator joins the Mac harness; lock/unlock/edit after; kill during a join.
- [ ] 6. Independent `checker`, fixes, roadmap, README.

## Tried and failed
(none yet)

Verify: `android/gradlew -p android :app:testDebugUnitTest :keylet-core:testDebugUnitTest :app:lintDebug :app:assembleDebug`

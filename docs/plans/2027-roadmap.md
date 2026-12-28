# Roadmap: what gets built next

The working queue for feature development, started 2026-12-22. `PLAN.md` §3 is the full scope and §10 the original phases; this file sets the **order**. The scheduled development run takes the first item that is unticked and not blocked.

**Aim:** the best password manager for people switching from another one. In order: never lose data, fill everywhere, move in easily, sync without an account, then the extras.

## Rules for every item

1. **One item per run**, in order. If an item is too big for one run, split it here into sub-items first and do the first one.
2. **Check the code before building.** An item may be partly there already.
3. **Items marked 🔒** touch keys, sync, secrets or deletion. They need a short ADR or an ADR update with a security review before code, and an independent `checker` run before the tick.
4. **Tick only when the done-check passed.** Add the date and one line on what was checked and what was not.
5. **If a done-check needs hardware or approval that isn't there**, build and test what is possible, leave the item unticked, and write what is missing under it.
6. **Stop for the owner** on anything that costs money, publishes, merges to `main`, needs an account, or changes a promise in `docs/THREAT_MODEL.md`. Add it to "Waiting for the owner" and take the next item.

## 1. A base that can be trusted

- [x] **1.1 GitHub checks green** on `phase-3`: Rust, Swift, web, tokens and both desktop bundles. · Done: every check on PR #1 passes. · 2026-12-22: all 7 checks passed on `818cb19`. GitHub does not run the Mac UI tests; those run on the Mac (1.2).
- [x] **1.2 Mac UI tests** match the current sidebar and all pass. · Done: `KeyletMacUITests` is green. The owner approves the macOS automation prompt.
- [x] **1.3 🔒 Restore a replaced vault.** The app keeps old vaults in `previous-vaults/` but offers no way back. Add a list with dates, and restore with that vault's master password. · Done: replace, restore and unlock tested on a throwaway vault; a failed restore leaves the current vault untouched. · 2026-12-23: on iPhone, in Devices (ADR 0014). Replace, restore, unlock and switch back pass on throwaway vaults in the Swift tests and on the iPhone Simulator; failed restores leave the current vault as it was. Not tested: a real iPhone, the Mac UI tests (compiled only), power loss during the swap.
- [x] **1.3b iPhone UI tests green.** Found during 1.3, and they fail without it too: accessibility audits of Devices (3), Settings and the largest-text vault list, and the archive test that expects "1 passkey" where the app says "1 with a passkey". · Done: `KeyletiOSUITests` is green on the Simulator. **Done 2026-12-24:** all 43 pass on the iPhone 18 Pro Simulator. One real fault fixed: at the largest text, "Cancel" and "Remove and Wipe…" ran off the screen in Devices; they now stack (new test, which fails on the old layout). The remaining audit reports were false alarms, checked on screenshots or measured, and are filtered by name with the reason. KeyletKit tests pass; the Mac app and its UI tests compile. Not checked: Mac UI tests not run, no real iPhone.
- [x] **1.4 🔒 QR pairing on Windows and Linux**, showing the code. · Done: a join through the QR payload passes in tests on the PC. · 2026-12-24: built and reviewed before and after (ADR 0003 §9). **Done 2026-12-25:** on the Windows 10 PC all 162 desktop library tests pass, including the join through the QR, and clippy is clean; the pairing tests passed three times. The 4 `agent_e2e` tests pass once a debug `keylet-agent` is rebuilt (see 1.4d). Not checked: Linux, a real iPhone scanning the code, and how the QR looks in the running app.
- [x] **1.4b 🔒 Same connection limits in the shared pairing code.** Found during 1.4: `core/keylet-ffi/src/pairing.rs` (Mac and iPhone) still reads a new connection's first message while blocking, with 10 s per read instead of 10 s in total. A slow or hostile device on the network can hold up a real one, and the QR's change and expiry with it. Bring over the rules in ADR 0003 §9 "QR on Windows and Linux". · Done: a test with a slow connection open shows a real join still passing and the QR still expiring on time. **Done 2026-12-25:** security review before the code and an independent check after; its one finding is fixed (a valid message followed by a dropped connection now uses up the attempt). 15 new tests, including the slow connection one; all core tests, 586 KeyletKit tests and all 43 iPhone UI tests pass (on a separate iPhone 18 Pro Simulator: they fail on one the T3 device runner is attached to). The Mac app and its UI tests compile. Not checked: Mac UI tests not run, no pairing between real devices.
- [x] **1.4c 🔒 Desktop pairing catches up with the Mac and iPhone.** Found during 1.4b: `web/desktop/src-tauri/src/pair.rs` lacks three later fixes. A valid first message followed at once by a dropped connection can fail to use up the one attempt (seen on macOS, where setting a timeout then fails; not checked on Windows or Linux); a port is retried after any error, not only "already in use"; and a network probe can still be answered just after Cancel. Copy the versions in `core/keylet-ffi/src/pairing.rs` with their tests. · Done: those tests pass on the PC. · 2026-12-25: done. The pairing tests pass on the PC (24, three times) and the Mac (29); independent check passed. Known gaps: the frame-then-reset test is left out on Windows, which may drop those bytes; no test fails without the "in use only" or exact-Cancel fix, those were checked by reading. Two small things left as they are: after Cancel the advert and listeners can stay up until the sponsor thread's next turn (nothing is answered or accepted), and a device flooding the port can push out a real device's half-sent first message (it only blocks pairing, it gains no extra guess).
- [x] **1.4d Desktop Rust tests run by themselves.** Found during 1.4: no GitHub workflow runs the desktop app's Rust tests or clippy, and 3 `agent_e2e` tests fail after a normal build because `tauri-build` copies the release `keylet-agent` over the debug one they need. Make the test always use its own debug helper, then add both checks to CI. · Done: a fresh checkout passes `cargo test` on the PC with no extra step, and CI runs it. · 2026-12-25: a fresh checkout passes `cargo test --locked` on the PC with no extra step, and CI runs it (Windows green). One sync test timed out there in 4 of 6 runs because post-quantum signing was built without optimisation; fixed in `Cargo.toml`, tested on the Mac, not yet on the PC. **Done 2026-12-25:** CI is green on Windows and Linux (run 51726181379). On Linux the tests run one at a time because they share one login keyring, and the test that pairs onto an upgraded vault is skipped there for the same reason.
- [x] **1.4e 🔒 A wiped Linux PC keeps keys in the login keyring.** Found by the first Linux CI run (1.4d): the desktop eraser deletes the device keys and the quick-unlock secret as files only, but on Linux they are login-keyring items. An unfinished wipe is also never retried after a restart. ADR 0013 "A wipe and the Linux login keyring". · Done: the wipe tests pass in Linux CI with a real keyring, and an unfinished wipe finishes at the next start. · **Done 2026-12-25:** security review before the code, independent check after. In Linux CI the wipe empties a real GNOME keyring and leaves another vault's items; the restart tests pass on both systems. Not checked: KWallet, and a wipe in the running app.
- [x] **1.5 iPhone finds a Windows PC.** Both ends use the same discovery on the home network. · Done: each finds the other without typing an address. · 2026-12-25: the desktop app now advertises and looks for the same Bonjour service the iPhone and Mac already use (ADR 0003 §9). All 180 desktop tests pass on the Mac, including finding an advert over loopback; independent check done, its findings fixed. **Done 2026-12-27:** tested on the home network with throwaway vaults, with no address typed. The Windows 10 PC and an iPhone Simulator (iOS 27.2) each found the other over Bonjour in about a second and joined the other's vault; so did the PC and a Mac. The harnesses are kept: `two_machines_offer` and `two_machines_join` on the desktop, `sponsorARealDevice`, `joinARunningApp` and `browseForARealDevice` in KeyletKit. Also fixed: an `agent_e2e` test on Windows that sometimes failed because its fake browser was still reporting a refusal (test only). The PC's firewall was on and had an inbound allow rule for the test program, which appeared during the run; pairing with that rule missing or refused was not tested, so Windows may ask once to allow Keylet. Not checked: a real iPhone, which also asks for local network access, the running apps' own screens, and Linux.
- [x] **1.6a 🔒 Join a vault on Android**, by scanning the code or typing the six words. (1.6 was split in two on 2026-12-26.) · Done: an Android emulator joins a Mac's vault. · **Done 2026-12-26:** security review before the code (ADR 0004 §9), independent check after, its five findings fixed. An emulator joined a throwaway Mac vault by six words and by scanning a real QR through its camera; the four pictures matched. Lock, unlock, adding a login and restarting work after a join. Closing the app at the pictures, or while it was saving, leaves no half-made vault, and the next join works. A wrong password can be tried again; a QR that isn't Keylet's is refused with a clear message. 219 unit tests and 40 emulator tests pass. Not checked: a real Android phone, and finding the Mac on Wi-Fi without being given its address (an emulator can't).
- [x] **1.6b 🔒 Show a code on Android** (Add a device), so another device can join from the phone. · Done: a Mac joins a vault on an Android emulator through the code it shows. · **Done 2026-12-28:** security review before the code (ADR 0004 §9), independent checks after, their findings fixed. On a Mac, a test harness built on KeyletKit (the Mac's own code, not the Mac app) typed the six words an emulator showed; the four pictures matched and it joined a throwaway vault. A wrong master password can be tried again without starting over. The phone also lists its devices and can remove one. 286 unit tests and 47 emulator tests pass. Not checked: a real Android phone, finding each other over real Wi-Fi (the emulator's network was forwarded by hand), a camera scanning the phone's QR code, the Mac app's own screens, and the network permission question on Android 17 (the emulator runs 15).
- [ ] **1.6c 🔒 Mac and iPhone catch up with Android's rules for adding and removing a device.** Found during 1.6b by reading the code, not yet reproduced. In `AddDeviceModel.swift`: a cancel while the password is being checked still adds the device, without saying so; a device whose vault never fully arrived isn't marked in Devices; there is no overall limit on sending or on how long the pictures wait. In `AppModel.swift`: if a removal fails while saving, the core has already changed its list in memory, so Devices can show the device as removed until the next lock. Bring over ADR 0004 §9 with its tests. · Done: a cancelled or broken-off join, and a removal that couldn't be saved, each say so in Devices, in tests and on the iPhone Simulator.

## 2. Sync with no server

- [ ] **2.1 🔒 Home-network sync** between paired devices (PLAN 3.3). Today pairing copies the vault once. · Done: an edit reaches the other device on the same Wi-Fi in under 1 s with no server; a device that isn't paired gets nothing. · Also settle here (found in 1.6b): the device showing the code says "Vault sent" once the bytes are written, not once the other device has saved them. A receipt changes the pairing protocol in every app.
- [ ] **2.2 🔒 Sync over the internet with iroh** (PLAN 3.3). · Done: two devices on different networks sync; relays see only ciphertext.
- [ ] **2.3 🔒 Encrypted backup** sealed to the Recovery Key, off by default. · Done: a vault is rebuilt from backup plus Recovery Kit on a clean device.

## 3. Easy to move in, safe to stay

- [ ] **3.1 Vault Health:** weak, reused and old passwords, worked out on the device. · Done: results are correct on a fixture vault, on Mac, iPhone and Windows; 10 000 items stay inside the §8 budgets.
- [ ] **3.2 🔒 Breach check**, opt-in, sending only a 5-character hash prefix. · Done: a test proves nothing else leaves the device, and that nothing is sent while it is off.
- [ ] **3.3 Import from 1Password (1PUX) and LastPass.** · Done: fixtures import with no lost fields; anything skipped is listed for the user.
- [ ] **3.4 Import from KeePass (KDBX), Dashlane, Proton Pass and NordPass**, and export to KDBX. · Done: as 3.3, plus fuzzing with no crashes.
- [ ] **3.5 Import codes** from Google Authenticator, Aegis and 2FAS, and support Steam codes. · Done: imported codes match known vectors.

## 4. Fill everywhere

- [ ] **4.1 🔒 Cards and identities** in the browser extension. · Done: fills common checkout forms; never fills a card without a click or into another site's frame.
- [ ] **4.2 🔒 Look-alike site warning** before filling. · Done: known look-alike domains are caught and the 50-site list shows no false alarms.
- [ ] **4.3 Username generator:** random words, plus-address, catch-all. · Done: available wherever the password generator is.
- [ ] **4.4 🔒 Android passwords and passkeys** through Credential Manager and AutofillService. · Done: sign-in works in Chrome and one native app on an emulator.
- [ ] **4.5 50-site fill test** (PLAN 5.2). · Done: results are recorded and failures fixed or listed.

## 5. Power features

- [ ] **5.1 🔒 SSH agent** on Mac, Linux and Windows, asking before each use. · Done: `git` over SSH signs with a vault key, and a refused prompt fails cleanly.
- [ ] **5.2 🔒 Attachments**, encrypted and synced between devices. · Done: size limits hold and a removed file leaves no readable copy.
- [ ] **5.3 🔒 Several vaults** on one device. · Done: locking or wiping one never touches another.
- [ ] **5.4 `keylet` command line:** `get` and `run`, through the running app. · Done: secrets never appear in the process list or logs.

## 6. Together

- [ ] **6.1 🔒 Recovery Circle:** split the Recovery Key between trusted people. · Done: any k of n shares restore it, and k−1 reveal nothing.
- [ ] **6.2 🔒 Sharing and People:** shared vaults. · Done: a removed member can't read later changes.
- [ ] **6.3 🔒 Keylet Send**, one-time links. Built and tested locally; hosting it is the owner's call. · Done: the key stays in the link fragment and never reaches the server.

## 7. For everyone

- [ ] **7.1 Text ready for translation** on every platform, with right-to-left layout. · Done: Arabic has no clipped or mirrored-wrong screens. A person reviews translations before release.
- [ ] **7.2 Accessibility pass** on Mac, Windows and Android. · Done: no open serious findings.
- [ ] **7.3 Speed pass** against every budget in PLAN §8. · Done: measured numbers are recorded and pass.
- [ ] **7.4 Extras:** Spotlight, widgets, travel mode, Raycast. Split before starting.

## Waiting for the owner

- [ ] **Paid Apple Developer account.** Probably needed for password and passkey AutoFill on Mac and iPhone, moving passkeys from Apple Passwords, TestFlight and a notarised Mac build. **AutoFill is the biggest gap against every rival**, so it goes to the top of the queue once this is settled.
- [ ] **Keylet Sync server:** on this Mac, or hosted? Nothing is started until this is answered.
- [x] **Merge PR #1** to `main`. · 2026-12-22: merged as `d88b256`. New work on `phase-3` needs a new PR; GitHub checks run only on PRs and on `main`.
- [ ] **Name and trademark** (ADR 0001).
- [ ] **ADR 0013 phase 3**, not approved.
- [ ] **By hand:** QR scan with the real iPhone camera, Windows Hello, a Windows 11 PC for passkeys, pairing with a second PC.
- [ ] **"Wiped" when something was left behind.** A wiped device signs its "wiped" report before deleting, and sends it even if a step failed (for example a locked Linux keyring). Should the admin see "wiped, but not everything could be deleted"? That changes the sync protocol (ADR 0008). Until then the device keeps trying at each start (desktop only).
- [ ] **External security audit** before 1.0, then store listings and launch (PLAN phase 9).

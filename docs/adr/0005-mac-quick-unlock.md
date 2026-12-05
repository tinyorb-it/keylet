# ADR 0005 — Mac quick unlock (Touch ID, PIN, unlock with the Mac)

**Status:** Accepted (2026-11-26). **Scope:** the macOS app. It is ADR 0004 §1 for the Mac (CRYPTO §5.2). Opus decision.

## 1. What is wrapped
The core's 32-byte unlock secret (LUK: `KeyletVault.unlockSecret()` / `unlockWithSecret`), never the password, VK or MKey. The reasons are the same as ADR 0004 §1: LUK survives VK rotation, can't make AWK, and a password change (here or by sync) makes it stale (`WrongPassword`), which deletes every wrap.

## 2. Key: a Secure Enclave P-256 key per method, no keychain
There is no team ID yet, so the data-protection keychain is unavailable. CryptoKit `SecureEnclave.P256.KeyAgreement.PrivateKey` needs no keychain or entitlement: its `dataRepresentation` is an opaque blob only this Mac's Secure Enclave can use (checked on an ad-hoc build, 2026-11-26).
- Access control, all `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`:
  - **touchID**: `[.privateKeyUsage, .biometryCurrentSet]`. Every use needs Touch ID, with no Mac-password fallback. A new or removed fingerprint invalidates the key.
  - **pin**, **macLogin**: `[.privateKeyUsage]`. No prompt. The key only binds the wrap to this Mac.
- **Wrap:** take an ephemeral software P-256 key E and compute `ss = ECDH(E, SE.pub)`.
  - `ikm = ss` (pin: `ss ‖ PBKDF2-SHA256(pin, salt16, 600 000, 32)`)
  - `k = HKDF-SHA256(ikm, salt: "", info: "keylet/v1/mac-quick/" ‖ method ‖ "/" ‖ vault_id, 32)`
  - `AES-256-GCM(k, nonce12, LUK, aad: "keylet/v1/mac-quick" ‖ method ‖ vault_id)`
- **Blob** `<vault dir>/.keylet-quick-<method>-<vault_id>.bin`, 0600, written atomically:
  `0x01 ‖ u16be len ‖ se_key_data ‖ E.pub (x9.63, 65 B) ‖ salt (16 B, pin only) ‖ nonce (12 B) ‖ ct (32 B) ‖ tag (16 B)`.
- Labels and file names use the `keylet/` prefix (§6).

## 3. Rules
- **Turning a method on** needs the master password (`verifyPassword`) while unlocked. A PIN is 4–8 digits and is typed twice.
- **The master password is still asked:**
  - at least every 14 days (the time of the last password unlock, in UserDefaults)
  - for Change Password, Recovery Kit, Export, device removal and turning methods on. A quick unlock does not open the recent-auth window.
- **PIN tries:** 5 wrong PINs (the GCM tag fails) delete the PIN wrap. The count is kept in `.keylet-quick-pin-<id>.tries`. Deleting that file gives more tries, but the attacker would already need code running as this user on this Mac, and that attacker can keylog the master password anyway.
- **The wraps are deleted, and the password asked once, when:**
  - the core returns `WrongPassword` or `PasswordRequired`
  - the blob is corrupt
  - the SE key is invalid (for example, fingerprints changed)
  Touch ID cancel or lockout falls back to the password field and deletes nothing.
- **macLogin** ("Unlock when I unlock my Mac", off by default, with a plain-words warning): when the app starts, and on `com.apple.screenIsUnlocked`, the vault unlocks with no prompt. The vault is then exactly as safe as the macOS account. The Mac still locks the vault on sleep and screen lock (SystemLockObserver). The 14-day rule still applies.
- **Open at login:** `SMAppService.mainApp`. It is off by default and offered next to macLogin.

## 4. Threats
- **A stolen disk, Time Machine backup or copied container:** the blobs are useless without this Mac's Secure Enclave.
- **Someone at an unlocked Mac:**
  - touchID needs the owner's finger.
  - pin allows 5 guesses.
  - macLogin gives no protection beyond the Mac session. That is why it is opt-in.
- **Code running as the user:** it can call the SE key (pin and macLogin) and then brute-force the PIN offline. That is out of scope, as for the master password, which such code can keylog.

## 5. Not done
Apple Watch unlock, and the keychain-backed `DeviceKeyStore`. Both wait on the team ID.

## 6. The rename to Keylet
The product is now **Keylet** (keylet.app). It was first renamed user-facing only (2026-11-26).
On 2026-12-05 the internal name "Tuck" was removed everywhere: bundle and app ids (`app.keylet.*`),
crate, module, package and type names, UserDefaults keys, env vars, crypto labels (`keylet/v1/…`),
the `.keylet` archive (magic `KEYLETX1`), the pairing QR prefix `KEYLET1:` and the mDNS service.
Vaults, archives and quick-unlock blobs made before that date do not open; start a fresh vault.

## 7. Amendment 2026-12-05: "Stay unlocked" (round 8, #9)
**Why:** the owner was asked for Touch ID far too often: every sleep, screen lock and idle lock, and, because the
Pocket's view stays alive while its panel is hidden, a prompt could also appear with nobody looking at the Mac.

**One unlock, three doors.** One unlock (Touch ID, PIN, Mac login or the master password) opens the vault for the
Pocket, the vault window and the browser extension. Nothing re-prompts because a window or the Pocket opened while
the vault is unlocked: the unlock prompts exist only on the locked screens. Touch ID is raised by a locked screen
only when it is on screen (the vault window when it shows; the Pocket when its panel is visible), once per lock.

**The policy**, Settings › Stay unlocked (`KeyletSettings.stayUnlocked`, `StayUnlocked`):

| Choice | Locks when |
|---|---|
| **While I'm using this Mac** (default) | the Mac sleeps, the screen locks, or Keylet has been idle for the Auto-lock time (1/5/15/60 min, default 15). Same as before. |
| **1 hour**, **4 hours**, **8 hours** (opt-in) | that long after the unlock, whatever the activity. Sleep and screen lock do **not** lock. The Auto-lock time is not used. |

For every choice, quitting Keylet, logging out, restarting or the lock button/menu locks at once, and the idle/time
check also runs the moment the Mac wakes (timers do not run during sleep), so a limit that passed while asleep locks
before anything is shown.

**Properties kept (§3, §4):**
- Keys exist only in memory while unlocked; a lock drops them (`AppModel.lock()` is the only path, nothing new keeps
  a key past it). Nothing about the policy is written next to the vault except the choice itself, in UserDefaults.
- The default keeps "lock on system lock". Only the longer choices relax it, and only after the owner picks one; the
  picker says in plain words that anyone who can use the unlocked Mac can open Keylet until the time is up.
- A quick unlock is still not proof of the master password: the 14-day rule and the master-password checks for
  Change Password, Recovery Kit, Export, device removal and turning methods on are unchanged.
- The browser extension still follows the vault's lock state (ADR 0006); it never opens a locked vault.

**Threat model change:** with a longer choice, someone at the unlocked, screen-locked Mac gains nothing from Keylet
that they could not get without it for the macOS session itself (the vault process is running as the user and its
keys are in its memory), but they no longer need the owner's finger or password for up to 8 hours. A stolen, powered-
off or logged-out Mac is unchanged. That trade is why the default stays "While I'm using this Mac".

**Not changed:** Windows (ADR 0007) gets the same policy in its own round; iOS keeps its background-lock rule.

## 8. Amendment 2026-12-05: "Require master password after restart" (round 8, #34)

**Change:** an opt-in switch in Settings › Security, default off. When on, Touch ID, the PIN and "Unlock with my Mac"
are not offered after the Mac restarts until the master password has been typed once in the new boot session. The
unlock screen says why ("Your Mac restarted…").

**How a restart is told:** the kernel's boot time (`sysctl kern.boottime`, `BootClock`) is stored next to
`lastPasswordUnlock` every time the master password is typed correctly (unlock, recovery, create, change, or the check
that turns a quick-unlock method on). Quick unlock is allowed only while the stored boot time is within 60 s of the
current one (the kernel value can move a second or two when the clock is corrected; a real restart moves it by at least
the time the Mac was off). With the switch on it **fails closed**: no stored boot time (an upgrade from before this
setting), or no current boot time, counts as a restart, so the master password is asked once.

**Properties kept:** nothing is added to the vault or the Secure Enclave blobs; the wrapped secrets stay as in §1–§3,
the policy only decides whether the unlock screen offers them (`AppModel.quickUnlockAllowed`, which also gates
"Unlock with my Mac" at login and wake). The 14-day rule is unchanged and independent. Logging out without a restart
does not count; only a restart (or shutdown) does.

**Threat model change:** none for an attacker with the unlocked Mac. For a Mac that was powered off or restarted
(stolen then switched on, or restarted by someone with the owner's login password), the person still needs the master
password, not just the owner's finger or the login, for the first unlock. It does not stop someone who can already run
code as the user in a live session.

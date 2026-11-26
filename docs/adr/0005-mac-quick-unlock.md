# ADR 0005 — Mac quick unlock (Touch ID, PIN, unlock with the Mac)

**Status:** Accepted (2026-11-26). **Scope:** the macOS app. It is ADR 0004 §1 for the Mac (CRYPTO §5.2). Opus decision.

## 1. What is wrapped
The core's 32-byte unlock secret (LUK: `TuckVault.unlockSecret()` / `unlockWithSecret`), never the password, VK or MKey. The reasons are the same as ADR 0004 §1: LUK survives VK rotation, can't make AWK, and a password change (here or by sync) makes it stale (`WrongPassword`), which deletes every wrap.

## 2. Key: a Secure Enclave P-256 key per method, no keychain
There is no team ID yet, so the data-protection keychain is unavailable. CryptoKit `SecureEnclave.P256.KeyAgreement.PrivateKey` needs no keychain or entitlement: its `dataRepresentation` is an opaque blob only this Mac's Secure Enclave can use (checked on an ad-hoc build, 2026-11-26).
- Access control, all `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`:
  - **touchID**: `[.privateKeyUsage, .biometryCurrentSet]`. Every use needs Touch ID, with no Mac-password fallback. A new or removed fingerprint invalidates the key.
  - **pin**, **macLogin**: `[.privateKeyUsage]`. No prompt. The key only binds the wrap to this Mac.
- **Wrap:** take an ephemeral software P-256 key E and compute `ss = ECDH(E, SE.pub)`.
  - `ikm = ss` (pin: `ss ‖ PBKDF2-SHA256(pin, salt16, 600 000, 32)`)
  - `k = HKDF-SHA256(ikm, salt: "", info: "tuck/v1/mac-quick/" ‖ method ‖ "/" ‖ vault_id, 32)`
  - `AES-256-GCM(k, nonce12, LUK, aad: "tuck/v1/mac-quick" ‖ method ‖ vault_id)`
- **Blob** `<vault dir>/.tuck-quick-<method>-<vault_id>.bin`, 0600, written atomically:
  `0x01 ‖ u16be len ‖ se_key_data ‖ E.pub (x9.63, 65 B) ‖ salt (16 B, pin only) ‖ nonce (12 B) ‖ ct (32 B) ‖ tag (16 B)`.
- The internal `tuck/` labels and file names stay. The rename to Keylet is user-facing only (§6).

## 3. Rules
- **Turning a method on** needs the master password (`verifyPassword`) while unlocked. A PIN is 4–8 digits and is typed twice.
- **The master password is still asked:**
  - at least every 14 days (the time of the last password unlock, in UserDefaults)
  - for Change Password, Recovery Kit, Export, device removal and turning methods on. A quick unlock does not open the recent-auth window.
- **PIN tries:** 5 wrong PINs (the GCM tag fails) delete the PIN wrap. The count is kept in `.tuck-quick-pin-<id>.tries`. Deleting that file gives more tries, but the attacker would already need code running as this user on this Mac, and that attacker can keylog the master password anyway.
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
The product is now **Keylet** (keylet.app). The rename is user-facing: display and product names, UI copy and docs.
These stay as they are until the Apple team ID exists:
- the bundle ids (`app.tuck.*`). The sandbox container holds the owner's real vault, and a new id would orphan it.
- crate, module and type names, UserDefaults keys and crypto labels
- the `.tuck` archive format

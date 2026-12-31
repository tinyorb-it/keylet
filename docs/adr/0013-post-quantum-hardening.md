# ADR 0013 — Post-quantum hardening

Status: **Accepted with changes, per phase (independent review 2026-12-07, see the last section).** Phase 1: **built 2026-12-07** with fixes B1–B2 (see "Phase 1 build notes" at the end). Phase 2: **built 2026-12-07** with fix B3 (see "Phase 2 build notes" at the end). Phase 3: **not approved to build** (independent re-check of §4.4, 2026-12-07, see "Re-check of §4.4" at the end): the spike's S5–S7 admin-chain rules were circular and let admin forgeries continue past the first rotation; blocking fixes C1–C10 are written into §4.4, and the build waits for the registry model test P3-13 in the spike, a focused re-check of C4–C5, and the owner's answer to O5. *(2026-12-07: O5 answered. The P3-13 model is built, see "Registry model results (P3-13)" at the end: it forced fixes M1–M17 into §4.4, two counterexample classes are still open, and Phase 3 still needs the focused C4–C5 re-check, now covering M1–M17, and the owner's answers to O6–O8.)* *(2026-12-08: O6–O8 answered; P3-13 passes 400 000 cases on four seeds after X1 was fixed (M18, M19) and compaction and the C9 wipe path were modelled (M20). Phase 3 still needs only the focused re-check of C4–C5 and M1–M20, and the owner's call on the new residual risk R13.)* **2026-12-08, final re-check: Phase 3 is still not approved to build.** A quantum forger alone could undo the first rotation (X2–X4); blocking fixes M22, M23 and "C8 as written" are in §4.4 and the model, but they open a downgrade (X5) that is not fixed yet. The build waits for an X5 rule, ≥ 100 000 cases on three seeds with the stronger forger, a short re-check of M22–M23, and the owner's answer to O9; the owner's R13 rule was tested and not adopted (see "Final re-check, 2026-12-08" at the end). **2026-12-09: two options for Phase 3.** (a) The gradual migration above, still blocked on X5. (b) A **clean cutover**: one master-password step starts a new post-quantum-only chain; see "Phase 3 alternative: clean cutover" at the end, with its model passing 100,000 cases on each of three seeds. The design recommends (b). **2026-12-09, independent review of the cutover: the clean cutover is approved to build, with blocking fixes V1–V10 written into its design text and model (see "Review of the clean cutover, 2026-12-09" at the end); the gradual Phase 3 (§4.4 with C1–C10, M1–M23) is superseded and will not be built.** Timings on a real phone are still owed (P3-10). **2026-12-10: new-chain VK rotation on removal** (owner answer after 3d) is designed, modelled and built (see "New-chain VK rotation on removal" and its build notes at the end); it **needs a short independent check, folded into the 3f review**, before 3e ships. Phase 4: **built 2026-12-13** with fix B8, after its spike passed (see "Phase 4 spike results" and "Phase 4 build notes" at the end); it needs its own security review before release. **2026-12-13, Phase 4 security review: approved for release** with fixes S1–S2 (see "Phase 4 security review" at the end); owner questions on S4 and S5, neither blocking. Phase 5: **built 2026-12-13** (see "Phase 5 build notes" at the end); it needs its own security review before release. The owner answered its questions the same day; answers 2 and 3 (the update note, the per-pairing v2 pin) are **built 2026-12-13** as Phase 5b (see "Phase 5b build notes" at the end) and go into the same review. **2026-12-13, Phase 5 security review (5 and 5b): approved for release** with fix S1 (see "Phase 5 security review" at the end); owner questions S8 (release order) and S9, neither blocking. Builds on CRYPTO §3–§10 and §14 Q1 (why X-Wing), ADR 0003 (§5 admin key, §9 pairing, §11 Welcome, §12 rotation, §14 mailbox), ADR 0006/0007 (extension channel), ADR 0008 (device ops, control messages) and ADR 0009 (Agent Bridge).

## 1. Goal and the two kinds of quantum threat
The owner wants Keylet to be as safe as it can be against future quantum computers, and above all against **"record now, decrypt later"**: someone stores Keylet traffic or server data today and opens it once a large quantum computer exists. Vault data must stay secret for decades.

Two different threats, and they need different fixes:
- **Record now, decrypt later (HNDL).** Applies to anything *encrypted* with a key exchange that a quantum computer can break (X25519, P-256, RSA, the CPace group). The damage is already done the moment the traffic is recorded, so these fixes are urgent.
- **Forgery at attack time.** Applies to *signatures* (Ed25519, ECDSA). A recorded signature gains the attacker nothing; they need a quantum computer *at the moment they forge*. These fixes only have to be in place, and old keys retired, before such a machine exists. But Keylet vaults live for decades and the admin key can't be rotated today (ADR 0003 §5), so the migration has to start years before.

Symmetric parts are already fine: every vault, op, item, mailbox and local wrap uses 256-bit keys (XChaCha20-Poly1305, AES-256-GCM, HMAC/HKDF-SHA-256). Grover's algorithm halves their strength at best, to 128 bits, which is out of reach. Argon2id password wraps stay as strong as the password.

## 2. Background (owner inputs, checked where possible)
- **Shor costs keep falling.** Gidney (May 2025): RSA-2048 with under a million noisy qubits in under a week. Iceberg Quantum's "Pinnacle" preprint (arXiv 2602.11457, Feb 2026): under 100 000 physical qubits for RSA-2048 under optimistic hardware assumptions; later revisions moved the figure (about 72 000–99 000 qubits over days). Google Quantum AI (arXiv 2603.28846, Mar 2026): 256-bit elliptic-curve discrete logs with about 1 200–1 450 logical qubits, which Google puts at under 500 000 physical qubits running for minutes. Google set 2029 for its own migration. *Checked: these papers exist and say this; the hardware they assume does not exist yet.*
- **BSI on Classic McEliece (Oct 2026).** BSI now advises against Classic McEliece in new systems after a new distinguisher (key recovery around 2^94); it prefers ML-KEM and FrodoKEM, and will add HQC once standardised. ISO/IEC 18033-2 Amd 2:2026 (June 2026) standardises ML-KEM, FrodoKEM and Classic McEliece. *Checked.*
- **A Nov 2026 quantum algorithm against Module-LWE/Module-SIS** (impractical at real sizes). *Not verified here:* I found no paper for it. Treated as what it is: a reason for less long-term confidence in structured lattices (ML-KEM, ML-DSA), not a break.
- **FrodoKEM** (plain LWE, no ring or module structure) is recommended by BSI and ANSSI and is in ISO 18033-2. Not a NIST standard.
- **Hybrids and crypto-agility** are the consensus advice (BSI, ANSSI, NCSC, IETF). Keylet already follows it for sealing (X-Wing).
- **CPace is "quantum-annoying"** (Eaton and Stebila, PQCrypto 2021): even with a quantum computer, breaking a recorded CPace transcript needs **one discrete log per password guess**, because the group generator is derived from the password. This changes gap 1 (§4.1).

## 3. What the code actually uses (checked 2026-12-07)
| Use | Algorithm | Where | Quantum status |
|---|---|---|---|
| Sealing (VK deliveries 0x10, password change 0x11, backup 0x12, recovery 0x13, admin to RK 0x15) | HPKE base mode, X-Wing (X25519 + ML-KEM-768) | `keylet-crypto::sealed`, `hpke =0.15.1`, `x-wing 0.1.1`, `ml-kem 0.3.4` | Hybrid PQ already |
| Pairing key exchange | CPace on ristretto255 | `keylet-pair::cpace` | Classical, quantum-annoying |
| Pairing Welcome (VK, ASK, `pw_verify`, RPK, export hash) | XChaCha20 under the CPace key only | `keylet-vault::welcome`, `keylet-pair` frame 1 | **Only as strong as CPace** |
| Op, export, Hello, membership, LockAll, `wiped` signatures | Ed25519 (`ed25519-dalek 3.0.0`) | `keylet-sync::op` etc. | Forgeable at attack time |
| Admin signatures (`device_add/remove/lost`, `password_change`, `history_purge`, `device_wipe`) | Ed25519 under `ASK` | `keylet-crypto::admin` | Forgeable at attack time; ASK is irrevocable |
| Extension ↔ app channel | X25519 static + ephemeral (3 DH), AES-256-GCM | `keylet-ext`, `web/extension/src/crypto.ts` (WebCrypto, service worker) | Classical |
| Agent Bridge (`ag.sock`) | **No crypto.** u32 length + plaintext JSON over the owner-only socket; never carries a secret | `keylet-agent::link` | Nothing to fix (§4.3) |
| Mailbox HTTPS, Windows/Linux | rustls `=0.23.46` with the **ring** provider: X25519, P-256, P-384 only | `web/desktop/src-tauri/Cargo.toml` | Classical |
| Mailbox HTTPS, Apple / Android | URLSession / platform TLS | apps | Apple OS 26 offers X25519MLKEM768 by default; Android to be checked |
| Keylet Sync server | `axum`, plain HTTP behind the operator's proxy (Caddy in SELF_HOSTING.md) | `server/` | Depends on the proxy |
| iroh peer transport | **Not built yet** (no iroh in any `Cargo.lock`) | — | Design it right from the start (§4.5) |
| Passkeys | P-256 ECDSA, Ed25519 | `keylet-passkey` | What sites accept (§4.8) |
| Quick unlock | Secure Enclave P-256 ECIES, Windows Hello RSA, Android Keystore AES | apps | Local, §4.8 |

## 4. The gaps, one by one

### 4.1 Pairing — confirmed, but weaker than feared; still first
**Threat.** The Welcome carries the most valuable secrets Keylet has: `VK`, the admin key `ASK` (which can never be revoked, ADR 0003 §5), the `pw_verify` tag (an offline test of the master password) and RPK. Today it is protected only by the CPace channel key. A recorded pairing (BLE, the LAN fallback) that is later broken gives an attacker the vault, the admin power forever and a password-cracking target.

**Correction to the lead's premise.** "Solve the discrete logs, then brute-force the code offline" is not how CPace falls. Because the generator is a hash of the code, every guessed code needs **its own** quantum discrete log (quantum-annoying, §2). So:
- QR path (128-bit secret): about 2^127 quantum discrete logs. Never.
- 6-word code: it always runs over the home network (the only pairing transport built, `keylet-ffi::pairing`; BLE takes the QR secret only), and the discovery probe leaks the first word, leaving about 2^51.7. *(Review: the earlier "6-word code over BLE: up to 2^62" describes a path that doesn't exist.)*
- At an optimistic one discrete log per second per machine, 2^51.7 is about 10^8 machine-years **for an attacker who runs one classical-style discrete log per guess**. The generator includes the per-session `sid` (checked in `keylet-pair::cpace::calculate_generator`), so nothing is shared between recorded sessions.
- *(Review.)* A fully quantum attacker can run Grover's search over the five unknown words with Shor's discrete log inside each step: about 2^26 *sequential* runs of a coherent discrete-log circuit. Far beyond any projection, but much less than 10^8 machine-years, and not covered by the Eaton–Stebila proof (classical queries).

That is a cost estimate, not a guarantee for decades: the proof is in the generic group model with classical queries, discrete-log costs keep falling, and an implementation slip could remove the per-guess cost. Fixing it is cheap and closes the only path by which VK and ASK cross devices without a post-quantum KEM. So it stays priority 1, framed as defence in depth.

**Record now, decrypt later:** yes.

**Fix: seal the Welcome to the joiner's X-Wing key.** The joiner's `DKPK` (1216 bytes) is already in its Hello. The sponsor sends Welcome frame 1 as
```
frame1 = Sealed(kind 0x16, suite 0x01, to DKPK_joiner, plaintext = Welcome CBOR (ADR 0003 §11),
                ctx_aad = "keylet/v2/welcome" ‖ sponsor device_id ‖ joiner device_id ‖ T_final)
```
inside the CPace channel as today, so the two layers stack: a recorder needs to break CPace **and** X-Wing. `T_final` binds it to this one session, so a Welcome can't be replayed into another pairing. *(Review fix B1: the draft put `vault_id` in `ctx_aad`, but the joiner doesn't know the vault id until it has opened the Welcome, so it could never rebuild the AAD. Both device ids come from the Hellos. After opening, the joiner checks the Welcome's `vault_id` against the export as today.)*

**How the joiner's key is authenticated.** The Hello travels inside the CPace channel, so changing it needs the code (one online guess, then the code burns). A passive recorder can't change anything. A real-time attacker, even with a quantum computer, gets one online guess and must answer within the protocol timeout, which no discrete-log budget fits. So against anyone who doesn't know the code, `DKPK_joiner` is as authentic as the pairing itself. The Hello's Ed25519 signature adds nothing here and isn't relied on.

**The SAS, fixed (review fix B2).** The emoji are meant to stop someone who *saw the code* (ADR 0003 §9). Today they don't: the displayer sends its Hello after it has seen the scanner's, so a man in the middle who knows the code can try about 2^24 Hellos of its own (new keys, or a different platform string) until both sessions show the same four emoji. That takes seconds. Pairing v2 makes the SAS a commit-then-reveal exchange:
- Every Hello gains key 8 = `rand(32)`, a fresh nonce.
- Channel frames become: displayer → scanner `commit = SHA-256("keylet/v2/pair/hello-commit" ‖ helloB)`; scanner → displayer `helloA`; displayer → scanner `helloB`. The scanner aborts unless `helloB` matches `commit`. The Welcome follows as before (frame numbers shift by one).
- So the side that speaks last committed before it saw the other's Hello, and the side that speaks first can't predict the reply. A code-holding attacker then matches the emoji with probability 2^-24 per attempt, and each attempt burns a code.
- `T_final` and the SAS derivation are unchanged, with labels moved to `keylet/v2/pair/…`.

**BLE and QR.** BLE is only a transport; nothing changes. `svc_uuid` is derived from the 128-bit QR secret only (checked in `keylet-pair::code`), so it isn't a guessing oracle. The LAN fallback uses the same handshake. QR flag bit 2 = "displayer speaks pairing v2", so the scanner knows before connecting.

**Also sealed:** the joiner's record frame (name, platform, model and KDF parameters, now plaintext inside the channel) is sealed to the sponsor's `DKPK`, kind 0x17, `ctx_aad = "keylet/v2/joiner-record" ‖ joiner device_id ‖ sponsor device_id ‖ T_final`. Low value, nearly free. The sponsor still accepts it only if its device id and public keys (now four, with `DPK_pq`) equal the joiner's Hello.

**Wire changes.** The Hello gets key 6 = pairing protocol version (2). Welcome frame 1 becomes a Sealed box (about 1.1 KB more; a Welcome with RPK goes from about 1.5 KB to about 2.7 KB, still small for BLE). New sealed kinds 0x16 and 0x17. Export and bulk transfer are unchanged (under OLK, from VK).

**Devices that haven't upgraded.** Pairing needs both devices in hand, and the new device has a fresh install. A v2 device **refuses** a v1 peer in either role and says "Update Keylet on the other device" (Q1). No unsealed Welcome is ever sent or accepted by v2.

**Crates.** None new: `hpke =0.15.1` already does it.

### 4.2 Extension ↔ app channel — confirmed classical; the threat barely applies
**Threat.** The channel carries passwords and is X25519 only. **But it never leaves the machine:** Chrome native messaging (stdio) to `keylet-nm`, then a 0600 Unix socket or a per-user named pipe. To record it, an attacker must run as the user (or root) at that moment, and that attacker can already read `ext-key.bin` and the browser profile (THREAT_MODEL §6, out of scope). The only real HNDL case is a transient copy of the bytes (a debugging capture, a crash dump) that outlives the keys.

**Record now, decrypt later:** in theory; in practice only for leaked local captures.

**Fix (small, last in the order).** Add one ephemeral ML-KEM-768 exchange to the session handshake (ADR 0006 §3), as TLS does with X25519MLKEM768: post-quantum confidentiality, authentication unchanged (still the paired X25519 statics and the SAS).
- `open` (v = 2) adds `kem_pk` (1184 B), from a fresh ML-KEM-768 key pair in the extension.
- The app encapsulates; `open2` adds `kem_ct` (1088 B).
- `ikm = X25519(a_e,E_e) ‖ X25519(a_s,E_e) ‖ X25519(a_e,E_s) ‖ ss_mlkem`, and `th` also covers `kem_pk` and `kem_ct`.
- Labels move to `keylet/v2/ext/…`.

**Size and placement.** The handshake lives in `src/crypto.ts`, which runs in the service worker (`background.js`), not in `content.js`, so the 25 KB content-script budget is untouched. PLAN §8 sets no size budget for the service worker (only "idle") and bans WASM in the popup only. WebCrypto in Chrome has no ML-KEM yet, so this needs `@noble/post-quantum =0.7.1` (pure JS, ML-KEM part about 10–15 KB minified). **Unaudited:** its README says it is self-audited at 0.6.1, with no independent audit. The hybrid keeps X25519 underneath, so a flaw costs nothing against today's attackers. The app side uses `ml-kem 0.3.4` (already in the tree). `keylet-nm` is a dumb relay: no change. Its 64 KiB frame limit easily fits 1.2 KB.

**Devices that haven't upgraded.** The extension updates from the store, the app separately. The app accepts `v: 1` and `v: 2` for one release cycle, then only `v: 2` (Q8). Pairing records are unchanged.

### 4.3 Agent Bridge — no separate key exchange; nothing to fix
`keylet-agent` talks to the app over `ag.sock` / `keylet-ag-<SID>` as plaintext JSON frames, protected by the owner-only socket, the uid check and (Mac) the code-signature check (ADR 0009 §8). No ADR 0009 tool returns a secret. Secrets reach the page only over the extension channel (§4.2), with the ADR 0009 fill path. So the quantum story for agents is §4.2's. **Corrected:** ADR 0009 §2 says "paired session key"; the code has none, and none is needed.

### 4.4 Signatures — confirmed; the serious case is a forged `device_add`
**Threat, concretely.** Devices read **every** mailbox in the key ring, old ones included (`Engine::mailbox_reads`), and accept records sealed under any epoch they hold. Take someone who once held a vault key: a removed device, a thief of an old unlocked device, or anyone who opened a backup. Add a future quantum computer, and they can:
1. recover any active device's Ed25519 key from its DPK (device records are in the log they can read) and the admin key from APK;
2. author an admin-signed `device_add` for their own new device as an active author, sealed under an old OLK into an old mailbox every device still reads;
3. wait: honest devices' key maintenance then `vk_grant`s the current VK to the attacker's `DKPK`.

Removal is undone, silently, forever. The same works for `device_remove` (denial of service), `password_change` (installing wraps under a password the attacker picks, ADR 0003 §13), `history_purge` and `device_wipe`. Outsiders with no vault key can't do it: they can't seal a record that opens (OLK), and in practice they don't know the public keys, which travel only inside encrypted state.

**Record now, decrypt later:** no. It needs a quantum computer at attack time, plus a past vault key. But the public keys an attacker would need are recorded today by every former member, and ASK can't be rotated, so the fix must land well before such a machine exists.

**Key insight: Ed25519 seeds survive Shor.** *(Superseded for device keys by owner answer O1 and spike change S1: the ML-DSA device key is fresh, not derived. The reasoning still explains why ASK2 must be fresh.)* Shor gives the secret *scalar*, not the 32-byte *seed* it was hashed from (RFC 8032: scalar and nonce prefix are halves of SHA-512(seed)). So a post-quantum key **derived by HKDF from a seed that never left the device** stays safe even after the Ed25519 half is broken. This holds for DSK (never leaves its device) but **not** for ASK, whose seed crossed in every past Welcome (§4.1). Hence different plans for the two.

**Fix A: hybrid device signing keys (Ed25519 + ML-DSA-65).**
- *(Spike S1, owner answer O1.)* `ξ = rand(32)`, generated once per device (at its first unlock after the upgrade, or at join), then FIPS 204 `ML-DSA.KeyGen_internal(ξ)`. Only the 32-byte seed ξ is stored, beside DSK in the same platform store with the same protection (CRYPTO §5.4; per platform in the spike results); the device-key blob grows from 96 to 128 bytes. The 4 032-byte expanded key is rebuilt from ξ on load (0.17 ms) and wiped after use (`zeroize`). `DPK_pq` is 1952 bytes. Losing ξ after the bind means pairing again, as losing DSK does today.
  - *(Re-check C10: storage.)* ξ is generated only into a real device-key store. On the Mac, while device keys still sit in the `0600` development stopgap file, the device doesn't generate ξ or bind; a vault paired there is paired again once the keychain store exists (else O1's healing never happens: ξ would be born in the very file O1 was meant to heal). The 128-byte blob is written and read back **before** the bind op is committed; a stored ξ is never regenerated; at load, a 128-byte blob without a bind in the log authors the bind with that ξ (idempotent after a crash); a bind in the log with no ξ on the device means "Pair this device again". Old 96-byte copies (backups, the stopgap file) hold no ξ, so after the switch they can't sign anything that counts.
- **Hybrid signature** (AND, both must verify): `HSig := alg u8 ‖ sig_ed25519[64] ‖ sig_mldsa65[3309]` (3 374 B), both over `M = label_v2 ‖ alg ‖ SHA-256(content)`, with `label_v2` (e.g. `"keylet/v2/op-sig"`) also passed as ML-DSA's context string. ML-DSA is the pure (not HashML-DSA), hedged (randomized) variant of FIPS 204. Ed25519 stays `verify_strict`. v2 labels differ from v1, so stripping the ML-DSA half never yields a valid v1 signature (no downgrade).
- **Registration (review fix B4):** at its first unlock after the upgrade, each existing device authors `device_pq_bind` (op kind 0x19). Until every device is v3 this is a **v1 op** (old decoders must still verify its Ed25519 signature, or they would drop it and stall that author's sequence). Body `{0: device_id, 1: DPK_pq, 2: pop}`, where `pop` = ML-DSA-65 over `"keylet/v2/pq-bind" ‖ vault_id ‖ device_id ‖ DPK ‖ DPK_pq` (proof of possession), with the label also as the FIPS 204 context. The op's own Ed25519 signature binds it to DSK. A bind counts under the key-op rule (author trusted with its DPK, seq ≤ `cut_all(author)`), and only if `device_id` is its author. New devices carry `DPK_pq` in `device_add` (body key 7, the Phase 2 key list, entry `0x02 ‖ DPK_pq`) and in the Hello (key 7). **Two different binds for one device** void each other, and that device must be paired again. A forger can deny service that way but never wins a key.
  - *(Spike S2.)* A device whose counting `device_add` carries `DPK_pq` is bound by that add (admin-signed); any `device_pq_bind` for it has no effect, so a forger can't void a new device's key.
  - *(Model fix M9.)* A device whose add carries `DPK_pq` signs `HSig` from seq 1, so every Ed25519-only record in its name is void (C7's ratchet from seq 0). *Why:* a forger wrote a genesis-key remove "as" a new device before it wrote anything and voided the first rotate.
  - *(Model fix M5.)* At one slot, a valid `HSig` record replaces an Ed25519-only one without a flag (and C7 then voids Ed25519-only records above it). *Why:* a forged or stripped Ed25519 copy taken first would otherwise hide the real record for good.
  - *(Spike S2.)* A device signs `HSig` only after its own bind (or from seq 1 if its add carried `DPK_pq`). Readers apply an author's records in seq order, so they always hold the key before its first `HSig`.
  - *(Re-check C8: one `DPK_pq` per device, order-free.)* A device's `DPK_pq` comes only from the add that fixed its DPK (ADR 0003 §5 step 2) or, if that add carries none, from its bind. If any two counting claims for one device disagree (two adds, as a quantum forger holding the genesis ASK can make before the first rotation, or two binds), the device has **no** `DPK_pq`: its `HSig` never verifies and it must be paired again. *Why:* "the first add that counts" is ordered by HLC, which a forger picks; without this a forged add with a lower HLC would install the forger's `DPK_pq` for a new device, and after the switch the forger would sign as that device. Denial of service only, never a key.
  - *(Spike S3.)* Pairing protocol 3: a Phase 3 sponsor requires the joiner's Hello key 7 with a valid `DPK_pq` and refuses a joiner without it ("Update Keylet on the other device"), as Phase 1 refuses v1. The Hello is then `HSig`-signed under `"keylet/v3/pair/hello-sig"`, which also proves possession of `DPK_pq` for this session's `T`. *Why:* after `admin_rotate` the Welcome carries ASK2 and the export carries v2 ops; a Phase 2 joiner could use neither.
- **Where `HSig` replaces Ed25519:** every op (`SignedOp`), the export/snapshot signature, the pairing Hello, the §9.2 membership proof, the ADR 0008 control messages (LockAll, `wiped`) and **the mailbox segment signature** (`"keylet/v1/mb-seg-sig"`, ADR 0003 §14; review fix B5: segments carry the writer's version vector, which feeds acknowledgements and so compaction, and they are the only "published version" signal today).
  - *(Spike S4: objects without a seq.)* Segments, control messages, the membership proof, the Hello and the export have no per-author seq, so `pq_required`'s cutoffs can't apply to them. Rule: a writer signs them with `HSig` from its first `HSig` op (`f_X`) onward; a verifier that has applied a valid `pq_required` accepts only `HSig` for them. An Ed25519-only segment after that is not an error: its version vector is ignored for acknowledgements (liveness only), and its records are judged one by one as always. Every active writer passed `f_X` before the switch could be authored, so no honest object is lost.
  - *(Re-check C7: per-author ratchet, before the switch too.)* Once a reader has applied a valid `HSig` record of author X at seq `f`, every Ed25519-only record of X above `f` is void: dropped, never counted in the VV, never flagged (so the real record at that seq is still taken). Readers apply an author's records in seq order, so every replica decides the same way. *Why:* writers never go back (B7), so this voids no honest record, and it ends Ed25519-only forgery for each author at its first `HSig` record instead of at the switch.
  - *(Spike S8: labels.)* The `HSig` labels are a closed, prefix-free set, disjoint from every v1 label and from the Phase 1 Hello label: `keylet/v2/op-sig` (shared with Phase 2's op v2; the `alg` byte separates them), `keylet/v2/admin-sig`, `keylet/v2/export-sig`, `keylet/v3/pair/hello-sig`, `keylet/v2/membership-sig`, `keylet/v2/ctl-sig`, `keylet/v2/mb-seg-sig`, and `keylet/v2/pq-bind` for the proof of possession. Each is also the PQ half's context string.
- **Equivocation (review):** once HSig is in use, two records for one `(device, seq)` count as equivocation only if their *Op bytes* differ. A quantum forger can re-sign a real op (new Ed25519 bytes), and that must not get an honest device flagged.
- **Cost (measured in the spike).** 3 374 B per op instead of 64: a record with a 250-byte body grows from about 450 B to 3 760 B (×8.4). A day of edits is a few tens of KB. A 5 000-login import, one op per login, is 16.6 MB more upload and about 3 s of signing on an M2 (estimated 9 s on a mid-range phone). Compaction folds stable ops into the base, so local storage stays bounded, and the base is covered by one export signature. ML-DSA-65 on an M2: sign 0.47 ms median, verify 0.08 ms. Q3 answered: every op carries it.

**Fix B: a fresh hybrid admin key (Ed25519 + SLH-DSA).**
- **Why fresh:** the old ASK seed went through every past Welcome, so a key derived from it inherits that exposure.
- **Why SLH-DSA:** admin ops are rare (a few a year), the admin key is the vault's root of trust for decades, and SLH-DSA rests only on hash functions, so the lattice news doesn't touch it. SLH-DSA-SHA2-128s: public key 32 B, signature 7 856 B. Signing is slow; verifying is fast. *(Spike:)* 75 ms to sign and 0.1 ms to verify on an M2, estimated about 0.25 s on a mid-range phone and under 1 s on the slowest supported one, far under the 2 s limit, so **128s stays** and 128f (17 088 B, 3.7 ms) is not used. Q4 answered: Ed25519 + SLH-DSA-128s.
- **`ASK2`** = `rand(32)`. Ed25519 and SLH-DSA keys come from it by HKDF with separate labels: `HKDF(ASK2, salt = vault_id, info = "keylet/v2/admin-ed25519", 32)` and `HKDF(ASK2, salt = vault_id, info = "keylet/v2/admin-slh128s", 48)` split into `SK.seed ‖ SK.prf ‖ PK.seed` for FIPS 205 `slh_keygen_internal`. `APK2 = ed_pk ‖ slh_pk` (64 B).
- **`admin_rotate` op (kind 0x1A) is a password change to the same password (review fix B6).** It is authored at a master-password unlock and reuses ADR 0003 §13 entirely: per recipient a fresh `salt_pw'`, `LUK_B'`, `admin_wrap_B'(ASK)` **and** `admin_wrap2_B'(ASK2)`, all in one `Sealed(0x11, to DKPK_B)` delivery; the same applied marker `(hlc, author, seq)`; the same "counts" rule (admin signature under the old APK, author trusted, seq ≤ `cut_all(author)`). It also carries `APK2` and a hybrid signature by ASK2 over the op. It does **not** carry `admin_rk_wrap`: each device seals ASK2 to RPK itself once it has opened its wrap, so no extra RPK-sealed copy of ASK2 sits on the server.
  - *Why one family:* a later password change that wraps only the old ASK would otherwise replace B's header under a new password, leaving B's ASK2 wrap under a password nobody types again.
  - From the first `admin_rotate` that counts, **every password change must carry both wraps**; a device that has accepted APK2 refuses to apply a change without the ASK2 wrap (it moves its marker and keeps its password, as for a bad payload today).
  - **Gate:** `admin_rotate` is authored only when every active device has published v3 (§4.7 rule 3). A v2 device would treat it as `Other`, keep the old ASK and could later clobber the others' ASK2 wraps.
  - *(Re-check C3: the first rotate waits for the switch's preconditions.)* The **first** `admin_rotate` is authored only when every active device has (a) published protocol ≥ 3, (b) bound `DPK_pq`, and (c) published an `HSig`-signed readiness record (C6) acknowledging every known device X up to the B7 cutoff `s_X`, and the author holds an `HSig` record of every active device. These are `pq_required`'s preconditions without "accepted APK2". *Why:* caps alone can be forged before the switch (a quantum forger writes `device_caps` v3 for a v2 device and opens the gate, stranding it), and C4's rule for old-key admin ops needs every honest admin op written after the rotation to sit in an `HSig` record. Until the first rotate, removals keep today's rules (VK rotation only, no `admin_rotate`; O3 starts with the first rotate).
  - **Concurrent rotates:** the one with the highest `(hlc, author, seq)` among those that count is *the* APK2, as for password changes; every device ends up with that winner's wrap. A later rotation (APK3…) must be signed by the current APK2, so the admin keys form a chain from the genesis APK that a joiner checks from the export.
  - *(Spike S5: the chain, exactly.)* The current admin key is found step by step from the genesis APK: among the rotates that count and are signed by the current key, the highest `(hlc, author, seq)` gives the next key; a rotate signed by a key that lost at its step is void. **Admin ops signed by a superseded key count only under the key-op rule** (author trusted with its DPK, seq ≤ `cut_all(author)`); only ops signed by the current key keep ADR 0003 §5's "every admin-signed remove counts, whoever authored it and whenever". *Why:* without this, O3 achieves nothing: a device removed after the rotation to ASK_n still holds ASK_n, and "whenever" would let it sign removes with it forever. Under the key-op rule its ops past its cutoff are void, and back-dating the HLC gains nothing (seq, not HLC, is bounded). Honest active devices are unaffected: they are never past their cutoff.
    - *(Re-check C4 replaces the rule in the two sentences above; S5's "any key on the winning chain" for `pq_required` is replaced by C5.)* As written, S5 is circular: whether an old-key remove counts depends on `cut_all(author)`, which is the minimum over the removes that count, so two old-key removes of each other (mutual removal concurrent with a rotation) have two answers, and replicas can diverge. It also leaves ops signed by a key that **lost** its step undefined, and treats them as void in effect, which silently undoes an honest removal made under a key that later lost. Replaced by an **era-stratified registry**. Each counting `admin_rotate` gains body key `vv` = its author's version vector over every device the registry knows. Along the winning chain (C5), era 0 is the genesis APK and era n+1 starts at the chain's n+1-th rotate `R_{n+1}`. Era n is computed completely before era n+1:
      1. *Base set* `U_n`: the admin ops signed by `K_n` (the era's key), plus the admin ops that counted in era n−1 and are held by `R_n`'s author (`(author, seq)` ≤ `R_n.vv`; "carried").
      2. ADR 0003 §5 runs on `U_n` alone (removes count whoever and whenever; adds, rotates, changes, purges and wipes by the key-op rule), giving `cut_U`.
      3. *Other-key ops* (signed by an earlier era's key or by a key that lost a step, and not carried): count only if their record is `HSig`-signed (0x02) and their author is trusted with its DPK and seq ≤ `cut_U(author)`. These never feed `cut_U`.
      4. The era's removal set is `U_n` plus the removes accepted in step 3; `removed`, `cut_all` and `cut` come from it as in ADR 0003 §5, and adds, rotates, password changes, purges, wipes and `pq_required` that are not in `U_n` are judged by the key-op rule against **this** `cut_all`.
      
      - *(Model fix M1: removes count whoever and whenever.)* Step 3's "seq ≤ `cut_U(author)`" is **dropped for removes**: a remove in an `HSig` record (or carried) counts if its author is known (its add is in the adds chain from the genesis, any era, with no cutoffs: M15), under the genesis key or any rotated key, at any depth. *Why:* with the limit, a concurrent mutual removal concurrent with a rotation loses one remove: the rotator carried only one side, so the other device (perhaps a thief with the password) comes back active and gets the next key. Cost: a removed device with the password and ξ keeps the ADR 0003 §5 removal-DoS limit with any key it held; O3's rotation can't end it (owner question O6).
      - *(Model fix M2.)* Every non-remove admin op of an era, carried and current-key ones included, is judged against the era's **final** `cut_all` (step 4), not `cut_U`. *Why:* otherwise a device removed concurrently with the rotation (by a step-3 remove) can still add devices and rotate with the current key.
      - *(Model fix M3.)* A rotate carries era n−1's counted ops **by content** (`carry` = their (author, seq, H(op)); Ed25519-only ones embedded in full), not by `vv` slots. *Why:* a lagging replica holding a forged record at a carried slot would carry the forgery past the first rotation.
      - *(Model fix M8.)* A rotate extends the chain only while one of its holders (author, recipients, devices added under its key) is active in its era. *Why:* a member with the password can rotate to a key wrapped only for itself (winning the tie with a huge HLC); once removed, nobody active holds the current key and the chain can never advance.
      - *(Model fix M10.)* A genesis-key remove in an Ed25519-only record **below its author's first `HSig` record** keeps counting in every era, unless another version of that slot was seen. *Why:* written before its author could sign `HSig`; a gate-skipping first rotate would otherwise drop it.
      - *(Model fix M12.)* A device's `DPK_pq` claims (adds and binds) are judged like its DPK: by the adds chain without cutoffs, not by the key-op rule. *Why:* binds by the key-op rule, removes needing `HSig` (C2/C4) and `HSig` needing `DPK_pq` form a cycle with two answers (a remove with a low cutoff voids its target's bind, which voids the remove).
      - *(Model fix M13.)* Readers check the log-visible part of C3: a first rotate counts only if every device active in era 0 has a `DPK_pq`.
      - *(Model fix M15.)* Being *known* never shrinks along the chain; cutoffs restrict trust only. *Why (also true of ADR 0003 today):* a removed device with the password removes the genesis with a cutoff just below the add of the device that removed it; that device becomes unknown, its remove stops counting, and the removed device is active again.
      - *(Model fix M17.)* Two valid `HSig` records at one slot, either an admin op, make the slot void on every replica that sees both (evidence forwarded); every version of an equivocated `pq_required` still counts. *Why:* a member equivocating its own rotate splits the chain across replicas for good.
      The registry the rest of the engine uses is the tip era's. Every input of steps 1–2 is fixed by signatures and `vv`s, and step 3 reads only step 2, so the result is unique and order-free. *What it gives:* a device removed together with rotation n+1 (O3) is cut in `U_{n+1}` (the remove is carried), so its `K_n` ops past the cutoff are void; an honest remove made concurrently with a rotation, or under a key that lost, counts through step 3 (its author wrote it after `f_X`, so it is `HSig`); every remove the next rotator held keeps counting, so removal stays permanent; a removed device is never trusted again.
  - *(Spike S6.)* From the first rotate that counts, every reader is v3 (the gate), so admin signatures under APK2 and later are **0x03 only**, whatever `pq_required` says: no Ed25519-only admin signature, and no dual signing with the old ASK (no reader is left that needs it). This closes the admin half of R1 at the first rotation instead of at the switch. *(Re-check: true only with C1–C4. As written it was false: the policy table accepted 0x01 under APK2's Ed25519 half, and S5 let genesis-key admin ops in forged Ed25519 records keep counting.)*
  - *(Re-check C1: admin policy is keyed by the signing key.)* The verifier policy for admin signatures depends on **which key** signed, not only on `pq_required`: the genesis APK accepts 0x01 only; every key introduced by `admin_rotate` accepts 0x03 only, in every policy state. *Why:* the first 32 bytes of APK2 are an ordinary Ed25519 public key. Phase 2's `accepted_algs(Classic, admin) = [0x01, 0x03]` and the spike's `verify_admin(Policy::Classic, APK2, …)` accept a 0x01 block checked against that half, so a quantum forger could sign any admin op under the **current** key, and a current-key remove counts "whoever, whenever".
  - *(Re-check C2: authority needs an `HSig` record.)* `admin_rotate`, `pq_required`, readiness records (C6) and other-key admin ops (C4 step 3) count only inside an `HSig` (0x02) record. *Why:* otherwise a forger with the genesis ASK and a forged Ed25519 record writes a competing first rotate with a huge HLC, wins step 0, and owns the "current" admin key computed from the log.
  - *(Model fixes M6 and M14: re-rotation.)* At a password unlock, a holder of the tip key re-rotates when (taint, S7) any holder of the tip key is removed, where holders include **devices added under that key** (they got it in the Welcome, M14), or when an active device doesn't hold the tip key (a device added concurrently with the rotate, M6).
  - *(Spike S7, owner answers O2 and O3.)* `admin_rotate` always rotates VK in the same transaction (P3-9). After every device removal, the remover authors `device_remove`, then one VK rotation and one `admin_rotate` together, at the same master-password unlock: one rotation serves both. Its cost is one Argon2id run per remaining device with that device's parameters (0.08–0.38 s each on an M2, about 1 s for five recipients), plus 75 ms for the admin signature. It runs in the app, never in the iOS AutoFill extension (a desktop recipient's Argon2 needs 256 MiB). **Concurrent removals:** if the winning rotate delivered a wrap to a device that is now removed (A removes D while B removes E, A's rotate wins and still wrapped for E), the ADR 0003 §12 taint rule applies to the admin key as to VK: any device that sees it re-rotates at its next master-password unlock, and the app asks for the password ("Finish removing a device"). Until then E holds the current key: the same window as a removal whose rotation hasn't happened yet.
  - *(Re-check C5: one chain, one order, no lost key.)* Three gaps: a later-arriving concurrent rotate with a higher HLC at an earlier step re-routes the chain and voids every later rotate and `pq_required` signed on the old route (a downgrade made by honest concurrency); a password change concurrent with a rotate shares the applied marker, so if the change wins, every device's `admin_wrap2` holds the **superseded** key, nobody holds the current one, and the chain can never advance again; and a rotate that later loses leaves the devices that applied it without the winner's wrap. Rules:
    - **Winning chain = the longest chain of counting rotates** from the genesis APK (each signed by its predecessor's key, C2, judged in its predecessor's era, C4); equal lengths are broken by the tip's highest `(hlc, author, seq)`. The tip's key is the **current key**. Forgers can't write rotates (C2), so length is decided by members only.
    - **From the first counting rotate on, every password change is an `admin_rotate`** (fresh key, new password, same deliveries). The password family has a single order, `(chain depth, hlc, author, seq)`; the applied marker uses it, so the op a device applies is always the tip, and a later, deeper or higher op always replaces an earlier one. A recipient refuses a family op (moves its marker, keeps its password) whose ASK2 wrap doesn't open to the key that op introduces. *Consequence:* a password change concurrent with a removal's rotation can lose, and every device then keeps the old password (the ADR 0003 §13 rule for two concurrent changes); the app on the losing device says "Your new password didn't apply because another device changed the keys. Set it again." Owner question O5.
    - **`pq_required` counts if signed by any key introduced by a counting rotate** (any branch), in an `HSig` record, by the key-op rule. Once a switch counts, no later rotation or reorganisation turns it off.
    - *(Model fix M4 replaces the sentence above.)* `pq_required` counts if it sits in a valid `HSig` record by a device known by the adds chain (no cutoffs), under an SLH-DSA signature of a rotated key; no key-op rule and no chain position. Its `s_X` is capped at `f_X − 1` for a device with an `HSig` record, else at `cut_all(X)` (0 if not removed); several switches take the maximum. *Why:* under the key-op rule a removal concurrent with the switch's author voids the switch (a downgrade); so does an M8 fall-back or an ex-member collapsing the trust root. The caps stop a removed member from stretching cutoffs.
    - *(Model fix M7: pin.)* The first rotate carries `pins = {device_id: H(DPK_pq)}` as its author sees them. From the first counting rotate on, a device's `DPK_pq` is its pin, or the key in an add signed by a rotated key or in an `HSig`-signed add by a pinned author; any later bind is void. The gate also refuses a device with equivocation or a failed `HSig` record. *Why:* two binds at one slot never meet in one log (keep-first), so C8 can't see a forger's bind that won the race to some replicas; and a forger could bind a key for a removed device that never bound, then sign `HSig` removes as it. (M16, voiding a device on bind-slot equivocation, was tried and rejected: a forger could then void any device after the first rotate, and with it every `HSig` op it wrote.)
    - *(Model fix M18: the pin is transitive.)* After the pin, an `HSig`-signed add counts as a `DPK_pq` claim if its author's ML-DSA key is pinned **or was itself established by such an add** (or by an add signed by a rotated key), at any depth. Computed as a fixpoint over claim sets (a claim needs a signature under a key already claimed for its author), so it is order-free; one claim per device gives its key, two give none (C8). *Why (the model's X1):* device 0 adds 5, 5 adds 6, and device 2, which has seen neither add, writes the first rotate. Its pin names 0–3 only. Under M7 as written, 5's key came from 0's add (pinned author) but 6's add was signed by 5, which isn't pinned, so 6 got no `DPK_pq` on any replica. The reader gate (M13) then voided the first rotate everywhere, and 6's own password change counted only on 6 itself: the replicas disagreed for good. A forger gains nothing: each link needs an ML-DSA signature under a key that is already established.
    - *(Model fix M19: a pin that unseats its own rotate never applies.)* A first rotate whose pin, once applied, leaves it no longer the first rotate of the winning chain (with the pinned keys some device active in era 0 has no `DPK_pq`, so M13 voids it) is never a first rotate, and its pin never applies; keys fall back to C8 over the claims, and the next candidate first rotate is tried. *Why:* a member's gate-skipping first rotate written before it saw another device's bind pins without that device. The pin erased the device's key, which voided the rotate (M13), but the pin stayed in force, so the device's key was gone for good: its `HSig` records stopped verifying everywhere except on itself, and the replicas disagreed (smallest case: two devices, the insider rotates before it sees device 0's bind, then 0 changes the password).
    - *(M21, tried and rejected.)* Checking C3 on the reader side for the switch too (`pq_required` counts only while every device active in era 0 has a `DPK_pq`, like M13) stops a member from turning the switch on early and stranding a never-updated device (residual risk R13). But the active set isn't monotone under a member's own equivocation: the member equivocates its removes of the never-updated device (M17 voids the `HSig` slot), the device is active and unbound again, and the switch stops counting: a downgrade. M4's "once on, stays on" is kept and R13 accepted.
    - *(Model fix M11.)* A device applies the family's tip whenever it changes, **even below** an op it applied earlier that has since stopped counting (its author was removed concurrently). *Why:* with a monotone marker the device never applies the real tip and never gets the current key. Consequence: a password change can be applied and then reverted (owner question O7).
    - *(Final re-check, "rotated key" defined.)* Wherever §4.4 says "a rotated key" or "a key introduced by a rotate" (M4, M7, C4 step 3), it means a key introduced by an `admin_rotate` that **counts** (any branch, judged under M23). A key introduced by a rotate record that doesn't count proves nothing: a quantum forger writes a genesis-key rotate in a forged Ed25519 record (C2 makes it count for nothing) and so introduces an SLH-DSA key it holds. The model had read "rotated" as "any non-genesis key".
    - *(Final re-check M22, replaces "or the key in an add signed by a rotated key" in M7.)* (a) After the pin, an add gives a `DPK_pq` claim only from an `HSig` record whose author's ML-DSA key is pinned or established by such an add (M18's chain); an add's admin signature alone, under any key, never gives a claim. *Why (X2):* the forger introduces its own SLH-DSA key as above, signs an add of a removed device that never bound (no pin) carrying its own `DPK_pq`, then signs `HSig` removes as that device; M1 counts them, so a forger alone removed the first rotator after the first rotate and the vault ended with no active device. (b) Each candidate first rotate is judged **under its own pin**: the first rotate is chosen by trying every genesis-key rotate with its pins applied (it must count, and pass M13, under them: this contains M19), then the longest chain wins as in C5. Pre-pin claims never judge an era from 1 on. *Why (X3):* pre-pin claims are whatever the forger could write before the first rotate (R1); judged with them, a forged key for a never-bound device voided the first rotate on a replica that took the forgery before the rotate arrived, so the pin that would have voided the key was never applied there, and replicas disagreed for good.
    - *(Final re-check M23: the first rotate closes era 0.)* A candidate first rotate is judged in **its own view of era 0**: the genesis-key ops it carries (by content, M3), plus genesis-key ops in valid `HSig` records under its pin, plus M10's pre-upgrade removes. Knownness (whose records verify) still comes from every add, without cutoffs (M15). A genesis-key op in an Ed25519-only record that the first rotate didn't carry never counts once that rotate counts, not even for judging the rotate itself. *Why (X4, also found at random as soon as the forgery property kept checking after a first rotate stopped counting):* era 0 counts removes "whoever and whenever" and needs no `HSig`, so after the first rotate a forger wrote one Ed25519-only genesis-key remove of the first rotator (cutoff 0) "by" a device removed before it upgraded (no `HSig` record, so no C7 ratchet); the rotator was cut at 0 in era 0, the first rotate stopped counting, every replica fell back to era 0 with the genesis removed, and no device was active. C4's step 3 had closed eras from 1 on, but nothing closed era 0, on which the whole chain rests. Cost: an Ed25519-only remove the first rotator didn't hold stops counting at the first rotate (already R12).
    - *(Final re-check, C8 as written, binding for the build.)* A device's `DPK_pq` comes from adds by known authors (M12) and binds as C8 says, with: an add of the genesis never claims (the anchor fixed its DPK); an add **without** `DPK_pq` claims "none", so any later add that carries one disagrees and the device has no `DPK_pq` (pair again, R3), and only if every add says "none" does the key come from the device's own bind. M9 ("signs `HSig` from seq 1") covers only a device every add of which, each in a valid `HSig` record, carries the same key. *Why:* the model had taken any add's `DPK_pq` as the claim, so a forged genesis-key re-add of an existing device (or of the genesis) installed the forger's key over the device's own bind (S2: the add wins), and through M9 deleted every Ed25519-only record of that device, the genesis's own adds included, which once turned a switch off.
    - *(Final re-check, switch application.)* "Applying the switch re-runs validation" means: an Ed25519-only record of X counts only while its seq ≤ the **current** `s_X`, recomputed from the records held each time; a record that stops counting is kept (not dropped) so it counts again if `s_X` rises (M4's cap by `cut_all(X)` can rise when a removal of X arrives and fall when a lower-cutoff remove does). Dropping it once would make the result depend on arrival order. Late records arriving from sync are still dropped as §4.4 C says. *(Not modelled.)*
    - *(Final re-check, O8 rule for the Devices screen.)* Let T be the tip rotate, A its author and J every device whose counting add is signed by T's key (devices added under the current key, at any depth: their Welcome carried it, M14). The holders of the current key are H = active ∩ ({A} ∪ T's recipients ∪ J). When H is not empty and contains no recipient of T other than A (T was wrapped only for its author), every active device outside H shows **"Admin key held only by <names>"**, listing A and **every** device of J (with "added by <sponsor> on <date>"). The remove action offered there removes each listed device. Any bound device may do so without holding the key (M1). Once the last is removed, M8 ends the chain before T and the next password unlock re-rotates. Listing only A would leave a thief's added devices holding the key after A's removal.
- **A device starts trusting `APK2` only after it has opened its own wrap of ASK2 at a password unlock and the key matches.** A quantum forger *who doesn't know the master password* can sign a fake rotate but can't produce a wrap that opens under the device's password-derived key, so such a rotate never takes effect. (Someone who knows the password and holds the old ASK could, which is why the "counts" rule above is the key-op rule: a removed device's rotate is void.) A wrap that opens but doesn't match APK2 is shown as an alert, and that device never publishes "accepted". Devices pin `APK2` in their header (like the genesis anchor), and joiners get it inside the sealed Welcome. Note that the pin gates only what this device *authors*: whether an admin op *counts* is computed from the log (the winning APK2), the same on every replica.
- **Bonus, corrected by the review:** devices removed **before** the rotation never receive ASK2, so once the switch is on they lose ADR 0003 §5's removal power. A device removed **after** the rotation holds ASK2 in its own `admin_wrap2`, so the accepted limit comes back for it until the next `admin_rotate` (see the review's owner question O3).
- **After the switch, the Welcome carries ASK2 only** (key 9 holds ASK2, plus the APK chain in the export); the old ASK is never sent again.

**Fix C: the switch that retires Ed25519-only signatures (`pq_required`, op kind 0x1B).** Signed with `HSig` under APK2 once every active device has (a) published protocol v3, (b) bound `DPK_pq` and (c) accepted APK2, each as a signed record in the log (§4.7 rule 3). Body: `{0: H(APK2), 1: {device_id: s_X}}`. After it:
- an Ed25519-only signature (op or admin) counts only for records with `seq ≤ s_X` of their author;
- everything newer must carry `HSig` and the APK2 admin signature.

It is order-free (a per-author seq, no clock). Review fix B7 makes the cutoffs exact:
- **Which devices.** The map lists **every device the registry knows** (active, removed, lost), not only active ones. A device not in the map has `s_X = 0`. *Why:* otherwise a quantum forger writes Ed25519-only records for a removed device's DPK at seqs some replica hasn't seen yet.
- **Which seq.** `s_X = f_X − 1`, where `f_X` is the first HSig-signed record of X (a v3 device signs HSig from the moment it sees every active device at v3, and never goes back). For a removed device, `s_X` = the lowest version-vector entry for X among active devices. The switch is authored only when every active device has acknowledged every X up to `s_X`, and each active X has an HSig record the author holds. *Why:* a plain "highest seq now" voids an honest device's Ed25519-only edits written before it heard of the switch.
- *(Model fix M20: compaction keeps `f_X`.)* Compaction never drops the fact of an author's first `HSig` record: the base keeps `f_X` per author (or that record is never folded). *Why:* the first `HSig` record of an upgraded device can be an item edit, which compaction folds once everyone holds it. A replica that folded it then reads a later `f_X`, and so a different `s_X` cap (M4), M10 boundary and C7 ratchet, than a replica holding the same records unfolded. The model showed only that the registry stops being one function of the records held (no unsafe outcome was found), but every other rule here assumes it is.
- *(Re-check C6: acknowledgements that gate a switch must be unforgeable.)* "Acknowledged" means: in that device's latest `HSig`-signed `device_caps` (0x1C), which gains key 3 = the device's version vector and key 4 = `H(APK)` of the admin key it accepted (the "accepted APK2" record of (c)). Version vectors from Ed25519-signed mailbox segments never count for this, before or after the switch. *Why:* a forged segment VV (possible until the switch) could claim that a lagging device holds records it lacks; after the switch the drop rule would then keep those records from it for good (a permanent stall of that author on that device), and any forged record it had taken at those seqs would be grandfathered. Also, an Ed25519-only record with seq ≤ `s_X` **is** accepted from sync when it arrives inside an `HSig`-signed segment from an active writer, so a device that still lacks one heals instead of stalling.
- **Late records.** After the switch, an Ed25519-only record arriving from sync is **dropped without flagging**, whatever its seq: at or below `s_X` it is already held (or compacted, which counts as held: seq ≤ VV), above it it is void. Ed25519-only records are accepted only from this device's own store or inside an HSig-signed export.
- **Two switches.** *(Re-check C5 replaces the first sentence: valid if signed by any key introduced by a counting rotate, in an `HSig` record, by the key-op rule.)* `pq_required` is valid only if its key hash names a key on the winning admin chain from APK2 on, and it is signed by that key. *(Spike S5; the draft said "names the winning APK2", which the next O3 rotation would make false, turning the switch off: a downgrade.)* If several are valid, `s_X` is the **maximum** per device (every listed value was held by everyone when it was authored, so the maximum is safe; the minimum would void records already applied).
- **Effect on arrival.** Applying the switch re-runs validation like a retraction (ADR 0003 §5). Side effects already taken before the switch arrived (a `vk_grant` to a device whose forged add counted) can't be undone; see the review's accepted risk R2.

Joiners after the switch get a base signed with `HSig`.

**Migration and old devices.**
- **Wire.** Op `v = 2` (key 0) with `HSig`. Old devices don't merely fail to decode it: they split off the last 64 bytes as an Ed25519 signature, the check fails, and the record is **dropped and never counted**, which stalls that author's sequence on the old device for good. So v2 ops are written only once every active device's published protocol version is ≥ 3. *(Review: the "ADR 0008 mechanism" is not a published version; ADR 0008 S5 and ADR 0010 §4 say none exists. Phase 2 must add one, §4.7 rule 3.)* Until then devices write v1 ops, and admin ops are signed by the old ASK (Ed25519). *(Spike S6: the draft's dual signing is dropped. `admin_rotate` is gated on every device at v3, so once ASK2 exists no old reader is left; admin ops under APK2 carry the 0x03 block only.)*
- **Old devices** ignore `device_pq_bind`, `admin_rotate` and `pq_required` as `OpKind::Other` (kept and forwarded, as ADR 0010 relies on), so nothing breaks before the switch. The switch can't be turned on while one is active. The Devices list shows "Needs an update for quantum-safe signatures", and the owner either updates or removes it (Q5).
- **Existing signed state** (the log, compacted bases, exports) stays valid under the per-seq grandfather rule.
- *(Re-check C9: the wipe path.)* `Engine::wipe_order` decides "wipe this device" from a registry replayed over the log **plus pending** device ops, out of seq order, verified with Ed25519 and the genesis APK only (`wipe_orders_in` reads `anchor.admin_pk`). It runs on every device, active ones included. In Phase 3 it must use the same rules as the main registry: the era registry and current key (C4, C5), C1's key-keyed policy, and, once `pq_required` applies, only `HSig` pending records (C7 can't be applied out of order). Otherwise, after the switch, forged Ed25519 records placed ahead of a gap could still make an active device wipe itself. Wipe targets are also sent the 0x19, 0x1A and 0x1B records (they need the chain to verify a wipe signed by a rotated key); these kinds are never compacted. The remove and wipe of a device that never updated are written as v1 ops (the gate is evaluated before the remove applies), so a Phase 2 target can still read and execute them.

**Crates.**
- `ml-dsa =0.1.2` (RustCrypto, 2026-10-31; already in `Cargo.lock` through `ssh-key 0.7.0`), features `alloc` and `zeroize` (not default; needed to wipe the expanded key). **Unaudited** by its own README. Passes the NIST ACVP vectors for ML-DSA-65 (spike).
- `slh-dsa =0.2.0` (RustCrypto, released 2026-12-03; still the latest on 2026-12-07), feature `zeroize`. **Unaudited.** Passes the NIST ACVP vectors for SLH-DSA-SHA2-128s and 128f (spike). In 0.2.0, `default-features = false, features = ["alloc"]` does not compile (it also needs `pkcs8/alloc`); use no features or the defaults.
- Cross-check vectors in tests against `libcrux-ml-dsa =0.0.12` (Cryspen; field arithmetic, NTT and serialisation formally verified with hax; pre-1.0) and the NIST ACVP vectors.
- Ed25519 stays `ed25519-dalek` (audited), so the hybrid is never weaker than today. *(Review:)* bump `curve25519-dalek` to `=5.1.0` (RUSTSEC-2026-0620, wrong results in the AVX-512 backend; the tree is on 5.0.0, and is affected only if built with that backend or `target-cpu=native` on AVX-512, which no build script here does) and add a CI check that the backend cfg is never `avx512`.

### 4.5 Sync transport TLS — corrected: two transports, both classical today
- **Mailbox HTTPS (built).** Windows/Linux use rustls with the ring provider, which has no ML-KEM (`ALL_KX_GROUPS = X25519, SECP256R1, SECP384R1` in rustls 0.23.46). The aws-lc-rs provider has `X25519MLKEM768` (first in the list with the `prefer-post-quantum` feature). Apple's URLSession on OS 26 offers X25519MLKEM768 by default. *Android (checked 2026-12-07, Phase 1):* the Android app has no HTTPS client yet (no sync transport in `android/`), so there is nothing to configure; when one is built, check which groups the platform TLS stack (Conscrypt) offers on the minimum SDK (30) and, if it offers no hybrid, carry the same rustls + aws-lc-rs setup as the desktop. The server end is the operator's proxy: Caddy built with Go 1.24+ already negotiates X25519MLKEM768.
- **iroh (not built yet).** iroh 1.6.0 defaults to `tls-ring` (classical). With `tls-aws-lc-rs` and a `crypto_provider` whose `kx_groups` is only `X25519MLKEM768`, PQ becomes mandatory (iroh ships a `pq-only-key-exchange` example). Keylet sets no n0 relays, so nothing forces a classical group.

**How much it matters.** Payloads are already end-to-end encrypted (OLK envelopes, Sealed boxes), so a broken TLS session reveals metadata only:
- mailbox ids and the bearer tokens `MBT`/`BWT` (useless after the epoch moves on and the server drops the mailbox);
- sizes and timing (TLS doesn't hide those anyway);
- the BRT of a restore;
- the version vectors and membership signatures of an iroh session.

None of that opens a vault. Worth doing because it is configuration, not protocol work. Priority: low but cheap.

**Fix.**
- Desktop: switch to `rustls` (≥ 0.23.46, which fixes RUSTSEC-2026-0349, a ServerHello downgrade to classical key exchange; 0.23.48 is current) with `aws_lc_rs` and prefer `X25519MLKEM768`, keeping classical groups for self-hosted servers whose proxy is older. The earlier reason for ring was aws-lc's build tooling (cmake); re-check, Q7. *(Review:)* the desktop also enables rustls `tls12`; TLS 1.2 has no hybrid group, so a server that only speaks 1.2 is silently classical. Drop `tls12` unless a supported proxy needs it, and log the negotiated group in diagnostics.
- iroh, when built: PQ-only between Keylet peers. Both ends are Keylet, so there is nothing to stay compatible with.
- SELF_HOSTING.md: say which proxies negotiate PQ.
- Wire and format: none.

### 4.6 Long-lived ciphertexts — add FrodoKEM for the Recovery seals only
**Threat.** The Recovery backup (`Sealed 0x12` to RPK) holds VK and a full snapshot. It sits on the sync server (latest two versions, plus whatever the operator's own backups keep) and is protected **only** by X-Wing. Read access is guarded by BRT, but that is server access control, not cryptography, so any server breach hands over the blob. If ML-KEM is ever broken *and* a quantum computer exists, every harvested backup opens. `recovery_wrap` (0x13) and `admin_rk_wrap` (0x15) are the same kind of target, but they live on devices only.

**Record now, decrypt later:** yes, and for decades.

**Fix: suite 0x02 for RPK seals: X-Wing + FrodoKEM-976 (triple hybrid).** HPKE **PSK mode** (RFC 9180 §5.1.2, supported by `hpke 0.15.1`):
```
(ct_f, ss_f) = FrodoKEM-976-SHAKE.Encaps(FPK)
psk    = HKDF(ss_f, salt = "keylet/v2/frodo-psk", info = SHA-256(ct_f) ‖ SHA-256(FPK), 32)
psk_id = SHA-256(ct_f)
Sealed2 := "TS" ‖ 0x01 ‖ kind ‖ suite 0x02 ‖ ct_f[15792] ‖ enc_xwing[1120] ‖ HPKE_psk(to RPK, psk, psk_id)
```
RFC 9180's key schedule holds if either the KEM or the PSK is secure, so the box opens only for someone who breaks X25519, ML-KEM **and** plain LWE. The key pair `(FSK, FPK)` comes from RK through HKDF, like RSK today. So the Recovery Kit stays 29 characters and the same 128-bit secret.

**Publishing FPK (review fix B8).** FPK (and RPK, whose `recovery_rotate` op 0x15 is still a reserved no-op) reaches other devices in an op that carries an **admin signature** (APK2 once it exists), authored at the Kit commit, which already needs the master password. *Why:* whoever can replace FPK/RPK in synced state redirects every later backup to a key they hold; with only a device signature, a quantum forger with a past vault key could do that. FPK travels in the export (pinned by hash in the Welcome), not in the Welcome itself, which stays small for BLE.

**Which FrodoKEM (review).** For a long-lived key that receives many encapsulations, it must be the salted **FrodoKEM** of ISO/IEC 18033-2 and the current FrodoKEM spec, not **eFrodoKEM** (ephemeral keys only). The sizes in this section are the round-3 ones; the spike takes the exact sizes from the crate and the ISO text and fixes the length checks from them.

**Cost.** FPK 15 632 B in synced vault state, once. Each backup gains about 15.7 KB against a 50 MB cap. Encapsulation takes a few ms. Restore runs one more decapsulation.

**Why not more.**
- **Device keys stay X-Wing.** Their seals (0x10, 0x11, 0x16) either sit under OLK as well, or travel once over a pairing channel. Adding 15.6 KB to every device record and Hello isn't worth it (Q6).
- **Classic McEliece:** BSI now advises against it, and its 0.5–1 MB keys can't live in synced state.
- **HQC:** not standardised yet. Revisit when BSI and NIST publish.

**Old devices and existing data.**
- **The new FPK needs RK, which devices don't hold.** Getting there means one of: the person makes a new Kit (the existing two-phase flow, CRYPTO §7.1), or types the old Kit once (Q6).
- **Until then,** backups stay suite 0x01.
- **After the upgrade,** the old backup slot is deleted and the server keeps only suite-0x02 versions. Already harvested copies can't be recalled; the UI says nothing it can't promise.
- **Devices that haven't upgraded** can still read suite 0x01 and refuse 0x02. They write no backup once the vault's published FPK exists (backups are written by any device, so writing waits for v4 on the writer only).

**Crates.** `frodo-kem =0.1.0` (RustCrypto, 2026-04-28; features `frodo976shake` only). **Unaudited** by its own README. A Phase 4 spike checks KATs against the reference implementation and deterministic key generation from a seed. Fallback: `frodo-kem-rs =0.10.0` (mikelodder7, the code RustCrypto's port came from), also unaudited. The hybrid keeps X-Wing underneath, so a Frodo bug costs nothing against today's attackers.

**Recovery Key length.** RK is 128 bits. Grover would need about 2^64 *sequential* runs of HKDF + X-Wing + Frodo key generation, far past any plausible machine (NIST treats AES-128 as category 1 for the same reason). No change recommended. A 256-bit Kit would be 52+ characters.

### 4.7 Crypto-agility — partly there; signatures and keys need algorithm ids
**Today.**
- Envelope and Sealed carry `version` and `suite` (CRYPTO §1 rule 3), so old suites stay readable.
- Signatures carry no algorithm id.
- Device records hold fixed-size `DPK[32]`/`DKPK[1216]`.
- Ops have `v` but nothing negotiates it.

**Rules from here on.**
1. **Every signature is an `HSig`-style block** starting with an `alg` byte (0x01 Ed25519, 0x02 Ed25519+ML-DSA-65, 0x03 Ed25519+SLH-DSA-128s). The verifier's policy says which `alg` it accepts for which object, and it accepts no less than that.
2. **Every key in a device record or anchor is `alg ‖ bytes`.** A device can hold several, so the record can gain keys without becoming a new format.
3. **No in-band negotiation.** What a writer uses comes from the readers' signed device records (published protocol version and supported suites), never from a message an attacker could edit. *Review fix B3:* no such record exists today (ADR 0008's v2 hello is an ephemeral mailbox segment; ADR 0010 §4 notes the gap). Phase 2 adds a `device_caps` op (kind 0x1C, authored by the device about itself, `{0: protocol u16, 1: [suite], 2: [alg]}`, latest by seq wins, monotone: a lower version than one already published is ignored). It lives in the log, so `pq_required`'s conditions can be checked by every replica, and it is what ADR 0008 S5 and ADR 0010 §4 were missing. Writers use the newest suite every active reader supports. Readers keep every old suite decrypt-only, forever (backups are long-lived).
4. **A suite or algorithm switch rolls out the same way each time:** ship read support → wait until every active device publishes it → write it → a signed policy op (like `pq_required`) retires the old one for new records.
5. **Re-keying a vault.**
   - VK rotation (ADR 0003 §12) already re-keys everything symmetric going forward.
   - Long-lived seals are rewritten at their next natural write (backup, `recovery_wrap` at the next unlock).
   - The admin key gets `admin_rotate` (§4.4).
   - Nothing can re-key a copy an attacker already recorded, so the order of §6 is what limits exposure.
6. **Test vectors for every new kind, suite and `alg`** go in `core/vectors/`, and every FFI target passes them (CRYPTO §15).

### 4.8 What can't change, and why it is acceptable
- **Passkeys (P-256, Ed25519).** These are the site's choice, sent in `pubKeyCredParams`. A quantum attacker *at attack time* could derive the private key from a public key the site holds and sign in as the user **at that site only**. That is the site's exposure, and every passkey manager shares it. The private keys sit inside the vault under symmetric keys, so they are not harvestable. When sites list ML-DSA (COSE `-48/-49/-50` per draft-ietf-cose-dilithium), Keylet adds it in the CRYPTO §12 order. A small follow-up, not part of this ADR.
- **Secure Enclave P-256 ECIES and Windows Hello RSA.** The asymmetric layer of these quick-unlock wraps is *not* post-quantum. A full disk image plus a future quantum computer could, in principle, redo the ECIES or the deterministic RSA signature. Why it is acceptable anyway:
  - Each sits **behind a hardware- or password-bound symmetric layer the attacker also needs:**
    - Apple Data Protection or the keychain (keys bound to the device UID, AES);
    - Windows DPAPI around the Hello blob (CRYPTO §5.2: the user's Windows credential);
    - FileVault or BitLocker when the device is off.
  - The secret halves never leave the hardware.
  - The vault is also wrapped under the master password (Argon2id), which a quantum computer doesn't help with.

  Stated plainly in THREAT_MODEL: "A stolen, powered-off disk image whose OS encryption is broken could, with a future quantum computer, unlock quick-unlock wraps; the master-password wrap is unaffected." The Android Keystore wrap is AES: unaffected.
- **SSH keys (ADR 0011; added by the review).** Ed25519, ECDSA and RSA keys the person stores or generates (`keylet-vault::ssh`). Same reasoning as passkeys: the servers that trust them decide the algorithm, and the private keys sit inside the vault under symmetric keys. OpenSSH's PQ work so far is in key exchange (`mlkem768x25519-sha256`), not in user keys.
- **TOTP, HMAC, Argon2id:** symmetric, unaffected.

## 5. Threat table
| # | Asset / path | Attacker needs | HNDL? | Today | After | Phase |
|---|---|---|---|---|---|---|
| 1 | Welcome (VK, ASK, `pw_verify`) | recorded pairing + ~2^52 quantum DLs, or ~2^26 sequential Grover-over-Shor steps (6 words); 2^127 (QR) | Yes | CPace only | CPace **and** X-Wing | 1 |
| 2 | Extension traffic (passwords) | a capture of local IPC + a QC | Only for leaked captures | X25519 | + ML-KEM-768 | 5 |
| 3 | Agent Bridge | — | — | no secrets on it | unchanged | — |
| 4a | Forged `device_add`, `password_change`, `wipe` | a past vault key + a QC **at attack time** | No | Ed25519, irrevocable ASK | Ed25519 + SLH-DSA, fresh ASK2, `pq_required` | 3 |
| 4b | Forged item ops, Hello, membership | same | No | Ed25519 | Ed25519 + ML-DSA-65 | 3 |
| 5 | Sync metadata (tokens, VVs) | recorded TLS + a QC | Yes (metadata only) | X25519 (desktop, iroh default) | X25519MLKEM768 | 1 |
| 6 | Recovery backup, recovery wraps | server breach + QC + an ML-KEM break | Yes | X-Wing | X-Wing + FrodoKEM-976 | 4 |
| 7 | VK deliveries, password-change seals | past vault key + QC + an ML-KEM break | Yes (insiders) | X-Wing under OLK | unchanged (Q6) | — |
| 8 | Passkeys at sites | QC + the site's stored public key | No | site's algorithm | ML-DSA when sites accept it | later |
| 9 | Quick-unlock wraps | stolen disk + broken OS encryption + QC | Yes (stolen disk) | ECIES / RSA inside a symmetric layer | unchanged, documented | — |

## 6. Phased plan
Order rule: HNDL first (damage happens when recorded), then signatures (must land before a quantum computer exists, but the migration is long), then defence in depth.

| Phase | What | Size | Needs |
|---|---|---|---|
| **1 (first)** | Sealed Welcome (0x16, 0x17), pairing v2, refuse v1 peers · desktop rustls on aws-lc-rs preferring X25519MLKEM768 · check Android TLS · SELF_HOSTING note | Small. No new crates for the pairing. | Q1, Q7 |
| **2** | Agility groundwork: `alg` bytes, multi-key device records, published protocol and suite list, op `v = 2` behind the capability gate, vectors | Medium | — |
| **3** | Hybrid signatures: ML-DSA bind (0x19), `HSig` everywhere, `admin_rotate` (0x1A) to Ed25519+SLH-DSA, dual-signed admin ops during transition, then `pq_required` (0x1B). Spike first: ML-DSA-65 and SLH-DSA-128s timings on the slowest supported phone, op-size growth | Large | Q3, Q4, Q5 |
| **4** | Suite 0x02 for RPK seals (X-Wing + FrodoKEM-976 via HPKE PSK), Kit upgrade flow, delete suite-0x01 backups. Spike: Frodo KATs and seeded key generation | Medium | Q6 |
| **5** | Extension channel v2 (ML-KEM-768), app accepts v1 for one cycle | Small | Q8 |
| with 3.3 | iroh built with `tls-aws-lc-rs`, PQ-only kx, `HSig` membership proof | in the iroh work | — |

Each phase gets its own security review before release. The independent review this ADR asks for covers the designs of §4.1, §4.4 and §4.6 in particular: the PSK-mode combiner, the seed-derived ML-DSA keys, and the `pq_required` grandfather rule.

**Docs to change when each phase lands:** CRYPTO §2 (suite table), §3 (keys), §4 (sealed kinds 0x16, 0x17; suite 0x02), §6.4 (op v2), §8.4–8.5 (pairing v2), §10 (extension v2), §14 (decisions), §15 (vectors); ADR 0003 §5 (admin rotation replaces the accepted limit); ADR 0009 §2 (no session key); THREAT_MODEL (quantum section, §4.8 wording).

## 7. Questions for the owner
1. **Pairing with an old peer:** after Phase 1, should a v2 device refuse to pair with a v1 device, both as sponsor and as joiner? *Recommend yes.* Both devices are in your hands, so updating is the fix, and an unsealed Welcome is the gap we are closing.
2. **Existing vaults paired before Phase 1:** should Keylet offer or force a VK rotation once Phase 1 ships, to cut off anything a recorded old pairing could reveal? *Recommend no prompt.* Breaking an old pairing costs at least about 2^52 quantum discrete logs, Phase 3's admin rotation replaces the ASK those Welcomes carried, and the next device removal rotates VK anyway. Add a "Rotate vault keys" button in Settings for people who want it now.
3. **Which ops carry ML-DSA:** every op (about 3.3 KB each; a 5 000-login import adds about 16.5 MB), or only ops that give power (device, key, admin ops, exports, membership) with Ed25519 kept for item edits? *Recommend every op.* A forged item edit by a quantum-equipped former member could plant phishing URLs or replace passwords. One rule is simpler to get right than two, and compaction keeps storage bounded.
4. **Admin key algorithm:** Ed25519 + SLH-DSA-SHA2-128s (hash-only, 7.9 KB signatures, slow signing), Ed25519 + ML-DSA-65 (fast, lattice), or all three? *Recommend Ed25519 + SLH-DSA-128s* (128f if the spike shows signing over 2 s). The root of trust should not depend on structured lattices, given the 2026 news, and admin ops are rare.
5. **Devices that never update:** once every other device is ready, should `pq_required` turn on automatically, with a not-updated device shown "Needs an update" and blocking it until it updates or is removed? *Recommend:* yes, turn it on automatically when all active devices are ready, and after 90 days of one device lagging, prompt the owner to update or remove it. Never remove it automatically.
6. **FrodoKEM:** (a) add FrodoKEM-976 to the Recovery seals (suite 0x02)? *Recommend yes.* (b) Also add it to device keys? *Recommend no:* those seals sit under OLK as well, or travel once, and it would add 15.6 KB to every device record and Hello. (c) To upgrade, should the person make a new Recovery Kit (print again) or type the current Kit once? *Recommend a new Kit.* It reuses the tested two-phase flow, and asking people to type a Kit they rarely use is the moment they find it lost, which is better found now.
7. **Desktop TLS:** switch Windows/Linux from rustls+ring to aws-lc-rs in Phase 1 for X25519MLKEM768, accepting aws-lc's C build and its larger binary? *Recommend yes.* It is the only way to PQ TLS in rustls 0.23 today, and the same provider is needed for iroh. If the Windows build tooling is a blocker, ship Phase 1's pairing fix alone and follow with this.
8. **Extension channel:** build the ML-KEM hybrid (Phase 5, with the unaudited `@noble/post-quantum 0.7.1`), or document it as out of scope because the channel never leaves the machine? *Recommend building it, last.* It is small and keeps "every key exchange in Keylet is hybrid" true and simple to state. Accept v1 for one release cycle.
9. **Lengthen the Recovery Key to 256 bits?** *Recommend no:* Grover on a 128-bit key is not a plausible attack (§4.6), and a longer Kit is harder to keep and type.

## Sources
- Eaton, Stebila, "The 'Quantum Annoying' Property of Password-Authenticated Key Exchange Protocols", PQCrypto 2021.
- Gidney, "How to factor 2048 bit RSA integers with less than a million noisy qubits", arXiv 2505.15917 (2025).
- Pinnacle architecture: https://arxiv.org/abs/2602.11457 ; revisions summarised at https://postquantum.com/post-quantum/pinnacle-architecture-break-rsa-2048-critical
- Google Quantum AI ECDLP estimate: https://arxiv.org/abs/2603.28846 , https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/
- BSI on Classic McEliece (Oct 2026): https://postquantum.com/security-pqc/classic-mceliece-key-recovery-bsi/
- RFC 9180 (HPKE, PSK mode); FIPS 203/204/205; draft-connolly-cfrg-xwing-kem; draft-ietf-cose-dilithium.
- Crates checked on crates.io 2026-12-07: `ml-dsa 0.1.2`, `slh-dsa 0.2.0`, `frodo-kem 0.1.0`, `frodo-kem-rs 0.10.0`, `libcrux-ml-dsa 0.0.12`, `hpke 0.15.1/0.15.2`, `rustls 0.23.46`, `iroh 1.6.0` (default `tls-ring`; `pq-only-key-exchange` example); npm `@noble/post-quantum 0.7.1`.

**Owner answers, 2026-12-07:** all nine questions answered as recommended above. Next: an independent security review before any code.

## Review, 2026-12-07
Independent adversarial review of this ADR before any code, by a reviewer who did not write it. Read with CRYPTO (all), ADR 0003 (§2, §5, §6, §9, §11–§14), 0006, 0007, 0008, 0009, 0010, 0011, the code in `keylet-crypto`, `keylet-pair`, `keylet-sync`, `keylet-vault`, `keylet-ext`, `keylet-ffi::pairing`, `keylet-platform::quick`, and `core/Cargo.lock` / `web/desktop/src-tauri/Cargo.lock`. Crate versions and advisories were checked live on crates.io, npm and the RustSec database on 2026-12-07.

**Verdict.** The direction is right and the priorities are right: seal the Welcome first, then hybrid signatures with a fresh admin key, then FrodoKEM for the long-lived backup. Eight issues block, all now written into the design text above (marked "review fix Bn"). The owner's nine answers stand, with two refinements (Q2 and Q8 below) and three new questions (O1–O3).

### What was checked, point by point
1. **Pairing.**
   - *Key binding:* against anyone without the code, `DKPK_joiner` is bound by CPace key confirmation: the Hello is inside the AEAD channel keyed from `K` with `aad` over `T`. Holds for the QR (BLE) and 6-word (LAN) paths, which share the state machine. **The SAS did not bind it** against someone who saw the code: the displayer's Hello is chosen after the scanner's, so a man in the middle grinds 2^24 Hellos in seconds (pre-existing in ADR 0003 §9, but this ADR relied on it). Fixed by B2.
   - *AAD:* the draft's `ctx_aad` held `vault_id`, which the joiner can't know before opening (`welcome_vault_id` reads it from the Welcome). Fixed by B1.
   - *Cost of breaking CPace:* "one discrete log per guess" is right, and per session (the generator hashes `sid`), so recorded sessions don't share work. The LAN leak of the first word is right (2^51.7 left). Two corrections, now in §4.1: the 6-word code never runs over BLE, and a Grover-over-Shor attacker needs about 2^26 sequential coherent discrete logs, not 10^8 machine-years. Still far out of reach; the fix stays priority 1 for exactly this reason.
   - *Downgrade:* safe if enforced locally. The version (Hello key 6) is inside the authenticated channel and covered by `T_final`; the QR bit only saves a round trip. An attacker without the code can't change either. Rules P1-1 to P1-4 below make it testable.
2. **Hybrid signatures.**
   - *Seed-derived ML-DSA:* sound. Shor gives the Ed25519 scalar (`SHA-512(seed)[0..32]`, clamped), not the seed; HKDF-SHA-256 with its own label and `vault_id` salt is properly separated from Ed25519's SHA-512 use of the seed. **But** it inherits every past *classical* exposure of the seed. The Apple development stopgap kept the 96-byte blob in a `0600` file next to the vault (ADR 0003 §1), which Time Machine or a folder copy can carry. A fresh random ML-DSA seed would heal such an undetected exposure once the switch is on; a derived one can't. Owner question O1.
   - *Combiner:* a proper AND. Both halves sign the same labelled message including `alg`; v2 labels differ from v1; policy, not the `alg` byte, decides what is required. No stripping path.
   - *Fresh admin key:* the reasoning (old ASK seed went through every Welcome) is right. The delivery had three holes: a later old-style password change could orphan the ASK2 wraps, concurrent rotates had no winner rule, and a not-updated device would ignore the rotate. Fixed by B6. The claim that a forged rotate "never takes effect" holds only against forgers who don't know the password; with the key-op "counts" rule that leaves only active devices, which already hold ASK. Corrected in §4.4.
   - *Cutoff:* the draft's `s_X` ("highest seq at that point", active devices only) was unsafe in two ways: removed devices had no cutoff, and honest Ed25519-only edits written before a device heard of the switch were voided. Fixed by B7. After B7, old mailboxes, old epochs and records before the cutoff give a forger nothing new: validity depends on the author's seq and signature, never on which mailbox or epoch carried it, and Ed25519-only records from sync are dropped.
   - *Missing object:* mailbox segments are Ed25519-signed and carry version vectors; added to the HSig list (B5).
3. **Crypto-agility.** No path lets an attacker choose the suite: Sealed and Envelope bind `suite` in the AAD header, and HSig's `alg` is inside the signed message and checked against policy. "Old suites readable forever" is safe for *decryption* (backups). For *signatures*, "readable forever" is safe only with B7's per-author cutoff covering every device ever known, plus the drop rule; that is now the rule. The published capability record the rules depend on did not exist (B3).
4. **FrodoKEM via HPKE PSK mode.** Correct as a triple hybrid. RFC 9180's schedule computes `secret = LabeledExtract(shared_secret_xwing, "secret", psk)`; with HMAC as a dual PRF (the assumption of the HPKE analysis by Alwen et al., Eurocrypt 2021), the key is secure if either the X-Wing secret or the PSK is. `psk_id = SHA-256(ct_f)` enters `key_schedule_context`, and `psk` binds `ct_f` and FPK, so the Frodo ciphertext can't be swapped; `suite 0x02` is in the AAD header. Frodo's own FO transform makes `ct_f` non-malleable. Cost figures are right for round-3 FrodoKEM-976. Two gaps: who may publish FPK (B8), and which Frodo variant (§4.6, spike rule P4-2).
5. **Extension channel and TLS.**
   - *ML-KEM add-on:* correct. `th` is already the HKDF salt (`keylet-ext::schedule`), so adding `kem_pk`/`kem_ct` to `th` and `ss` to `ikm` binds them, and `open2.conf` confirms the whole key. Authentication is unchanged (statics + SAS), as stated.
   - *Overstated:* Q8's "every key exchange in Keylet is hybrid" is not true after Phase 5 either: CPace stays classical (quantum-annoying only), quick unlock uses ECIES/RSA, TLS keeps classical fallback groups for old proxies. Say instead: "every key exchange that carries vault secrets over a network is hybrid or behind a hybrid seal."
   - *TLS:* correct that only metadata is at stake. rustls 0.23.46 already contains the RUSTSEC-2026-0349 downgrade fix; the `tls12` feature undercuts the gain (§4.5). aws-lc-sys 0.47 (via aws-lc-rs 1.19.0) is past every listed aws-lc advisory.
6. **What can't change.** Honest. Passkeys: right, the site's algorithm. Secure Enclave and Windows Hello: right that a symmetric, hardware- or credential-bound layer sits in front (the DPAPI layer exists, `keylet-platform::quick`). Two precisions for THREAT_MODEL: name exactly which file holds the ciphertext and which store holds the public key, since the argument needs at least one of them inside OS protection; and on Windows the DPAPI layer is only as strong as the Windows sign-in secret. SSH keys were missing; added to §4.8.
7. **Crates.** All pinned versions exist: `ml-dsa 0.1.2` (2026-10-31), `slh-dsa 0.2.0` (2026-12-03, after rc.1–rc.5 since Nov 2025), `frodo-kem 0.1.0` (2026-04-28), `frodo-kem-rs 0.10.0`, `libcrux-ml-dsa 0.0.12`, `hpke 0.15.1` (0.15.2 out 2026-11-26), `rustls 0.23.46` (0.23.48 current), `aws-lc-rs 1.19.0`, `iroh 1.6.0`, `@noble/post-quantum 0.7.1` (README: self-audited at 0.6.1, no independent audit). The RustCrypto `slh-dsa` and `frodo-kem` READMEs say "never been independently audited". `ml-dsa` had a timing advisory (RUSTSEC-2025-0144, decomposition) fixed in rc.3, which shows the class of bug to test for. **Constant time:** the ADR makes no constant-time claim, and none can be made for these crates without measurement. SLH-DSA is naturally safe (secret data only goes through hashes; tree indices come from the public message). ML-DSA (rejection loop, decomposition) and FrodoKEM (error sampling, the FO comparison) are where timing leaks live: rules P3-6 and P4-3. JavaScript can't promise constant time at all; acceptable for a local-only channel. New finding: `curve25519-dalek 5.0.0` is under RUSTSEC-2026-0620 (AVX-512 backend); not triggered by any build here, bump anyway (§4.4 crates).
8. **What the ADR missed.**
   - Mailbox segment signatures (B5). The published version record (B3). RPK/FPK publication (B8). SSH keys (§4.8).
   - `p256` in `keylet-import` and `keylet-ffi` is test-only (passkey verification in `#[cfg(test)]`).
   - The `.keylet` export and Bitwarden imports are symmetric (Argon2id, XChaCha20, AES-CBC+HMAC): unaffected.
   - The agent channel has no cryptography (confirmed in `keylet-agent`, `keylet-agent-host`); §4.3 is right that ADR 0009 §2's "paired session key" is wrong.
   - The server sees only opaque blobs and token hashes; its exposure is §4.5's metadata.
   - Backups have no sender authentication (HPKE base or PSK mode): any current member can write one with BWT. Pre-existing and not quantum-specific; noted, not changed.

### Blocking fixes (each written into the design text above)
- **B1** (§4.1) Welcome and joiner-record `ctx_aad` use only values both sides know: device ids from the Hellos and `T_final`. No `vault_id`.
- **B2** (§4.1) Commit-then-reveal Hellos with a fresh nonce, so the SAS can't be ground.
- **B3** (§4.7 rule 3) A signed, durable, monotone `device_caps` op (0x1C) as the only source of "published protocol version and suites".
- **B4** (§4.4 A) `device_pq_bind` is a v1 op with an ML-DSA proof of possession in its body, until every device is v3.
- **B5** (§4.4 A) Mailbox segments are HSig-signed after the switch; equivocation compares Op bytes, not signature bytes.
- **B6** (§4.4 B) `admin_rotate` is a password change to the same password carrying both admin wraps; gated on all devices at v3; highest-key winner; admin key chain; no `admin_rk_wrap` in the op.
- **B7** (§4.4 C) `pq_required` lists every known device (absent = 0), `s_X = f_X − 1`, names `H(APK2)`, maximum over several, Ed25519-only records from sync dropped without flagging.
- **B8** (§4.6) FPK/RPK published only by an admin-signed op; FPK in the export; salted FrodoKEM, not eFrodoKEM.

### Accepted risks
- **R1. Pre-quantum window.** Before `pq_required` reaches a device, a quantum forger holding a past vault key can still forge device ops. The design is safe only if the switch lands everywhere before such a machine exists. That is the ADR's premise, and the reason Phase 3 should not slip.
- **R2. Irreversible side effects.** A forged `device_add` that counted before the switch arrived can already have received a `vk_grant`. Retraction voids the add but can't recall the key. Same window as R1.
- **R3. Bind race.** A forger who binds a device's `DPK_pq` first forces that device to re-pair (DoS, never a key). Same window as R1.
- **R4. Old recorded pairings** (Q2): breaking one gives that epoch's VK, the old ASK and `pw_verify` (an offline Argon2 test of the master password). The old ASK dies with Phase 3; the VK lives until the next rotation, which Phase 3 rule P3-9 now provides.
- **R5. Unaudited PQ crates.** Each sits under an audited classical half, so a bug costs PQ protection only, never today's security. Exception to watch: a *panic* or memory-safety bug in a PQ decoder would hurt everyone; fuzz rules below.
- **R6. Recovery Key at 128 bits** (Q9): agreed. Multi-target Grover over many harvested backups lowers the work to about 2^64 / √(number of targets), still far out of reach.

### Rules and tests the build must have
**Phase 1 (pairing v2, TLS).**
- P1-1. A v2 device never sends an unsealed Welcome and never accepts one. The sealing happens in `keylet-pair` or `keylet-vault`, not in the platform glue. Test: a v1 frame 1 (raw Welcome CBOR) is refused by a v2 joiner; a v2 sponsor has no API that sends a raw Welcome.
- P1-2. A peer Hello without key 6 = 2, or without the nonce (key 8), aborts with "Update Keylet on the other device". Tests both roles, both directions.
- P1-3. Commit check (B2): a `helloB` that doesn't match `commit` aborts. Test: a MITM harness that knows the code and tries to match the SAS succeeds only at the expected 2^-24 rate (statistical test on a shortened SAS), and the old order is shown grindable in a regression test.
- P1-4. The sponsor validates `DKPK_joiner` (X-Wing public key length, and the ML-KEM encapsulation-key modulus check of FIPS 203) before sealing. Test with an invalid key.
- P1-5. `ctx_aad` vectors for 0x16 and 0x17 in `core/vectors/`; a Welcome sealed for session A doesn't open with session B's `T_final`, or with the device ids swapped.
- P1-6. Desktop TLS: X25519MLKEM768 negotiated against Caddy (integration test logs the group); `tls12` removed or justified; `rustls ≥ 0.23.46`. Android TLS checked and the result written into §4.5.
- P1-7. The pre-auth frame cap (`PRE_AUTH_MAX`) is raised to fit the sealed record frame (about 1.2 KB more), and nothing else.

**Phase 2 (agility groundwork).**
- P2-1. `device_caps` (B3): authored only by the device about itself, monotone, last-by-seq wins. Tests: a lower version is ignored; caps from a removed device past its cutoff are void; every replica computes the same "all active devices ≥ v" answer.
- P2-2. `alg ‖ bytes` keys and multi-key device records decode on old devices as preserved unknown keys (round-trip test with today's decoder).
- P2-3. Op `v = 2` is never written while any active device lacks caps ≥ 3. Test: a mixed-version vault keeps writing v1; a v1 replica fed one v2 record shows the stall, proving the gate is needed.
- P2-4. Verifier policy is a table (object type × state → required `alg`), never read from the signature. Test: every object type with a downgraded `alg` byte is refused once policy requires more.

**Phase 3 (signatures).** Spike first: ML-DSA-65 and SLH-DSA-128s/128f sign and verify times on the slowest supported phone, op-size growth on a 5 000-login import, and timing-variance checks.
- P3-1. ML-DSA keys: FIPS 204 ACVP vectors plus a cross-check against `libcrux-ml-dsa` on random seeds; SLH-DSA: FIPS 205 ACVP vectors plus a cross-check against a second implementation (`fips205 0.5.0`); vectors for the HKDF derivations of `ξ`, ASK2's halves and every HSig label.
- P3-2. HSig: both halves required; stripped, swapped, truncated or `alg`-changed signatures refused; the Ed25519 half of an HSig doesn't verify as a v1 signature for any v1 label.
- P3-3. Bind (B4): a bind without a valid proof of possession is void; two binds void each other and the device shows "Pair this device again".
- P3-4. `admin_rotate` (B6): a later password change without the ASK2 wrap is not applied by a device holding APK2; concurrent rotates converge on one APK2; a rotate by a removed device is void; a rotate whose wrap opens to another key raises the alert; a v2 device in the vault blocks authoring.
- P3-5. `pq_required` (B7): a property test with a quantum-forger model (it may sign any Ed25519 message): forged device ops, key ops, password changes, purges, wipes and segments at every seq, for active, removed and unknown devices, in old and new mailboxes and epochs, before and after the switch arrives. After the switch, no forged record counts on any replica, honest Ed25519-only edits written before the switch all survive, and every replica converges.
- P3-6. Timing: dudect-style tests on ML-DSA signing (secret-dependent rejection paths) on the release build of each target.
- P3-7. Fuzz the HSig, bind, rotate and `pq_required` decoders (no panic, no allocation bigger than the input allows).
- P3-8. Every switch is authored only at a master-password unlock (it needs ASK2); "automatic" in Q5 means "at the next such unlock".
- P3-9. The device that authors `admin_rotate` also rotates VK in the same transaction (ADR 0003 §12), so the VK delivered in any pre-Phase-1 Welcome stops covering new data. No extra prompt: the password is already typed. This refines Q2's answer without changing it.

**Phase 4 (Recovery backup).** Spike first. *(Built 2026-12-13; see "Phase 4 build notes" at the end for what each rule became.)*
- P4-1. FrodoKEM KATs from the reference implementation; deterministic key generation from an HKDF seed of RK, with vectors.
- P4-2. The variant is salted FrodoKEM-976-SHAKE (B8); length checks use the crate's constants and are tested with one byte more and less.
- P4-3. Decapsulation's FO comparison and error sampling are constant time (code read plus a timing test).
- P4-4. Suite 0x02 vectors in `core/vectors/` (Frodo ct, X-Wing enc, PSK and `psk_id`, final ciphertext). Opening tests: swapped `ct_f` between two boxes, `suite` byte changed to 0x01, truncated `ct_f`: all refused.
- P4-5. FPK publication needs an admin signature; a device-signed one has no effect.
- P4-6. A v3 device refuses suite 0x02 cleanly ("update to restore"), and never writes a 0x01 backup once FPK is published.

**Phase 5 (extension channel v2).**
- P5-1. Vectors shared by Rust and the TypeScript side for `open` v2 / `open2` with `kem_pk`/`kem_ct`; `th` includes both and the `keylet/v2/ext` labels.
- P5-2. Tampering with `kem_pk` or `kem_ct` fails `open2.conf`.
- P5-3. After the one-cycle window the app refuses `v: 1`; the extension never falls back to v1 on its own.
- P5-4. `@noble/post-quantum` pinned exactly, its ML-KEM checked against FIPS 203 vectors in the extension's test suite.

**iroh (with 3.3).** PQ-only `kx_groups`; a test that a classical-only peer is refused; the membership proof is HSig.

### Questions only the owner can answer
- **O1. ML-DSA device key: derived or fresh?** Derived from the Ed25519 seed (as accepted) needs no keystore change, but carries over any past exposure of the seed, such as the Mac development stopgap file. A fresh random seed costs one keystore write per device and heals such exposure once the switch is on. *Reviewer recommends fresh.* If you keep derived, any device whose keys ever lived in the stopgap file must be paired again before the switch.
- **O2. Bundle a VK rotation with `admin_rotate` (P3-9)?** *Reviewer recommends yes;* it is the one step that actually retires what old recorded pairings could reveal, and it needs no extra prompt.
- **O3. Rotate the admin key again after every device removal?** Without it, a device removed after the first rotation keeps ASK2 and the ADR 0003 §5 removal-DoS limit returns for it. With it, each removal costs the remover one Argon2 run per remaining device (about 0.5 s each). *Reviewer recommends yes, once Phase 3 is built.*

**Owner answers to the review, 2026-12-07:** O1 fresh random ML-DSA device key (not derived from the Ed25519 seed). O2 yes, rotate the vault key as part of `admin_rotate`. O3 yes, rotate the admin key again after every device removal.

## Phase 1 build notes (2026-12-07)
Built as specified, with these clarifications and deviations. Each is reflected in CRYPTO §4 and §8 and ADR 0003 §9.
- **Labels.** "Labels moved to `keylet/v2/pair/…`" is applied to everything that changed: the Hello signature (`keylet/v2/pair/hello`), the commitment, the SAS (`keylet/v2/pair/sas`) and the sealed AADs. CPace, `K`, `T`, the confirmation tags and the channel keys keep their v1 labels on purpose: a v1 peer then completes CPace and reaches the Hello, where it gets the "Update Keylet on the other device first" refusal (P1-2) instead of a "wrong code" failure. Moving them would buy no security (`T_final` and the SAS already separate the versions) and would make the refusal impossible to show.
- **Hello key 7** is reserved and must be absent (the ADR names keys 6 and 8 only). A peer version above 2 gets its own message, "Update Keylet on this device first".
- **Joiner record.** On the LAN transport it used to travel as a plain TCP frame *outside* the CPace channel, not inside it as §4.1 says. It now goes through the handshake (`send_record`, kind 0x17, the joiner's next channel frame), and the sponsor's `confirm` refuses to send a Welcome until the record arrived.
- **Old sponsors on the LAN.** A v1 displayer never speaks after msg3, so a v2 joiner would only time out. Discovery therefore gained a `KEYLETPAIR2` probe beside `KEYLETPAIR1` (ADR 0003 §9): a v2 sponsor answers both, and a joiner that hears only v1 answers for 3 rounds stops with the update message. Like the QR flag, the probe only lets a device refuse earlier; nothing is relaxed by it.
- **P1-7.** The pre-auth cap (8 KiB) already fits every v2 frame with room to spare (the largest, a sealed Welcome with RPK, is under 3 KiB), so it is unchanged; a test checks the real sizes against half the cap.
- **P1-6.** The desktop now uses rustls 0.23.46 with aws-lc-rs 1.19.0 (aws-lc-sys 0.47.0), groups X25519MLKEM768, X25519, P-256, P-384 in that order, and TLS 1.3 only for the sync client. The rustls `tls12` feature stays, for the website-icon client only (sites that still speak TLS 1.2 only; no Keylet data). Tested at the config and ClientHello level (hybrid share first, TLS 1.3 only); negotiation against a real Caddy and logging the negotiated group are not done (reqwest exposes no negotiated group) and remain for the release check.
- **Q7.** aws-lc-sys 0.47 builds with the cc crate (no cmake) and, on Windows, a prebuilt NASM (`prebuilt-nasm`), which removes the original reason for ring. The Windows and Linux builds themselves were not run here (macOS only).
- **`curve25519-dalek` 5.1.0** belongs to §4.4 (Phase 3), not Phase 1, so it is not bumped here; the tree stays on 5.0.0, which is affected only by an AVX-512 build no script here makes.

## Phase 2 build notes (2026-12-07)
Built as specified (§4.7, B3, P2-1 to P2-4), with these clarifications and deviations. Formats are in CRYPTO §6.3 and §6.4, vectors in `core/vectors/agility.json`.
- **What exists.** `keylet-crypto::agility`: signature blocks `alg ‖ sig` (0x01 verifies; 0x02 and 0x03 parse at their exact lengths and fail as unsupported until Phase 3), the message `label_v2 ‖ alg ‖ SHA-256(content)`, algorithm-tagged keys `alg ‖ bytes` (key algs 0x01 Ed25519, 0x02 ML-DSA-65, 0x03 SLH-DSA-128s, 0x10 X-Wing, 0x11 FrodoKEM-976; unknown kept opaque), and the policy table over every object type of §4.4 (P2-4). `keylet-sync`: `device_caps` (0x1C), op v2 behind the gate, device-record keys 7 and up, and the caps table (`Engine::device_caps`, `supports`, `devices_supporting`, `all_active_at_least`, `op_write_version`, `write_suite`, `write_sig_alg`). FFI: `DeviceSummaryRecord.protocol` and `devices_supporting` / `devices_lacking(CapabilityRecord)`.
- **Protocol numbers.** 1 = every build before Phase 2 (implied when nothing is published), 2 = this build, 3 = the first build that verifies hybrid blocks. The op v2 gate is protocol ≥ 3 (P2-3), so Phase 2 devices read op v2 (with an Ed25519 block) but in practice still write v1. That is intended: read support ships first (§4.7 rule 4).
- **P2-2's premise was wrong for today's builds.** The pre-Phase-2 decoder takes `device_add` only as an exact 6- or 7-key map, so it *drops* an add with key 7 (the device never becomes known there); it does not preserve unknown keys. Phase 2 is the first decoder that keeps them. So key 7 and up (including Phase 3's `DPK_pq`) may be written only once every active device has published protocol ≥ 2 (`Capability::RecordKeys`). The test shows both sides.
- **Key 7 is a list.** §4.4 A says "new body key 7 = `DPK_pq`". Phase 2 makes key 7 the multi-key list of §4.7 rule 2 (`[alg ‖ key]`, one per `alg`), and Phase 3 puts `0x02 ‖ DPK_pq` in it. Keys 1–3 stay untagged for old readers; integer keys ≥ 8 are preserved.
- **Splitting a SignedOp.** By the CBOR length of `Op_bytes`; it is v2 only if it parses completely as v2, otherwise it is split as v1 exactly as before, so "signed but doesn't decode: counted, no effect" (ADR 0003 §2) still holds.
- **`device_caps` details.** Counts under the strict (key-op) rule: trusted author with the DPK used, seq ≤ `cut_all`. The body accepts and keeps integer keys ≥ 3, so a newer build's caps still count here. A device publishes at vault creation, at join and at the first save after an upgrade or a change; it never authors a lower protocol than it already published. Never compacted (compaction folds item ops only).
- **Suites.** Envelope and Sealed already carry their suite byte and only 0x01 exists, so sealing isn't rewired; `write_suite()` (the newest suite this build and every active device open) is the function a second suite will use.
- **Other signatures** (export, Hello, membership, control messages, mailbox segments, admin signatures) keep their v1 form until Phase 3; Phase 2 adds the table they will be checked against.
- **Not wired yet (follow-ups, nothing in the ADR or review asks for it in Phase 2):** ADR 0008's "Can't receive Lock all yet" still comes from the v2-segment confirmation (it could also treat `Capability::LockAll` as confirmed); ADR 0010 §4's "N devices have not updated" and ADR 0011 §7's old-device notice can now use `devices_lacking(HistoryPurge / ItemTypes)`. A device that published nothing is reported as lacking, which is the honest answer for builds from before Phase 2.

## Phase 3 spike results (2026-12-07)
Code in `spikes/0013/pq-sig/` (its own Cargo workspace, not a member of `core/`, never built or shipped by the product; see its README). Measured on an Apple M2 Mac (macOS 27.2), release build with LTO; tests in debug. No phone was available, so phone numbers are **estimates** (mid-range Android or older iPhone ≈ 3× slower than an M2 core, the slowest supported Android at minSdk 30 ≈ 10×). Measuring on real devices is build rule P3-10.

### Crates (checked on crates.io and RustSec 2026-12-07)
| Crate | Version | Role | Vectors | Notes |
|---|---|---|---|---|
| `ml-dsa` | `=0.1.2` (2026-10-31) | ML-DSA-65, product | NIST ACVP ML-DSA-65: keyGen 25/25, sigGen 75/75 (15 external-μ-with-rnd cases have no public API; covered by sigVer), sigVer 45/45 (36 expected rejections) | RustCrypto, unaudited. `no_std`. Constant-time NTT, division and decomposition by design; one past advisory (RUSTSEC-2025-0144, timing in decomposition, fixed in rc.3). Feature `zeroize` must be turned on. `sign_internal` (needed for a hedged signature with a context and our own `rnd`) is marked "may become feature-gated": pin exactly. |
| `slh-dsa` | `=0.2.0` (2026-12-03) | SLH-DSA-SHA2-128s, product | NIST ACVP 128s and 128f: keyGen 10/10 each, sigGen 28/28 each (deterministic and hedged, internal and external), sigVer 28/28 each | RustCrypto, unaudited, very new (rc.1 Nov 2025). `no_std`. Hash-only, so secret data only passes through hashes. No advisories. `default-features = false, features = ["alloc"]` doesn't compile. |
| `libcrux-ml-dsa` | `=0.0.12` | cross-check (dev only) | keys and hedged signatures byte-identical to `ml-dsa` over 64 random seeds, contexts and messages | Formally verified arithmetic; pre-1.0; four 2026 advisories, all fixed by 0.0.9. **3× faster signing** (0.20 ms vs 0.60 ms mean): the fallback if P3-10 shows imports too slow. |
| `fips205` | `=0.5.0` | cross-check (dev only) | keys from the same seeds identical; each verifies the other's 128s signatures | Claims constant-time signing. |

ACVP files: `usnistgov/ACVP-Server` `gen-val/json-files/*-FIPS20{4,5}/internalProjection.json`, fetched by `fetch-acvp.sh` (80 MB, not committed).

**Browser extension (WASM).** `ml-dsa` + `slh-dsa` verify-only, `no_std`, built for `wasm32-unknown-unknown` (`opt-level = "s"`): 24.8 KB, 9.5 KB gzipped. The extension doesn't verify vault signatures today; if it ever must, it fits in the service worker (not the content script).

### Numbers
| | Ed25519 | ML-DSA-65 | SLH-DSA-128s | SLH-DSA-128f |
|---|---|---|---|---|
| Public key | 32 B | 1 952 B | 32 B | 32 B |
| Stored secret | 32 B seed | 32 B seed ξ (4 032 B expanded in memory) | from ASK2 (64 B) | from ASK2 (64 B) |
| Signature | 64 B | 3 309 B | 7 856 B | 17 088 B |
| `HSig` block | 65 B | 3 374 B (0x02) | 7 921 B (0x03) | 17 153 B |
| Keygen, M2 | 0.02 ms | 0.17 ms (from ξ) | 10 ms | 0.17 ms |
| Sign, M2 (median) | 0.013 ms | 0.47 ms (hedged; p99 2.5 ms, max 4.9 ms: rejection loop) | 75 ms | 3.7 ms |
| Verify, M2 | 0.03 ms | 0.08 ms | 0.10 ms | 0.25 ms |
| Sign, mid-range phone (est.) | — | ~1.5 ms | ~0.25 s | ~11 ms |
| Sign, slowest phone (est.) | — | ~5 ms | ~0.75 s | ~37 ms |

Whole hybrid block on the M2: 0x02 sign 0.48 ms, verify 0.10 ms; 0x03 sign 76 ms, verify 0.10 ms.

**Memory and stack (iOS AutoFill extension).** Peak footprint over a bare process: ML-DSA keygen + sign + verify +0.33 MB, SLH-DSA-128s +0.02 MB, Argon2id iPhone parameters +34 MB, desktop parameters +269 MB. Stack: ML-DSA needs 129–136 KiB in a release build (about 256 KiB at `opt-level = 1`), SLH-DSA under 40 KiB. So signing and verifying fit the extension easily (well under its memory limit, and under the 512 KiB default stack of a secondary thread), provided the FFI call doesn't run on a thread with a smaller custom stack. The extension never authors `admin_rotate` or a removal (S7).

**Op log** (record = OpRecord prefix 24 + Envelope 49 + Op head ~62 + body + signature):
- per record: +3 310 B. A 120 / 250 / 600-byte body goes from 319 / 449 / 799 B to 3 629 / 3 759 / 4 109 B (×11 / ×8.4 / ×5);
- a vault of 500 items × 20 edits (10 000 ops, 250-byte bodies): **4.5 MB → 37.6 MB per copy**; uploaded once and downloaded by 3 other devices over the vault's life, 18 MB → 150 MB in total. Signing all 10 000 ops takes 6.2 s of CPU on the M2 (spread over the vault's life), verifying them 1.0 s;
- a 5 000-login import: +16.6 MB upload, 3.0 s of signing on the M2 (~9 s mid-range, ~30 s slowest phone, est.); 3× less with `libcrux-ml-dsa`;
- one segment signature adds 3 374 B per segment (a 4 MiB segment holds about 1 100 `HSig` records): negligible;
- **compaction** is unchanged and matters more: it folds causally stable item ops into the base, so local storage stays bounded and joiners get one signed export instead of the log. Server storage is bounded by deletion on acknowledgement, but the **64 MiB mailbox cap** (ADR 0003 §14) now holds about 17 000 `HSig` records instead of about 140 000, so a large import while a device is offline reaches it 8× sooner (build note N1).

**`admin_rotate`, 128s against 128f.** The admin signature is a small part: a rotate is a password change to the same password, so its cost is one Argon2id per remaining device with that device's parameters (M2, single-threaded: desktop 256 MiB 0.38 s, Android 64 MiB 0.09 s, iPhone 32 MiB 0.08 s) plus the VK rotation of O2. Two recipients: 0.53 s with 128s, 0.46 s with 128f; five: 1.08 s against 1.01 s; eight: 1.63 s against 1.55 s. Memory peaks at the largest recipient's Argon2 (256 MiB with a desktop recipient), the same as a password change today, whatever the SLH variant. **Decision: SLH-DSA-SHA2-128s** (alg 0x03 as assigned): its signing time is noise next to the Argon2 runs, it is far under the 2 s limit even on the slowest phone, and its signature is less than half of 128f's (it travels in every admin op and every export). 128f gets no `alg` byte.

### Hybrid combiner (prototype and tests)
`alg ‖ sig_ed25519[64] ‖ sig_pq`, both halves over `M = label ‖ alg ‖ SHA-256(content)` (Phase 2's `block_message`), the PQ half with `label` as its FIPS 204/205 context and hedged randomness; the policy table runs before any cryptography; both halves are always computed and combined with a non-short-circuit AND. 15 tests, all passing, show:
- the Ed25519 half of an 0x02 or 0x03 block, re-tagged 0x01, fails (it signed the 0x02 message), and never verifies as a v1 signature under any of the nine Ed25519 labels the device or admin key signs under today;
- once `pq_required` applies, a valid 0x01 block is refused before any cryptography, and so is garbage tagged 0x01;
- a changed `alg` byte, a truncated or extended block, or an unknown `alg` is refused at parse;
- one flipped bit in either half fails; halves from two blocks (other content, other device) don't combine;
- a block for one object never verifies as another, for all 36 pairs of device objects; admin and device blocks never cross;
- a quantum forger who holds the device's Ed25519 secret and real hybrid blocks for other contents or objects can't make a block that passes after the switch; before it, its classic block passes (R1, as accepted);
- the PoP of `device_pq_bind` binds vault, device id, DPK and `DPK_pq`, and a victim's PoP can't be reused for another device; a forger can still bind its own fresh key to a victim's id before the switch (R3, as accepted);
- two hedged signatures of one op differ and both verify (why equivocation compares Op bytes, B5);
- the eight Phase 3 labels are prefix-free and disjoint from every existing label (S8); ASK2's derivations are deterministic and separated per vault and per parameter set.

### Key storage per platform (O1: a fresh 32-byte ML-DSA seed ξ)
Store the 32-byte seed, never the 4 032-byte expanded key: FIPS 204 allows it, it costs 0.17 ms per load, and it keeps every platform record at 32 more bytes. ξ sits **with DSK, under the same protection**, because both must work while the vault is locked (receiving sync data, password changes, pairing) and both sign:
- **Mac and iOS:** a Keychain generic-password item, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, in the access group shared with the AutoFill extension, like DSK (until the team ID exists, inside the same `0600` development stopgap blob, which is exactly the exposure O1 heals once the real keychain is in use). CryptoKit on OS 26 also offers `SecureEnclave.MLDSA65` (a key that never leaves the Secure Enclave). Not chosen for Phase 3: the core signs in Rust and takes keys from the platform (ADR 0003 §10), so it would need a signer callback through UniFFI; its speed for a 5 000-op import is unknown and can't be measured on the Simulator; and it would make Apple's PQ half a different implementation from every other platform's. Owner question O4.
- **Windows:** inside the DPAPI-protected (CurrentUser) device-key file next to DSK. TPM 2.0 has no ML-DSA.
- **Android:** beside the device-key blob, each seed in its own file sealed by the same Keystore AES-256-GCM key (not user-authentication-bound, as for DSK; ADR 0004 §2, one store per vault). Android 17 adds ML-DSA to Keystore, but minSdk is 30, so a software key is needed anyway; hardware keys can come later with O4.
- **Linux:** Secret Service item with DSK.
- **Admin key:** unchanged in kind. ASK2 (32 bytes) lives only in the password-wrapped `admin_wrap2` in the header, never in a keystore; the SLH-DSA key is rebuilt from it (10 ms) when an admin op is signed.

### Re-check of §4.4 as amended (B4–B7, O1–O3)
Checked against the measurements and the owner answers, with a quantum forger who holds a past vault key and can sign any Ed25519 message, and a removed device that knows the password. Eight changes, each now written into §4.4 (marked "Spike Sn"):
- **S1 (O1 not yet in the text).** §4.4 A still derived ξ from DSK and said the blob doesn't change. Now: fresh ξ, stored with DSK, blob 96 → 128 bytes.
- **S2 (bind gaps).** The text didn't say which rule a bind counts under, nor how it relates to a `device_add` that already carries `DPK_pq`: as written, a forger could void every *new* device's key with a conflicting bind. Now: key-op rule; an admin-signed add's `DPK_pq` wins and binds for that device have no effect; a device signs `HSig` only after its own bind.
- **S3 (old joiners).** Nothing stopped a Phase 2 build from joining after `admin_rotate`; it couldn't open key 9 (ASK2) or v2 ops. Now: pairing protocol 3, joiner Hello key 7 required, Hello `HSig`-signed.
- **S4 (objects without a seq).** B5 put segments under `HSig`, but `pq_required`'s per-author seq cutoffs can't apply to segments, control messages, the membership proof, the Hello or the export, so their policy state was undefined (a forged Ed25519-only LockAll or segment VV would have passed forever). Now: `HSig` from `f_X` on; after the switch only `HSig`; an Ed25519-only segment's VV is ignored, its records judged one by one.
- **S5 (O3 vs the order-free rule; a downgrade).** Two contradictions. (a) ADR 0003 §5 lets *every* admin-signed remove count "whoever, whenever", so a device removed after the rotation to ASK_n keeps removing devices with ASK_n forever, and O3's re-rotation changes nothing unless old-key ops are limited. Now: ops signed by a superseded key count only under the key-op rule (seq, not HLC, is bounded, so back-dating fails). (b) `pq_required` was valid only while it named "the winning APK2", so the first O3 rotation after the switch would have voided it and silently re-allowed Ed25519-only records: a downgrade a forger could wait for. Now: any key on the winning chain from APK2 on. The chain's winner rule is spelled out.
- **S6 (dual signing is dead text).** "Admin ops are signed by both the old ASK and ASK2 during the transition" served no reader, because `admin_rotate` is gated on every device at v3. Dropped; instead, admin signatures under APK2+ are 0x03 only from the first rotate on. That ends admin forgeries (adds, removes, password changes, purges, wipes) at the first rotation rather than at the switch, narrowing R1 to device-signed records.
- **S7 (O2 + O3 together, and concurrent removals).** A removal now authors `device_remove`, one VK rotation and one `admin_rotate` in one transaction at one password unlock (about 1 s for five recipients on an M2). Concurrent removals could leave a removed device holding the winning ASK_n (the winner wrapped for a device the other remover removed); the ADR 0003 §12 taint rule now covers the admin key, re-rotating at the next password unlock. Never in the AutoFill extension.
- **S8 (labels).** The Hello label of Phase 1 (`keylet/v2/pair/hello`) is a prefix of the commitment label and would have been reused by an `HSig` Hello; messages of different fixed lengths can't collide, but nothing guaranteed it. Now: a closed, tested, prefix-free label set; the Hello's is `keylet/v3/pair/hello-sig`.

What holds, checked: B4's PoP binds every field it must (tests); B7's cutoffs (every known device, `s_X = f_X − 1`, maximum over several switches, Ed25519-only records from sync dropped without flagging) leave a forger nothing at any seq, in any mailbox or epoch, once S4 covers the seq-less objects; B6's "a forged rotate never takes effect without the password" holds, and with S5 a removed device's rotate and its removes are both void; the gate on caps protocol ≥ 2 (record key 7) and ≥ 3 (op v2, `admin_rotate`, `HSig`) is consistent with S2, S3 and S6 (no reader is ever asked to verify an algorithm it didn't publish). Remaining accepted risks are R1–R3 (now narrower: admin forgeries end at the first rotation) and R5.

### Build notes and new rules
- **P3-10.** Before release, measure on the slowest supported iPhone and Android phone (release build): ML-DSA-65 sign and verify, SLH-DSA-128s sign, a 5 000-op import, and ML-DSA's stack depth inside the AutoFill extension. If the import exceeds 10 s on the mid-range target, switch the ML-DSA implementation to `libcrux-ml-dsa` (same bytes, 3× faster signing) or sign imports in the background with progress.
- **P3-11.** Tests for S2 (a bind for a device whose add carried `DPK_pq` is ignored), S4 (Ed25519-only segment, LockAll, membership, export after the switch: refused, records still applied), S5 (old-key remove by a device removed after rotation N: void; `pq_required` survives an O3 rotation), S7 (concurrent removals converge and the taint rule re-rotates).
- **P3-6 method.** ML-DSA signing time varies 30× with the rejection loop (public by design); a dudect test must compare keys at equal iteration counts (fixed `rnd` and message, so each sample's loop count is reproducible), not raw signing times.
- **N1.** Raise the default mailbox cap with Phase 3 (64 MiB holds about 17 000 `HSig` records), or make the uploader hold back records past the cap until readers acknowledge. Not a security issue.
- The spike's `Alg::Ed25519Slh128f` (0x04) is spike-only and not assigned.

### Verdict
**Phase 3 is ready to build**, with S1–S8 as written into §4.4 and rules P3-10 and P3-11. *(Superseded by the re-check below: not approved until C1–C10, P3-13 and O5.)* The crates pass the official vectors and agree with second implementations; the costs are acceptable (×8 op size, sub-millisecond device signatures, 75 ms admin signature, admin rotation dominated by the Argon2 runs a password change already pays); the combiner can't be stripped, downgraded or moved across objects. What is not done: timings on real phones (estimates only, with a 25× margin on the one threshold that mattered) and the dudect test (P3-6).

### Question only the owner can answer
- **O4. Hardware-held ML-DSA keys later?** Apple OS 26 can keep an ML-DSA-65 key in the Secure Enclave, and Android 17 in Keystore. That would make the PQ device key non-exportable, the strongest form of what O1 asked for, at the cost of a signer callback through the FFI, unmeasured signing speed (imports), and a platform-specific PQ implementation. *Recommend:* ship Phase 3 with the 32-byte seed in the existing device-key store on every platform, and revisit after P3-10 measures the Secure Enclave on a real device.

**Owner answer O4, 2026-12-07:** ship Phase 3 with the stored 32-byte ML-DSA seed (Keychain / DPAPI / Keystore-wrapped / Secret Service); measure Secure Enclave and Android 17 Keystore ML-DSA on real devices, then decide on hardware-held keys.

## Re-check of §4.4, 2026-12-07
Independent adversarial re-check of §4.4 as amended by B4–B7, O1–O3 and the spike's S1–S8, before any Phase 3 product code, by a reviewer who wrote none of it. Read with ADR 0003 (§1, §2, §5, §6, §11–§14), ADR 0008 (with its build notes), ADR 0010, CRYPTO §5, §6 and §15, the spike (`spikes/0013/pq-sig/`: `lib.rs`, `tests/hybrid.rs`) and the current code (`keylet-crypto::agility`, `keylet-sync` `engine.rs` `wipe_order`/`wipe_orders_in`, `op.rs` `is_device_op`, `registry.rs`). Attacker models: a quantum forger who can sign any Ed25519 message (so it also holds the genesis ASK, and every past member's keys and old OLKs) but can't forge ML-DSA or SLH-DSA; a removed device that knows the master password and holds ξ; a malicious server.

**Verdict.** The building blocks are sound: the combiner, the labels, the bind's proof of possession, the cutoff idea of B7 and the measurements. The **admin-chain and registry rules added by S5–S7 are not**: S5 is circular (no unique answer under concurrent removals), S6's central claim ("admin forgeries end at the first rotation") is false as written, the chain can be re-routed after the fact, and a password change racing a rotation can leave the vault with no holder of the current admin key. Ten blocking fixes, C1–C10, are written into §4.4 (marked "Re-check Cn"). C4 and C5 replace rules rather than patch them, so **Phase 3 is not approved to build** until a model of the new registry passes P3-13 in the spike and a short focused re-check confirms C4–C5.

### What was checked, point by point
1. **Can a quantum forger get a forged op accepted?**
   - *Before the first rotation* (R1, accepted): yes, anything a member can sign: adds (→ `vk_grant`), removes, password changes, purges, wipes, LockAll, `wiped`, segment VVs, and **`vk_rotate`** as an active device, which makes honest devices write under a key the forger chose. R1 understated this; it is a loss of **confidentiality** for data written in the window, not only integrity (R1 reworded below).
   - *Between the first rotation and the switch:* S6 claims admin forgeries end. As written they didn't: (a) the policy table accepts 0x01 under APK2's Ed25519 half (fixed by C1); (b) S5 lets a genesis-key admin op in a forged Ed25519 record of an active device count under the key-op rule (fixed by C3 + C4: such ops must be carried by the next rotate or sit in an `HSig` record); (c) a forged first rotate with a huge HLC wins step 0 and hands the forger the "current" key (fixed by C2). With C1–C4, admin forgeries end at the first rotation. Device-signed records stay forgeable until the switch reaches a device, narrowed by C7 to authors that haven't yet written an `HSig` record and to seqs a replica hasn't received.
   - *`device_add` for a new device:* before the first rotation a forged add with a lower HLC could install the forger's `DPK_pq` for a real new device, a key the forger keeps after the switch. Fixed by C8 (any disagreement voids `DPK_pq`).
   - *`device_pq_bind`:* S2 holds (the add wins; a forged bind can only void, R3). After the first rotation no unbound active device remains (C3).
   - *Removal, purge, wipe:* closed after the first rotation by C1–C4 for the main registry, but `wipe_order`'s pending-record path bypasses seq order and reads only the genesis APK; fixed by C9.
   - *LockAll, `wiped`, segments, membership, Hello, export* (S4): correct after the switch. Pairing Hello and export are also authenticated by the pairing channel and the Welcome's export hash, so `HSig` there is defence in depth.
   - *After `pq_required` reaches a device:* nothing new counts, given C6 (the switch's acknowledgements can't be forged) and C9.
   - *Is the window honestly bounded?* Not quite. It closes for a device when that device **applies** the switch, and two things stretch it: forgeries applied before then keep their side effects (R2, widened below), and a device that has been offline since before a past member's removal still reads mailboxes whose keys that member holds; the member can ack (delete) segments there as that device (rids are computable from `MBT_K`) and starve it of the switch while feeding it forgeries. New accepted risk R7.
2. **S5 under concurrency, offline devices, HLC skew, compaction.**
   - *Circular:* "old-key admin ops count under the key-op rule" uses `cut_all`, which is computed from the removes that count. Two old-key removes of each other (A removes C while C removes A, concurrent with B's rotation) give two fixpoints; replicas can diverge. Fixed by C4 (era-stratified: carried and current-key ops first, other-key ops judged only against those).
   - *Undefined for losing keys:* concurrent removals each bring a rotate (O3); the loser's remove was signed by the key both extended, but a later step by a third device signed by the loser's key is void, and S5 doesn't say what happens to ordinary admin ops under it. Read literally, an honest removal could be undone. C4 step 3 counts them.
   - *Removal permanence:* with S5 a late remove stops counting once its key is superseded, so a device removed only by late removes (the ADR 0003 mutual-removal case) becomes active again and gets VK. C4's carry rule keeps every remove the next rotator held.
   - *HLC skew:* S5's winner by highest HLC per step is retroactive: a delayed concurrent rotate with a higher HLC re-routes the chain and voids later rotates and the `pq_required` they signed (a downgrade from honest concurrency). C5: longest chain, then HLC; `pq_required` valid under any rotate-introduced key.
   - *Compaction:* fine. 0x19–0x1C and admin ops are never compacted; C4 needs only them and the rotates' `vv`s.
   - *Offline devices:* an offline active device blocks the first rotate and the switch (C3, B7), as Q5 intends. A forged segment VV could have claimed otherwise; C6 fixes that.
3. **S6, the caps gate, never-updated devices.** The gate on caps alone is forgeable before the switch: a forged `device_caps` v3 for a v2 device opens the gate and strands that device (it drops v2 ops; caps are monotone, so its real v2 caps are ignored). C3 also requires every active device's own `HSig` record, which a v2 build can't make. With C3 the claim "no reader is left that needs dual signing" holds. A device that never updates is never stranded silently: it blocks the gate and is shown "Needs an update"; once removed, it comes back only by updating and pairing again (pairing protocol 3, S3). Its remove and wipe are written as v1 ops so it can still execute the wipe (C9). Removals before the first rotation can't rotate the admin key (the gate isn't met); O3 starts with the first rotation, and removed devices keep the genesis ASK until then, which C4 neutralises at that rotation.
4. **S7 and the taint rule.**
   - *Two removals at once:* holds with C4–C5: the tip's rotate may still have wrapped for a device the other remover removed; that device is cut through C4 step 3, can't extend the chain (key-op rule against the era's full `cut_all`), and holds the current key until the taint re-rotation. In that window it can sign current-key removes (DoS, the ADR 0003 §5 limit) but not adds, rotates or password changes. R10.
   - *Removal during a password change:* broken as written (no holder of the current key afterwards). Fixed by C5 (every later password change is a rotate; one order).
   - *Removal racing a purge:* a purge signed with the old key by a device removed in that rotation is void past its cutoff (C4); an honest concurrent purge counts through step 3. Purges don't touch keys. No issue beyond C4.
   - *Can a removed device hold a valid admin key?* Only the taint window (R10). It can never extend the chain or add a device.
5. **S2.** "The key in the admin-signed add wins" is safe against binds. The hole is two **adds** (C8). A forger can still force a new device to pair again before the first rotation (R3).
6. **The combiner (S8).** Correct "both must verify": one message `label ‖ alg ‖ SHA-256(content)` for both halves; `alg` inside the signed message; label also as the FIPS 204/205 context; Ed25519 `verify_strict`; ML-DSA pure and hedged; SLH-DSA hedged with a 16-byte `opt_rand`; parse by exact length per `alg`; both halves always computed; each half binds its own public key (Ed25519 hashes `A`, ML-DSA hashes `tr = H(pk)`), so halves don't transplant between keys. The eight labels are prefix-free and disjoint from v1 (tested). Content always carries `vault_id`, so nothing crosses vaults. Two remarks: the policy check is right in shape but must take the signing key into account (C1), and `sign_internal` is pinned with `ml-dsa =0.1.2` (already noted).
7. **Key storage and the 96 → 128-byte migration.** Old 96-byte copies (Time Machine, the Mac stopgap file, File History) hold no ξ, so after the switch they sign nothing that counts: the healing O1 wanted. Two gaps: ξ born inside the stopgap file is exposed exactly like the old seed (C10: no ξ in the stopgap), and a crash between generating ξ and authoring the bind could author a second bind, which voids the device (C10: persist, read back, then bind; never regenerate). Android sets `allowBackup="false"` (checked), Apple items are `ThisDeviceOnly`; Windows DPAPI and Linux Secret Service files can sit in profile backups, protected by the OS login secret: the same as DSK today, not new.

### Blocking fixes (each written into §4.4)
- **C1** Admin policy keyed by signing key: genesis APK 0x01 only; any rotated key 0x03 only, in every policy state.
- **C2** `admin_rotate`, `pq_required`, readiness records and other-key admin ops count only in `HSig` records.
- **C3** The first `admin_rotate` waits for the switch's preconditions (all active devices at v3, bound, with an `HSig` record and an `HSig` readiness record).
- **C4** Era-stratified registry replaces S5's old-key rule (rotate gains `vv`; carried and current-key ops first; other-key ops only in `HSig` records against those cutoffs).
- **C5** Longest chain; every password change after the first rotation is a rotate; one order for the password family; `pq_required` valid under any rotate-introduced key.
- **C6** Acknowledgements that gate the first rotate and the switch come only from `HSig`-signed `device_caps` (new keys 3 = VV, 4 = accepted `H(APK)`); Ed25519-only records ≤ `s_X` accepted inside `HSig` segments from active writers.
- **C7** Per-author ratchet: after a valid `HSig` record at `f`, Ed25519-only records of that author above `f` are void.
- **C8** One `DPK_pq` per device: any disagreement between adds or binds voids it.
- **C9** `wipe_order`'s pending path uses the Phase 3 rules; wipe targets get 0x19–0x1B; a never-updated device's remove and wipe are v1.
- **C10** ξ only in a real keystore; persist and read back before the bind; never regenerate.

### Accepted risks (R1 and R2 reworded, R7–R10 new)
- **R1 (reworded).** Before the first rotation, a quantum forger holding a past vault key can forge any op, admin ops included. From the first rotation (C1–C4) admin ops are safe; until the switch reaches a device, it can still forge device-signed records for authors that haven't written an `HSig` record yet, or at seqs that device hasn't received. That includes a `vk_rotate`, so data written in the window can be **read**, not only altered.
- **R2 (widened).** Effects taken before the switch reaches a device stay: grants to a forged device, records written under a forged epoch key, an applied password change (never undone, ADR 0003 §13), a wipe already executed, compaction triggered by a forged VV.
- **R7. Starving an old device.** A device offline since before a past member's removal reads mailboxes that member can derive; the member can delete segments there by acking as that device and feed it forgeries, so its window has no time bound. It closes when the device reaches a key the member lacks (a direct transport, or a peer that re-sends under a newer key). Removing a device that stays away that long is the owner's remedy (Q5's 90-day prompt).
- **R8. Forgeries a lagging replica took first.** A forged record at a seq ≤ `s_X` that a replica accepted before the real one arrived is grandfathered there; the real one shows as equivocation (flag), not undone.
- **R9. Removed devices that never bound** can't send an `HSig` `wiped` report after the switch; they stay "Removed, wipe pending". The removal and rotation still cut them off.
- **R10. Taint window.** Between a concurrent removal and its taint re-rotation, the removed device may hold the current admin key and sign removes that count (DoS only, the ADR 0003 §5 limit). Narrowed, not new.

R3 (bind or add race, DoS only), R5 (unaudited crates) and R6 stand.

### Extra tests required for the Phase 3 build
- **P3-12** (C1) A 0x01 admin block made with APK2's Ed25519 half is refused in both policy states; a 0x03 block under the genesis APK is refused.
- **P3-13** (C4, C5; must pass in the spike before building) A registry model with a property test: random histories of adds, binds, concurrent removals with their rotations, password changes, purges, wipes, delayed delivery and reorgs, plus a removed device with the password and ξ and a quantum forger. Invariants: the result doesn't depend on arrival order (well-defined, convergent); a removed device never becomes active or trusted again; after the first rotation no forged admin op counts; at quiescence every active device holds the tip key under its current password; a counting `pq_required` never stops counting.
- **P3-14** (C2) A forged first rotate in an Ed25519 record with `hlc = u64::MAX` is void; so is a rotate in an `HSig` record by a removed author.
- **P3-15** (C6) A forged Ed25519 segment VV doesn't satisfy the gate; a replica lacking a grandfathered record gets it through an `HSig` segment and doesn't stall.
- **P3-16** (C7) After an author's first `HSig` record, an Ed25519-only record of it at a higher seq is dropped without a flag, and the real record at that seq is still applied.
- **P3-17** (C8) Two adds for one device with different `DPK_pq`, in either order: no `DPK_pq`, "Pair this device again", on every replica.
- **P3-18** (C9) After the switch, forged Ed25519 pending records ahead of a gap don't wipe an active device; a removed target verifies a wipe signed by a rotated key; removing the last v2 device writes v1 remove and wipe, and a Phase 2 build executes the wipe.
- **P3-19** (C10) Crash between storing ξ and committing the bind: one bind, same key; the Mac stopgap store refuses to generate ξ.
- **P3-20** (C5) A password change racing a removal's rotation, both orders and both HLC orders: the tip key survives on every device, and the losing device shows the message.
- **P3-21** (C3) A vault with one v2 device, or one device without an `HSig` record, never authors the first rotate, even with forged caps.

### Question only the owner can answer
- **O5. A password change that races a key rotation.** With C5, after the first rotation every password change is also an admin rotation, and every removal brings one. If you change the password on one device while another device is removing a device, one of the two wins everywhere. If the removal wins, your new password is not applied and the old one keeps working until you change it again; the app tells you. (The alternative, letting the password change always win, leaves no device holding the new admin key, which breaks every later removal.) *Reviewer recommends accepting this,* with the message. It is how two concurrent password changes already behave (ADR 0003 §13).

**Owner answer O5, 2026-12-07:** accepted. A password change that loses the race to a removal's rotation is not applied; the old password keeps working and the app says to set it again.

## Registry model results (P3-13), 2026-12-07, completed 2026-12-08
Model in `spikes/0013/registry-model/` (own Cargo workspace, not shipped; see its README). It is an abstract model: records, ops and signatures are symbols, and who can make which signature is the attacker model (a quantum forger makes any Ed25519 record signature and any genesis-key admin signature, never ML-DSA or SLH-DSA; an insider is a member with the password and ξ that acts arbitrarily, before and after its removal). Honest devices follow §4.4: bind and readiness, removal with its rotation, password change as a rotation, the C3-gated first rotate, joiners from the sponsor's export and Welcome, the switch, and taint re-rotation at a password unlock. Delivery is random, partial and duplicated; HLC skew up to ±24 h; the forger injects removes, adds, binds, caps, first rotates with `hlc = MAX`, C1-violating admin signatures, stripped `HSig` records and its own device's ops, at fresh slots or as equivocations, delivered first to a chosen replica. At the end everything reaches everyone, maintenance runs until quiet, and the end-state properties are checked. *(2026-12-08: added.)* Item ops and **compaction** (ADR 0003 §6 stability over `HSig` caps acks; an upgrade's first `HSig` record may be an item), the **C9 wipe path** (registry over log plus pending device ops, with a forger sending a forged remove and wipe ahead of a gap to the target), records whose author's key isn't known yet held **pending** (ADR 0003 §6; the first run dropped them), and §4.4's "late records" rule (after the switch an Ed25519-only record is dropped without flagging, at a held slot too). Still not modelled: purge (judged like wipe), the v2-reader gate (P3-21) and the mailbox layer.

### Properties
1. **Convergence:** with the same records, in any order and with duplicates, every replica computes the same registry; the pure function ignores input order and duplicates.
2. **Removal permanence:** a device removed by a remove a forger couldn't have made is never active again on that replica.
3. **Removed devices hold no current key:** after maintenance, no removed device holds the tip key.
4. **No downgrade:** once `pq_required` counts on a replica, it keeps counting.
5. **A holder exists:** while an honest device is active, some active device holds the tip key, and every bound active device does (unless the chain contains the insider's own rotate, see O6).
6. **Forgery:** once a replica counts a first rotate, the only forged ops it counts are those that rotate's author counted (accepted R1 damage), and no device that bound itself carries a forger's ML-DSA key unless the pin says so (R11).
7. **Wipe (C9, P3-18):** once a replica's main registry or wipe path counts a first rotate, a forged wipe (or a forged remove alone) never makes an honest device's wipe path fire.

### Case counts
- **Final run, all fixes on (2026-12-08)** (`p3_13_fixed_rules_hold`, release build, M1–M15, M17–M20): **100 000 cases pass on each of seeds 1, 2, 3 and 4 (400 000 in all)**, every property, no failures. Per 100 000 (seed 1; the others within 1 %): 37 % reach a first rotate, 10 % the switch, 24 % two or more removals, 37 % two or more rotates, 58 % a joiner, 18 % compaction, 25 % a forged remove + wipe ahead of a gap, 28 % a device whose wipe path fires, 85 % forged records, 86 % insider ops. Seed 1 is the seed that found X1.
- *(Earlier, 2026-12-07: 10 000 cases passed on seeds 2 and 3; seed 1 failed at case 3 153, open counterexample X1, diagnosed below.)*
- **Final ablation (2026-12-08, 20 000 cases each, same generator):** rules as written (C1–C10): holder 687, wipe 616, downgrade 140, permanence 75, removed-key 50, forgery 13, convergence 5. Each fix off alone: M1 → permanence 73, removed-key 2; M2 → removed-key 42, holder 8; M4 → downgrade 177; M5 → convergence 1; M6 → holder 765; M7 → forgery 5; M8 → holder 54, removed-key 6; M9 → wipe 5; M11 → holder 73, removed-key 5; M12 → downgrade 42, convergence 6; M13 → convergence 1; M14 → removed-key 11; M19 → convergence 1; C9 → wipe 550. **No failure in 20 000 with M3, M10, M17, M18 or M20 off.** Each has a minimal case: M3, M10 and M17 from the first run (below); M18 is X1 (with M19 on, M18 off only voids the first rotate, a liveness cost the property set doesn't count); M20 is the targeted compaction test. M15 rides on M1 and isn't switched separately. *(The first run's 3 000-case ablation follows.)*
- **Rules as written** (C1–C10, 3 000 cases): holder 125, downgrade 25, permanence 23, removed device holds the tip key 14, forgery 2, convergence 2. **Each fix off alone** (3 000 cases): M1 → permanence 23; M2 → removed-key 10; M4 → downgrade 35; M6 → holder 124; M11 → holder 16; M12 → downgrade 8, permanence 3, convergence 2; M14 → removed-key 3; M8 → holder 2; M5, M13 → 1 each; M3, M7, M9, M10, M17 → 0 in 3 000 (each was found by a longer run or a random seed, and has its minimal case below).
- **Accepted-limit notes**, not failures, per 100 000 cases of the final run (seeds 1–4): about 13 % of histories end with replicas that disagree, all with equivocation (R8 and ADR 0003's trust limit), and 3.4–3.5 % see a removal undone, all under equivocation by the insider (the same limit); 3.3–3.4 % a removal undone while no first rotate counts (R1); 17–27 cases R11; 11–19 cases R12 (widened, below); 20–25 cases R8 permanence on a lagging replica that took a forgery first (gone when the real record arrives); 0–3 cases R13 (new, below); 0–2 cases O8 (a removed device holds the tip key that only the insider's own device still holds). *Earlier note, per 10 000 cases of the first run:* about 14 % of histories with equivocation end with replicas that disagree (R8 and ADR 0003's trust limit: the forger before the switch, or a member, equivocating a slot; keep-first then differs per replica); 3–4 % see a removal undone while no first rotate counts (R1: the forger can do anything then); a few cases of R11.

### Counterexamples found (minimal) and fixes
Each is written into §4.4 as "Model fix Mn".
- **M1** Concurrent mutual removal plus a rotation: B rotates holding A's remove of E but not E's remove of A; under C4 step 3, E (cut by A) can't remove A, so A, perhaps a thief with the password, is active again and was wrapped the next key.
- **M2** A device removed by a step-3 remove still adds and rotates with the current key, because U_n ops kept their `cut_U` verdict.
- **M3** A forged genesis-key remove in a slot a lagging replica took first is carried by slot into era 1.
- **M4** The switch's author removed concurrently: the key-op rule voids the switch. Also an M8 fall-back, and an ex-member removing the genesis with cutoff 0, which voids every add, rotate and switch.
- **M5** A stripped (Ed25519-only) copy of a real `HSig` record taken first hides it for good.
- **M6** A device added concurrently with a rotate never gets the new key.
- **M7** A forger's bind at a device's real bind slot wins on some replicas (C8 never sees both); a forger binds a key for a removed device that never bound and then signs `HSig` removes as it.
- **M8** A member's rotate wrapped only for itself wins the tie with `hlc = MAX`; once it is removed, nobody active holds the current key.
- **M9** A forged genesis-key remove "as" a joiner that hasn't written yet voids the first rotate.
- **M10** A thief's gate-skipping first rotate drops an honest pre-upgrade removal.
- **M11** A device applied a password change (a rotate) whose author was then removed concurrently; its monotone marker kept it from ever applying the real tip.
- **M12** Circular: a remove with cutoff 0 voids its target's bind, which voids the remove; two answers.
- **M13** Like M10, with the remover never bound.
- **M14** The taint rule ignored a joiner that got the key in its Welcome and was then removed.
- **M15** An ex-member removes the genesis with a cutoff just below the add of its own remover; the remover becomes unknown and its removal of the ex-member stops counting (also in ADR 0003 today).
- **M17** A member equivocates its own first rotate with two HLCs; replicas keep different versions and the chain splits.
- **Rejected:** M16 (void a device on bind equivocation) and voiding Ed25519-only slots on equivocation; each let a forger void honest records after the first rotate, which the model showed at once.
- **X1 → M18** (seed 1, case 3 153; minimal: four devices, three adds, one first rotate, one password change). *Cause, a rule gap in M7, not a model defect:* device 0 adds 5, then 5 adds 6, while device 2, which has seen neither add, writes the first rotate. 2's pin names devices 0–3. M7 as written accepts an `HSig` add as a key claim only if its author is *pinned*, so 5's key (from 0's add) stood but 6's (from 5's add) did not: 6 had no `DPK_pq` on any replica, the reader gate (M13) then voided the first rotate everywhere, and 6's own password change counted only on 6. *Fix:* the pin is transitive (an add signed under a key already established by the pin, or by an add signed under a rotated key, establishes its target's key). The model's log layer did have the suspected defect (it dropped an `HSig` record whose author's key it didn't know yet instead of keeping it pending, ADR 0003 §6); that is fixed too, but it wasn't X1's cause: X1 still fails with it fixed and M18 off, and passes with M18 alone.
- **M19** (found while fixing X1; minimal: two devices, an insider's gate-skipping first rotate written before it saw device 0's bind). The pin left 0 keyless, M13 then voided the rotate, but the pin stayed in force: 0's key was erased for good and the replicas diverged. *Fix:* a first rotate whose pin unseats it is never first, and its pin never applies. With M19 alone, X1 doesn't diverge either, but the first rotate is void until another device writes one that sees 6; M18 keeps it valid.
- **M20** (compaction, targeted test). A device whose first `HSig` record is an item edit; one replica compacts it before the switch, the others don't yet, and they compute different `f_X`, hence different `s_X` caps, from the same records. No unsafe outcome found; the base keeps `f_X` so the registry stays one function of the records held.
- **C9 confirmed.** With the Phase 2 wipe path (genesis APK only, every pending record), a forged remove + wipe sent ahead of a gap makes an honest device wipe itself after the first rotate in 550 of 20 000 cases (ablation); with C9 as written in §4.4, never in 400 000.
- **Model defects fixed on the way** (not rule changes): records whose author's key isn't known yet are now held pending (ADR 0003 §6), re-checked after an M5 slot upgrade; and §4.4's late-records rule is applied at held slots (the first model flagged and voided an Ed25519-only equivocation arriving after the switch, which the ADR says to drop silently; with that, a member's equivocated pre-upgrade remove could turn the switch off).
- **Rejected: M21** (a reader-side C3 gate for the switch, like M13). It stops a member turning the switch on early (R13), but a member can then equivocate its own removes of a never-updated device and turn the switch **off** on a replica that had it, a downgrade (seed 13, case 9 647). Both cases are tests in the spike.

### Residual risks (new, for the owner)
- **R11. Bind race for a silent device.** Before the first rotate, a device's ML-DSA key is announced only under Ed25519. A forger who binds first for a device that hasn't bound, or wins the race to the first rotator, gets that device's PQ identity pinned. Only the device itself can know; it must alert ("records in my name I didn't write") and be removed and paired again. No log rule can fix this.
- **R12. Pre-upgrade removals by never-upgraded devices.** An Ed25519-only remove by a device that never wrote an `HSig` record, which the first rotator didn't hold, is indistinguishable from a forgery and stops counting at the first rotate. *(Widened 2026-12-08.)* The same holds for any remove whose author has no `DPK_pq` once the first rotate counts: a device whose bind, or the Ed25519-only add that carried its key, the first rotator never saw. M19 guarantees every device active in era 0 keeps its key, so such an author is never an active member: it is a device removed concurrently with its own removal of another (two cases in the model: a never-upgraded device removing a device while being removed; a device added by a never-upgraded device after that device's removal cutoff). The device it removed comes back; the owner removes it again from an active device.
- **R13 (new). A member can turn the switch on early.** M4 keeps `pq_required` on once it counts, and counts it without a chain position. So a member with the password and ξ (a thief) can write a gate-skipping first rotate and a switch under the new key. The switch then counts even if that rotate doesn't (C3 unmet): a never-updated device is stranded (its later records are dropped everywhere but on itself), and a replica that receives the switch before another device's Ed25519-only bind drops the bind for good, so replicas disagree on that device's key until it pairs again. Honest devices never do this (C3 and C6 gate the switch on records everyone holds). Remedy: remove the member, update or re-pair the affected device. M21 would stop it but allows a downgrade, which is worse. *Untested alternative for the re-check:* for a device not removed and with no known `HSig` record, use the switch's own cutoff instead of 0 (the honest author's cutoff is exactly `f_X − 1`, so honest switches are unchanged). *(Final re-check: tested and not adopted, because the thief chooses that cutoff; R13 reworded there.)*
- **O8 note.** The thief's "admin key held only by" may be a device the thief added under that key (the Welcome carries it); M8 then keeps the chain alive after the thief itself is removed. The Devices warning should name every holder, including devices added under the current key; the owner removes them all (M1 lets any bound device remove without holding the key).
- **Equivocation divergence (R8 widened).** Before a device's first `HSig` record, keep-first on equivocated Ed25519-only slots leaves replicas disagreeing, in the model in about 14 % of histories with equivocation. M5, M7, M9, M10 and M17 contain it after the first rotate; it isn't removed before.

### Questions only the owner can answer
- **O6. The removed-device DoS returns.** An order-free registry can't tell an honest remove written just before its author learned of its own removal from an ex-member's remove written long after. Keeping removal permanent (M1) means a removed device that knows the password and still has its keys can keep removing devices (ADR 0003's accepted limit), so O3's "end the DoS at the next rotation" can't be had. *Recommend:* accept M1; keep O3's rotation for the VK and for wrapping the admin key only to active devices.
- **O7. A password change can revert.** With M11, if your new password was applied on a device and the device that made the change is then found to have been removed concurrently, that device goes back to the previous password and says so. This extends O5.
- **O8. An active thief can seize the admin chain** with a rotate wrapped only for itself. Your remedy is removing that device from any other device (M1 + M8 make this work). Recommend showing "admin key held only by <device>" in Devices.

### Verdict
Not yet passing: P3-13 holds for 20 000 cases on two seeds and fails on a third (X1, open). C4 and C5 as written fail five of the six properties; with M1–M15 and M17 (16 fixes; M16 rejected) all six hold apart from X1 and the accepted limits above. Phase 3 stays **not approved**: it needs X1 diagnosed, a long run (≥ 100 000 cases on several seeds), the focused C4–C5 re-check covering M1–M17, and the owner's answers to O6–O8.

**Verdict, 2026-12-08: P3-13 passes.** *(Superseded by the final re-check below: the pass rested on a forgery property that stopped checking once a first rotate stopped counting; with it fixed, these rules fail at random (X4).)* X1 was a rule gap in M7 (M18), and M19 closes a second gap found while fixing it. Compaction (M20) and the C9 wipe path are now modelled. 400 000 cases pass on four seeds with M1–M15 and M17–M20 (M16 and M21 rejected), apart from the accepted limits above. The owner answered O6–O8. New for the owner: R13 and the widened R12 (accept, or have the re-check try the untested R13 alternative). Phase 3 now needs only the focused re-check of C4–C5 and M1–M20 (M18–M20 are new since the request, and the re-check should look at R13's alternative).

**Owner answers O6–O8, 2026-12-08:** O6 accept M1 (removal permanent; a removed device with the password can still issue removals, remedy is a password change). O7 accept (a password change can be reverted by a longer admin chain; the app says so). O8 yes, Devices shows "Admin key held only by <device>".

**Owner answer on R13, 2026-12-08:** the focused re-check tests the stricter rule (a device with no hybrid record yet takes the switch's own cutoff instead of 0) in the model; keep it if every property still holds, otherwise accept R13.

## Final re-check, 2026-12-08
Focused adversarial re-check of C4–C5 and M1–M20 against the text of §4.4, of the model in `spikes/0013/registry-model/`, of the owner's R13 rule and of the O8 note, by a reviewer who wrote neither the design nor the model. Read with ADR 0003 §5–§6. Attackers: a quantum forger (any Ed25519 signature and any genesis-key admin signature, never ML-DSA or SLH-DSA under someone else's key, but it can make SLH-DSA and ML-DSA keys of its own), and a thief insider (a member with the password and ξ, before and after its removal).

**Verdict: Phase 3 is not approved to build.** The P3-13 "pass" of 2026-12-08 rested on a property set that couldn't see the worst attack. Once the forgery property also checks a replica whose first rotate has stopped counting, the M1–M20 rules fail at random on seeds 1, 2 and 3 (cases 43 721, 11 445 and 2 445): **after the first rotate, a quantum forger alone can void it with one forged Ed25519-only record, and leave the vault with no active device** (X4). Two more forger-only attacks of the same kind follow from wording the model had read loosely (X2, X3). Three blocking fixes close X2–X4 and are written into §4.4 and the model (M22, M23, C8 as written). With them the model passes 100 000 cases on seeds 3 and 4 (and 20 000 on seeds 1, 3 and 4 with the stronger forger), but one counterexample, X5 (a downgrade that M23 itself opens), is still open. The build waits for a rule for X5, a clean ≥ 100 000-case run on three seeds with the stronger forger, and one more short re-check of M22–M23.

### Model and text: every difference found
Each is either a model defect (the text is right; the model now follows it) or a text defect (both were wrong, or the text was ambiguous; §4.4 now says the exact rule).
1. **Era 0 was never closed (text and model).** C4's step 3 requires an `HSig` record for old-key ops in eras from 1 on, but era 0 (removes count whoever and whenever, no `HSig`) is recomputed from every genesis-key op, also those written after the first rotate, and the first rotate itself counts only by the key-op rule in era 0. So a forger's Ed25519-only remove of the first rotator "by" a device that never upgraded (no `HSig` record, so the C7 ratchet doesn't apply) voids the first rotate everywhere (X4). Text defect; fixed by **M23**.
2. **"A rotated key" (text ambiguous, model wrong).** M4, M7 and C4 step 3 say "a rotated key"; the model accepted any non-genesis key, even one no rotate introduced. A forger's own void genesis-key rotate introduces an SLH-DSA key the forger holds, and M7 took "an add signed by a rotated key" as a `DPK_pq` claim for an unpinned device (X2). Fixed by the definition in §4.4 and **M22 (a)**.
3. **Pre-pin keys judged rotated eras (model, and the text's M7/M19 order).** The model chose the chain with pre-pin keys and applied the winner's pin afterwards; a forged pre-pin key could kill the chain before its pin was ever applied, on the replicas that took the forgery before the rotate (X3, divergence). Fixed by **M22 (b)** (each candidate first rotate judged under its own pin).
4. **C8 (model wrong, text right).** The model took any add's `DPK_pq` as a claim, with adds of the genesis and re-adds of existing devices included, and an add without a key was no claim; so a forged genesis-key re-add of an existing device installed the forger's key over the device's own bind. Fixed in the model (**C8 as written**); §4.4 now says it exactly.
5. **M9 (model wrong, text loose).** The model applied M9 to the target of any add carrying `DPK_pq`, so the same forged re-add deleted every Ed25519-only record of the target, the genesis's own adds included (seen once as a switch turning off). Fixed with C8 as written.
6. **Late records (model looser than the text; kept).** The model accepts an Ed25519-only record with seq ≤ `s_X` from any delivery after the switch; the text accepts it only inside an `HSig` segment from an active writer. The model's forger therefore has more reach than the real one: conservative.
7. **Switch application (not modelled; text ambiguous).** The model applies `s_X` only on arrival and never re-voids records already held; the text says the switch "re-runs validation" but `s_X` isn't monotone (M4's cap by `cut_all` can rise and fall). §4.4 now says: count against the current `s_X`, keep (don't drop) records that stop counting.
8. **Forger too weak (model).** It never re-added an existing device, never signed with SLH-DSA keys of its own void rotates, never wrote `HSig` records under a key it had installed for someone, and never wrote `pq_required` (the insider covers that power). The first three are added (`P3_13_VARIANT=readd,ownkey`).
9. **Properties too weak (model).** (a) The forgery property ran only while a first rotate counted, so "the forger voids the first rotate" was invisible, and so was the holder property once the chain was gone. Now it keeps checking; when the first rotate stops counting by members' ops alone (re-checked with every forged record taken out), that is recorded as R14 below, not as a forgery. (b) Divergence and lost removals were excused whenever any replica had *flagged* a device, and a forged record in a device's own name sets that flag; so forger-made divergence passed as "equivocation". Now only real equivocation (two versions of one slot) excuses it; a device that alone refuses forgeries in its own name is recorded separately (it must alert, R11), and divergence before any first rotate has ever counted is R1.
10. **Still not modelled:** purge, the v2-reader gate (P3-21), mailbox segments and their VVs, item effects and retraction, Recovery. P3-18 covers wipes only.

C4 and C5 themselves (eras, carry by content, the longest chain, the password family's single order) match the model and hold. M1–M3, M5, M6, M8, M10–M15, M17–M20 match the text as written.

### Blocking fixes (each written into §4.4 and the model, and re-run)
- **M22** (a) After the pin, a `DPK_pq` claim from an add needs an `HSig` record by an author whose key is already established; "an add signed by a rotated key" is dropped, and "rotated key" means a key introduced by a rotate that counts. (b) Each candidate first rotate is judged under its own pin (contains M19). Tests `x2_*`, `x3_*`.
- **M23** The first rotate is judged in its own view of era 0 (what it carries, plus genesis-key ops in valid `HSig` records under its pin, plus M10's removes; knownness from every add). Test `x4_*`.
- **C8 as written** (model conformance, binding for the build): no claim from an add of the genesis; an add without a key claims "none" and disagrees with a later add carrying one; M9 only for a device every add of which carries the same key in an `HSig` record.

### Open counterexample (blocks the build)
- **X5 (seed 2, case 15 530, and seed 1, case 25 903, same class; `x5_*`, ignored test).** Device 2 removes the genesis and device 1 (cutoff 0: it never received anything from 1), so in its own view it is the only active device; its C3 gate is trivially met and it writes a first rotate whose pin names only itself. Concurrently 1, a member that had bound and that removed 2, wrote a first rotate and a switch under its new key (1 also equivocated its rotate). Under M23, 2's rotate is judged under its own pin, where 1 has no `DPK_pq`, so 1's `HSig` remove of 2 doesn't count there, 2's rotate wins, and under its pin 1's switch no longer verifies: a replica that had applied the switch sees it stop counting (a **downgrade**). Without M23 the case is clean. Losing 1's removes is R12 (already accepted); losing a switch that once counted is not covered by any accepted risk. In both minimal cases the lost switch is the insider's own early one (R13), but the mechanism doesn't depend on that: an honest switch is lost the same way when a competing first rotate, by a device that removed the switch's author without ever receiving its bind, ends up on the longest chain (not yet produced by the generator). A fix must make a switch's validity independent of which first rotate's pin wins later, without giving pre-pin (forgeable) keys a say over rotated eras. Candidates for the next round: (i) judge a switch under the pin of the chain its signing key belongs to (the key's own world), not the winner's; (ii) a first rotate's C3 gate must also hold for devices it removed in the same view unless their removal was carried from before their bind (a gate that a device which removed everyone it knew can't meet trivially). Neither is tested yet.

### R13: the owner's stricter rule, tested
Implemented as `Rules::r13_switch_cut_unbound` (a device that is not removed and has no known `HSig` record takes the switch's own cutoff instead of 0) with two new insider behaviours, cutoff 0 (`cut0`) and a huge cutoff (`cutmax`), besides the first model's 10 000. Stranding is measured directly (an honest device's own record that another honest replica, with the switch on and the device active, neither holds nor folded at the end: note `R13S`).
- **On the M1–M20 rules (the rules the owner asked about), 100 000 cases on each of seeds 1, 2 and 3, all minimal tests passing:** every property holds with the rule on (thief cutoff 10 000: seeds 1–3 pass; cutoff 0: seeds 1–3 pass; cutoff huge: seed 1 passes, seeds 2 and 3 stop at the X4 cases above, which the rule doesn't touch). Stranding per 100 000: 43, 41, 51 with a generous thief, but 191, 202, 192 with a thief that writes 0, against 189 and 182 without the rule (final rules, seeds 3 and 4; under the stronger properties no M1–M20 run without the rule reaches 100 000 cases).
- **On the final rules (M22, M23):** seeds 3 and 4 pass 100 000 cases with the rule on (generous thief; seed 3 also with a huge cutoff), stranding 50 and 48 against 189 and 182 without it. Seeds 1 and 2 stop at X5 (cases 25 903 and 15 530) with and without the rule and with every thief cutoff, so the rule neither causes nor cures X5.
- **Outcome: not adopted; R13 stays accepted.** The rule only moves the choice to the thief. The cutoff comes from the thief's own switch, so a thief that wants to strand a never-updated device writes 0 for it and nothing changes (the runs show the same stranding as without the rule). A thief that writes a huge cutoff instead keeps every Ed25519-only record of that device grandfathered after the switch, so a quantum forger can keep forging that device's records after the switch that should have ended it (within the late-records limits). It breaks no model property (the model doesn't check item ops or a never-updated device's own records), but it narrows R13 only against a thief that chooses to be kind, and widens what a thief and a forger together get. R13 is reworded below.

### O8, exact rule
Written into §4.4 ("O8 rule for the Devices screen"): the warning lists the tip rotate's author **and every device added under the current key** (transitively), shown on every active device outside the holders whenever the tip rotate was wrapped only for its author; removing all of them (any bound device may, M1) ends the chain before the thief's rotate (M8), and the next password unlock re-rotates. Test P3-29 below.

### Risks, reworded and new
- **R13 (reworded).** A member with the password and ξ, or a removed member that bound before its removal, can turn the switch on early (a gate-skipping first rotate and a switch under the new key; M4 counts it without a chain position). A never-updated active device is then stranded until it updates and pairs again, and replicas can disagree on a device whose Ed25519-only bind arrives after the switch. Giving such a device the switch's own cutoff (the owner's rule) was tested and rejected: the thief chooses the cutoff. Before the first rotate a quantum forger can do the same (R1). Remedy: remove the member, update or re-pair the device.
- **R14 (new).** Members' ops can push the vault back to era 0 (no first rotate counts): a removal of the first rotator, or of the device that added it, with a cutoff below the rotate, or a member equivocating its own first rotate. From then until an honest device writes a new first rotate at a password unlock (the C3 gate permitting), R1 is open again: a quantum forger can forge admin ops. Honest concurrency does it too: a removal of the first rotator written before the remover saw the rotate voids it (the key-op rule). In the model about 14 % of histories pass through it (13 879 and 13 928 per 100 000, seeds 3 and 4), every time from members' ops alone (checked with every forged record taken out). The build must make an honest device write a new first rotate at its next password unlock whenever none counts and the gate is met, and show "Quantum-safe signatures paused: unlock to resume" meanwhile.
- **R12** stands as widened; X5 shows it also costs the switch, which is why X5 blocks.

### Build-time tests Phase 3 must have (one list: P3-1…P3-21, the model's properties and the new ones)
*Crypto and storage*
1. **P3-1** ML-DSA-65 FIPS 204 ACVP vectors + cross-check against `libcrux-ml-dsa` on random seeds; SLH-DSA-SHA2-128s FIPS 205 ACVP vectors + cross-check against `fips205 0.5.0`; vectors for ξ, ASK2's HKDF halves and every `HSig` label.
2. **P3-2** `HSig`: both halves required; stripped, swapped, truncated or `alg`-changed signatures refused; the Ed25519 half never verifies as a v1 signature under any v1 label; S8's label set is closed and prefix-free (test).
3. **P3-6** dudect on ML-DSA signing at equal rejection-loop counts, release build, each target.
4. **P3-7** Fuzz the `HSig`, bind, rotate, `pq_required` and `device_caps` decoders: no panic, no allocation beyond the input.
5. **P3-10** Real-phone timings (slowest iPhone and Android, release): ML-DSA-65 sign/verify, SLH-DSA-128s sign, 5 000-op import, ML-DSA stack depth in the AutoFill extension; switch to `libcrux-ml-dsa` or background signing if the import passes 10 s.
6. **P3-12** (C1) A 0x01 admin block under APK2's Ed25519 half is refused in both policy states; a 0x03 block under the genesis APK is refused.
7. **P3-19** (C10) Crash between storing ξ and committing the bind: one bind, same key; the Mac stopgap store refuses to generate ξ; a bind in the log with no ξ on the device shows "Pair this device again".

*Binds, keys and pins*
8. **P3-3** A bind without a valid proof of possession is void; two binds void each other ("Pair this device again").
9. **P3-11 / S2** A bind for a device whose add carried `DPK_pq` has no effect.
10. **P3-17** (C8 as written) Two adds with different `DPK_pq`, either order: no key on every replica; a forged genesis-key re-add of an existing device carrying `DPK_pq` voids, never installs, that device's key; an add targeting the genesis claims nothing; M9 doesn't fire for a re-added device.
11. **M7/M18** The first rotate's pin wins over a forged bind a replica took first; a joiner added by a joiner the first rotator never saw keeps its key (X1, `x1_*`).
12. **M19** A first rotate whose pin leaves an active era-0 device without a key is never first, and its pin never applies (`m19_*`).
13. **M22** (X2, `x2_*`) A forger's void genesis-key rotate gives it an SLH-DSA key; an add signed with it, in an Ed25519-only record, gives no `DPK_pq` claim; `HSig` removes "by" that device don't count. (X3, `x3_*`) A forged pre-pin key taken by a replica before the first rotate arrives never voids that rotate; every replica converges.

*Admin chain and registry*
14. **P3-4** A later password change without the ASK2 wrap isn't applied by a device holding APK2; concurrent rotates converge on one key; a rotate by a removed device is void; a wrap that opens to another key raises the alert; a v2 device blocks authoring.
15. **P3-14** (C2) A forged first rotate in an Ed25519 record with `hlc = u64::MAX` is void; so is an `HSig` rotate by a removed author.
16. **P3-20** (C5) A password change racing a removal's rotation, both orders and both HLC orders: the tip key survives on every device; the losing device shows the message (O5); a reverted change says so (O7).
17. **P3-21** (C3) A vault with one v2 device, or one device without an `HSig` record, never authors the first rotate, even with forged caps.
18. **M23** (X4, `x4_*`) After the first rotate, a forged Ed25519-only genesis-key remove of the first rotator "by" a device removed before it upgraded changes nothing: the first rotate still counts and every honest device stays active.
19. **P3-11 / S5, S7** An old-key remove by a device removed after rotation N is void; `pq_required` survives an O3 rotation; concurrent removals converge and the taint rule re-rotates (M14: joiners under the tip key count as holders).

*The switch and late records*
20. **P3-5** (B7) Property test with the quantum forger: forged device ops, key ops, password changes, purges, wipes and segments at every seq, for active, removed and unknown devices, in old and new mailboxes and epochs, before and after the switch; after the switch no forged record counts, honest Ed25519-only edits written before it survive, and every replica converges.
21. **P3-15** (C6) A forged Ed25519 segment VV doesn't satisfy the gate; a replica lacking a grandfathered record gets it through an `HSig` segment and doesn't stall.
22. **P3-16** (C7) After an author's first `HSig` record, its Ed25519-only record at a higher seq is dropped without a flag, and the real record at that seq is still applied (M5: a valid `HSig` record replaces a stripped copy taken first).
23. **P3-11 / S4** Ed25519-only segment, LockAll, membership proof and export after the switch: refused; records still applied one by one.
24. **M20** Compaction keeps `f_X`: a replica that folded an author's first `HSig` item edit computes the same registry as one that didn't (`m20_*`).
25. **Switch application** A switch whose `s_X` rises after it was applied (a removal of X arrives) revives X's held records up to the new `s_X`; one whose `s_X` falls voids them; the result is the same in every arrival order.
26. **X5** (`x5_*`, currently failing, ignored) A switch that counted keeps counting when a first rotate whose pin lacks its author later wins.

*Wipe*
27. **P3-18** (C9) After the switch, forged Ed25519 pending records ahead of a gap don't wipe an active device; a removed target verifies a wipe signed by a rotated key; removing the last v2 device writes a v1 remove and wipe that a Phase 2 build executes.

*UI rules*
28. **R13** A member's early switch strands a never-updated device (test `r13_*`: note, not failure); the Devices list shows "Needs an update" and "Remove" for it.
29. **O8** The thief rotates with a wrap for itself only and adds a device under the new key: every other active device shows "Admin key held only by" listing **both**; removing both from an honest bound device ends the chain before the thief's rotate and the next password unlock re-rotates; no removed device then holds the tip key.
30. **R14** When no first rotate counts any more (a member cut the first rotator), the next password unlock on an honest device whose gate is met writes a new first rotate, and the app shows the paused state meanwhile.

*The model itself (P3-13, in `spikes/0013/registry-model/`, kept and run in CI for the Phase 3 build)*
31. Every property, all fixes on, **with the stronger forger** (`P3_13_VARIANT=readd,ownkey`), ≥ 100 000 cases on each of three seeds, no failure: **convergence** (same records → same registry, any order, duplicates); **removal permanence** (a removal no forger could have made is never undone); **removed devices hold no current key** after maintenance (O8 cases excepted until removed); **no downgrade** (a counting `pq_required` never stops counting on any replica); **a holder exists** (some active device holds the tip key; every bound active device does, insider chains aside); **forgery** (once a replica counted a first rotate, it counts no forged op its author didn't count, *including after that rotate stops counting*, R14 aside; no device that bound itself carries a forger's ML-DSA key unless pinned, R11); **wipe** (once a first rotate counted on a replica's main registry or wipe path, a forged wipe or remove never makes an honest device's wipe path fire). Accepted-limit notes (R1, R8, R11–R14, O8, own-name refusals) are reported with their counts, never silently.
32. The ablation report (`p3_13_ablation_report`) shows each of M1–M23 failing a property when switched off, or has a minimal case for it.

### Questions only the owner can answer
- **O9. R14: the pause after the first rotation is undone.** A concurrent removal of the first rotator (or a member with the password, on purpose) undoes the first rotation and reopens R1 until an honest device rotates again at its next password unlock. *Recommend:* accept, with the automatic re-rotation at the next unlock and the "paused" message (test 30). The alternative, making the first rotation impossible to undo, would let a thief's own first rotation stand even after its removal.
- **R13:** the stricter rule doesn't help (the thief picks the cutoff). *Recommend:* keep R13 accepted as reworded.

### Verdict
**Phase 3 is not approved to build.** C4–C5 hold as designed, and M1–M20 are needed, but they weren't enough: era 0 was never closed after the first rotate, and two loosely worded rules ("a rotated key", "an add's `DPK_pq`") let a quantum forger alone undo the first rotation. M22, M23 and C8 as written close those (tests 10, 13 and 18). Open: X5 (a downgrade M23 opens), then ≥ 100 000 cases on three seeds with the stronger forger, and a short re-check of M22–M23 and the X5 fix. R13: the owner's stricter rule was tested and isn't adopted; R13 stays accepted. Owner: O9.

**Owner decisions, 2026-12-09:** Phase 3 direction changes: design a **clean cutover** (one-time "upgrade the vault": once every device runs the new version, one master-password entry starts a fresh PQ-only chain; devices still on the old version pair again) as an alternative to the gradual migration, checked against the same model, then compare. O9 accepted (R14: a racing honest removal can undo the first rotation; automatic re-rotation at the next password unlock with a "post-quantum protection paused" message). R13 stays accepted as reworded.

## Phase 3 alternative: clean cutover (design, 2026-12-09)
The owner asked on 2026-12-09 for this design, to be weighed against the gradual migration (§4.4 with C1–C10 and M1–M23). It's checked by its own model in `spikes/0013/cutover-model/`. *(2026-12-09: approved to build after the independent review at the end, with blocking fixes V1–V10 marked "review fix Vn" below.)*

**The idea.** The gradual design keeps one chain and changes the rules mid-way: eras, pins, a first rotation, a switch, and `s_X` per author. Every hole so far (X1–X5) sits in that hand-over. The cutover hands nothing over. Once every active device runs the new version, one master-password entry starts a **new chain**. That chain is post-quantum from its first record. It has:
- a new hybrid admin key ASKq (0x03, Ed25519 + SLH-DSA-128s);
- a fresh ML-DSA-65 key per device (O1: a fresh ξ);
- a new vault key VKq (O2);
- a new mailbox, and a new `chain_id`.

The old chain is closed. Its records never change the new chain's state again. A device that didn't make it across pairs again (pairing v2, whose Welcome is post-quantum).

### CU1. Starting the cutover (the "genesis")
- **Who can start it.** Any active device on the new version, at a master-password unlock. On Apple, quick unlock wraps VK‖epoch, not LUK, so the master password must be typed, not just Touch ID. The app offers "Upgrade vault protection" when every active device in its view reports caps ≥ 3. The owner confirms the device list it shows. The device then:
  - makes ASKq, VKq and a random `chain_id`;
  - writes a `q_genesis` signed with ASKq (0x03) and its own ML-DSA key (0x02).
- **What the genesis holds:**
  - `chain_id`, `hlc`, author;
  - the **invite list**: every active device in the author's old view;
  - the author's **snapshot**: its old-view vault state, one time;
  - the old-chain **removal records** behind every device it leaves out, embedded so others can check them (CU6).
- **Invites.** Each invitee gets a payload, sealed to its DKPK with X-Wing. Inside: a fresh `salt_q` (Argon2 parameters floored, as in a password change) and the password-derived wraps of ASKq and VKq. This is the same machinery as a password change or `admin_rotate` (ADR 0003 §13).
- **Review fix V1 (invite keys).** Each invite is sealed to a DKPK from an authenticated source. A device that has crossed takes every key (DPK, DKPK, ML-DSA) from enrolment records on a chain it opened, which are post-quantum signed. Only a device not yet enrolled anywhere is sealed to the DKPK from the old registry, as it stood when the author crossed (V2); a forgery there is R1 legacy. The genesis carries an **invitee table** `(device_id, DPK, DKPK)` so every reader judges enrolments by the same keys.
- **Review fix V8 (invite format).** The invite's AEAD binds `"keylet/v1/q-invite" ‖ chain_id ‖ invitee device_id ‖ DKPK`; its Argon2 parameters are capped at decode at the Desktop class (256 MiB), as the Welcome's are; after opening, the device checks that the unwrapped ASKq gives the genesis's APKq and the genesis signature verifies, then re-wraps ASKq and VKq under its own `salt_pw` and class parameters. CRYPTO rule 1 gains a second exception (see the review).
- **Review fix V3 (chain identity).** `chain_id = SHA-256(genesis body)`, not random. Two different geneses are then two chains (CU7), never two versions of one.
- **K1 (found by the model).** Invites are stand-alone, content-addressed objects in the old mailbox. They are **not** old-chain ops: a forged record taken first at that seq would otherwise hide the invite on some replicas, and the chains would split.
- **Preconditions (caps ≥ 3, a hybrid key proof) are UX gates, not security inputs.** The brief asked how to make them unforgeable. They don't need to be. A forger who fakes caps can only make the button appear early: it can't open any wrap without the password. The security rests on the password plus each device's existing DKPK (X-Wing, already post-quantum since Phase 2).

### CU2. Joining the new chain (each device, one password entry)
A device opens its invite with the master password. Opening it proves the author knew the password: a quantum forger without the password can't make a wrap that opens. The device then writes an **enrolment** record that binds its new ML-DSA key. The record carries:
- an `HSig` 0x02 whose Ed25519 half is under the device's existing DPK, **as listed in the genesis invitee table** (review fix V3: never the reader's own old registry, which a forger can change after the reader crossed). That links its identity: a thief without that device's DSK can't enrol in its name;
- an ML-DSA half under the fresh ξ;
- a 0x03 signature under ASKq. A forger can't make one, because ASKq is reachable only through the password.

A fresh DKPK at enrolment is recommended (owner question Q4).

**Alternatives weighed (UX against security):**

| Way to bind each device's ML-DSA key | Security | UX |
|---|---|---|
| **(a) Password on each device** (chosen) | Needs the password, and the device's own Ed25519 key for identity. Nothing can be forged without both. No bind race (R3 and R11 gone). | Type the master password once on each device, within 90 days. Most users unlock with the password now and then anyway; the app nags. |
| (b) Countersigned commitments: each device publishes its ML-DSA key under Ed25519 beforehand, and the genesis lists them | The commitment is classical. A forger who acts first pins its own key. That brings back R11 and needs the gradual design's pins. | No extra step. |
| (c) Re-pair every device (QR scan, pairing v2) | Strongest: a fresh post-quantum Welcome for every device. | Phone in hand next to every device. Heavy for 3+ devices. |

**Recommendation: (a), with (c) as the fallback** for any device that doesn't join within 90 days or is offline.

### CU3. Membership rules on the new chain
The ADR 0003 §5 registry, unchanged except for these points:
- The genesis is the anchor, and every invitee is an anchor member.
- A device's key comes from its own enrolment. Two different enrolments mean no key (C8).
- Knownness has no cutoffs (M15).
- Removes count whoever wrote them and whenever. Everything else uses the strict cutoff.
- Only 0x02 and 0x03 signatures are accepted, from the first record. There is nothing to switch, so there is no downgrade (X5 can't exist).
- No admin-key rotation on the new chain. Rotating means running the cutover again ("Reset vault keys", Q2).

### CU4. Bringing removals across
At enrolment, a device re-issues its own honest old-chain removals into the new chain (cutoff 0, origin `Old`). Non-members are included, so a removal made just before the cutover still holds.

### CU5. Content crosses only under its own author
- At first enrolment a device carries only **its own** old records.
- When moving between new chains, it carries its own new-chain records, plus its own snapshot if it authored the chain it leaves.
- Other devices' old records enter only through the author's snapshot.

So a forged edit can enter a new chain only if the author already held it before its own cutover (R1 legacy, below), never later.

### CU6. List check (continuous, part of eligibility)
Every device that is in the device's old view, or in the invite list of any chain it opened, must meet one of these:
- it is invited;
- it is removed in some chain the device opened;
- its omission is explained by a removal embedded in the genesis.

So a thief can't start a chain that quietly leaves honest devices out.

**Review fix V2 (frozen old view).** "Its old view" means the old view **frozen at the device's first crossing**, for the list check and for re-cut invite lists alike. After crossing, a new old-chain `device_add` (forgeable) never adds a device it must see invited; without this, a forger could forge one device after the cutover and force every chain to fail the list check, then get its device invited by the re-cut (the model found this once its "forged devices don't count" shortcut was removed). The frozen view (ids, keys, removals; no content) is kept after the archive is deleted.

**CU6b.** While a device hasn't crossed yet, it treats a chain as ineligible if that chain's author is removed in its own old view. At its first crossing, it publishes every removal in its old view as **Taint** records. A Taint removes no one: it only lowers chains written by the tainted device to fallback rank. It keeps one device's old knowledge ("X was removed") from being lost when it crosses.

### CU7. More than one chain at once (concurrent cutovers)
Two devices can start a cutover at the same moment, or the thief can start one.
- **Order.** Chains are ordered by `(hlc, author, chain_id)`. A device sits on the highest-ranked eligible chain it opened, compared by (level, order).
- **Levels:**
  - 2: preferred;
  - 1: fallback, if the author is only tainted;
  - 0: out, if the list check fails, the author is removed outside this chain, or the author is removed natively with cutoff 0.
- **Moving.** Moving to another chain is a password entry: the device carries its own records (CU5) and its removals (CU4, CU8).
- **Devices that never move:**
  - a device that sees its own removal anywhere stays put and never starts a chain;
  - a tainted device never starts a chain.
- **Re-cut.** If no eligible chain is left (for example its author was removed), an active device that has crossed starts a new chain at its next password entry. The snapshot is its current new-chain state, without the old snapshot if that chain's author was tainted. A device that hasn't crossed starts one from its old view.

### CU8. Relaying removals
**Review fix V7.** Purges (ADR 0010 `history_purge`) and wipes cross exactly like removals: at first enrolment a device re-issues its own old purges and wipes (CU4), and every device relays the ones it knows between chains (CU8). A purge voids the item whatever record carries it (edit, carry or snapshot) and takes the strict cutoff, so a removed device can't purge late. A relay is skipped only if the target chain already holds a copy that *counts* there (the model found a lost wipe when a non-counting copy blocked the relay).

Every device re-issues every removal or Taint it knows into every chain it has opened, enrolling there first if needed. That includes its own removal, and removed devices relay too. A removal native to a chain, learned through another chain, is relayed back with its own cutoff. So a removal written in one chain reaches a device sitting in another.

### CU9. Provenance of new-chain edits
Re-cut snapshots and carries keep each edit's original author. If that author is removed with cutoff 0 on the new chain, its edits are void there too, so a re-cut can't launder a removed thief's edits. Old-chain edits in a snapshot are judged by old-chain cuts.

### Closing the old chain; old records afterwards
- **For a crossed device.** Once it has crossed, no old-chain record changes its new-chain state. It still receives old records, but uses them only to find invites (K1) and for the list check (CU6).
- **Old records.** They stay readable as history, read-only. Q5 asks how long to keep them.
- **Pending removals and wipes.** For a device left behind, the remove and wipe are also written on the old chain (Ed25519, as in Phase 2), so a never-updated build still obeys. ~~A device that hasn't crossed honours an old-chain wipe only until it sees an invite.~~ **Review fix V4:** a device that hasn't crossed honours an old-chain wipe (and LockAll) **until it crosses**. A lost device that saw an invite but never crossed (its thief won't type the password) could otherwise never be wiped: it can't read the new chain. Once crossed, it ignores every old-chain record and old-mailbox segment except invites, including LockAll and `wiped`. The cost is a forged wipe of a device that hasn't crossed, inside the R1 premise.
- **Concurrent cutovers:** CU7.

### Devices left behind
- **Offline.** The invite waits in the old mailbox (90-day expiry). It joins with a password entry when it comes back. After expiry it must re-pair.
- **Never updated.** It can't read the invite. It shows as "Needs an update" and must re-pair after updating. Its own old-chain edits after the cutover are lost unless it updates and crosses within the window (it carries its own records, CU5). Its removals don't count unless the author's genesis embedded them (R12′).
- **Removed.** It isn't invited. It gets the remove and wipe on the old chain as today (ADR 0008). Late removes by a removed device whose cutover the target never sees are lost (R12″).
- **Wipe.** Wipe-pending delivery to removed devices stays on the old mailbox (ADR 0008).

### Server and mailbox
- **New mailbox.** Derived from VKq with a v3 label and the `chain_id` (ADR 0003 §14 machinery, new label). Segments carry `HSig` 0x02.
- **Old mailbox.** Serves invites to pending devices. It retires through the 90-day expiry once every invitee has enrolled or been removed. **Review fix V5:** retiring it keeps the ADR 0008 wipe-pending delivery to removed devices (device ops and the wipe order only) until each reports `wiped` or the owner dismisses it. The archive's deletion date is computed from new-chain records only (every invitee enrolled, removed, or past its 90 days, V9), never from old-chain records.
- **Review fix V9 (90-day limit).** The limit is a removal, not a server expiry (a server can keep serving an invite). At day 90 the next password entry on any member shows the invitees that never enrolled on any chain it opened and removes them (cutoff 0, as "Expired: pair again"). Until then a late join is allowed.
- **Review fix V10 (pairing and exports).** A crossed device sponsors only onto its chain: the Welcome (pairing v2) carries `chain_id`, ASKq (both halves) and the genesis hash, and the export is `HSig`-signed q-chain state. A device that has seen an invite but not crossed refuses to sponsor (its joiner would land on the closed chain).
- **Review fix V6 (Recovery Kit).** The Kit's RPK lives in a new-chain `kit_set` record (0x03 and the setter's `HSig`). It counts only under the device that generated RK and showed the Kit, and is void once that device is removed (any cutoff). A re-cut or "Reset vault keys" never inherits it: it asks for a new Kit; a device moving chains carries only a `kit_set` it wrote. The old Kit stays usable (old chain, archive) until the new one is committed (CRYPTO §7.1 two-phase).
- **Storage.** The server sees a second mailbox for up to 90 days: during the window, about 2× one vault's ops plus one snapshot per chain (usually one). New-chain ops are ~8.4× larger (measured: 3,374-byte `HSig` 0x02).
- **Bandwidth.** One snapshot per chain plus one carry per device, once.
- **The server learns** that a cutover happened, which it could already infer.

### Threat analysis
- **Quantum forger before the cutover (R1 premise, unchanged).** It can forge anything on the old chain, as today. What it planted before a device crosses can still cross:
  - a forged edit the author held goes into its snapshot;
  - a forged removal held before crossing can leave an honest device out of the genesis, or taint an honest author.

  This is **R1 legacy**. The cure is the ADR's premise: do the cutover before such a machine exists. A device left out this way re-pairs or is re-invited by the next re-cut.
- **During the cutover.** The forger can:
  - send fake invites (refused: no wrap opens without the password);
  - forge caps (only the button shows);
  - forge old removals and wipes (they no longer count after crossing; a pending device ignores wipes once it holds an invite);
  - forge old records at the invite's slot (K1 makes this harmless).

  It can't enrol (no ASKq) and can't bind a key for a device (the enrolment needs the password). **R3 and R11 are gone.**
- **After the cutover.** Every new-chain record needs 0x02 or 0x03. Old records don't affect crossed devices. The model checks that the forger's device is never a member, never signs and never makes a device leave the new chains, and that forged edits count only via a pre-crossing snapshot (R1 legacy).
- **Weak-password note.** Breaking an old recorded pairing gives `pw_verify` (R4). That is an offline test of the master password, so a forger who also guesses a weak password is a "thief" below. That isn't new.
- **Thief with the password (insider, as ADR 0003 §5).**
  - It can start a chain at the highest rank, but the list check (CU6) forces it to invite everyone. Each device still enrols under its own Ed25519 key.
  - It can remove honest devices. Removes count whoever writes them, as today.
  - It can write edits until it's removed.
  - A removed thief keeps ASKq (O6) and can only sign late removes, which is the denial-of-service limit of ADR 0003.
  - It can vouch for forged edits, which is the same as writing them.

| Risk | Under the cutover |
|---|---|
| R1 pre-quantum window | **Changed.** It ends for each device when it crosses, not when a switch arrives. What it held before is carried (R1 legacy). |
| R2 irreversible effects | **Same window.** Effects taken before crossing stay. |
| R3 bind race | **Gone.** Binding needs the password. |
| R4 old recorded pairings | **Narrowed.** VKq is fresh, so an old pairing gives only the old VK, plus `pw_verify` (offline guess). |
| R5 unaudited PQ crates, R6 Recovery Key | **Unchanged.** |
| R7 starving an old device | **Narrowed** to devices that haven't crossed (old mailbox, 90 days). |
| R8 forgeries a lagging replica took first | **Gone on the new chain**. Before crossing, part of R1 legacy. |
| R9 removed devices that never bound | **Changed.** No bind exists. A removed device's wipe report goes to the old mailbox as today. |
| R10 taint window | **Changed.** No admin rotation on the new chain. A removed device keeps ASKq (O6); late removes only. |
| R11 bind race for a silent device | **Gone.** |
| R12 removals by never-upgraded devices | **Changed.** Lost unless embedded by the author (R12′). New, rare: R12″, a late remove by an already-removed device whose target never sees its chain. |
| R13 a member switches early | **Changed.** A thief can start the cutover early. Never-updated devices are left out and re-pair. The list check stops it leaving out updated ones. |
| R14 the first rotation undone | **Gone.** There is no first rotation. A chain whose author is removed is re-cut at the next password entry. |
| X1–X4 | **Gone.** No eras, pins or `s_X`. |
| X5 downgrade | **Gone.** The new chain has no Ed25519-only mode to fall back to. |

**New residuals:**
- **N1. A forged-taint split.** A forged old removal held before crossing can taint an honest author, so devices fall back to another chain. The model shows they still converge on one main chain. A device can end up excluded (R1 legacy notes), and the Devices list shows it with "Re-invite".
- **N2. A password entry on every device.**
- **N3. The removed thief races the re-cutters.** A removed thief can remove every honest device that tries to re-cut. This is the O6 denial-of-service limit. The model allows it as a note; it didn't occur in 300,000 cases.

### Model results (`spikes/0013/cutover-model/`)
**Setup.**
- Actors: the registry model's quantum forger (any old record under any name and seq, and fake invites) and a thief insider (all nine actions, including chains with any invite list, hlc max and a malicious snapshot, and slot equivocation).
- 2–5 devices, 10–59 steps per case. Properties are checked per step and at quiescence:
  - **P1** convergence;
  - **P2** removal permanence;
  - **P3** removed devices and the admin key;
  - **P4** no downgrade;
  - **P5** a holder exists;
  - **P6** forgeries never count after crossing.

**Results.**
- **100,000 cases with no failure on each of seeds 1, 2 and 3.**
- Per 100,000 cases (seed 1; seeds 2–3 within 1%):
  - 77,784 reached a cutover;
  - 37,955 had concurrent honest chains;
  - 21,443 had a thief chain;
  - 22,938 needed a re-cut;
  - 47,719 had a device move between chains;
  - 94,547 had forgeries.
- Notes (accepted limits, seed 1):

  | Note | Count |
  |---|---|
  | R1 legacy: forged edit in a pre-cutover snapshot | 15,632 |
  | R1 legacy: device left out by a pre-cutover forgery | 11,201 |
  | R12′ | 988 |
  | R12″ | 4 |
  | Thief removed an honest device | 5,450 |
  | Thief removed or left out a device | 1,623 |
  | Thief vouched for a forged edit | 2,278 |
  | Divergence under thief equivocation (ADR 0003 trust limit) | 181 |
  | Removed device still holds ASKq (O6) | 34,561 |
  | Fake invites refused | 65,591 |

**What the model found.** Each was a rule gap, now part of the design:
- **K1.** Invites as old-chain ops were hidden by a forgery at their slot.
- **CU4.** Non-member removals were lost.
- **CU5.** Carrying others' content let a forged edit in after crossing.
- **CU6 / CU6b.** A thief chain captured devices; a device's old knowledge was lost at crossing.
- **CU7 levels.** A taint-only exclusion stranded devices.
- **"Removed devices never move or re-cut."** Without this, re-cut loops occurred.
- **CU8.** A removal was stuck in a chain the target can't open, and a native removal learned elsewhere wasn't relayed back.
- **CU9.** A re-cut laundered a removed thief's edits.

**Ablation.** Each rule switched off fails a property within 100,000 cases on seed 1 or 2:

| Rule switched off | Fails at case | Property that fails |
|---|---|---|
| K1 | 111 | P1 |
| CU5 | 31 | P6 |
| CU4 | 7 | P2 |
| CU7 re-cut | 5 | P5 |
| CU7 eligibility | 32,323 | P2 |
| CU6 | 32,323 | P2 |
| CU6b | 43,379 | P2 |

The model is abstract (no cryptography). Several properties hold partly by construction, such as "no wrap opens without the password". Its value is the concurrency. **Not modelled:**
- mailbox segments and expiry;
- purge (ADR 0010);
- Recovery;
- wipe execution;
- items beyond add-only edits.

### Side by side

| | Gradual (§4.4 + C1–C10, M1–M23) | Clean cutover (CU1–CU9, K1) |
|---|---|---|
| Security against the quantum forger | Safe after the switch reaches a device, once X5 is fixed. Eras, pins and `s_X` keep Ed25519-only history live. | Safe for a device from its crossing. Old-chain records never count again. No downgrade path exists. |
| Thief with the password | ADR 0003 limit, plus R13 and R14. | ADR 0003 limit, plus N3. A list check stops selective chains. |
| Open holes | X5 open. Each review found new ones (X1–X5). | None open in the model. Not yet independently reviewed. |
| Rules | About 45: §4.4 S4–S8, C1–C10, M1–M23, switch application, R13/R14 handling. | 11: CU1–CU9, K1, CU6b, on top of ADR 0003 §5 unchanged. |
| Model | 400,000 cases, but X5 failing. | 300,000 cases (3 seeds), none failing. Every rule shown needed. |
| UX | Invisible. No step for the user. | One "Upgrade vault protection" step, then the master password once on each device. Offline or old devices re-pair. |
| Build effort (rough) | Large: era and pin logic through the registry, the switch, compaction rules (M20), plus X5. | Medium: genesis and invite objects, enrolment, Taint/relay/re-cut, a v3 mailbox label, a read-only archive view. The registry is reused as-is. |
| What's lost | Nothing visible. | Continuous history: the old chain becomes a read-only archive. O3 admin rotation becomes "Reset vault keys" (a re-cut). Edits by devices that never cross. Old removals by never-crossing devices that the author didn't hold (R12′). |

### Recommendation
**Build the clean cutover instead of the gradual Phase 3**, after an independent review of this section and the model:
- it removes the whole class the gradual design keeps failing on (handing one chain from classical to post-quantum rules);
- it has a quarter of the rules;
- every rule is shown necessary.

Its costs are a one-time password entry on each device and a read-only archive. Both seem acceptable for a password manager whose owner wants maximum security. Keep Phases 1, 2, 4 and 5 as they are. Phase 2's X-Wing DKPK and pairing v2 are what make the cutover's invites and re-pairing post-quantum.

### Questions only the owner can answer
1. **Q1. The password on every device (option a), with re-pairing as the fallback?** Or re-pair every device (c), the strongest but heaviest option?
2. **Q2. Drop O3's admin-key rotation** in favour of "Reset vault keys" (running the cutover again, a password entry on each device)?
3. **Q3. Window length.** How long may a device stay uncrossed before it must re-pair? Recommend 90 days, matching mailbox expiry.
4. **Q4. A fresh DKPK at enrolment?** Recommend yes. It costs nothing extra in UX.
5. **Q5. Old-chain archive.** Keep it read-only forever, for N months, or offer "export and delete"?
6. **Q6. A new Recovery Kit with the cutover?** The new VKq needs a new Recovery wrap anyway. Recommend prompting for a new kit, with the old kit void.
7. **Q7. Accept N1–N3?** N1 is a forged-taint split from pre-cutover forgeries (R1 premise). N2 is a password on every device. N3 is the removed-thief race against re-cutters (O6).

**Owner answers on the clean cutover, 2026-12-09:** (1) devices join by typing the master password, re-pairing as fallback; (2) admin-key rotation is replaced by "Reset vault keys" (re-running the cutover); (3) a device may stay behind 90 days, then must pair again; (4) fresh encryption key per device on join: yes; (5) the old-chain archive is deleted automatically 90 days after every device has joined; (6) the cutover prompts for a new Recovery Kit and voids the old one; (7) the new risks are accepted. Next: independent review of the clean-cutover section and its model.

## Review of the clean cutover, 2026-12-09
Independent adversarial review of "Phase 3 alternative: clean cutover" and its model, by a reviewer who wrote neither. Read with the rest of this ADR (O1–O9, R1–R14, X1–X5), ADR 0003 (§5, §11, §13, §14), ADR 0008, ADR 0010, CRYPTO (§1 rules, §5, §7.1, §8.6) and the code in `keylet-sync` (`op.rs`, `registry.rs`, `caps.rs`, `mailbox.rs`), `keylet-crypto` (`kdf.rs`, `sealed.rs`), `keylet-vault` and `keylet-pair`. The owner's answers (Q1–Q7, end of the cutover section) are taken as given.

**Verdict.** **Approved to build**, with blocking fixes V1–V10. Each is written into the design text above ("review fix Vn"); the six that are about concurrency are in the model and re-run. The idea holds up: no old-chain record changes a crossed device's state, so the class of holes X1–X5 can't arise. The holes found were in what the design *still reads from the old chain* (invite keys, the list check, wipes) and in parts it hadn't covered (Recovery Kit, purges). **The gradual Phase 3 (§4.4 with C1–C10, M1–M23) is superseded.**

### What was checked, point by point
1. **Invites.**
   - *Quantum forger without the password:* can't make a wrap that opens, so it can't forge an invite, add a member or plant an ML-DSA key. Holds, given V8's binding and the check that the unwrapped ASKq matches the genesis.
   - *Where the X-Wing key comes from:* **not authenticated as written.** A device's DKPK is fixed by the first counting `device_add` (`registry.rs` `admit`), which is Ed25519 under ASK and so forgeable. A forged earlier add can swap an invitee's DKPK (that device can't open its invite and must re-pair), and a forged `device_add` of a new device gets that device an invite. Either way the forger holds password-wrapped ASKq/VKq: an **offline test of the master password**, the same exposure as R4's `pw_verify`. Before the first cutover this is R1 legacy. But a crossed device running "Reset vault keys" or a re-cut years later (when the forger may exist) still read the old registry. Fixed by V1 (keys from enrolments) and V2.
   - *Thief with the password:* can start chains and forge invites to any device it can seal to, but can't enrol in another device's name (needs its DSK). It could sign two different geneses with one random `chain_id` and split replicas on "one" chain: fixed by V3 (content-addressed `chain_id`).
2. **Joining.** Nothing on the server is offline-guessable: the password-derived wraps are only inside the X-Wing seal to the invitee's DKPK, and the enrolment carries no password-derived value. The exceptions are V1's forged-key cases above. It does break CRYPTO rule 1 ("password-derived material never leaves the device"), like `password_change` already does: V8 makes it an explicit second exception, binds the AEAD to chain, device and key, and caps the Argon2 parameters at decode (a thief could otherwise make a joiner allocate gigabytes). The `kdf.rs` class floors (32/64/256 MiB) are fine for the local re-wrap.
3. **Concurrency, removals, wipes, stragglers, archive, repeated resets.**
   - Concurrent cutovers and removals carried across: the model's rules hold (below).
   - **The list check read the live old view after crossing.** The model hid this with a "forged devices don't count" filter (`x < n`), which real code can't have. Without it, one forged `device_add` after the cutover makes every chain fail the list check, and the re-cut then invites the forger's device. Fixed by V2.
   - **Pending wipes were impossible.** "Honour old wipes only until an invite is seen" plus "a pending device can't read the new chain" means a lost device that saw an invite can never be wiped (its thief won't type the password). Fixed by V4. Crossed devices must also ignore old-mailbox LockAll, which is Ed25519 and forgeable.
   - **Purges were lost or brought back.** Only edits crossed, by their author. A purge on a chain that lost the race, or a straggler carrying its own purged item, brought the item back. Fixed by V7.
   - *Stragglers:* the 90-day limit was enforced only by the server's expiry, which a server can extend: V9 makes it a removal. The archive's deletion is safe once the frozen view is kept (V2) and the trigger reads new-chain records only (V5).
   - *Reset vault keys, repeated and concurrent:* each is a new chain under CU7. It works, but a thief that is still a member can start chains with `hlc = MAX` that outrank every honest reset until it's removed (removing it drops its chains to level 0). Build rule B-T7 caps genesis `hlc` at now + 24 h (the ADR 0008 bound).
4. **Server.** It can't forge a genesis, invite or enrolment, so it can't downgrade a crossed device (with V4's "ignore old control messages"). It can stall (withhold invites until the 90 days pass, so devices re-pair) and it can partition (show chain A to some devices and chain B to others for good). Each side converges on its own. That is the ADR 0003 withholding limit with a new face: accepted as N4, with a Devices-list signal (B-T12). Retiring the old mailbox must keep ADR 0008 wipe-pending delivery (V5). The v3 mailbox label is a derivation label, separate from the segment version: new segments need their own segment version (3) beside v1 ops and v2 control.
5. **Recovery Kit and what still trusts the old chain.**
   - **Kit:** the design never said where the new RPK lives or what a re-cut does with it. Copying it into a re-cut lets a removed thief that once committed a Kit keep reading every new vault key through `recovery_wrap`/backups. Fixed by V6. "Old Kit void" needs no mechanism: crossed devices ignore the old chain, and an old-Kit holder can't open invites made under the real password. The old Kit still reads the archive and any recorded old data, as R4.
   - **Pairing and exports:** fixed by V10.
   - **Extension channel and Agent Bridge:** local, they never touch the chain. Unaffected.
   - **LockAll:** see V4.
6. **The model.** It implemented CU1–CU9/K1 as written, but with three weaknesses: (a) the `x < n` shortcut in the list check; (b) a forger who couldn't swap keys or wipe; (c) no wipes, purges or Kit. Changes in this review:
   - forger: forged `device_add` counts in the list check like a real one, the owner misses it at the genesis half the time, plus DKPK swaps (`Rekey`) and forged old wipes;
   - thief: plants its own Kit;
   - new parts: wipe execution (ADR 0008 in-remove rule), purges (old and new chain), `kit_set`;
   - new properties: V1/V2 checks inside P6, P7 wipe liveness, P8 Kit, P9 purge permanence.

   Mailbox segments are modelled as the delivery adversary that the `Deliver` step already was: the server can reorder and withhold, not sign. Two model bugs were fixed on the way: a relay blocked by a non-counting copy (now V7's last sentence), and the thief's planted snapshot item missing its author (CU9).

### Blocking fixes (each written into the design text above)
| Fix | What | Modelled |
|---|---|---|
| V1 | Invite keys from enrolments; old-registry DKPK only for devices not enrolled anywhere, from the frozen view; genesis invitee table | `enrol_keys` |
| V2 | List check and re-cut lists use the old view frozen at first crossing; kept after archive deletion | `frozen_view` |
| V3 | `chain_id = SHA-256(genesis)`; enrolments judged against the genesis invitee table, never the reader's old registry | by construction (the q-registry never reads old records; chains are distinct objects) |
| V4 | Old wipe and LockAll honoured until crossing; after it, every old-chain control message ignored | `wipe_until_cross`, P7 |
| V5 | Old mailbox keeps wipe-pending delivery; archive deletion date from new-chain records only | no (single-device rule): B-T9 |
| V6 | `kit_set` on the new chain, valid only under its own setter, void when the setter is removed; never inherited by a re-cut or Reset | `kit_owner`, P8 |
| V7 | Purges and wipes cross like removals (CU4, CU8); a purge voids the item whatever carries it; strict cutoff; relay dedupes only against a counting copy | `purge_relay`, P9 |
| V8 | Invite AEAD binding, Argon2 decode cap, ASKq↔genesis check, local re-wrap; CRYPTO rule 1 second exception | no (format): B-T1–B-T3 |
| V9 | 90-day limit enforced by a removal at the next password entry | no (timing): B-T8 |
| V10 | Crossed devices sponsor only onto their chain; a device that has seen an invite but not crossed doesn't sponsor | no (pairing): B-T10 |

### Model results (re-run 2026-12-09)
- Fixed rules (`Rules::fixed()`): **100,000 cases with no failure on each of seeds 1, 2, 3 and 4.**
- Per 100,000 cases, seed 1 (seeds 2–4 within 1%):
  - 68,506 reached a cutover;
  - 31,085 had concurrent honest chains;
  - 19,916 had a thief chain;
  - 23,872 needed a re-cut;
  - 39,320 had a device move;
  - 95,734 had forgeries.

  These are lower than before because lost devices now stop acting.
- New notes on seed 1 (accepted limits):

  | Note | Cases |
  |---|---|
  | Forged old wipe executed before crossing (V4's price, R1 premise) | 20,912 |
  | Invite sealed to a DKPK forged before the author crossed | 9,902 |
  | Device couldn't open its invite (forged DKPK), must re-pair | 1,693 |
  | Forged device invited (offline password test, R4-equivalent) | 4,209 |
  | Forged device made a device refuse the main chain (list check) | 41 |
  | Old wipe hidden by a forgery at its slot | 947 |
  | Wipe by a device itself removed or lost wipes nothing (ADR 0008) | 2,477 |
  | Wiper and lost device ended on chains that leave each other out | 174 |
  | R12′ for purges | 82 |
  | Removal known only to a device later lost | 1 |

  The earlier notes keep their meaning.
- **Ablation** (100,000 cases; first failing case on seed 1 / seed 2):

  | Rule switched off | Seed 1 | Seed 2 | Property |
  |---|---|---|---|
  | As designed before this review (V1, V2, V4, V6, V7 all off) | 1 | 1 | V2/P6, P7 |
  | V1 | 189 | 139 | V1/P6: invite sealed to a key forged after crossing |
  | V2 | 1 | 23 | V2/P6: forger's device invited by a crossed device |
  | V4 | 5 | 1 | P7: lost device never wiped |
  | V6 | 8 | 23 | P8: chain seals to a removed device's Kit |
  | V7 | 10 | 12 | P9: purged item back |
  | CU6b | 44,157 | 30,167 | P7 / P2 |
  | K1 | 1 | 66 | P1 |
  | CU5 | 8 | 14 | P6 |
  | CU7 eligibility | 16,012 | 9,125 | P2 |
  | CU4/CU8 re-issue | 2 | 0 | P2 |
  | CU6 | 34,683 | 9,125 | P2 |
  | CU7 re-cut | 196 | 42 | P5 |

  Every rule is still needed.
- **Still not modelled:** cryptography; mailbox expiry timing (V5, V9); pairing (V10); item kinds beyond add, edit and purge.

### Accepted risks (new or changed; the owner accepted N1–N3)
- **R1 legacy, widened.** A quantum forger *before a device crosses* can now also:
  - swap that device's DKPK (it re-pairs);
  - add a device the owner might not spot (it gets an offline password test, as R4);
  - make a device refuse the main chain through a forged device in its view (Devices list: "Re-invite");
  - wipe a device that hasn't crossed (V4's trade: a lost device must stay wipeable).

  All of these need a quantum computer before the first cutover finishes, which is the R1 premise.
- **N4. Server partition.** A malicious server can keep two chains apart for good. Each side is consistent; liveness only. Mitigation: B-T12.
- **N5. Lost knowledge.** A removal, purge or wipe known only to a device that is lost before it relays is lost. Purges by a device that never crosses are lost (R12′ for purges).
- **N6. Recovery gap.** After the Kit's setter is removed, or after a re-cut, there's no valid Kit until the owner makes one. The app nags until then.

### Build-time tests (B-T1…B-T15; the model's P1–P9 become property tests over the real registry)
1. **B-T1.** An invite opens only with the right password, chain, device and DKPK; any one changed fails. An invite whose ASKq doesn't give the genesis APKq is refused.
2. **B-T2.** An invite with Argon2 memory above 256 MiB is refused before any Argon2 runs.
3. **B-T3.** After joining, no copy of the invite's `salt_q` wrap stays on disk; `wrap_pw` uses the device's own salt and class parameters.
4. **B-T4.** A crossed device's re-cut seals to enrolment DKPKs. An old-chain `device_add` that swaps a DKPK, delivered after crossing, changes nothing (V1).
5. **B-T5.** A forged old `device_add` delivered after crossing changes neither list check nor invite list (V2).
6. **B-T6.** Two geneses with the same signer and body hash are one chain; different bodies are two chains (V3). An enrolment is judged against the invitee table, not the local old registry.
7. **B-T7.** A genesis with `hlc` beyond now + 24 h is refused.
8. **B-T8.** At day 90, an unjoined invitee is removed at the next password entry; one enrolled on any chain the device opened is not (V9).
9. **B-T9.** The old mailbox keeps wipe-pending segments after retirement until `wiped`. Archive deletion fires only from new-chain records (V5).
10. **B-T10.** A crossed sponsor's Welcome carries the chain and ASKq, and the joiner lands on that chain. A device that saw an invite but hasn't crossed refuses to sponsor (V10).
11. **B-T11.** An old-chain wipe executes on an uncrossed device that holds an invite, and never on a crossed one. Old-mailbox LockAll is ignored after crossing (V4).
12. **B-T12.** A device that sees another device's enrolment on a chain it can't open shows "on another chain" in the Devices list (N4).
13. **B-T13.** `kit_set`: a removed setter's Kit gets no new seals. A re-cut and a Reset ask for a new Kit (V6).
14. **B-T14.** A purge on a losing chain reaches the winner, and a straggler's carry of a purged item stays purged (V7).
15. **B-T15.** Old-version devices: an unpatched build ignores invites and q-segments without error, and shows "Needs an update" (CU "Devices left behind").

Kept from earlier phases: P3-1…P3-21 where they test `HSig`, ML-DSA keys, SLH-DSA admin signatures and `device_caps`. The era, pin, switch and `s_X` tests (C1–C10, M1–M23) are dropped with the gradual design.

### Phased build plan
1. **3a. Formats and crypto.** 0x02/0x03 `HSig`, ASKq, `q_genesis` with the invitee table, the invite object (V8), enrolment, `kit_set`, `chain_id = SHA-256`, segment v3. Tests: vectors, B-T1–B-T3, B-T6.
2. **3b. Registry and chain choice.** The q-registry (ADR 0003 §5 reused), CU4–CU9, K1, CU6b, V2's frozen view, V7 relays, levels and re-cut. Tests: the model's P1–P9 as property tests over the real code, B-T4, B-T5, B-T7, B-T14.
3. **3c. Mailbox and server.** The v3 mailbox label, old-mailbox invite objects, retirement with V5, the archive's read-only view and deletion. Tests: B-T9, B-T12.
4. **3d. Wipe, LockAll, pairing, Recovery.** V4, V6 and V10. Tests: B-T10, B-T11, B-T13.
5. **3e. App flow.** "Upgrade vault protection", the device-list confirmation, the 90-day nag and removal (V9), "Reset vault keys", the new-Kit prompt. Tests: B-T8, B-T15, and timings on a real phone (P3-10).
6. **3f.** A short re-check of the built code against V1–V10 before release.

### Questions only the owner can answer
1. **V4.** Keep a lost device wipeable until it crosses, at the cost of a forger being able to wipe an uncrossed device inside the R1 window? *Recommended:* yes, as written into V4.
2. **V6.** When the device that made the current Recovery Kit is removed, the Kit is void and the app asks for a new one. Acceptable, or keep it valid when the owner removes a device they say they still control?
3. **V9.** At day 90, remove unjoined devices automatically (recommended), or only prompt?
4. **N4–N6.** Accept them?

**Owner answers on the clean-cutover review, 2026-12-09:** V4 yes (lost devices stay wipeable from the old chain until they join); V6 yes (a Kit is void once its maker is removed; the app asks for a new one); V9 remove automatically after 90 days; N4, N5, N6 accepted. Build starts at step 3a.

## Step 3a build notes (formats and crypto, 2026-12-09)
Built as the build plan's step 3a lists it: `HSig` 0x02/0x03 with "both must verify", ASKq, `q_genesis` with the invitee table (V1), `chain_id = SHA-256(genesis body)` (V3), op v3, enrolment, `kit_set` (V6), the invite object (V8) and segment v3. Formats are in CRYPTO §6.7 (with the V8 exception in rule 1), vectors in `core/vectors/qchain.json`. Nothing writes these formats outside tests: this build still publishes `alg` 0x01 only, so existing vaults behave exactly as before. Code: `keylet-crypto::{agility, pq, invite}`, `keylet-sync::qchain`, `keylet-sync::mailbox` (segment v3).

**Crates, re-checked 2026-12-09.** `ml-dsa 0.1.2` and `slh-dsa 0.2.0` are still the newest releases on crates.io; RustSec lists only RUSTSEC-2025-0144 for `ml-dsa` (fixed long before 0.1.2) and nothing for `slh-dsa`. Pinned exactly: `ml-dsa` with `default-features = false, features = ["alloc", "zeroize"]`, `slh-dsa` with its defaults plus `zeroize`. The NIST ACVP KATs pass through the product crates (`keylet-crypto/tests/acvp.rs`, files fetched with the spike's `fetch-acvp.sh`, not committed): ML-DSA-65 keyGen 25/25 (through Keylet's own ξ → `DPK_pq`), sigGen 75/75 (15 external-μ-with-rnd cases skipped, as in the spike), sigVer 45/45 (36 expected rejections, the external ones through Keylet's own verifier); SLH-DSA-SHA2-128s keyGen 10/10, sigGen 28/28, sigVer 28/28 (24 expected rejections).

**Clarifications and deviations** (each is in CRYPTO §6.7):
- **One new label.** The genesis can't be an op (op v3 contains the `chain_id`, which is the hash of the genesis body), so it is a stand-alone object signed over its body bytes under a new label `keylet/v3/q-genesis-sig`, for both its 0x03 (ASKq) and 0x02 (author) blocks. S8's closed set grows by this one label; the prefix-free test covers it.
- **Op v3 binds the chain.** The design didn't fix the q-chain op format. Op v3 is the ADR 0003 op with key 1 = `chain_id` (32 B) instead of `vault_id` and key 0 = 3, signed `Op_bytes ‖ HSig 0x02` under the shared `keylet/v2/op-sig`. Binding the chain stops a member replaying a device's record from one chain of the vault into another (CU7 has several at once). Admin-signed q-ops sign `admin_content` = the op v3 bytes with the body re-encoded without its admin key, under `keylet/v2/admin-sig`.
- **The author's keys live in the genesis.** The genesis carries the author's fresh `DPK_pq` and DKPK (key 5); the author writes no enrolment of its own. Its Ed25519 half is checked under its DPK in the invitee table, like every enrolment (V3).
- **The snapshot is a reference.** The genesis holds the snapshot's length and SHA-256; the snapshot object, and the meaning of the embedded removals (key 8, opaque old-chain records here), are step 3b.
- **Kind numbers.** Op kinds 0x1D `q_enrol`, 0x1E `kit_set`; 0x1F reserved for Taint (3b); 0x19–0x1B (the gradual design's) retired, never to be reused. Envelope kind 0x0C (invite inner wrap), Sealed kind 0x18 (invite).
- **The invite binds twice.** V8's `"keylet/v1/q-invite" ‖ chain_id ‖ device_id ‖ DKPK` is the `ctx_aad` of both the Sealed 0x18 box and the inner Envelope 0x0C; IWK is `HKDF(MKey_q, vault_id, "keylet/v1/q-iwk" ‖ chain_id ‖ device_id)`. The Argon2 memory cap (256 MiB) is checked when the payload is decoded, before any Argon2. `QInvite::open` also checks the vault and chain against the genesis, that the invitee row's DKPK is this device's, that the genesis verifies, and that ASKq gives APKq.
- **Local re-wrap.** `OpenedInvite::into_local` re-wraps VKq as `wrap_pw` (Envelope 0x05, unchanged context) and ASKq as `admin_wrap_q` (Envelope 0x0A under AWKq, context `"keylet/v3/admin-wrap-q" ‖ vault_id ‖ chain_id ‖ device_id`), under a fresh `salt_pw` and the device's own parameters. Where these live (the q-chain local header) and deleting the stored invite are steps 3c/3e.
- **Segment v3** keeps Envelope 0x09 and the v1 AAD; the `chain_id` is inside the signed plain form; records and control messages share one segment. A pre-3a reader drops it as malformed (tested).
- **ξ storage is a trait.** `PqSeedStore` + `ensure_pq_seed` implement C10's rules (create only in a real keystore, write and read back before use, never regenerate); `split_pq_blob`/`join_pq_blob` give the 128-byte blob. The platform stores are TODO for step 3e.
- **Build.** SLH-DSA's generic code is instantiated in `keylet-crypto`, so that crate now builds at `opt-level = 3` in dev and test (one 128s signature: ~5 s unoptimised, ~75 ms optimised); debug assertions stay on.

**Tests.** B-T1 (`invite::tests` and `qchain::invites_check_against_the_genesis`: password, chain, device and DKPK each change fails; an ASKq that doesn't give APKq is refused), B-T2 (memory above 256 MiB refused before Argon2, at decode and by the author), B-T3 (the local wraps use a fresh salt and the device's own class, contain nothing of `salt_q` or the invite wrap, and open only with own-salt keys), B-T6 (same body re-signed = one chain, different bodies = different chains; enrolment judged by the table DPK, a thief with ASKq but another DSK refused). `HSig` strip (Ed25519 half re-tagged 0x01 fails, also as a v1 signature under all nine Ed25519 labels in use), downgrade (0x01 refused by policy once PQ is required; `alg` bytes can't be swapped between hybrids; device and admin blocks don't cross), cross-label (every pair of the nine labels) and half-mixing tests; op v3 and segment v3 accept only 0x02.

**What step 3b needs from this.** The q-registry consumes `QGenesis` (`open`, `chain_id`, `body().invitee`, `author_signer`), `verify_enrolment` → `Enrolment::signer`, `verify_qop`, `verify_kit_set`, and `QInvite`. Still to define there: the snapshot object and its signature; how embedded removals are checked (CU6); Taint (0x1F); the q-chain bodies of `device_remove`/purge/wipe and item ops under op v3 (kinds from the shared table); B-T7's genesis `hlc ≤ now + 24 h`; one enrolment per device (C8); `kit_set` counting rules (V6). Step 3c needs the v3 mailbox derivation (VKq + `chain_id`) for OLKq, MBID and MBT.

## Step 3b build notes (registry and chain choice, 2026-12-09)
Built as the build plan's step 3b lists it. Code: `keylet-sync::qbody` (op v3 bodies, the snapshot object), `keylet-sync::qreg` (the q-registry), `keylet-sync::cutover` (one device's chain choice: levels, list check, enrolment, carries, relays, genesis and re-cut plans, V1 invite keys, V2 frozen view). Formats and rules are in CRYPTO §6.7. Nothing outside tests calls this yet (the app flow is 3e, the mailbox 3c); the old chain's code paths are unchanged, so existing vaults behave exactly as before. The FFI is unchanged.

**How the pieces fit.** `QReg::replay(genesis, records)` is ADR 0003 §5 on a q-chain, order-free, CU3 as written: the invitees are anchor members, keyed by their own enrolment (the author by the genesis), two enrolled keys = no key (C8), knownness without cutoffs, removes from any key holder at any time, the strict cutoff for everything else. `Cutover` holds the chains a device opened (records verified on `ingest`, pending until their author's key arrives), decides with `choose` (Stay / Move / StartFromOld / Recut) and returns the `QBody` values to sign and publish: `enrol` (CU2, CU4, CU5, CU6b, V6 mover's Kit, V7 own old purges and wipes), `relays` (CU8, V7), `plan_from_old` and `plan_recut` (CU1, CU7, V1, V6 new Kit). The old chain is read only through an `OldView` the old engine computes; from the first crossing every rule reads the copy frozen then (V2: ids, keys, removals, own removals/purges/wipes; no content).

**What 3a left open, now defined:**
- *Op v3 bodies.* `item_put`/`item_purge` as op v1; `device_add`, `device_remove`/`device_lost` (with an `origin`: 0 = re-issued old removal, or the `chain_id` it was first made on), `history_purge` (the unsigned v1 body inside), `device_wipe` and `q_taint` all with a trailing 0x03 block. **New kinds:** 0x1F `q_taint` (as reserved) and **0x20 `q_carry`**: carries (CU5) and snapshots keep each write's original id and whether it was written on the old chain or a q-chain, which CU9 needs and an ordinary `item_put` can't express. Checked free in the §6.4 table (0x02, 0x03, 0x15 are named there; 0x05–0x0F stay unused).
- *The snapshot object.* `{0: 1, 1: nonce[32], 2: [carry write], 3: [purged item_id]}`; the genesis holds its length and SHA-256. The random nonce stops the public hash from confirming a guess of the content. It travels encrypted on the new mailbox (3c).
- *Embedded removals (CU6).* An embedded record explains an omission only if it opens under the reader's old OLK, its op signature verifies under its author's DPK in the reader's old view, and it is a `device_remove`/`device_lost` admin-signed under the old APK (`OldRemovalCheck`). Forgeable like everything old (R1 legacy), and read only when the chain is opened.
- *Taint (0x1F),* *B-T7* (a genesis more than 24 h ahead of local time is refused when opened), *one enrolment per device* (C8, by ML-DSA key fingerprint), *`kit_set` counting* (only while its setter, the op author, holds a key and isn't removed at any cutoff; latest by `(hlc, author, seq)`; a re-cut never inherits it; a mover re-issues only its own).

**Clarifications and deviations:**
- **V1, one more key source.** A device invited by a chain this device opened, but enrolled nowhere and unknown to its frozen old view, has its invite sealed to the keys that chain's invitee table lists (a password holder signed it). Without this, the property tests found a re-cut loop: such a device is a CU6 candidate (it is in an opened chain's invite list) but had no key, so every re-cut left it out and failed its own list check. Order: enrolment or add on an opened chain, then the frozen old view, then an opened chain's table.
- **Wipe on a q-chain** is `{target}`: it counts under the strict rule (author trusted, within its cutoff), the model's in-remove rule. It doesn't name its `device_remove` as ADR 0008's old-chain wipe does; the strict cutoff gives the same effect on a q-chain, where removes count from anyone.
- **Purges.** Both `item_purge` (a tombstone that voids the item whatever record brought it in) and `history_purge` (floors) take the strict cutoff and relay between chains (V7); the model's "purge" is the `item_purge` case.
- **Relays are computed in one pass** over all chains a device opened, then written (the model re-read after each chain). Anything missed is picked up at the next relay; the property tests reach quiescence the same way.
- **Seq keep-first per chain** as ADR 0003; a thief's equivocation can split replicas (the ADR 0003 trust limit, a note in the tests).

**Tests.**
- **Properties P1–P9 over the real code** (`keylet-sync/tests/cutover_props.rs`). The model's world, forger (device 9: any old record, DKPK swaps, forged wipes, fake invites), thief (all ten actions: chains with any invite list and a planted snapshot edit, `hlc` up to the B-T7 cap or past it, removes, an accomplice, slot equivocation, a second enrolment, its own Kit), schedules, delivery adversary and property checks are ported step for step; every device decision is the product code's. Two things stay abstract, as in the model: records enter as verified `QRec`s carrying the real ML-DSA key fingerprint that signed them (the real signature path is tested separately), and each replica's old view comes from the model's old registry (everything forged counts). **10,000 cases in the normal debug run** (seeds 1–4 × 2,500, about 12 s on four threads). **Long run, release: 100,000 cases with no failure on each of seeds 1, 2 and 3** (about 17 s each): `CUT_CASES=100000 CUT_SEED=n cargo test --release -p keylet-sync --test cutover_props long -- --ignored --nocapture`. Seeds 4–8 also pass at 30,000 cases each. Per 100,000 cases (seed 1; seeds 2–3 within 1%): 68,506 reached a cutover; 31,039 had concurrent honest chains; 19,916 a thief chain; 24,434 needed a re-cut; 38,681 had a device move; 95,734 had forgeries; 6,153 had a thief genesis refused by B-T7.
- **Oracle notes added** (accepted limits the model's checks didn't name, each found once the real code ran schedules the model didn't reach): *R12″ for q-chain removals* (a device already removed before the cutover, not yet aware of it, removes a device on its own chain; it is invited nowhere else and the target is the lost device, so nobody relays it: R12″ with N5); *R12′ for wipes* now also when the only q-chain wipe was written by a wiper that is itself removed (ADR 0008: it wipes nothing); *R1 legacy / insider*: a forged old removal makes some devices accept a thief chain that leaves a device out, while devices without that forgery refuse it (CU6 working as designed; the split is the R1 premise plus the thief).
- **Mutation check** (each rule broken in turn in the product code, release, first failing case on seed 1 / seed 2; where the model has the same switch its ablation fails at the same or a nearby case):

  | Rule broken | Seed 1 | Seed 2 | Property |
  |---|---|---|---|
  | V2 frozen view | 1 | 23 | V2/P6 (model: 1 / 23) |
  | V1 (live old registry, no enrolment keys) | 189 | 139 | V1/P6 (model: 189 / 139) |
  | CU4/CU8 re-issue | 2 | 0 | P2 (model: 2 / 0) |
  | CU5 own-only carry | 2,744 | 1,976 | P2/P6 |
  | V6 Kit under its own setter | 72 | 23 | P8 |
  | V7 purge and wipe relay | 71 | 44 | P9 |
  | CU6 list check | 14,904 | none in 30,000 | P2 |
  | CU6b old taint | 14,882 | 30,167 | P2 (model: 44,157 / 30,167) |
  | CU8 relay back with own cutoff | 48,030 | none in 100,000 | P2 |
  | CU9 provenance | none in 100,000 | none in 100,000 | — |

  CU9 is covered by its targeted test only: no schedule in 200,000 cases needs it once the strict cutoff, CU5 and V2 hold (the model has no switch for it).
- **Targeted** (`keylet-sync/tests/cutover_rules.rs`, 23 tests): CU3 (anchor members, keys from enrolment; removes whoever and whenever, strict cutoff for content; adds known without cutoffs, trusted only within), C8, CU4/CU5/CU6b at the first enrolment (with V4's "old control ignored once crossed" and V2's content-free frozen view), CU5 on a move (own q content and own snapshot only, own Kit only), CU6 (list check, embedded removals, invite lists of opened chains), CU6b (out before crossing, fallback once tainted), CU7 (order, levels, native cutoff 0 vs > 0, move back, re-cut, a self-removed device stays, an uncrossed device starts from its old view), CU8 (both relay directions, enrol first, no repeat), CU9 (provenance across snapshot and carry; old writes keep old cuts), V6, V7 (relay blocked only by a counting copy), **B-T4**, **B-T5**, **B-T7**, **B-T14**; and with real signatures: every q-op body signed and verified (wrong chain, wrong ASKq, missing ASKq refused), `ingest` holding a record until its author's enrolment arrives (the author signs under its genesis keys; a forged op in an unenrolled device's name never counts), the snapshot checked against the genesis reference, and embedded removals checked against real old records (wrong admin key, unknown author, junk refused).

**What step 3c needs from this.** The new mailbox derivation (VKq + `chain_id`) for OLKq, MBID and MBT; carrying q-ops (`QBody::sign` output) and the snapshot object (encrypted under VKq) in segment v3; invite objects (`QInvite`) and the genesis on the old mailbox, delivered to `Cutover::open_genesis` after `QInvite::open`; feeding `Cutover::ingest` from q-segments; computing `OldView` from the old engine (the registry's active devices and keys, removal records, the device's own removals, purges and wipes, its own live writes and the old-view state) and persisting `Cutover` (opened chains, records, current chain, frozen view, taint set); retirement with V5 and the archive's read-only view (B-T9, B-T12). Step 3d wires V4 (`Cutover::honours_old_control`) into wipe and LockAll handling, V6 into Recovery (`Cutover::kit`) and V10 into pairing (a crossed sponsor adds the joiner with a q `device_add`).

## Step 3c build notes (mailbox and server, 2026-12-09)
Built as the build plan's step 3c lists it. Code: `keylet-crypto::keys` (`q_mailbox_keys`, the v3 labels), `keylet-sync::mailbox` (`QObject`, `open_segment_v3_any`), `keylet-sync::qsync` (one device's cutover over the mailbox: `QSync`), `keylet-sync::engine::archive` (`OldView` from the old engine, the read-only archive, the retired old mailbox, archive deletion), `keylet-store` schema v6, `keylet-vault::cutover` (sealed state, key re-wraps). Formats are in CRYPTO §6.7. Nothing in the apps starts a cutover (3e); a vault that never saw one has no cutover row and syncs exactly as before. The FFI is unchanged. **The server is unchanged** (see below).

**How it runs.** The platform's mailbox loop gains two calls on each side: `QSync::receive_old` takes the cutover's objects from the *same* old-mailbox downloads the engine reads (the engine drops v3 segments as malformed, as a pre-3a reader does), `QSync::reads`/`receive_q`/`plan`/`uploaded`/`acked` run the new mailboxes exactly like the engine's (key id `(0, chain_id)`, so `MailboxRef`, `Download` and `PlannedUpload` are reused), and `QSync::apply_archive` sets the old engine's archive state after every round and load. `QSync::password_entry` is one master-password entry: open every pending invite (`QInvite::open` → `Cutover::open_genesis`, embedded removals checked with `EngineCheck` against the old ring and APK), V9 removals, `Cutover::choose`, `enrol` on a move, `relays`. `StartFromOld` and `Recut` are returned to the caller, who confirms the device list and calls `QSync::start` with `plan_from_old` or `plan_recut`.

**What 3b left open, now defined:**
- *v3 mailbox.* `HKDF(VKq, vault_id, label ‖ chain_id ‖ u32(0))` with `keylet/v3/q-olk`, `keylet/v3/q-mailbox-id`, `keylet/v3/q-mailbox-token`. Epoch 0 only (a q-chain has no VK rotation yet; the epoch is in the info so a later rotation needs no new label).
- *Objects.* Geneses, invites and enrolment notices on the old mailbox, snapshot parts (≤ 3 MiB each, checked as a whole against the genesis) on the new one, all as typed entries of a v3 segment's control list. The genesis goes once to all peers, each invite alone to its invitee.
- *`OldView` from the old engine* (`Engine::old_view`): active devices, every known device's keys (from its counting `device_add`), removals and their records, own removals, wipes and purges, own and all writes (every retained write, history included), purged items. **Own purges come from the log only**: a compacted purge is causally stable, so every device already holds its tombstone and the author's snapshot carries it.
- *Persistence.* Schema v6 adds two tables and touches no existing row (tested: a v5 database's every row is identical after migration). The state is sealed like a local record under the write key's LRK; on load every genesis, record and snapshot re-verifies. VKq and ASKq are never in it: they are the invite's local re-wraps (`q_keys`), unwrapped by the caller at unlock (3e) and handed back with `set_chain_keys`.

**Clarifications and deviations:**
- **Delivery is simpler than ADR 0003 §14.** Every device sends every verified record of a chain (any author) to every member that hasn't acknowledged it or had it from this device, once. No held-range bookkeeping: a q-segment leaves the server only when read or at expiry, and an invitee unread for 90 days is removed (V9). After a server change or data loss, `QSync::reset_delivery` (the counterpart of `mailbox_bind_server`, wired in 3e) sends everything again. Only the author sends the snapshot.
- **B-T12 needs a notice.** A device can't see enrolments on a chain it can't open (they are under that chain's VKq), so a joiner also publishes its signed `q_enrol` and the genesis on the old mailbox. Any device holding the genesis verifies it (`verify_enrolment`) and shows the device "on another chain". The genesis alone does the same for its author.
- **"Settled" (V5) includes "past its 90 days".** The ADR lists "enrolled, removed, or past its 90 days" for the archive date; retirement uses the same rule, so an invitee pending past day 90 retires the old mailbox even before a password entry removes it. Retirement keeps wipe-pending delivery (ADR 0008 window: 90 days from the order); nothing else goes to the old mailbox, not even old records a crossed peer lacks.
- **Archive deletion** tombstones every old item and drops every old item-op record; device ops stay (registry, wipe delivery), and from then on old-mailbox records are not taken (wipe reports still are). The engine flag is in memory and recomputed from the cutover state on every load; the tombstones persist through the normal delta.
- **Read-only archive.** Once crossed, `put`, `purge` and history purges on the old engine fail with `Error::Archived` (the vault maps it to `ReadOnly`). Device removals and wipes for devices left behind can still be written there (ADR "Pending removals and wipes"). The old engine keeps receiving old records until deletion; they only change the archive's view, never the new chain (V2).
- **Late joins after day 90** need the invite still on the server, which drops it at its 90-day expiry; so in practice V9 and the server expiry close the window together. No server change keeps invites longer: V9 makes the limit a removal, not a server rule.
- **Byte-identical traffic.** Ciphertext can't be compared byte for byte (every seal draws a fresh nonce), so the test restores two identical copies of a device and compares, round by round, the reads, every upload's mailbox, token, writer, readers, length and opened plain content, the acks, and the engine state, with and without an idle `QSync`.

**Server.** No change needed. New labels are client-side derivations; a q-mailbox is just another mailbox id. Sizes against the 64 MiB per-mailbox quota (spike numbers): a q-op record is ~3.6–11.5 KB (admin kinds carry a 7.9 KB 0x03 block), so a cutover's records are small; the snapshot of a 5,000-login vault (~10 writes per item, ~110 B per write) is ~5.5 MB in two parts, stored once for every invitee with the same needs; the old mailbox carries one genesis (≈ 12 KB + 1.3 KB per invitee, more only with many embedded removals) and one ~1.4 KB invite per invitee. The 4 MiB segment limit is respected by splitting records and snapshot parts. The second mailbox is the ADR's "about 2× one vault's ops" for up to 90 days; each mailbox has its own quota. `SELF_HOSTING.md` is unchanged.

**Tests.** `keylet-sync/tests/cutover_mailbox.rs`, real engines, real signatures, an in-memory server:
- **End to end** (4 vaults plus a removed phantom): old content, an old purge by 2, an old remove-and-wipe of 5 by 1; **two devices start a cutover at the same moment**; 4 reads the old mailbox without a password and sees 2 "on another chain" (**B-T12**); 2 joins by password (both invites open) and takes the better chain; the losing author moves at its next password entry (CU7); all three converge with the same content; the removal and wipe of 5 and the purge are on **both** chains (CU4 re-issue, CU8/V7 relay); both snapshots arrive; at day 91 a password entry removes 4 (**V9**) and every device sees it; the old mailbox retires (V5), the archive is read-only and still reads, a retired engine uploads nothing; 90 days after the last invitee settled the archive is deleted (not a millisecond before), the new chain is untouched, and a restored engine is still deleted.
- **B-T9**: after retirement the only old-mailbox uploads are the wipe deliveries to the wipe-pending devices; a crossed peer gets no old records; the segments wait on the server; an uncrossed device honours its old wipe and reports `wiped`; the archive date doesn't move with old-chain traffic; an uncrossed device is never retired or read-only.
- Cutover state round trip (byte-identical re-encode, same records and snapshots, no chain keys), a truncated state refused; the unchanged-vault traffic test above. `keylet-vault/tests/cutover_state.rs`: a vault without a cutover is unchanged and editable, a saved state comes back, a state from another vault doesn't open. `keylet-store`: v5 → v6 migration leaves every row unchanged. `keylet-crypto`: the q derivation recomputed with HKDF, distinct per chain, epoch and label and from the v1 keys.
- The 3b property tests (`cutover_props`, 10,000 cases) and targeted rules stay green.

**What step 3d needs from this.** V4: wire `Cutover::honours_old_control` into the engine's wipe and LockAll handling (the old engine still executes an old wipe or LockAll after crossing; `Archive::read_only` is the natural switch), and q-chain LockAll/`wiped` as a new `QObject` type on the q-mailbox. V6: `Cutover::kit` into Recovery (a `kit_set` written with `QSync::write`; RPK seals of VKq). V10: a crossed sponsor adds the joiner with a q `device_add` via `QSync::write` and the Welcome carries `chain_id`, ASKq and the genesis; the joiner starts with `QSync` holding that chain (a `reopen` plus `set_chain_keys` path exists). Wipe execution on a q-chain (`Cutover::wiped_on_q`) and delivery of q wipes to removed members (the q-plan skips removed devices today). Step 3e: unlock unwraps `q_keys` (`wrap_pw` under the chain's own salt) into `set_chain_keys`; the app runs `receive_old`/`receive_q`/`plan` in its sync loop and calls `save_cutover` after each round; the 90-day nag before V9 removes; `reset_delivery` beside `mailbox_bind_server`.

## Step 3d build notes (wipe, LockAll, pairing, Recovery, 2026-12-09)
Built as the build plan's step 3d lists it: V4, q-chain LockAll and `wiped`, wipes on the new chain and their delivery, V6 and V10. Code: `keylet-sync::engine` (`honours_old_control`), `keylet-sync::qcontrol` (new), `keylet-sync::qsync` (LockAll, wipes, Kit, sponsor and join), `keylet-sync::cutover` (`adopt`; the re-cut Kit fix below), `keylet-store` schema v7 (`q_recovery`), `keylet-vault` (Welcome version 2, `sponsor_on_chain`, `commit_q_kit`, `open_q_recovery`, the sponsor refusals), `keylet-ffi` (the new errors' messages). Formats are in CRYPTO §6.7 and §8.5, and ADR 0003 §11. Nothing in the apps crosses yet (3e), so a vault that never saw a cutover locks, wipes and pairs exactly as before: every new path starts from a stored cutover state, and none exists without one.

**What each item became:**
- **V4.** The old engine's `wipe_order` and its `LockAll` check consult `Engine::honours_old_control`, which is false once the archive is read-only, i.e. once the device crossed (`QSync::apply_archive` sets it on every load and round). An uncrossed device, invite or not, still obeys both.
- **LockAll and `wiped` on the new mailbox.** A new `QObject` type 5 carries a signed q control message, `content ‖ HSig 0x02` under the existing `keylet/v2/ctl-sig` (the type and the `chain_id` are in the signed content, so no new label). The ADR 0008 checks are kept one for one: active sender under its one key, a persisted per-sender high-water mark with 30 s spacing, the unlock window and the 24 h bound, sender rate limit, a 10-minute outbox; `wiped` once, from the target of a counting q wipe naming it. `QSync::receive_q` now takes `now_ms` and returns `QReceived { tops, lock_from, wiped }`; `lock_from` goes to the same app path as the old chain's, so the S3 deferral during an admin sheet (`keylet-ffi::remote`) applies unchanged once 3e wires it.
- **Wipes on the new chain.** `QSync::remove_and_wipe` writes a q `device_remove` and `device_wipe` per device. *Delivery decision:* a removed member that **joined** the chain gets its order on the chain's own mailbox: every planning round sends it, as the only reader, the device-op records (enrolments, adds, removals, wipes, taints; never content, Kit or purge records) it hasn't had, until it reports `wiped` or 90 days pass; what was sent is persisted (no resend loop, as ADR 0008's build). A device that **never joined** can't read the chain, so the same call also removes and wipes it on the old chain with the old ASK; it obeys that until it crosses (V4), and the old mailbox keeps carrying it after retirement (V5). Both cases are one call, and both reports are taken (`QSync::wipe_status`, `Engine::wipe_status`). The removed member reads its order with `QSync::wipe_order` and signs its report with `wiped_uploads` before deleting anything.
- **V6.** `QSync::set_kit` writes the `kit_set`; `QSync::kit`/`needs_kit` give the counting Kit and the nag. `UnlockedVault::commit_q_kit` (phase two of CRYPTO §7.1; the caller holds RK while the kit is shown) seals VKq and ASKq to the RPK into `q_recovery` (schema v7, a new table only) and voids the old Kit (owner answer 6). `open_q_recovery` opens only a Kit that counts on the current chain.
- **V10.** `QSync::sponsor_mode` is `Old`, `Chain(c)` or `Refuse` (an invite held or a chain opened without crossing). `UnlockedVault::sponsor` (the old pairing) refuses after a cutover: `UpgradePending` for `Refuse`, `ChainSponsorRequired` once crossed. `UnlockedVault::sponsor_on_chain` writes the q `device_add` and returns a version 2 Welcome with the q-chain export; `Welcome::join_chain` and `QSync::join_sponsored` are the joiner's side. Clear messages (FFI): a version above 2, or a q Welcome on this build's `Vault::join`, says "Update Keylet on this device first"; a joiner record without an ML-DSA key says "Update Keylet on the other device first"; an uncrossed sponsor with an invite says to finish the upgrade first.

**Deviations and clarifications:**
- **`wiped` after crossing is still taken.** V4's text says a crossed device ignores old-chain `wiped` too. The build keeps taking it: V5 keeps the old mailbox's wipe-pending delivery "until each reports `wiped`", which needs the report, and a forged report only stops a delivery and changes a status line (the ADR 0008 "reported" wording already says it can be forged). LockAll and wipe orders are ignored as written.
- **A re-cut author no longer carries its own Kit.** 3b's `enrol` let any mover, the re-cut author included, re-issue its own `kit_set`, so after "Reset vault keys" the old Kit counted on the new chain while the plan said `needs_kit`. V6 says a re-cut never inherits a Kit; now only a mover that is not the new chain's author carries its own. The 3b targeted tests and the property tests (10,000 cases debug; 100,000 on each of seeds 1–3 in release) stay green.
- **The pairing export is not signed as a whole.** V10 says "the export is `HSig`-signed q-chain state". Every record in it carries its own `HSig` 0x02 (and 0x03 where admin), the genesis is signed by ASKq and its author and hashes to the Welcome's `chain_id`, and the snapshot is pinned by the genesis; the Welcome (sealed to the joiner's X-Wing key) pins the export's length and SHA-256. One more signature over the bytes would add nothing the joiner checks.
- **No q-only vault yet.** The joiner's side ends at a `QSync` on the chain (`Welcome::join_chain`). A vault database for a device that never had an old chain (no old engine, keys from the q `device_add`, the device's name) is 3e, so this build's `Vault::join` refuses a version 2 Welcome with a clear message, and `sponsor_on_chain` has no FFI entry yet. The joiner record must also carry an ML-DSA key, which needs 3e's platform ξ stores.
- **Residual risk (new, for 3e/3f): no VK rotation on a q-chain.** A removed member still holds VKq and the q-mailbox token. Planning never lists it as a reader of content, but a malicious server (or one that serves any segment to a token holder) can hand it content written after its removal. ADR 0008 §1's "can never read anything written after the removal" therefore holds on the old chain only. A q-chain VK rotation (the epoch is already in the q-mailbox derivation) or "Reset vault keys" after a removal closes it; 3e should at least offer the reset after a remove-and-wipe.

**Tests.** `keylet-sync/tests/cutover_control.rs` (7, real engines and signatures, in-memory server): **B-T11** (an old LockAll locks an uncrossed device with an invite and not a crossed one; an old wipe executes on the uncrossed one and never on the crossed one, also after a restart; with the switch off the same order is seen, so only V4 stops it), q LockAll (members lock, a device that never joined doesn't; sender rate limit; replay refused, also after a restart; a removed sender, a stale message; an uncrossed device can't send), a joined device's q wipe (only device ops go to it, it finds its order, reports once, nothing more is sent after a restart), a never-joined device's wipe through the old chain (and its report through the old mailbox), **B-T13** (a Kit counts under its setter only, not once the setter is removed, a new Kit counts, a re-cut needs a new one), **B-T10** (sponsor modes, the joiner lands on the chain with the same content, both ways over the mailbox; a wrong ASKq, chain, key or a tampered export is refused), and **end to end**: a cutover, pair 6 onto the chain, LockAll from 6 reaches every member, remove and wipe of a joined device (3) and a never-joined one (4), both wipe and report, the chain carries on with 1, 2 and 6. `keylet-vault/tests/cutover_pairing.rs` (4): the version 2 Welcome and `join_chain`, the refusals (`ChainSponsorRequired`, `JoinerOutdated`, `UpgradePending` with a real invite, `ChainWelcome`, `WelcomeNewer`), the q Kit's seals, the old Kit voided, a restart, and a re-cut with no Kit. `keylet-store`: v6 → v7 migration. A mutation check (V4 switched off) fails B-T11.

**What step 3e needs from this.**
- Run `QSync::receive_q(.., now)` in the sync loop and feed `lock_from` into the existing remote-lock path (`keylet-ffi::remote`, S3 deferral included) and `wiped` into the Devices list; call `QSync::set_unlocked_at` at unlock; run the wipe executor on `QSync::wipe_order` as on `Engine::wipe_order`.
- "Lock all" calls both `QSync::lock_all` and, while the old mailbox isn't retired, `Engine::lock_all` (devices that haven't crossed still read only the old one). The Devices panel's wipe uses `QSync::remove_and_wipe` once crossed (it needs the old ASK when a device never joined), and shows both wipe statuses.
- Pairing: the joiner record gains its ML-DSA key (ξ store), `sponsor_on_chain` gets an FFI entry beside `sponsor`, and the joiner side builds a q-only vault from `Welcome::join_chain` (plus the device's name, which the q `device_add` doesn't carry yet).
- The new-Kit prompt: `QSync::needs_kit` after crossing, a re-cut or the setter's removal; RK made and shown, then `commit_q_kit`. The recovery flow that sets a new password from `open_q_recovery`.
- Offer "Reset vault keys" after a remove-and-wipe on a q-chain (the residual risk above), or build a q-chain VK rotation.

**Owner answer, 2026-12-10 (after 3d):** the new chain must rotate the vault key automatically on every removal, as the old chain does, so a removed device can never read later content. Design note and review before build; this lands before 3e ships.

## New-chain VK rotation on removal (design, 2026-12-10)
The owner's answer after 3d: a q-chain rotates its vault key automatically on every removal, as the old chain does, so a removed device can't read anything written after its removal, even through a malicious server. The design stays as close as it can to the old chain's (ADR 0003 §12, CRYPTO §6.6) and changes only what a q-chain needs. Rules QK1–QK9:

- **QK1. Keys.** A q-chain key is named `(epoch, commit)`, `commit = HMAC-SHA256(VK, "keylet/v3/q-vk-commit" ‖ vault_id ‖ chain_id ‖ u32 epoch)`. The genesis key is the invite's VKq, named `(0, chain_id)` (the 3c mailbox key id). Each key has its own mailbox: `q_mailbox_keys(VK, vault_id, chain_id, epoch)`, as 3c already derived with the epoch in the info. So a new key means a new OLK, MBID and MBT: a removed device can't even find, let alone read, the new mailbox.
- **QK2. Key ops.** Two new kinds, op block only (no admin block, as the old chain's): `q_vk_rotate` (0x21) `{0: epoch, 1: commit, 2: [excluded device_id], 3: [[device_id, delivery]]}` and `q_vk_grant` (0x22) `{0: device_id, 1: [[epoch, commit]], 2: delivery}`. A delivery is `Sealed(0x10)` of `n × (u32 epoch ‖ VK)` to the recipient's q-chain DKPK (the one its enrolment, its `device_add` or the genesis `author_keys` bound to its one ML-DSA key), `ctx = "keylet/v3/q-vk-delivery" ‖ chain_id ‖ recipient ‖ author ‖ u64 seq`. A receiver takes a key only if its commit matches a verified rotation's name. Key ops travel under the genesis key, which every member holds.
- **QK3. Validity**, as the old chain: a rotation counts under the strict rule (author trusted, under its one key, `seq ≤ cut(author)`); epoch ≥ 1 and dense (epoch 1, or a valid key at the epoch below). Concurrent rotations at one epoch are all valid.
- **QK4. What is written under which key.** Only item content (`item_put`, `q_carry`) is written under the writer's write key; the op's `epoch` is that key's. Every other record (device ops, removals, taints, wipes, purges, `kit_set`, key ops) stays under the genesis key, so a member that only opened a chain (CU8 relays, V7 purges) and a removed member awaiting its wipe (3d) still read them. Each record travels only in segments sealed under its own key; a relaying device keeps the key the record came with.
- **QK5. Exposure and the write key.** In a device's view, key K is *exposed* if some device X removed there (other than itself) holds K by a counting key op, or is K's author, or *may have been keyed* (an invitee, an added device, or a device a chain-origin removal names) and K's counting rotations don't all list X as excluded (the genesis key: always exposed once any such X is removed). The *write key* is the best held, valid, unexposed key by `(epoch, hlc, author, commit)`. A device active on the chain that holds none **rotates first**. This is stricter than the old chain (which only rotated when the top epoch was tainted and otherwise kept writing at an older epoch).
- **QK6. Rotation.** `VK' = rand(32)` at one above the highest valid epoch, delivered to every other device active here with a DKPK, listing every device removed here as excluded. Written in the same action as `remove_and_wipe` (one action, as the old chain), and by maintenance whenever the device holds no clean key (a removal it learned from others, a concurrent rotation that went to a removed device).
- **QK7. Grants.** Maintenance grants every held key (not the genesis key) to every active device that doesn't hold it, but only once every device that *any* verified rotation naming the key lists as excluded is removed in the granter's view too: a grant never hands a key to a device its author meant to keep out, and a granter that hasn't seen a removal yet waits.
- **QK8. Mailboxes.** A device reads the mailbox of every key it holds and acks per key. It sends a record under key K to a peer only if the peer holds K by a counting key op (else maintenance grants it first). What was sent is tracked per peer and key.
- **QK9. Interactions.**
  - *Snapshot and old records.* The genesis snapshot and everything written before a removal stay under their key. The removed device keeps what it had: no system can prevent that (CRYPTO §6.6 step 5). The ring is never pruned, so members keep reading old records.
  - *Concurrent removals.* Two removers each rotate. Once the removals meet, each key went to a device the other removed, so both keys are exposed and the chain rotates again until a key is clean. Excluded lists make this end: a key that excludes every removed device and went to no removed device is clean everywhere.
  - *Re-cut / "Reset vault keys"* starts a new chain with a fresh genesis key. A removal relayed onto it exposes that key, so the new chain rotates as above.
  - *Offline devices.* The rotation waits in the genesis mailbox. An offline member opens its delivery when it returns and reads the new mailbox from the start. A device that enrols after a rotation is granted the key (QK7).
  - *Malicious server.* It can hand a removed device every segment of every mailbox. The removed device holds no key written after its removal: no delivery is sealed to it (no rotation lists it, grants are gated), and the mailbox keys derive from the VK, so a key's segments open only for its holders.
  - *V5 retirement* is unchanged (decided by genesis-key records).
  - *Wipe delivery (3d)* is unchanged. The removed member still reads the genesis mailbox, which now carries no content written after its removal.
  - *Kit (V6).* The Kit seals VKq. Every new epoch must reach it: while the Kit counts, the setter's `q_recovery` seal is re-sealed to the RPK with the whole ring after every change.
  - *Pairing (V10).* The sponsor grants the joiner by maintenance after the add, and the export carries each record's key and the sponsor's ring.

**Accepted limits (for the owner).**
- Removed devices keep reading genesis-key records: device ids in removals, wipes, purges (item ids only) and `kit_set` (the RPK). No item content.
- An insider limit stays: a removed thief can read through an accomplice that is still a member.
- More rotations than the old chain: a writer with no clean key rotates first, and each concurrent removal costs one extra rotation per remover.

### Model results (`spikes/0013/cutover-model`, 2026-12-10)
The model has key ops, per-key visibility (a device sees a record only if it holds its key), the write key, maintenance, and a new property **P10: a removed device never holds the key of item content an honest device wrote after it counted that device removed.** The check uses ground truth: every key op ever written, whether delivered or not, i.e. what a server that hands out everything gives.

- **Fixed rules:** 100,000 cases with no failure on each of seeds 1, 2 and 3. P10 was checked in 17,231 / 17,197 / 17,259 cases, and rotations ran in 41,447 / 41,779 / 41,459 cases.
- **Ablation (seed 1 unless noted):**
  - Rotation off fails P10 at case 8.
  - Old-chain write rule instead of QK5's strict one fails P10 at case 1,019.
  - No grant gate (QK7): no quiescence at case 4,450 (grants and rotations loop).
  - No excluded-list exposure (QK5 "may have been keyed"): P10 at case 163,242 on seed 2. No failure in 100,000 cases on seed 1 (300,000 cases were run on seeds 2–4).
  - Every earlier switch still fails as before.
- **What the model changed in the design:**
  - Purges first went under the write key. That broke P9 (a device that only opened a chain missed a purge, seed 3 case 94,842), so only content uses the write key (QK4).
  - A version-vector "deps" list on rotations never closed, because records a device can't open leave holes, and the chain looped rotating. It was replaced by an explicit excluded list.
- **Older limit, found again:** past 100,000 cases the model fails P1 convergence with a thief at seed 3 case 134,629 and seed 4 case 170,332. The committed 3d model fails at the same cases without any of this work, so it is not from VK rotation. It is for the 3f review. *(Resolved 2026-12-10: an accepted limit the model's oracle didn't exempt; see "P1 convergence fix" below.)*

## New-chain VK rotation build notes (2026-12-10)
Built as designed above. Code:
- `keylet-crypto`: `q_vk_commit`, `aad::q_vk_delivery`.
- `keylet-sync`: `qchain` (kinds 0x21/0x22), `qbody` (`Rotate`, `Grant`; strict decode; a record's `epoch`; a non-content record at an epoch other than 0 is refused), the new `qring` (`QKeyView`: candidates, validity, exposure, write key, rotation parties, grants; pure), `cutover` (a cached `QKeyView` per chain), `qsync` (the ring, per-key mailboxes, tags, acks and sends, `content_key`, `rotate`, `absorb_keys`, `maintain_keys`; maintenance in `plan`, `remove_and_wipe`, `password_entry` and after a sponsor's add; export and join with tags and ring; state version 3).
- `keylet-vault`: the Kit seal carries the ring and is re-sealed on save; `open_q_recovery_ring`.

A vault that never cut over is untouched: every path starts from a cutover state. Formats are in CRYPTO §6.7.

**Deviations and clarifications:**
- **The ring is in the sealed cutover state.** 3c said the cutover state never holds VKq, and it still doesn't: VKq stays in `q_keys` under the password wraps. Keys above epoch 0 are kept in the cutover state (an Envelope 0x0B local record under the write key's LRK, as the old chain keeps its ring in its encrypted sync state). Each is checked against its commit on load. State version 3; versions 1 and 2 still load.
- **`QSigner` gains `qdk`,** the X-Wing key pair of the device's q DKPK, to open deliveries. No product code builds a `QSigner` yet (3e). The platform must store this key beside ξ; that is for 3e.
- **The grant gate reads every verified rotation naming the key,** counting or not, as the model does. The real-code harness found two failures when the build used only counting rotations: P10, and a grant/rotate loop, both with a thief equivocating a removal. An extra "grant only valid keys" rule was tried and dropped: it starved members of a key that carried content written before its author's removal (P1).
- **The 3d wipe delivery sends nothing new.** Rotations and grants aren't device ops, so the removed member's delivery stays as in 3d.

**Tests.**
- **P10 as a property test over the real code** (`keylet-sync/tests/cutover_props.rs`). Replicas track the keys they hold through `Rotate`/`Grant` records and take a record only once they hold its key. The write key, rotation, maintenance and grants are `QKeyView`'s. Ground truth is every key op written. 10,000 cases in the normal debug run. In release, 100,000 cases on each of seeds 1–3 with no failure: P10 was checked in 17,489 / 17,348 / 17,297 cases, with rotations in 40,932 / 41,320 / 40,982 and grants in 18,416 / 18,411 / 18,300. A mutation (writes always under the genesis key) fails P10 at case 8.
- **Targeted tests** (`keylet-sync/tests/cutover_control.rs`, real crypto, in-memory server that now logs every segment it ever took):
  - A removed device that a malicious server hands every segment of every mailbox, under every key it reads, can't open any content written after its removal. Its keys open only the earlier content; a member's keys open the new content. With writes forced under the genesis key, this test fails.
  - Concurrent removals (1 removes 3 while 2 removes 4): both epoch-1 keys become exposed, the chain rotates to epoch 2, the members agree, and neither removed device reads new content.
  - An offline member catches up through the rotation.
  - A late enrolment is granted the key.
  - A device paired after a rotation gets the ring.
  - The ring survives the state round trip, and a wrong key is refused.
- `keylet-vault/tests/cutover_pairing.rs`: the Kit carries a rotated key after a save.
- `keylet-crypto`: the commit and delivery context are bound and separate from the old chain's.
- Every 3b/3c/3d test stays green; the two 3d tests that counted records written by remove-and-wipe now count the rotation too.

**What 3e needs from this.**
- Store the q DKPK's X-Wing secret beside ξ and pass it as `QSigner::qdk`.
- Call `save_cutover` after each round (it re-seals the Kit).
- A recovered device feeds `open_q_recovery_ring` into `QSync::add_ring_keys`.
- Nothing in the UI: rotation is automatic.

**For the 3f check.**
- QK5's exposure rule and QK7's gate (the two rules the ablation and the harness show matter).
- The older P1 limit past 100,000 cases. *(Done: "P1 convergence fix" below.)*
- The owner questions below.

**Questions only the owner can answer.**
1. Accept that genesis-key records (device ids, purged item ids, the Kit's RPK) stay readable to removed devices?
2. Accept the extra rotations?
3. Accept chain keys above epoch 0 in the sealed cutover state?
4. Accept the accomplice limit as on the old chain?

**Owner answers on new-chain VK rotation, 2026-12-10:** (1) removed devices may still read first-key bookkeeping (removed/wiped device ids, purged item ids, Kit public key), never item content: accepted; (2) extra rotations under concurrent removals: accepted; (3) newer keys kept in the encrypted cutover state: accepted; (4) a removed thief reading through a member accomplice: accepted, as on the old chain.

## P1 convergence fix (2026-12-10)
The model failed P1 with a thief at seed 3 case 134,629 and seed 4 case 170,332. **Verdict: a known, accepted limit that the model's oracle didn't exempt.** It is not a model bug in the rules and not a design gap. The real-code harness already exempts this exact situation (the 3b oracle note "R1 legacy / insider: a forged old removal makes some devices accept a thief chain that leaves a device out, while devices without that forgery refuse it"), but the model never got that note.

**What happens (shrunk: 6 steps on seed 3, 5 on seed 4).**
- Before anyone crosses, the quantum forger writes an old removal of device X. It reaches some devices and not others. On seed 3 a second forged record at the same old slot hides it from device 0 (keep-first). On seed 4 it goes to some replicas only.
- The thief starts a chain that leaves X out and embeds no removal for it.
- Devices that hold the forged removal don't count X as a member, so the thief's chain passes their list check (CU6). They move to it: it ranks highest.
- A device that never saw the forgery still counts X. The thief's chain fails its list check, so it stays on another chain. On seed 3 that is the honest chain, which embeds the removal and so explains X. On seed 4 it is an honest chain that leaves out a different device, which a second forgery removed in its author's view.
- The honest devices end on two chains. Each side is consistent.

**Why it's accepted.** It needs both a forgery that some devices held before crossing (the R1 premise) and a thief who leaves a device out without embedding the removal (the insider). CU6 does what it's for: a device refuses a chain that drops a member it knows. A probe of 200,000 thief-only cases (old removals by the thief, selective delivery, thief chains, no forger) found no split. The Devices list shows the other side as "on another chain" (B-T12), and the remedy is a re-invite.

**Real code: same behaviour.** Both shrunk schedules replayed through the real code (`cutover_props`) end in the same split, chain for chain, and the existing oracle note covers them. The real code was never failing. Its long runs pass 200,000 cases on seeds 3 and 4 both before and after this change.

**Fix (oracles only; no rule and no product code changed).**
- The model gets the 3b note, written tighter: `World::thief_chain_split_by_forged_removal`. It applies only when:
  - the main chain is a thief chain;
  - the stranded device fails CU6 on it;
  - every device the chain leaves out without an embedded removal, as the stranded device sees it, has a forged old removal that an honest device on the main chain held when it crossed.
- The real harness's note now uses the same tight condition (it used to need only "some forged removal of a left-out device").

**A second limit, found once those cases were noted (P7, seed 3 case 153,595).** The setup:
- Lost device 1 crossed onto its own chain before devices 0 and 2 removed and wiped it.
- The thief removed wiper 2. Device 2's relay of that removal into chain 1 has cutoff 0 (CU8), so its wipe there doesn't count (ADR 0008 in-remove rule).
- A forgery left wiper 0 out of chain 1.

Each limit alone was already a note, but only when it covered *every* wiper. Mixed, the oracle reported a failure. The real code reaches the same state once the thief's genesis is inside the B-T7 bound. The oracles in both harnesses now judge per wiper: a wiper must be removed or lost, or must never have opened the lost device's chain. They need a forger or a thief, and they record the note "each wiper is removed or left out of the lost device's chain".

**Tests.**
- Model `tests/cutover.rs`: `p1_thief_chain_split_by_forged_removal` (both shrunk cases; the split is noted, and seed 3 without the thief has no failure) and `p7_wipers_removed_or_left_out`.
- Real code `keylet-sync/tests/cutover_props.rs`: the same two tests, replayed through the product code. The P1 test also asserts that the real code reaches the split.

**Long runs (release, thief in half the cases, P1–P10).** 200,000 cases with no failure on each of seeds 1–4, in the model and in the real code. Notes per 200,000 cases (seeds 1/2/3/4):
- the P1 split: model 0/1/1/1, real 0/1/0/1;
- the mixed P7 case: model 0/0/1/0, real 0;
- P10 checked: model 34,354/34,243/34,405/34,248, real 34,688/34,550/34,521/34,515.

`cargo test --workspace` and clippy (`-D warnings`) are green.

**For the owner.**
1. Accept the P1 split as R1 legacy plus insider? It is a sub-case of N1/R1 legacy as already accepted, now named. Optional design change, not made here: a device could treat an omission as explained when *any* genesis it opened embeds a checked removal of that device, not only the genesis it is judging. That would merge seed 3's split, but not seed 4's, and it needs a review of CU6.
2. Accept the mixed P7 case (a lost device that crossed early, with one wiper removed by the thief and another left out by a forgery)? Optional design change, not made here: a device relaying *its own* removal into another chain could keep the cutoff at its own sequence there, so its earlier wipe still counts. That changes CU8's cutoff rule and needs the 3f review.


**Owner answer, 2026-12-10:** the P1 split (R1 legacy forgery + thief) and the mixed wipe case are accepted as named; the two optional tweaks (CU6 "any opened genesis explains an omission", CU8 relay cutoff) are decided in the 3f review. Build continues with 3e.

## Build note 3e-1 (core and FFI for the clean cutover, 2026-12-10)

Step 3e, part 1: what the app screens call, with no screens. The vault flow is in `keylet-vault/src/qflow.rs` and the UniFFI layer in `keylet-ffi/src/cutover.rs`. Nothing here adds crypto. Every key, seal and signature is one already fixed in 3a–3d and the VK rotation notes.

**What was built.**
- **Key storage (C10).** `QKeyStore` in the vault and the `PqKeyStore` foreign trait in the FFI hold two 32-byte seeds per device and vault:
  - ξ for ML-DSA-65, through `ensure_pq_seed` unchanged;
  - the seed of the q-chain X-Wing key.

  Seeds are made only in a store that says it is a real keystore. A file store can hold moved seeds but never makes them. `MemQKeyStore` and `MemoryPqKeyStore` are the test implementations.
- **"Upgrade vault protection" (CU1).**
  - `upgrade_preview` returns the invitees, the devices that must be re-paired, the devices that need an update, and a block reason.
  - `upgrade_start(password, confirmed)` starts the chain. It refuses a list that no longer matches (`DeviceListChanged`).
  - "Reset vault keys" (`reset_preview` / `reset_vault_keys`) is the same flow for a re-cut.
- **Unlock.**
  - A password unlock opens each chain's local re-wraps: VKq under the LUK, ASKq under AWKq.
  - The FFI then attaches the platform keys and runs the master-password entry: open invites, V9 removals, follow a better chain, relay.
  - A quick unlock reopens VKq from a local record (see deviation 3).
- **Sync.**
  - Mailbox reads, receives, plans, uploads and acks are split by key between the old engine and `QSync`.
  - A changed server binding calls `reset_delivery`.
  - Lock, wipe and `wiped` reports run on the q-chain for crossed devices. `LockAll` sends on both mailboxes while the old one is live (before retirement).
  - The sync round and the FFI wipe calls see a q-chain wipe order.
- **Content.** Once crossed, item writes, reads and edit rights come from the chain.
- **Pairing (V10).**
  - `sponsor_q` / FFI `sponsor_on_chain` pair a device onto the chain. `sponsor` routes there on `ChainSponsorRequired`.
  - The joiner calls `joiner_record_pq` (classic record plus key 7), then `join_with_key_store`. A v2 Welcome makes a q-only vault (`Vault::join_chain`).
- **App data.** `cutover_status` returns:
  - the phase;
  - the chain id;
  - whether the upgrade is offered;
  - the devices that need an update;
  - pending invitees with their 90-day deadlines;
  - the invitees due for removal and those just removed;
  - the new-Recovery-Kit flag (V6);
  - the O8 warning;
  - whether this device holds ASKq;
  - O9 "paused".

  `chain_devices` lists devices with their names, joined state, chain, who added them and their wipe state. `begin_chain_recovery_kit` / `commit_chain_recovery_kit` make the chain's kit.

**Deviations and readings (for the 3f review).**
1. **Protocol 3 is the cutover gate.**
   - `PROTOCOL` is 3, and `Capability::CleanCutover` means protocol ≥ 3.
   - The superseded gradual-design gate `OP_V2_MIN_PROTOCOL` moved to 4, so the old chain keeps writing op v1.
   - B-T15: a device that publishes no caps, or a lower protocol, blocks the upgrade (`DevicesNeedUpdate`) and is listed.
2. **The device name in the q `device_add`.**
   - The add gets an optional body key 3, `meta`: the joiner's name, platform and model, sealed with the MetaKey under VKq at epoch 0, at most 4096 bytes. The admin block moves to key 4 when key 3 is present.
   - Epoch 0 means a device removed later can still read names that were added before.
   - The name is bookkeeping, not a secret. The alternative, sealing it under the current ring key, would need a new derivation, so it was not used.
3. **Quick unlock keeps VKq locally.** Each chain's VKq is kept in a local record under the old LRK, sealed for quick unlock. This is the same exposure as the ring keys already in the cutover state. ASKq stays password-only, so admin actions after a quick unlock ask for the password.
4. **One extra Argon2 run per chain row** at a password unlock, to check the row's password wrap. P3-10 timings on a phone are still to be measured.
5. **Invite cost.** Invite Argon2 is capped at the Desktop class (V8), so a phone can open an invite a desktop sealed.
6. **Both device keys open invites.**
   - `password_entry` tries the classic DKPK first, then the device's q X-Wing key.
   - A re-cut seals invites to crossed devices under their enrolment key (Q4), which only the second one opens. This is a fix the 3d tests did not reach.
7. **O8 mapping.**
   - The literal trigger ("the admin key rotated away from everyone but one device") can't happen: CU3 has no ASKq rotation.
   - Instead it shows when removed devices held ASKq (O6: they keep it), together with the devices those holders added on the chain (a holder could still sign adds after its removal).
   - The remedy shown is "Reset vault keys".
8. **O9 mapping.** "Paused" is a crossed device whose chain is out: the chain choice gives Recut or StartFromOld, or a Move to a chain it has no keys for. The next password entry moves it on, or the preview offers the reset.
9. **An unreadable cutover state** (damaged, or from another vault) turns the cutover off on that device (`Unreadable`) and is left as it is. The unlock does not fail.
10. **The q-only vault** (a device paired onto a chain) keeps a local old-engine stub under its own random VK. The stub holds the header, the local records and the archive state, and is never synced. It has no old Recovery Kit; the chain kit (V6) is the vault's kit.
11. **LockAll** reports the larger of the q and old recipient counts.

**Tests.**
- `keylet-vault/tests/cutover_flow.rs`:
  - `key_store_follows_c10`;
  - an end-to-end run covering offer, preview, start, content, join at relock, quick unlock, pairing onto the chain into a q-only vault with its name, lock all, remove, reset vault keys with the CU9 check, and the password-change re-wrap;
  - **B-T8**, `bt8_day_90_removes_only_unjoined_invitees`: concurrent A/B chains, and only the unjoined invitee is removed after day 90;
  - **B-T15**, `bt15_devices_on_an_older_keylet_need_an_update`;
  - an unupgraded vault is unchanged.
- `keylet-sync/tests/cutover_mailbox.rs`: `bt15_an_unpatched_build_ignores_invites_and_q_segments`.
- `keylet-ffi` `cutover::tests`:
  - upgrade, relock, chain kit, `sponsor` onto the chain, and a q-only joiner that reopens from disk;
  - a file store gives a classic joiner record and makes no seeds.
- `cargo test --workspace`: 987 passed. Clippy with `-D warnings`: clean.

**Not built yet (core).**
1. **A password change on a crossed vault** re-wraps this device's rows only. Other devices keep the old password for invites and rows. Propagating it is the same open question as before the cutover.
2. **History purge on the q-chain** is not routed: it fails `ReadOnly`. The account-history setting still reads the old engine.
3. **Recovery Kit unlock of the chain** (`open_q_recovery`, then set a new password and add the ring keys) is not wired into `recover`. A recovered device gets its chain keys again only at the next password entry.
4. **Item state** is recomputed from the chain after every write. Fine at test sizes; measure it at P3-10.

**What is left for the UI (part 2).** The calls above all exist. The UI part covers:
- the Settings entry "Upgrade vault protection", with its device-list confirmation and the "Needs an update" rows;
- the 90-day countdown and the "removed automatically" notice;
- the "Make a new Recovery Kit" prompt;
- the O8 banner, with "Reset vault keys" as its action;
- the O9 "Post-quantum protection paused" banner;
- pairing screens that use `joiner_record_pq` and `join_with_key_store`;
- platform `PqKeyStore` implementations: Keychain on Apple, the credential store on Windows. The `WipeExecutor` must delete both slots.

## Build note 3e-2 (Apple app screens for the clean cutover, 2026-12-10)

Step 3e, part 2, for the Mac and iPhone apps. Shared code is in KeyletKit and KeyletUI.

**What was built.**
- **Key storage (C10).** `KeychainPqKeyStore` (`PqKeyStore.swift`) keeps the two seeds per vault as generic-password items:
  - after first unlock, this device only, `kSecAttrSynchronizable` off;
  - reports itself as a real keystore;
  - uses the data-protection keychain. A Mac build with no team ID lacks the entitlement (`errSecMissingEntitlement`), so it falls back to the login keychain.

  `LocalWipeExecutor` deletes both seeds. A joiner makes its seeds under a pending name, because it doesn't know the vault id yet. After `join_with_key_store` they move under the vault id.
- **Pairing.** `makeJoinRequest` always uses `joiner_record_pq`, and `join` always uses `join_with_key_store`. A classic vault ignores the extra keys. The sponsor side is unchanged: `sponsor` routes onto the chain by itself.
- **Settings → Vault protection** (`VaultProtectionFlow`, `VaultProtectionViews`, and a Mac card in `MacSettings`):
  - Upgrade vault protection or Reset vault keys shows the preview's device list, with "Needs an update" rows that block the start, then asks for the master password;
  - a list that changed in the meantime reloads with the core's sentence;
  - the 90-day countdown per pending device, and the "Removed automatically" notice;
  - Make a new Recovery Kit, using the existing kit sheet in a chain mode (`begin/commit_chain_recovery_kit`);
  - the O8 "Admin key held only by …" banner and the O9 "Post-quantum protection paused" banner, both with Reset. The vault list also shows these warnings.

**Tests.** KeyletKit `swift test`: 511 passed. That includes the Keychain store against memory and the real Keychain, the wipe, the pending-seed move, upgrade, chain kit and joiner through `VaultService`, plus the item and row mapping and both flows on a real vault.

**Open.** On a Mac build with no team ID, the login-keychain fallback can prompt after an ad-hoc rebuild. A signed build uses the data-protection keychain.

## Build note 3e-3 (desktop app screens for the clean cutover, 2026-12-10)

Step 3e, part 3, for the Windows and Linux desktop app (Tauri). Built and tested on a Mac; the Windows PC was offline.

**What was built.**
- **Key storage (C10).** `keylet-platform::pqkeys` keeps the two seeds per vault next to the device keys, as `.keylet-pq-<slot>-<vault id>.bin`:
  - on Windows, `0x01 ‖ u16be len ‖ DPAPI(seed)` (user scope, no UI), the same layout and protection as the device-key file;
  - elsewhere, the raw 32 bytes in a 0600 file.

  A seed is written to a temp file and hard-linked into place, so a full slot is never overwritten and a crash can't leave half a seed. `DesktopPqKeyStore` (src-tauri `pqkeys.rs`) is the core's `PqKeyStore`. It counts as a real keystore on Windows and on macOS debug builds (development only). The app hands it to every vault it opens, before any unlock. The eraser (local and remote wipe, ADR 0008) deletes both seeds.
- **Pairing.** The joiner always sends `joiner_record_pq`, with its seeds made under a `pending-<random>` name, and joins with `join_with_key_store`. After the join the seeds move under the vault id. A failed or cancelled join deletes them, and so does the next pairing. The sponsor side is unchanged.
- **Commands.**
  - `cutover_status`, `chain_devices`;
  - `upgrade_preview` / `upgrade_start`, `reset_preview` / `reset_start`. A list that changed comes back as `bad_request` with the core's sentence;
  - `chain_kit_begin(password)` / `chain_kit_commit` / `chain_kit_cancel`. The begin step checks the password and keeps it zeroized in Rust until commit, cancel or lock, so the page doesn't hold it.
- **Screens.** These use the same wording and mapping as the Apple apps (`src/protection.ts`):
  - a Settings "Vault protection" card;
  - the upgrade/reset flow (device list, "Needs an update" rows block it, master password, done, with an offer to make the kit);
  - the chain mode of the existing Recovery Kit dialog;
  - the O8/O9 and other warnings at the top of the vault list.

**Tests.**
- src-tauri `cargo test`: 140 passed. That includes the store (round trip, no overwrite, pending move, discard), upgrade with an invitee that joins at its next password unlock, the countdown, the chain kit, reset, no keystore, the eraser deleting both seeds, and pairing onto an upgraded vault over the 6-word code into a q-only vault. Clippy with `-D warnings`: clean.
- `keylet-platform` `pqkeys` tests: 3. Core `cargo test --workspace`: 990 passed.
- `pnpm test:unit`: 43, of which 9 are new. Typecheck: clean.
- e2e `t11-protection.mjs` is written but **not run**: the harness drives WebView2's DevTools port, which exists only on Windows.

**Needs the Windows PC.**
1. `cargo test` and `cargo clippy --all-targets -- -D warnings` in src-tauri on Windows. The DPAPI path of `pqkeys` was only checked with `cargo check`/`clippy --target x86_64-pc-windows-msvc` on keylet-platform.
2. `node t11-protection.mjs` (and t9 for the eraser): the upgrade, the kit banner, the reset, the seeds as DPAPI blobs, relock.
3. `std::fs::hard_link` under `%APPDATA%` (NTFS) for the no-overwrite write, and the seed files after a remote wipe.
4. Two real PCs: pair a second PC onto an upgraded vault over the LAN. The v2 Welcome and the q-record fit the 8 KiB pre-auth frame in the loopback test; check it on a real network. Also check an invite joined at the second PC's next unlock.

**Open.**
1. **Linux** keeps the seeds in a file, so it is not a real keystore. The upgrade there says "no secure keystore", and a Linux PC can't join an upgraded vault. Moving the seeds into the Secret Service (as `devkeys` does) is left for later.
2. If moving a joiner's seeds under the vault id fails after a successful join, they stay under the pending name, and the device has no post-quantum keys until it is paired again.

## Build note 3e-4 (closing the gaps of 3e-1…3e-3, 2026-12-10)

The "not built" and "open" items of build notes 3e-1 to 3e-3, in core first and then in the apps where an existing screen already calls them. No new cryptography: every key, seal and signature below is one CRYPTO already defines, in a new place. Formats are in CRYPTO §6.7 ("Password change on a q-chain", and the Recovery Kit paragraph).

**What each gap became.**
1. **Password change on a crossed vault reaches the other devices.** The design is silent, so it follows the old chain (ADR 0003 §13) one for one:
   - a q `password_change` (0x13, admin block under ASKq, strict rule) carries, per member of the chain, ADR 0003 §13's `salt, params, LUK, admin wrap` sealed to its q DKPK (`Sealed 0x11`, new ctx `keylet/v3/q-pw-delivery`); the admin wrap is ASKq's `admin_wrap_q`, plus the old admin key's wrap when the author holds it;
   - ordering as the old chain: the change sorts above every change held, the highest key wins, a marker per chain never goes down, the author marks its own;
   - the recipient applies it to its header and to that chain's `q_keys` row, so the new password opens the database and ASKq;
   - pending invitees get a re-issued invite under the new password (they still obey the old chain's change, V4, so their invite must match it); a device keeps up to 4 invites per chain, newest tried first;
   - the change re-wraps every local row by opening it with the old password, so a change after a quick unlock no longer drops ASKq.
2. **History purge and "Save account history" on the q-chain.** The three ADR 0010 purges are q `history_purge` records under ASKq (an `All`/`Items` floor is the record's own HLC, as the engine's; a relayed purge keeps its floor; a `Field` floor ahead of the clock is refused as on the engine). The chain's item states apply the settings item's history timeline the way the engine's rebuild does, and `account_history_enabled` reads the chain once crossed.
3. **A Recovery Kit unlock restores the chain keys.** `recover` now loads the cutover state:
   - with the chain's Kit: VKq, ASKq and the key ring come from the q seals, the chain's row is re-wrapped under the new password, and (`q_after_recovery`, once the q keys are attached; the FFI calls it) a pending q change is marked applied and the new password goes to the members as a q `password_change`;
   - with the old Kit (no chain Kit yet): VKq comes back from the quick-unlock seal; ASKq doesn't (see 3f-2).
4. **Joiner seeds.** Apple and desktop now move the pending seeds under the vault id *before* the join, as the device keys are saved first; a failed move aborts the pairing (nothing joined), a failed join deletes them. Leftover seeds under that id (an earlier membership; no vault exists, since joining needs none) are deleted first, so the joined vault always signs with the keys its record named.
5. **Linux.** `keylet-platform::pqkeys` keeps each seed as a Secret Service item `{app, vault: ns, kind: "pq-mldsa" | "pq-xwing"}`, like the device keys. `pqkeys::secure()` is true on Windows and on Linux when a Secret Service answers and unlocks (checked once per process); the desktop store reports a real keystore exactly then. With no Secret Service the seeds stay in 0600 files and the upgrade still says "no secure keystore".

**Choices the ADR didn't settle (for the 3f review).**
1. **Recipient parameters for a device paired onto the chain.** Its KDF parameters are on no record other devices hold (the q `device_add` has no `kdf`). Rather than change the add format, the payload carries one entry per distinct class row plus the author's own parameters (at most 4, each one Argon2 run on the author); the recipient still takes only an entry equal to its own parameters, so ADR 0003 §13's property holds. Alternative: put `kdf` in the q `device_add`.
2. **Old Kit recovery leaves ASKq out of reach.** The old Kit seals only the old VK and old admin key. The recovered device reads the chain but can't sign admin records until another member's q `password_change` delivers `admin_wrap_q` (or the chain Kit is made elsewhere). Its new password isn't sent to the chain's members (no ASKq), as an old-chain recovery without an admin wrap.
3. **The chain Kit re-seals the header instead of dropping it.** Owner answer 6 says the old Kit is void. 3d voided it by dropping the header's Recovery wraps, which left the new Kit unable to reopen the database (its VK is only in those wraps). Now they are re-sealed to the new RPK: the old RK opens nothing, the new one opens the database and the chain. `has_recovery()` is therefore true after a chain Kit.
4. **Crossed devices ignore old-chain password changes** (V4's "ignores every old-chain record" applied to 0x13; a quantum forger could otherwise set a crossed device's password). An uncrossed device's own change therefore reaches only uncrossed devices.
5. **Re-issued invites** are queued to the old mailbox like the originals; they reach a pending device only while it still reads the old mailbox (retirement, V5, is unchanged).
6. **A q-only vault's stub admin key** loses its wrap at a received change (no other device holds it); nothing on the chain uses it.
7. **Old admin wrap at a recipient** is replaced by the delivered one, or dropped when the author holds no old admin key (a q-only author): the old wrap is under the old password and can't be opened again. The old admin key only serves removals of never-joined devices on the old chain.
8. **Secret Service has no create-if-absent.** `store` checks, then creates; two writers racing on one slot is the only gap, and the core reads the seed back before use (C10).
9. **Devices that already hit the seed-move failure** on a 3e-2/3e-3 build keep their seeds under the pending name and must pair again (the pending seeds are deleted at the next pairing, as before).

**Tests.**
- `keylet-vault/tests/cutover_gaps.rs` (4): the history setting and all three purges across two devices and a quick unlock; a password change after a quick unlock reaching a joined member, a device paired onto the chain and a pending invitee (which joins with the new password through the re-issued invite), then a change from the q-only device back; crossed devices ignoring an uncrossed device's old-chain change; recovery with the old Kit (VKq, no ASKq), the old Kit void after the chain Kit, recovery with the chain Kit (ASKq back, new password reaches the other member).
- KeyletKit: `aJoinerMovesItsSeedsBeforeJoiningAndReplacesLeftovers`. src-tauri: `a_device_pairs_onto_an_upgraded_vault` now starts with leftover seeds under the vault id.
- Core `cargo test --workspace`: 994 passed (7 ignored); clippy `-D warnings` clean; the cutover property harness at its normal settings (10 000 cases) green. src-tauri `cargo test`: 140 passed; clippy clean. KeyletKit `swift test`: 512 passed. Mac and iOS Simulator debug builds succeed.
- **Linux:** `keylet-platform` passes `cargo check` and `clippy -D warnings` for `x86_64-unknown-linux-gnu` from the Mac; nothing ran against a real Secret Service. Needs a Linux box: the store, the upgrade there, and a Linux joiner.
  - Update 2026-12-25: CI now runs the seed store's round trip, its no-overwrite rule and the keyring wipe against a real GNOME keyring (Ubuntu 24.04). KWallet is still untested.

## 3f final re-check (2026-12-10)
An adversarial re-check of the built clean cutover before release, by a reviewer who wrote none of 3a–3e-4. Read: this ADR from "Phase 3 alternative: clean cutover" to build note 3e-4, with every owner answer; the code in `keylet-crypto` (`pq`, `agility`, `invite`, `envelope` labels), `keylet-sync` (`qchain`, `qbody`, `qreg`, `qring`, `cutover`, `qsync`, the engine's V4 paths), `keylet-vault` (`qflow`, `cutover`, `remote`, `recover`, `change_password`), `keylet-ffi/cutover.rs`, `keylet-platform/pqkeys.rs`, `apple/KeyletKit` (`PqKeyStore.swift`, the join path in `VaultService.swift`).

**Verdict.** **Ready to ship once the owner answers O1 and O2 below** (both are design choices; neither is a quantum hole). One real bug was found and fixed (the chain Recovery Kit worked only on the device that made it). The signature layer, the invite, V2–V5 and V7–V10 hold as built. The property harness now also models the q password change and both Recovery paths (P11) and passes 200,000 cases on each of seeds 1–4.

### V1–V10, as built
| Item | Verdict | Notes |
|---|---|---|
| V1 invite keys | **Holds, one deviation unsafe in one case** | Keys come from enrolments/adds, then the frozen view, then (3b) an opened chain's invitee table. The third source is safe for chains whose author still counts; for a chain written by an already-removed password holder it seals an honest re-cut's invite to keys the thief chose (finding F2, O2). |
| V2 frozen view | Holds | `Cutover::view` reads the copy frozen at the first crossing; B-T5. |
| V3 chain identity | Holds | `chain_id = SHA-256(body)`; `verify_enrolment` and `enrolment_signer` check the Ed25519 half under the **table** DPK and refuse an enrolment for another device; `verify_qrecord` binds the chain and refuses seq 0 and non-content records above epoch 0. |
| V4 old control after crossing | Holds | Old wipe and LockAll gated by `honours_old_control`; old `password_change` ignored once crossed (3e-4 choice 4). 3d's acceptance of old `wiped` reports: **accepted** (below). |
| V5 old mailbox retirement | Holds | Wipe-pending delivery kept; archive date from q records only (B-T9). |
| V6 Kit | **Deviated; fixed in 3f** | The chain Kit sealed only the setter's own device: on every other member the old Kit still opened the database and, through the quick-unlock seal, VKq; the new Kit opened nothing there. A void Kit (setter removed) kept opening the header too. Fix F1 below. |
| V7 purges and wipes | Holds | P9 over the real code. |
| V8 invite format | Holds | AEAD binds `chain_id ‖ device_id ‖ DKPK` on both layers; IWK binds the vault; the 256 MiB cap is checked at parse, before Argon2; `QInvite::open` checks vault, chain, device, table DKPK, the genesis signatures and ASKq ↔ APKq; plaintexts are `Zeroizing`. |
| V9 day-90 removal | Holds | B-T8. |
| V10 pairing | Holds | 3d's "export not signed as a whole" deviation: **accepted** (every record carries its own `HSig`, the genesis pins the snapshot, the sealed Welcome pins the export). |

### Properties
- **Signatures.** `verify_block_pq` checks the policy table first, then both halves with a non-short-circuit AND; device (0x02) and admin (0x03) algorithms can't cross objects; labels are the closed, prefix-free set of nine; the genesis has its own label. The q-chain AADs (`q-invite`, `admin-wrap-q`, `q-vk-delivery`, `q-pw-delivery`, `rk-wrap-q`, `rk-admin-q`) are all v3 or v1-distinct prefixes and none is a prefix of an old one. **Holds.**
- **Key lifetime.** ASKq, ξ, opened invites, password payloads and Recovery plaintexts are `Zeroizing`; FFI passwords arrive as `String` (the existing FFI pattern, not new here). **Holds.**
- **P1–P10** (real-code harness): hold, with the named limits already accepted (P1 split, mixed P7 case).
- **P11 (new, 3f):** see the harness section. Holds with named limits.
- **Replay / rollback / downgrade.** q-ops are bound to the chain and epoch; seq keep-first per chain; a crossed device takes nothing from the old chain but invites, `wiped` and the frozen view; no Ed25519-only path exists on a q-chain. **Holds.**
- **Seed overwrite.** Core `ensure_pq_seed` and the X-Wing slot write then read back and never regenerate; the Keychain store fails on a duplicate; the desktop file store hard-links (never replaces). Linux Secret Service: see choice 8. **Holds.**
- **Wipe completeness.** Apple and desktop erasers delete both seeds. Linux: a Secret Service that doesn't answer at wipe time makes `delete` return success with the items left (note N7 below). **Holds on Apple/Windows; gap noted on Linux.**

### Fixes made
- **F1. The chain Recovery Kit reaches every member, and a void Kit opens nothing on any member** (V6, owner answer 6). `reseal_q_kit` now runs the Kit rules on every device at every save of the cutover state: when a `kit_set` counts on its chain, the header's `recovery_wrap` is re-sealed to its RPK (`admin_rk_wrap` dropped and re-sealed by the existing `reseal_admin_rk` at the next password unlock), the device's own `q_recovery` row is written as soon as it holds ASKq, and seals to any other RPK are deleted; when no Kit counts, a header sealed to a chain `kit_set` RPK loses its Recovery wraps and every `q_recovery` row is deleted (`Store::delete_q_recovery`, new). CRYPTO §6.7's Recovery paragraph says so. Test `keylet-vault/tests/cutover_gaps.rs::the_chain_kit_reaches_every_member_and_voids_the_old_kit_there` (it failed before the fix at the old-Kit assertion; with the void branch switched off it fails at the removed-setter assertion).
- **Refactor for the harness:** `QChain::password_change_for` is the one selection rule for q password changes; `QSync::pending_password_change` and the harness both call it.

### Harness extended (`keylet-sync/tests/cutover_props.rs`)
- **Modelled:** each replica holds an abstract master password, where it came from and a per-chain marker. Honest members write q `password_change` records (to every other keyed member active in their view; invites of the chain they sit on re-issued under the new password); the thief does too (insider). Every round, each crossed device applies the change `password_change_for` picks if it is above its marker (the product's rule). **Recovery:** with a chain Kit that counts (every member holds seals to it since F1): the pending change is marked applied, ASKq comes back, the new password goes to the members; with the old Kit: the pending change is marked applied, the password is local only and the device holds no ASKq until a delivered change (3e-4 choice 2).
- **P11:** at quiescence every honest member on a chain that is listed in the highest counting change holds that change's password. Named limits (notes, not failures): not listed (joined or moved after the change: in the product it gets the password through the old chain's change and the re-issued invite, which the model doesn't carry); old-Kit recovery; a mover keeps the password it brought; a change applied before its author's removal arrived (O3); thief equivocation. Also noted, without changing the dynamics: **an invite sealed under a password the device no longer has** (O1).
- The spike model (`spikes/0013/cutover-model`) is not extended: a password change is bookkeeping inside one chain, and the real-code harness runs the product's own selection rule.
- **Runs.** Normal debug run (10,000 cases, seeds 1–4 × 2,500) green. **Release: 200,000 cases on each of seeds 1, 2, 3 and 4 with no failure** (P1–P11, ~100 s each). Per 200,000 cases (seeds 1/2/3/4): q password changes written 3,995/3,978/3,973/3,921; chain-Kit recoveries 18,449/18,831/18,694/18,637; old-Kit recoveries 810/766/764/809; the thief's change applied 187/213/192/177; P11 "applied before its author's removal" 1/1/0/1; "invite sealed under an earlier password" 16,589/16,771/16,541/16,434 (high because the model changes passwords far more often than people do); P10 still checked in ~34,600 cases per seed.
- **Found by the harness:** the first run failed P11 on seed 1 case 2,168 (shrunk to 9 steps; `p11_change_applied_before_its_authors_removal` replays it): device 1, removed on the old chain without knowing it, writes a q change; device 2 applies it before the removal reaches it; once the removal counts, the change no longer counts but device 2 keeps that password. This is ADR 0003 §13's "an applied change is never undone", identical on the old chain. Classified as a named limit; O3 asks whether to change it.

### Other findings (not fixed: design or behaviour changes)
- **F2. A removed password holder can plant a phantom invitee** (O2). CU6 counts the invite list of *every* opened chain, whatever its level. A thief who knows the password and is already removed writes a genesis inviting honest devices and a phantom device whose keys it chose; the invites open (it knows the password). Every honest device that opens it gets the phantom as a candidate, so every honest chain fails the list check (all devices "paused", O9) and each is asked to re-cut; V1's third key source then seals the re-cut's invite for the phantom to the thief's keys, and the thief enrols as the phantom unless the owner spots an unknown device in the re-cut's confirmation list. Before this, a removed thief was limited to late removes (O6, ADR 0003). The quantum forger can't do it (no password). Pinned by `cutover_rules.rs::f3_phantom_invitee_of_a_removed_authors_chain_forces_a_recut_that_invites_it`, which documents today's behaviour.
- **F3. Invites and password changes** (O1). An invite opens only with the password it was sealed under. Three paths leave a device with only an invite under a password it no longer has: (a) an uncrossed device changes its password after the author crossed (the crossed author ignores old-chain changes, V4, so it never re-issues); (b) a crossed device changes (or receives) a password while another chain's invite, sealed earlier, is still on its way (concurrent cutovers); (c) a re-cut author whose password differs from another member's (old-Kit recovery, a mover). The device can't cross; after 90 days V9 removes it and it re-pairs. Liveness only; no key is exposed.
- **F4. Rows of other opened chains after a received password change.** A recipient re-wraps the header and the current chain's `q_keys` row; rows of other chains it opened but doesn't sit on stay under the old password, so a later move to one of them finds no keys (O9 "paused") until it is re-invited. The payload carries only the current chain's `admin_wrap_q`, so this can't be fully closed on the recipient. Rare (it needs concurrent chains); left as a note.
- **F5. A far-future HLC on an insider's password change** pins every recipient's marker above all later honest changes (no q-op HLC bound; the old engine only flags drift). Same on the old chain (ADR 0003 trust limit); a remove plus a new change by the owner doesn't clear it on a device that applied it. Folded into O3.

### Decisions on the items deferred to 3f
*(Design calls are "recommended, owner to confirm".)*
1. **CU6 "any opened genesis explains an omission" — not adopted** (recommended, owner to confirm). It would merge one split in 200,000 cases, but it lets an embedded removal in any genesis (including a thief's, signed with the old ASK it holds) explain omissions in every chain. After F2, CU6 should get stricter, not looser.
2. **CU8 "a self-relayed removal keeps its own cutoff" — not adopted** (recommended, owner to confirm). It lets a removed device choose its own cutoff on another chain, against ADR 0003's "a removed device never sets its own cutoff"; it fixes one case in 200,000 that is already an accepted limit.
3. **V1's third key source — keep, restricted** as part of O2's recommended answer: take it (and CU6's invite lists) only from chains whose author is not removed in any chain the device opened.
4. **3d: old `wiped` after crossing — accepted** (safe). A forged report only stops a re-send and changes a status line; the device it concerns reads only the old, classical mailbox anyway (R1 premise).
5. **VK rotation (QK1–QK9) — accepted as built.** QK5's exposure rule and QK7's grant gate hold P10 over the real code in 800,000 cases (4 × 200,000; P10 checked in ~34,600 cases per seed); no new finding. The Kit now carries the ring on every member (F1).
6. **3e-4 choices:**
   1. *KDF-parameter entries per class* — **accept for now** (recommended, owner to confirm). The recipient uses only the entry equal to its own parameters, so ADR 0003 §13 holds. Cost: someone holding a recipient's q X-Wing secret and the recorded record gets an offline password test at the cheapest class offered (32 MiB) instead of the recipient's own. Better: put `kdf` in the q `device_add` at the next format change and send one entry.
   2. *Old-Kit recovery leaves ASKq out of reach* — **accept.** There is no other source of ASKq without the password; since F1 this happens only before a chain Kit exists, and the app is already nagging for one.
   3. *The chain Kit re-seals the header* — **accept, extended by F1** to every member, with the void case.
   4. *Crossed devices ignore old-chain password changes* — **accept** (required by V4); its liveness cost is F3/O1.
   5. *Re-issued invites* — accept.
   6. *A q-only vault's stub admin key loses its wrap* — accept (nothing on the chain uses it).
   7. *Old admin wrap replaced or dropped at a recipient* — accept.
   8. *Secret Service check-then-create* — **accept with two hardenings, not made here** (no Linux box to test on): `load` should refuse when more than one item matches (today it takes the first, so a race could flip which seed is read later; C10's read-back catches it only at creation), and `delete` should report failure when no Secret Service answers, so a wipe doesn't report success with the seeds left (N7).
   9. *Devices that hit the 3e-2/3e-3 seed-move failure re-pair* — accept.

### New residual notes
- **N7.** Linux: a wipe while no Secret Service answers leaves the seed items (see choice 8). The removed device's keys no longer count anywhere, so the exposure is genesis-key bookkeeping (as accepted for VK rotation answer 1).
- **N8.** A device's master password can differ between members in the named P11 cases (old-Kit recovery, a mover, a change applied before its author's removal, F5) until the next password change that lists it. The Devices list doesn't show this.

### Questions only the owner can answer
1. **O1. Invites under an earlier password (F3).**
   *Recommended:* (a) **when an invite doesn't open with the current password, the app asks once for "the master password you used before"** (used for that invite only, never stored), and (b) **an uncrossed device that holds an invite or sees a genesis refuses a password change** with "Finish the upgrade on this device first" (like V10's `UpgradePending`).
   Options: (1) the recommendation; (2) only (b), and accept re-pairing for the concurrent-chain case; (3) accept as is: such devices re-pair after day 90.
2. **O2. Phantom invitees from a removed password holder's chain (F2).**
   *Recommended:* **CU6 and V1's third key source read the invite lists only of opened chains whose author is not removed in any chain the device opened** (a removed author's chain still counts for removals it carries, CU8). Then re-run the model and the real-code harness (with the thief given a phantom-invitee action) and the CU6 ablation before release.
   Options: (1) the recommendation; (2) keep CU6, but never let V1's third source seal to a device unknown to the frozen view and enrolled nowhere (the phantom becomes "must re-pair", which brings back the 3b re-cut loop unless the re-cut's list check exempts it); (3) accept, relying on the owner spotting the unknown device in the re-cut confirmation (and accept the forced "paused" state as O6 denial of service).
3. **O3. A password change that stops counting (P11 limit, F5).**
   *Recommended:* **keep ADR 0003 §13 as it is** (an applied change is never undone) on both chains, and have the app suggest a password change after every remove, which lists every remaining member and converges them. 
   Options: (1) the recommendation; (2) a device whose applied change no longer counts re-applies the highest counting one (a new rule on both chains; it also needs an HLC bound on password changes, as B-T7 for geneses); (3) bound q-op HLCs at now + 24 h on receipt (fixes F5 only).
4. **Choice 1 and choice 8 hardenings** — confirm "accept now, `kdf` in the q `device_add` at the next format change" and the two Linux hardenings for when a Linux box is available.

### Tests and counts
- New: `keylet-vault` `cutover_gaps::the_chain_kit_reaches_every_member_and_voids_the_old_kit_there`; `keylet-sync` `cutover_rules::f3_phantom_invitee_of_a_removed_authors_chain_forces_a_recut_that_invites_it`, `cutover_props::p11_change_applied_before_its_authors_removal`, and P11 inside every property run.
- Core `cargo test --workspace`: 996 passed (7 ignored); clippy `-D warnings` clean. src-tauri `cargo test` re-run against the changed core: 140 passed (bundle sidecars stubbed for the build only). KeyletKit `swift test` not re-run (no Swift change; the Kit change is core-side and reaches the apps through the FFI unchanged).
- Still open from earlier notes: P3-10 timings on a real phone; the Windows and Linux items of 3e-3/3e-4.

**Owner answers on the 3f questions, 2026-12-10:**
- O1: ask once for "the master password you used before" when an invite will not open (used for that invite only, never stored); a device that has not upgraded refuses a password change while an upgrade is under way.
- O2: device-list checks and the extra key source read invite lists only from chains whose author has not been removed; re-run the model, the harness and the ablation.
- O3: keep as built; the app suggests a password change after every removal.
- Also accepted: the 3f decisions on the deferred items (P1 tweaks not adopted, V1 key source kept as restricted by O2, old-chain `wiped` accepted, VK rotation as built, 3e-4 choices accepted). The KDF settings move into the chain `device_add` at the next format change. The two Linux keystore fixes ship with the Linux check.

## Build note 3g (owner answers O1–O3 and the Linux fixes, 2026-12-10)
Built on `phase-3` after the owner answers above. Everything in O1, O3 and the Linux fixes is as answered. **O2 is built narrower than worded**, because the literal rule broke P1 (below); the owner should confirm the narrower rule.

### O2: invite lists of removed authors (`keylet-sync/src/cutover.rs`)
- **The literal rule failed.** "CU6 and V1's third source read invite lists only from chains whose author has not been removed" was built first (commit `8c50f5c`). The real-code harness then failed **P1 with no phantom at all** (seed 1 case 61,397; also seeds 2 and 4 at 149,796 and 108,829 once old-view removals counted too). Shrunk: honest device 1 writes a chain listing every device and is later removed (outside the chain). The thief, still a member, removes honest device 3 on the old chain and writes a chain that leaves 3 out. For device 0, 1's list was the only evidence that 3 is a member. With that list ignored, the thief's chain passed CU6 at device 0 and not at the others. A removed author's list is also the honest evidence CU6 relies on (the author may have been honest when it wrote it), so it can't simply be dropped. Taking the removal's cutoff into account (the list counts unless the author's chain is out by CU7's rule) failed at the same case.
- **As built (commit `5e08429`).** An author's list counts in full unless the author is removed or tainted in any chain the device opened, or removed in its own old view (CU6b's set: live before crossing, frozen after). Taints are included so that devices that learnt of an old removal by different routes agree (P1). Such an author's list **still vouches for devices the reader already knows** (keys in its old view, or keyed on a chain whose author counts). It **never adds an unknown device**, so a removed thief's phantom is no candidate and no honest chain fails CU6 because of it. V1's third key source (an invitee table) is read only from chains whose author counts. A re-cut from a chain whose author is now removed keeps that chain's invitees only if they enrolled there or are candidates. The 3f reproduction is now the regression test `cutover_rules::f3_phantom_invitee_of_a_removed_authors_chain_is_ignored`. New tests: `o2_phantom_invitee_of_an_author_removed_in_the_old_view_is_ignored_before_crossing` and `o2_a_removed_authors_list_still_vouches_for_known_members` (the shrunk P1 case).
- **Harness (`cutover_props.rs`).** Once an honest device has removed the thief (old chain or q-chain), a quarter of the thief's geneses also invite a phantom device 7 under keys the thief chose. New check **O2**: an honest device that counts the thief removed never lists the phantom or seals to it, unless an honest list already carried it (insider: listed by an author who didn't yet count the thief removed). The check computes the removed set apart from the rule under test. `CUT_NO_SHRINK=1` skips shrinking for ablation runs.
- **Runs.** Normal debug run (10,000 cases) green. **Release: 200,000 cases on each of seeds 1–4, no failure (P1–P11 and O2).** Per 200,000 cases (seeds 1/2/3/4): thief geneses with a phantom 5,247/5,399/5,409/5,394; an honest device opened a removed thief's phantom chain 3,691/3,736/3,771/3,784; phantom listed through the insider path 118/156/139/137. The other 3f counts are unchanged within noise (q password changes 3,994/3,978/3,975/3,920; chain-Kit recoveries 18,450/18,830/18,694/18,637).
- **Ablation** (each part switched off alone, release, 200,000 cases, first failure per seed 1/2/3/4):

  | Switched off | Seed 1 | Seed 2 | Seed 3 | Seed 4 | Check |
  |---|---|---|---|---|---|
  | The whole O2 rule | 182 | 107 | 29 | 93 | O2: sealed an invite to the phantom (P1 also fails, e.g. 1,256 / 3,846) |
  | "Still vouches for known devices" (the literal rule) | 61,397 | 149,796 | none | 108,829 | P1 |
  | Re-cut keeps a removed author's unenrolled invitees | 11,680 | 6,694 | 9,681 | 3,408 | O2: listed the phantom |
  | V1's third source unrestricted | none | none | none | none | targeted test only (`invite_keys` is `None` for the phantom) |

  The third source is defence in depth: once the phantom is no candidate, no plan asks for its keys.
- **Spike model.** Re-run unchanged: 100,000 cases on seeds 1 and 2, no failure. It has no keys or registry key set, so it can't express "known device". The real-code harness carries O2.
- **New finding F6 (not fixed: an existing limit, now measured).** If the thief **has not been removed** and invites a phantom, a forged DKPK (R1) can stop one honest device from opening the thief's chain while the others need the phantom listed. Honest devices then split (P1). This happens with O2 switched off at nearly the same cases (seed 1 case 1,256, seed 2 case 9,444), so O2 doesn't cause it. It is the insider limit: a member who isn't removed can list any device, just as it can pair one. That is why the harness gives the phantom action only to a removed thief. Options for later: show the owner unknown devices in "Finish the upgrade" too, or treat an invitee unknown to the old view and enrolled nowhere as "must re-pair" (3f option 2).

### O1: invites under the previous password
- **Core.** `CutoverStatus.earlier_password_invites` lists the invites the last password entry couldn't open with the current password. `UnlockedVault::q_open_invite_with_earlier_password(chain, current, earlier)` checks the current password, opens that one invite with the earlier one, and re-wraps its keys under the **current** password. The earlier password is used only for that invite and never stored; it is zeroized at the FFI and in Tauri. Then the usual password entry runs. Wrong password (either one): `WrongPassword`. No such invite: `UpgradeUnavailable`.
- **No change mid-upgrade.** `change_password` on a device that hasn't crossed but holds an invite or has seen a genesis (`QSync::upgrade_under_way`) fails with `Error::UpgradeUnfinished`. The FFI sentence, the same on all apps: "Finish the upgrade on this device first: unlock it with your master password, then change the password." The F3 path (a) window remains for a change made before the device has seen the upgrade at all. The prompt covers it.
- **FFI.** `KeyletVault.open_invite_with_earlier_password(chain_id, password, earlier_password)`; `CutoverStatusRecord.earlier_password_invites`.
- **Apps, same wording.** The row is "Enter your previous master password" / "An upgrade invite for this vault was sealed with the master password you used before. Enter it once to finish the upgrade on this device. It is used only for this invite and is never saved." Its buttons are **Enter…** and **Not now**. The dialog asks for the current and the previous master password and has the buttons **Finish upgrade** and **Not now**. It is shown once per password unlock: "Not now" or success hides it until the next one. Mac/iOS: `EarlierPasswordSheet` from the vault-protection rows (vault window, iPhone Settings, Mac Settings); a wrong password counts toward the unlock back-off. Desktop: Tauri command `open_invite_earlier`, `api.ts` `openInviteEarlier`, API.md, the `earlier` dialog in `Dialogs.svelte`.
- **Tests.** `keylet-vault` `cutover_gaps::crossed_devices_ignore_an_old_chain_password_change` (extended: F3 path a end to end: the status lists the invite, wrong passwords are refused, the earlier one opens it, the keys then open under the current password only, edits flow) and `a_device_with_an_upgrade_under_way_refuses_a_password_change`. src-tauri `cutover_tests::earlier_password_and_no_password_change_mid_upgrade`. KeyletUI `earlierPasswordPromptShowsOnceWithNotNow`. Desktop unit test for the rows.

### O3: password change after a removal
- Logic unchanged. After every device removal or remote wipe, the apps show the dismissible row "Change your master password" / "You removed a device. If it may know your master password, change it now: the new password reaches every remaining device." Its buttons are **Change…** (opens Change Password) and **Not now**. It goes away after a password change, after "Not now", or at a lock. It is the same vault-protection row pattern as "Removed automatically" (Mac/iOS `VaultProtectionItem`, desktop `protectionItems`), set from `removeDevice`/`wipeDevices` (Apple) and `Devices.svelte` (desktop). Tests: KeyletUI `passwordChangeSuggestedAfterRemoval`; desktop `protection.test.ts`.

### Linux keystore (3f choice 8, N7)
- `pqkeys::load` refuses (`Platform` error) when more than one Secret Service item matches a seed slot. `store` treats any match as occupied.
- `pqkeys::delete` removes the Secret Service items and the files. When no Secret Service answers and no seed file existed (so the seeds, if any, were in the Secret Service), it still removes the files but fails.
- **Found while doing this:** the desktop eraser deleted only the seed *files*, so on Linux a wipe never touched the Secret Service items at all. It now calls `pqkeys::delete`, and an unanswered Secret Service is a failed step ("post-quantum keys"), retried at the next round like the other steps.
- `cargo check` and `cargo clippy -D warnings` pass for `x86_64-unknown-linux-gnu`. Not run on a Linux box.
- Known gap: on a Linux box with no Secret Service at all and a classic vault (no seeds), a wipe now reports "post-quantum keys" as failed.

### A wipe and the Linux login keyring (2026-12-25, roadmap 1.4e)
- **Found** when CI first ran the desktop tests on Linux: the eraser deletes the device keys and the quick-unlock secret as *files* only. On Linux both are normally Secret Service items (`kind: "device-keys"` and `kind: "luk"`), so a removed and wiped device kept them. (The post-quantum seeds were already deleted there.) The vault file is deleted, but with a copy of it (a backup) the quick-unlock secret opens it without the master password. Windows is not affected: everything is a file there, plus the Hello key.
- **The keyring step.** On Linux the eraser gets one more step, "login keyring". It deletes every item whose attributes match `app = "app.keylet.Keylet"` and `vault = <this vault id>`, whatever its `kind`, so a new kind can't be forgotten again. It looks in every collection of the Secret Service, not only the default one, and in the portal's file keyring when Keylet runs sandboxed. Open collections come first, because unlocking may ask a person. A locked collection is unlocked when it shows a match; the default collection, where Keylet saves, is always unlocked, because some keyrings hide their items while locked. (Such a keyring could still hide items in a locked collection that used to be the default. That is not found.) Then it searches again. It succeeds only if a keyring answered and nothing is left. Other vaults' items and pending joiners' (other `vault` values) are not touched.
- **It never waits for a person.** A keyring may answer an unlock or a delete with a password prompt. A remote wipe can run with nobody there, and it holds the vault's lock, so the step is last (everything else is already gone) and stops after 5 seconds as failed.
- **A wipe that didn't finish is finished later.** Until now it wasn't: the vault file goes first, "wiped" was known only in memory, and after a restart nothing knew which vault's keys to delete. Now the core writes an empty file `.keylet-wipe-<vault id>` next to the vault before it deletes anything, and removes it only when the platform's eraser reports success. The desktop app looks for these files at every start, in the background:
  - a vault with the same id opens there: the order is dropped and nothing is deleted. The user has set the vault up again, or the vault file was never deleted, and then its own registry still holds the order;
  - there is a vault file that can't be opened: nothing is deleted, the marker stays;
  - another vault: only what is named after the wiped vault's id is deleted (Hello key, quick-unlock blobs, state files, device keys, seeds, keyring items);
  - no vault: also the extension's files and the website icons.

  Creating or joining a vault waits for this, so it can't delete a new vault's keys halfway. The marker holds the vault id and nothing else; the id is not secret (it is in the file names already).
- **Nothing is written back.** An unlock or "turn on quick unlock" running at the moment of the wipe could save keys just after the eraser. Each of them now checks for the wipe after saving; if it happened, what is named after the vault is deleted again. The state file that records a password unlock can still be written then; it holds no secret.
- **Accepted.** With no Secret Service at all the step always fails, so the marker stays and each start tries again; that costs nothing noticeable. Keylet shows no message about it, but while the default keyring is locked, the keyring itself may ask for its password at each of those starts. The 5 seconds are per wiped vault; creating or joining a vault waits for all of them.
- **Not covered.** The Mac, iPhone and Android apps write the marker (it is in the shared core) but don't read it yet, so there an unfinished wipe is still not finished after a restart. The "wiped" report is signed before anything is deleted and is sent even if a step failed; whether the admin should see that is an owner question (roadmap).
- **Tests.** The marker is written, kept on failure and removed on success; a failed wipe is finished after a restart; another vault's files survive that; a same-id vault drops the order. Linux CI runs the desktop tests inside a throwaway keyring: items of every kind are gone, also from a second collection, and another vault's item is still there. A keyring that never answers hits the time limit. Not tested: that each unlock path really makes its check for a wipe in between (only the check itself is), a locked collection, real prompts from GNOME Keyring and KWallet, and the Flatpak portal.

### Tests and counts
- Core `cargo test --workspace`: 1,000 passed (7 ignored). `clippy --workspace --all-targets -D warnings` clean.
- src-tauri `cargo test`: 141 passed. Clippy `-D warnings` clean.
- Desktop: typecheck 0 errors; unit tests 45 passed.
- KeyletKit `swift test`: 262 tests in 42 suites. One timing test (`SitePerfTests`, `ms < 10`) failed under load from parallel builds and passed alone (4.4 ms).
- `build-core.sh --debug`, xcodegen, and the Mac and iOS Simulator debug builds succeeded.
- Not done: running the new screens on a Simulator or a Linux box.

### Questions only the owner can answer
1. **O2 as built.** Confirm the narrower rule: a removed author's list still vouches for known devices and never adds unknown ones. The literal rule fails P1.
2. **F6.** Accept the insider-phantom split as part of the insider limit, or ask for one of the two options above.

**Owner answers on build note 3g, 2026-12-10:** the narrower O2 rule is confirmed as built (a removed author vouches only for known devices). F6: show unknown invitees in "Finish the upgrade" so the owner can spot and refuse them.

## Build note F6 (unknown invitees in "Finish the upgrade", 2026-12-13)
Built on `phase-3` after the owner's F6 answer: show unknown invitees when a device is about to join an upgrade, so the owner can spot and refuse them. No new crypto; no existing check is looser.

### Rule (`keylet-sync/src/cutover.rs`)
- **Unknown.** An invitee of chain `c` is unknown to this device if it is not this device, not removed in any chain it opened, has no keys in its old view (frozen once crossed, V2), and is not keyed (enrolled or added) on the chain it sits on or on a chain the owner already confirmed (never `c` itself, so a chain can't vouch for its own invitees).
- **No silent crossing.** `Cutover::choose` returns the new `Decision::Confirm(c)` instead of `Move(c)` when `c` has an unknown invitee and no answer yet. It also asks before `StartFromOld`/`Recut` while some opened chain whose list counts (author not removed, O2) has unanswered unknown invitees, because those invitees are then candidates and a start would invite them (the F6 split: the phantom makes every honest chain fail CU6). A device that would only stay never asks.
- **Answers** (`Cutover::answer`, only on a chain that is asked about; kept in the cutover state, a 13th element written only when there are answers, so older state reads unchanged):
  - **Continue**: the chain joins as before, and devices keyed on it count as known afterwards.
  - **Don't join** (our reading, most consistent with O2 and V1): the chain is refused for good on this device. Its level is 0 (never joined). Its invite list is read like a removed author's list (O2): it still vouches for known devices (CU6 keeps its evidence) but adds no unknown device as a candidate. V1's third key source skips it. Nothing is relayed into it, because a relay would enrol there first. The device then settles as after a password entry and usually moves to the honest chain.
  - **90 days and re-cut.** V9 only removes invitees of the chain the device sits on, and a refused chain is never that, so the refusal doesn't change it. The refusing device is itself an invitee that never enrols on the refused chain; members there remove it after 90 days (V9), which is correct. A re-cut from this device never invites a refused chain's unknown invitees (not candidates, no V1 keys).
- **Persistence and API.** `CutoverParts.accepted/refused`; `QSync::settle` (the part of a password entry after the invites; needs no password), `unknown_invitees_question`, `answer_unknown_invitees`; `UnlockedVault::q_answer_unknown_invitees` (no password: the chain was opened at the last password entry) and `CutoverStatus.unknown_invitees` (each device's name from a counting q `device_add` on any opened chain, and "added by": the add's sponsor, otherwise the chain's author); `QEntryOutcome.confirm_needed`. FFI: `KeyletVault.answer_unknown_invitees(chain_id, join)`, `CutoverStatusRecord.unknown_invitees`.

### Apps (same wording on all)
- Row **"Unknown device in this upgrade"** / "This upgrade invites a device this device doesn't know. Join only if you recognise it.", button **Review…**, no "Not now" (it stays until answered). The screen lists each device (name, or "Unnamed device", and "Added by …") with **Don't join** and **Continue**. Afterwards: "This device joined the upgrade." or "This device didn't join that upgrade. If you don't recognise the device, change your master password and reset vault keys."
- Mac/iOS: `VaultProtection.unknownInvitees`, `VaultService.answerUnknownInvitees`, `AppModel.answerUnknownInvitees`, `UnknownInviteesSheet` from the vault-protection rows (vault window, iPhone Settings, Mac Settings). Desktop: Tauri command `answer_unknown_invitees`, `api.ts` `answerUnknownInvitees`, API.md, the `unknown` dialog in `Dialogs.svelte`.

### Harness (`keylet-sync/tests/cutover_props.rs`)
- The thief's phantom action (a quarter of its geneses invite phantom device 7 under keys it chose) now runs **whether or not an honest device removed the thief**. On `Confirm`, the owner of an honest device refuses a chain whose unknown invitees include the phantom and continues otherwise; the thief continues.
- The O2 check is now stricter: **no honest device ever lists or seals to the phantom** (reported as O2 when it counts the thief removed, F6 otherwise). The insider exception of 3g is gone: with the owner refusing, no honest list carries the phantom.
- **Runs.** Normal debug run (10,000 cases) green. **Release: 200,000 cases on each of seeds 1–4, no failure (P1–P11 and the phantom check).** Per 200,000 cases (seeds 1/2/3/4): owner asked 9,821/9,857/9,950/9,741; refused a phantom of a thief nobody removed 3,165/3,202/3,212/3,174; refused a phantom of a removed thief 789/784/786/783; continued (unknown invitees, none of them the phantom) 6,069/6,069/6,162/5,983; thief geneses with a phantom, not removed 6,917/7,083/7,053/6,976, removed 5,237/5,382/5,396/5,382. Other counts unchanged within noise (q password changes 3,937/3,897/3,917/3,863; chain-Kit recoveries 18,459/18,841/18,702/18,649; P10 checked in ~34,300 cases per seed).
- **P1 holds** in every case with the phantom of a thief nobody removed: the F6 split of 3g is gone when the owner refuses.
- **Found while modelling (not a failure of the rule): refusing the forger's device splits devices (P1).** With the owner also refusing chains that invite the quantum forger's device 9, P1 fails at once (seed 1 case 69, seed 2 case 1, seed 3 case 45, seed 4 case 8; debug, 2,500 cases per seed). Shortest (seed 3, 13 steps): device 1 crossed before the forged old-chain `Add(9)` reached it (its frozen view lacks 9); devices 2 and 3 received it first, so 9 is in their old views and their chains invite it. 9 is unknown at 1, known at 2 and 3: 1 refuses their chains and stays on its own, 2 and 3 never ask. This is the R1 legacy limit meeting V2 (a forged old device is known to whoever saw it before crossing). Refusing alone can't converge; the owner would have to remove 9 as well, which the harness owner doesn't. Refusing the accomplice's device (8, added by the thief on the old chain) instead passed the normal run. The harness owner therefore refuses only the phantom.
- `CUT_NO_SHRINK=1` still skips shrinking.

### Tests and counts
- New: `keylet-sync` `cutover_rules::f6_a_recut_waits_for_the_answer_and_dont_join_restores_the_chain`, `cutover_rules::f6_devices_keyed_on_the_current_chain_are_known`, `cutover_mailbox::f6_unknown_invitee_asks_before_joining_and_dont_join_is_kept` (real engines and signatures: a thief nobody removed invites a phantom; the device asks, "Don't join" moves it to the honest chain, survives a restart and relays nothing into the refused chain; "Continue" joins); `keylet-vault` `cutover_gaps::an_unknown_invitee_is_asked_about_before_joining` (a device paired onto the chain, then a reset: the joining device asks with the new device's name and who added it, and "Continue" joins without a password). KeyletUI `unknownInviteeAsksBeforeJoining`; desktop unit test for the row; src-tauri `cutover_tests` extended.
- Core `cargo test --workspace`: 1,004 passed (7 ignored); `clippy --workspace --all-targets -D warnings` clean.
- src-tauri `cargo test`: 141 passed; clippy `-D warnings` clean. Desktop: typecheck 0 errors; unit tests 46 passed.
- KeyletKit `swift test`: KeyletUI 253 tests passed; KeyletKit 262 tests, two timing-sensitive ones (`SitePerfTests` `ms < 10`, `AgentBridgeTests.peerCodeCheckAcceptsOnlyTheRequiredCode`) failed under load from a parallel build and passed when run alone.
- `build-core.sh --debug`, xcodegen, and the Mac and iOS Simulator debug builds succeeded.
- Not done: a Simulator screenshot of the new screen (it needs a vault in that state; there is no debug hook for it).

### Questions only the owner can answer
1. **"Don't join" reading.** Confirm: refused for good on this device, its list vouches only for known devices (as O2), no relays into it. There is no "undo" in the apps; a mistaken refusal is fixed with "Reset vault keys".
2. **Forged devices (R1) in the question.** A device the quantum forger added on the old chain shows as unknown only to devices that crossed before it arrived; refusing there splits them from the others until the forged device is removed. Accept as the R1 legacy limit, or also offer "Remove this device" on the screen.

**Owner answers on build note F6, 2026-12-13:** "Don't join" is confirmed as built (no undo; "Reset vault keys" is the way back). The "Unknown device in this upgrade" screen also gets "Remove this device" (asks for the master password), to close the forged-device split.

## Build note F6b ("Remove this device" on the unknown-invitee question, 2026-12-13)
Built on `phase-3` after the owner's answer on F6: "Unknown device in this upgrade" also offers **Remove this device** (master password), to close the forged-device split that refusing alone can't fix. No new crypto; no check is looser. It reuses the existing device removal.

### Rule (`keylet-sync/src/cutover.rs`, `keylet-vault/src/qflow.rs`)
- **Where it is offered** (`Cutover::removal_offered`, `QSync::unknown_removal_offered`). Only on the chain asked about, and only where a removal can be written:
  - **Crossed** device, active on the chain it sits on and not removed anywhere: the device is removed there.
  - **Not crossed** device: it has no q-chain, and its old device list doesn't know the device (else it wouldn't be unknown), so the old chain can't remove it. Offered only when the question is a **move** to that chain (CU7 would move there but for the question) and this device holds that chain's keys: the removal joins the chain first (as "Continue"), then removes the device there.
  - **Not offered** when a device that hasn't crossed is asked before a start or re-cut ("Upgrade vault protection" or a re-cut would come next, so there is no chain to remove on yet). The apps then show only **Don't join** and **Continue**; the device can be removed from the Devices list once this device has joined.
- **The removal** (`UnlockedVault::q_remove_unknown_invitee`). The master password is checked first (wrong: `WrongPassword`, counts toward the unlock back-off in the apps). The device must be listed in the current question (`UpgradeUnavailable` otherwise). It writes exactly what "Remove…" in Devices writes (`q_remove_device`, now sharing `q_write_removal`): a q `device_remove` on this device's chain with the cutoff at the device's current seq (0 if it never wrote there) and origin that chain, then key upkeep (QK6: the chain's VK rotates without it). If the device never joined this chain, the old device list knows it and hasn't removed it, and the vault isn't q-only, the old-chain removal is written too with the old ASK (V4: it still obeys that).
- **Re-evaluation.** Then the device settles as after a password entry (`QSync::settle`): the removal is relayed into every other chain it opened (CU8; it reaches the chain asked about once this device sits there), and CU7 runs again. A removed device is never unknown and never a candidate, so the chain asked about usually becomes joinable and the device moves; another chain may be asked about; or a re-cut may be due (`start_needed`). The outcome is returned like the answer's (`QEntryOutcome`).
- **Why it closes the split.** The F6 split: device 1 crossed before the forged old-chain `Add(9)` reached it, devices 2 and 3 saw it first. 9 is in 2's and 3's old views, so 1's chain fails their list check (CU6) and their chain invites 9; 9 is unknown at 1. Refusing at 1 leaves 1 alone. Removing 9 at 1 writes a removal that 2 and 3 read on 1's chain: 9 is removed in a chain they opened, so it stops being a candidate and 1's chain passes their list check; at 1, their chain has no unknown invitee any more. Both sides then rank the same chains the same way (P1). Regression test: `cutover_rules::f6b_removing_the_forged_device_closes_the_split`.
- **FFI.** `KeyletVault.remove_unknown_invitee(password, chain_id, device_id)` (password zeroized), `UnknownInviteesRecord.can_remove`.

### Apps (same wording on all)
- On "Unknown device in this upgrade", when `canRemove`: a button **Remove this device** under each device. It opens the prompt: the device's name, "Enter your master password to remove this device from your vault. It won't receive anything written from now on.", the field **Master password**, and **Cancel** / **Remove**. Afterwards: "The device was removed." with **Done**, and the O3 row "Change your master password" shows, as after any removal. If another question follows, the row comes back.
- Mac/iOS: `VaultProtection.UnknownInvitees.canRemove`, `VaultService.removeUnknownInvitee`, `AppModel.removeUnknownInvitee` (back-off as `removeDevice`; sets `passwordChangeSuggested`), `UnknownInviteesSheet`. Desktop: Tauri command `remove_unknown_invitee`, `api.ts` `removeUnknownInvitee`, API.md, the `unknown` dialog in `Dialogs.svelte` (sets `passwordChangeSuggested`).

### Harness (`keylet-sync/tests/cutover_props.rs`)
- **The forged device.** When the honest owner is asked and the forger's device 9 is among the unknown invitees, the owner removes it where `Cutover::removal_offered` says so (crossed: a q `device_remove` on its chain, the old-chain removal too when its live old view knows 9 and hasn't removed it, key upkeep; not crossed: answer "Continue", move, then the same removal), then CU7 runs again. Where removal isn't offered, the owner continues (as before F6). Refusing 9 is no longer modelled.
- **The phantom.** In half the cases (taken from the case length, so the random stream is unchanged; kept when shrinking) the owner removes the thief's phantom 7 instead of refusing its chain; where removal isn't offered it leaves the question open. In the other half it refuses, as in F6. The phantom check (no honest device lists or seals to 7) is unchanged.
- **Runs.** Normal debug run (10,000 cases) green. **Release: 200,000 cases on each of seeds 1–4, no failure (P1–P11, O2 and the phantom check).** Per 200,000 cases (seeds 1/2/3/4):

  | Count | Seed 1 | Seed 2 | Seed 3 | Seed 4 |
  |---|---|---|---|---|
  | Owner asked | 9,821 | 9,857 | 9,950 | 9,741 |
  | Forged device removed (crossed, q-chain only) | 6,441 | 6,453 | 6,506 | 6,404 |
  | Forged device removed (crossed, q-chain and old chain) | 2,766 | 2,771 | 2,814 | 2,698 |
  | Forged device removed (joined first, before crossing) | 1,782 | 1,880 | 1,830 | 1,841 |
  | Forged device in a question where removal isn't offered (continued) | 7 | 1 | 4 | 1 |
  | Phantom removed instead of refused | 1,730 | 1,740 | 1,713 | 1,765 |
  | Phantom refused, thief nobody removed / removed thief | 1,609 / 387 | 1,597 / 405 | 1,651 / 392 | 1,577 / 390 |
  | Phantom question left open (removal not offered) | 351 | 376 | 372 | 370 |

  Other counts unchanged within noise (q password changes 3,967/3,933/3,938/3,885; P10 checked in ~34,900 cases per seed; R1 "forged before crossing, refused the main chain (list check)" 164/182/183/164).
- **P1 holds** in every case where the forger's device sits in a question: the F6 split is closed by the removal.
- **What fails without it** (debug, 2,500 cases per seed, first failure):
  - The owner refuses 9 (F6's reading): P1 at seed 1 case 69, seed 2 case 1, seed 3 case 45, seed 4 case 8 (reproduced: seed 3 case 45, 13 steps).
  - The owner removes 9 when crossed but leaves the question open before crossing: **P5** (liveness) at seed 3 case 1,275 and seed 4 case 1,874. Shrunk: the forged `Add(9)` is forged as written by device 3, so 3 never takes it and 9 stays unknown to 3 for good; 3 never crosses. That is why removal before crossing joins the chain first.
  - **Mixed answers on one owner's devices** (remove the phantom on some questions, refuse it on others): P1 at seed 1 case 1,611, seed 3 case 2,225, seed 4 case 2,015. Shrunk: devices 0 and 2 remove 7 and join the thief's chain, devices 1 and 3 had refused it for good. Not a rule failure: "Don't join" is for good on that device, so answering one question two ways on different devices splits them, as answering "Continue" on one and "Don't join" on another already did in F6. A consistent owner converges in either mode.

### Tests and counts
- New: `keylet-sync` `cutover_rules::f6b_removing_the_forged_device_closes_the_split`, `cutover_rules::f6b_removal_is_offered_on_a_move_or_once_crossed`; `keylet-vault` `cutover_gaps::an_unknown_invitee_can_be_removed_from_the_question` (a device that hasn't crossed is asked about the reset chain inviting a paired device: wrong password, unlisted device and other chain refused; the removal joins the chain, removes the device, nothing is asked afterwards, and the other members see it removed after a sync round). KeyletUI `unknownInviteeCanBeRemoved`; desktop unit test for the wording and the O3 row; src-tauri `cutover_tests` extended (`locked`, `bad_request`).
- Core `cargo test --workspace`: 1,007 passed (7 ignored); `clippy --workspace --all-targets -D warnings` clean.
- src-tauri `cargo test`: 141 passed; clippy `-D warnings` clean. Desktop: typecheck 0 errors; unit tests 47 passed.
- KeyletKit `swift test`: KeyletUI 254 tests passed; KeyletKit 262 tests, the two timing-sensitive ones (`SitePerfTests` `ms < 10`, `AgentBridgeTests.peerCodeCheckAcceptsOnlyTheRequiredCode`) failed under load and passed when run alone, as in F6.
- `build-core.sh --debug`, xcodegen, and the Mac and iOS Simulator debug builds succeeded.
- Not done: a Simulator screenshot of the new prompt (no debug hook puts a vault in that state); a vault-level test of the crossed path (it needs a crossed device asked about a chain inviting a device keyed nowhere it sits; the rule is covered by `cutover_rules` and the harness, and the write is `q_remove_device`'s).

### Questions only the owner can answer
1. **Before crossing.** "Remove this device" on a device that hasn't joined yet joins the upgrade first, then removes the device there (nothing else can be written: the old device list doesn't know it). The removed device read the chain's genesis snapshot before the removal, as every invitee does; this device's own old writes carried in on joining are under the chain key before the rotation (the forger of R1 already reads the old chain). Confirm, or show the button only once crossed (the harness then fails P5 in the case above unless the owner continues).
2. **Not offered before a start or re-cut.** In that case the screen shows only Don't join and Continue. Accept, or ask for a pending removal written at the first crossing (new state; not built).
3. **Mixed answers.** Answering the same question differently on two devices (remove here, Don't join there) splits them until "Reset vault keys". Accept as part of "Don't join is for good", or add a warning to "Don't join".

**Owner answers on build note F6b, 2026-12-13:** join-first removal on a device that hasn't joined is accepted; the missing button before a start or re-cut on such a device is accepted; mixed answers across devices get a warning on the "Unknown device in this upgrade" screen ("Answer the same way on every device that asks…"), added on Mac/iOS and desktop.

## Phase 4 spike results (2026-12-13)
Throwaway crate `spikes/0013/frodo/` (own workspace, never shipped). Checked: `frodo-kem =0.1.0` (RustCrypto), features `frodo976shake` only (no eFrodoKEM, no AES variants, no `serde`/`std`). The fallback `frodo-kem-rs =0.10.0` was not needed.

**Verdict: passes. Phase 4 may be built with `frodo-kem =0.1.0`.**

### Known-answer tests (P4-1, P4-2)
- **Reference:** `FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp` of microsoft/PQCrypto-LWEKE at commit `b5ec41b5` (2026-12-13), the **salted FrodoKEM** of the FrodoKEM standard proposal and ISO/IEC 18033-2 Amd 2 (the repository keeps eFrodoKEM in a separate `eFrodoKEM/` tree). SHA-256 of the file: `e29858b3…4c683f45f0` (`fetch-kat.sh` checks it).
- **Method:** the reference `PQCgenKAT_kem.c` DRBG (NIST AES-256 CTR_DRBG, no derivation function) re-implemented, all 100 counts regenerated through the crate (key generation from the DRBG, encapsulation with the DRBG's `mu ‖ salt`, decapsulation checked), and the whole response file compared: **byte for byte identical** (and its SHA-256 equal). The same check now runs in the product tests (`keylet-crypto/tests/frodo_kat.rs`, ~1 s), so a crate change that breaks the KATs fails CI without the 12.5 MB file in the repository.
- **Exact sizes** (from the crate's constants and the reference `api_frodo976.h`; they replace the round-3 figures in §4.6): FPK **15 632** B, secret key 31 296 B, ciphertext **15 792** B (the salted ciphertext is 48 B longer than round 3's 15 744: `c1 ‖ c2 ‖ salt[48]`), shared secret **24** B, `mu` 24 B, salt 48 B. The crate refuses a public key, secret key or ciphertext one byte short or long (tested).

### Seeded key generation
- The crate's `generate_keypair(rng)` reads **exactly 88 bytes in one call**, `s[24] ‖ seedSE[48] ‖ z[16]`, the same bytes and order as the reference `crypto_kem_keypair`'s one `randombytes` call. So deterministic key generation is "hand it an 88-byte seed": tested for determinism, for reading exactly 88 bytes, and (in the product test) against every KAT public key from the same 88 DRBG bytes.
- Design consequence: `FSK, FPK = KeyGen(seed = HKDF(RK, salt = "keylet/v1/rk", info = "keylet/v2/recovery-frodo", 88))`, beside the X-Wing seed. The product's seed RNG asserts it is never read past 88 bytes (a crate change would fail loudly, and the vector pins FPK).

### Constant time (P4-3)
- **Code read.** Decapsulation's FO re-encryption check uses `subtle` (`ct_eq` over the `B'`/`C` matrices) and a `ConditionallySelectable` byte select between `k'` and `s` (the Guo–Johansson–Nilsson CRYPTO 2020 fix is commented in the code). The error sampler is the reference CDF loop with wrapping arithmetic, no branch or table index on secret data. Message decoding is shifts and masks. Packing, unpacking and the matrix products have no secret-dependent branch or index. No `unsafe` beyond two byte-view casts of `u16` buffers.
- **Timing test** (`cargo run --release -- ct`, Apple silicon, release): 20 000 interleaved decapsulations of a valid ciphertext and one with a flipped bit (the rejection path): mean 2 885.6 µs vs 2 884.4 µs, Welch **t = 0.96** (dudect's threshold 4.5). No measurable difference.
- **Timings** (same machine, release): key generation 2.8 ms, encapsulation 2.9 ms, decapsulation 2.9 ms.

### Findings that shape the build
1. **No zeroize on drop.** The crate marks `DecryptionKey` and `SharedSecret` `ZeroizeOnDrop` but implements no `Drop`, so neither is wiped when dropped. `decapsulate` also returns `mu'` in a plain `Vec` (with the public salt and key hash it gives the shared secret). The product wrapper zeroizes the secret key in its own `Drop`, and wipes the shared secret and `mu'` right after use.
2. **A wrong salt length panics** (`assert_eq!` in the hazmat `encapsulate`); a wrong `mu` length is an error. The product passes fixed-size arrays only.
3. **Unaudited**, as §4.6 says. No RustSec advisory for `frodo-kem`, `sha3` or `serdect` (the advisory-db repository has no entry for any of them, checked 2026-12-13; `cargo audit` isn't installed here). One new transitive crate: `sha3 0.11.0` (the workspace already has `sha3 0.12.0` and `keccak 0.2.2`).
4. `frodo-kem` builds `no_std` with `alloc`; it pulls `serdect` (no `serde` feature) and `rand_core 0.10.1` (already in the tree).

## Phase 4 build notes (2026-12-13)
Suite 0x02 for the Recovery seals, built on the spike above, with review fix B8. Code: `keylet-crypto` (`frodo`, `sealed::{seal_to2, open_sealed2, sealed_suite}`, `recovery::{frodo_keypair, open, seal_to_recovery}`), `keylet-sync` (`kit_set` with FPK, `QSync::{kit_fpk, kit_needs_upgrade}`), `keylet-store` (schema v8: `meta.fpk`), `keylet-vault` (every Recovery seal and open). Formats are in CRYPTO §2, §4 ("Suite 0x02"), §6.7 (`kit_set`, the Recovery Kit paragraph) and §7.1 ("Suite rule"). No app change.

### §4.6 read against the clean cutover (adapted reading)
§4.6 was written before the clean cutover replaced the gradual Phase 3, and it speaks of a synced backup, an FPK in the export pinned by the Welcome, and an admin signature "APK2 once it exists". What the build does instead, and why:
1. **Which seals.** The Recovery seals that exist today are all on devices: the header's `recovery_wrap` (0x13, VK of this database) and `admin_rk_wrap` (0x15, the old admin key), and the chain Kit's `q_recovery` seals of VKq with the key ring (0x13) and ASKq (0x15). The server backup (`Sealed 0x12`, CRYPTO §7.2–§7.3) **is not built**: no code writes or reads it. All of these are long-lived and open with the Kit alone, so a copied database (a device backup, a stolen disk) is the harvest target. Every one of them is now suite 0x02 whenever the Kit has FPK. When the backup is built, it seals with `seal_to_recovery` under the same rule, and "delete the suite-0x01 slot after the upgrade" applies to it then.
2. **Where FPK lives (B8).** The chain Kit's RPK is already published only in `kit_set` (0x1E), which carries the setter's admin `HSig 0x03` under ASKq (Ed25519 + SLH-DSA-128s), the cutover's replacement for "APK2". FPK goes into the same record, under the same signature: `{0: RPK, 1: FPK, 2: HSig 0x03}`. A device-signed record with another FPK and the old admin block is refused (test P4-5). FPK reaches a device joining the chain inside the chain records of the pairing export, verified by that signature, so the Welcome stays as it is (it carries RPK only, as before).
3. **The old chain.** A vault that never upgraded has no admin-signed place to publish FPK, and its Kit isn't published at all (each device keeps its own header; `recovery_rotate` is still a no-op). Its seals follow the same local rule: a Kit made on this build (a new vault, or "Make a new Recovery Kit") has FPK in the header, and every seal to it is suite 0x02; a Kit made earlier stays suite 0x01. No upgrade prompt on the old chain: the cutover asks for a new chain Kit anyway (owner answer 6 of the cutover), and that Kit is suite 0x02.
4. **The upgrade (owner answer 6c, a new Kit).** A counting chain Kit without FPK (made by a build before Phase 4) sets the cutover status's "new Recovery Kit" flag (`needs_kit = needs_kit || kit_needs_upgrade`), so the existing "Make a new Recovery Kit" item and sheet appear on Mac/iOS and desktop with no new screen. Committing the new Kit (the existing two-phase `begin/commit_chain_recovery_kit`) writes the `kit_set` with FPK; each member then redoes its seals in suite 0x02 to the new RPK at its next save, and deletes its seals to the old one (the 3f rule), so the old Kit opens nothing anywhere.
5. **No mixed-suite reader problem.** Every Recovery seal is written and read by the same device (the Kit holder recovers *that* device's database). So, unlike §4.7 rule 4, writing suite 0x02 needs no capability gate: a device that can't read 0x02 never sees one. The one shared object is the `kit_set` itself (see question 1 below).

### What each rule became
- **P4-1, P4-2.** `keylet-crypto/tests/frodo_kat.rs` regenerates the reference KAT file through the pinned crate and checks its SHA-256 (all 100 counts), and checks `FrodoKeyPair::from_seed` against every KAT public key. Sizes come from the crate (`FRODO_PK_LEN` 15 632, `FRODO_CT_LEN` 15 792, `FRODO_SS_LEN` 24) and are tested against `params()`; public key and ciphertext refused at ±1 byte. The variant is salted FrodoKEM-976-SHAKE (feature `frodo976shake` only).
- **P4-3.** Spike (code read and Welch t = 0.96). The wrapper adds the zeroizing the crate lacks (secret key on drop, shared secret and `mu'` after use) and only ever passes fixed-size `mu`/salt arrays (a wrong salt length panics in the crate).
- **P4-4.** `core/vectors/recovery-suite2.json`: RK, the 88-byte Frodo seed, SHA-256 of FPK and RPK, `mu`, salt, the X-Wing randomness, `ss_f`, `psk`, `psk_id`, SHA-256 of `ct_f` and `enc`, and the whole sealed box (36 KB). Opening tests: `ct_f` or `enc` swapped between two boxes, the suite byte changed to 0x01 (refused by both openers), `ct_f` one byte shorter or longer, truncation at every boundary, a bit flipped across the box, wrong X-Wing or wrong Frodo key, wrong kind and context.
- **P4-5.** FPK only inside the admin-signed `kit_set`; `keylet-sync/tests/qchain.rs` re-signs the op block over another FPK with the original admin block and the record is refused.
- **P4-6.** A build before Phase 4 opening a suite-0x02 seal gets "unsupported suite" (its `open_sealed` checks the suite byte), so it can't recover with a Kit its own disk doesn't hold in 0x01; and a Phase 4 device never writes a suite-0x01 Recovery seal once it knows FPK: every path takes FPK from the header (`meta.fpk`) or the counting `kit_set`.
- **Keys.** `FSK, FPK = KeyGen(HKDF(RK, "keylet/v1/rk", "keylet/v2/recovery-frodo", 88))`. RK stays 128 bits and 29 characters. `RecoveryKey::open` reads the suite byte and derives what it needs, so a Kit opens both suites.
- **Format.** §4.6's formula with the salted sizes: `"TS" ‖ 0x01 ‖ kind ‖ 0x02 ‖ ct_f[15792] ‖ enc[1120] ‖ HPKE-PSK ct`; labels `keylet/v2/frodo-psk` (PSK salt) and, as written, `info = SHA-256(ct_f) ‖ SHA-256(FPK)`, `psk_id = SHA-256(ct_f)`; HPKE `info` and `ctx_aad` unchanged from suite 0x01. Each seal grows by 15 792 bytes; a commit makes up to four seals (about 3 ms each), and opening a 0x02 seal derives FSK (one Frodo key generation, about 3 ms).

### Tests
- `keylet-crypto`: the KATs; `frodo` (constants, seeded keygen reads exactly 88 bytes, round trip, implicit rejection, ±1 lengths); `sealed` suite 0x02 (round trip and layout, wrong keys/kind/context, swapped `ct_f`/`enc`, suite byte, truncation, tampering, deterministic seal); `recovery` (FPK from RK, either suite opens).
- `keylet-sync`: `kit_set` with FPK, without FPK (still verifies), the forged-FPK refusal; both bodies in the q-record round trip; the property harness writes every Kit with FPK.
- `keylet-store`: v7 → v8 migration (existing vault has no FPK; FPK round-trips).
- `keylet-vault`: `old_kit_is_suite_1_and_a_new_kit_upgrades_to_suite_2` (old chain: a pre-Phase-4 Kit still recovers, a new Kit leaves only suite-0x02 seals, the old Kit opens nothing); `a_pre_phase4_chain_kit_is_upgraded_by_a_new_kit_everywhere` (a chain Kit made the old way, through a test-only feature, nags on every member and seals in 0x01; after a new Kit every member, including one paired onto the chain under the old Kit, holds only suite-0x02 seals to the new RPK and the new FPK, a device paired afterwards too, a header seal put back into 0x01 is redone, the old Kit opens nothing and the new one recovers a member with ASKq). Switching off the suite check in `reseal_q_kit` makes the last test fail.

### Questions only the owner can answer
1. **Devices still on a build before Phase 4.** They can't decode the new `kit_set` (their decoder wants exactly two keys), so that device can't take the record in (not tested against an old build): it keeps sealing to the previous Kit (or has none) and stays behind the setter's chain until it updates. No build with the clean cutover has been released, so this matters only for test vaults. *Recommended:* accept, and ship Phase 4 in the same release as the clean cutover. Option: add a q-chain capability record and keep writing the old `kit_set` until every member can read the new one (new design work, not built).
2. **The prompt text.** The upgrade reuses "Make a new Recovery Kit — Your upgraded vault needs its own Recovery Kit." *Recommended:* keep it (true enough, and no new screen). Option: a separate detail line for the upgrade case ("Your Recovery Kit is from before quantum-safe recovery. Make a new one.").
3. **Old-chain vaults.** A vault that never upgrades keeps a suite-0x01 Kit until the owner makes a new Kit. *Recommended:* no prompt (the clean cutover asks for a new Kit anyway). Option: offer "Make a new Recovery Kit" on such vaults too.

**Owner answers on the Phase 4 build notes, 2026-12-13:** Phase 4 ships in the same release as the clean cutover; the Kit prompt keeps its current wording; old-chain vaults get no extra prompt. Phase 4 still gets its own security review before release.

## Phase 4 security review (2026-12-13)
Independent review of the Phase 4 merge (`3022b40`) against §4.6, B8, the spike results, the build notes and the owner answers above. Read: `keylet-crypto` (`frodo`, `sealed` suite 0x02, `recovery`), the pinned `frodo-kem 0.1.0` and `hpke 0.15.1` sources, `keylet-sync` (`kit_set`, `qbody`, `qreg`, `QSync::set_kit`), `keylet-store` v8, `keylet-vault` (every Recovery seal and open, `reseal_q_kit`, `drop_void_kit`, the old-chain Kit rotation), the vectors and the spike.

**Verdict: approved for release with S1 and S2 fixed (done, with tests).** The construction is §4.6 exactly and is a real hybrid; B8 holds; no path writes a suite-0x01 seal to a Kit whose FPK the device knows. Two owner questions (S4, S5) are not blocking: S4 needs a harvested old-chain device plus a break of ML-KEM-768 *and* X25519, and ends at the cutover's new Kit; S5 needs ASKq.

### What was checked, point by point
1. **HPKE PSK construction (§4.6).** `psk = HKDF-SHA256(ikm = ss_f, salt = "keylet/v2/frodo-psk", info = SHA-256(ct_f) ‖ SHA-256(FPK), 32)`, `psk_id = SHA-256(ct_f)`, layout `"TS" ‖ 0x01 ‖ kind ‖ 0x02 ‖ ct_f[15792] ‖ enc[1120] ‖ ct`: as written. `hpke 0.15.1` puts `psk` into `secret = LabeledExtract(ss_xwing, "secret", psk)` and `psk_id` into `key_schedule_context` (read in `setup.rs`, and now tested from outside, S3). **Hybrid:** the AEAD key needs both the X-Wing secret and `psk`; a wrong FSK gives a pseudo-random `ss_f` (implicit rejection) and a wrong RSK a wrong X-Wing secret; tests open with either half wrong and fail. **Bindings:** `ct_f` in `psk_id` and `psk`; FPK in `psk`; `enc` and the X25519 key in the X-Wing secret; the 5-byte header (kind and suite) in the AAD. A swapped `ct_f` or `enc`, a kind change, and a suite byte rewritten to 0x01 are refused (the 0x01 opener also reads a different layout). A *downgrade* by an attacker who writes a fresh 0x01 box gains nothing: RPK and FPK are public, so whoever can write a seal can write either suite; Recovery seals were never authenticated by the suite.
2. **Frodo keys from RK.** `HKDF(RK, salt "keylet/v1/rk", info "keylet/v2/recovery-frodo", 88)` beside `"keylet/v1/recovery-kem"` (32): separate labels, independent outputs. Salted FrodoKEM-976-SHAKE only (feature `frodo976shake`; `cargo tree -e features` shows nothing else). Seed 88 B = `s[24] ‖ seedSE[48] ‖ z[16]`, read in one call; the seed RNG panics past 88 B (a crate change, caught by the KAT test first). **Zeroize:** the 88-byte seed is `Zeroizing`; `FrodoKeyPair` wipes FSK on drop (the crate's `ZeroizeOnDrop` is a marker only, as the spike found); `ss_f`, `psk` and the X-Wing seed are `Zeroizing`; `mu'` is wiped after decapsulation; `mu` at sealing is now wiped on every path (S2). HPKE's own secrets are the crate's (as for suite 0x01).
3. **Lengths and parsing.** `FRODO_PK_LEN`, `FRODO_CT_LEN`, `FRODO_SS_LEN`, `mu`, salt are tested against the crate's `params()`; the reference KAT file has pk 15 632 B and ct 15 792 B (checked, below). FPK and `ct_f` refused at ±1 byte; a short box is `Truncated`; trailing bytes after the tag fail the AEAD; an unknown suite or kind is refused; `kit_set` bodies are exact maps with keys 0..n−1 and FPK parsed at exactly 15 632 B.
4. **B8.** FPK is inside `admin_content` (the op header with chain, device, seq, HLC and kind, plus `{0: RPK, 1: FPK}`) under ASKq's `HSig 0x03`. A device-signed record with another FPK and the old admin block is refused (P4-5); a replayed record is the same record at the same seq and HLC, so it can't become the newest; a record from another chain is refused. A *newer* admin-signed `kit_set` without FPK does count and downgrades every member to 0x01 (S5). Members redo seals in the wrong suite (`reseal_q_kit`), tested.
5. **"Delete suite 0x01".** Logically right: after a new Kit, header wraps and `q_recovery` rows are redone or deleted on every member, and the old Kit opens nothing (tests). **At rest it was not (S1, fixed):** the replaced seals stayed in the SQLite file and its `-wal` until the vault closed. Quick-unlock records (`LocalQWraps`, LUK, `Lrk` local records) hold no Recovery seal. The old chain's joiners are the gap S4.
6. **Store v7→v8.** One transaction (`ADD COLUMN fpk`, version bump), rollback on error, NULL on every existing vault (its seals stay 0x01 until a new Kit); a newer schema is refused by an older build. Tested. The cutover property harness is green: the normal run (10 000 cases) and the ignored `long` run in a debug build.
7. **Crate trust.** `frodo-kem = "=0.1.0"`, `default-features = false`, `frodo976shake` only; `rand_core =0.10.1`. The KAT test regenerates the whole reference response file through the crate with the reference DRBG and compares its SHA-256 with a constant. **Checked independently here:** the file `FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp` on microsoft/PQCrypto-LWEKE `master` (downloaded 2026-12-13) has exactly that SHA-256 (`e29858b3…4c683f45f0`) and 15 792-byte ciphertexts (salted), so the test compares against the reference, not against itself.

### Findings and fixes
- **S1 (medium, fixed).** After a new Kit (old chain `commit_recovery_rotation`, q-chain `commit_q_kit`) or a reseal that replaced or deleted Recovery seals (`reseal_q_kit`, `drop_void_kit`), the old seals stayed as page images in the database file and its WAL while the vault was open (and after a crash), so a device backup or disk copy taken then still held seals the *old* Kit opens, in suite 0x01. Fix: those paths now owe a `wal_checkpoint(TRUNCATE)` (ADR 0010 C), run at once (`checkpoint_if_due`; busy: the next commit retries). Tests: `a_new_kit_leaves_no_old_recovery_seal_in_the_file_or_its_wal` (old chain) and an at-rest check added to `a_pre_phase4_chain_kit_is_upgraded_by_a_new_kit_everywhere` (every member, q-chain); both fail without the fix.
- **S2 (nit, fixed).** `seal_to2` drew `mu` before the salt and wiped it only on success; a failed salt draw dropped it unwiped. Now `Zeroizing`. (No test: the OS RNG can't be made to fail here.)
- **S3 (test added).** The P4-4 vector's `psk` and `psk_id` came from the same `frodo_psk` they test. `recovery_suite2_vector_matches_the_adr_formula_independently` recomputes the Frodo seed, `ss_f`, `psk` and `psk_id` from §4.6's literal labels and opens the box with plain HPKE PSK mode; `psk` or `psk_id` one bit off, or a 0x01 header in the AAD, fails.
- **S4 (medium, owner question).** **Old-chain joiners seal in suite 0x01 to a Kit that has FPK, for good.** The Welcome carries RPK only, and the old chain has no `kit_set`, so a device paired on the old chain to a vault whose Kit was made on this build keeps `recovery_wrap` and `admin_rk_wrap` in suite 0x01 (checked: sponsor 0x02, joiner 0x01, after rounds and a password unlock). Its disk then holds VK under X-Wing alone, openable by the vault's Kit. It ends when the vault crosses and makes its chain Kit. The build notes' "a device never writes 0x01 once it knows FPK" is literally true (the joiner doesn't know FPK); §4.6's intent is not met.
- **S5 (low, owner question).** **No FPK ratchet.** The counting Kit is the newest admin-signed `kit_set`; one without FPK (a member still on a pre-Phase-4 build making a Kit, or a caller of the public `QSync::set_kit(.., None, ..)`, which only tests use today) turns every member back to suite 0x01, with only the "Make a new Recovery Kit" nag. Needs ASKq, so it is a mistake path, not an attack path; but it silently undoes the upgrade.
- **S6 (low, accepted residual, crate).** `frodo-kem 0.1.0` leaves `fin_k` (the selected `k'` or the implicit-rejection secret `s`) and the SHAKE states of key generation and decapsulation in freed heap without wiping them; Keylet's wrapper can't reach them. Memory remanence only, short-lived, while FSK itself is in memory anyway. *Recommended:* accept, and report upstream; vendor a patched copy only if the crate isn't fixed before a version bump.

### Rules added
- Any write that replaces or deletes a Recovery seal owes a TRUNCATE checkpoint (S1). New Recovery-seal paths must use `seal_to_recovery` and set the checkpoint flag when they replace a seal.

### Questions only the owner can answer
1. **S4, old-chain joiners.** *Recommended:* (b), if pairing on the old chain stays in the release; (a) otherwise. Options: (a) accept: the old chain is legacy, the cutover's Kit fixes it, and device seals stay X-Wing by §4.6's own choice; (b) the Welcome carries `SHA-256(FPK)` (32 B, BLE stays small) and FPK travels in the pairing export, as §4.6 first said; the joiner checks the hash and seals in 0x02 (small build: Welcome field, export field, one test); (c) a joiner whose Welcome says "this Kit has FPK" writes no Recovery seal until it can get FPK (no recovery for that device meanwhile; not recommended).
2. **S5, FPK ratchet.** *Recommended:* (b). Options: (a) accept (same release as the cutover, so only test vaults have pre-Phase-4 builds; ASKq needed); (b) put `set_kit(.., None, ..)` and `kit_set(.., None, ..)` behind a test-only feature so no product build can author an FPK-less Kit (no rule change, no model re-run); (c) (b) plus a registry rule: once a counting Kit on a chain had FPK, a later `kit_set` without FPK doesn't count (a registry rule change: the cutover property model and its runs must be redone).

**Owner answers on the Phase 4 security review, 2026-12-13:** S4 (b): SHA-256(FPK) goes in the Welcome and FPK in the pairing export, as §4.6 first said. S5 (c): the FPK-less `set_kit`/`kit_set` goes behind a test-only feature, and a registry rule refuses an FPK-less Kit once one with FPK has counted; the cutover property model is re-run. S6: report upstream.

## Phase 4b build notes (owner answers S4, S5, S6, 2026-12-13)
Code: `keylet-sync` (`snapshot`: export key 13; `qreg`: the FPK ratchet; `qsync`/`qchain`: FPK required, the FPK-less forms behind the test-only feature `pre-phase4-kit`), `keylet-vault` (`welcome`: key 11; `vault`: old-chain sponsor and join; `cutover`: q-chain sponsor). Formats: ADR 0003 §11 (export key 13, Welcome key 11), CRYPTO §6.7 (`kit_set`, the ratchet) and the Welcome paragraph. **No FFI or app change:** every changed signature is internal to the core (`Vault::join`, `sponsor`, `sponsor_on_chain` keep theirs), and no app calls `set_kit` or `kit_set` (checked in `web/desktop/src-tauri` and `apple`), so the app builds and their tests were not re-run.

### S4 (b): FPK reaches the joiner
- **Where FPK travels (the choice).** FPK is 15 632 B and the pre-auth frame is 8 KiB (`PRE_AUTH_MAX`, build note 3e-3), so it can't go in the Welcome. Three options were open: carry it in the export, chunk it inside the CPace channel, or fetch it from the admin-signed `kit_set`. **Chosen: the export**, as §4.6 first said. The export is already a bulk frame (≤ 257 MiB, sent right after the sealed Welcome inside the same channel), already pinned by length and SHA-256 in the Welcome, and signed by the sponsor's device key. It needs no new transport and no new crypto, and BLE and LAN carry it unchanged. Chunking would have meant new framing on every transport, and the old chain has no `kit_set` to fetch from.
- **Old chain.** The export body gains key 13 = FPK (exactly 15 632 B), present when the sponsor's header has FPK and RPK. Keys 12 (APK) and 13 are each optional; any other key is refused (`Malformed("map keys")`), and a wrong length or type at key 13 gives `Malformed("export fpk")`. The Welcome gains key 11 = `SHA-256(FPK)` (32 B, never without key 6), which adds 35 bytes to a Welcome that was under 3 KiB. The joiner requires both or neither, with matching hashes, and parses FPK; otherwise it refuses the join and writes nothing. It then seals `recovery_wrap` and `admin_rk_wrap` in suite 0x02 and stores `fpk` in its header. That is the reviewer's case: sponsor 0x02, joiner 0x02.
- **Q-chain.** It had no gap: FPK reaches the joiner in the export's admin-signed `kit_set`, and the joiner's seals follow the counting Kit (`a_pre_phase4_chain_kit_is_upgraded_by_a_new_kit_everywhere` already checks a device paired after the upgrade). For the same pinning, the version 2 Welcome also carries key 11 from the counting Kit, and `Welcome::join_chain` refuses the join unless the Welcome's RPK and hash equal the counting Kit's in the export.
- **Older joiners (consequence, see question 1).** A build before 4b decodes the Welcome (it ignores key 11) but refuses an export with key 13 (its decoder wants exactly keys 0..11 or 0..12) and says "invalid Welcome". So it can't pair to a vault whose Kit has FPK until it updates; a vault with an older Kit pairs it as before.
- **Tests.** `keylet-vault/tests/pairing.rs`: `old_chain_joiner_seals_recovery_in_suite_2_from_the_start` (the reviewer's throwaway check, now committed: sponsor and joiner both 0x02 with the same FPK, through two sync rounds, a password unlock and a recovery with the vault's Kit; it fails with the joiner's seal forced to `None` FPK); `a_welcome_whose_fpk_hash_disagrees_with_the_export_fails_the_join` (hash dropped or replaced: refused, nothing on disk); `a_pre_phase4_kit_pairs_in_suite_1_and_a_forged_fpk_hash_fails`; `welcome_strictness` (key 11 lengths and types; key 11 without key 6). `keylet-vault/tests/cutover_pairing.rs`: `a_q_welcome_pins_the_chain_kit_fpk` (no Kit: no key 11; after a Kit: the hash, and a dropped or replaced hash refused). `keylet-sync/tests/snapshot.rs`: `the_export_carries_the_kit_fpk_at_key_13` (round trip, ±1 length at sealing, crafted bodies with a bad key 13 or an unknown key 14, key 13 without key 12).

### S5 (c): no FPK-less Kit from a product build, and the FPK ratchet
- **Test-only authoring.** `qchain::kit_set` and `QSync::set_kit` now require FPK. The FPK-less forms are `kit_set_pre_phase4` and `QSync::set_kit_pre_phase4`, compiled only with the `keylet-sync` feature `pre-phase4-kit`. Without the feature, `QSync::write` refuses `QBody::Kit { fpk: None }` (`Malformed("kit without fpk")`). The feature is never a default: only test builds turn it on (the `keylet-sync` and `keylet-vault` dev-dependencies, and `keylet-vault`'s own `pre-phase4-kit`, which forwards to it). `cargo tree -p keylet-ffi -e features -i keylet-sync` shows it off in the product graph, which is what the apps and the desktop app build. One exception is kept: a mover still carries its own earlier `kit_set` across (V6, internal path). Otherwise a vault whose chain Kit predates Phase 4 couldn't move. The ratchet below applies to the carried record on the new chain.
- **Registry rule (`QReg::replay`).** Once the chain holds a `kit_set` with FPK under a claimed key, no `kit_set` without FPK counts there, earlier or later. The rule depends only on the record set, so it is order-free; `claimed` only grows. **A first version was wrong:** it took the FPK Kit into account only within its author's cutoff, and the harness found the counterexample in its first 60 cases. A device saw an FPK Kit count, then learned its setter had been removed with cutoff 0; the Kit dropped out, and an FPK-less Kit counted again. That is a downgrade by removal. The rule therefore ignores the cutoff: a removed setter's FPK Kit is void (V6), and the chain then has no Kit and asks for a new one. It never falls back to an FPK-less Kit. The cost is liveness only: a removed device's claimed key can still void FPK-less Kits, and no product build writes those.
- **Old chain.** There is no equivalent to build. The old chain publishes no Kit (each device keeps its own header, `recovery_rotate` is a no-op), every path that sets the header's Kit (`create`, `commit_recovery_rotation`, `recover`) keeps or sets FPK, and S4 closes the joiner path.
- **Harness (`keylet-sync/tests/cutover_props.rs`).** One in two honest Kit writes, and one in two of the thief's, now have no FPK (the downgrade attempt). New property **P12** (FPK ratchet), checked at every step for every honest device and every chain it opened: once the device saw a Kit with FPK count there, the counting Kit never lacks FPK again. With the rule switched off, every seed fails within ten cases.
- **Spike model.** Not changed. The model's Kit is `{setter}` with no FPK, and the ratchet only filters which `kit_set` counts; it touches no membership, chain-choice or key decision that the model checks. The harness runs the real rule against the model's world and adversaries, P12 included.
- **Regression tests.** `keylet-sync/tests/cutover_control.rs`: `s5_a_kit_without_fpk_never_counts_once_one_with_fpk_is_on_the_chain` (a pre-Phase-4 Kit counts until an FPK Kit; a newer FPK-less Kit is refused, "kit did not count", on both members; after the FPK setter's removal the chain has no Kit, not the older FPK-less one, and refuses another FPK-less one; a new FPK Kit counts). `keylet-vault/tests/cutover_gaps.rs`: the upgrade test now also tries the downgrade after the upgrade, and every member keeps suite-0x02 seals to the new Kit with no nag. `keylet-sync/tests/qchain.rs` uses `kit_set_pre_phase4` for the legacy record.

### S6: upstream issue (filed 2026-12-13: RustCrypto/KEMs#471)
> **Title:** Secret intermediates not zeroized: `fin_k` in decapsulation, SHAKE states, and `ZeroizeOnDrop` without `Drop`
>
> **Crate:** `frodo-kem` 0.1.0 (features `frodo976shake`; the code is shared by every parameter set).
>
> 1. `hazmat::traits::Kem::decapsulate` puts the selected `k'` (valid ciphertext) or the implicit-rejection secret `s` into `let mut fin_k = vec![0u8; SHARED_SECRET_LENGTH]` and absorbs it into `shake`, but `fin_k` is never zeroized, so it stays in freed heap. Suggest `Zeroizing<Vec<u8>>`, or `fin_k.zeroize()` after `shake.update(&fin_k)`.
> 2. The SHAKE instances used in key generation (absorbing `s ‖ seedSE ‖ z`) and in decapsulation (absorbing `ct ‖ fin_k`, and the `G2` hash over `pkh ‖ mu' ‖ salt`) are dropped without being wiped. `sha3`'s Keccak state supports `zeroize` behind a feature; enabling it, or resetting the state before drop, would cover them.
> 3. `DecryptionKey` and `SharedSecret` implement the `ZeroizeOnDrop` marker trait (`lib.rs`) but have no `Drop` impl, so neither is wiped when dropped. `ZeroizeOnDrop` is only a marker; it needs `#[derive(ZeroizeOnDrop)]` or a manual `impl Drop { fn drop(&mut self) { self.0.zeroize() } }`.
> 4. Smaller: `decapsulate` returns `mu'` as a plain `Vec<u8>`. With the public salt and the public-key hash, it determines the shared secret. Returning it as `Zeroizing<Vec<u8>>` (or documenting that callers must wipe it) would help.
>
> Impact: memory remanence only (no timing or correctness issue). The values are short-lived and the decryption key is in memory at the same time. We wipe what we can reach in our wrapper (the secret key on drop, the shared secret and `mu'` after use) and are happy to send a PR.

Keylet keeps the residual accepted (security review S6). If the crate isn't fixed before a version bump, the bump vendors a patched copy.

### Tests and counts
- **Cutover property harness, normal run** (debug, 4 seeds × 2 500 = 10 000 cases): green. Per seed about 1 700 cases reach a chain; 231–262 cases have a member write an FPK-less Kit, 25–41 have the thief try it, and 596–631 see an FPK Kit voided by its setter's removal (the chain then asks for a new Kit). P1–P12 hold.
- **Release, 200 000 cases on each of seeds 1–4** (`CUT_CASES=200000 CUT_SEED=n cargo test --release -p keylet-sync --test cutover_props long -- --ignored`): **all green, 800 000 cases**, about 250 s per seed. Per seed: 136 834 / 137 277 / 137 198 / 137 205 reach a chain; thief chains 39 521–39 791; re-cuts 48 518–48 666; moves 77 052–77 415. Cases with a member writing an FPK-less Kit: 19 165–19 328; with the thief trying it: 2 643–2 693; with an FPK Kit voided by a removal: 49 262–49 548.
- **Workspace** (`cargo test --workspace`, debug): 1 029 passed, 0 failed, 7 ignored. `cargo clippy --workspace --all-targets -- -D warnings`: clean. `keylet-crypto --features test-vectors`: 92 passed, clippy clean.

### Questions only the owner can answer
1. **Pairing an older build onto a vault whose Kit has FPK.** A joiner on a build before 4b refuses the export (it doesn't know key 13), shows "invalid Welcome" and pairs nothing. *Recommended:* accept, since 4b ships in the same release as Phase 4 and the clean cutover, so only test devices run older builds. Option: send key 13 only to joiners that announce support (needs a capability bit in the pairing Hello: new protocol work, not built).
2. **The ratchet ignores cutoffs.** A device removed from the chain can still, with ASKq, write an FPK Kit that blocks every FPK-less Kit there. The effect is liveness only: the chain asks for a new Kit, which always has FPK. *Recommended:* accept; this is the rule that the harness showed holds. Option: count the FPK Kit only within its author's cutoff, as in the first version. The harness shows that this lets a removal undo the ratchet.

**Owner answers on the Phase 4b build notes, 2026-12-13:** pre-4b builds cannot pair onto a vault whose Kit has FPK: accepted (same release). The FPK ratchet that ignores cutoffs: accepted. S6 filed upstream as https://github.com/RustCrypto/KEMs/issues/471.

## Phase 5 build notes (2026-12-13)
Code: `keylet-ext` (the v2 handshake, `V1_ACCEPTED`, `version_accepted`), `keylet-ext-host` (desktop: answers v1 or v2), `keylet-ffi` (`ext_open_v2`, `ext_version_accepted`), the Mac bridge `apple/KeyletKit/…/ExtensionBridgeCore.swift`, and the extension's `web/extension/src/crypto.ts`. Formats: ADR 0006 §3 (session v2 paragraph) and CRYPTO §10. `keylet-nm` is a relay and is unchanged; every frame cap (64 KiB) fits the 1.6 KB `open`.

### What was built (§4.2 as written)
- **Wire.** `open` v2 adds `kem_pk` (1184 B, a fresh ML-KEM-768 key per handshake); `open2` adds `kem_ct` (1088 B). `ikm = X25519(a_e,E_e) ‖ X25519(a_s,E_e) ‖ X25519(a_e,E_s) ‖ ss_mlkem`; `th = SHA-256("keylet/v2/ext/session" ‖ E_s ‖ A_s ‖ E_e ‖ A_e ‖ n ‖ kem_pk ‖ kem_ct)`; `okm = HKDF-SHA256(salt = th, ikm, "keylet/v2/ext/keys", 64)`; AAD prefix `"keylet/v2/ext/m"`. No other new crypto: the same HKDF, AES-256-GCM, counters and `conf`. Pairing (`pair1` v1, `keylet/v1/ext/pair`, `…/sas`) is unchanged, as §4.2 says.
- **Checks at the app.** `kem_pk` must be exactly 1184 B and pass the FIPS 203 §7.2 encapsulation key check (`ml-kem 0.3.4`'s `EncapsulationKey::new`, checked against the ACVP key-check cases) before any X25519 work. A v1 `open` that carries `kem_pk`, a v2 `open` without it, a wrong-length `kem_pk`, or a `v` other than 1 or 2 (in Swift, also a JSON boolean, which the old `as? Int` let through) closes the connection with no answer.
- **Downgrade.** There is no negotiation: the extension offers exactly one version, and the app answers in that version or closes. The version is bound three ways: every v2 label differs from its v1 twin (`keylet/v2/ext/…`, so v1 keys, `th` and frames never verify as v2), `th` covers `kem_pk` and `kem_ct`, and the extension refuses any `open2` without a 1088-byte `kem_ct` (no fallback, P5-3). A man in the middle who strips `kem_pk` and relabels the `open` as v1 gets a v1 `conf`; adding a `kem_ct` of its own (it even knows `ss_mlkem` then) still fails `conf` under the extension's v2 keys. Tested in Rust, JS and Swift. No version list is bound because none is sent; a list would only matter with a second offered version.
- **v1 window.** `keylet_ext::V1_ACCEPTED = true`, with `TODO(ADR 0013 Phase 5, P5-3)`: set it to `false` in the first release after the one that ships Phase 5, then delete `Responder::open` and the v1 labels. Both hosts ask the one function `version_accepted` (desktop directly, Mac through `ext_version_accepted`), so one change closes the window everywhere. Each host also has a test-only `refuse_v1` / `refuseV1Now()` that closes it early; the tests use it to show the refusal.
- **Extension.** `@noble/post-quantum` pinned exactly at `0.7.1` in `dependencies` (not `^`), and a test checks both `package.json` and the installed version. A fresh ML-KEM key per handshake; its secret key is wiped after the one `finish` attempt, whatever the outcome. The extension no longer has v1 session code.
- **Size.** The service worker `background.js` grew from 34.1 KB to 52.9 KB minified (+18.7 KB: ML-KEM plus noble's SHA-3/SHAKE). §4.2 estimated 10–15 KB. `content.js` is unchanged at 25.0 KB, and the popup has no ML-KEM.
- **The claim, as reworded by review item 5.** "Every key exchange that carries vault secrets over a network is hybrid or behind a hybrid seal." This channel never leaves the machine, so it is outside that sentence. It is now hybrid anyway, as Q8 chose, and the only classical exchange left on it is v1 during the window.
- **Desktop lock.** `web/desktop/src-tauri/Cargo.lock` was stale since Phase 4 (no `frodo-kem`); it now has both that and `ml-kem`.

### Vectors (P5-1, P5-4)
- `core/vectors/ext-channel-v2.json`: generated by `keylet-ext` from fixed inputs (the v1 secrets plus a fixed ML-KEM seed `d ‖ z` and encapsulation randomness `m`), with `kem_pk`, `kem_ct`, `ss_mlkem`, `th`, both keys, `conf` and four frames. Reproduced by the extension (noble + WebCrypto) and by the Mac tests (CryptoKit's own `MLKEM768` and X25519). That gives three independent ML-KEM-768 implementations agreeing on one transcript.
- `core/vectors/mlkem768-acvp.json`: the FIPS 203 ACVP ML-KEM-768 cases from usnistgov/ACVP-Server (5 keyGen, 5 encapsulation, all 10 decapsulation including modified ciphertexts, all 10 encapsulation-key checks), 181 KB. `ml-kem` (Rust, through Keylet's own key check) and `@noble/post-quantum` (JS) both pass them all. Noble refuses every invalid key in the key-check set.

### Tests (P5-1…P5-4) and counts
- `keylet-ext` (24, 13 new): v2 round trip and sizes; `kem_pk` tampered in `rho` (passes the key check, then `conf` fails) and in a coefficient (refused as `Kem`); `kem_ct` tampered at three places; ±1 and empty lengths for both; the downgrade above and the reverse (a v2 `conf` never opens as v1); wrong app static key; the ML-KEM secret changes the keys; low-order points; the version policy; vectors; ACVP keyGen, encaps/decaps and key check.
- `keylet-ext-host` (69, 5 new): v2 session with `kem_ct`; v1 works while accepted; v1 refused once the window closes (no `open2`, no `unpaired`), v2 unaffected; ten malformed `open` shapes close; downgrade, `kem_ct` and `kem_pk` tampering fail at the extension. `keylet-ffi`: `ext_channel_v2_round_trip_and_checks`.
- Extension (`npm test`): 117 pass, 13 new (vectors v2, tamper, transcript binding, no fallback, v1 `conf` refused, one attempt with the secret wiped, fresh keys; `mlkem.test.mjs`: the pin, lengths, ACVP keyGen, encapsulation, decapsulation, key check). `npm run build` and `typecheck` clean.
- Mac (`swift test`): 268 pass, 6 new (the v2 vector with CryptoKit, v2 session, v1 allowed, v1 refused after the window, malformed opens, downgrade and tamper). Parallel runs hit one timing flake each time in tests this phase did not touch (`peerCodeCheckAcceptsOnlyTheRequiredCode`, `SitePerfTests`' 10 ms budget in debug); `swift test --no-parallel` passes all 268. `xcodegen` and the Mac debug `build-for-testing`: succeeded.
- Desktop: `src-tauri` `cargo test` 141 pass, clippy clean, `typecheck` clean, 47 unit tests pass. The Windows-only `agent_e2e.rs` now opens a v2 session; it is `cfg(windows)` and was not compiled here (the same calls compile in the `keylet-ext-host` tests).
- Core workspace (`cargo test --workspace`, debug): 1 048 passed, 0 failed, 8 ignored. `cargo clippy --workspace --all-targets -- -D warnings`: clean. (`cargo fmt --check` reports two files this phase didn't touch, `keylet-agent-host/src/tests.rs` and `keylet-vault/tests/cutover_flow.rs`; left as they were.)

### Questions only the owner can answer
1. **When the v1 window closes.** *Recommended:* flip `V1_ACCEPTED` in the very next release after the one that ships Phase 5. The store updates extensions within about a day, and the extension never sends v1. Options: (b) a date, such as 90 days after the Phase 5 release, if releases are rare; (c) keep v1 until the Web Store shows no installs below the Phase 5 extension version.
2. **What an old extension sees once v1 is refused.** The app closes the connection with no answer. A pre-Phase-5 extension shows "disconnected" and retries, with nothing telling the person to update. *Recommended:* accept, since the store updates it on its own within the window. Option: when an `open` v1 from a paired extension is refused, show "Update the Keylet extension in <browser>" in Settings › Browser (app-side only; an old extension can't show a new message).
3. **A per-pairing v2 ratchet.** During the window, the app could remember that a paired extension has spoken v2 and then refuse v1 from it. That protects only against an attacker who already holds the extension's static key, which is out of scope (same-user malware), and it changes pairing records, which §4.2 keeps as they are. *Recommended:* don't build it. Option: build it as a 1-bit flag in `ext-paired.json` (both hosts).
4. **Service worker size.** +18.7 KB, above the 10–15 KB in §4.2. *Recommended:* accept. PLAN §8 sets no budget for the service worker, and noble ships ML-KEM with its own SHA-3. Option: none that is cheap. A smaller ML-KEM would mean a second, less-reviewed JS implementation.

**Owner answers on the Phase 5 build notes, 2026-12-13:** (1) v1 stops being accepted in the release right after Phase 5 ships. (2) Add an "Update the Keylet extension" note in Settings › Browser when an old extension tries to connect. (3) Build it: the app remembers per pairing that an extension has spoken v2 and refuses v1 from it afterwards. (4) The +18.7 KB service-worker growth is accepted. Phase 5 still gets its own security review before release.

## Phase 5b build notes (2026-12-13)
Builds owner answers 2 and 3 above. Code: `keylet-ext` (`open_accepted`, `open_accepted_under`), `keylet-ext-host` (`store.rs`, `core.rs`), `keylet-ffi` (`ext_open_accepted`), the Mac bridge (`ExtensionStore.swift`, `ExtensionBridgeCore.swift`, `PairedBrowserCopy.swift`, `MacSettings.swift`) and the desktop (`dto.rs`, `state.rs`, `src/extension.ts`, `Settings.svelte`). ADR 0006 §2–§3 and CRYPTO §10 say the same in one sentence each. The extension is unchanged.

### Per-pairing v2 pin (answer 3)
- **Record.** Each pairing in `ext-paired.json` gains `"v2": true` once pinned. The key is absent while unpinned, on both hosts, so an unpinned list is byte-for-byte what it was (sorted keys: `name`, `pairedMs`, `pub`, `v2`). Migration is just that: a file from before Phase 5b decodes with `v2 = false`. No version field, no rewrite on load.
- **When it is set.** Only at a v2 session's first valid sealed frame: after the app sent `conf` and the extension sent a frame that opens under the v2 keys, which proves it holds `E_s` and finished the hybrid handshake. Not at `open`, not at `open2`, never in a v1 session. A pairing removed in between stays removed (`pin_v2` writes only an existing, unpinned record). One write per pairing, ever.
- **What it does.** The hosts ask `open_accepted(v, pinned)`: `v == 2 || (v == 1 && V1_ACCEPTED && !pinned)`. A v1 `open` from a pinned pairing closes with no answer, as after the window. Unpinned pairings keep v1 for the rest of the window. Unpairing (Settings, or a remote wipe, which deletes the file) removes the pin with the record; pairing the same key again starts unpinned, which needs the owner's SAS check anyway.
- **What it cannot do.** An unauthenticated peer can't set the pin: it would need a valid v2 frame. It can claim a paired `E_s` in a v1 `open` and get refused, which only shows the update note (below). As the Phase 5 notes said, the pin protects only against an attacker who already holds an extension's static key, which ADR 0006 §2 puts out of scope; it is built because the owner chose it.

### "Update the Keylet extension" note (answer 2)
- When the app refuses a v1 `open` whose `ext_pk` is a paired extension (pinned, or the window closed), it marks that pairing. Settings › Browser then shows **"Update the Keylet extension in this browser."** on that browser's row, in the warning colour, instead of "Connected …". Same words on both apps (`PairedBrowserCopy.updateNote`, `UPDATE_EXTENSION_NOTE`).
- The mark clears at that pairing's next confirmed v2 session, and on unpair. It is kept in memory only: an old extension retries within seconds, so it comes back after a restart, and nothing new is written to disk. An unpaired key gets no note (there is no row).
- Settings reads it when the Browser section loads; it does not refresh while Settings is open.

### Closing the v1 window stays one line
`V1_ACCEPTED` is still the only switch. `open_accepted_under(window, v, pinned)` is tested for both values of `window`. The host tests that used v1 now branch on `V1_ACCEPTED` (Rust) or `extVersionAccepted(v: 1)` (Swift) instead of asserting it is true. Checked by setting `V1_ACCEPTED = false` and running `keylet-ext`, `keylet-ext-host` and `keylet-ffi` (all pass), then setting it back. The Swift tests were not run with the flag off (that needs a second core build), but they read the policy from the core the same way.

### Tests and counts
- `keylet-ext` 25 (1 new: both window states). `keylet-ext-host` 73 (4 new, 1 rewritten, 2 adjusted to hold with the window closed): pin only after the first valid v2 frame and kept across a fresh bridge; v1 refused from a pinned pairing inside the window while another, unpinned pairing still gets v1; v1 from an unpinned pairing follows the window; a failed v2 handshake never pins (no frame, tampered first frame, v1 downgrade, unpaired key); old files load unpinned, unpinned bytes unchanged, unpair removes the pin. `keylet-ffi`: `ext_open_accepted` checks.
- Core workspace (debug): 1 053 passed, 0 failed, 8 ignored; clippy `-D warnings` clean.
- Desktop: `src-tauri` `cargo test` 141 pass, clippy clean; `typecheck` clean; unit tests 49 pass (2 new in `extension.test.ts`).
- Mac: `swift test --no-parallel`: 273 (KeyletKitTests, 5 new, 1 rewritten) and 254 pass. `xcodegen` and the Mac debug `build-for-testing`: succeeded.

### Questions only the owner can answer
None blocking. One choice made without asking: the note names no browser ("in this browser") because it sits on that browser's row; the Phase 5 notes floated "in <browser>".

## Phase 5 security review (2026-12-13)
Independent review of Phase 5 (merge `e989af3`: session v2, X25519 + ML-KEM-768) and Phase 5b (merge `06122f5`: per-pairing v2 pin, update note), against §4.2, ADR 0006 §2–§3 and CRYPTO §10. Code read: `keylet-ext`, `keylet-ext-host` (`core.rs`, `store.rs`), `keylet-ffi` (`ext_open_v2`, `ext_version_accepted`, `ext_open_accepted`), the Mac bridge (`ExtensionBridgeCore.swift`, `ExtensionStore.swift`), the extension's `src/crypto.ts`, and the desktop's Settings note.

**Verdict: approved for release, with fix S1.** The handshake is the hybrid §4.2 describes, and no path was found where a v2 extension and the app settle on v1. Questions S8 and S9 below are for the owner; neither blocks.

### What was checked, point by point
- **Combiner and labels (§4.2).** Exactly as written in Rust, JS and the Swift test initiator: `ikm = X25519(a_e,E_e) ‖ X25519(a_s,E_e) ‖ X25519(a_e,E_s) ‖ ss_mlkem`, `th = SHA-256("keylet/v2/ext/session" ‖ E_s ‖ A_s ‖ E_e ‖ A_e ‖ n ‖ kem_pk ‖ kem_ct)`, `okm = HKDF-SHA256(salt = th, ikm, "keylet/v2/ext/keys", 64)`, AAD `"keylet/v2/ext/m" ‖ dir`. Every field has a fixed length, so the concatenations are unambiguous. **Real hybrid:** all four secrets go into one HKDF input. Someone who breaks X25519 (all three exchanges) still lacks `ss_mlkem`. Someone who breaks ML-KEM still lacks `X25519(a_e,E_e)`. The ML-KEM ciphertext and key are in `th`, as X-Wing does. `th` binds both static identities, both ephemeral shares, `n`, `kem_pk` and `kem_ct`. The version is bound through the label: every v1 label has a different v2 twin, so keys, `conf` and frames of one version never verify as the other (tested both ways).
- **Downgrade.** There is no negotiation. The extension sends only v2 and refuses an `open2` without a 1088-byte `kem_ct`. A man in the middle who strips `kem_pk` and relabels the `open` as v1 gets a v1 `conf`, which fails under the extension's v2 keys. Adding a `kem_ct` of its own (it then knows `ss_mlkem`) doesn't help: it still lacks `a_s`. Swapping `kem_pk` for its own key gives the two sides different `th`, so `conf` fails. The app's checks (v1 with `kem_pk`, v2 without, wrong length, `v` not 1 or 2, a JSON boolean or float `v`) all close without an answer, on both hosts.
- **Replay and reflection.** The app draws a fresh `a_e` and a fresh `m` for every `open`, so a replayed `open` gets new keys and an old first frame does not open. Each direction has its own key and its own AAD byte. The app's `conf` is a2e counter 0, the extension's first frame e2a counter 0, so neither can be reflected. The receiver keeps its own counters, and any failure poisons the session (Rust and JS).
- **Key confirmation order.** The app sends `conf` (it holds `a_s`). The extension checks it before sending anything sealed. The app answers nothing and pins nothing until the extension's first frame opens (it holds `e_s`).
- **The pin.** It is set only in the sealed-frame path, at the first frame that opens under v2 keys (Rust `sealed_frame`, Swift `sealedFrame`), never at `open` or `open2` and never for v1. An unauthenticated peer can't set it: it would need `X25519(a_e,E_s)`, which needs `e_s`. Nothing unauthenticated clears it either; only unpairing (Settings, or a wipe) removes it with the record. Two v2 sessions of one pairing both pinning is harmless, because `pin_v2` is idempotent. Old files load unpinned. The atomic write (0600 temp, fsync, rename) is unchanged. **One race was found and fixed (S1).**
- **ML-KEM handling.** The app never decapsulates, so it offers no decapsulation oracle. It checks `kem_pk` (exact length, then the FIPS 203 §7.2 modulus check) before any X25519 work. A failure closes with no answer, and the timing difference only reveals public input. The extension decapsulates once per fresh key. Implicit rejection gives a pseudo-random `ss_mlkem`, so a bad `kem_ct` shows up only as a `conf` failure. The secret key is wiped after that one attempt, so no oracle is possible even in principle. Error text stays inside the extension (`SessionError`, mapped to "session").
- **Wiping.** Rust: `m`, `ss_mlkem`, `ikm`, `okm` and the split keys are `Zeroizing`, and `Session`/`Half` wipe on drop. JS: the keygen seed, ML-KEM secret key, `ss_mlkem`, the three X25519 outputs, `ikm`, `okm` and the raw AES keys are filled with zeros. AES and HKDF keys live as non-extractable WebCrypto keys. Swift (production): the Mac app does v2 only through the FFI and holds no ML-KEM secret. CryptoKit's `MLKEM768` appears only in the vector test. Residuals are in S4.
- **Vectors (P5-1, P5-4).** `mlkem768-acvp.json` was compared field by field with NIST's files, fetched on 2026-12-13 from `usnistgov/ACVP-Server` `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` (SHA-256 `1708c2d5…6d713`) and `ML-KEM-encapDecap-FIPS203/internalProjection.json` (`42d4cf08…5f055`). keyGen tcIds 1–5 of 25, encapsulation 5 of 25, decapsulation 10 of 10 (the `valid` flags equal NIST's `testPassed`) and encapsulation-key check 10 of 10: **every field is identical**. `ext-channel-v2.json` is written by `keylet-ext` and is read, not regenerated, by the extension (`vectors.test.mjs`: noble encapsulates with the vector's `m` and decapsulates) and by the Mac test (CryptoKit decapsulates and recomputes `th`, the keys, `conf` and the frames). Rust regenerates it only from an `#[ignore]` test, and a normal test checks the checked-in file.
- **Supply chain.** `@noble/post-quantum` is `0.7.1` exactly in `package.json`. The lockfile integrity for it and its three dependencies (`@noble/ciphers`, `curves`, `hashes` 2.4.0) equals the npm registry's `dist.integrity`. `ml-kem = "=0.3.4"` has the same checksum in both lockfiles, and `keylet-ext` enables only `zeroize` (`hazmat` reaches the workspace through `hpke`/`x-wing`, as before).
- **Update note and `V1_ACCEPTED`.** The note is a fixed string on both apps, keyed by an existing pairing's `E_s`. A peer can only switch it on for a key that is already paired (out of scope: same-user access to the socket) and can't choose its text. The browser name next to it comes from pairing, as before. The set is bounded by the number of pairings. Flipping `V1_ACCEPTED` makes `open_accepted` false for every v1 on both hosts (one function, through the FFI on the Mac). `Responder::open` and FFI `ext_open` stay callable until they are deleted, but both hosts call them only after the policy check.

### Findings and fixes
- **S1 (fixed): a removed pairing could come back (desktop).** `ExtStore`'s read-modify-write of `ext-paired.json` had no lock. `pin_v2` runs on a connection task, `remove` on a Settings command and `add` after the pairing dialog, all on different threads. If a pin's stale read straddled a removal, the pin wrote the removed browser back. The same overlap with `add` could also drop a just-approved pairing. Phase 5b made this reachable on every pairing's first v2 session. Fix: one process-wide lock around each list read-modify-write (`store.rs`). Regression test `concurrent_pin_and_remove_never_resurrect_a_pairing` (300 rounds of pin vs remove on two threads) failed without the lock and passes with it. The Mac is not affected: `ExtensionBridgeCore` is an actor, so its store calls are already serialised.
- **S2 (residual, accepted): a remote wipe can race a pin.** Both wipes delete `ext-paired.json` outside that lock while the bridge is still up. A pin (or, as before Phase 5, a pairing approval) landing in between can write the list back. Nothing can use it: the same wipe deletes `ext-key.bin`, so the app gets a new `A_s` and every revived record fails at `conf`, and the wipe then locks and closes every session. A later cleanup could stop the bridge before erasing.
- **S3 (pre-existing, ADR 0006; not fixed here): Remove can miss a session that is mid-`open`.** The desktop's `open` looks up the pairing, computes, then installs the session. `remove_paired` in between deletes the record and closes sessions by `ext_pub`, which the new connection doesn't have yet. That session then lives until the next lock or disconnect. Reconnecting fails. The fix is small (check the pairing again under the state lock before installing the session) but outside Phase 5, and it is left for the next bridge round. The Mac actor doesn't have the gap.
- **S4 (residual, accepted): ML-KEM intermediates not wiped.** `ml-kem 0.3.4`'s `encapsulate_deterministic` leaves `K`, `r` and the sampled noise polynomials in stack memory, and the `SharedKey` is copied once before it reaches `Zeroizing`. noble's internal buffers and WebCrypto's imported HKDF/AES keys can't be wiped from JS. This is memory remanence only, the same class as Phase 4's S6, on a channel that never leaves the machine.
- **S5 (note): `encapsulate_deterministic` in production.** It is `doc(hidden)` without `ml-kem`'s `hazmat` feature, and the app calls it with a fresh 32-byte `getrandom` `m` per handshake (correct use). The exact pin keeps it from changing under us. On a version bump, either keep it (the vectors need it) or switch the live path to `encapsulate_with_rng`.
- **S6 (note): the update note on a pinned pairing.** A v1 `open` from a pinned pairing means a rolled-back extension or someone holding its static key (out of scope), yet the row says "Update the Keylet extension". That is acceptable: the advice is harmless and the threat is out of scope.
- **S7 (note): atomic write.** The temp file is synced, but the directory is not fsynced after `rename` on either host (pre-existing). A crash right after a pin can lose the pin, and the next v2 session sets it again. Accepted.

### Questions only the owner can answer
- **S8. Release order.** An app from before Phase 5 closes any `open` v2, and the new extension never sends v1. If the store updates the extension before the app updates, the extension shows only "disconnected" until the app updates. *Recommended:* (a) a release rule: ship the Phase 5 apps first and publish the extension only once the app update has gone out (the Mac and desktop updaters). Options: (b) the extension shows "Update the Keylet app" when the app closes on `open` with no answer twice in a row (it can't tell this from other closes, so the wording must be soft); (c) accept the gap.
- **S9. S3 now or later.** *Recommended:* (a) fix it in the next bridge round with a test hook for the interleaving. Options: (b) fix it now as a Phase 5 follow-up; (c) accept, since the removed extension's next connection fails anyway.

### Tests and counts
- `keylet-ext-host`: 74 (1 new: S1). Core workspace (debug): 1 054 passed, 0 failed, 8 ignored. `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- Desktop `src-tauri` (sidecar staged, debug): `cargo test` 141 pass, clippy `-D warnings` clean. Nothing else changed, so the extension, the desktop front end and the Mac were not rebuilt for this review.

**Owner answers on the Phase 5 security review, 2026-12-13:** S8: release the Mac and Windows apps first and publish the extension after. S9: fix S3 now, as a Phase 5 follow-up with a regression test.

**frodo-kem 0.2.0, 2026-12-19.** Upstream answered RustCrypto/KEMs#471. Items 1 and 3 (unwiped `fin_k`, no `Drop` on the secret types) are fixed in `frodo-kem 0.2.0`, which also drops the `Debug` that printed secrets and the panic on a wrong salt length. Item 4 is gone: 0.2.0 `decapsulate` no longer returns `mu'`. Item 2 (wiping SHAKE state) is in an open contributor PR (#494: `zeroize` optional and forwarded to `shake`), which we did not duplicate. `keylet-crypto` now pins `frodo-kem =0.2.0`. API changes: the runtime API moved to `frodo_kem::dynamic`, and key generation returns `(secret, public)`, the reverse of 0.1.0. Checked: the 100 reference KATs (`tests/frodo_kat.rs`) and the Recovery Kit vector still pass, so keys from existing Recovery Keys are unchanged. The core tests (1,054) and the desktop Rust tests (141) pass, and clippy is clean. Our wrapper still wipes the secret key and the shared secret itself.

**S3 fixed, 2026-12-19.** `open` now re-checks the pairing under the state lock before it installs the session. `remove_paired` writes the list before it takes that lock, so a removal is either seen by `open` (it answers `unpaired` and closes) or finds the installed connection and closes it. The regression test `removing_a_browser_mid_open_never_installs_the_session` runs `remove_paired` inside `open` through a test-only hook. It fails without the fix.

## Build note 1.6d (device names after "Reset vault keys", 2026-12-30)

**Problem.** A device paired onto a chain has its name only in that chain's `device_add` (build note 3e-1, deviation 2). After a reset it is an *invitee* of the new chain, and a genesis lists ids and keys, not names. `chain_devices` read names from the old registry and the current chain only, so the device stayed active without a name.

**Decision: look the name up on the earlier chains.** Nothing is written, sent or re-sealed, and no format changes. This device already stores every chain it opened with its records, and holds each chain's VKq after a password unlock and after a quick unlock. One lookup serves both the Devices list and the "Unknown device in this upgrade" question. In order:
1. The old registry's name, if there is one (as before).
2. The name in the current chain's own counting `device_add` (as before).
3. Otherwise the `device_add`s on the other opened chains that are *eligible* (below). The AAD binds the vault and the device id, so a name can't be moved to another device. If the readable names differ, **no name** is shown: an HLC can be backdated, so no order between them can be trusted.

**Which adds are eligible.** A *member* is, on the current chain, its author, an invitee or an active device, and not cut there; before the first crossing, an active device in this device's old view. A device removed on any opened chain is never a member. An add on chain X counts for a name only if:
- X was not refused by the owner (F6), and the add counts on X (strict rule, so within its author's cutoff); and
- X did not itself invite the device: an add of a device X invites is never needed there, so it names nobody; and
- its sponsor is a member that is *proven on X*.

**Proven on X.** Member M claimed exactly one signing key on X, and:
- if M claimed any key on the current chain, it claimed exactly one there, and it is the same key (a device's ML-DSA key is the same on every chain);
- otherwise M's Ed25519 key (DPK) on X equals its reference DPK: the current chain's invitee row or, before the first crossing, the old view's key for M. M's DPK on X is its invitee row if X invites it. Otherwise it is the DPK in the `device_add` records of M held on X, *counting or not*: there must be at least one, and all must be the same.

If either side is missing, M is not proven. X's author never vouches for another device's key.

**Why these tests (security review, three rounds, and the independent check after the build).**
- *One key.* A removed admin can backdate an add of a member's id under its own key and write records "by" that member.
- *X's author doesn't vouch.* An earlier version trusted X's author for a member that hadn't enrolled on the current chain yet. But a genesis is signed only with keys it carries itself, so an ex-member with the password can write one "authored by" that member. The check reproduced a false name this way.
- *Adds that don't count are compared too.* Record signatures are checked against the keys in every held add, so an add that doesn't count can still bring a key that signs as M.
- *A removed sponsor's adds name nobody.* The usual order is "remove a device, then reset the keys", so an earlier version accepted adds within the cutoff of the removal on X. That cutoff can't be trusted: a sponsor can, before it is removed, write its own removal with a huge cutoff on another chain and name X as the origin. An honest device then copies that cutoff onto X under its own name (CU8). It would be safe only if CU8 always wrote cutoff 0 back to the origin chain. That changes a sync rule, so it is a question for the owner (roadmap, "Waiting for the owner").

**Why not simply "it counts on X".** A removed device keeps the earlier chain's VKq and may hold its admin key (O6). If an earlier chain has no cutoff for it, it could still write a backdated add there that gives a live device a false name.

**What it doesn't change.** Names are display only: status, keys, membership, removal and the admin-key warning (O8) use the same data as before. `ChainDevice.added_by` still means "added on the current chain". The question's `added_by` comes from the same eligible adds; without one it is the chain's author, as before.

**Residuals.**
- **If the device that added it has been removed, before or after the reset, the name is not shown.** The device stays listed and active, without a name.
- A device that is a member can give a device it adds a false name, or add a second name so that none is shown. That is a label, not a right; the id shown and removed is unaffected.
- If the current chain's own author listed a false DPK for M among its invitees, it can later write names "by M". It is the device whose list the owner accepted.
- **A device paired onto a chain doesn't follow a later reset at all** (roadmap 1.6e, a fault older than this change). A reset sends its genesis and invites on the old mailbox only, and a device paired onto a chain neither reads nor writes that mailbox. So such a device stays on the earlier chain and goes on showing the names it had there; the lookup is proven only on devices that do move.
- **A device paired after the reset** never held the earlier chains, so it can't read these names. The same is true for a device paired after a plain upgrade: it sees no names for the devices that were there before.

The removed-sponsor case and the device paired later need names that travel with the vault, a format change, so they are a separate roadmap item (1.6j).

## Build note 1.6f (who really wrote a new chain, 2026-12-31): proposed, NOT built

**Status.** The gap is confirmed by reading the code; no test reproduces it yet. The design below went to a security review, which found that it must change first and that the owner has to decide. The findings are at the end. No code follows this note yet.

**Problem.** A genesis is signed by its author, but the check uses the author's row in the genesis's *own* invitee table (`QGenesis::verify`). An enrolment's Ed25519 half is checked against the same table (V3). Nothing compares those rows with the Ed25519 key (DPK) already known for the device. So anyone who knows the master password and can still write to the mailbox, a removed device for example, can write a chain "by" a member, with a key of its own in that member's row, and then enrol there as that member. The list check passes, F6 asks nothing (every id is known), and the author isn't removed, so the newest such chain wins. The threat analysis above assumes the opposite ("each device still enrols under its own Ed25519 key").

**Rule K1: an invitee table must agree with the keys already known.** The design assumed that a device's DPK never changes for a given device id, so that an honest chain never disagrees. **That is false in one case** (finding 1). Chain `c` is an **impostor** for this device if *any* row of its invitee table, the author's or another's, carries a DPK other than the one known for that id. The known DPK of `d`, first answer wins:
1. the old view's key for `d` (V2: frozen at the first crossing, live before it);
2. `d`'s key on the current chain, if that isn't `c` and doesn't itself disagree with 1;
3. `d`'s key on a chain whose question the owner answered with "Continue" (F6), if that isn't `c` and doesn't disagree with 1 or 2.

On a chain, `d`'s key is its invitee row, else the DPK in its *counting* `device_add`s if they all agree. A device with no known key proves nothing either way; F6 already asks about it. Two sources in 3 that disagree with each other give no answer.

**What an impostor chain is worth:** the same as one the owner refused (F6), but without a question. It is at level 0, so it is never joined, and a device already sitting on one moves or re-cuts at its next password entry. Its list vouches only for devices known elsewhere. Nothing is relayed into it and this device doesn't enrol there. No names come from it. It isn't a trusted source for F6. If it is the current chain, a re-cut treats its list like a removed author's (O2). Its removals still count (CU8: removals count whoever writes them); this is an existing power of a password holder and doesn't change.

**V1 is tightened.** `invite_keys` never takes keys from an impostor chain, and never a record whose DPK differs from the known one. Otherwise a re-cut could seal the new vault keys to a key the thief chose.

**Derived, not stored.** The answer is worked out from the opened chains and the old view each time. No format, record or wire change, and an existing install gets the check with the update.

**Why every row.** With only the author's row checked, a member's own valid chain could still carry another member's id with a false key, and its writer could enrol as that member.

**Residuals.**
- *The post-quantum encryption key (DKPK) in a row isn't compared.* It is fresh at enrolment, so it honestly changes. With the right DPK, a false DKPK only makes that device unable to open its invite, or lets the genesis's writer (who already holds the vault keys it wrote) read it.
- *A device nobody here knows* is still only covered by the F6 question.
- *Different knowledge.* Two devices that know different keys for the same id, or where only one knows a key, can judge a chain differently and stay on different chains. Another reset doesn't end it: each side repeats the key it knows. It takes a dishonest chain to get there.
- *A forged old registry* (R1 legacy, before the first crossing) can put a false key into the old view. K1 is as good as that view.
- *A device paired onto a chain* has no old view. It relies on the chain it was paired onto.
- *`device_add` by an admin on the current chain* isn't covered by K1. An admin can add devices anyway; V1 above keeps such a key out of the next chain when the real one is known.
- *A quantum forger of Ed25519* passes K1: the ML-DSA key in a genesis is supplied by its writer.
- *An unopened genesis* still marks its author as "on another chain" in the Devices list. Display only.

**Security review, 2026-12-31: change before building.** Findings 1 and 2 were checked again in the code; the others are the reviewer's reading. None is reproduced by a test.
1. **It would lock out an honest device.** If a device's stored keys are gone, the app makes new ones under the same device id (`VaultService.keys(for:)`, `VaultRepository.keysFor`), and the vault then opens read-only (ADR 0003 §10). But "Reset vault keys" on an upgraded vault doesn't check that (`upgrade_block` with `recut`), so such a device can write a genesis with its new key in its own row. Under K1 every device that knows the old key would refuse that chain. Keys can't tell this device from a thief. The reviewer's fix: a device whose own DPK differs from the known one may not reset or enrol; it must be paired again under a new id. Chains already made this way would be refused after the update.
2. **Wipes and purges.** `relays` copies them from every other opened chain, and `wipe_order` and `wiped_on_q` read every opened chain. So a device enrolled under a false key on an impostor chain can have another device wiped, whether or not that chain is joined. This is true today as well. Impostor and refused chains must not be a source there.
3. **Source 3 can be poisoned.** F6 asks about ids, not keys, and its answer is final. A chain accepted with a false key for a real device would then condemn honest chains. An accepted chain may raise a question, but never condemn.
4. **Ambiguity fails open.** Adds that disagree silence K1, while F6 still counts the device as known. K1, F6 and V1 need one shared known-key function, where ambiguous means unknown.
5. **DKPK.** The last step of `invite_keys` copies a whole table row, so an insider's false DKPK can reach an honest re-cut, and that insider, once removed, could open that invite if it knows the password. This is worse than the residual above says.
6. The device's own DPK should be the first source, once finding 1 is settled.
7. `enrolled_anywhere` also reads impostor chains; it feeds the 90-day expiry (V9) and retiring the old mailbox.

**For the owner** (roadmap, "Waiting for the owner"): what a device that lost its keys may do, and whether removals written on an impostor chain keep counting.

## Build note 1.6g (names in item history and the remote-lock notice, 2026-12-31)

**Problem.** Two places show another device's name without going through the lookup of build note 1.6d: item history (`item_history`, which device wrote the old value) and the notice after "Lock all devices" (`obey_remote_lock`, "Locked from …"). Both read the old registry only. A device paired onto a chain was never in it, so both show no name, though the Devices list has one.

**Decision: one lookup for all of them.** A read-only `UnlockedVault::device_names()` returns id → name. If the vault has a post-quantum part it is the names of `q_device_names` (1.6d, rules unchanged); otherwise the old registry's, as before. An empty name counts as no name. Both places use it. Nothing is written, sent or re-sealed, and no format changes.

**What it doesn't change.** Which entries history has, their order, and their device id come from the signed content as before. The remote lock is obeyed on the same proof as before, whether or not a name is found: the name is looked up after the order was accepted, and a missing name never stops the lock. Neither does a fault in the lookup: a panic there is caught and gives no name.

**Residuals.**
- Those of 1.6d apply here too: a device whose name is only on an earlier chain, in an add by a since removed sponsor, has no name, and neither do devices from before this one was paired (1.6j), and a member can give a device it adds a false name. In history and in the notice that label has no id next to it, so a false name says a little more here than in the Devices list. It is still only a label from a member of the vault, and the old registry had the same limit.
- After a reset, a lock order from a device paired onto the earlier chain isn't obeyed at all until that device follows the reset (roadmap 1.6e): only the chain a device is on can lock it. So the notice after a reset is tested with a device paired after it, and the lookup on earlier chains through item history.
- The name kept in the lock notice is the one known at that moment. A chain-paired device's name can now stand on the locked screen and stay in memory while locked, as the names from the old registry already do.

**Security review (independent, before the code):** OK with changes, all in the text above (caught panic, empty names, exact residuals). It also found that the "Other devices may not show this yet" notice on Windows and Linux takes its *device list*, not only the names, from the old registry. That is a different fault and has its own roadmap item (1.6k).

## Build note 1.6i (a false "arrived" can't keep a removal away for long, 2027-01-01)

**Problem.** On a q-chain a record goes to each member once. `sent` is set as soon as the server has stored the segment (`QSync::uploaded`), and a segment is deleted when its readers have acked it. That ack is only `rid ‖ upto`, and any holder of the mailbox key can work out any reader's `rid`. Removals travel under the genesis key (QK4), which a removed device keeps. So a removed device X can ack in member R's name before R fetches, and R never hears of X's removal or of the key change that followed. The version vector (VV) in a member's segments is signed, but a member with nothing to send posts no segment, so nobody learns that something is missing.

The design review found a second way, confirmed in the code: *a taken slot*. A record that couldn't be verified yet was kept as the one record of its slot `(author, seq)`, and any later record for that slot was dropped. X could post a junk copy of its own removal first, and the genuine one was then refused for good, however often it was sent.

**Decision.** For removals and key changes, a server ack no longer ends the sending. It ends when R's own signed state shows the record, or when R is removed. Only a verified record takes a slot.

1. **Slots.** A record that arrives goes to `waiting` with the key it arrived under, at most 4 different copies per slot, oldest out first. A copy that verifies takes the slot and the others are dropped. Only verified records are passed on to others. Each waiting copy is saved with its own key, so a reload can't give it another copy's key (QK4). For a device in the chain's genesis table, only the keys in that table (its enrolment, or the genesis key) verify its records and segments. A `device_add` that names such a device verifies nothing, as it already counted for nothing in the registry. Otherwise X could name a second key for the device that later removes it and fill that device's slots at R with records of its own. X can do this even after its removal: it keeps the admin key, and adds count past their author's cutoff. Records held from before this rule are checked again at each load.
2. **Must-arrive records:** `q_enrol`, `device_add`, `device_remove`, `device_lost`, `q_taint`, `device_wipe`, `q_vk_rotate`, `q_vk_grant`. The first two are in it because a removal can only be checked once its author is known. Everything else is still sent once.
3. **Proof.** Per member, `shown` holds the merged VVs of its segments and the fingerprint of the key that signed them. A VV counts only from a segment that verifies under the member's *one* key: the key the registry counts for it, and, for a device added after the upgrade, only while nothing on the chain names a second key for that id. Otherwise an admin device could add a key of its own under R's id and answer for R. For a device in the genesis table, such an add counts for nothing (rule 1). The test is applied again each time the proof is used. `acks`, which accept any claimed key, no longer hold back even the first sending of a must-arrive record.
4. **Sending again.** A must-arrive record that was sent to a member (not removed, with a key on the chain) and isn't covered by its proof is *open*. When the member's wait is over, everything open for it goes out again under the genesis key. The waits are 1, 2, 4, 8 and 16 days, then 30 days each, until the proof covers it all or the member is removed. Only records that still do something are sent again. `q_enrol`, `device_add`, `device_remove`, `device_lost` and `q_taint` are, whenever their author claimed the key they are signed with, even past that author's cutoff, because they count there too (CU3, M15). Otherwise X could stop its own removal by removing the device that wrote it. Wipes, rotations and grants are only sent again within the cutoff. A new must-arrive record, or proof that a must-arrive record reached the member, starts the waits at 1 day again; that can bring the next date nearer, never put it off. A date further off than the current wait allows (the clock was wrong once) is pulled in.
5. **Answering.** A device that receives a must-arrive record in a segment that verifies under its writer's one key owes that writer an answer. Anything it sends the writer in that round is one, because every segment carries the VV. If there is nothing, it posts an empty signed segment (VV only) at most one per writer in 12 hours. It goes under the key this device now writes with, if the writer holds that key too, and otherwise under the genesis key. A removed device can delete an answer under the genesis key by acking it, but not one under a key made after its removal. An empty segment has no records, so it is never answered. Repeats are answered too, so an answer that X deletes is given again after the next copy. What is owed isn't stored: a lost answer costs one more copy.
6. **Time** is the device's clock at the round (`now_ms` of `receive_q`), not the HLC, which others can push forward and which stands still while nobody writes.

**Format.** No new record, segment or control, and no server change. Builds from before this note take the VV of an empty segment as usual. They don't answer, so they get copies on the schedule above until they send something. The sealed local state is version 4 with one more item per chain (waiting copies, proofs, waits, times of answers). Versions 1 to 3 load, with no proofs: records sent earlier are sent again after a day unless the member shows them first. A build from before this note can't read a version 4 state, so going back to an older app version doesn't work after the update, as with earlier state changes.

**Cost.** To a member that stays away, about 7 copies from each device in 90 days (then segments expire). In a group that is up to date nothing is sent, apart from a few small answers after each removal or key change.

**Residuals.**
- *X can win every race.* If X acks in R's name before R fetches, each time and for as long as it likes, the removal doesn't arrive. Winning once is no longer enough: X has to win at every copy from every member. This narrows "A removed device that hides its own removal" (Waiting for the owner); it doesn't close it, and that question stays open.
- *A removal written by a device that was added after the upgrade can still be blocked for good.* That device isn't in the genesis table. X can name a second key for it, before or after its own removal (with an early HLC, so that the registry even counts it first), sign records with that key in the slots the device will use next, and give them to R first. R then refuses the genuine removal of X, however often it is sent. Nothing on the chain says which key is genuine, so this needs a change to how slots or added devices are named: roadmap 1.6l. The slots of devices in the genesis table are safe from this; the other residuals here still apply to their removals.
- *X can remove R.* A removal by an admin counts even when its author is removed (CU3). If X sends "remove R" to everyone but R, they all stop sending to R, and R hears of neither removal. The others see in Devices that R is gone.
- *Slots taken before the update.* If R held such a false record before it had this rule, and said so in its signed state to a device that already had it, that device counts the slot as shown. R drops the false record when it updates, but that device doesn't send the genuine one again. Others that have no such state from R do.
- *The server can always withhold* (N4). It can also drop the answers, which only costs copies.
- *X can crowd the copies out* of `waiting` while the genuine one can't be verified yet (its author's `device_add` is missing). The genuine one comes back with the next sending.
- *Ordinary content* (items, purges, password changes, Kits) hidden by a false ack, or pushed out of `waiting`, is still not sent again.
- *A hole in the VV.* The VV counts records without a gap. If R lacks an earlier record of the same author, its proof stays below the removal even when R has it. The same goes for a device added after the upgrade with two keys named on the chain, which never has a proof. That costs copies on the schedule, never a missed removal.
- *An add under R's id by someone else* (only if R was added after the upgrade). A device that has seen only a false `device_add` for R, and not the genuine one, takes that key for R's one key until the genuine one arrives. A chain whose author lists a false key for R is 1.6f.
- *R rolled back to an old backup* has shown records it no longer holds. They aren't sent again by this rule.
- *A member that isn't removed yet* and means harm can keep setting the wait back to a day, or claim to have what it lacks.
- *An upload that stops halfway:* if an earlier part fails and the last one succeeds, the wait still moves on one step.
- *A key X adds under R's id* (before or after X's removal, and only if R was added after the upgrade) means R has no proof any more, so R gets copies every 30 days for good, and if X did the same to a writer, that writer gets no answers. That costs traffic, never a missed removal.
- *Removed members can add to the copies.* X's own removals and adds count past its cutoff, so they are sent again too, and each new one starts the waits at a day again. A member that is away can be sent X's records once a day at most. X could always write such records; they now cost more.
- *Junk costs memory and time.* A slot keeps at most 4 waiting copies, but the number of slots has no limit (as before this note), and junk that comes back after it was dropped is checked again.
- *A wipe order to the removed device itself* is still sent once (`plan_wipes`).
- *The old chain* sends again whatever R's signed VV lacks, but only once the segment is gone from the server. A segment for several readers stays until the last has fetched it, so there a false ack for one of them delays the next sending by up to 90 days.

**Security review (2026-12-31, before the code): go with changes, no owner decision needed.** Its changes are in the rules above: the taken slot (1), one key per member (3), the first sending no longer held back by `acks` (3), a due date that can't be pushed away (4), the limit on answers (5) and the wording of the residuals.

**Security check of the finished code (2027-01-01).** It found one hole, now closed: copies stopped for records past their author's cutoff, so X could remove the device that had removed it, with cutoff 0, and one false ack hid X's removal again (rule 4, test `removing_the_remover_does_not_stop_the_copies`). It also corrected rules 4 and 5 here and added the residuals about a second key, removed members' records and junk. A second independent check found another: X could take the slots of the device that removes it with a second key named for that device. That is closed for every device in the genesis table (rule 1, test `a_second_key_for_the_remover_never_takes_its_slots`) and open for devices added after the upgrade (1.6l). It also found that X can end the copies by removing R, and that the decision above claimed too much; both are corrected here. A re-check of that fix found no way around it and corrected the wording of these residuals.

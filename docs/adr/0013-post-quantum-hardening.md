# ADR 0013 — Post-quantum hardening

Status: **Accepted with changes, per phase (independent review 2026-12-07, see the last section).** Phase 1: **built 2026-12-07** with fixes B1–B2 (see "Phase 1 build notes" at the end). Phase 2: **built 2026-12-07** with fix B3 (see "Phase 2 build notes" at the end). Phase 3: **spike approved; build not yet**, it needs the spike results and a short re-check of §4.4 as amended (fixes B4–B7, owner questions O1–O3). Phase 4: **approved to build** after its spike, with fix B8. Phase 5: **approved to build**. Design only, no product code. Builds on CRYPTO §3–§10 and §14 Q1 (why X-Wing), ADR 0003 (§5 admin key, §9 pairing, §11 Welcome, §12 rotation, §14 mailbox), ADR 0006/0007 (extension channel), ADR 0008 (device ops, control messages) and ADR 0009 (Agent Bridge).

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

**Key insight: Ed25519 seeds survive Shor.** Shor gives the secret *scalar*, not the 32-byte *seed* it was hashed from (RFC 8032: scalar and nonce prefix are halves of SHA-512(seed)). So a post-quantum key **derived by HKDF from a seed that never left the device** stays safe even after the Ed25519 half is broken. This holds for DSK (never leaves its device) but **not** for ASK, whose seed crossed in every past Welcome (§4.1). Hence different plans for the two.

**Fix A: hybrid device signing keys (Ed25519 + ML-DSA-65).**
- `ξ = HKDF(DSK_seed, salt = vault_id, info = "keylet/v2/dsk-mldsa65", 32)`, then FIPS 204 `ML-DSA.KeyGen_internal(ξ)`. `DPK_pq` is 1952 bytes. The 96-byte device-key blob doesn't change, so no platform keystore migration.
- **Hybrid signature** (AND, both must verify): `HSig := alg u8 ‖ sig_ed25519[64] ‖ sig_mldsa65[3309]` (3 374 B), both over `M = label_v2 ‖ alg ‖ SHA-256(content)`, with `label_v2` (e.g. `"keylet/v2/op-sig"`) also passed as ML-DSA's context string. ML-DSA is the pure (not HashML-DSA), hedged (randomized) variant of FIPS 204. Ed25519 stays `verify_strict`. v2 labels differ from v1, so stripping the ML-DSA half never yields a valid v1 signature (no downgrade).
- **Registration (review fix B4):** at its first unlock after the upgrade, each existing device authors `device_pq_bind` (op kind 0x19). Until every device is v3 this is a **v1 op** (old decoders must still verify its Ed25519 signature, or they would drop it and stall that author's sequence). Body `{0: device_id, 1: DPK_pq, 2: pop}`, where `pop` = ML-DSA-65 over `"keylet/v2/pq-bind" ‖ vault_id ‖ device_id ‖ DPK ‖ DPK_pq` (proof of possession). The op's own Ed25519 signature binds it to DSK. New devices carry `DPK_pq` in `device_add` (new body key 7) and in the Hello (key 7). **Two different binds for one device** void each other, and that device must be paired again. A forger can deny service that way but never wins a key.
- **Where `HSig` replaces Ed25519:** every op (`SignedOp`), the export/snapshot signature, the pairing Hello, the §9.2 membership proof, the ADR 0008 control messages (LockAll, `wiped`) and **the mailbox segment signature** (`"keylet/v1/mb-seg-sig"`, ADR 0003 §14; review fix B5: segments carry the writer's version vector, which feeds acknowledgements and so compaction, and they are the only "published version" signal today).
- **Equivocation (review):** once HSig is in use, two records for one `(device, seq)` count as equivocation only if their *Op bytes* differ. A quantum forger can re-sign a real op (new Ed25519 bytes), and that must not get an honest device flagged.
- **Cost.** 3 374 B per op instead of 64. A typical op grows about tenfold. A day of edits is a few tens of KB. A 5 000-login import, if written as one op per login, is about 16.5 MB more upload. Compaction folds stable ops into the base, so storage stays bounded, and the base is covered by one export signature. ML-DSA-65 signing and verifying take well under a millisecond on current phones (to be measured in the Phase 3 spike). Q3 asks whether item ops should carry it too (recommended) or only ops that give power.

**Fix B: a fresh hybrid admin key (Ed25519 + SLH-DSA).**
- **Why fresh:** the old ASK seed went through every past Welcome, so a key derived from it inherits that exposure.
- **Why SLH-DSA:** admin ops are rare (a few a year), the admin key is the vault's root of trust for decades, and SLH-DSA rests only on hash functions, so the lattice news doesn't touch it. SLH-DSA-SHA2-128s: public key 32 B, signature 7 856 B. Signing is slow (expected hundreds of ms on a phone); verifying is fast. If the spike measures over 2 s on the slowest supported phone, use 128f (17 088 B, fast signing). Q4 offers ML-DSA-65 or both.
- **`ASK2`** = `rand(32)`. Ed25519 and SLH-DSA keys come from it by HKDF with separate labels: `HKDF(ASK2, salt = vault_id, info = "keylet/v2/admin-ed25519", 32)` and `HKDF(ASK2, salt = vault_id, info = "keylet/v2/admin-slh128s", 48)` split into `SK.seed ‖ SK.prf ‖ PK.seed` for FIPS 205 `slh_keygen_internal`. `APK2 = ed_pk ‖ slh_pk` (64 B).
- **`admin_rotate` op (kind 0x1A) is a password change to the same password (review fix B6).** It is authored at a master-password unlock and reuses ADR 0003 §13 entirely: per recipient a fresh `salt_pw'`, `LUK_B'`, `admin_wrap_B'(ASK)` **and** `admin_wrap2_B'(ASK2)`, all in one `Sealed(0x11, to DKPK_B)` delivery; the same applied marker `(hlc, author, seq)`; the same "counts" rule (admin signature under the old APK, author trusted, seq ≤ `cut_all(author)`). It also carries `APK2` and a hybrid signature by ASK2 over the op. It does **not** carry `admin_rk_wrap`: each device seals ASK2 to RPK itself once it has opened its wrap, so no extra RPK-sealed copy of ASK2 sits on the server.
  - *Why one family:* a later password change that wraps only the old ASK would otherwise replace B's header under a new password, leaving B's ASK2 wrap under a password nobody types again.
  - From the first `admin_rotate` that counts, **every password change must carry both wraps**; a device that has accepted APK2 refuses to apply a change without the ASK2 wrap (it moves its marker and keeps its password, as for a bad payload today).
  - **Gate:** `admin_rotate` is authored only when every active device has published v3 (§4.7 rule 3). A v2 device would treat it as `Other`, keep the old ASK and could later clobber the others' ASK2 wraps.
  - **Concurrent rotates:** the one with the highest `(hlc, author, seq)` among those that count is *the* APK2, as for password changes; every device ends up with that winner's wrap. A later rotation (APK3…) must be signed by the current APK2, so the admin keys form a chain from the genesis APK that a joiner checks from the export.
- **A device starts trusting `APK2` only after it has opened its own wrap of ASK2 at a password unlock and the key matches.** A quantum forger *who doesn't know the master password* can sign a fake rotate but can't produce a wrap that opens under the device's password-derived key, so such a rotate never takes effect. (Someone who knows the password and holds the old ASK could, which is why the "counts" rule above is the key-op rule: a removed device's rotate is void.) A wrap that opens but doesn't match APK2 is shown as an alert, and that device never publishes "accepted". Devices pin `APK2` in their header (like the genesis anchor), and joiners get it inside the sealed Welcome. Note that the pin gates only what this device *authors*: whether an admin op *counts* is computed from the log (the winning APK2), the same on every replica.
- **Bonus, corrected by the review:** devices removed **before** the rotation never receive ASK2, so once the switch is on they lose ADR 0003 §5's removal power. A device removed **after** the rotation holds ASK2 in its own `admin_wrap2`, so the accepted limit comes back for it until the next `admin_rotate` (see the review's owner question O3).
- **After the switch, the Welcome carries ASK2 only** (key 9 holds ASK2, plus the APK chain in the export); the old ASK is never sent again.

**Fix C: the switch that retires Ed25519-only signatures (`pq_required`, op kind 0x1B).** Signed with `HSig` under APK2 once every active device has (a) published protocol v3, (b) bound `DPK_pq` and (c) accepted APK2, each as a signed record in the log (§4.7 rule 3). Body: `{0: H(APK2), 1: {device_id: s_X}}`. After it:
- an Ed25519-only signature (op or admin) counts only for records with `seq ≤ s_X` of their author;
- everything newer must carry `HSig` and the APK2 admin signature.

It is order-free (a per-author seq, no clock). Review fix B7 makes the cutoffs exact:
- **Which devices.** The map lists **every device the registry knows** (active, removed, lost), not only active ones. A device not in the map has `s_X = 0`. *Why:* otherwise a quantum forger writes Ed25519-only records for a removed device's DPK at seqs some replica hasn't seen yet.
- **Which seq.** `s_X = f_X − 1`, where `f_X` is the first HSig-signed record of X (a v3 device signs HSig from the moment it sees every active device at v3, and never goes back). For a removed device, `s_X` = the lowest version-vector entry for X among active devices. The switch is authored only when every active device has acknowledged every X up to `s_X`, and each active X has an HSig record the author holds. *Why:* a plain "highest seq now" voids an honest device's Ed25519-only edits written before it heard of the switch.
- **Late records.** After the switch, an Ed25519-only record arriving from sync is **dropped without flagging**, whatever its seq: at or below `s_X` it is already held (or compacted, which counts as held: seq ≤ VV), above it it is void. Ed25519-only records are accepted only from this device's own store or inside an HSig-signed export.
- **Two switches.** `pq_required` is valid only if `H(APK2)` names the winning APK2. If several are valid, `s_X` is the **maximum** per device (every listed value was held by everyone when it was authored, so the maximum is safe; the minimum would void records already applied).
- **Effect on arrival.** Applying the switch re-runs validation like a retraction (ADR 0003 §5). Side effects already taken before the switch arrived (a `vk_grant` to a device whose forged add counted) can't be undone; see the review's accepted risk R2.

Joiners after the switch get a base signed with `HSig`.

**Migration and old devices.**
- **Wire.** Op `v = 2` (key 0) with `HSig`. Old devices don't merely fail to decode it: they split off the last 64 bytes as an Ed25519 signature, the check fails, and the record is **dropped and never counted**, which stalls that author's sequence on the old device for good. So v2 ops are written only once every active device's published protocol version is ≥ 3. *(Review: the "ADR 0008 mechanism" is not a published version; ADR 0008 S5 and ADR 0010 §4 say none exists. Phase 2 must add one, §4.7 rule 3.)* Until then devices write v1 ops, and admin ops are signed by **both** the old ASK (for old readers) and ASK2.
- **Old devices** ignore `device_pq_bind`, `admin_rotate` and `pq_required` as `OpKind::Other` (kept and forwarded, as ADR 0010 relies on), so nothing breaks before the switch. The switch can't be turned on while one is active. The Devices list shows "Needs an update for quantum-safe signatures", and the owner either updates or removes it (Q5).
- **Existing signed state** (the log, compacted bases, exports) stays valid under the per-seq grandfather rule.

**Crates.**
- `ml-dsa =0.1.2` (RustCrypto, 2026-10-31; already in `Cargo.lock` through `ssh-key 0.7.0`). **Unaudited** by its own README.
- `slh-dsa =0.2.0` (RustCrypto, released 2026-12-03, four days ago; re-check before pinning). **Unaudited.**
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
Sealed2 := "TS" ‖ 0x01 ‖ kind ‖ suite 0x02 ‖ ct_f[15744] ‖ enc_xwing[1120] ‖ HPKE_psk(to RPK, psk, psk_id)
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

**Phase 4 (Recovery backup).** Spike first.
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

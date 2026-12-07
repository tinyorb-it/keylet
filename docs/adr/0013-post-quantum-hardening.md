# ADR 0013 — Post-quantum hardening

Status: **Proposed — needs owner decisions and an independent security review** (2026-12-07). Design only, no product code. Builds on CRYPTO §3–§10 and §14 Q1 (why X-Wing), ADR 0003 (§5 admin key, §9 pairing, §11 Welcome, §12 rotation, §14 mailbox), ADR 0006/0007 (extension channel), ADR 0008 (device ops, control messages) and ADR 0009 (Agent Bridge).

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
- 6-word code over BLE: up to 2^62. 6-word code over the LAN fallback: the mDNS name leaks the first word, leaving about 2^51.7.
- At an optimistic one discrete log per second per machine, 2^51.7 is about 10^8 machine-years.

That is a cost estimate, not a guarantee for decades: the proof is in the generic group model, discrete-log costs keep falling, and an implementation slip could remove the per-guess cost. Fixing it is cheap and closes the only path by which VK and ASK cross devices without a post-quantum KEM. So it stays priority 1, framed as defence in depth.

**Record now, decrypt later:** yes.

**Fix: seal the Welcome to the joiner's X-Wing key.** The joiner's `DKPK` (1216 bytes) is already in its Hello. The sponsor sends Welcome frame 1 as
```
frame1 = Sealed(kind 0x16, suite 0x01, to DKPK_joiner, plaintext = Welcome CBOR (ADR 0003 §11),
                ctx_aad = "keylet/v2/welcome" ‖ vault_id ‖ joiner device_id ‖ T_final)
```
inside the CPace channel as today, so the two layers stack: a recorder needs to break CPace **and** X-Wing. `T_final` binds it to this one session, so a Welcome can't be replayed into another pairing.

**How the joiner's key is authenticated.** The Hello travels inside the CPace channel, so changing it needs the code (one online guess, then the code burns). Both users then compare the emoji SAS, which covers `T_final` and so both Hellos in full. A passive recorder can't change anything. A real-time attacker, even with a quantum computer, gets one online guess and must answer within the protocol timeout, which no discrete-log budget fits. So `DKPK_joiner` is as authentic as the pairing itself. The Hello's Ed25519 signature adds nothing here and isn't relied on.

**BLE and QR.** BLE is only a transport; nothing changes. `svc_uuid` is derived from the 128-bit QR secret only (checked in `keylet-pair::code`), so it isn't a guessing oracle. The LAN fallback uses the same handshake. QR flag bit 2 = "displayer speaks pairing v2", so the scanner knows before connecting.

**Also sealed:** the joiner's metadata (name, platform, model, now plaintext inside the channel) is sealed to the sponsor's `DKPK`, kind 0x17 with the same `ctx_aad` shape. Low value, nearly free.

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
- **Hybrid signature** (AND, both must verify): `HSig := alg u8 ‖ sig_ed25519[64] ‖ sig_mldsa65[3309]`, both over `M = label_v2 ‖ alg ‖ SHA-256(content)`, with `label_v2` (e.g. `"keylet/v2/op-sig"`) also passed as ML-DSA's context string. v2 labels differ from v1, so stripping the ML-DSA half never yields a valid v1 signature (no downgrade).
- **Registration:** at its first unlock after the upgrade, each existing device authors `device_pq_bind` (op kind 0x19): `{0: device_id, 1: DPK_pq}`, signed with `HSig`, which proves possession of both halves. New devices carry `DPK_pq` in `device_add` (new body key 7) and in the Hello (key 7). **Two different binds for one device** void each other, and that device must be paired again. A forger can deny service that way but never wins a key.
- **Where `HSig` replaces Ed25519:** every op (`SignedOp`), the export/snapshot signature, the pairing Hello, the §9.2 membership proof, and the ADR 0008 control messages (LockAll, `wiped`).
- **Cost.** 3 373 B per op instead of 64. A typical op grows about tenfold. A day of edits is a few tens of KB. A 5 000-login import, if written as one op per login, is about 16.5 MB more upload. Compaction folds stable ops into the base, so storage stays bounded, and the base is covered by one export signature. ML-DSA-65 signing and verifying take well under a millisecond on current phones (to be measured in the Phase 3 spike). Q3 asks whether item ops should carry it too (recommended) or only ops that give power.

**Fix B: a fresh hybrid admin key (Ed25519 + SLH-DSA).**
- **Why fresh:** the old ASK seed went through every past Welcome, so a key derived from it inherits that exposure.
- **Why SLH-DSA:** admin ops are rare (a few a year), the admin key is the vault's root of trust for decades, and SLH-DSA rests only on hash functions, so the lattice news doesn't touch it. SLH-DSA-SHA2-128s: public key 32 B, signature 7 856 B. Signing is slow (expected hundreds of ms on a phone); verifying is fast. If the spike measures over 2 s on the slowest supported phone, use 128f (17 088 B, fast signing). Q4 offers ML-DSA-65 or both.
- **`ASK2`** = `rand(32)`. Ed25519 and SLH-DSA keys come from it by HKDF with separate labels. `APK2 = ed_pk ‖ slh_pk` (64 B).
- **`admin_rotate` op (kind 0x1A),** authored at a master-password unlock. It reuses the ADR 0003 §13 machinery: the author already runs each device's Argon2 for a password change. It carries `APK2`, a signature by the old ASK (Ed25519), a signature by ASK2 (hybrid), and per active device `Sealed(0x11-style, to DKPK_B, admin_wrap_B(ASK2))` plus that device's `admin_rk_wrap` to RPK.
- **A device starts trusting `APK2` only after it has opened its own wrap of ASK2 at a password unlock and the key matches.** A quantum forger can sign a fake rotate but can't produce a wrap that opens under the device's password-derived key, so a forged rotate never takes effect. Devices pin `APK2` in their header (like the genesis anchor), and joiners get it inside the sealed Welcome.
- **Bonus:** removed devices never receive ASK2. Once the switch below is on, this also closes ADR 0003 §5's accepted limit (a removed device that knows the password can keep removing devices).

**Fix C: the switch that retires Ed25519-only signatures (`pq_required`, op kind 0x1B).** Signed with `HSig` under APK2 once every active device has (a) published protocol v3, (b) bound `DPK_pq` and (c) accepted APK2. It lists, per device, `s_X` = its highest seq at that point. After it:
- an Ed25519-only signature (op or admin) counts only for records with `seq ≤ s_X` of their author;
- everything newer must carry `HSig` and the APK2 admin signature.

It is order-free (a per-author seq, no clock). It is safe against forged "old" records because the switch is only authored once every active device has acknowledged everything up to `s_X` (ADR 0003 §6 causal stability), and a record at or below a device's version vector is a duplicate and ignored. Joiners after the switch get a base signed with `HSig`.

**Migration and old devices.**
- **Wire.** Op `v = 2` (key 0) with `HSig`. Old decoders reject it, so v2 ops are written only once every active device's published protocol version (the ADR 0008 mechanism) is ≥ 3. Until then devices write v1 ops, and admin ops are signed by **both** the old ASK (for old readers) and ASK2.
- **Old devices** ignore `device_pq_bind`, `admin_rotate` and `pq_required` as `OpKind::Other` (kept and forwarded, as ADR 0010 relies on), so nothing breaks before the switch. The switch can't be turned on while one is active. The Devices list shows "Needs an update for quantum-safe signatures", and the owner either updates or removes it (Q5).
- **Existing signed state** (the log, compacted bases, exports) stays valid under the per-seq grandfather rule.

**Crates.**
- `ml-dsa =0.1.2` (RustCrypto, 2026-10-31; already in `Cargo.lock` through `ssh-key 0.7.0`). **Unaudited** by its own README.
- `slh-dsa =0.2.0` (RustCrypto, released 2026-12-03, four days ago; re-check before pinning). **Unaudited.**
- Cross-check vectors in tests against `libcrux-ml-dsa =0.0.12` (Cryspen; field arithmetic, NTT and serialisation formally verified with hax; pre-1.0) and the NIST ACVP vectors.
- Ed25519 stays `ed25519-dalek` (audited), so the hybrid is never weaker than today.

### 4.5 Sync transport TLS — corrected: two transports, both classical today
- **Mailbox HTTPS (built).** Windows/Linux use rustls with the ring provider, which has no ML-KEM (`ALL_KX_GROUPS = X25519, SECP256R1, SECP384R1` in rustls 0.23.46). The aws-lc-rs provider has `X25519MLKEM768` (first in the list with the `prefer-post-quantum` feature). Apple's URLSession on OS 26 offers X25519MLKEM768 by default; Android's stack is to be checked. The server end is the operator's proxy: Caddy built with Go 1.24+ already negotiates X25519MLKEM768.
- **iroh (not built yet).** iroh 1.6.0 defaults to `tls-ring` (classical). With `tls-aws-lc-rs` and a `crypto_provider` whose `kx_groups` is only `X25519MLKEM768`, PQ becomes mandatory (iroh ships a `pq-only-key-exchange` example). Keylet sets no n0 relays, so nothing forces a classical group.

**How much it matters.** Payloads are already end-to-end encrypted (OLK envelopes, Sealed boxes), so a broken TLS session reveals metadata only:
- mailbox ids and the bearer tokens `MBT`/`BWT` (useless after the epoch moves on and the server drops the mailbox);
- sizes and timing (TLS doesn't hide those anyway);
- the BRT of a restore;
- the version vectors and membership signatures of an iroh session.

None of that opens a vault. Worth doing because it is configuration, not protocol work. Priority: low but cheap.

**Fix.**
- Desktop: switch to `rustls =0.23.46` with `aws_lc_rs` and prefer `X25519MLKEM768`, keeping classical groups for self-hosted servers whose proxy is older. The earlier reason for ring was aws-lc's build tooling (cmake); re-check, Q7.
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

**Cost.** FPK 15 632 B in synced vault state, once. Each backup gains 15.7 KB against a 50 MB cap. Encapsulation takes a few ms. Restore runs one more decapsulation.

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
3. **No in-band negotiation.** What a writer uses comes from the readers' signed device records (published protocol version and supported suites, the ADR 0008 mechanism), never from a message an attacker could edit. Writers use the newest suite every active reader supports. Readers keep every old suite decrypt-only, forever (backups are long-lived).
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
- **TOTP, HMAC, Argon2id:** symmetric, unaffected.

## 5. Threat table
| # | Asset / path | Attacker needs | HNDL? | Today | After | Phase |
|---|---|---|---|---|---|---|
| 1 | Welcome (VK, ASK, `pw_verify`) | recorded pairing + ~2^52–2^62 quantum DLs (6 words), 2^127 (QR) | Yes | CPace only | CPace **and** X-Wing | 1 |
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

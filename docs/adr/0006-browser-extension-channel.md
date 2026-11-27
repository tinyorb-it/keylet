# ADR 0006 — Browser extension ↔ Mac app channel

**Status:** Accepted (2026-11-28). **Scope:** the Chromium MV3 extension (Chrome, Yab, Edge, Brave, Arc) and the macOS app. It makes CRYPTO §10 concrete. Opus decision.

## 1. Transport
- `extension ⇄ (Chrome native messaging, stdio) ⇄ keylet-nm ⇄ (Unix socket) ⇄ Keylet.app`.
- `keylet-nm` is a small Swift command-line tool embedded at `Keylet.app/Contents/Helpers/keylet-nm`. It is a **dumb relay**: it never sees plaintext (§3 encrypts end to end between the extension and the app).
- **Socket:** `<app Application Support>/kx.sock`, where Application Support is the sandbox container (`~/Library/Containers/app.tuck.Tuck/Data/Library/Application Support`). Mode 0600. The app removes a stale file before binding. A second app instance that finds a live socket does not steal it.
- **The host shares the app's container:** it is signed with the App Sandbox entitlement and the code-signing identifier `app.tuck.Tuck`, so it gets the same container and reaches the socket with no "access data from other apps" prompt. Fallback, only if the spike (PLAN step 1) shows that fails: an unsandboxed host connecting to the container path. The result is recorded here.
- **Spike (2026-11-28):** two separately built command-line tools, each ad-hoc signed with the sandbox entitlement, the same identifier and an embedded `__info_plist` (a sandboxed tool without one dies with SIGTRAP), shared `~/Library/Containers/<id>`. One bound `…/Application Support/kx.sock` and the other connected, with no prompt. The path for `app.tuck.Tuck` is 86 bytes against the 104-byte `sun_path` limit: the app refuses to start the bridge, and logs it, if the path is longer.
- **Host manifest** `app.tuck.nm.json`: `allowed_origins` = the extension's fixed ID only (the manifest carries a public `key`, so the unpacked ID is stable). It is installed into each Chromium browser's `NativeMessagingHosts` folder that exists (Yab: `~/Library/Application Support/Yab/Chromium/NativeMessagingHosts`, Chrome, Edge, Brave, Arc) by `apple/scripts/install-native-host.sh`.
- **Framing:**
  - Browser ⇄ host: Chrome's format, a u32 native-endian length then UTF-8 JSON.
  - Host ⇄ app: a u32 **big-endian** length then the same JSON bytes.
  - Limits: 64 KiB per message toward the app, 1 MiB toward the browser. Anything larger closes the connection.
- **Host-only messages** (plaintext, handled by `keylet-nm` itself):
  - `{"t":"ping"}` → `{"t":"pong","app":true|false}`, where `app` says whether the socket accepted a connection.
  - `{"t":"launch"}` → opens the app by bundle id, replying `{"t":"launched"}`.
  - When the app is not running, every other message gets `{"t":"noapp"}`.
- `keylet-nm` checks `argv[1]` (the caller origin Chrome passes) equals `chrome-extension://<ID>/` and exits otherwise.

## 2. Pairing (once per browser profile), CRYPTO §10
- **Extension static key:** a non-extractable X25519 `CryptoKey` in IndexedDB. Its raw public key is `E_s`.
- **App static key:** a 32-byte X25519 secret `a_s` stored 0600 in `<container>/Library/Application Support/ext-key.bin`. Its public key is `A_s`. Same-user malware is out of scope (THREAT_MODEL), so no keychain.
1. ext → `{"t":"pair1","v":1,"ext_pk":E_s,"n_e":16 B,"name":"Yab"}`. `name` is a label for the app's list (≤ 40 chars, stripped of control characters).
2. app → `{"t":"pair2","app_pk":A_s,"n_a":16 B}`. Both sides compute:
   - `ss = X25519(·,·)`
   - `prk = HKDF-Extract(salt = "tuck/v1/ext/pair", ikm = ss ‖ E_s ‖ A_s ‖ n_e ‖ n_a)`
   - `sas = u32be(HKDF-Expand(prk, "tuck/v1/ext/sas", 4)) mod 1 000 000`, shown as 6 digits zero-padded `123 456`
3. The app shows "A browser wants to connect to Keylet. Does it show **123 456**?" with Allow / Don't Allow. The extension shows the same number and "Confirm in Keylet".
   - On Allow, the app stores `{E_s, name, paired_ms}` in `<container>/…/ext-paired.json` (0600) and replies `{"t":"pair3","ok":true}`. The extension stores `A_s`.
   - Otherwise it replies `{"t":"pair3","ok":false}`.
   - `pair3` is not authenticated. A forged `ok` only leads to sessions that fail (§3). A man in the middle shows a different SAS in the app than in the extension, so the user refuses.
- **Rules:** one pairing pending at a time; a new `pair1` while one is pending is refused (`{"t":"busy"}`). Pairing works while locked. Removing an extension in Settings › Browser deletes its entry and closes its session.

## 3. Session (each connection)
- **Handshake:**
  1. ext → `{"t":"open","v":1,"ext_pk":E_s,"eph":E_e,"n":16 B}`.
  2. The app looks up `E_s`. If it is unknown it replies `{"t":"unpaired"}` and closes. Otherwise it creates the ephemeral key `a_e`, with public `A_e`.
- **Shared values:**
  - `ikm = X25519(a_e,E_e) ‖ X25519(a_s,E_e) ‖ X25519(a_e,E_s)`. The extension computes the same values as `X25519(e_e,A_e) ‖ X25519(e_e,A_s) ‖ X25519(e_s,A_e)`.
  - `th = SHA-256("tuck/v1/ext/session" ‖ E_s ‖ A_s ‖ E_e ‖ A_e ‖ n)`.
  - `okm = HKDF-SHA256(salt = th, ikm, info = "tuck/v1/ext/keys", 64)`, giving `k_e2a = okm[0..32]` and `k_a2e = okm[32..64]`.
- **AEAD:** AES-256-GCM, chosen because WebCrypto has no ChaCha20.
  - Nonce `= 0x00000000 ‖ u64be(counter)`; each direction starts at 0 and adds 1 per message.
  - AAD `= "tuck/v1/ext/m" ‖ dir`, where `dir` = `0x01` e2a or `0x02` a2e.
  - A frame is `{"t":"m","d":b64u(ct‖tag)}`. The receiver tracks the counter and never takes it from the wire. Any AEAD failure, gap or replay closes the connection.
- **Confirmation:**
  - The app replies `{"t":"open2","eph":A_e,"conf":b64u(AEAD(k_a2e, counter 0, pt = "", aad))}`. That proves the app holds `a_s`. App messages then use counters from 1.
  - The extension's first sealed message (counter 0) proves it holds `e_s`. Before that, the app answers nothing.
- **Encoding:** all binary fields are base64url without padding. Unknown `t` closes the connection.
- **Lock:** locking the app (any cause) sends the sealed event `{"ev":"locked"}`, then closes every session. The extension reconnects lazily. Keys are dropped on close (zeroized in core).

## 4. Requests (inside sealed frames)
- **Shapes:**
  - Request `{"id":n,"op":"…",…}`.
  - Response `{"id":n,"ok":true,…}` or `{"id":n,"ok":false,"err":"locked|not_found|no_match|bad_request|denied|busy"}`.
  - Events `{"ev":"locked"|"unlocked"}`.
- **Login ids:** a login's id is `item_id` in arguments and results, because `id` is the request id. List entries (`matches`, `list`) carry it as `id` inside `items`.
- **Origin rule:** the extension takes `origin` / `frame_origin` from `chrome.tabs` and `sender` (never from page script). Only `https:` and `http:` origins are accepted (http for routers and local dev, as Bitwarden does). Other schemes give `bad_request`. A fill on an `http:` origin is never forced, and the popup marks it "Not secure".
- **http origins:** `matches(origin)` for an `http:` origin keeps only items with a stored URL that is explicitly `http://` with that exact host (scheme-less stored URLs count as https), so an https-saved login is never offered or filled on a downgraded origin. https origins are unchanged.

| op | args | result | rule |
|---|---|---|---|
| `status` | – | `locked`, `app_version` | works while locked |
| `unlock` | – | `{}` | brings the app's unlock UI forward (Pocket, Touch ID if on). `ev:"unlocked"` follows |
| `matches` | `origin` | `items:[{id,title,username,has_totp}]` | host from `origin`, core `matches_for_host` |
| `list` | `query?`, `cursor?` | `items:[{id,title}]`, `next?` | 50 per page, titles only (CRYPTO §10) |
| `item` | `id` | `{id,title,username,urls,has_totp}` | no password: the user opened it in the popup |
| `fill` | `id`, `origin`, `frame_origin`, `force?` | `{username,password,totp?}` | `frame_origin` must equal `origin` (cross-origin iframes refused). The item must be in `matches(origin)` unless `force` (only sent after the user confirmed "This login is for x.com. Fill on y.com?"). `totp` is the current code if the item has one |
| `copy` | `id`, `field: username|password|totp` | `{}` | the app copies through its own path (concealed, auto-clear). The secret never enters the extension |
| `totp` | `id` | `{code, period, remaining}` | for display in the popup |
| `generate` | – | `{password}` | the generator's saved default options |
| `save_check` | `origin`, `username`, `password` | `{state:"new"|"same"|"changed", id?}` | among `matches(origin)` with the same username |
| `save_commit` | `origin`, `username`, `password`, `id?` | `{id}` | `id` → update that login's password (it must be in `matches(origin)`); no `id` → a new login with title = registrable domain and url = origin |

Every op except `status`, `unlock` and pairing returns `locked` while locked. `save_commit` is only sent from a click in the extension's own iframe (§5), never on a page's say-so.

## 5. Extension rules
- No vault in the browser. Nothing secret goes in `chrome.storage`. Session keys live only in the service worker's memory.
- In-page UI (the field icon's menu and the save bar) is an extension iframe (`web_accessible_resources`, `use_dynamic_url`), so page script can't read titles or fake clicks. The content script sees a password only for the fill it asked for.
- Logins are filled only into the top frame, or into a same-origin frame.
- The extension never auto-fills on page load. It fills on a click in the menu or popup, or on ⇧⌘L (the first match).

## 6. Not in this ADR
Passkeys in the browser (PLAN 5.3), Windows/Linux transports (Phase 7) and the Web Store release.

# ADR 0006 — Browser extension ↔ Mac app channel

**Status:** Accepted (2026-11-28). **Scope:** the Chromium MV3 extension (Chrome, Yab, Edge, Brave, Arc) and the macOS app. It makes CRYPTO §10 concrete. Opus decision.

## 1. Transport
- `extension ⇄ (Chrome native messaging, stdio) ⇄ keylet-nm ⇄ (Unix socket) ⇄ Keylet.app`.
- `keylet-nm` is a small Swift command-line tool embedded at `Keylet.app/Contents/Helpers/keylet-nm`. It is a **dumb relay**: it never sees plaintext (§3 encrypts end to end between the extension and the app).
- **Socket:** `<app Application Support>/kx.sock`, where Application Support is the sandbox container (`~/Library/Containers/app.keylet.Keylet/Data/Library/Application Support`). Mode 0600. The app removes a stale file before binding. A second app instance that finds a live socket does not steal it.
- **The host shares the app's container:** it is signed with the App Sandbox entitlement and the code-signing identifier `app.keylet.Keylet`, so it gets the same container and reaches the socket with no "access data from other apps" prompt. Fallback, only if the spike (PLAN step 1) shows that fails: an unsandboxed host connecting to the container path. The result is recorded here.
- **Spike (2026-11-28):** two separately built command-line tools, each ad-hoc signed with the sandbox entitlement, the same identifier and an embedded `__info_plist` (a sandboxed tool without one dies with SIGTRAP), shared `~/Library/Containers/<id>`. One bound `…/Application Support/kx.sock` and the other connected, with no prompt. The path for `app.keylet.Keylet` is 86 bytes against the 104-byte `sun_path` limit: the app refuses to start the bridge, and logs it, if the path is longer.
- **Host manifest** `app.keylet.nm.json`: `allowed_origins` = the extension's fixed ID only (the manifest carries a public `key`, so the unpacked ID is stable). It is installed into each Chromium browser's `NativeMessagingHosts` folder that exists (Yab: `~/Library/Application Support/Yab/Chromium/NativeMessagingHosts`, Chrome, Edge, Brave, Arc) by `apple/scripts/install-native-host.sh`.
- **Framing:**
  - Browser ⇄ host: Chrome's format, a u32 native-endian length then UTF-8 JSON.
  - Host ⇄ app: a u32 **big-endian** length then the same JSON bytes.
  - Limits: 64 KiB per message toward the app, 1 MiB toward the browser. Anything larger closes the connection.
- **Host-only messages** (plaintext, handled by `keylet-nm` itself):
  - `{"t":"ping"}` → `{"t":"pong","app":true|false}`, where `app` says whether the socket accepted a connection.
  - `{"t":"launch"}` → opens the app by bundle id, replying `{"t":"launched"}`.
  - When the app is not running, every other message gets `{"t":"noapp"}`.
  - When the app closes the socket (lock, quit, restart), the host sends `{"t":"closed"}`. The extension drops its session and handshakes again on its next request.
- `keylet-nm` checks `argv[1]` (the caller origin Chrome passes) equals `chrome-extension://<ID>/` and exits otherwise.

## 2. Pairing (once per browser profile), CRYPTO §10
- **Extension static key:** a non-extractable X25519 `CryptoKey` in IndexedDB. Its raw public key is `E_s`.
- **App static key:** a 32-byte X25519 secret `a_s` stored 0600 in `<container>/Library/Application Support/ext-key.bin`. Its public key is `A_s`. Same-user malware is out of scope (THREAT_MODEL), so no keychain.
1. ext → `{"t":"pair1","v":1,"ext_pk":E_s,"n_e":16 B,"name":"Yab"}`. `name` is a label for the app's list (≤ 40 chars, stripped of control characters).
2. app → `{"t":"pair2","app_pk":A_s,"n_a":16 B}`. Both sides compute:
   - `ss = X25519(·,·)`
   - `prk = HKDF-Extract(salt = "keylet/v1/ext/pair", ikm = ss ‖ E_s ‖ A_s ‖ n_e ‖ n_a)`
   - `sas = u32be(HKDF-Expand(prk, "keylet/v1/ext/sas", 4)) mod 1 000 000`, shown as 6 digits zero-padded `123 456`
3. The app shows "A browser wants to connect to Keylet. Does it show **123 456**?" with Allow / Don't Allow. The extension shows the same number and "Confirm in Keylet".
   - On Allow, the app stores `{E_s, name, paired_ms}` (plus `v2` once pinned, see session v2 below) in `<container>/…/ext-paired.json` (0600) and replies `{"t":"pair3","ok":true}`. The extension stores `A_s`.
   - Otherwise it replies `{"t":"pair3","ok":false}`.
   - `pair3` is not authenticated. A forged `ok` only leads to sessions that fail (§3). A man in the middle shows a different SAS in the app than in the extension, so the user refuses.
- **Rules:** one pairing pending at a time; a new `pair1` while one is pending is refused (`{"t":"busy"}`). Pairing works while locked. Removing an extension in Settings › Browser deletes its entry and closes its session.

## 3. Session (each connection)
- **Handshake:**
  1. ext → `{"t":"open","v":1,"ext_pk":E_s,"eph":E_e,"n":16 B}`.
  2. The app looks up `E_s`. If it is unknown it replies `{"t":"unpaired"}` and closes. Otherwise it creates the ephemeral key `a_e`, with public `A_e`.
- **Shared values:**
  - `ikm = X25519(a_e,E_e) ‖ X25519(a_s,E_e) ‖ X25519(a_e,E_s)`. The extension computes the same values as `X25519(e_e,A_e) ‖ X25519(e_e,A_s) ‖ X25519(e_s,A_e)`.
  - `th = SHA-256("keylet/v1/ext/session" ‖ E_s ‖ A_s ‖ E_e ‖ A_e ‖ n)`.
  - `okm = HKDF-SHA256(salt = th, ikm, info = "keylet/v1/ext/keys", 64)`, giving `k_e2a = okm[0..32]` and `k_a2e = okm[32..64]`.
- **AEAD:** AES-256-GCM, chosen because WebCrypto has no ChaCha20.
  - Nonce `= 0x00000000 ‖ u64be(counter)`; each direction starts at 0 and adds 1 per message.
  - AAD `= "keylet/v1/ext/m" ‖ dir`, where `dir` = `0x01` e2a or `0x02` a2e.
  - A frame is `{"t":"m","d":b64u(ct‖tag)}`. The receiver tracks the counter and never takes it from the wire. Any AEAD failure, gap or replay closes the connection.
- **Confirmation:**
  - The app replies `{"t":"open2","eph":A_e,"conf":b64u(AEAD(k_a2e, counter 0, pt = "", aad))}`. That proves the app holds `a_s`. App messages then use counters from 1.
  - The extension's first sealed message (counter 0) proves it holds `e_s`. Before that, the app answers nothing.
- **Encoding:** all binary fields are base64url without padding. Unknown `t` closes the connection.
- **Lock:** locking the app (any cause) sends the sealed event `{"ev":"locked"}`, then closes every session. The extension reconnects lazily. Keys are dropped on close (zeroized in core).

- **Session v2 (ADR 0013 §4.2, built 2026-12-13).** The extension sends `{"t":"open","v":2,…,"kem_pk":b64u(1184 B)}` from a fresh ML-KEM-768 key, and the app answers `{"t":"open2","eph":A_e,"kem_ct":b64u(1088 B),"conf":…}`. Then `ikm` above gains `‖ ss_mlkem`, `th = SHA-256("keylet/v2/ext/session" ‖ E_s ‖ A_s ‖ E_e ‖ A_e ‖ n ‖ kem_pk ‖ kem_ct)`, the keys use `info = "keylet/v2/ext/keys"` and the AAD prefix is `"keylet/v2/ext/m"`. The app answers in the version asked: v1 only while `keylet_ext::V1_ACCEPTED` (one release cycle), and a v1 `open` with `kem_pk`, a v2 one without it, or a `kem_pk` failing the FIPS 203 key check closes the connection. The extension sends only v2 and refuses an `open2` without a valid `kem_ct`. Pairing (§2) is unchanged. **Per-pairing pin (ADR 0013 Phase 5b):** after a v2 session's first valid frame the app sets `"v2": true` on that pairing in `ext-paired.json` (absent means unpinned, so older files load as before), and from then on closes a v1 `open` from it even inside the window. A refused v1 `open` from a paired extension shows "Update the Keylet extension in this browser." on its row in Settings › Browser until it opens a v2 session.

## 4. Requests (inside sealed frames)
- **Shapes:**
  - Request `{"id":n,"op":"…",…}`.
  - Response `{"id":n,"ok":true,…}` or `{"id":n,"ok":false,"err":"locked|not_found|no_match|bad_request|denied|busy"}`.
  - Events `{"ev":"locked"|"unlocked"|"prefs"}` (`prefs` is §9).
- **Login ids:** a login's id is `item_id` in arguments and results, because `id` is the request id. List entries (`matches`, `list`) carry it as `id` inside `items`.
- **Origin rule:** the extension takes `origin` / `frame_origin` from `chrome.tabs` and `sender` (never from page script). Only `https:` and `http:` origins are accepted (http for routers and local dev, as Bitwarden does). Other schemes give `bad_request`. A fill on an `http:` origin is never forced, and the popup marks it "Not secure".
- **http origins:** `matches(origin)` for an `http:` origin keeps only items with a stored URL that is explicitly `http://` with that exact host (scheme-less stored URLs count as https), so an https-saved login is never offered or filled on a downgraded origin. https origins are unchanged.

| op | args | result | rule |
|---|---|---|---|
| `status` | – | `locked`, `app_version` | works while locked |
| `prefs` | – | `blocked:[domain]`, `show_list` | Settings › Autofill (§9). Works while locked |
| `unlock` | – | `{}` | brings the app's unlock UI forward (Pocket, Touch ID if on). `ev:"unlocked"` follows |
| `matches` | `origin` | `items:[{id,title,username,has_totp}]` | host from `origin`, core `matches_for_host`: exact host, then the same host ignoring `www.`, then the same registrable domain (public suffix list, private section included; amended 2026-11-28) |
| `list` | `query?`, `cursor?` | `items:[{id,title}]`, `next?` | 50 per page, titles only (CRYPTO §10) |
| `item` | `id` | `{id,title,username,urls,has_totp}` | no password: the user opened it in the popup |
| `fill` | `id`, `origin`, `frame_origin`, `force?` | `{username,password,totp?}` | `frame_origin` must equal `origin` or be on the same site (same scheme and registrable domain, e.g. Apple's idmsa.apple.com frame in account.apple.com; amended 2026-11-28). Other cross-origin iframes are refused. The item must be in `matches(frame_origin)` unless `force` (never for a frame other than the top page) (only sent after the user confirmed "This login is for x.com. Fill on y.com?"). `totp` is the current code if the item has one |
| `copy` | `id`, `field: username|password|totp` | `{}` | the app copies through its own path (concealed, auto-clear). The secret never enters the extension |
| `totp` | `id` | `{code, period, remaining}` | for display in the popup |
| `generate` | – | `{password}` | the generator's saved default options |
| `save_check` | `origin`, `username`, `password` | `{state:"new"|"same"|"changed", id?}` | among `matches(origin)` with the same username |
| `save_commit` | `origin`, `username`, `password`, `id?` | `{id}` | `id` → update that login's password (it must be in `matches(origin)`); no `id` → a new login with title = registrable domain and url = origin |

Every op except `status`, `unlock` and pairing returns `locked` while locked. `save_commit` is only sent from a click in the extension's own iframe (§5), never on a page's say-so.

## 5. Extension rules
- No vault in the browser. Nothing secret goes in `chrome.storage`. Session keys live only in the service worker's memory.
- In-page UI (the field icon's menu and the save bar) is an extension iframe (`web_accessible_resources`, `use_dynamic_url`), so page script can't read titles or fake clicks. The content script sees a password only for the fill it asked for.
- Logins are filled only into the top frame, or into a same-site frame (the app checks with the public suffix list; the extension's own same-site guess only decides where icons show).
- The extension never auto-fills on page load. It fills on a click in the menu or popup, or on ⇧⌘L (the first match).

## 6. Not in this ADR
Windows/Linux transports (Phase 7) and the Web Store release.

## 7. Passkeys in the browser (PLAN 5.3, added 2026-11-28)
- **Shim:** a MAIN-world content script (`world: "MAIN"`, `document_start`, all frames) wraps `navigator.credentials.create/get`, but only for `publicKey` requests; everything else passes through untouched. It also makes `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable` and `isConditionalMediationAvailable` resolve `true`. It talks to the ISOLATED content script through a `MessageChannel` port handed over once at `document_start`. Page script can reach the shim anyway: that is the same power it has over WebAuthn itself, and every check below happens outside the page.
- **The background builds `clientDataJSON`:** `{"type":"webauthn.create"|"webauthn.get","challenge":b64u,"origin":<frame origin from sender>,"crossOrigin":<frame origin ≠ top origin>}`, plus `topOrigin` when it is cross-origin. It sends `SHA-256(clientDataJSON)` to the app. The origin never comes from the page.
- **The RP ID check stays in core** (`PasskeyCaller::Web{origin, top_origin, cross_origin_allowed:false}`, CRYPTO §12): the RP ID must equal the origin's host or a registrable suffix of it, the scheme must be https (or http://localhost), and cross-origin iframes are refused.
- **The user acts every time** in the extension's own passkey iframe (`passkey.html?t=token`, same token rules as the menu):
  - Create: "Save a passkey for {rp name} ({rp id}) as {user}?" with Save in Keylet or Use another device.
  - Get: a list of Keylet's candidates (title and user), plus Use another device.
  - Use another device calls the page's original `navigator.credentials` function, so Chrome's own UI and phone passkeys still work.
  - With no Keylet candidates for a modal `get`, the shim falls through to the browser straight away.
  - With Keylet locked or closed, the iframe offers Unlock, Open Keylet or Use another device.
- **Conditional mediation** (`mediation:"conditional"`, passkey autofill): the shim starts the browser's own conditional request and remembers ours. The inline menu (§5) lists Keylet's passkey candidates for the site above the passwords. Picking one aborts the browser's request and resolves the page's promise with Keylet's assertion. No passkey prompt opens on page load.
- **User verification:** `user_verified = true`, because the vault is unlocked and the user clicked in Keylet's iframe (CRYPTO §12: UV after a local unlock). `user_verification_required` is passed through.
- **The shim's returned objects:**
  - `PublicKeyCredential`-shaped objects whose prototype is set to `PublicKeyCredential.prototype`.
  - `authenticatorAttachment: "platform"`.
  - `response.getTransports() → ["internal","hybrid"]`.
  - On create: `getPublicKey` (SPKI DER), `getPublicKeyAlgorithm` and `getAuthenticatorData`.
  - `getClientExtensionResults()` gives `{credProps:{rk:true}}` when credProps was asked, else `{}`.
  - `toJSON()` follows WebAuthn L3.
- **New ops:**

| op | args | result | rule |
|---|---|---|---|
| `passkey_candidates` | `origin`, `top_origin`, `rp_id`, `allow_credentials:[b64u]` | `items:[{item_id,credential_id,title,user_name}]` | core `passkey_candidates` with the Web caller |
| `passkey_get` | `origin`, `top_origin`, `rp_id`, `item_id`, `client_data_hash`, `uv_required` | `{credential_id,authenticator_data,signature,user_handle}` | core `passkey_assert`; the item must be among the candidates |
| `passkey_create` | `origin`, `top_origin`, `rp:{id,name}`, `user:{id,name,display_name}`, `algorithms:[i64]`, `client_data_hash`, `exclude_credentials:[b64u]`, `uv_required` | `{item_id,credential_id,authenticator_data,attestation_object,public_key_spki_der,algorithm}` | core `passkey_register`. An excluded credential that already exists gives `err:"exists"` (→ `InvalidStateError`) |

Binary fields are base64url. Errors map to DOMExceptions in the shim:
- `not_found` / `no_match` → `NotAllowedError`.
- `bad_request` → `SecurityError` when the RP check failed in core, else `NotSupportedError`.
- `exists` → `InvalidStateError`.
- A dismissed prompt → `NotAllowedError`.

## 8. The site you're on, in the menu bar (added 2026-11-28)
- **What the extension reports:** with a session open, it sends `{"op":"active_site","origin":<origin>|null,"focused":bool,"title":<tab title ≤ 120 chars>}` when:
  - the active tab, its URL or the focused window changes
  - the browser window gains or loses focus
  
  Reports are debounced (250 ms) and sent only when something changed. `origin` is null for non-http(s) tabs. Private/incognito windows report `origin:null`. The app keeps one current site per connection, plus the time it was reported.
- **What the Pocket shows:** when the Pocket opens, the app takes the latest report that is `focused` or lost focus less than 2 s ago, from the most recently reported connection. If there is one, the Pocket opens on a **site section** headed with the host. The ranking:
  1. Exact host matches (core `matches_for_host`, scheme rule of §4).
  2. Logins whose title or URL contains the site's main label. The main label is the registrable domain minus its public suffix, e.g. `github` for `gist.github.com`, `amazon` for `amazon.de`. These are listed as "Similar".
  3. Inside each group, the logins used most recently and most often come first. An item is "used" each time it is filled, copied or its passkey signs in; usage is kept in UserDefaults as item id → last-used ms and count, with no titles. Ties go to favourites, then title.
  
  Passkey-only items show a passkey badge, and items with a TOTP code show it inline with copy. Typing searches the whole vault as before.
- **Fill from the menu bar:** a site row's primary action is **Fill in {browser}**. The app sends the sealed event `{"ev":"fill","item_id":…,"origin":…}` to that connection. The extension fills only if its active tab's origin still equals `origin`, using the normal `fill` op (all §4 checks apply). Then the Pocket closes and the browser is activated. Copy actions stay as they are.


## 9. Preferences: blocked websites and the inline list (added 2026-12-05, round 8 #34)
- **Source:** Settings › Autofill in the app. `blocked` is a list of normalised domains (lowercase, no scheme, path,
  port or `www.`, at most 200); each covers its subdomains and nothing else (`notexample.com` and
  `example.com.evil.org` are not `example.com`). `show_list` (default true) says whether focusing a login field opens
  the inline list by itself.
- **Delivery:** the op `prefs` (no arguments) returns `{blocked, show_list}`. Unlike every other data op it **works while
  the vault is locked**: the extension must keep a blocked site free of the icon and offers whatever the lock state, and
  the list is not a secret of the vault (the browser is already paired and authenticated). When the owner changes
  either setting the app sends the sealed event `{"ev":"prefs"}` to confirmed sessions, and the extension asks again.
  The extension also asks once after each handshake.
- **Cache:** the background keeps the last reply in memory and in `chrome.storage.session` (cleared when the browser
  closes, so a service-worker restart doesn't forget it). Never `storage.local` or `storage.sync`: the list names sites the
  owner uses, which is not a vault secret but isn't for disk either. With no reply ever (app not running, older app) the
  defaults apply: nothing blocked, list on.
- **Enforcement (all in the background except one early exit):** a content script asks `prefs` before it does anything;
  `off` (the frame's host or the tab's is blocked) makes it stop, so no icon, no list and no save offer. The background
  also refuses `openMenu` and drops `saveOffer` for a blocked host. Filling by keyboard shortcut or from the popup
  stays available: that is an explicit action by the owner on the page they are looking at.
- **List on focus:** with `list` true the content script opens the inline list once when a detected login field gets focus
  (and again after focus has left the login fields). The list does not take keyboard focus, so typing continues in the
  field; Esc or Tab closes it.
- **Tests:** `core/vectors/blocked-sites.json` is read by the app's and the extension's tests, so matching can't drift.

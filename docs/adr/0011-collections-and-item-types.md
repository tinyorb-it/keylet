# ADR 0011 — Collections and new item types (round 8 #20, #38)

Status: **Proposed** 2026-12-05. P3 rule (plan §0): an Opus security review of this ADR comes before any code. Builds on ADR 0003 §4 (field registers), §6 (compaction), §8 (migration), CRYPTO §5.5 (padding), §6.1 (items), §11 (exports) and ADR 0010 (history). Amends the field-id table of ADR 0003 §4 and the obsolete `5: folder_id?` of CRYPTO §6.1.

## 1. What we are deciding
- **#20 Collections:** user-named groups with an icon and a colour, a sidebar section, "Add to…" on a multi-selection, synced, deletable without deleting items.
- **#38 Item types:** secure note, payment card, identity, SSH key (ed25519 generation; agent later), with Bitwarden-compatible fields.

## 2. Facts from the code that shape it
- The type is field 0, an ordinary metadata register (`keylet-sync` `FIELD_TYPE`); `ItemState::visible()` needs it non-null. `keylet-vault` `fields::login_of` maps only type 0, so **today's clients already hide every other type** while the engine still merges, stores, forwards, compacts and backs up all of its fields.
- Today's edits write only the known fields that changed (`fields::diff`); unknown fields of a login (`Login::extra`) survive edits and the `.keylet` archive. The History view (`history.rs`) lists only known fields.
- Today's exports (`.keylet`, Bitwarden JSON, CSV) and importers handle logins only; other Bitwarden types are counted in `Skipped` (`notes`, `cards`, `identities`, `ssh_keys`) and dropped.
- Field ids are `u64`; ids ≥ 16 keep `HISTORY_CAP` = 32 replaced writes. A merge accepts any value a valid signed op wrote, so **size limits can only be API checks, never merge rules** (a rejected merge diverges).
- Limits already in force: op record ≤ 1 MiB (`MAX_RECORD`), mailbox segment ≤ 4 MiB, Padmé padding with a 256 B floor for rows and op records, import fields ≤ 64 KiB (`MAX_FIELD`). Custom fields (ids ≥ 2^32) are specified but not built.

## 3. Item types
| Type (field 0) | Kind | Shown in lists | Bitwarden `type` |
|---|---|---|---|
| 0 | Login | yes | 1 |
| 1 | Secure note | yes | 2 |
| 2 | Payment card | yes | 3 |
| 3 | Identity | yes | 4 |
| 4 | SSH key | yes | 5 |
| 5–63 | future user types | — | — |
| 64 | Collection (§5) | sidebar only | folder |
| 65 | Vault settings (ADR 0010 B) | never | — |
| 66–127 | future structural types | never | — |

- **The type is written once**, in the create op, and the core API has no call that changes it. Field 0 stays an LWW register: if two writes ever disagree (a bug or a hostile member), the winner decides the type on every device, and fields that belong to another type are kept as unknown fields, never dropped. Converting an item (note → login) is "new item + trash the old one", not offered in v1.
- **Shared fields:** 1–4 metadata, 16 title, 20 notes, for every type. 17–19, 21, 22 stay Login-only.
- A client that does not know a type number hides the item and preserves it (today's behaviour, now a rule).

## 4. Field ids
Ids are global, not per type, so "is this secret" and "keeps history" are properties of the id alone. Blocks leave room per type.

| id | field | type | value | secret | history |
|---|---|---|---|---|---|
| 16 | title (name) | all | tstr | | yes |
| 20 | notes | all | tstr | | yes |
| 18, 21, 22 | password, totp, passkey | Login | as today | **yes** | yes |
| 23 | reserved (next Login field) | | | | |
| 24 | card holder | Card | tstr | | yes |
| 25 | card brand | Card | tstr, Bitwarden's strings ("Visa", "Amex", …) | | yes |
| 26 | card number | Card | tstr, digits only (8–19) | **yes** | yes |
| 27 | card expiry | Card | map `{0: month 1–12, 1: year (4 digits)}`, either may be absent | | yes |
| 28 | card security code | Card | tstr (CVV/CVC) | **yes** | yes |
| 29–31 | reserved (card PIN, …) | Card | | | |
| 32 | identity name | Identity | map `{0: honorific, 1: first, 2: middle, 3: last}` | | yes |
| 33 | identity address | Identity | map `{0–2: lines, 3: city, 4: region, 5: postal code, 6: country}` | | yes |
| 34 / 35 / 36 / 37 | email / phone / company / username | Identity | tstr | | yes |
| 38 / 39 / 40 | national id (SSN) / passport / licence number | Identity | tstr | **yes** | yes |
| 41–47 | reserved | Identity | | | |
| 48 | SSH key | SSH key | map `{0: private (OpenSSH PEM), 1: public (authorized_keys line)}` | **yes** (key 0) | yes |
| 49–63 | reserved (agent rules, …) | SSH key | | | |
| 64 / 65 / 66 | icon key / colour key / sort key | Collection | tstr | | yes |
| 67 … 2^32−1 | future well-known fields | | | | yes |
| 2^32 … 2^63−1 | custom fields (random id; was "≥ 2^32") | | | | yes |
| 2^63 … 2^64−1 | collection membership (§5.2) | any visible type | `true` or `null` | | yes |

- **Grouped registers** (one register holds a map) where tearing would make a wrong value: card expiry, identity name, identity address, SSH key pair. Same reason as the passkey in 22: two concurrent edits must never yield a month from one and a year from the other, or a private key with someone else's public key. A map this version can't decode is kept as an unknown field (the passkey rule).
- **SSH key:** the private key is OpenSSH `openssh-key-v1` with cipher `none` (the vault is the encryption). The core checks on write that the public key equals the one embedded in the private key. The **fingerprint is computed** (`SHA256:` + base64 of SHA-256 of the public blob), never stored or trusted from an import. Generation: ed25519 only, `getrandom` seed, comment = the item title. Accepted on import: ed25519, ECDSA P-256/384/521, RSA ≥ 2048, OpenSSH format only (others get "convert with `ssh-keygen -p`"); a passphrase-protected key is decrypted once in the core and the passphrase is not kept. RSA/ECDSA are parsed, never used for arithmetic in v1.
- **Secret** means, in `keylet-vault` (`fields::is_secret(id)`, one list for every platform): masked until revealed, not in `ItemSummary`, not in the search index, redacted in `Debug`, shown as "password history" style in the History view, and copied with the concealed-clipboard flags (§11).
- **Card number** is normalised on input (spaces and dashes removed); Luhn failure warns, never blocks. The brand is derived offline from the number when empty (no BIN lookup service).

## 5. Collections
### 5.1 A collection is an item (type 64), not a vault-level structure
Name in 16, icon and colour in 64/65 as **keys from a fixed Keylet set** (`folder`, `briefcase`, `house`, `creditcard`, `key`, …; `graphite`, `red`, `blue`, …) mapped to each platform's symbols and DESIGN.md tokens, so contrast holds in both themes; an unknown key shows the default (`folder`, `graphite`). As an item it inherits encryption, sync, history, trash, purge, compaction, backups and exports with no new op kind, snapshot section or store table, and today's clients ignore it. *Rejected:* a vault-level list (needs the reserved `settings_put` op, which today's devices verify and keep without applying, so they would need the unknown-op replay of ADR 0010 C before they converge, plus a new snapshot section and merge rule).

### 5.2 Membership: one LWW register per (item, collection), on the item
- **Field id** of collection `c` (its 16-byte item id): `m(c) = 2^63 | (u64_be(c[0..8]) & (2^63 − 1))`. **Value** `true` = member, `null` = not a member.
- **CRDT.** Each `(item, c)` pair is an ordinary ADR 0003 §4 register, so membership is an **LWW-element set**: the pair's state is the write with the greatest `(hlc, device_id)`. Merge is the existing `top_k` union, commutative, associative and idempotent; **no engine change**. Concurrent adds to different collections never interact, so both survive (which is why one array register of collection ids is rejected: it would drop one of two concurrent "Add to…"). Add versus remove of the same pair: the later intent wins, ties to the greater device id, like every other field. *Rejected:* an add-wins OR-set (a new register kind in `keylet-sync`; today's devices would merge it as LWW and their states would differ).
- **Several collections per item** (tags-like, not Bitwarden's single folder). The ask lists "Add to…" and multi-membership is no harder to converge. "Move to…" is one `item_put` per item writing `{m(dst): true, m(src): null}`, atomic per item.
- **Collisions** of the 63-bit id are ≈ 5·10⁻¹⁴ at 1 000 collections; the creating device also re-rolls the collection id if `m(c)` equals a known collection's.
- Membership is metadata about grouping, not user text, but ids ≥ 16 keep history; the History view hides the membership range. Cheap (≈ 30 B per write, rarely flipped).

### 5.3 Deleting a collection, orphans, trash
- **Delete** = trash the collection item (field 2). Items are not touched, so **Restore** brings the grouping back. Empty Trash / Delete forever = purge (ADR 0003 tombstone).
- A membership whose collection is trashed is hidden. One whose collection is **known purged** is an orphan: reads ignore it, and an upgraded device writing that item for any other reason adds `m(c): null` in the same op (no extra ops, no write storm). A membership naming a collection **never seen** (its create has not arrived) is kept and hidden, never swept.
- Trashing an item keeps its memberships; purging it removes them with everything else.

### 5.4 Order and limits
- Sidebar order: sort key 66 (a fractional-index string, LWW), then name (locale collation), then id. Drag-reorder writes one key; concurrent reorders converge per collection and equal keys tie-break by id. Items inside a collection use the normal list sort.
- Flat in v1 (no nesting). Limits, checked at the API only (§2): 500 collections per vault, names 1–64 characters, an item in at most 100 collections. "Add to…" on N items is N `item_put` ops in one commit.

## 6. Sizes, padding and what metadata shows
| Field | Cap (API) |
|---|---|
| notes (all types) | 64 KiB UTF-8 (= import `MAX_FIELD`) |
| SSH key map | 16 KiB |
| other text fields, map members | 1 KiB each |
| collection name | 64 characters |

- **Worst case** state of one item ≈ 33 × 64 KiB ≈ 2.1 MiB (a note edited 33 times at the cap); every single op stays under `MAX_RECORD`. A test must carry such an item through the store, an export, the Welcome and a mailbox round.
- **Padding unchanged** (Padmé, 256 B floor). Typical rows: note, card, identity 256 B–1 KiB; ed25519 key ≈ 1 KiB; RSA-4096 ≈ 5 KiB. The type is never stored in plaintext; size classes already vary with login notes, and Padmé reveals only a size class (at most ≈ 12 % overhead). A per-type floor would itself reveal the type, and a global 1 KiB floor would quadruple small rows; both rejected.
- **New metadata seen by the disk or the server:** collections add rows to the item count (already visible), and a bulk "Add to…" is a burst of ops in one segment (same as bulk trash, #29). Nothing else.
- **Search and summaries** (memory only, dropped on lock): titles of all types; identity name, email, company; card holder and brand; SSH key comment. Never secret fields or note bodies (as for login notes today). `ItemSummary` gains `kind`, `subtitle` ("Visa •••• 4242", the identity's name or email, "ED25519 · SHA256:ab12…") and `collections`.

## 7. Compatibility: no format bump, no migration
- Item encoding v2, op kinds, store schema and snapshot form are unchanged; no migration step (ADR 0003 §8 untouched).

| A device on today's version receives… | Result |
|---|---|
| a note, card, identity, SSH key or collection item | hidden; merged, stored, forwarded, compacted, in backups |
| membership fields on a login | kept in `extra`, survive its edits and `.keylet` exports, not shown |
| trash or purge of a login with memberships (by itself) | correct: memberships follow the item |
| a request to export | **new types are missing from its export** (data-loss trap, below) |

- **Rollout:** ship decode-and-preserve plus read-only views in every app before any app can create the new types or collections. Device records carry the protocol version (ADR 0010 §4); settings and export say "N devices can't show cards, notes, identities, SSH keys or collections yet".
- **`.keylet` archive v2:** typed items with their field-id maps plus collections; a v2 reader reads v1, a v1 reader refuses v2 (its version check).
- Type 65 is reserved here for ADR 0010 B's settings item; the agent building that must use it or amend this table.

## 8. Autofill and the extension
- **Not in this round:** filling cards or identities into web forms or mobile autofill. `content.js` is at 24 969 of 25 000 bytes; payment fields sit in cross-origin iframes (Stripe-like) and need a cross-frame design; a card fill into a hidden field is a new phishing surface. Own ADR later.
- **In this round:** the extension and native messaging stay logins-only (ADR 0006 unchanged). The desktop Pocket lists cards and identities with copy buttons (number, expiry, code, name, email).

## 9. Bitwarden JSON mapping
| Bitwarden | Keylet |
|---|---|
| `type` 1/2/3/4/5 | type 0/1/2/3/4 |
| `name`, `notes`, `favorite`, dates | 16, 20, 1, 3/4/2 (as today) |
| `card.cardholderName`, `brand`, `number`, `code` | 24, 25, 26, 28 |
| `card.expMonth`, `expYear` (strings) | 27 `{0, 1}` as integers; unparsable → dropped, counted |
| `identity.title`, `firstName`, `middleName`, `lastName` | 32 `{0, 1, 2, 3}` |
| `identity.address1–3`, `city`, `state`, `postalCode`, `country` | 33 `{0–2, 3, 4, 5, 6}` |
| `identity.email`, `phone`, `company`, `username` | 34, 35, 36, 37 |
| `identity.ssn`, `passportNumber`, `licenseNumber` | 38, 39, 40 |
| `sshKey.privateKey`, `publicKey` | 48 `{0, 1}`; mismatch with the embedded public key → skipped |
| `sshKey.keyFingerprint` | ignored on import (recomputed), written on export |
| `folders[]` + `folderId`; `collections[]` + `collectionIds` | collections + memberships; "A/B" names stay flat |
| `fields` (custom) | appended to notes (as today) |

Export: each collection is a folder; an item in several collections gets the first by sort order as `folderId`, and the export result counts the memberships Bitwarden can't hold. Bitwarden CSV: `type` `login` and `note`, `folder` column ↔ one collection.

## 10. Work list (core first; each phase merges green)
1. **Core** (`keylet-vault`, `keylet-sync` tests, `keylet-ffi`, `keylet-import`): typed views and writers per type, `is_secret`, input caps, collections and membership API (create, rename, icon, colour, reorder, trash, add/remove/move for many items), orphan sweep, `ItemSummary` additions, FFI `ItemRecord`/`ItemInput` enums (login calls stay as wrappers), ed25519 generation and OpenSSH encode/parse (`ssh-key` crate with default features off plus `ed25519`, after a dependency review), Bitwarden JSON/CSV import and export of all types, `.keylet` v2.
2. **Mac** (reference UI; DESIGN.md spec first): sidebar section, create/edit sheet with icon and colour grid, drag onto a collection, multi-select "Add to… / Remove from / Move to…", "New ▸" type picker, detail views per type, SSH generate.
3. **Windows/Linux** (on the PC), then **Android**, then iOS. **Later, own ADRs:** card/identity autofill; SSH agent (per-use approval like ADR 0009).

**Tests required before merge of phase 1:**
- *Property* (ADR 0003 §7 harness, 3 devices, partitions, skew, duplicates, compaction): random add/remove/move, collection create/rename/reorder/trash/restore/purge, item trash/purge. Assert byte-identical state; the reference model (each `(item, c)` = value of its greatest write); concurrent adds to different collections both survive; the sweep never clears a membership whose collection isn't known purged.
- *Mixed version:* a login-only view (today's `fields.rs`, kept as a test shim) edits logins carrying memberships next to new-type items; after sync nothing is lost.
- *Round trips:* every type Keylet → Bitwarden JSON → Keylet equal; extended `tests/fixtures/bitwarden.json` (one of each type, folders, an org collection) → Keylet → Bitwarden equal modulo ids and dates; protected fixtures regenerated with `tools/bitwarden-fixtures/gen.mjs`; `.keylet` v2 round trip; v1 archives still import.
- *SSH:* generated keys accepted by `ssh-keygen -y` with the same fingerprint as `ssh-keygen -l`; RFC 8032 vectors; the private value is zeroized.
- *Limits:* over-cap input refused by the API; an over-cap value received from a peer still merges. Fuzz targets for the typed decoders.

## 11. Threats
- **SSH private key.** Generated and parsed only in the core, zeroized, never written outside the vault. Public key and fingerprint copy freely. The private key is revealed or copied only after a fresh biometric or master-password check, and "Save private key…" writes `0600`. No agent, no network use in v1.
- **Card data and identity numbers.** Secret fields (§4); only brand and last four digits leave the item, and only to the app's own UI and Pocket, never to the extension. No BIN or address lookup service. Keylet is not a merchant; the data stays end-to-end encrypted like passwords.
- **Clipboard.** Every secret copy uses the existing auto-clear and concealed flags: `org.nspasteboard.ConcealedType` (Mac), `ExcludeClipboardContentFromMonitorProcessing` and no cloud clipboard or history (Windows), `ClipDescription.EXTRA_IS_SENSITIVE` (Android). Secret fields respect each platform's screen-capture protection.
- **Collection names** can be sensitive ("Bank – divorce"): encrypted like titles, never in notifications or lock-screen surfaces.
- **A buggy or hostile member** can write odd types, huge values or junk memberships: bounded by `MAX_RECORD` per op and 33 writes per register, never a merge failure; members can already read everything.
- **Old-device export** silently lacks the new types (§7): mitigated by the rollout order and the "not updated" warning; it can't be fixed in old builds.
- **Import files** hold card numbers and private keys in plain text: the existing import warnings apply, and a passphrase used to open an SSH key is never stored.

## 12. Questions for the owner
1. Several collections per item (proposed) or one folder per item like Bitwarden? And "Collections" or "Folders" as the name in the UI?
2. Should copying an SSH private key need a fresh biometric or password check (proposed), or behave like a password copy?
3. Card and identity autofill: a separate round after the extension's size budget is fixed (proposed), or part of this one?
4. Search inside secure note bodies (proposed: no, same as login notes)?

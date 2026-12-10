# server

Keylet Sync: the optional drop-box server (Phase 3.4). It carries encrypted, signed update segments for devices that couldn't reach each other directly, and deletes them once every device has acknowledged them or after 90 days. No accounts, no web vault, no plaintext. It will ship as one open-source Docker image so anyone can self-host: see [docs/SELF_HOSTING.md](../docs/SELF_HOSTING.md).

Licence: [AGPL-3.0-only](LICENSE). Anyone who runs a modified Keylet Sync for other people must publish their changes. This crate is standalone (not part of the `core/` workspace) and depends on nothing under `core/`; it re-implements the small binary framing.

## Run

```
cargo run --release
```

| Variable | Default | Meaning |
|---|---|---|
| `KEYLET_DB` | `keylet-sync.db` | SQLite file (WAL mode) |
| `KEYLET_LISTEN` | `127.0.0.1:8787` | listen address |
| `KEYLET_POW_BITS` | `20` | leading zero bits of proof of work to create a mailbox |
| `KEYLET_TRUST_PROXY` | off | `1` or `true`: rate-limit on the rightmost `X-Forwarded-For` address (the proxy must append it); otherwise on the peer IP |
| `KEYLET_SECRET` | random at start | 64 hex chars, HMAC key for PoW challenges; set it to keep challenges valid across restarts |

An hourly task deletes segments older than 90 days and mailboxes that are empty and idle for 90 days. Put a TLS-terminating proxy in front; the server logs no tokens, bodies or rids.

## API (v1)

All numbers are big-endian. Mailbox routes need `Authorization: Bearer base64url(MBT)` (32 bytes, no padding); the server stores only SHA-256(MBT). `mbid` is 32 hex chars.

- `GET /health` returns `ok`.
- `GET /v1/pow` returns 24 bytes: `u64 time ‖ HMAC-SHA256(secret, time)[0..16]`, valid 10 minutes.
- `POST /v1/mb/{mbid}/segments`: body `u8 n ‖ n × reader rid[16] ‖ writer rid[16] ‖ segment` (1 <= n <= 255, segment 1 byte to 4 MiB); returns `u64 id`: ids rise per mailbox and never repeat, even after the mailbox is deleted or the server restored from a backup: an id is at least upload time × 2^20. The first upload creates the mailbox and needs `Keylet-PoW: hex(challenge ‖ u64 nonce)` where `SHA-256("keylet/v1/pow" ‖ challenge ‖ mbid ‖ nonce)` has the required leading zero bits (403 otherwise). A mailbox holds at most 64 MiB (507); each held segment costs its length + 64 + 16 per listed reader, until it is deleted.
- `GET /v1/mb/{mbid}/segments?rid={hex}&after={id}`: `u32 h ‖ h × u64` (ids this rid wrote that are still held) then `(u64 id ‖ u32 len ‖ bytes)…` for segments after `after` that list this rid; capped at 16 MiB per batch, `Keylet-More: 1` when more remain.
- `POST /v1/mb/{mbid}/ack`: body `rid[16] ‖ u64 upto`; removes the rid from every segment up to `upto` and deletes segments with no readers left (204).

Errors: 400 malformed, 401 wrong token, 403 bad proof of work, 404 unknown mailbox, 413 body too large, 429 rate limit (per client IP token bucket; IPv6 clients share a bucket per /64, IPv4-mapped counts as IPv4), 507 mailbox full.

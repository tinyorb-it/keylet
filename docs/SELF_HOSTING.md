# Self-hosting Keylet Sync

Keylet Sync is the optional drop-box that carries encrypted updates between your devices when they can't reach each other directly. You can run your own instead of using the hosted one. It is one small Docker image (about 54 MB).

## What the server can and can't see

It stores only ciphertext. It never sees your master password, keys, vault contents, item names or counts. It can see: when a device connects, the connecting IP address, the size and timing of encrypted updates, and a random mailbox ID. It cannot read, alter or forge updates (they are signed and encrypted on the device). It keeps updates until every device has fetched them, or 90 days. See `THREAT_MODEL.md` and `adr/0003-sync-engine.md` for the details.

## Build and run

From the repository root:

```
docker build -t keylet-sync server
docker volume create keylet-data
docker run -d --name keylet-sync --restart unless-stopped \
  -p 127.0.0.1:8787:8787 -v keylet-data:/data keylet-sync
curl http://127.0.0.1:8787/health    # prints: ok
```

The image runs as an unprivileged user (uid 65532), has no shell, and keeps its SQLite database in `/data`. Use a named volume as above. If you bind-mount a folder instead, make it writable by that user first: `chown 65532:65532 /srv/keylet-data`.

The image has a built-in health check; `docker ps` shows `healthy` once the server answers `/health`. That route is public and returns only `ok`.

## Settings

Pass these with `-e NAME=value`:

| Variable | Default in the image | Meaning |
|---|---|---|
| `KEYLET_DB` | `/data/keylet-sync.db` | database file; keep it inside the volume |
| `KEYLET_LISTEN` | `0.0.0.0:8787` | listen address inside the container |
| `KEYLET_POW_BITS` | `20` | proof-of-work needed to create a mailbox (spam brake) |
| `KEYLET_TRUST_PROXY` | off | set `1` behind a reverse proxy so rate limits use the real client address |
| `KEYLET_SECRET` | random each start | 64 hex characters; set it so in-flight challenges survive a restart |

## HTTPS

The apps only talk to a server over HTTPS, except on your local network. Put a reverse proxy in front, publish the container on localhost only (as above) and set `-e KEYLET_TRUST_PROXY=1`. With Caddy, which gets certificates by itself, the whole config is:

```
sync.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

Point the DNS name at your server and open ports 80 and 443. Caddy appends the client address that the server uses for rate limiting. Other proxies must do the same (append to `X-Forwarded-For`).

**Post-quantum TLS.** Keylet's payloads are end-to-end encrypted, so TLS only protects metadata (mailbox ids, bearer tokens, sizes). The desktop app on Windows and Linux offers the hybrid X25519MLKEM768 group first and speaks only TLS 1.3 to the sync server; Apple's OS 26 networking offers it too. Caddy built with Go 1.24 or later negotiates it with no configuration. nginx and HAProxy need OpenSSL 3.5 or later (or another TLS library with ML-KEM) and the group in their curve list, for example `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` in nginx. An older proxy still works: the apps fall back to X25519, and only the metadata loses its post-quantum protection. The proxy must speak TLS 1.3.

## Backups

The database holds only ciphertext, but treat it as private: it still shows who talks to whom and when. Back it up if you want the mailboxes to survive a lost disk. Copy it while the server is stopped, or copy it from the volume:

```
docker stop keylet-sync
docker run --rm -v keylet-data:/data -v "$PWD":/out busybox cp /data/keylet-sync.db /out/
docker start keylet-sync
```

Store the copy encrypted and with restricted permissions. Restoring an old backup is safe: update numbers never repeat. If you lose the database entirely, your devices still hold your data; they just need to sync again through the new server.

## Upgrading

```
git pull
docker build -t keylet-sync server
docker rm -f keylet-sync
docker run -d --name keylet-sync --restart unless-stopped \
  -p 127.0.0.1:8787:8787 -v keylet-data:/data keylet-sync
```

The data lives in the volume, so it carries over. Read the release notes first; the server's API is versioned (`/v1/`) and old apps keep working.

## Point the apps at your server

In each app open Settings, then Sync, and enter the server address: your URL, for example `https://sync.example.com`. Do this on every device that should sync together; devices pointing at different servers cannot see each other's updates.

## Licence

The server is AGPL-3.0-only. If you modify it and run it for other people, you must publish your changes.

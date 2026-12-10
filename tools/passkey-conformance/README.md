# passkey-conformance

Proves that the WebAuthn output of Keylet's software authenticator (`core/keylet-passkey`) is accepted
by two independent relying-party libraries:

- `@simplewebauthn/server` (Node)
- `webauthn` / py_webauthn (Python, Duo's library; webauthn.io runs on it)

`core/keylet-passkey/examples/conformance.rs` emits registration and authentication responses
(W3C WebAuthn L3 JSON) for fixed scenarios: ES256, EdDSA, a subdomain origin under a registrable
RP ID, and a 64-byte user handle with a non-ASCII user name. Each verifier checks the attestation
(`none`), AAGUID, UV flag, multi-device/backed-up flags, then the assertion, then confirms that a
tampered signature is rejected.

Run: `tools/passkey-conformance/run.sh` (needs Rust, Node with npm, and Python 3).

The first run needs the network to install the pinned packages (`npm ci`, `pip install -r
requirements.txt` into `.venv`); later runs work offline.

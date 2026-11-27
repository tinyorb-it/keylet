// MAIN-world content script (document_start, all frames). Wraps navigator.credentials.create/get for `publicKey`
// requests and routes them to the extension through a MessagePort handed over by passkey-bridge.ts (ISOLATED world).
//
// Trust model: nothing here is secret. Page script can reach this shim and its port (or race the handover), which
// gives it the same power as calling WebAuthn itself: it can ask for a passkey prompt for ITS OWN origin. Every check
// that matters happens outside the page: the background takes origin/topOrigin from the browser (sender), builds
// clientDataJSON, shows the prompt in an extension iframe the page cannot read or click, and core re-checks the RP ID.
// The handover message carries a random nonce, but it is a pairing id, not a credential: the page can read it.
import { installShim } from "./passkey/shim-core.ts";
import type { PortLike } from "./passkey/shim-core.ts";

(() => {
  const w = window;
  const creds = navigator.credentials;
  if (!creds || typeof PublicKeyCredential === "undefined") return; // insecure context or no WebAuthn
  const credProto = Object.getPrototypeOf(creds) as { create: never; get: never };
  if (typeof credProto.create !== "function" || typeof credProto.get !== "function") return;

  const _add = w.addEventListener.bind(w);
  const _remove = w.removeEventListener.bind(w);
  const _post = w.postMessage.bind(w);
  const _rand = crypto.getRandomValues.bind(crypto);
  const _DOMException = DOMException;
  const _AbortController = AbortController;
  const _setTimeout = w.setTimeout.bind(w);
  const _clearTimeout = w.clearTimeout.bind(w);

  const shim = installShim({
    credProto,
    pkc: PublicKeyCredential as unknown as Record<string, unknown>,
    protos: {
      credential: PublicKeyCredential.prototype,
      attestation: typeof AuthenticatorAttestationResponse === "undefined" ? null : AuthenticatorAttestationResponse.prototype,
      assertion: typeof AuthenticatorAssertionResponse === "undefined" ? null : AuthenticatorAssertionResponse.prototype,
    },
    makeError: (name, message) => new _DOMException(message, name),
    newAbortController: () => new _AbortController(),
    setTimeout: (fn, ms) => _setTimeout(fn, ms),
    clearTimeout: (t) => _clearTimeout(t as number),
    random: () => {
      const b = _rand(new Uint8Array(12));
      let s = "";
      for (const x of b) s += x.toString(16).padStart(2, "0");
      return s;
    },
  });

  // Take the first valid handover, then stop listening. Works whichever script runs first: we also say hello.
  const onMessage = (e: MessageEvent): void => {
    const d = e.data as { keyletPort?: unknown } | null;
    if (e.source !== w || !d || typeof d !== "object" || typeof d.keyletPort !== "string" || e.ports.length !== 1) return;
    _remove("message", onMessage);
    const port = e.ports[0] as MessagePort;
    shim.attach(port as unknown as PortLike);
    port.postMessage({ k: "ready", nonce: d.keyletPort });
  };
  _add("message", onMessage);
  _post({ keyletHello: 1 }, "*");
})();

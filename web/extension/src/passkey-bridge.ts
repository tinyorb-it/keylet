// ISOLATED-world content script at document_start (all frames). Owns the MessageChannel to the MAIN-world shim and
// relays its requests to the background. It has no DOM logic: detection etc. stays in content.ts at document_idle.
// The nonce only pairs a handover with its "ready" reply; page script can read it (see passkey-shim.ts for the trust model).
import type { Outcome } from "./passkey/wire.ts";

(() => {
  if (typeof chrome === "undefined" || !chrome.runtime?.id) return;
  let confirmed = false;
  let attempts = 0;
  const nonces = new Set<string>();
  const live = new Map<string, MessagePort>(); // rids whose outcome we are waiting for, and the port they came on

  // A stray "hello" must not kill a working channel, so earlier ports stay open; each request is answered on its own port.
  function handover(): void {
    if (attempts++ >= 4) return;
    const ch = new MessageChannel();
    const nonce = Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, "0")).join("");
    nonces.add(nonce);
    ch.port1.onmessage = (e) => onShim(e.data, ch.port1);
    window.postMessage({ keyletPort: nonce }, "*", [ch.port2]);
  }

  const reply = (rid: string, o: Outcome): void => {
    const port = live.get(rid);
    live.delete(rid);
    try {
      port?.postMessage({ rid, ...o });
    } catch {
      /* port gone */
    }
  };

  function onShim(d: unknown, from: MessagePort): void {
    if (!d || typeof d !== "object") return;
    const m = d as Record<string, unknown>;
    if (m.k === "ready") {
      if (typeof m.nonce === "string" && nonces.has(m.nonce)) confirmed = true;
      return;
    }
    if (typeof m.rid !== "string" || m.rid.length > 64) return;
    const rid = m.rid;
    if (m.k === "abort") {
      live.delete(rid);
      void chrome.runtime.sendMessage({ type: "passkeyAbort", rid }).catch(() => {});
      return;
    }
    if (m.k !== "create" && m.k !== "get") return;
    live.set(rid, from);
    const type = m.k === "create" ? "passkeyCreate" : "passkeyGet";
    void (async () => {
      try {
        const res = (await chrome.runtime.sendMessage({ type, rid, options: m.o, mediation: m.med === "conditional" ? "conditional" : "" })) as
          | { ok: true; data: { pending?: boolean; outcome?: Outcome } }
          | { ok: false }
          | undefined;
        if (!res || !res.ok) return reply(rid, { r: "fallback" });
        if (res.data.outcome) reply(rid, res.data.outcome);
        // otherwise the outcome arrives as a passkeyDone message
      } catch {
        reply(rid, { r: "fallback" }); // extension reloaded or unreachable: the browser handles it
      }
    })();
  }

  chrome.runtime.onMessage.addListener((msg: unknown, sender) => {
    if (sender.id !== chrome.runtime.id || sender.tab || !msg || typeof msg !== "object") return false;
    const m = msg as { type?: unknown; rid?: unknown; outcome?: unknown };
    if (m.type === "passkeyDone" && typeof m.rid === "string" && live.has(m.rid) && m.outcome && typeof m.outcome === "object") {
      reply(m.rid, m.outcome as Outcome);
    }
    return false;
  });

  addEventListener("message", (e) => {
    const d = e.data as { keyletHello?: unknown } | null;
    if (e.source === window && d && typeof d === "object" && d.keyletHello === 1 && !confirmed) handover();
  });
  handover();
})();

// Background half of passkeys (ADR 0006 §7): validates requests relayed by the content script, builds clientDataJSON from
// the sender's origins, runs the prompt/conditional flows and calls the app. No secrets are kept or logged: only
// options, titles and credential ids, in memory.
import { cdjB64u, buildClientDataJSON, secureOrigin, sha256B64u } from "./passkey/cdj.ts";
import { PendingRegistry } from "./passkey/pending.ts";
import { parseCreate, parseGet, rpIdMatchesHost } from "./passkey/wire.ts";
import type { CreateOptsWire, GetOptsWire, Outcome } from "./passkey/wire.ts";
import type { PasskeyInfo, PasskeyRow, Phase, ToContent } from "./types.ts";

export class PkError extends Error {
  code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

export interface PkDeps {
  request(op: string, args?: Record<string, unknown>, timeout?: number): Promise<Record<string, unknown>>;
  phase(): Phase;
  refresh(): Promise<void>;
  newToken(): string;
  sendToFrame(tabId: number, frameId: number, msg: ToContent): Promise<void>;
  launchApp(): Promise<void>;
  now?(): number;
}

interface Candidate extends PasskeyRow {
  credential_id: string;
}
interface Req {
  rid: string;
  kind: "create" | "get";
  tabId: number;
  frameId: number;
  frameOrigin: string;
  topOrigin: string;
  rpId: string;
  cdj: string;
  hash: string;
  create?: CreateOptsWire;
  get?: GetOptsWire;
  candidates?: Candidate[];
}
interface Prompt extends Req {
  token: string;
  seen: boolean;
  timers: ReturnType<typeof setTimeout>[];
}

const TTL = 5 * 60_000;
const REQ_MS = 15_000;
const NOT_ALLOWED: Outcome = { r: "error", name: "NotAllowedError" };

const rec = (v: unknown): Record<string, unknown> => (v && typeof v === "object" ? (v as Record<string, unknown>) : {});
const s = (v: unknown, max = 8192): string => {
  if (typeof v !== "string" || v.length > max) throw new PkError("bad_request");
  return v;
};

/** App error code -> DOMException name (ADR 0006 §7). */
export function errName(code: string, rpIdOk: boolean): string {
  switch (code) {
    case "not_found":
    case "no_match":
    case "denied":
    case "busy":
    case "locked":
      return "NotAllowedError";
    case "bad_request":
      return rpIdOk ? "NotSupportedError" : "SecurityError";
    case "exists":
      return "InvalidStateError";
    default:
      return "UnknownError";
  }
}

export function createPasskeyBg(d: PkDeps) {
  const now = d.now ?? Date.now;
  const prompts = new Map<string, Prompt>();
  const byTab = new Map<number, string>();
  const conditional = new PendingRegistry<Req>(now, TTL);

  const deliver = (r: Req, outcome: Outcome): void => {
    void d.sendToFrame(r.tabId, r.frameId, { type: "passkeyDone", rid: r.rid, outcome }).catch(() => {});
  };
  const hostOf = (origin: string): string => new URL(origin).hostname;

  function dropPrompt(p: Prompt, closeFrame: boolean): void {
    for (const t of p.timers) clearTimeout(t);
    prompts.delete(p.token);
    if (byTab.get(p.tabId) === p.token) byTab.delete(p.tabId);
    if (closeFrame) void d.sendToFrame(p.tabId, 0, { type: "closePasskey", token: p.token }).catch(() => {});
  }
  function endPrompt(p: Prompt, outcome: Outcome, closeFrame = true): void {
    deliver(p, outcome);
    dropPrompt(p, closeFrame);
  }

  async function fetchCandidates(r: Req): Promise<Candidate[]> {
    const g = r.get!;
    const res = await d.request(
      "passkey_candidates",
      { origin: r.frameOrigin, top_origin: r.topOrigin, rp_id: r.rpId, allow_credentials: g.allow },
      REQ_MS,
    );
    const items = Array.isArray(res.items) ? res.items : [];
    const out: Candidate[] = [];
    for (const it of items.slice(0, 50)) {
      const o = rec(it);
      if (typeof o.item_id === "string" && typeof o.credential_id === "string") {
        out.push({
          item_id: o.item_id,
          credential_id: o.credential_id,
          title: String(o.title ?? "").slice(0, 200),
          user_name: String(o.user_name ?? "").slice(0, 200),
        });
      }
    }
    return out;
  }

  async function showPrompt(r: Req): Promise<{ pending: true } | { outcome: Outcome }> {
    const old = byTab.get(r.tabId);
    const oldP = old ? prompts.get(old) : undefined;
    if (oldP) endPrompt(oldP, NOT_ALLOWED, false); // one prompt per tab: the newer request wins
    const token = d.newToken();
    const p: Prompt = { ...r, token, seen: false, timers: [] };
    prompts.set(token, p);
    byTab.set(r.tabId, token);
    try {
      await d.sendToFrame(r.tabId, 0, { type: "showPasskey", token });
    } catch {
      dropPrompt(p, false);
      return { outcome: { r: "fallback" } };
    }
    p.timers.push(setTimeout(() => endPrompt(p, NOT_ALLOWED), TTL));
    // An iframe the page's CSP blocks never asks for its info: let the browser handle it instead of hanging.
    p.timers.push(setTimeout(() => !p.seen && prompts.has(token) && endPrompt(p, { r: "fallback" }), 6000));
    return { pending: true };
  }

  async function begin(
    kind: "create" | "get",
    req: { rid: unknown; options: unknown; mediation: unknown },
    tabId: number,
    frameId: number,
    frameOrigin: string,
    topOrigin: string,
  ): Promise<{ pending: true } | { outcome: Outcome }> {
    const rid = s(req.rid, 64);
    if (!secureOrigin(frameOrigin) || !secureOrigin(topOrigin)) return { outcome: NOT_ALLOWED };
    const isCond = req.mediation === "conditional";
    let create: CreateOptsWire | undefined;
    let get: GetOptsWire | undefined;
    try {
      if (kind === "create") create = parseCreate(req.options);
      else get = parseGet(req.options);
    } catch {
      return { outcome: { r: "fallback" } }; // the browser reports the malformed request
    }
    if (kind === "create" && isCond) return { outcome: { r: "fallback" } };
    const rpId = (create ? create.rp.id : get!.rpId) ?? hostOf(frameOrigin);
    const challenge = (create ?? get!).challenge;
    const cdj = buildClientDataJSON(kind === "create" ? "webauthn.create" : "webauthn.get", challenge, frameOrigin, topOrigin);
    const r: Req = { rid, kind, tabId, frameId, frameOrigin, topOrigin, rpId, cdj, hash: await sha256B64u(cdj), create, get };

    if (isCond) {
      conditional.register(tabId, frameId, rid, r);
      return { pending: true };
    }
    await d.refresh();
    const ph = d.phase();
    if (ph === "unpaired" || ph === "pairing") return { outcome: { r: "fallback" } };
    if (kind === "get") {
      if (ph === "noapp") return { outcome: { r: "fallback" } };
      if (ph === "ready") {
        try {
          r.candidates = await fetchCandidates(r);
        } catch (e) {
          if (!(e instanceof Error && (e as { code?: string }).code === "locked")) return { outcome: { r: "fallback" } };
        }
        if (r.candidates && r.candidates.length === 0) return { outcome: { r: "fallback" } };
      }
    }
    return showPrompt(r);
  }

  return {
    /** passkeyCreate / passkeyGet / passkeyAbort from a content script. */
    async content(
      req: { type: string; rid?: unknown; options?: unknown; mediation?: unknown },
      tabId: number,
      frameId: number,
      frameOrigin: string,
      topOrigin: string,
    ): Promise<unknown> {
      if (req.type === "passkeyAbort") {
        const rid = s(req.rid, 64);
        conditional.remove(tabId, frameId, rid);
        for (const p of [...prompts.values()]) if (p.tabId === tabId && p.frameId === frameId && p.rid === rid) dropPrompt(p, true);
        return {};
      }
      return begin(req.type === "passkeyCreate" ? "create" : "get", { rid: req.rid, options: req.options, mediation: req.mediation }, tabId, frameId, frameOrigin, topOrigin);
    },

    // ---- the prompt iframe
    prompt(token: string, tabId: number | undefined, frameId: number | undefined): Prompt {
      const p = prompts.get(s(token, 64));
      // The prompt is always an iframe (never frame 0) in the tab it was opened for; the token is the secret.
      if (!p || tabId !== p.tabId || frameId === undefined || frameId === 0) throw new PkError("denied");
      return p;
    },
    async info(p: Prompt): Promise<PasskeyInfo> {
      p.seen = true;
      const base = { kind: p.kind, host: p.rpId, candidates: [] as PasskeyRow[] };
      const ph = d.phase();
      const view = ph === "ready" ? "ready" : ph === "locked" ? "locked" : "noapp";
      if (p.kind === "create") {
        const c = p.create!;
        return { ...base, view, rpName: c.rp.name.slice(0, 100), userName: (c.user.displayName || c.user.name).slice(0, 100) };
      }
      if (view !== "ready") return { ...base, view };
      try {
        p.candidates = await fetchCandidates(p);
      } catch (e) {
        const code = (e as { code?: string }).code;
        return { ...base, view: code === "locked" ? "locked" : "noapp" };
      }
      return { ...base, view: p.candidates.length ? "ready" : "empty", candidates: p.candidates.map(({ item_id, title, user_name }) => ({ item_id, title, user_name })) };
    },
    async choose(p: Prompt, id: string | undefined): Promise<Record<string, never>> {
      const rpIdOk = rpIdMatchesHost(p.rpId, hostOf(p.frameOrigin));
      try {
        if (p.kind === "create") {
          const c = p.create!;
          const r = await d.request(
            "passkey_create",
            {
              origin: p.frameOrigin,
              top_origin: p.topOrigin,
              rp: { id: p.rpId, name: c.rp.name },
              user: { id: c.user.id, name: c.user.name, display_name: c.user.displayName },
              algorithms: c.algs,
              client_data_hash: p.hash,
              exclude_credentials: c.exclude,
              uv_required: c.uv === "required",
            },
            REQ_MS,
          );
          endPrompt(p, {
            r: "ok",
            kind: "create",
            w: {
              id: s(r.credential_id),
              cdj: cdjB64u(p.cdj),
              ao: s(r.attestation_object, 65536),
              ad: s(r.authenticator_data),
              spki: s(r.public_key_spki_der),
              alg: Number(r.algorithm),
              credProps: c.credProps,
            },
          });
        } else {
          const r = await d.request(
            "passkey_get",
            {
              origin: p.frameOrigin,
              top_origin: p.topOrigin,
              rp_id: p.rpId,
              item_id: s(id, 128),
              client_data_hash: p.hash,
              uv_required: p.get!.uv === "required",
            },
            REQ_MS,
          );
          endPrompt(p, getOutcome(r, p.cdj));
        }
      } catch (e) {
        const code = e instanceof PkError ? e.code : String((e as { code?: unknown })?.code ?? "error");
        if (code === "locked" || code === "noapp" || code === "disconnected" || code === "timeout") throw new PkError(code); // prompt stays
        const security = (e as { security?: unknown })?.security === true; // the app says the RP check failed in core
        endPrompt(p, { r: "error", name: errName(code, rpIdOk && !security) }, false);
        throw new PkError(code);
      }
      return {};
    },
    other(p: Prompt): Record<string, never> {
      endPrompt(p, { r: "fallback" });
      return {};
    },
    cancel(p: Prompt): Record<string, never> {
      endPrompt(p, NOT_ALLOWED);
      return {};
    },
    async unlock(): Promise<Record<string, never>> {
      await d.request("unlock");
      return {};
    },
    async launch(): Promise<Record<string, never>> {
      await d.launchApp().catch(() => {});
      await d.refresh();
      return {};
    },

    // ---- the inline menu (conditional mediation)
    /** Passkey rows for the frame's newest conditional request. Only with a ready session; never throws. */
    async menuPasskeys(tabId: number, frameId: number): Promise<PasskeyRow[]> {
      const e = conditional.latest(tabId, frameId);
      if (!e || d.phase() !== "ready") return [];
      try {
        e.data.candidates = await fetchCandidates(e.data);
      } catch {
        return [];
      }
      return e.data.candidates.map(({ item_id, title, user_name }) => ({ item_id, title, user_name }));
    },
    async menuChoose(tabId: number, frameId: number, id: string): Promise<Record<string, never>> {
      const e = conditional.latest(tabId, frameId);
      if (!e) throw new PkError("denied");
      const r = e.data;
      if (!r.candidates?.some((c) => c.item_id === id)) throw new PkError("denied"); // must be one we offered
      const res = await d.request(
        "passkey_get",
        {
          origin: r.frameOrigin,
          top_origin: r.topOrigin,
          rp_id: r.rpId,
          item_id: id,
          client_data_hash: r.hash,
          uv_required: r.get!.uv === "required",
        },
        REQ_MS,
      );
      conditional.remove(tabId, frameId, r.rid);
      deliver(r, getOutcome(res, r.cdj));
      return {};
    },

    /** Navigation or tab close: nothing from the old page may complete. */
    clearTab(tabId: number): void {
      conditional.clearTab(tabId);
      const t = byTab.get(tabId);
      const p = t ? prompts.get(t) : undefined;
      if (p) dropPrompt(p, false);
    },
    _prompts: prompts,
    _conditional: conditional,
  };
}

function getOutcome(r: Record<string, unknown>, cdj: string): Outcome {
  const w = { id: s(r.credential_id), cdj: cdjB64u(cdj), ad: s(r.authenticator_data), sig: s(r.signature) } as {
    id: string; cdj: string; ad: string; sig: string; uh?: string;
  };
  if (typeof r.user_handle === "string" && r.user_handle) w.uh = r.user_handle.slice(0, 256);
  return { r: "ok", kind: "get", w };
}

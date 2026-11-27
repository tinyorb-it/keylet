// The MAIN-world logic behind navigator.credentials.create/get, with every global injected so node tests can drive it.
// Only `publicKey` requests are intercepted; everything else (and every failure to reach the extension) goes to the
// browser's own function. See ADR 0006 §7 and passkey-shim.ts for the trust model.
import { encodeCreate, encodeGet } from "./wire.ts";
import type { CreateOptsWire, GetOptsWire, Outcome } from "./wire.ts";
import { buildCreateCredential, buildGetCredential } from "./result.ts";
import type { Protos } from "./result.ts";

export interface PortLike {
  postMessage(m: unknown): void;
  onmessage: ((e: { data: unknown }) => void) | null;
}
type Fn = (this: unknown, ...a: unknown[]) => unknown;
export interface ShimGlobals {
  /** The object that owns create/get (CredentialsContainer.prototype). */
  credProto: { create: Fn; get: Fn };
  /** PublicKeyCredential, if present. */
  pkc?: Record<string, unknown>;
  protos: Protos;
  makeError(name: string, message: string): unknown;
  newAbortController(): AbortController;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(t: unknown): void;
  random(): string;
}

const NAMES = new Set(["NotAllowedError", "SecurityError", "NotSupportedError", "InvalidStateError", "AbortError", "UnknownError", "ConstraintError"]);
const MAX_WAIT = 290_000;
const _defProp = Object.defineProperty;

export function installShim(g: ShimGlobals): { attach(port: PortLike): void; originals: { create: Fn; get: Fn; uvpaa?: unknown; cond?: unknown } } {
  const origCreate = g.credProto.create;
  const origGet = g.credProto.get;
  const originals = { create: origCreate, get: origGet, uvpaa: g.pkc?.isUserVerifyingPlatformAuthenticatorAvailable, cond: g.pkc?.isConditionalMediationAvailable };
  let port: PortLike | null = null;
  const pending = new Map<string, (o: Outcome) => void>();

  const post = (m: unknown): boolean => {
    try {
      port!.postMessage(m);
      return true;
    } catch {
      return false;
    }
  };

  function start(kind: "create" | "get", self: unknown, args: unknown[], orig: Fn, enc: CreateOptsWire | GetOptsWire, options: Record<string, unknown>): unknown {
    const signal = options.signal as AbortSignal | undefined;
    const conditional = kind === "get" && options.mediation === "conditional";
    if (signal?.aborted) return Promise.reject(signal.reason ?? g.makeError("AbortError", "aborted"));
    return new Promise((resolve, reject) => {
      const rid = g.random();
      let done = false;
      let timer: unknown;
      let onAbort: (() => void) | undefined;
      let nativeAc: AbortController | undefined;
      const finish = (): void => {
        done = true;
        pending.delete(rid);
        g.clearTimeout(timer);
        if (signal && onAbort) signal.removeEventListener("abort", onAbort);
      };
      const toOrig = (): void => {
        try {
          Promise.resolve(orig.apply(self, args)).then(resolve, reject);
        } catch (e) {
          reject(e);
        }
      };

      if (conditional) {
        // The browser keeps its own conditional request (native autofill); ours resolves first if the user picks Keylet.
        nativeAc = g.newAbortController();
        const nac = nativeAc;
        if (signal) {
          onAbort = () => nac.abort(signal.reason);
          signal.addEventListener("abort", onAbort, { once: true });
        }
        let native: Promise<unknown>;
        try {
          native = Promise.resolve(orig.call(self, { ...(args[0] as object), signal: nac.signal }, ...args.slice(1)));
        } catch (e) {
          reject(e);
          return;
        }
        native.then(
          (v) => {
            if (done) return;
            finish();
            post({ k: "abort", rid });
            resolve(v);
          },
          (e) => {
            if (done) return; // our own abort after Keylet answered
            finish();
            post({ k: "abort", rid });
            reject(e);
          },
        );
        pending.set(rid, (o) => {
          if (done || o.r !== "ok" || o.kind !== "get") return; // errors/fallback: the native request carries on
          finish();
          let cred: object;
          try {
            cred = buildGetCredential(o.w, g.protos);
          } catch {
            return;
          }
          nac.abort();
          resolve(cred);
        });
      } else {
        const t = typeof options.timeout === "number" && options.timeout > 0 ? Math.min(options.timeout, MAX_WAIT) : MAX_WAIT;
        timer = g.setTimeout(() => {
          if (done) return;
          finish();
          post({ k: "abort", rid });
          reject(g.makeError("NotAllowedError", "The operation timed out or was not allowed."));
        }, t);
        if (signal) {
          onAbort = () => {
            if (done) return;
            finish();
            post({ k: "abort", rid });
            reject(signal.reason ?? g.makeError("AbortError", "aborted"));
          };
          signal.addEventListener("abort", onAbort, { once: true });
        }
        pending.set(rid, (o) => {
          if (done) return;
          finish();
          if (o.r === "fallback") return toOrig();
          if (o.r === "error") return reject(g.makeError(NAMES.has(o.name) ? o.name : "UnknownError", "The operation was not allowed."));
          try {
            resolve(o.kind === "create" ? buildCreateCredential(o.w, g.protos) : buildGetCredential(o.w, g.protos));
          } catch {
            reject(g.makeError("UnknownError", "Unexpected response."));
          }
        });
      }

      if (!post({ k: kind, rid, o: enc, med: conditional ? "conditional" : "" })) {
        const was = done;
        finish();
        if (conditional) return; // native request already running
        if (!was) toOrig();
      }
    });
  }

  function wrap(kind: "create" | "get", orig: Fn): Fn {
    return function (this: unknown, ...args: unknown[]): unknown {
      let enc: CreateOptsWire | GetOptsWire | null;
      let options: Record<string, unknown>;
      try {
        const o = args[0];
        if (!port || !o || typeof o !== "object") return orig.apply(this, args);
        options = o as Record<string, unknown>;
        const pk = options.publicKey;
        if (pk === undefined || pk === null || typeof pk !== "object") return orig.apply(this, args);
        enc = kind === "create" ? encodeCreate(pk) : encodeGet(pk);
        if (kind === "create" && options.mediation === "conditional") enc = null;
      } catch {
        return orig.apply(this, args); // malformed: the browser raises the right error
      }
      if (!enc) return orig.apply(this, args);
      return start(kind, this, args, orig, enc, options);
    };
  }

  const def = (o: object, k: string, v: unknown): void => {
    _defProp(o, k, { value: v, writable: true, configurable: true, enumerable: false });
  };
  def(g.credProto, "create", wrap("create", origCreate));
  def(g.credProto, "get", wrap("get", origGet));
  if (g.pkc) {
    // Keylet is a platform authenticator with user verification and passkey autofill.
    def(g.pkc, "isUserVerifyingPlatformAuthenticatorAvailable", () => Promise.resolve(true));
    def(g.pkc, "isConditionalMediationAvailable", () => Promise.resolve(true));
  }

  return {
    originals,
    attach(p: PortLike): void {
      port = p;
      p.onmessage = (e) => {
        const d = e.data as { rid?: unknown } | null;
        if (!d || typeof d !== "object" || typeof d.rid !== "string") return;
        pending.get(d.rid)?.(d as unknown as Outcome);
      };
    },
  };
}

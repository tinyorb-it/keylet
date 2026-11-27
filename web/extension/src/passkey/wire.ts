// What crosses MAIN -> ISOLATED -> background (options) and back (outcomes). Binary fields are base64url.
// encode* run in the page's world over untrusted input and throw on anything odd (the shim then calls the original).
// parse* run in the background over what the isolated side relays and are strict.
import { b64uDecode, b64uEncode, toBytes } from "./b64u.ts";

export type UV = "required" | "preferred" | "discouraged";

export interface CreateOptsWire {
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  algs: number[];
  exclude: string[];
  uv: UV;
  credProps: boolean;
}
export interface GetOptsWire {
  challenge: string;
  rpId?: string;
  allow: string[];
  uv: UV;
}

export interface CreateResultWire {
  id: string; // credential id
  cdj: string; // clientDataJSON bytes
  ao: string; // attestationObject
  ad: string; // authenticatorData
  spki: string; // SubjectPublicKeyInfo DER
  alg: number;
  credProps: boolean;
}
export interface GetResultWire {
  id: string;
  cdj: string;
  ad: string;
  sig: string;
  uh?: string; // userHandle, absent when none
}

export type Outcome =
  | { r: "ok"; kind: "create"; w: CreateResultWire }
  | { r: "ok"; kind: "get"; w: GetResultWire }
  | { r: "error"; name: string }
  | { r: "fallback" };

const MAX_LIST = 64;
const str = (v: unknown, max = 1024): string => {
  if (typeof v !== "string" || v.length > max) throw new TypeError("string");
  return v;
};
const bufB64u = (v: unknown, max = 1024): string => {
  const b = toBytes(v);
  if (b.length > max) throw new RangeError("too long");
  return b64uEncode(b);
};
const uvOf = (v: unknown): UV => (v === "required" || v === "discouraged" ? v : "preferred");
const obj = (v: unknown): Record<string, unknown> => {
  if (!v || typeof v !== "object") throw new TypeError("object");
  return v as Record<string, unknown>;
};
function credIds(v: unknown): string[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > MAX_LIST) throw new RangeError("list");
  return v.map((c) => bufB64u(obj(c).id));
}

/** null = not ours (a roaming/cross-platform authenticator was asked for): call the original. */
export function encodeCreate(pk: unknown): CreateOptsWire | null {
  const o = obj(pk);
  const sel = o.authenticatorSelection === undefined ? {} : obj(o.authenticatorSelection);
  if (sel.authenticatorAttachment === "cross-platform") return null;
  const rp = obj(o.rp);
  const user = obj(o.user);
  const params = o.pubKeyCredParams;
  if (!Array.isArray(params) || params.length > MAX_LIST) throw new TypeError("pubKeyCredParams");
  const algs = params.filter((p) => obj(p).type === "public-key").map((p) => Number(obj(p).alg));
  if (algs.some((a) => !Number.isInteger(a))) throw new TypeError("alg");
  const ext = o.extensions === undefined || o.extensions === null ? {} : obj(o.extensions);
  const out: CreateOptsWire = {
    rp: { name: str(rp.name, 256) },
    user: { id: bufB64u(user.id, 64), name: str(user.name, 256), displayName: str(user.displayName ?? "", 256) },
    challenge: bufB64u(o.challenge, 1024),
    algs: algs.length ? algs : [-7, -257],
    exclude: credIds(o.excludeCredentials),
    uv: uvOf(sel.userVerification),
    credProps: ext.credProps === true,
  };
  if (rp.id !== undefined) out.rp.id = str(rp.id, 253);
  return out;
}

export function encodeGet(pk: unknown): GetOptsWire {
  const o = obj(pk);
  const out: GetOptsWire = { challenge: bufB64u(o.challenge, 1024), allow: credIds(o.allowCredentials), uv: uvOf(o.userVerification) };
  if (o.rpId !== undefined) out.rpId = str(o.rpId, 253);
  return out;
}

// ---- background side
const B64U_RE = /^[A-Za-z0-9_-]*$/;
function pb(v: unknown, max: number): string {
  if (typeof v !== "string" || v.length > max || !B64U_RE.test(v)) throw new TypeError("bad b64u");
  b64uDecode(v);
  return v;
}
function plist(v: unknown): string[] {
  if (!Array.isArray(v) || v.length > MAX_LIST) throw new TypeError("list");
  return v.map((x) => pb(x, 2048));
}

export function parseCreate(raw: unknown): CreateOptsWire {
  const o = obj(raw);
  const rp = obj(o.rp);
  const user = obj(o.user);
  if (!Array.isArray(o.algs) || o.algs.length > MAX_LIST || !o.algs.every((a) => Number.isInteger(a))) throw new TypeError("algs");
  const out: CreateOptsWire = {
    rp: { name: str(rp.name, 256) },
    user: { id: pb(user.id, 96), name: str(user.name, 256), displayName: str(user.displayName, 256) },
    challenge: pb(o.challenge, 2048),
    algs: o.algs as number[],
    exclude: plist(o.exclude),
    uv: uvOf(o.uv),
    credProps: o.credProps === true,
  };
  if (rp.id !== undefined) out.rp.id = str(rp.id, 253);
  return out;
}
export function parseGet(raw: unknown): GetOptsWire {
  const o = obj(raw);
  const out: GetOptsWire = { challenge: pb(o.challenge, 2048), allow: plist(o.allow), uv: uvOf(o.uv) };
  if (o.rpId !== undefined) out.rpId = str(o.rpId, 253);
  return out;
}

/** The RP ID must equal the origin's host or be a parent domain of it (core re-checks; this only picks the error name). */
export function rpIdMatchesHost(rpId: string, host: string): boolean {
  if (!rpId || !host) return false;
  return host === rpId || (host.endsWith("." + rpId) && rpId.includes("."));
}

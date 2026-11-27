// Builds the PublicKeyCredential-shaped objects the shim hands to the page (WebAuthn L3, ADR 0006 §7).
import { b64uDecode, toArrayBuffer } from "./b64u.ts";
import type { CreateResultWire, GetResultWire } from "./wire.ts";

export interface Protos {
  credential?: object | null;
  attestation?: object | null;
  assertion?: object | null;
}
const _defProp = Object.defineProperty;
const _setProto = Object.setPrototypeOf;

function getter(o: object, k: string, fn: () => unknown): void {
  _defProp(o, k, { get: fn, enumerable: true, configurable: true });
}
function method(o: object, k: string, fn: (...a: never[]) => unknown): void {
  _defProp(o, k, { value: fn, enumerable: false, writable: true, configurable: true });
}
/** A getter that always returns the same ArrayBuffer, like the native ones. */
function bufGetter(o: object, k: string, b64: string): void {
  let buf: ArrayBuffer | undefined;
  getter(o, k, () => (buf ??= toArrayBuffer(b64uDecode(b64))));
}
function proto<T extends object>(o: T, p: object | null | undefined): T {
  return p ? (_setProto(o, p) as T) : o;
}

function base(id: string, protos: Protos, response: object, extResults: () => object, json: () => object): object {
  const cred = proto({}, protos.credential);
  getter(cred, "id", () => id);
  bufGetter(cred, "rawId", id);
  getter(cred, "type", () => "public-key");
  getter(cred, "authenticatorAttachment", () => "platform");
  getter(cred, "response", () => response);
  method(cred, "getClientExtensionResults", extResults);
  method(cred, "toJSON", json);
  return cred;
}

export function buildCreateCredential(w: CreateResultWire, protos: Protos): object {
  const ext = (): object => (w.credProps ? { credProps: { rk: true } } : {});
  const transports = (): string[] => ["internal", "hybrid"];
  const r = proto({}, protos.attestation);
  bufGetter(r, "clientDataJSON", w.cdj);
  bufGetter(r, "attestationObject", w.ao);
  method(r, "getTransports", transports);
  let spki: ArrayBuffer | undefined;
  let ad: ArrayBuffer | undefined;
  method(r, "getPublicKey", () => (spki ??= toArrayBuffer(b64uDecode(w.spki))));
  method(r, "getPublicKeyAlgorithm", () => w.alg);
  method(r, "getAuthenticatorData", () => (ad ??= toArrayBuffer(b64uDecode(w.ad))));
  return base(w.id, protos, r, ext, () => ({
    id: w.id,
    rawId: w.id,
    type: "public-key",
    authenticatorAttachment: "platform",
    response: {
      clientDataJSON: w.cdj,
      authenticatorData: w.ad,
      transports: transports(),
      publicKey: w.spki,
      publicKeyAlgorithm: w.alg,
      attestationObject: w.ao,
    },
    clientExtensionResults: ext(),
  }));
}

export function buildGetCredential(w: GetResultWire, protos: Protos): object {
  const r = proto({}, protos.assertion);
  bufGetter(r, "clientDataJSON", w.cdj);
  bufGetter(r, "authenticatorData", w.ad);
  bufGetter(r, "signature", w.sig);
  let uh: ArrayBuffer | null | undefined;
  getter(r, "userHandle", () => (uh === undefined ? (uh = w.uh ? toArrayBuffer(b64uDecode(w.uh)) : null) : uh));
  return base(w.id, protos, r, () => ({}), () => {
    const response: Record<string, unknown> = { clientDataJSON: w.cdj, authenticatorData: w.ad, signature: w.sig };
    if (w.uh) response.userHandle = w.uh;
    return {
      id: w.id,
      rawId: w.id,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      clientExtensionResults: {},
    };
  });
}


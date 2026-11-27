// base64url (no padding) and BufferSource helpers. Dependency-free: the MAIN-world shim bundles this file, so it
// caches the builtins it needs at load time (document_start), before page script can replace them.
const _btoa = globalThis.btoa.bind(globalThis);
const _atob = globalThis.atob.bind(globalThis);
const _toString = Object.prototype.toString;
const _isView = ArrayBuffer.isView.bind(ArrayBuffer);
const _fromCharCode = String.fromCharCode;
const _U8 = Uint8Array;
const B64U = /^[A-Za-z0-9_-]*$/;

export function b64uEncode(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x2000) s += _fromCharCode.apply(null, bytes.subarray(i, i + 0x2000) as unknown as number[]);
  return _btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(s: string): Uint8Array {
  if (typeof s !== "string" || !B64U.test(s) || s.length % 4 === 1) throw new TypeError("bad base64url");
  const bin = _atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new _U8(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** A copy of the bytes of an ArrayBuffer, TypedArray or DataView (any realm). Anything else throws TypeError. */
export function toBytes(v: unknown): Uint8Array {
  if (_isView(v)) return new _U8(new _U8(v.buffer as ArrayBuffer, v.byteOffset, v.byteLength));
  if (_toString.call(v) === "[object ArrayBuffer]") return new _U8(new _U8(v as ArrayBuffer));
  throw new TypeError("expected a BufferSource");
}

/** A fresh ArrayBuffer holding a copy of the bytes. */
export function toArrayBuffer(b: Uint8Array): ArrayBuffer {
  return new _U8(b).buffer as ArrayBuffer;
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

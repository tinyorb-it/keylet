// ADR 0006 sections 2-3 on WebCrypto, with the hybrid session v2 of ADR 0013 section 4.2
// (X25519 + ML-KEM-768). Runs in a MV3 service worker and in Node 24 (tests).
// No secret is logged. Session keys live only in this module's objects (memory).
//
// ML-KEM-768 is @noble/post-quantum, pinned exactly at 0.7.1 (pure JS; self-audited, no
// independent audit). WebCrypto has no ML-KEM yet. X25519 stays underneath, so a flaw in it
// costs nothing against today's attackers. It is checked against the FIPS 203 ACVP vectors in
// core/vectors/mlkem768-acvp.json (test/mlkem.test.mjs).
//
// The extension speaks only session v2. It never falls back to v1 (ADR 0013 P5-3): an open2
// without a valid kem_ct is a failed handshake.
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

export type Bytes = Uint8Array<ArrayBuffer>;
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

// ---- base64url (no padding) ----
export function b64u(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function unb64u(s: string): Bytes {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad base64url");
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}
export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
export function unhex(h: string): Bytes {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}
export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
export function randomBytes(n: number): Bytes {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}
function utf8(s: string): Bytes {
  return enc.encode(s) as Bytes;
}

// ---- X25519 / HKDF primitives ----
const X25519 = { name: "X25519" } as const;

export async function importPublic(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.length !== 32) throw new Error("bad public key length");
  return subtle.importKey("raw", raw as Bytes, X25519, true, []);
}
export async function exportPublic(pub: CryptoKey): Promise<Bytes> {
  return new Uint8Array(await subtle.exportKey("raw", pub));
}
async function dh(priv: CryptoKey, pubRaw: Uint8Array): Promise<Bytes> {
  const pub = await importPublic(pubRaw);
  const bits = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pub }, priv, 256));
  // Reject the all-zero (small-order) result.
  if (bits.every((b) => b === 0)) throw new Error("bad dh");
  return bits;
}
async function hkdf(salt: Uint8Array, ikm: Uint8Array, info: string, lenBytes: number): Promise<Bytes> {
  const key = await subtle.importKey("raw", ikm as Bytes, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: salt as Bytes, info: utf8(info) },
    key,
    lenBytes * 8,
  );
  return new Uint8Array(bits);
}
async function sha256(data: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await subtle.digest("SHA-256", data as Bytes));
}

// ---- static key in IndexedDB ----
export interface KeyStore {
  get(): Promise<{ privateKey: CryptoKey; publicKey: CryptoKey } | undefined>;
  put(pair: { privateKey: CryptoKey; publicKey: CryptoKey }): Promise<void>;
}
const DB_NAME = "keylet";
const STORE = "keys";
const KEY_ID = "ext-static";

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
export const idbKeyStore: KeyStore = {
  async get() {
    const db = await openDb();
    try {
      return await new Promise((resolve, reject) => {
        const r = db.transaction(STORE, "readonly").objectStore(STORE).get(KEY_ID);
        r.onsuccess = () => resolve(r.result);
        r.onerror = () => reject(r.error);
      });
    } finally {
      db.close();
    }
  },
  async put(pair) {
    const db = await openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put(pair, KEY_ID);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  },
};

export interface StaticKey {
  privateKey: CryptoKey; // non-extractable
  /** E_s, raw 32 bytes */
  publicRaw: Bytes;
}

/** Loads the extension's static X25519 key, generating (non-extractable) on first use. */
export async function loadStaticKey(store: KeyStore = idbKeyStore): Promise<StaticKey> {
  let pair = await store.get();
  if (!pair) {
    pair = (await subtle.generateKey(X25519, false, ["deriveBits"])) as CryptoKeyPair;
    await store.put(pair);
  }
  return { privateKey: pair.privateKey, publicRaw: await exportPublic(pair.publicKey) };
}

// ---- pairing (section 2) ----
/** sas = u32be(HKDF(salt "keylet/v1/ext/pair", ss||E_s||A_s||n_e||n_a, "keylet/v1/ext/sas", 4)) mod 1e6 */
export async function pairSas(
  extPrivate: CryptoKey,
  extPub: Uint8Array,
  appPub: Uint8Array,
  nE: Uint8Array,
  nA: Uint8Array,
): Promise<number> {
  const ss = await dh(extPrivate, appPub);
  const out = await hkdf(utf8("keylet/v1/ext/pair"), concat(ss, extPub, appPub, nE, nA), "keylet/v1/ext/sas", 4);
  ss.fill(0);
  return new DataView(out.buffer).getUint32(0, false) % 1_000_000;
}
/** "123 456" */
export function formatSas(sas: number): string {
  const s = String(sas).padStart(6, "0");
  return `${s.slice(0, 3)} ${s.slice(3)}`;
}

// ---- session (section 3, v2 per ADR 0013 section 4.2) ----
export const DIR_E2A = 1;
export const DIR_A2E = 2;
/** The session protocol version this extension speaks. */
export const SESSION_VERSION = 2;
/** ML-KEM-768 encapsulation key and ciphertext lengths (FIPS 203). */
export const KEM_PK_LEN = 1184;
export const KEM_CT_LEN = 1088;
const LABEL_SESSION = "keylet/v2/ext/session";
const LABEL_KEYS = "keylet/v2/ext/keys";
const LABEL_AAD = "keylet/v2/ext/m";

function nonce(counter: number): Bytes {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setBigUint64(4, BigInt(counter), false);
  return n;
}
function aad(dir: number): Bytes {
  return concat(utf8(LABEL_AAD), Uint8Array.of(dir));
}

export class SessionError extends Error {}

/** AES-256-GCM, strict counters. Any failure poisons the session for good. */
export class Session {
  #send: CryptoKey;
  #recv: CryptoKey;
  #sendCtr = 0;
  #recvCtr = 0;
  #poisoned = false;
  #chain: Promise<unknown> = Promise.resolve();

  constructor(send: CryptoKey, recv: CryptoKey, recvStart = 0) {
    this.#send = send;
    this.#recv = recv;
    this.#recvCtr = recvStart;
  }

  get poisoned(): boolean {
    return this.#poisoned;
  }
  poison(): void {
    this.#poisoned = true;
  }

  /** Seals one e2a message with the next counter. Calls are serialised so counters match send order. */
  seal(plaintext: Uint8Array): Promise<Bytes> {
    return this.#serial(async () => {
      if (this.#sendCtr >= Number.MAX_SAFE_INTEGER) this.poison();
      if (this.#poisoned) throw new SessionError("session poisoned");
      const ctr = this.#sendCtr++;
      try {
        return new Uint8Array(
          await subtle.encrypt(
            { name: "AES-GCM", iv: nonce(ctr), additionalData: aad(DIR_E2A), tagLength: 128 },
            this.#send,
            plaintext as Bytes,
          ),
        );
      } catch {
        this.poison();
        throw new SessionError("seal failed");
      }
    });
  }

  /** Opens one a2e message; the counter is tracked locally, never from the wire. */
  open(ciphertext: Uint8Array): Promise<Bytes> {
    return this.#serial(async () => {
      if (this.#poisoned) throw new SessionError("session poisoned");
      const ctr = this.#recvCtr;
      try {
        const pt = new Uint8Array(
          await subtle.decrypt(
            { name: "AES-GCM", iv: nonce(ctr), additionalData: aad(DIR_A2E), tagLength: 128 },
            this.#recv,
            ciphertext as Bytes,
          ),
        );
        this.#recvCtr = ctr + 1;
        return pt;
      } catch {
        this.poison();
        throw new SessionError("open failed");
      }
    });
  }

  #serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#chain.then(fn, fn);
    this.#chain = run.catch(() => undefined);
    return run;
  }
}

export interface Ephemeral {
  privateKey: CryptoKey;
  publicRaw: Bytes;
}
export async function generateEphemeral(): Promise<Ephemeral> {
  const pair = (await subtle.generateKey(X25519, false, ["deriveBits"])) as CryptoKeyPair;
  return { privateKey: pair.privateKey, publicRaw: await exportPublic(pair.publicKey) };
}

/** The extension's ephemeral ML-KEM-768 key pair for one handshake. Memory only. */
export interface KemKeyPair {
  publicKey: Bytes; // kem_pk, 1184 B
  secretKey: Bytes; // 2400 B, wiped when the handshake finishes
}
/** A fresh pair, or (tests) the pair for a 64-byte FIPS 203 seed d || z. */
export function generateKem(seed?: Uint8Array): KemKeyPair {
  const s = seed ?? randomBytes(64);
  const { publicKey, secretKey } = ml_kem768.keygen(s);
  if (!seed) s.fill(0);
  return { publicKey: publicKey as Bytes, secretKey: secretKey as Bytes };
}

/** Test hook and internal: derives okm (64 bytes) and th from the extension side (v2). */
export async function deriveSessionSecrets(p: {
  staticPrivate: CryptoKey;
  eStatic: Uint8Array; // E_s
  aStatic: Uint8Array; // A_s
  ephPrivate: CryptoKey;
  eEph: Uint8Array; // E_e
  aEph: Uint8Array; // A_e
  n: Uint8Array;
  kemPk: Uint8Array; // kem_pk
  kemCt: Uint8Array; // kem_ct
  ssKem: Uint8Array; // ML-KEM-768 shared secret
}): Promise<{ th: Bytes; okm: Bytes }> {
  if (p.kemPk.length !== KEM_PK_LEN || p.kemCt.length !== KEM_CT_LEN || p.ssKem.length !== 32) {
    throw new Error("bad kem lengths");
  }
  const d1 = await dh(p.ephPrivate, p.aEph); // X25519(e_e, A_e)
  const d2 = await dh(p.ephPrivate, p.aStatic); // X25519(e_e, A_s)
  const d3 = await dh(p.staticPrivate, p.aEph); // X25519(e_s, A_e)
  const ikm = concat(d1, d2, d3, p.ssKem);
  d1.fill(0);
  d2.fill(0);
  d3.fill(0);
  const th = await sha256(concat(utf8(LABEL_SESSION), p.eStatic, p.aStatic, p.eEph, p.aEph, p.n, p.kemPk, p.kemCt));
  const okm = await hkdf(th, ikm, LABEL_KEYS, 64);
  ikm.fill(0);
  return { th, okm };
}

async function aesKey(raw: Uint8Array, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  return subtle.importKey("raw", raw as Bytes, "AES-GCM", false, [usage]);
}

export interface OpenMessage {
  t: "open";
  v: 2;
  ext_pk: string;
  eph: string;
  n: string;
  kem_pk: string;
}
export interface Open2Message {
  t: "open2";
  eph: string;
  kem_ct: string;
  conf: string;
}

/** One handshake attempt: `message` goes to the app; `finish(open2)` verifies conf and returns the Session. */
export class Handshake {
  readonly message: OpenMessage;
  #p: {
    staticKey: StaticKey;
    aStatic: Uint8Array;
    eph: Ephemeral;
    n: Bytes;
    kem: KemKeyPair;
  };
  #used = false;
  constructor(staticKey: StaticKey, aStatic: Uint8Array, eph: Ephemeral, n: Bytes, kem: KemKeyPair) {
    if (kem.publicKey.length !== KEM_PK_LEN) throw new Error("bad kem key");
    this.#p = { staticKey, aStatic, eph, n, kem };
    this.message = {
      t: "open",
      v: SESSION_VERSION,
      ext_pk: b64u(staticKey.publicRaw),
      eph: b64u(eph.publicRaw),
      n: b64u(n),
      kem_pk: b64u(kem.publicKey),
    };
  }

  /**
   * Verifies the app's open2 and returns the session. One attempt per handshake: the ML-KEM
   * secret key is wiped whatever the outcome. An open2 without kem_ct (a v1 answer) fails.
   */
  async finish(open2: Open2Message): Promise<Session> {
    if (this.#used) throw new SessionError("handshake used");
    this.#used = true;
    const { staticKey, aStatic, eph, n, kem } = this.#p;
    let aEph: Bytes, kemCt: Bytes, conf: Bytes;
    try {
      if (
        open2?.t !== "open2" ||
        typeof open2.eph !== "string" ||
        typeof open2.kem_ct !== "string" ||
        typeof open2.conf !== "string"
      ) {
        throw new Error();
      }
      aEph = unb64u(open2.eph);
      kemCt = unb64u(open2.kem_ct);
      conf = unb64u(open2.conf);
      if (aEph.length !== 32 || kemCt.length !== KEM_CT_LEN) throw new Error();
    } catch {
      kem.secretKey.fill(0);
      throw new SessionError("bad open2");
    }
    let okm: Bytes;
    let ssKem: Bytes | undefined;
    try {
      ssKem = ml_kem768.decapsulate(kemCt, kem.secretKey) as Bytes;
      ({ okm } = await deriveSessionSecrets({
        staticPrivate: staticKey.privateKey,
        eStatic: staticKey.publicRaw,
        aStatic,
        ephPrivate: eph.privateKey,
        eEph: eph.publicRaw,
        aEph,
        n,
        kemPk: kem.publicKey,
        kemCt,
        ssKem,
      }));
    } catch {
      throw new SessionError("handshake failed");
    } finally {
      ssKem?.fill(0);
      kem.secretKey.fill(0);
    }
    const kE2a = okm.slice(0, 32);
    const kA2e = okm.slice(32, 64);
    okm.fill(0);
    const sendKey = await aesKey(kE2a, "encrypt");
    const recvKey = await aesKey(kA2e, "decrypt");
    kE2a.fill(0);
    kA2e.fill(0);
    // conf = a2e counter 0 over the empty plaintext; the session then expects counter 1.
    try {
      const pt = await subtle.decrypt(
        { name: "AES-GCM", iv: nonce(0), additionalData: aad(DIR_A2E), tagLength: 128 },
        recvKey,
        conf as Bytes,
      );
      if (pt.byteLength !== 0) throw new Error("conf not empty");
    } catch {
      throw new SessionError("conf mismatch");
    }
    return new Session(sendKey, recvKey, 1);
  }
}

/** Starts a handshake with fresh ephemeral key and nonce unless supplied (tests). */
export async function beginHandshake(
  staticKey: StaticKey,
  aStatic: Uint8Array,
  opts?: { eph?: Ephemeral; n?: Bytes; kem?: KemKeyPair },
): Promise<Handshake> {
  return new Handshake(
    staticKey,
    aStatic,
    opts?.eph ?? (await generateEphemeral()),
    opts?.n ?? randomBytes(16),
    opts?.kem ?? generateKem(),
  );
}

/** A frame on the wire: {"t":"m","d":b64u(ct||tag)} */
export interface Frame {
  t: "m";
  d: string;
}
export async function sealFrame(session: Session, msg: unknown): Promise<Frame> {
  return { t: "m", d: b64u(await session.seal(utf8(JSON.stringify(msg)))) };
}
export async function openFrame(session: Session, frame: Frame): Promise<unknown> {
  if (frame.t !== "m" || typeof frame.d !== "string") {
    session.poison();
    throw new SessionError("bad frame");
  }
  let ct: Bytes;
  try {
    ct = unb64u(frame.d);
  } catch {
    session.poison();
    throw new SessionError("bad frame");
  }
  const pt = await session.open(ct);
  try {
    return JSON.parse(new TextDecoder().decode(pt));
  } catch {
    session.poison();
    throw new SessionError("bad json");
  }
}

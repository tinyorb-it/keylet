import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import {
  b64u, unb64u, hex, unhex, concat, pairSas, formatSas, deriveSessionSecrets, Handshake,
  loadStaticKey, sealFrame, openFrame,
} from "../src/crypto.ts";

const subtle = webcrypto.subtle;
const V = JSON.parse(readFileSync(new URL("../../../core/vectors/ext-channel.json", import.meta.url), "utf8"));
const PKCS8 = unhex("302e020100300506032b656e04220420");

async function importPriv(h) {
  const k = await subtle.importKey("pkcs8", concat(PKCS8, unhex(h)), { name: "X25519" }, true, ["deriveBits"]);
  const jwk = await subtle.exportKey("jwk", k);
  return { privateKey: k, publicRaw: unb64u(jwk.x) };
}

async function fixtures() {
  const aS = await importPriv(V.a_s), eS = await importPriv(V.e_s), aE = await importPriv(V.a_e), eE = await importPriv(V.e_e);
  return { aS, eS, aE, eE };
}

test("static and ephemeral public keys", async () => {
  const f = await fixtures();
  assert.equal(hex(f.aS.publicRaw), V.A_s);
  assert.equal(hex(f.eS.publicRaw), V.E_s);
  assert.equal(hex(f.aE.publicRaw), V.A_e);
  assert.equal(hex(f.eE.publicRaw), V.E_e);
});

test("pairing SAS", async () => {
  const f = await fixtures();
  const sas = await pairSas(f.eS.privateKey, f.eS.publicRaw, f.aS.publicRaw, unhex(V.n_e), unhex(V.n_a));
  assert.equal(sas, V.sas);
  assert.equal(formatSas(591034), "591 034");
  assert.equal(formatSas(42), "000 042");
});

async function secrets(f) {
  return deriveSessionSecrets({
    staticPrivate: f.eS.privateKey, eStatic: f.eS.publicRaw, aStatic: f.aS.publicRaw,
    ephPrivate: f.eE.privateKey, eEph: f.eE.publicRaw, aEph: f.aE.publicRaw, n: unhex(V.n),
  });
}

test("th and session keys", async () => {
  const { th, okm } = await secrets(await fixtures());
  assert.equal(hex(th), V.th);
  assert.equal(hex(okm.slice(0, 32)), V.k_e2a);
  assert.equal(hex(okm.slice(32)), V.k_a2e);
});

async function handshake(f, confOverride) {
  const hs = new Handshake({ privateKey: f.eS.privateKey, publicRaw: f.eS.publicRaw }, f.aS.publicRaw,
    { privateKey: f.eE.privateKey, publicRaw: f.eE.publicRaw }, unhex(V.n));
  assert.deepEqual(hs.message, { t: "open", v: 1, ext_pk: b64u(unhex(V.E_s)), eph: b64u(unhex(V.E_e)), n: b64u(unhex(V.n)) });
  return hs.finish({ t: "open2", eph: b64u(f.aE.publicRaw), conf: confOverride ?? b64u(unhex(V.conf)) });
}

test("conf verifies; tampered conf is rejected", async () => {
  const f = await fixtures();
  await handshake(f);
  const bad = unhex(V.conf);
  bad[0] ^= 1;
  await assert.rejects(handshake(f, b64u(bad)));
});

test("frames e2a: seal reproduces vector ciphertexts", async () => {
  const s = await handshake(await fixtures());
  for (const fr of V.frames.filter((x) => x.dir === "e2a")) {
    const ct = await s.seal(unhex(fr.plaintext));
    assert.equal(hex(ct), fr.ciphertext);
  }
});

test("frames a2e: open decrypts vector ciphertexts in order", async () => {
  const s = await handshake(await fixtures());
  for (const fr of V.frames.filter((x) => x.dir === "a2e")) {
    assert.equal(hex(await s.open(unhex(fr.ciphertext))), fr.plaintext);
  }
});

test("replay, reorder and tamper poison the session", async () => {
  const f = await fixtures();
  const a2e = V.frames.filter((x) => x.dir === "a2e");

  let s = await handshake(f);
  await s.open(unhex(a2e[0].ciphertext));
  await assert.rejects(s.open(unhex(a2e[0].ciphertext))); // replay
  assert.ok(s.poisoned);
  await assert.rejects(s.open(unhex(a2e[1].ciphertext))); // poisoned stays dead
  await assert.rejects(s.seal(new Uint8Array(1)));

  s = await handshake(f);
  await assert.rejects(s.open(unhex(a2e[1].ciphertext))); // gap (counter 2 first)

  s = await handshake(f);
  const bad = unhex(a2e[0].ciphertext);
  bad[bad.length - 1] ^= 1;
  await assert.rejects(s.open(bad)); // tamper
  assert.ok(s.poisoned);

  s = await handshake(f);
  const e2a = unhex(V.frames[0].ciphertext);
  await assert.rejects(s.open(e2a)); // wrong direction key/aad
});

test("round trip through JSON frames", async () => {
  const f = await fixtures();
  const a = await handshake(f);
  const frame = await sealFrame(a, { id: 1, op: "status" });
  assert.equal(frame.t, "m");
  const sealed = unb64u(frame.d);
  assert.equal(sealed.length, JSON.stringify({ id: 1, op: "status" }).length + 16);
  await assert.rejects(openFrame(a, { t: "x", d: "" }));
});

test("static key is non-extractable and persisted via the store", async () => {
  let saved;
  const store = { get: async () => saved, put: async (p) => { saved = p; } };
  const k1 = await loadStaticKey(store);
  const k2 = await loadStaticKey(store);
  assert.equal(hex(k1.publicRaw), hex(k2.publicRaw));
  assert.equal(k1.privateKey.extractable, false);
  await assert.rejects(subtle.exportKey("pkcs8", k1.privateKey));
});

test("base64url helpers", () => {
  const b = Uint8Array.of(251, 255, 254, 0, 1);
  assert.equal(b64u(b), "-__-AAE");
  assert.deepEqual([...unb64u("-__-AAE")], [...b]);
  assert.throws(() => unb64u("ab=c"));
});

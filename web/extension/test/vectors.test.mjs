import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import {
  b64u, unb64u, hex, unhex, concat, pairSas, formatSas, deriveSessionSecrets, Handshake,
  loadStaticKey, sealFrame, openFrame, generateKem, beginHandshake, KEM_CT_LEN,
} from "../src/crypto.ts";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

const subtle = webcrypto.subtle;
// Pairing is unchanged (v1 file); sessions are v2 (ADR 0013 section 4.2).
const V1 = JSON.parse(readFileSync(new URL("../../../core/vectors/ext-channel.json", import.meta.url), "utf8"));
const V = JSON.parse(readFileSync(new URL("../../../core/vectors/ext-channel-v2.json", import.meta.url), "utf8"));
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
  assert.equal(V1.a_s, V.a_s);
  assert.equal(V1.e_s, V.e_s);
  const sas = await pairSas(f.eS.privateKey, f.eS.publicRaw, f.aS.publicRaw, unhex(V1.n_e), unhex(V1.n_a));
  assert.equal(sas, V1.sas);
  assert.equal(formatSas(591034), "591 034");
  assert.equal(formatSas(42), "000 042");
});

test("ML-KEM-768 key, ciphertext and shared secret (noble vs the Rust vector)", () => {
  const kem = generateKem(unhex(V.kem_seed));
  assert.equal(hex(kem.publicKey), V.kem_pk);
  // The app's side: encapsulation with the vector's m gives the vector's kem_ct.
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(kem.publicKey, unhex(V.m));
  assert.equal(hex(cipherText), V.kem_ct);
  assert.equal(hex(sharedSecret), V.ss_mlkem);
  assert.equal(hex(ml_kem768.decapsulate(unhex(V.kem_ct), kem.secretKey)), V.ss_mlkem);
});

async function secrets(f) {
  return deriveSessionSecrets({
    staticPrivate: f.eS.privateKey, eStatic: f.eS.publicRaw, aStatic: f.aS.publicRaw,
    ephPrivate: f.eE.privateKey, eEph: f.eE.publicRaw, aEph: f.aE.publicRaw, n: unhex(V.n),
    kemPk: unhex(V.kem_pk), kemCt: unhex(V.kem_ct), ssKem: unhex(V.ss_mlkem),
  });
}

test("th and session keys", async () => {
  const { th, okm } = await secrets(await fixtures());
  assert.equal(hex(th), V.th);
  assert.equal(hex(okm.slice(0, 32)), V.k_e2a);
  assert.equal(hex(okm.slice(32)), V.k_a2e);
});

function newHandshake(f) {
  return new Handshake({ privateKey: f.eS.privateKey, publicRaw: f.eS.publicRaw }, f.aS.publicRaw,
    { privateKey: f.eE.privateKey, publicRaw: f.eE.publicRaw }, unhex(V.n), generateKem(unhex(V.kem_seed)));
}
function open2(f, over = {}) {
  return { t: "open2", eph: b64u(f.aE.publicRaw), kem_ct: b64u(unhex(V.kem_ct)), conf: b64u(unhex(V.conf)), ...over };
}

async function handshake(f, over) {
  const hs = newHandshake(f);
  assert.deepEqual(hs.message, {
    t: "open", v: 2, ext_pk: b64u(unhex(V.E_s)), eph: b64u(unhex(V.E_e)), n: b64u(unhex(V.n)),
    kem_pk: b64u(unhex(V.kem_pk)),
  });
  return hs.finish(open2(f, over));
}

test("conf verifies; tampered conf is rejected", async () => {
  const f = await fixtures();
  await handshake(f);
  const bad = unhex(V.conf);
  bad[0] ^= 1;
  await assert.rejects(handshake(f, { conf: b64u(bad) }));
});

test("tampered kem_ct fails conf", async () => {
  const f = await fixtures();
  for (const at of [0, 511, KEM_CT_LEN - 1]) {
    const ct = unhex(V.kem_ct);
    ct[at] ^= 0x80;
    await assert.rejects(handshake(f, { kem_ct: b64u(ct) }), /handshake failed|conf mismatch/);
  }
});

test("kem_pk is in the transcript: an app that saw another kem_pk fails conf", async () => {
  // The app answered with the vector's open2, but this handshake sent a different kem_pk.
  const f = await fixtures();
  const seed = unhex(V.kem_seed);
  seed[0] ^= 1;
  const hs = new Handshake({ privateKey: f.eS.privateKey, publicRaw: f.eS.publicRaw }, f.aS.publicRaw,
    { privateKey: f.eE.privateKey, publicRaw: f.eE.publicRaw }, unhex(V.n), generateKem(seed));
  await assert.rejects(hs.finish(open2(f)), /conf mismatch/);
});

test("no fallback to v1: an open2 without kem_ct, or with a wrong-length one, is refused", async () => {
  const f = await fixtures();
  const noCt = open2(f);
  delete noCt.kem_ct;
  await assert.rejects(newHandshake(f).finish(noCt), /bad open2/);
  // The v1 vector's own open2 (a real v1 app answer) is refused too.
  await assert.rejects(newHandshake(f).finish({ t: "open2", eph: b64u(unhex(V1.A_e)), conf: b64u(unhex(V1.conf)) }), /bad open2/);
  const ct = unhex(V.kem_ct);
  for (const bad of [ct.slice(1), concat(ct, Uint8Array.of(0)), new Uint8Array(0)]) {
    await assert.rejects(newHandshake(f).finish(open2(f, { kem_ct: b64u(bad) })), /bad open2/);
  }
  await assert.rejects(newHandshake(f).finish(open2(f, { eph: b64u(new Uint8Array(31)) })), /bad open2/);
  await assert.rejects(newHandshake(f).finish(open2(f, { kem_ct: "!!" })), /bad open2/);
});

test("a v1 conf under v1 keys never verifies as v2 (downgrade by a man in the middle)", async () => {
  // MITM strips kem_pk, gets a v1 open2 from the app (A_e, conf under v1 keys), and adds a
  // kem_ct of its own: the extension's v2 keys don't open the v1 conf.
  const f = await fixtures();
  await assert.rejects(newHandshake(f).finish(open2(f, { conf: b64u(unhex(V1.conf)) })), /conf mismatch/);
});

test("one attempt per handshake; the ML-KEM secret key is wiped", async () => {
  const f = await fixtures();
  const kem = generateKem(unhex(V.kem_seed));
  const hs = new Handshake({ privateKey: f.eS.privateKey, publicRaw: f.eS.publicRaw }, f.aS.publicRaw,
    { privateKey: f.eE.privateKey, publicRaw: f.eE.publicRaw }, unhex(V.n), kem);
  await hs.finish(open2(f));
  assert.ok(kem.secretKey.every((b) => b === 0));
  await assert.rejects(hs.finish(open2(f)), /handshake used/);
});

test("fresh handshakes use fresh ML-KEM keys", async () => {
  const f = await fixtures();
  const a = await beginHandshake(f.eS, f.aS.publicRaw);
  const b = await beginHandshake(f.eS, f.aS.publicRaw);
  assert.equal(unb64u(a.message.kem_pk).length, 1184);
  assert.notEqual(a.message.kem_pk, b.message.kem_pk);
  assert.notEqual(a.message.eph, b.message.eph);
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

  s = await handshake(f);
  await assert.rejects(s.open(unhex(V1.frames.find((x) => x.dir === "a2e").ciphertext))); // a v1 frame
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

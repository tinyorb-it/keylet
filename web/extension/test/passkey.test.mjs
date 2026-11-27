// Passkey pieces (ADR 0006 §7): clientDataJSON bytes, base64url + option encoding, result objects, shim routing, pending registry.
import test from "node:test";
import assert from "node:assert/strict";
import { b64uDecode, b64uEncode } from "../src/passkey/b64u.ts";
import { buildClientDataJSON, cdjB64u, secureOrigin, sha256B64u } from "../src/passkey/cdj.ts";
import { encodeCreate, encodeGet, parseCreate, parseGet, rpIdMatchesHost } from "../src/passkey/wire.ts";
import { buildCreateCredential, buildGetCredential } from "../src/passkey/result.ts";
import { installShim } from "../src/passkey/shim-core.ts";
import { PendingRegistry } from "../src/passkey/pending.ts";
import { errName } from "../src/passkey-bg.ts";

const u8 = (...n) => new Uint8Array(n);

test("clientDataJSON: exact bytes, same-origin and cross-origin", async () => {
  assert.equal(
    buildClientDataJSON("webauthn.create", "AQID", "https://example.com", "https://example.com"),
    '{"type":"webauthn.create","challenge":"AQID","origin":"https://example.com","crossOrigin":false}',
  );
  assert.equal(
    buildClientDataJSON("webauthn.get", "AQID", "https://pay.example.com", "https://shop.example.org"),
    '{"type":"webauthn.get","challenge":"AQID","origin":"https://pay.example.com","crossOrigin":true,"topOrigin":"https://shop.example.org"}',
  );
  const json = buildClientDataJSON("webauthn.get", "AQID", "https://example.com", "https://example.com");
  // SHA-256 over those exact bytes, base64url without padding.
  const expected = b64uEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(json))));
  assert.equal(await sha256B64u(json), expected);
  assert.equal(b64uDecode(cdjB64u(json)).length, new TextEncoder().encode(json).length);
});

test("secureOrigin: https or http://localhost only", () => {
  assert.ok(secureOrigin("https://a.example"));
  assert.ok(secureOrigin("http://localhost:3000"));
  assert.ok(!secureOrigin("http://example.com"));
  assert.ok(!secureOrigin("http://localhost.evil.com"));
  assert.ok(!secureOrigin("null"));
});

test("b64u round trip, no padding, strict decode", () => {
  for (const bytes of [u8(), u8(0xfb), u8(0xff, 0xfe), u8(1, 2, 3), u8(250, 251, 252, 253)]) {
    const s = b64uEncode(bytes);
    assert.match(s, /^[A-Za-z0-9_-]*$/);
    assert.deepEqual([...b64uDecode(s)], [...bytes]);
  }
  assert.equal(b64uEncode(u8(0xfb, 0xff)), "-_8");
  assert.throws(() => b64uDecode("a+b"), TypeError);
  assert.throws(() => b64uDecode("a"), TypeError);
});

test("encodeCreate / encodeGet encode BufferSources and keep the rest", () => {
  const pk = {
    rp: { id: "example.com", name: "Example" },
    user: { id: u8(9, 9).buffer, name: "ann", displayName: "Ann" },
    challenge: u8(1, 2, 3),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "other", alg: 5 }],
    excludeCredentials: [{ type: "public-key", id: new DataView(u8(7, 8).buffer) }],
    authenticatorSelection: { userVerification: "required" },
    extensions: { credProps: true },
  };
  const e = encodeCreate(pk);
  assert.deepEqual(e, {
    rp: { name: "Example", id: "example.com" },
    user: { id: "CQk", name: "ann", displayName: "Ann" },
    challenge: "AQID",
    algs: [-7],
    exclude: ["Bwg"],
    uv: "required",
    credProps: true,
  });
  assert.deepEqual(parseCreate(JSON.parse(JSON.stringify(e))), e);
  assert.equal(encodeCreate({ ...pk, authenticatorSelection: { authenticatorAttachment: "cross-platform" } }), null);
  assert.deepEqual(encodeCreate({ ...pk, pubKeyCredParams: [] }).algs, [-7, -257]);
  assert.throws(() => encodeCreate({ ...pk, challenge: "str" }), TypeError);

  const g = encodeGet({ challenge: u8(4), allowCredentials: [{ type: "public-key", id: u8(1) }] });
  assert.deepEqual(g, { challenge: "BA", allow: ["AQ"], uv: "preferred" });
  assert.deepEqual(parseGet(g), g);
  assert.throws(() => parseGet({ challenge: "a b", allow: [], uv: "x" }), TypeError);
});

test("rpIdMatchesHost and error names", () => {
  assert.ok(rpIdMatchesHost("example.com", "example.com"));
  assert.ok(rpIdMatchesHost("example.com", "login.example.com"));
  assert.ok(!rpIdMatchesHost("example.com", "evilexample.com"));
  assert.ok(!rpIdMatchesHost("com", "example.com"));
  assert.equal(errName("no_match", true), "NotAllowedError");
  assert.equal(errName("bad_request", false), "SecurityError");
  assert.equal(errName("bad_request", true), "NotSupportedError");
  assert.equal(errName("exists", true), "InvalidStateError");
});

class PublicKeyCredential {}
class AuthenticatorAttestationResponse {}
class AuthenticatorAssertionResponse {}
const protos = { credential: PublicKeyCredential.prototype, attestation: AuthenticatorAttestationResponse.prototype, assertion: AuthenticatorAssertionResponse.prototype };

test("create result: WebAuthn L3 shape and toJSON", () => {
  const w = { id: "AQID", cdj: "e30", ao: "o2E", ad: "AAEC", spki: "MFk", alg: -7, credProps: true };
  const c = buildCreateCredential(w, protos);
  assert.ok(c instanceof PublicKeyCredential);
  assert.ok(c.response instanceof AuthenticatorAttestationResponse);
  assert.equal(c.id, "AQID");
  assert.equal(c.type, "public-key");
  assert.equal(c.authenticatorAttachment, "platform");
  assert.deepEqual([...new Uint8Array(c.rawId)], [1, 2, 3]);
  assert.ok(c.rawId instanceof ArrayBuffer);
  assert.equal(c.rawId, c.rawId);
  assert.equal(new TextDecoder().decode(c.response.clientDataJSON), "{}");
  assert.deepEqual(c.response.getTransports(), ["internal", "hybrid"]);
  assert.equal(c.response.getPublicKeyAlgorithm(), -7);
  assert.ok(c.response.getPublicKey() instanceof ArrayBuffer);
  assert.deepEqual([...new Uint8Array(c.response.getAuthenticatorData())], [0, 1, 2]);
  assert.deepEqual(c.getClientExtensionResults(), { credProps: { rk: true } });
  assert.deepEqual(c.toJSON(), {
    id: "AQID",
    rawId: "AQID",
    type: "public-key",
    authenticatorAttachment: "platform",
    response: {
      clientDataJSON: "e30",
      authenticatorData: "AAEC",
      transports: ["internal", "hybrid"],
      publicKey: "MFk",
      publicKeyAlgorithm: -7,
      attestationObject: "o2E",
    },
    clientExtensionResults: { credProps: { rk: true } },
  });
  assert.deepEqual(buildCreateCredential({ ...w, credProps: false }, protos).getClientExtensionResults(), {});
});

test("get result: WebAuthn L3 shape and toJSON", () => {
  const w = { id: "AQID", cdj: "e30", ad: "AAEC", sig: "c2ln", uh: "dXNy" };
  const c = buildGetCredential(w, protos);
  assert.ok(c instanceof PublicKeyCredential);
  assert.ok(c.response instanceof AuthenticatorAssertionResponse);
  assert.equal(new TextDecoder().decode(c.response.userHandle), "usr");
  assert.equal(new TextDecoder().decode(c.response.signature), "sig");
  assert.deepEqual(c.getClientExtensionResults(), {});
  assert.deepEqual(c.toJSON(), {
    id: "AQID",
    rawId: "AQID",
    type: "public-key",
    authenticatorAttachment: "platform",
    response: { clientDataJSON: "e30", authenticatorData: "AAEC", signature: "c2ln", userHandle: "dXNy" },
    clientExtensionResults: {},
  });
  const none = buildGetCredential({ ...w, uh: undefined }, protos);
  assert.equal(none.response.userHandle, null);
  assert.ok(!("userHandle" in none.toJSON().response));
});

// ---- shim routing with a fake navigator
function fakeEnv() {
  const calls = [];
  const credProto = {
    create(...a) { calls.push(["create", this, a]); return Promise.resolve("native-create"); },
    get(...a) { calls.push(["get", this, a]); return new Promise((res, rej) => { a[0]?.signal?.addEventListener("abort", () => rej(new Error("native-aborted"))); }); },
  };
  const pkc = { isUserVerifyingPlatformAuthenticatorAvailable: () => Promise.resolve(false), isConditionalMediationAvailable: () => Promise.resolve(false) };
  let n = 0;
  const timers = [];
  const g = {
    credProto, pkc, protos,
    makeError: (name, message) => Object.assign(new Error(message), { name }),
    newAbortController: () => new AbortController(),
    setTimeout: (fn, ms) => timers.push({ fn, ms }),
    clearTimeout: () => {},
    random: () => `rid${++n}`,
  };
  const sent = [];
  const port = { onmessage: null, postMessage: (m) => sent.push(m) };
  const reply = (m) => port.onmessage({ data: m });
  return { g, calls, sent, port, reply, credProto, pkc, timers };
}
const PK = { challenge: u8(1), rp: { name: "E" }, user: { id: u8(1), name: "a", displayName: "A" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] };
const flush = () => new Promise((r) => setTimeout(r, 0));

test("shim: non-publicKey calls and calls before the channel exists go to the original", async () => {
  const e = fakeEnv();
  const shim = installShim(e.g);
  const self = {};
  assert.equal(await e.credProto.create.call(self, { password: true }), "native-create");
  assert.equal(await e.credProto.create.call(self, undefined), "native-create");
  assert.equal(await e.credProto.create.call(self, { publicKey: PK }), "native-create"); // no port yet
  assert.equal(e.calls.length, 3);
  assert.equal(e.calls[0][1], self);
  shim.attach(e.port);
  assert.equal(await e.credProto.create.call(self, { password: true }), "native-create");
  assert.equal(e.sent.length, 0);
  // malformed publicKey: the browser raises the error
  assert.equal(await e.credProto.create.call(self, { publicKey: { challenge: "x" } }), "native-create");
  assert.equal(e.sent.length, 0);
  assert.equal(await e.pkc.isUserVerifyingPlatformAuthenticatorAvailable(), true);
  assert.equal(await e.pkc.isConditionalMediationAvailable(), true);
  assert.equal(await shim.originals.uvpaa(), false);
});

test("shim: create resolves with Keylet's credential; fallback uses the original options object", async () => {
  const e = fakeEnv();
  installShim(e.g).attach(e.port);
  const opts = { publicKey: PK };
  const p = e.credProto.create.call({}, opts);
  assert.equal(e.sent.length, 1);
  assert.equal(e.sent[0].k, "create");
  assert.equal(e.sent[0].o.challenge, "AQ");
  e.reply({ rid: e.sent[0].rid, r: "ok", kind: "create", w: { id: "AQID", cdj: "e30", ao: "o2E", ad: "AAEC", spki: "MFk", alg: -7, credProps: false } });
  const c = await p;
  assert.equal(c.id, "AQID");
  assert.equal(e.calls.length, 0);

  const p2 = e.credProto.create.call({}, opts);
  e.reply({ rid: e.sent[1].rid, r: "fallback" });
  assert.equal(await p2, "native-create");
  assert.equal(e.calls[0][2][0], opts); // the very same object

  const p3 = e.credProto.create.call({}, opts);
  e.reply({ rid: e.sent[2].rid, r: "error", name: "InvalidStateError" });
  await assert.rejects(p3, (err) => err.name === "InvalidStateError");
  const p4 = e.credProto.create.call({}, opts);
  e.reply({ rid: e.sent[3].rid, r: "error", name: "Bogus" });
  await assert.rejects(p4, (err) => err.name === "UnknownError");
});

test("shim: abort signal rejects and tells the isolated side", async () => {
  const e = fakeEnv();
  installShim(e.g).attach(e.port);
  const ac = new AbortController();
  const p = e.credProto.create.call({}, { publicKey: PK, signal: ac.signal });
  const rid = e.sent[0].rid;
  ac.abort();
  await assert.rejects(p, (err) => err.name === "AbortError");
  assert.deepEqual(e.sent[1], { k: "abort", rid });
  e.reply({ rid, r: "fallback" }); // late reply is ignored
  assert.equal(e.calls.length, 0);
  const done = new AbortController();
  done.abort();
  await assert.rejects(e.credProto.create.call({}, { publicKey: PK, signal: done.signal }), (err) => err.name === "AbortError");
});

test("shim: conditional get keeps the native request; Keylet's answer aborts it and resolves", async () => {
  const e = fakeEnv();
  installShim(e.g).attach(e.port);
  const p = e.credProto.get.call({}, { publicKey: { challenge: u8(1) }, mediation: "conditional" });
  assert.equal(e.calls.length, 1);
  const nativeSignal = e.calls[0][2][0].signal;
  assert.equal(e.calls[0][2][0].mediation, "conditional");
  assert.equal(e.sent[0].med, "conditional");
  assert.equal(nativeSignal.aborted, false);
  e.reply({ rid: e.sent[0].rid, r: "fallback" }); // ignored: native keeps going
  assert.equal(nativeSignal.aborted, false);
  e.reply({ rid: e.sent[0].rid, r: "ok", kind: "get", w: { id: "AQID", cdj: "e30", ad: "AAEC", sig: "c2ln" } });
  const c = await p;
  assert.equal(c.id, "AQID");
  assert.equal(nativeSignal.aborted, true);
  await flush(); // the native rejection from our own abort is swallowed (no unhandled rejection)
});

test("shim: page abort of a conditional request aborts the native one", async () => {
  const e = fakeEnv();
  installShim(e.g).attach(e.port);
  const ac = new AbortController();
  const p = e.credProto.get.call({}, { publicKey: { challenge: u8(1) }, mediation: "conditional", signal: ac.signal });
  ac.abort();
  await assert.rejects(p, /native-aborted/);
  assert.deepEqual(e.sent.at(-1), { k: "abort", rid: e.sent[0].rid });
});

test("pending registry: latest, expiry, remove, clear", () => {
  let t = 0;
  const r = new PendingRegistry(() => t, 1000);
  r.register(1, 0, "a", { n: 1 });
  r.register(1, 0, "b", { n: 2 });
  r.register(2, 0, "c", { n: 3 });
  assert.equal(r.latest(1, 0).rid, "b");
  assert.equal(r.latest(1, 5), undefined);
  assert.ok(r.remove(1, 0, "b"));
  assert.equal(r.latest(1, 0).rid, "a");
  r.clearTab(1);
  assert.equal(r.latest(1, 0), undefined);
  assert.equal(r.latest(2, 0).data.n, 3);
  t = 1001;
  assert.equal(r.latest(2, 0), undefined);
  assert.equal(r.size, 0);
});

// Manual end-to-end test of the extension channel over the real path:
//   this script (acting as the extension) -> keylet-nm (Chrome framing) -> kx.sock -> a running Debug Keylet app.
// Not part of `pnpm test`. Usage:
//   node test/e2e-channel.mjs <path-to-keylet-nm>        run the checks
//   node test/e2e-channel.mjs --print-pub                 print the test extension's public key (b64url) for ext-paired.json
// The app must be a Debug build started with a throwaway vault (--vault-path /private/tmp/... --seed-demo) and
// ext-paired.json in its Application Support must list the pub printed by --print-pub.
import { spawn } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { webcrypto } from "node:crypto";
import { b64u, unb64u, beginHandshake, loadStaticKey, sealFrame, openFrame } from "../src/crypto.ts";

const subtle = webcrypto.subtle;
const PKCS8_X25519 = Buffer.from("302e020100300506032b656e04220420", "hex");
const APP_SUPPORT = join(homedir(), "Library/Containers/app.keylet.Keylet/Data/Library/Application Support");
const DEMO_ORIGIN = "https://mail.acme.example.com";

// A fixed test identity, so the pub can be pre-seeded in ext-paired.json (skipping the pairing dialog).
function testSeed(label) {
  return createHash("sha256").update(label).digest();
}
function x25519Pub(seed) {
  const jwk = createPublicKey(createPrivateKey({ key: Buffer.concat([PKCS8_X25519, seed]), format: "der", type: "pkcs8" })).export({ format: "jwk" });
  return new Uint8Array(Buffer.from(jwk.x, "base64url"));
}
async function memoryStore(seed) {
  const privateKey = await subtle.importKey("pkcs8", Buffer.concat([PKCS8_X25519, seed]), { name: "X25519" }, false, ["deriveBits"]);
  const publicKey = await subtle.importKey("raw", x25519Pub(seed), { name: "X25519" }, true, []);
  return { async get() { return { privateKey, publicKey }; }, async put() {} };
}

if (process.argv[2] === "--print-pub") {
  console.log(b64u(x25519Pub(testSeed("keylet-e2e-paired"))));
  process.exit(0);
}

const nmPath = process.argv[2];
if (!nmPath) {
  console.error("usage: node test/e2e-channel.mjs <path-to-keylet-nm>");
  process.exit(2);
}
const extId = readFileSync(new URL("../extension-id.txt", import.meta.url), "utf8").trim();
// A_s comes from the app's ext-key.bin (the app makes it on first use; an `open` from the test key triggers that).
const keyFile = join(APP_SUPPORT, "ext-key.bin");

let aStatic;
let failures = 0;
function check(name, ok, detail = "") {
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail ? "  -> " + detail : ""}`);
}

// ---- keylet-nm process with Chrome framing (u32 little-endian on this Mac) ----
class Host {
  constructor() {
    this.p = spawn(nmPath, [`chrome-extension://${extId}/`], { stdio: ["pipe", "pipe", "inherit"] });
    this.buf = Buffer.alloc(0);
    this.queue = [];
    this.waiters = [];
    this.exited = false;
    this.p.stdout.on("data", (d) => {
      this.buf = Buffer.concat([this.buf, d]);
      while (this.buf.length >= 4) {
        const n = this.buf.readUInt32LE(0);
        if (this.buf.length < 4 + n) break;
        const msg = JSON.parse(this.buf.subarray(4, 4 + n).toString("utf8"));
        this.buf = this.buf.subarray(4 + n);
        const w = this.waiters.shift();
        if (w) w(msg); else this.queue.push(msg);
      }
    });
    this.p.on("exit", () => { this.exited = true; });
  }
  send(obj) {
    const b = Buffer.from(JSON.stringify(obj));
    const h = Buffer.alloc(4);
    h.writeUInt32LE(b.length, 0);
    this.p.stdin.write(Buffer.concat([h, b]));
  }
  next(ms = 5000) {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    return new Promise((resolve) => {
      const t = setTimeout(() => { this.waiters = this.waiters.filter((w) => w !== done); resolve(undefined); }, ms);
      const done = (m) => { clearTimeout(t); resolve(m); };
      this.waiters.push(done);
    });
  }
  close() { try { this.p.stdin.end(); this.p.kill(); } catch {} }
}

async function openSession(host, staticKey) {
  const hs = await beginHandshake(staticKey, aStatic);
  host.send(hs.message);
  const reply = await host.next();
  if (!reply || reply.t !== "open2") return { reply };
  return { reply, session: await hs.finish(reply) };
}

let rid = 0;
async function call(host, session, op, args = {}) {
  const id = ++rid;
  host.send(await sealFrame(session, { id, op, ...args }));
  const f = await host.next();
  if (!f) return { timeout: true };
  const msg = await openFrame(session, f);
  return msg.id === id ? msg : { unexpected: msg };
}

const staticKey = await loadStaticKey(await memoryStore(testSeed("keylet-e2e-paired")));

// Warm-up on its own connection: the app makes ext-key.bin on first use of the channel.
{
  const w = new Host();
  if (!existsSync(keyFile)) {
    // A v2 open (ADR 0013 section 4.2); A_s is not known yet, so the reply is not checked.
    w.send((await beginHandshake(staticKey, new Uint8Array(32))).message);
    await w.next(1500);
  }
  w.close();
  aStatic = x25519Pub(new Uint8Array(readFileSync(keyFile)));
}

// ---- plaintext host messages ----
{
  const h = new Host();
  h.send({ t: "ping" });
  const r = await h.next();
  check("ping -> pong app:true", r?.t === "pong" && r.app === true, JSON.stringify(r));
  h.close();
}

// ---- unpaired key ----
{
  const h = new Host();
  const other = await loadStaticKey(await memoryStore(testSeed("keylet-e2e-unpaired")));
  const { reply } = await openSession(h, other);
  check('unpaired static key -> {"t":"unpaired"}', reply?.t === "unpaired", JSON.stringify(reply));
  h.close();
}

// ---- paired session ----
const h = new Host();
const { reply, session } = await openSession(h, staticKey);
check("open handshake (open2 conf verified)", !!session, JSON.stringify(reply));
if (!session) { h.close(); process.exit(1); }

const st = await call(h, session, "status");
check("status ok", st.ok === true && typeof st.locked === "boolean" && !!st.app_version, JSON.stringify(st));

const noPassword = (o) => !JSON.stringify(o).toLowerCase().includes("password");

if (st.locked) {
  console.log("NOTE  vault is LOCKED");
  const m = await call(h, session, "matches", { origin: DEMO_ORIGIN });
  check("locked: matches -> err locked", m.ok === false && m.err === "locked", JSON.stringify(m));
} else {
  const m = await call(h, session, "matches", { origin: DEMO_ORIGIN });
  const acme = m.items?.find((i) => i.title === "Acme Mail");
  check("matches(demo origin) finds Acme Mail", m.ok === true && !!acme && acme.has_totp === true, JSON.stringify(m));
  const id = acme?.id;

  const f = await call(h, session, "fill", { item_id: id, origin: DEMO_ORIGIN, frame_origin: DEMO_ORIGIN });
  check("fill -> username + password (+ totp)", f.ok === true && f.username === "sam@example.com" && !!f.password && /^\d{6}$/.test(f.totp ?? ""), JSON.stringify({ ...f, password: f.password ? "<present>" : undefined }));

  const fx = await call(h, session, "fill", { item_id: id, origin: DEMO_ORIGIN, frame_origin: "https://evil.example.com" });
  check("fill with frame_origin mismatch -> denied", fx.ok === false && fx.err === "denied", JSON.stringify(fx));

  const fh = await call(h, session, "fill", { item_id: id, origin: "http://mail.acme.example.com", frame_origin: "http://mail.acme.example.com" });
  check("fill on http origin -> no_match", fh.ok === false && fh.err === "no_match", JSON.stringify(fh));

  const l = await call(h, session, "list");
  check("list: titles only, no password anywhere", l.ok === true && l.items?.length >= 3 && l.items.every((i) => Object.keys(i).sort().join() === "id,title") && noPassword(l), JSON.stringify(l));

  const it = await call(h, session, "item", { item_id: id });
  check("item: details, no password", it.ok === true && it.title === "Acme Mail" && it.item_id === id && noPassword(it), JSON.stringify(it));

  const t = await call(h, session, "totp", { item_id: id });
  check("totp -> code/period/remaining", t.ok === true && /^\d{6}$/.test(t.code) && t.period === 30 && t.remaining >= 0 && t.remaining <= 30, JSON.stringify(t));

  const g = await call(h, session, "generate");
  check("generate -> password", g.ok === true && typeof g.password === "string" && g.password.length >= 8, JSON.stringify({ ...g, password: g.password ? `<${g.password.length} chars>` : undefined }));

  const sc = await call(h, session, "save_check", { origin: "https://new-site.example.org", username: "someone", password: "pw-e2e-1" });
  check("save_check new -> state new", sc.ok === true && sc.state === "new", JSON.stringify(sc));
}
h.close();

// ---- tampered sealed frame closes the connection ----
{
  const h2 = new Host();
  const { session: s2 } = await openSession(h2, staticKey);
  if (!s2) { check("tamper: handshake", false); }
  else {
    const first = await call(h2, s2, "status");
    const frame = await sealFrame(s2, { id: 9001, op: "status" });
    const raw = unb64u(frame.d);
    raw[raw.length - 1] ^= 1; // flip a tag bit
    h2.send({ t: "m", d: b64u(raw) });
    await new Promise((r) => setTimeout(r, 500));
    // The app dropped the connection: keylet-nm reconnects on the next message, so a fresh handshake on the same
    // host process now gets an open2 (on the old, still-open connection an "open" would be an unknown type and close it).
    const again = await openSession(h2, staticKey);
    check("tampered sealed frame closes the connection (fresh open reconnects)", first.ok === true && !!again.session, JSON.stringify(again.reply));
  }
  h2.close();
}

console.log(failures === 0 ? "\nALL PASS" : `\n${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);

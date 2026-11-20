#!/usr/bin/env node
// Encrypts a plain Bitwarden JSON export the way the Bitwarden clients make a
// password-protected export. Dependency-free: node >= 24, node:crypto only.
//
// usage: node gen.mjs <plain.json> <password> <pbkdf2|argon2> [--iterations N] [--memory MiB]
//                     [--parallelism P] [--salt S]
// Prints the protected JSON on stdout.
import {
  argon2Sync,
  createCipheriv,
  createHash,
  createHmac,
  pbkdf2Sync,
  randomBytes,
} from 'node:crypto';
import { readFileSync } from 'node:fs';

const [file, password, kind, ...rest] = process.argv.slice(2);
if (!file || password === undefined || !['pbkdf2', 'argon2'].includes(kind)) {
  console.error('usage: node gen.mjs <plain.json> <password> <pbkdf2|argon2> [--iterations N] [--memory MiB] [--parallelism P] [--salt S]');
  process.exit(2);
}
const opt = (name, def) => {
  const i = rest.indexOf(`--${name}`);
  return i >= 0 ? rest[i + 1] : def;
};

const plain = readFileSync(file);
const salt = opt('salt', randomBytes(16).toString('base64')); // used as its UTF-8 text, not decoded
const pw = Buffer.from(password, 'utf8'); // no normalization
const saltBytes = Buffer.from(salt, 'utf8');

let doc;
let key;
if (kind === 'pbkdf2') {
  const iterations = Number(opt('iterations', '600000'));
  key = pbkdf2Sync(pw, saltBytes, iterations, 32, 'sha256');
  doc = { kdfType: 0, kdfIterations: iterations, kdfMemory: null, kdfParallelism: null };
} else {
  const iterations = Number(opt('iterations', '3'));
  const memory = Number(opt('memory', '64'));
  const parallelism = Number(opt('parallelism', '4'));
  key = argon2Sync('argon2id', {
    message: pw,
    nonce: createHash('sha256').update(saltBytes).digest(),
    parallelism,
    tagLength: 32,
    memory: memory * 1024, // KiB
    passes: iterations,
  });
  doc = { kdfType: 1, kdfIterations: iterations, kdfMemory: memory, kdfParallelism: parallelism };
}

// HKDF-Expand only (RFC 5869 section 2.3), no Extract: T(1) = HMAC(prk, info | 0x01).
const expand = (prk, info) =>
  createHmac('sha256', prk).update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest();
const encKey = expand(key, 'enc');
const macKey = expand(key, 'mac');

// EncString type 2: "2." + b64(iv) | b64(ct) | b64(HMAC(macKey, iv | ct))
const encString = (data) => {
  const iv = randomBytes(16);
  const c = createCipheriv('aes-256-cbc', encKey, iv);
  const ct = Buffer.concat([c.update(data), c.final()]);
  const mac = createHmac('sha256', macKey).update(iv).update(ct).digest();
  return `2.${iv.toString('base64')}|${ct.toString('base64')}|${mac.toString('base64')}`;
};

const out = {
  encrypted: true,
  passwordProtected: true,
  salt,
  ...doc,
  encKeyValidation_DO_NOT_EDIT: encString(randomBytes(32).toString('base64')),
  data: encString(plain),
};
process.stdout.write(JSON.stringify(out, null, 2) + '\n');

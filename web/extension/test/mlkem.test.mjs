// @noble/post-quantum's ML-KEM-768 against the FIPS 203 ACVP vectors that keylet-ext's ml-kem
// also passes (core/vectors/mlkem768-acvp.json; ADR 0013 P5-4). The package is pinned exactly.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { hex, unhex, generateKem, KEM_PK_LEN, KEM_CT_LEN } from "../src/crypto.ts";

const A = JSON.parse(readFileSync(new URL("../../../core/vectors/mlkem768-acvp.json", import.meta.url), "utf8"));
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

test("pinned exactly at 0.7.1", () => {
  assert.equal(pkg.dependencies["@noble/post-quantum"], "0.7.1");
  const installed = JSON.parse(readFileSync(new URL("../node_modules/@noble/post-quantum/package.json", import.meta.url), "utf8"));
  assert.equal(installed.version, "0.7.1");
});

test("lengths", () => {
  assert.equal(ml_kem768.lengths.publicKey, KEM_PK_LEN);
  assert.equal(ml_kem768.lengths.cipherText, KEM_CT_LEN);
});

test("ACVP keyGen (through generateKem)", () => {
  assert.ok(A.keyGen.length > 0);
  for (const t of A.keyGen) {
    const k = generateKem(unhex(t.d + t.z));
    assert.equal(hex(k.publicKey), t.ek, `tc ${t.tcId}`);
    assert.equal(hex(k.secretKey), t.dk, `tc ${t.tcId}`);
  }
});

test("ACVP encapsulation", () => {
  assert.ok(A.encapsulation.length > 0);
  for (const t of A.encapsulation) {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(unhex(t.ek), unhex(t.m));
    assert.equal(hex(cipherText), t.c, `tc ${t.tcId}`);
    assert.equal(hex(sharedSecret), t.k, `tc ${t.tcId}`);
    assert.equal(hex(ml_kem768.decapsulate(unhex(t.c), unhex(t.dk))), t.k, `tc ${t.tcId}`);
  }
});

test("ACVP decapsulation (valid and modified ciphertexts, implicit rejection)", () => {
  assert.ok(A.decapsulation.some((t) => t.valid) && A.decapsulation.some((t) => !t.valid));
  for (const t of A.decapsulation) {
    assert.equal(hex(ml_kem768.decapsulate(unhex(t.c), unhex(t.dk))), t.k, `tc ${t.tcId}`);
  }
});

test("ACVP encapsulation key check: invalid keys are refused", () => {
  assert.ok(A.encapsulationKeyCheck.some((t) => t.valid) && A.encapsulationKeyCheck.some((t) => !t.valid));
  for (const t of A.encapsulationKeyCheck) {
    const run = () => ml_kem768.encapsulate(unhex(t.ek), new Uint8Array(32));
    if (t.valid) run();
    else assert.throws(run, `tc ${t.tcId}`);
  }
});

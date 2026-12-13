// Run with `pnpm run test:unit`. Settings > Browser's note for an extension that must update (ADR 0013 Phase 5b).
import assert from "node:assert/strict";
import { test } from "node:test";
import { UPDATE_EXTENSION_NOTE, pairedDetail } from "./extension.ts";

const seen = (ms: number | null) => (ms ? `t${ms}` : "never");

test("a refused old handshake shows the update note in the warning colour", () => {
  assert.deepEqual(pairedDetail({ pairedAt: 5, lastSeen: null, needsUpdate: true }, seen), {
    detail: "Update the Keylet extension in this browser.",
    warn: true,
  });
  assert.equal(UPDATE_EXTENSION_NOTE, "Update the Keylet extension in this browser.");
});

test("without it (or after a v2 session clears it) the row says when it connected", () => {
  assert.deepEqual(pairedDetail({ pairedAt: 5, lastSeen: 9, needsUpdate: false }, seen), {
    detail: "Connected t5. Last used t9.",
    warn: false,
  });
  assert.deepEqual(pairedDetail({ pairedAt: 5, lastSeen: null, needsUpdate: false }, seen).warn, false);
});

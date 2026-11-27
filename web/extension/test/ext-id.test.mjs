import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { manifestId, extensionId } from "../scripts/ext-id.mjs";

test("manifest key derives the ID in extension-id.txt", () => {
  const txt = readFileSync(new URL("../extension-id.txt", import.meta.url), "utf8").trim();
  assert.match(txt, /^[a-p]{32}$/);
  assert.equal(manifestId(), txt);
});

test("known derivation shape", () => {
  assert.match(extensionId(Buffer.from("x").toString("base64")), /^[a-p]{32}$/);
});

// Recompute the extension ID from the manifest "key" (base64 DER SPKI).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

export function extensionId(keyB64) {
  const der = Buffer.from(keyB64, "base64");
  const hex = createHash("sha256").update(der).digest("hex").slice(0, 32);
  return [...hex].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
}

export function manifestId() {
  const manifest = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));
  return extensionId(manifest.key);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) console.log(manifestId());

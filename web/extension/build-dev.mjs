// Dev harness for the popup: bundles dev/popup-harness.ts into dist-dev/ (never into dist/).
import { build } from "esbuild";
import sveltePlugin from "esbuild-svelte";
import { cpSync, mkdirSync, rmSync } from "node:fs";

rmSync("dist-dev", { recursive: true, force: true });
mkdirSync("dist-dev", { recursive: true });
await build({
  entryPoints: { "popup-harness": "dev/popup-harness.ts" },
  bundle: true,
  platform: "browser",
  target: "chrome133",
  format: "esm",
  outdir: "dist-dev",
  logLevel: "warning",
  plugins: [sveltePlugin({ compilerOptions: { css: "injected" } })],
});
cpSync("dev/popup-harness.html", "dist-dev/popup-harness.html");
cpSync("../ui/src/tokens.css", "dist-dev/tokens.css");
console.log("@keylet/extension: wrote dist-dev/");

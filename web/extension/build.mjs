// Bundles the extension into dist/ (load it unpacked). TypeScript + Svelte 5 via esbuild.
import { build } from "esbuild";
import sveltePlugin from "esbuild-svelte";
import { cpSync, mkdirSync, rmSync } from "node:fs";

rmSync("dist", { recursive: true, force: true });
mkdirSync("dist", { recursive: true });

const common = {
  bundle: true,
  platform: "browser",
  target: "chrome133",
  logLevel: "warning",
  plugins: [sveltePlugin({ compilerOptions: { css: "injected" } })],
};

await Promise.all([
  build({ ...common, entryPoints: { background: "src/background.ts" }, outdir: "dist", format: "esm" }),
  build({ ...common, entryPoints: { content: "src/content.ts" }, outdir: "dist", format: "iife" }),
  build({ ...common, entryPoints: { "passkey-shim": "src/passkey-shim.ts", "passkey-bridge": "src/passkey-bridge.ts" }, outdir: "dist", format: "iife" }),
  build({
    ...common,
    entryPoints: { popup: "src/entries/popup.ts", menu: "src/entries/menu.ts", savebar: "src/entries/savebar.ts", passkey: "src/entries/passkey.ts" },
    outdir: "dist",
    format: "esm",
  }),
]);

for (const f of ["manifest.json", "popup.html", "menu.html", "savebar.html", "passkey.html"]) cpSync(f, `dist/${f}`);
cpSync("icons", "dist/icons", { recursive: true });
cpSync("../ui/src/tokens.css", "dist/tokens.css");
console.log("@tuck/extension: wrote dist/");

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
  // Production: minified, no dev runtime (Svelte resolves its "production" export condition), no comments.
  minify: true,
  legalComments: "none",
  conditions: ["svelte", "browser", "production"],
  define: { "process.env.NODE_ENV": '"production"' },
  plugins: [sveltePlugin({ compilerOptions: { css: "injected", dev: false } })],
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
    // The four pages share one Svelte runtime chunk, so the menu reuses what the popup already compiled.
    splitting: true,
    chunkNames: "chunks/[name]-[hash]",
  }),
]);

for (const f of ["manifest.json", "popup.html", "menu.html", "savebar.html", "passkey.html"]) cpSync(f, `dist/${f}`);
cpSync("icons", "dist/icons", { recursive: true });
cpSync("../ui/src/tokens.css", "dist/tokens.css");
console.log("@keylet/extension: wrote dist/");

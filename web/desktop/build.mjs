// Bundles the desktop UI into dist/ (Tauri frontendDist). TypeScript + Svelte 5 via esbuild.
import { build } from "esbuild";
import sveltePlugin from "esbuild-svelte";
import { cpSync, mkdirSync, rmSync } from "node:fs";

rmSync("dist", { recursive: true, force: true });
mkdirSync("dist", { recursive: true });

await build({
  bundle: true,
  platform: "browser",
  target: ["chrome120", "safari16.4"], // WebView2 (Chromium) and WebKitGTK
  logLevel: "warning",
  minify: true,
  legalComments: "none",
  conditions: ["svelte", "browser", "production"],
  define: { "process.env.NODE_ENV": '"production"' },
  plugins: [sveltePlugin({ compilerOptions: { css: "injected", dev: false } })],
  entryPoints: { main: "src/main.ts" },
  outdir: "dist",
  format: "esm",
});

cpSync("index.html", "dist/index.html");
cpSync("src/app.css", "dist/app.css");
cpSync("src/history.css", "dist/history.css");
cpSync("src/kinds.css", "dist/kinds.css");
cpSync("../ui/src/tokens.css", "dist/tokens.css");
cpSync("src/fonts", "dist/fonts", { recursive: true });
console.log("@keylet/desktop: wrote dist/");

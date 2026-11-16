// Placeholder build: copies the manifest, popup and shared tokens into dist/ (load it unpacked).
import { cpSync, mkdirSync } from "node:fs";

mkdirSync("dist", { recursive: true });
for (const file of ["manifest.json", "popup.html"]) cpSync(file, `dist/${file}`);
cpSync("../ui/src/tokens.css", "dist/tokens.css");
console.log("@tuck/extension: wrote dist/");

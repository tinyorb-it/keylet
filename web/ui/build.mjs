// Placeholder build: copies the generated tokens to dist/. Svelte components arrive in Phase 5.
import { cpSync, mkdirSync } from "node:fs";

mkdirSync("dist", { recursive: true });
cpSync("src/tokens.css", "dist/tokens.css");
console.log("@keylet/ui: wrote dist/tokens.css");

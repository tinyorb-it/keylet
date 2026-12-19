// Builds the helpers keylet-nm (browser bridge) and keylet-agent (Agent Bridge, ADR 0009) for a target
// and copies each to src-tauri/binaries/<name>-<triple>[.exe], which is where Tauri's
// bundle.externalBin expects them. Run before `cargo tauri build` (and before
// `cargo check` in src-tauri, because tauri-build checks the file exists).
// Usage: node scripts/stage-sidecar.mjs [--target <triple>] [--profile release|debug]
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../../..");
const core = join(root, "core");
const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const profile = opt("--profile") ?? "release";
const triple =
  opt("--target") ??
  /^host: (.+)$/m.exec(execFileSync("rustc", ["-vV"], { encoding: "utf8" }))?.[1];
if (!triple) throw new Error("could not determine the target triple");
const exe = triple.includes("windows") ? ".exe" : "";

const helpers = ["keylet-nm", "keylet-agent"];
const cargoArgs = ["build", "--target", triple];
for (const h of helpers) cargoArgs.push("-p", h);
if (profile === "release") cargoArgs.push("--release");
execFileSync("cargo", cargoArgs, { cwd: core, stdio: "inherit" });

// core/target is shared (CARGO_TARGET_DIR may override it).
const targetDir = process.env.CARGO_TARGET_DIR ?? join(core, "target");
for (const h of helpers) {
  const built = join(targetDir, triple, profile, `${h}${exe}`);
  const dest = join(here, "../src-tauri/binaries", `${h}-${triple}${exe}`);
  mkdirSync(dirname(dest), { recursive: true });
  copyFileSync(built, dest);
  console.log(`staged ${dest}`);
}

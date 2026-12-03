// Checks the Windows title bar the app draws: drag, double-click, caption buttons, close to tray.
// Moves the real mouse pointer for a few seconds. Run after t3 (it unlocks with t3's password).
import { launch, page, check, sleep, results, SCRATCH } from "./lib.mjs";
import { execSync } from "node:child_process";
import { join } from "node:path";
const ws = (op, a = "") => execSync(`powershell -NoProfile -ExecutionPolicy Bypass -File "${join(import.meta.dirname, "winstate.ps1")}" -op ${op} ${a}`, { encoding: "utf8" }).trim();
const { connect } = await launch(join(SCRATCH, "vault-ui"));
const b = await connect();
const m = await page(b, "main");
await m.getByRole("heading", { name: "Keylet is locked" }).waitFor();
await sleep(800);
let st = ws("state");
check("resize frame kept (system caption hidden by the app)", st.includes("thickframe=True"), st);
console.log(ws("shot", `-out "${join(SCRATCH, "shots", "chrome-locked.png")}"`));
check("drag the title strip moves the window", /moved=(-?\d+),(-?\d+)/.test(ws("drag", "-x 300 -y 14 -dx 60 -dy 40")) && !ws("drag", "-x 300 -y 14 -dx -60 -dy -40").includes("moved=0,0"));
check("double-click the strip maximizes", ws("dbl", "-x 300 -y 14").includes("zoomed=True"));
await sleep(400);
check("caption shows Restore when maximized", await m.getByRole("button", { name: "Restore", exact: true }).isVisible());
await m.getByRole("button", { name: "Restore", exact: true }).click();
await sleep(500);
check("Restore un-maximizes", ws("state").includes("zoomed=False"));
await m.getByRole("button", { name: "Maximize" }).click();
await sleep(500);
check("Maximize button maximizes", ws("state").includes("zoomed=True"));
await m.getByRole("button", { name: "Restore", exact: true }).click();
await sleep(800);
await m.getByRole("button", { name: "Minimize" }).click();
await sleep(500);
check("Minimize button minimizes", ws("state").includes("iconic=True"));
ws("restore");
await sleep(500);
// Unlocked: the toolbars are the drag area.
await m.getByLabel("Master password").fill(process.env.KEYLET_E2E_PW ?? "recovered master password 33");
await m.getByRole("button", { name: "Unlock", exact: true }).click();
await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 30000 });
await sleep(600);
if (ws("state").includes("zoomed=True")) {
  await m.getByRole("button", { name: "Restore", exact: true }).click();
  await sleep(600);
}
check("window is restored before the drag tests", ws("state").includes("zoomed=False"), ws("state"));
console.log(ws("shot", `-out "${join(SCRATCH, "shots", "chrome-window.png")}"`));
check("drag the sidebar toolbar moves the window", !ws("drag", "-x 150 -y 24 -dx 50 -dy 30").includes("moved=0,0"));
check("drag the detail toolbar moves the window", !ws("drag", "-x 600 -y 24 -dx -50 -dy -30").includes("moved=0,0"));
await m.getByRole("button", { name: "Close", exact: true }).click();
await sleep(1500);
const alive = execSync('tasklist /FI "IMAGENAME eq keylet.exe"', { encoding: "utf8" }).includes("keylet.exe");
check("Close hides to the tray (app keeps running)", alive);
console.log("SUMMARY:", results.filter((r) => r.ok).length, "pass /", results.filter((r) => !r.ok).length, "fail");
await b.close().catch(() => {});
process.exit(0);

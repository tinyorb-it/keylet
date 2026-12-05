// Pocket on the real taskbar, light and dark: opens it with the shortcut and grabs the screen.
// The Pocket's own page is never attached to Playwright here (attaching a freshly created page
// is what kept its first show from painting in earlier tries). The pointer goes to the primary
// taskbar first. Run: node r8-pocket-shot.mjs
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { sleep } from "./lib.mjs";
import { open, screen, invoke, SHOTS } from "./r8lib.mjs";

const { main, proc } = await open();
const ps = (...a) => execFileSync("powershell", ["-NoProfile", "-STA", ...a], { windowsHide: true, encoding: "utf8" });
const keys = (k) => ps("-Command", `Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('${k}')`);
for (const t of ["light", "dark"]) {
  await invoke(main, "settings_set", { patch: { theme: t } });
  await sleep(500);
  ps("-File", join(import.meta.dirname, "screen.ps1"), "-op", "cursor", "-x", "1740", "-y", "1060");
  keys("^+ ");
  await sleep(1500);
  screen(join(SHOTS, `pocket-taskbar-${t}.png`), { x: 1920 - 760, y: 1080 - 640, w: 760, h: 640 });
  keys("{ESC}");
  await sleep(600);
}
await invoke(main, "settings_set", { patch: { theme: "system" } });
process.exit(0);

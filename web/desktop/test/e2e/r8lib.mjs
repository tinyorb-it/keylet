// Shared setup for the round 8 checks (t5-round8.mjs, r8-shots.mjs): a throwaway vault under
// %TEMP%\keylet-e2e\vault-r8, created once and unlocked on later runs, with a few logins.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { launch, page, sleep, SCRATCH } from "./lib.mjs";

export const PW = "round eight test password 42";
export const VAULT = join(SCRATCH, "vault-r8");
/** Screenshots go here (gitignored): web/desktop/test/screens-round8. */
export const SHOTS = join(import.meta.dirname, "..", "screens-round8");
mkdirSync(SHOTS, { recursive: true });

export function screen(file, rect) {
  const args = ["-NoProfile", "-File", join(import.meta.dirname, "screen.ps1"), "-out", file];
  if (rect) args.push("-x", String(rect.x), "-y", String(rect.y), "-w", String(rect.w), "-h", String(rect.h));
  return execFileSync("powershell", args, { encoding: "utf8", windowsHide: true }).trim();
}

export const invoke = (p, c, a = {}) => p.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [c, a]);

/** Starts the app on the round 8 vault and returns the unlocked main page. */
export async function open({ hidden = false } = {}) {
  const fresh = !existsSync(join(VAULT, "vault.keyletdb"));
  const { proc, connect } = await launch(VAULT, { fresh, hidden });
  const browser = await connect();
  const main = await page(browser, "main");
  await main.waitForLoadState("domcontentloaded");
  if (fresh) {
    await main.getByRole("button", { name: "Create my vault" }).click();
    await main.getByLabel("Master password").fill(PW);
    await main.getByLabel("Type it again").fill(PW);
    await main.getByRole("button", { name: "Create vault" }).click();
    await main.getByRole("heading", { name: "Save your Recovery Kit" }).waitFor({ timeout: 120000 });
    await main.getByLabel("I saved my Recovery Key somewhere safe.").check();
    await main.getByRole("button", { name: "Open my vault" }).click();
  } else if (!hidden) {
    await main.getByLabel("Master password").fill(PW);
    await main.getByRole("button", { name: "Unlock", exact: true }).click();
  }
  if (!hidden) {
    await main.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 60000 });
    const have = (await invoke(main, "list", { limit: 50 })).items.map((i) => i.title);
    for (const [title, user, url] of [
      ["Google", "sam@gmail.com", "https://accounts.google.com"], ["Amazon", "sam", "https://www.amazon.com"],
      ["Wikipedia", "samwiki", "https://en.wikipedia.org"], ["GitHub", "samdev", "https://github.com/login"], ["Mozilla", "sam", "https://www.mozilla.org"],
    ]) {
      if (!have.includes(title)) await invoke(main, "add_item", { draft: { title, username: user, urls: [url], password: "pw-" + title + "-S3cret!" } });
    }
    await main.keyboard.press("Control+3");
    await sleep(200);
    await main.keyboard.press("Control+1");
    await sleep(400);
  }
  return { proc, browser, main };
}

// Shared setup for the round 8 wave 2 checks: a throwaway vault under %TEMP%\keylet-e2e\vault-w2, created
// once and unlocked on later runs, with enough logins for the list to scroll and a few one-time codes.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { launch, page, sleep, SCRATCH } from "./lib.mjs";

export const PW = "round eight wave two password 42";
export const VAULT = join(SCRATCH, "vault-w2");
/** Screenshots go here (gitignored): web/desktop/test/screens-round8-w2. */
export const SHOTS = join(import.meta.dirname, "..", "screens-round8-w2");
mkdirSync(SHOTS, { recursive: true });

export function screen(file, rect) {
  const args = ["-NoProfile", "-File", join(import.meta.dirname, "screen.ps1"), "-out", file];
  if (rect) args.push("-x", String(rect.x), "-y", String(rect.y), "-w", String(rect.w), "-h", String(rect.h));
  return execFileSync("powershell", args, { encoding: "utf8", windowsHide: true }).trim();
}
export const ps = (...a) => execFileSync("powershell", ["-NoProfile", "-STA", ...a], { windowsHide: true, encoding: "utf8" });
export const keys = (k) => ps("-Command", `Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('${k}')`);
export const invoke = (p, c, a = {}) => p.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [c, a]);

// Real sites (their icons are fetched from their own origin), a few with one-time codes.
const SEED = [
  ["Google", "sam@gmail.com", "https://accounts.google.com", true], ["Amazon", "sam", "https://www.amazon.com", false],
  ["Wikipedia", "samwiki", "https://en.wikipedia.org", false], ["GitHub", "samdev", "https://github.com/login", true],
  ["Mozilla", "sam", "https://www.mozilla.org", false], ["Microsoft", "sam@outlook.com", "https://login.live.com", true],
  ["Reddit", "sam_r", "https://www.reddit.com", false], ["Dropbox", "sam@gmail.com", "https://www.dropbox.com", false],
  ["Stack Overflow", "samdev", "https://stackoverflow.com", false], ["Cloudflare", "sam@example.com", "https://dash.cloudflare.com", true],
  ["npm", "samdev", "https://www.npmjs.com", false], ["PayPal", "sam@gmail.com", "https://www.paypal.com", false],
  ["Netflix", "sam@gmail.com", "https://www.netflix.com", false], ["Spotify", "samlistens", "https://accounts.spotify.com", false],
  ["Slack", "sam@work.io", "https://slack.com", false], ["Notion", "sam@work.io", "https://www.notion.so", false],
  ["LinkedIn", "sam@gmail.com", "https://www.linkedin.com", false], ["Apple", "sam@icloud.com", "https://appleid.apple.com", false],
  ["Twitch", "samplays", "https://www.twitch.tv", false], ["Discord", "sam#0420", "https://discord.com", false],
  ["Zoom", "sam@work.io", "https://zoom.us", false], ["Figma", "sam@work.io", "https://www.figma.com", false],
  ["Home router", "admin", "http://192.168.1.1", false], ["A very long title that has to be cut off somewhere sensible", "a-rather-long-account-name@example-company-domain.com", "https://example.com", false],
];

/** Starts the app on the wave 2 vault and returns the unlocked main page. */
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
    const have = new Set((await invoke(main, "list", { limit: 200 })).items.map((i) => i.title));
    for (const [title, user, url, totp] of SEED) {
      if (!have.has(title)) {
        const draft = { title, username: user, urls: [url], password: "pw-" + title + "-S3cret!" };
        if (totp) draft.totpSecret = "JBSWY3DPEHPK3PXP";
        await invoke(main, "add_item", { draft });
      }
    }
    await main.keyboard.press("Control+3");
    await sleep(200);
    await main.keyboard.press("Control+1");
    await sleep(600);
  }
  return { proc, browser, main };
}

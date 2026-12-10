// Pocket, Settings › Vault dialogs, quick unlock (Windows sign-in), export/import, recovery,
// devices, theme. Runs after t1 + t2 on the same vault (t2 leaves it locked, 2 logins).
import { launch, page, shot, watch, check, sleep, results, SCRATCH } from "./lib.mjs";
import { execSync } from "node:child_process";
import { join } from "node:path";
import { existsSync, readFileSync, rmSync } from "node:fs";

let PW = "correct horse battery staple";
const PW2 = "a brand new master password 2";
const PW3 = "recovered master password 33";
const VAULT = join(SCRATCH, "vault-ui");
const EXPORT = join(SCRATCH, "export-test.csv");
if (existsSync(EXPORT)) rmSync(EXPORT);
const errs = [];
const ps = (c) => execSync(`powershell -NoProfile -STA -Command "${c}"`, { encoding: "utf8" }).trim();
const clip = () => ps("Get-Clipboard");

const { proc, connect } = await launch(VAULT);
const browser = await connect();
const m = await page(browser, "main");
watch(m, errs, "main");
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n")[0]); await shot(m, `fail-${name.replace(/\W+/g, "-")}`).catch(() => {}); }
};
const invoke = async (cmd, args) => { const r = await m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a).then((v) => ({ ok: v }), (e) => ({ err: JSON.stringify(e) })), [cmd, args]); if ("err" in r) throw new Error(`${cmd}: ${r.err}`); return r.ok; };
async function unlockWith(pw) {
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor();
  await m.getByLabel("Master password", { exact: true }).fill(pw);
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 30000 });
}
// Settings is one page now (round 8, #19): the argument names the card the step is about and is kept for reading.
async function settingsTab(_card) {
  await m.keyboard.press("Control+Comma");
  await m.locator(".settings .sx-card").first().waitFor();
  await sleep(300);
}

await step("unlock", async () => { await unlockWith(PW); check("unlock", true); });

let key2 = "";
await step("recovery kit from settings", async () => {
  await settingsTab("Vault");
  await m.getByRole("button", { name: "Make a new Recovery Kit…" }).click();
  await m.getByLabel("Master password", { exact: true }).fill(PW);
  await m.getByRole("button", { name: "Make new kit", exact: true }).click();
  key2 = (await m.getByLabel("Recovery Key", { exact: true }).textContent()).trim();
  check("new Recovery Kit shown after re-auth", key2.length > 20);
  check("kit has Print or save as PDF", await m.getByRole("button", { name: "Print or save as PDF" }).isVisible());
  await shot(m, "settings-kit");
  await m.getByRole("button", { name: "Copy", exact: true }).click();
  await sleep(300);
  check("kit copy goes through protected clipboard", ps("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::GetDataObject().GetFormats() -join ','").includes("ExcludeClipboardContentFromMonitorProcessing"));
  await m.getByRole("button", { name: "I've saved it" }).click();
});

await step("change master password", async () => {
  await m.getByRole("button", { name: "Change master password…" }).click();
  await m.getByLabel("Current password").fill(PW);
  await m.getByLabel("New password", { exact: true }).fill(PW2);
  await m.getByLabel("Repeat new password").fill(PW2);
  await m.getByRole("button", { name: "Change password" }).click();
  await m.getByRole("button", { name: "Done" }).click({ timeout: 30000 });
  PW = PW2;
  await m.keyboard.press("Control+l");
  await unlockWith(PW2);
  check("change master password, unlock with the new one", true);
});

await step("quick unlock: Windows sign-in", async () => {
  await settingsTab("Unlock");
  const sw = m.getByRole("switch", { name: /Windows sign-in/ }).or(m.getByRole("checkbox", { name: /Windows sign-in/ }));
  await sw.click();
  await m.getByLabel("Master password", { exact: true }).fill(PW);
  await m.getByRole("button", { name: /Turn on|Enable|Continue|OK/ }).click();
  await sleep(1500);
  await shot(m, "quick-on");
  await m.keyboard.press("Control+l");
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor();
  const btn = m.getByRole("button", { name: "Unlock with my sign-in" });
  check("unlock screen offers Windows sign-in", await btn.isVisible());
  await shot(m, "locked-quick");
  await btn.click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 15000 });
  check("quick unlock opens the vault", true);
});

await step("export and import", async () => {
  const rep = await invoke("export", { path: EXPORT, password: PW });
  const n = rep.count;
  check("export writes CSV", n === 2 && existsSync(EXPORT), `${n} rows`);
  check("export says what it wrote and left out nothing", /Exported 2 logins/.test(rep.summary) && rep.leftOut === null, JSON.stringify(rep));
  const csv = readFileSync(EXPORT, "utf8");
  check("CSV has the logins", csv.includes("GitHub") && csv.includes("Example Mail"));
  const prev = await invoke("import_begin", { path: EXPORT });
  check("import preview", prev.count === 2, JSON.stringify({ count: prev.count, source: prev.source }));
  const r = await invoke("import_commit", { importId: prev.importId });
  check("re-importing own export adds nothing (duplicates skipped)", r.added === 0 && r.duplicates === 2, JSON.stringify(r));
  await m.keyboard.press("Control+3");
  await sleep(300);
  await m.keyboard.press("Control+1");
  await sleep(600);
  check("list has no duplicate logins", (await m.locator(".row-main").count()) === 2);
  rmSync(EXPORT);
});

await step("pocket", async () => {
  ps("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('^+ ')");
  const p = await page(browser, "pocket", 10000);
  watch(p, errs, "pocket");
  await p.getByLabel("Search your logins").waitFor();
  await sleep(600);
  await shot(p, "pocket");
  check("Ctrl+Shift+Space opens Pocket", true);
  await p.getByLabel("Search your logins").fill("git");
  await sleep(500);
  await shot(p, "pocket-search");
  await p.keyboard.press("Enter");
  await sleep(700);
  check("Enter copies the top result's password", clip() === "hunter2-is-weak", clip().length + " chars");
  const visible = ps("Add-Type -AssemblyName System.Windows.Forms; (Get-Process keylet | ForEach-Object MainWindowTitle) -join '|'");
  check("Pocket hides after copy", !visible.includes("Pocket"), visible);
});

await step("devices: add a device", async () => {
  await m.getByRole("button", { name: "Devices", exact: true }).click();
  await m.getByRole("button", { name: "Add a device" }).click();
  await sleep(1500);
  const t = await m.locator("body").innerText();
  const words = t.match(/\b([a-z]+[ -]){5}[a-z]+\b/);
  check("shows a 6-word code", !!words, words?.[0]?.replace(/\w/g, "x"));
  await shot(m, "add-device");
  await m.keyboard.press("Escape");
  await m.getByRole("button", { name: "Cancel", exact: true }).first().click({ timeout: 3000 }).catch(() => {});
  await m.keyboard.press("Escape");
});

await step("recover with Recovery Key", async () => {
  await m.keyboard.press("Control+l");
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor();
  await m.getByRole("button", { name: "Forgot password?" }).click();
  await m.getByLabel("Recovery Key").fill(key2);
  await m.getByLabel("New master password").fill(PW3);
  await m.getByLabel("Type it again").fill(PW3);
  await m.getByRole("button", { name: "Recover my vault" }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 30000 });
  check("recover with the Recovery Key sets a new password", true);
  await m.keyboard.press("Control+l");
  await unlockWith(PW3);
  check("unlock with the recovered password", true);
});

await step("theme dark", async () => {
  await settingsTab("General");
  await m.getByRole("radio", { name: "Dark" }).click();
  await sleep(400);
  await m.keyboard.press("Control+1");
  await sleep(400);
  await shot(m, "dark");
  check("dark theme applies", (await m.evaluate(() => document.documentElement.dataset.theme)) === "dark");
  await settingsTab("General");
  await m.getByRole("radio", { name: "System" }).click().catch(() => {});
});

console.log("\nAPP LOG:", proc.logs.join("").slice(-3000) || "none");
console.log("\nERRORS:", errs.length ? errs.join("\n") : "none");
console.log("SUMMARY:", results.filter((r) => r.ok).length, "pass /", results.filter((r) => !r.ok).length, "fail");
await browser.close().catch(() => {});
process.exit(0);

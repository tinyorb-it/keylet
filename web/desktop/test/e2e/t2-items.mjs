// Everyday flows on the vault t1 created: unlock, add/edit/search, copy, codes, trash, generator, lock.
import { launch, page, shot, watch, check, sleep, results, SCRATCH } from "./lib.mjs";
import { execSync } from "node:child_process";
import { join } from "node:path";

const PW = "correct horse battery staple";
const VAULT = join(SCRATCH, "vault-ui");
const errs = [];
const clip = () => execSync('powershell -NoProfile -Command "Get-Clipboard"', { encoding: "utf8" }).trim();
const clipFormats = () => execSync(
  "powershell -NoProfile -STA -Command \"Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::GetDataObject().GetFormats() -join ','\"",
  { encoding: "utf8" }).trim();

const { proc, connect } = await launch(VAULT);
const browser = await connect();
const m = await page(browser, "main");
watch(m, errs, "main");
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n")[0]); await shot(m, `fail-${name.replace(/\W+/g, "-")}`); }
};

await step("unlock", async () => {
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor();
  await shot(m, "locked");
  await m.getByLabel("Master password").fill("wrong password!");
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("alert").waitFor();
  check("wrong password shows an error", true, await m.getByRole("alert").textContent());
  await m.getByLabel("Master password").fill(PW);
  const t0 = Date.now();
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 30000 });
  check("unlock with the right password", true, `${Date.now() - t0} ms`);
});

async function addLogin({ title, user, url, totp, notes, generate }) {
  await m.getByRole("button", { name: "New item" }).first().click();
  await m.getByRole("menuitem", { name: "Login", exact: true }).click();
  await m.getByLabel("Title", { exact: true }).fill(title);
  await m.getByLabel("Username", { exact: true }).fill(user);
  if (generate) {
    await m.getByRole("button", { name: "Generate", exact: true }).click();
    await sleep(400);
  } else {
    await m.locator("#e-pw").fill("hunter2-is-weak");
    await sleep(400);
  }
  await m.getByLabel("Websites", { exact: true }).fill(url);
  if (totp) await m.getByLabel("One-time code", { exact: true }).fill(totp);
  if (notes) await m.getByLabel("Notes", { exact: true }).fill(notes);
  if (notes) await shot(m, "editor-sheet");
  await m.getByRole("button", { name: "Save", exact: true }).click();
  await m.getByRole("region", { name: "Login details" }).getByText(title).first().waitFor();
}

await step("add logins", async () => {
  await addLogin({ title: "Example Mail", user: "sam@example.com", url: "https://mail.example.com", totp: "JBSWY3DPEHPK3PXP", notes: "test note", generate: true });
  await shot(m, "detail-mail");
  check("add login with generated password, URL, TOTP, notes", true);
  await addLogin({ title: "GitHub", user: "samdev", url: "https://github.com/login" });
  await addLogin({ title: "Bank of Nowhere", user: "sam", url: "https://bank.example" });
  const rows = await m.locator(".row-main").count();
  check("list shows 3 logins", rows === 3, `${rows}`);
});

await step("search", async () => {
  await m.getByLabel("Search items").fill("git");
  await sleep(400);
  const rows = await m.locator(".row-main").count();
  check("search 'git' finds 1", rows === 1, `${rows}`);
  await m.getByLabel("Search items").fill("mail.example.com");
  await sleep(400);
  check("search by host finds Example Mail", (await m.locator(".row-main").first().innerText()).includes("Example Mail"));
  await m.getByRole("button", { name: "Clear search" }).click();
  await sleep(300);
  check("clear search restores list", (await m.locator(".row-main").count()) === 3);
});

await step("detail reveal and copy", async () => {
  await m.locator(".row-main", { hasText: "GitHub" }).click();
  const d = m.getByRole("region", { name: "Login details" });
  await d.getByRole("button", { name: "Show password" }).click();
  await sleep(300);
  check("reveal shows password", (await d.innerText()).includes("hunter2-is-weak"));
  await d.getByRole("button", { name: "Hide password" }).click();
  await d.getByRole("button", { name: "Copy username" }).click();
  await sleep(400);
  check("copy username reaches clipboard", clip() === "samdev", clip());
  await d.getByRole("button", { name: "Copy password" }).click();
  await sleep(400);
  check("copy password reaches clipboard", clip() === "hunter2-is-weak");
  const f = clipFormats();
  check("password copy is excluded from clipboard history", /ExcludeClipboardContentFromMonitorProcessing|CanIncludeInClipboardHistory/.test(f), f);
  await shot(m, "detail-github");
});

await step("edit", async () => {
  const d = m.getByRole("region", { name: "Login details" });
  await m.getByRole("button", { name: "Edit", exact: true }).click();
  await m.getByLabel("Username", { exact: true }).fill("samdev2");
  await m.getByRole("button", { name: "Save", exact: true }).click();
  await sleep(500);
  check("edit saves username", (await d.innerText()).includes("samdev2"));
});

await step("favorites", async () => {
  await m.locator(".row-main", { hasText: "GitHub" }).click();
  const d = m.getByRole("region", { name: "Login details" });
  await m.getByRole("button", { name: "Add to favorites" }).click();
  await sleep(500);
  check("star marks a favorite", await m.getByRole("button", { name: "Remove from favorites" }).isVisible());
  check("list row shows the star", await m.locator(".row-main", { hasText: "GitHub" }).locator(".row-fav").isVisible());
  await shot(m, "favorite");
  await m.locator(".row-main", { hasText: "GitHub" }).click();
  await m.keyboard.press("Control+d");
  await sleep(500);
  check("Ctrl+D toggles favorite off", await m.getByRole("button", { name: "Add to favorites" }).isVisible());
  await m.keyboard.press("Control+d");
  await sleep(400);
});

await step("codes view", async () => {
  await m.keyboard.press("Control+2");
  await sleep(800);
  const txt = await m.locator("body").innerText();
  check("Ctrl+2 opens Codes with a 6-digit code", /\b\d{3} \d{3}\b/.test(txt), (txt.match(/\b\d{3} \d{3}\b/) || [""])[0]);
  await shot(m, "codes");
  await m.getByRole("button", { name: "Copy code for Example Mail" }).click();
  await sleep(400);
  check("copy code puts 6 digits on clipboard", /^\d{6}$/.test(clip()), clip());
  await m.keyboard.press("Control+1");
  await sleep(400);
});

await step("trash, restore, delete forever", async () => {
  await m.locator(".row-main", { hasText: "Bank of Nowhere" }).click();
  await m.getByRole("button", { name: "Move to Trash" }).click();
  await sleep(500);
  check("trashed login leaves the list", (await m.locator(".row-main").count()) === 2);
  await m.keyboard.press("Control+3");
  await sleep(500);
  check("Trash shows it", (await m.locator(".row-main").count()) === 1);
  await shot(m, "trash");
  await m.locator(".row-main").first().click();
  await m.getByRole("button", { name: "Restore" }).click();
  await sleep(500);
  await m.keyboard.press("Control+1");
  await sleep(400);
  check("restore brings it back", (await m.locator(".row-main").count()) === 3);
  await m.locator(".row-main", { hasText: "Bank of Nowhere" }).click();
  await m.getByRole("button", { name: "Move to Trash" }).click();
  await m.keyboard.press("Control+3");
  await sleep(400);
  await m.locator(".row-main").first().click();
  await m.getByRole("button", { name: "Delete forever…" }).click();
  // Since ADR 0010 R2 it asks for the master password.
  await m.getByRole("dialog", { name: "Delete forever" }).getByLabel("Master password").fill(PW);
  await m.getByRole("button", { name: "Delete forever", exact: true }).click();
  await m.getByRole("dialog", { name: "Delete forever" }).waitFor({ state: "detached", timeout: 30000 });
  await sleep(500);
  check("delete forever empties Trash", (await m.locator(".row-main").count()) === 0);
  await m.keyboard.press("Control+1");
});

await step("generator", async () => {
  await m.getByRole("button", { name: "Generator" }).click();
  const g = m.getByRole("dialog", { name: "Password generator" });
  await g.waitFor();
  const pw1 = await g.getByLabel("Generated password").innerText();
  check("generator makes a password", pw1.length >= 16, `${pw1.length} chars`);
  await g.getByRole("radio", { name: "Passphrase" }).click();
  await sleep(300);
  const pp = await g.getByLabel("Generated passphrase").innerText();
  check("passphrase mode", pp.split(/[-\s]/).length >= 4, pp.replace(/\w/g, "x"));
  await shot(m, "generator");
  await g.getByRole("button", { name: "Copy" }).click();
  await sleep(300);
  check("generator copy", clip() === pp.trim());
  check("generator copy is history-excluded", clipFormats().includes("ExcludeClipboardContentFromMonitorProcessing"));
  await m.keyboard.press("Escape");
  await sleep(300);
  check("Esc closes generator", !(await g.isVisible()));
});

await step("settings cards", async () => {
  await m.keyboard.press("Control+Comma");
  await sleep(500);
  for (const [i, y] of [0, 600, 99999].entries()) {
    await m.locator(".sx-scroll").evaluate((e, y) => (e.scrollTop = y), y);
    await sleep(300);
    await shot(m, `settings-${i}`);
  }
  check("settings cards render", (await m.locator(".sx-card").count()) === 8, "six, plus Agents and Vault protection");
});

await step("devices", async () => {
  await m.keyboard.press("Escape");
  await sleep(300);
  check("Esc closes the Settings sheet", !(await m.locator(".settings").isVisible().catch(() => false)));
  await m.getByRole("button", { name: "Devices", exact: true }).click();
  await sleep(600);
  const t = await m.locator("body").innerText();
  check("devices lists this device", t.includes("This device"));
  await shot(m, "devices");
  await m.keyboard.press("Escape");
});

await step("sidebar toggle", async () => {
  await m.getByRole("button", { name: "Hide sidebar" }).click();
  await sleep(300);
  check("Hide sidebar hides it", !(await m.getByRole("complementary", { name: "Vault" }).isVisible()));
  await shot(m, "no-sidebar");
  await m.keyboard.press("Control+Alt+s");
  await sleep(300);
  check("Ctrl+Alt+S shows it again", await m.getByRole("complementary", { name: "Vault" }).isVisible());
});

await step("lock", async () => {
  await m.keyboard.press("Control+l");
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor({ timeout: 5000 });
  check("Ctrl+L locks", true);
});

console.log("\nERRORS:", errs.length ? errs.join("\n") : "none");
console.log("SUMMARY:", results.filter((r) => r.ok).length, "pass /", results.filter((r) => !r.ok).length, "fail");
await browser.close().catch(() => {});
process.exit(0);

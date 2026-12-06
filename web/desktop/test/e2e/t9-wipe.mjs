// Round 8, wave 5 (Windows): "Lock all devices" and "Remove and wipe" (ADR 0008), through the real window. Runs on its own
// throwaway vault under %TEMP%\keylet-e2e\vault-t9, made fresh every time. Build first (`pnpm build`, then `cargo build` in src-tauri).
//
// What it can do: everything one device can show: the three places Lock all lives (toolbar, Ctrl+Shift+L, Settings), its
// question with "Lock this device too" on, the 30-second limit, locking this device, the Devices page with no other device
// (no Select…, no way to wipe this one), the refusal of a wipe that names this device, and that the sheets which ask for the
// master password tell the core (so a remote lock waits, review S3).
//
// What it cannot do: the harness drives ONE app at a time (one DevTools port, one single-instance lock), so there is no
// second device to receive a lock or to be wiped, no sync server, and no "Locked from <device>" screen or removed screen to
// reach. Those, the eraser (every file, the Windows Hello credential through a fake) and the `wiped` report are covered
// by `cargo test` (src-tauri/src/wipe.rs and src/state/wipe_tests.rs, two vaults standing in for two devices) and by
// `pnpm test:unit` (src/devices.test.ts: the wording and the confirmation rule).
import { check, launch, page, results, sleep, shot, watch, SCRATCH } from "./lib.mjs";
import { join } from "node:path";

const PW = "round eight wipe test password 42";
const VAULT = join(SCRATCH, "vault-t9");
const errs = [];

const { connect } = await launch(VAULT, { fresh: true });
const browser = await connect();
const m = await page(browser, "main");
await m.waitForLoadState("domcontentloaded");
watch(m, errs, "main");
await m.setViewportSize({ width: 1040, height: 640 }).catch(() => {});
const invoke = (c, a = {}) => m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [c, a]);
/** The error a command rejects with (its code and message), or null when it worked. */
const refused = (c, a = {}) =>
  m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a).then(() => null, (e) => ({ code: e?.code ?? null, message: e?.message ?? String(e) })), [c, a]);
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n").slice(0, 6).join(" / ")); await shot(m, `fail-${name.replace(/\W+/g, "-")}`).catch(() => {}); }
};
const dialog = (name) => m.getByRole("dialog", { name });

// A vault of its own.
await m.getByRole("button", { name: "Create my vault" }).click();
await m.getByLabel("Master password").fill(PW);
await m.getByLabel("Type it again").fill(PW);
await m.getByRole("button", { name: "Create vault" }).click();
await m.getByRole("heading", { name: "Save your Recovery Kit" }).waitFor({ timeout: 120000 });
await m.getByLabel("I saved my Recovery Key somewhere safe.").check();
await m.getByRole("button", { name: "Open my vault" }).click();
await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 60000 });
await sleep(500);

// Every command the page sends, in order, so the sheets' calls to the core can be checked.
await m.evaluate(() => {
  window.__calls = [];
  const of = window.fetch.bind(window);
  window.fetch = (...a) => {
    try {
      const u = String(a[0]?.url ?? a[0]);
      if (/ipc/.test(u)) window.__calls.push(u.split("?")[0].split("/").pop());
    } catch { /* not readable */ }
    return of(...a);
  };
});
const calls = () => m.evaluate(() => window.__calls);

// ================================================================ Lock all: where it is, what it asks
await step("the toolbar button asks the question", async () => {
  await m.getByRole("button", { name: "Lock all devices" }).click();
  const d = dialog("Lock all your devices?");
  await d.waitFor({ timeout: 5000 });
  const text = await d.innerText();
  check("the question says devices lock at their next sync", /lock the next time they sync, within a minute when they're online/.test(text), text.slice(0, 160));
  check("and that unlocking needs the master password or quick unlock as usual", /Unlocking them needs the master password or quick unlock as usual/.test(text));
  check("“Lock this device too” is on by default", await d.getByLabel("Lock this device too").isChecked());
  await shot(m, "lock-all-question");
  await m.keyboard.press("Escape");
  await dialog("Lock all your devices?").waitFor({ state: "detached", timeout: 3000 });
  check("Esc closes it without sending anything", !(await calls()).includes("lock_all_devices"));
});

await step("Ctrl+Shift+L asks the question too", async () => {
  await m.keyboard.press("Control+Shift+L");
  await dialog("Lock all your devices?").waitFor({ timeout: 5000 });
  check("Ctrl+Shift+L opens the question", true);
  await dialog("Lock all your devices?").getByRole("button", { name: "Cancel" }).click();
  await dialog("Lock all your devices?").waitFor({ state: "detached", timeout: 3000 });
  check("Cancel sends nothing", !(await calls()).includes("lock_all_devices"));
});

await step("Settings has a Lock all devices row", async () => {
  await m.keyboard.press("Control+Comma");
  await m.locator(".settings .sx-card").first().waitFor();
  await sleep(400);
  const row = m.locator(".sx-item", { hasText: "Lock all devices" });
  check("a row named Lock all devices", (await row.count()) === 1);
  await row.getByRole("button", { name: "Lock all…" }).click();
  await dialog("Lock all your devices?").waitFor({ timeout: 5000 });
  check("its button opens the question", true);
  await shot(m, "settings-lock-all");
  await dialog("Lock all your devices?").getByRole("button", { name: "Cancel" }).click();
  await dialog("Lock all your devices?").waitFor({ state: "detached", timeout: 3000 });
});

// ================================================================ Devices page with one device
await step("the Devices page with only this device", async () => {
  const me = (await invoke("devices")).find((d) => d.thisDevice);
  check("this device is listed, active, and can receive Lock all", !!me && me.status === "active" && me.receivesLockAll === true && me.wipe.state === "none");
  await m.keyboard.press("Control+Comma");
  await m.locator(".settings .sx-card").first().waitFor();
  await m.getByRole("button", { name: "Manage", exact: true }).click();
  await m.getByRole("region", { name: "Devices" }).waitFor({ timeout: 5000 });
  check("no Select… with no other device", (await m.getByRole("button", { name: "Select…" }).count()) === 0);
  check("no Remove… on this device", (await m.getByRole("button", { name: "Remove…" }).count()) === 0);
  await m.locator(".devices .s-row").first().click({ button: "right" });
  await sleep(300);
  check("right-clicking this device offers no wipe", (await m.getByRole("menuitem", { name: /wipe/ }).count()) === 0);
  await shot(m, "devices-one");
});

await step("a wipe that names this device is refused", async () => {
  const me = (await invoke("devices")).find((d) => d.thisDevice);
  const e = await refused("device_wipe", { ids: [me.id], password: PW });
  check("device_wipe on this device is refused as a bad request", e?.code === "bad_request", JSON.stringify(e));
  check("and this device is still active", (await invoke("devices")).find((d) => d.thisDevice)?.status === "active");
  const wrong = await refused("device_wipe", { ids: ["0".repeat(32)], password: "not the password" });
  check("a wrong password is refused too", wrong?.code === "wrong_password" || wrong?.code === "bad_request", JSON.stringify(wrong));
});

// ================================================================ The sheets that ask for the master password tell the core
await step("the change-password sheet holds a remote lock while it is open", async () => {
  await m.evaluate(() => (window.__calls.length = 0));
  await m.keyboard.press("Escape").catch(() => {});
  await m.keyboard.press("Control+Comma");
  await m.locator(".settings .sx-card").first().waitFor();
  await m.getByRole("button", { name: "Change master password…" }).click();
  await dialog("Change master password").waitFor({ timeout: 5000 });
  await sleep(300);
  check("opening it sent admin_sheet", (await calls()).includes("admin_sheet"), (await calls()).join());
  await m.keyboard.press("Escape");
  await dialog("Change master password").waitFor({ state: "detached", timeout: 3000 });
  await sleep(300);
  const sent = (await calls()).filter((c) => c === "admin_sheet").length;
  check("closing it sent admin_sheet again", sent === 2, `${sent} calls`);
});

// ================================================================ Lock all itself
await step("Lock all without locking this device", async () => {
  await m.keyboard.press("Escape").catch(() => {});
  await m.keyboard.press("Control+Shift+L");
  const d = dialog("Lock all your devices?");
  await d.waitFor({ timeout: 5000 });
  await d.getByLabel("Lock this device too").uncheck();
  await d.getByRole("button", { name: "Lock all devices" }).click();
  await d.getByRole("button", { name: "Done" }).waitFor({ timeout: 20000 });
  const said = await d.getByRole("status").innerText();
  check("it says what happened, in one sentence", said.length > 10 && said.length < 200, said);
  check("this device stays unlocked", (await invoke("vault_status")).state === "unlocked");
  await shot(m, "lock-all-sent");
  await d.getByRole("button", { name: "Done" }).click();
});

await step("a second Lock all within 30 seconds says to wait", async () => {
  await m.keyboard.press("Control+Shift+L");
  const d = dialog("Lock all your devices?");
  await d.waitFor({ timeout: 5000 });
  await d.getByRole("button", { name: "Lock all devices" }).click();
  await d.getByRole("button", { name: "Done" }).waitFor({ timeout: 20000 });
  const said = await d.getByRole("status").innerText();
  check("“You just locked all devices. Try again in N seconds.”", /^You just locked all devices\. Try again in \d+ seconds?\.$/.test(said), said);
  check("and this device was not locked by the refused one", (await invoke("vault_status")).state === "unlocked");
  await d.getByRole("button", { name: "Done" }).click();
});

await step("Lock all with “Lock this device too” locks this device", async () => {
  await sleep(31000);
  await m.keyboard.press("Control+Shift+L");
  const d = dialog("Lock all your devices?");
  await d.waitFor({ timeout: 5000 });
  check("it is on again for a new question", await d.getByLabel("Lock this device too").isChecked());
  await d.getByRole("button", { name: "Lock all devices" }).click();
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor({ timeout: 20000 });
  check("the window shows the lock screen", true);
  const st = await invoke("vault_status");
  check("the core says locked, and no one else locked it", st.state === "locked" && st.remoteLock === null, JSON.stringify(st.remoteLock));
  check("the lock screen has no “Locked from” line", (await m.getByText(/^Locked from/).count()) === 0);
  await shot(m, "locked-by-lock-all");
  await m.getByLabel("Master password").fill(PW);
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 60000 });
  check("the master password opens it again", true);
});

console.log("\nERRORS:", errs.length ? "\n" + errs.join("\n") : "none");
const bad = results.filter((r) => !r.ok);
console.log(`SUMMARY: ${results.length - bad.length} pass / ${bad.length} fail`);
process.exit(bad.length ? 1 : 0);

// ADR 0013 3e-3 (Windows): "Upgrade vault protection", the upgraded vault's Recovery Kit and "Reset vault keys" through
// the real window, on a throwaway vault under %TEMP%\keylet-e2e\vault-t11, made fresh every time. Build first (`pnpm build`,
// then `cargo build` in src-tauri).
//
// What it can do: one device's whole path: the Settings row, the device list with "This device", a wrong password, the
// upgrade, the "Make a new Recovery Kit" banner at the top of the vault list and its kit, the seeds as DPAPI blobs next to
// the vault, the reset, and that a relock and a password unlock keep the vault upgraded.
//
// What it cannot do: the harness drives ONE app at a time, so there is no second device to invite, no "Needs an update"
// row, no 90-day countdown, no O8 or O9 banner. Those are covered by `cargo test` (src/state/cutover_tests.rs: two vaults
// over an in-memory sync server; pairing onto an upgraded vault in src/state.rs) and by `pnpm test:unit`
// (src/protection.test.ts: every row and sentence).
import { check, launch, page, results, sleep, shot, watch, SCRATCH } from "./lib.mjs";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const PW = "post quantum upgrade test password 11";
const VAULT = join(SCRATCH, "vault-t11");
const errs = [];

const { connect } = await launch(VAULT, { fresh: true });
const browser = await connect();
const m = await page(browser, "main");
await m.waitForLoadState("domcontentloaded");
watch(m, errs, "main");
await m.setViewportSize({ width: 1040, height: 700 }).catch(() => {});
const invoke = (c, a = {}) => m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [c, a]);
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n").slice(0, 6).join(" / ")); await shot(m, `fail-${name.replace(/\W+/g, "-")}`).catch(() => {}); }
};
const dialog = (name) => m.getByRole("dialog", { name });
const settings = async () => {
  await m.keyboard.press("Control+Comma");
  await m.locator(".settings .sx-card").first().waitFor();
  await sleep(600);
};
const closeSheet = async () => {
  await m.keyboard.press("Escape");
  await sleep(300);
};

await m.getByRole("button", { name: "Create my vault" }).click();
await m.getByLabel("Master password").fill(PW);
await m.getByLabel("Type it again").fill(PW);
await m.getByRole("button", { name: "Create vault" }).click();
await m.getByRole("heading", { name: "Save your Recovery Kit" }).waitFor({ timeout: 120000 });
await m.getByLabel("I saved my Recovery Key somewhere safe.").check();
await m.getByRole("button", { name: "Open my vault" }).click();
await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 60000 });
await sleep(500);

await step("a new vault offers the upgrade in Settings", async () => {
  const st = await invoke("cutover_status");
  check("the core says not started, upgrade offered", st.phase === "notStarted" && st.upgradeAvailable, JSON.stringify(st));
  check("this PC keeps post-quantum keys (DPAPI)", st.hasDeviceKeys === true);
  check("no warning at the top of the list yet", (await m.locator(".pq-notice").count()) === 0);
  await settings();
  const row = m.locator(".sx-item", { hasText: "Upgrade vault protection" });
  check("a Vault protection row named Upgrade vault protection", (await row.count()) === 1);
  check("with the Apple apps' line of help", /Adds post-quantum protection\. Your other devices join when they next unlock with the master password\./.test(await row.innerText()));
  await shot(m, "t11-settings-offer");
  await row.getByRole("button", { name: "Upgrade vault protection" }).click();
});

await step("the device list, a wrong password, then the upgrade", async () => {
  const d = dialog("Upgrade vault protection");
  await d.waitFor({ timeout: 10000 });
  await d.locator(".pq-rows").waitFor({ timeout: 20000 });
  const text = await d.innerText();
  check("the list shows this device", /This device/.test(text), text.slice(0, 200));
  check("nothing blocks it", (await d.getByRole("alert").count()) === 0);
  await shot(m, "t11-device-list");
  await d.getByLabel("Master password").fill("not the password");
  await d.getByRole("button", { name: "Upgrade" }).click();
  await d.getByText("That password isn't right. Try again.").waitFor({ timeout: 60000 });
  check("a wrong password keeps the list up and says so", true);
  await d.getByLabel("Master password").fill(PW);
  await d.getByRole("button", { name: "Upgrade" }).click();
  await d.getByText(/^Vault protection upgraded\./).waitFor({ timeout: 120000 });
  check("done says the other devices join at their next unlock", true);
  await shot(m, "t11-done");
  check("done offers the new kit", (await d.getByRole("button", { name: "Make a new Recovery Kit" }).count()) === 1);
  await d.getByRole("button", { name: "Later" }).click();
  await dialog("Upgrade vault protection").waitFor({ state: "detached", timeout: 3000 });
  const st = await invoke("cutover_status");
  check("the core says upgraded and wants a kit", st.phase === "upgraded" && st.needsNewRecoveryKit, JSON.stringify(st));
});

await step("both seeds are DPAPI blobs next to the vault", async () => {
  const files = readdirSync(VAULT).filter((n) => n.startsWith(".keylet-pq-"));
  check("two seed files", files.length === 2, files.join(", "));
  // 0x01 ‖ u16be len ‖ DPAPI(seed): never the raw 32 bytes.
  const ok = files.every((n) => {
    const b = readFileSync(join(VAULT, n));
    return b[0] === 1 && b.length > 35 && b.length === 3 + b.readUInt16BE(1);
  });
  check("each one is the wrapped layout", ok);
});

await step("the vault list warns until the upgraded vault has its kit", async () => {
  await closeSheet();
  const banner = m.locator(".pq-notice", { hasText: "Make a new Recovery Kit" });
  await banner.waitFor({ timeout: 5000 });
  check("the banner sits at the top of the list", true);
  check("with its line", /Your upgraded vault needs its own Recovery Kit\./.test(await banner.innerText()));
  await shot(m, "t11-banner");
  await banner.getByRole("button").click();
  const re = dialog("Make a new Recovery Kit");
  await re.waitFor({ timeout: 5000 });
  await re.getByLabel("Master password").fill(PW);
  await re.getByRole("button", { name: "Make new kit" }).click();
  const kit = dialog("New Recovery Kit");
  await kit.waitFor({ timeout: 60000 });
  const key = await kit.getByLabel("Recovery Key").innerText();
  check("a kit is shown once", key.trim().length > 20 && key.includes("-"));
  await shot(m, "t11-kit");
  await kit.getByRole("button", { name: "I've saved it" }).click();
  await kit.waitFor({ state: "detached", timeout: 60000 });
  await sleep(800);
  check("the banner is gone", (await m.locator(".pq-notice", { hasText: "Make a new Recovery Kit" }).count()) === 0);
  check("the core has the kit", !(await invoke("cutover_status")).needsNewRecoveryKit);
});

await step("Settings shows protection on, and Reset vault keys", async () => {
  await settings();
  check("Post-quantum protection on", (await m.locator(".sx-item", { hasText: "Post-quantum protection on" }).count()) === 1);
  const row = m.locator(".sx-item", { hasText: "Reset vault keys" });
  check("a Reset vault keys row", (await row.count()) === 1);
  await shot(m, "t11-settings-on");
  await row.getByRole("button", { name: "Reset vault keys" }).click();
  const d = dialog("Reset vault keys");
  await d.locator(".pq-rows").waitFor({ timeout: 20000 });
  await d.getByLabel("Master password").fill(PW);
  await d.getByRole("button", { name: "Reset Keys" }).click();
  await d.getByText(/^Vault keys reset\./).waitFor({ timeout: 120000 });
  check("the reset is done", true);
  await d.getByRole("button", { name: /Done|Later/ }).click();
  await closeSheet();
});

await step("a relock and the master password keep it upgraded", async () => {
  await invoke("lock");
  await m.getByRole("heading", { name: "Keylet is locked" }).waitFor({ timeout: 20000 });
  await m.getByLabel("Master password").fill(PW);
  await m.getByRole("button", { name: "Unlock", exact: true }).click();
  await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 60000 });
  const st = await invoke("cutover_status");
  check("still upgraded, keys attached", st.phase === "upgraded" && st.hasDeviceKeys, JSON.stringify(st));
});

console.log("\nERRORS:", errs.length ? "\n" + errs.join("\n") : "none");
const bad = results.filter((r) => !r.ok);
console.log(`SUMMARY: ${results.length - bad.length} pass / ${bad.length} fail`);
process.exit(bad.length ? 1 : 0);

import { launch, page, shot, watch, check, sleep, killAll, SCRATCH } from "./lib.mjs";
import { join } from "node:path";

const VAULT = join(SCRATCH, "vault-ui");
const errs = [];
const { proc, connect } = await launch(VAULT, { fresh: true });
const browser = await connect();
const main = await page(browser, "main");
watch(main, errs, "main");
await main.waitForLoadState("domcontentloaded");
await main.getByRole("heading", { name: "Welcome to Keylet" }).waitFor();
await shot(main, "welcome");
check("onboarding welcome shows", true);

await main.getByRole("button", { name: "Create my vault" }).click();
await main.getByLabel("Master password").fill("short");
await sleep(300);
check("create disabled for short password", await main.getByRole("button", { name: "Create vault" }).isDisabled());
await main.getByLabel("Master password").fill("correct horse battery staple");
await main.getByLabel("Type it again").fill("correct horse battery");
await sleep(300);
check("mismatch warning", await main.getByText("The two passwords don't match.").isVisible());
await main.getByLabel("Type it again").fill("correct horse battery staple");
await sleep(500);
const meter = await main.locator(".meter").getAttribute("aria-label");
check("strength meter labelled", meter && meter.startsWith("Strength:"), meter);
await shot(main, "password");
const t0 = Date.now();
await main.getByRole("button", { name: "Create vault" }).click();
for (let i = 0; i < 24; i++) {
  if (await main.getByRole("heading", { name: "Save your Recovery Kit" }).isVisible()) break;
  const txt = (await main.locator("body").innerText()).replace(/\s+/g, " ").slice(0, 160);
  console.log(`  t+${(Date.now() - t0) / 1000}s: ${txt}`);
  if (i === 2) await shot(main, "creating");
  await sleep(5000);
}
await main.getByRole("heading", { name: "Save your Recovery Kit" }).waitFor({ timeout: 1000 });
check("vault created", true, `${Date.now() - t0} ms`);
const key = await main.getByLabel("Recovery Key", { exact: true }).textContent();
check("recovery key shown", key && key.length > 20, key?.slice(0, 9) + "…");
await shot(main, "kit");
check("open disabled until saved", await main.getByRole("button", { name: "Open my vault" }).isDisabled());
await main.getByLabel("I saved my Recovery Key somewhere safe.").check();
await main.getByRole("button", { name: "Open my vault" }).click();
await main.getByRole("button", { name: "New login" }).first().waitFor();
await sleep(500);
await shot(main, "empty-vault");
check("vault window opens", true);

console.log("ERRORS:", errs.length ? errs.join("\n") : "none");
console.log("LOGS:", proc.logs.join("").slice(0, 2000) || "none");
await browser.close().catch(() => {});
process.exit(0);

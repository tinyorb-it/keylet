// Screenshots for a visual check against the Mac window (not part of npm test).
import { launch, page, sleep, shot, SCRATCH } from "./lib.mjs";
import { join } from "node:path";
const { connect } = await launch(join(SCRATCH, "vault-ui"));
const b = await connect();
const m = await page(b, "main");
await m.getByLabel("Master password").fill(process.env.KEYLET_E2E_PW ?? "recovered master password 33");
await m.getByRole("button", { name: "Unlock", exact: true }).click();
await m.getByRole("complementary", { name: "Vault" }).waitFor({ timeout: 30000 });
const invoke = (c, a) => m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [c, a]);
const have = (await invoke("list", { limit: 50 })).items.map((i) => i.title);
for (const [title, user, url] of [["Google", "sam@gmail.com", "https://accounts.google.com"], ["Amazon", "sam", "https://www.amazon.com"],
  ["Wikipedia", "samwiki", "https://en.wikipedia.org"], ["Router", "admin", "http://10.10.10.136/wp-login.php"], ["Mozilla", "sam", "https://www.mozilla.org"]]) {
  if (!have.includes(title)) await invoke("add_item", { draft: { title, username: user, urls: [url], password: "pw-" + title } });
}
await m.keyboard.press("Control+3"); await sleep(200); await m.keyboard.press("Control+1");
await sleep(6000);
for (const theme of ["dark", "light"]) {
  await m.evaluate((t) => (document.documentElement.dataset.theme = t), theme);
  await m.locator(".row-main", { hasText: "Router" }).click();
  await sleep(500);
  console.log(await shot(m, `look-${theme}-router`));
  await m.locator(".row-main", { hasText: "Google" }).click();
  await sleep(1200);
  console.log(await shot(m, `look-${theme}-google`));
}
console.log(await m.evaluate(() => [...document.querySelectorAll(".row-main")].map((r) => r.innerText.split("\n")[0] + ":" + (r.querySelector(".mono.site") ? "icon" : "letter")).join(", ")));
process.exit(0);

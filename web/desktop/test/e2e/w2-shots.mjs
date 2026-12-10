// Screenshots for the wave 2 before/after comparison. Usage: node w2-shots.mjs before|after
// Saves into test/screens-round8-w2 (gitignored): <tag>-<view>-<theme>.png
import { join } from "node:path";
import { open, SHOTS, invoke } from "./w2lib.mjs";
import { sleep } from "./lib.mjs";

const tag = process.argv[2] ?? "after";
const { main } = await open();
await main.setViewportSize({ width: 960, height: 640 }).catch(() => {});
await sleep(2500); // site icons arrive
const shot = (name, theme) => main.screenshot({ path: join(SHOTS, `${tag}-${name}-${theme}.png`) });
for (const theme of ["light", "dark"]) {
  await main.evaluate((t) => (document.documentElement.dataset.theme = t), theme);
  await sleep(300);
  await main.keyboard.press("Control+1");
  await sleep(500);
  await main.getByRole("button", { name: /^Google/ }).first().click();
  await sleep(500);
  await shot("list-detail", theme);
  // scrolled list (what slides under the toolbar)
  await main.evaluate(() => { const l = document.querySelector(".sb-list"); if (l) l.scrollTop = 150; });
  await sleep(500);
  await shot("list-scrolled", theme);
  await main.evaluate(() => { const l = document.querySelector(".sb-list"); if (l) l.scrollTop = 0; });
  await main.keyboard.press("Control+2");
  await sleep(700);
  await shot("codes", theme);
  await main.keyboard.press("Control+1");
  await sleep(400);
  await main.keyboard.press("Control+Alt+g");
  await sleep(700);
  await shot("generator", theme);
  await main.keyboard.press("Escape");
  await sleep(400);
  await main.keyboard.press("Control+,");
  await sleep(700);
  await shot("settings", theme);
  await main.keyboard.press("Escape");
  await sleep(400);
}
await main.evaluate(() => delete document.documentElement.dataset.theme);
process.exit(0);

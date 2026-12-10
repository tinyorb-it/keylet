// A look at the main window: web view shots and a real screen shot of the window (Mica, edges).
import { join } from "node:path";
import { open, screen, SHOTS } from "./r8lib.mjs";
import { sleep } from "./lib.mjs";

const { main } = await open();
await main.setViewportSize({ width: 860, height: 580 }).catch(() => {});
await sleep(1500);
for (const theme of ["light", "dark"]) {
  await main.evaluate((t) => (document.documentElement.dataset.theme = t), theme);
  await sleep(300);
  await main.getByRole("button", { name: /^Google/ }).first().click();
  await sleep(400);
  await main.screenshot({ path: join(SHOTS, `look-${theme}-main.png`) });
}
console.log(screen(join(SHOTS, "look-screen.png")));
process.exit(0);

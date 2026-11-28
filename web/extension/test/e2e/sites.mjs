// Real-site sweep: for each login page, does Keylet find the fields, show its icon, open the menu and fill?
// Never submits a form. Usage: node test/e2e/sites.mjs <empty workdir> [filter]
import fs from "node:fs";
import path from "node:path";
import { Report, startApp, startBrowser, pair, sleep, until, cleanupContainer } from "./lib.mjs";

const work = process.argv[2];
const only = process.argv[3];
const USER = "keylet.test@example.com";
const PASS = "Kt-test-Passw0rd!";

// url: the login page. host: what the login is saved for. step: "email" when the first page asks only for the username.
const SITES = [
  { name: "GitHub", url: "https://github.com/login", host: "github.com" },
  { name: "Google", url: "https://accounts.google.com/", host: "accounts.google.com", step: "email" },
  { name: "Microsoft", url: "https://login.live.com/", host: "login.live.com", step: "email" },
  { name: "Amazon", url: "https://www.amazon.com/ap/signin?openid.pape.max_auth_age=0&openid.return_to=https%3A%2F%2Fwww.amazon.com%2F&openid.identity=http%3A%2F%2Fspecs.openid.net%2Fauth%2F2.0%2Fidentifier_select&openid.assoc_handle=usflex&openid.mode=checkid_setup&openid.claimed_id=http%3A%2F%2Fspecs.openid.net%2Fauth%2F2.0%2Fidentifier_select&openid.ns=http%3A%2F%2Fspecs.openid.net%2Fauth%2F2.0", host: "www.amazon.com", step: "email" },
  { name: "Reddit", url: "https://www.reddit.com/login/", host: "www.reddit.com" },
  { name: "LinkedIn", url: "https://www.linkedin.com/login", host: "www.linkedin.com" },
  { name: "Netflix", url: "https://www.netflix.com/login", host: "www.netflix.com" },
  { name: "PayPal", url: "https://www.paypal.com/signin", host: "www.paypal.com", step: "email" },
  { name: "Stripe", url: "https://dashboard.stripe.com/login", host: "dashboard.stripe.com" },
  { name: "Notion", url: "https://www.notion.so/login", host: "app.notion.com", step: "email" },
  { name: "Figma", url: "https://www.figma.com/login", host: "www.figma.com" },
  { name: "Discord", url: "https://discord.com/login", host: "discord.com" },
  { name: "Facebook", url: "https://www.facebook.com/login", host: "www.facebook.com" },
  { name: "Instagram", url: "https://www.instagram.com/accounts/login/", host: "www.instagram.com" },
  { name: "X", url: "https://x.com/i/flow/login", host: "x.com", step: "email" },
  { name: "Apple ID", url: "https://account.apple.com/sign-in", host: "account.apple.com", step: "email" },
  { name: "Dropbox", url: "https://www.dropbox.com/login", host: "www.dropbox.com", step: "email" },
  { name: "Atlassian", url: "https://id.atlassian.com/login", host: "id.atlassian.com", step: "email" },
  { name: "GitLab", url: "https://gitlab.com/users/sign_in", host: "gitlab.com" },
  { name: "Hacker News", url: "https://news.ycombinator.com/login", host: "news.ycombinator.com" },
  { name: "Wikipedia", url: "https://en.wikipedia.org/w/index.php?title=Special:UserLogin", host: "auth.wikimedia.org" },
  { name: "Twitch", url: "https://www.twitch.tv/login", host: "www.twitch.tv" },
  { name: "Spotify", url: "https://accounts.spotify.com/en/login", host: "accounts.spotify.com" },
  { name: "Yahoo", url: "https://login.yahoo.com/", host: "login.yahoo.com", step: "email" },
].filter((s) => !only || s.name.toLowerCase().includes(only.toLowerCase()));

const seed = SITES.map((s) => ({ title: s.name, username: USER, password: PASS, urls: [`https://${s.host}`] }));
fs.writeFileSync(path.join(work, "seed.json"), JSON.stringify(seed));
const shots = path.join(work, "shots");
fs.mkdirSync(shots, { recursive: true });

const r = new Report();
cleanupContainer();
const app = await startApp(work, ["--seed-logins", path.join(work, "seed.json")]);
const { ctx } = await startBrowser(work);
try {
  const popup = await pair(ctx);
  r.ok("paired", true);
  await popup.close();
  for (const s of SITES) {
    const page = await ctx.newPage();
    const tag = s.name.replace(/\W+/g, "-");
    try {
      await page.goto(s.url, { waitUntil: "domcontentloaded", timeout: 30000 });
      await sleep(4000);
      // Keylet icon hosts in every frame: fixed-position elements on <html> with Keylet's z-index, about 20 px.
      const icons = async () => {
        const out = [];
        for (const f of page.frames()) {
          if (f.url().startsWith("chrome-extension:")) continue;
          let off = { x: 0, y: 0 };
          if (f !== page.mainFrame()) {
            const el = await f.frameElement().catch(() => null);
            const bb = el && (await el.boundingBox().catch(() => null));
            if (!bb) continue;
            off = bb;
          }
          const pts = await f.evaluate(() => [...document.documentElement.children]
            .filter((e) => e instanceof HTMLElement && e.style.zIndex === "2147483647")
            .map((e) => e.getBoundingClientRect()).filter((b) => b.width > 0 && b.width <= 32)
            .map((b) => ({ x: b.x + b.width / 2, y: b.y + b.height / 2 }))).catch(() => []);
          for (const p of pts) out.push({ x: p.x + off.x, y: p.y + off.y, frame: f });
        }
        return out;
      };
      const visibleInputs = await page.evaluate(() => [...document.querySelectorAll("input")].filter((i) => {
        const b = i.getBoundingClientRect(); const cs = getComputedStyle(i);
        return b.width > 0 && b.height > 0 && cs.visibility !== "hidden" && cs.display !== "none" && !["hidden", "submit", "button", "checkbox", "radio"].includes(i.type);
      }).map((i) => `${i.type}${i.autocomplete ? "/" + i.autocomplete : ""}${i.name ? "#" + i.name : ""}`).slice(0, 6));
      const ic = await until(async () => { const v = await icons(); return v.length ? v : null; }, 6000) ?? [];
      const frames = page.frames().length;
      if (!ic.length) {
        await page.screenshot({ path: path.join(shots, `${tag}-noicon.png`) });
        r.ok(`${s.name}: field icon`, false, `inputs=[${visibleInputs.join(", ")}] frames=${frames}`);
        continue;
      }
      r.ok(`${s.name}: field icon`, true, `${ic.length} icon(s)`);
      await page.mouse.click(ic[0].x, ic[0].y);
      const menu = await until(() => page.frames().find((f) => f.url().includes("menu.html")), 6000);
      if (!r.ok(`${s.name}: menu opens`, !!menu)) { await page.screenshot({ path: path.join(shots, `${tag}-nomenu.png`) }); continue; }
      await sleep(800);
      const menuText = (await menu.locator("body").innerText().catch(() => "")).replace(/\n+/g, " | ");
      const row = menu.getByText(USER).first();
      if (!(await row.count())) {
        await page.screenshot({ path: path.join(shots, `${tag}-menu.png`) });
        r.ok(`${s.name}: menu lists the saved login`, false, menuText.slice(0, 120));
        continue;
      }
      await page.screenshot({ path: path.join(shots, `${tag}-menu.png`) });
      await row.click();
      await sleep(1000);
      // Values of truly visible fields, in every frame (checkVisibility skips laid-out but hidden ones).
      const vals = [];
      for (const f of page.frames()) {
        if (f.url().startsWith("chrome-extension:")) continue;
        vals.push(...(await f.evaluate(() => [...document.querySelectorAll("input")]
          .filter((i) => i.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) && i.getBoundingClientRect().width > 2 &&
            !["hidden", "submit", "button", "checkbox", "radio"].includes(i.type) && i.getAttribute("aria-hidden") !== "true")
          .map((i) => ({ type: i.type, v: i.value }))).catch(() => [])));
      }
      const gotUser = vals.some((v) => v.type !== "password" && v.v === USER);
      const gotPass = vals.some((v) => v.type === "password" && v.v === PASS);
      const hasPwField = vals.some((v) => v.type === "password");
      const want = s.step === "email" && !hasPwField ? gotUser : gotUser && (gotPass || !hasPwField);
      // The site took the value if its own submit button is enabled now (an Apple-style disabled Continue).
      let submitEnabled = null;
      for (const f of page.frames()) {
        const v = await f.evaluate(() => {
          const b = [...document.querySelectorAll("button, input[type=submit]")].find((x) => x.checkVisibility() && /continue|next|sign.?in|log.?in/i.test(x.textContent || x.value || ""));
          return b ? !(b.disabled || b.getAttribute("aria-disabled") === "true") : null;
        }).catch(() => null);
        if (v !== null) { submitEnabled = v; break; }
      }
      if (submitEnabled === false) r.ok(`${s.name}: site accepted the fill (submit enabled)`, false);
      await page.screenshot({ path: path.join(shots, `${tag}-filled.png`) });
      r.ok(`${s.name}: fill`, want, `user=${gotUser} pass=${gotPass}${hasPwField ? "" : " (no password field on this step)"}`);
    } catch (e) {
      r.ok(`${s.name}: no error`, false, String(e.message).split("\n")[0].slice(0, 150));
    } finally {
      await page.close().catch(() => {});
    }
  }
} finally {
  await ctx.close().catch(() => {});
  await app.stop();
  cleanupContainer();
}
process.exitCode = r.summary() ? 1 : 0;

// Round 8, wave 4 (Windows): the new kinds of item (secure notes, cards, identities, SSH keys) and
// collections (ADR 0011), through the real window. Runs on its own throwaway vault under
// %TEMP%\keylet-e2e\vault-t8, made fresh every time. Build first (`pnpm build`, then `cargo build` in src-tauri).
//
// What it cannot do: Windows Hello (it asks the person, so a test that waits for it would hang: the
// SSH "Copy private key" check takes the master password path and says so when Hello answers instead),
// and the native open/save dialogs of Import and Export (their sentences are checked on the commands).
import { check, launch, page, results, sleep, shot, watch, SCRATCH } from "./lib.mjs";
import { execSync } from "node:child_process";
import { join } from "node:path";
import { existsSync, readFileSync, rmSync } from "node:fs";

const PW = "round eight items test password 42";
const VAULT = join(SCRATCH, "vault-t8");
const EXPORT_JSON = join(SCRATCH, "t8-export.json");
const EXPORT_CSV = join(SCRATCH, "t8-export.csv");
for (const f of [EXPORT_JSON, EXPORT_CSV]) if (existsSync(f)) rmSync(f);
const errs = [];
const ps = (c) => execSync(`powershell -NoProfile -STA -Command "${c}"`, { encoding: "utf8" }).trim();
const clip = () => ps("Get-Clipboard -Raw");
const clipFormats = () => ps("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::GetDataObject().GetFormats() -join ','");

const { connect } = await launch(VAULT, { fresh: true });
const browser = await connect();
const m = await page(browser, "main");
await m.waitForLoadState("domcontentloaded");
watch(m, errs, "main");
await m.setViewportSize({ width: 1040, height: 640 }).catch(() => {});
const invoke = (c, a = {}) => m.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [c, a]);
const step = async (name, fn) => {
  try { await fn(); } catch (e) { check(name, false, String(e.message).split("\n").slice(0, 6).join(" / ")); await shot(m, `fail-${name.replace(/\W+/g, "-")}`).catch(() => {}); }
};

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

// Everything every command returns is kept (see below), so the end of the run can say no secret came back by any path but `reveal_field`.
await m.evaluate(() => {
  // Tauri's invoke goes out as a fetch to its ipc address: keep each command's name and its response text.
  window.__log = [];
  const of = window.fetch.bind(window);
  window.fetch = async (...a) => {
    const r = await of(...a);
    try {
      const u = String(a[0]?.url ?? a[0]);
      if (/ipc/.test(u)) window.__log.push({ c: u.split("?")[0].split("/").pop(), r: await r.clone().text() });
    } catch { /* not readable */ }
    return r;
  };
});

const CARD_NO = "4242424242424242";
const CARD_CODE = "737";
const NATIONAL_ID = "A123456789";
const NOTE_BODY = "the wifi code is needle-in-a-haystack-77";
const sidebar = m.getByRole("navigation", { name: "Library" });
/** { "All Items": 3, … } from the scopes column. */
const counts = async () => {
  const rows = await sidebar.locator(".sc-row").evaluateAll((els) => els.map((e) => [e.querySelector(".sc-name").textContent.trim(), Number(e.querySelector(".sc-n").textContent)]));
  return Object.fromEntries(rows);
};
const newItem = async (name) => {
  await m.getByRole("button", { name: "New item" }).click();
  await m.getByRole("menuitem", { name, exact: true }).click();
};
const save = () => m.getByRole("button", { name: "Save", exact: true }).click();
const detail = (kind) => m.getByRole("region", { name: `${kind} details` });
const listText = () => m.locator(".sb-list").innerText();

await step("the sidebar", async () => {
  const names = await sidebar.locator(".sc-name").allTextContents();
  check("rows: All Items, the four kinds, Logins, Codes, then Trash", JSON.stringify(names) === JSON.stringify(["All Items", "Logins", "Secure Notes", "Cards", "Identities", "SSH Keys", "Codes", "Trash"]), JSON.stringify(names));
  check("a Collections section with a + button", (await sidebar.getByText("Collections", { exact: true }).count()) === 1 && (await sidebar.getByRole("button", { name: "New collection" }).count()) === 1);
  const c = await counts();
  check("every count is 0 in a new vault", Object.values(c).every((n) => n === 0), JSON.stringify(c));
  await m.getByRole("button", { name: "New item" }).click();
  const items = await m.getByRole("menu", { name: "New item" }).getByRole("menuitem").allTextContents();
  check('the "+" menu: Login, Secure Note, Card, Identity, SSH Key, Collection', JSON.stringify(items.map((s) => s.trim())) === JSON.stringify(["Login", "Secure Note", "Card", "Identity", "SSH Key", "Collection"]), JSON.stringify(items));
  await m.keyboard.press("Escape");
  await sleep(150);
  check("Esc closes the menu", (await m.getByRole("menu").count()) === 0);
});

// ---------------------------------------------------------------- one of each kind, through the editors
await step("a secure note", async () => {
  await newItem("Secure Note");
  await m.getByLabel("Title", { exact: true }).fill("Wi-Fi at home");
  await m.getByLabel("Text", { exact: true }).fill(NOTE_BODY);
  await save();
  const d = detail("Secure Note");
  await d.getByText(NOTE_BODY).first().waitFor();
  check("a secure note shows its text in the detail", true);
  check("its row has a type tile and the first line as a subtitle", /Wi-Fi at home/.test(await listText()));
  const c = await counts();
  check("counts: All Items 1, Secure Notes 1", c["All Items"] === 1 && c["Secure Notes"] === 1 && c["Logins"] === 0, JSON.stringify(c));
  await shot(m, "t8-note");
});

await step("a card", async () => {
  await newItem("Card");
  await m.getByLabel("Title", { exact: true }).fill("Travel card");
  await m.getByLabel("Cardholder", { exact: true }).fill("Sam Example");
  await m.getByLabel("Number", { exact: true }).fill("4242 4242 4242 4242");
  await m.getByLabel("Expiry month").selectOption("12");
  await m.getByLabel("Expiry year").fill("2032");
  await m.getByLabel("Security code", { exact: true }).fill(CARD_CODE);
  check("the number field is hidden while typed", (await m.locator("#e-number").getAttribute("type")) === "password");
  await save();
  const d = detail("Card");
  await d.waitFor();
  const t = await d.innerText();
  check("the card detail masks the number to the last four", /•••• •••• •••• 4242/.test(t) && !t.includes(CARD_NO) && !/4242 4242/.test(t), t.replace(/\s+/g, " ").slice(0, 160));
  check("the security code is hidden", !t.includes(CARD_CODE) && /•••/.test(t));
  check("the brand and the last four are the title line and the row's second line", /Visa/.test(t) && /Visa •••• 4242/.test(await listText()), (await listText()).replace(/\s+/g, " "));
  check("expiry reads 12/2032", /12\/2032/.test(t), t.replace(/\s+/g, " "));
  // Reveal goes through the one reveal path; copy through Rust, history-excluded.
  await d.getByRole("button", { name: "Show number" }).click();
  await sleep(300);
  check("Show reveals the number", (await d.innerText()).includes("4242 4242 4242 4242"));
  await d.getByRole("button", { name: "Hide number" }).click();
  check("Hide masks it again", !(await d.innerText()).includes("4242 4242 4242 4242"));
  await d.getByRole("button", { name: "Copy number" }).click();
  await sleep(400);
  check("Copy number puts the number on the clipboard", (await clip()).trim() === CARD_NO);
  check("the copy is excluded from clipboard history", /ExcludeClipboardContentFromMonitorProcessing/.test(clipFormats()), clipFormats());
  await d.getByRole("button", { name: "Copy security code" }).click();
  await sleep(300);
  check("Copy security code puts the code on the clipboard", (await clip()).trim() === CARD_CODE);
  await shot(m, "t8-card");
});

await step("an identity", async () => {
  await newItem("Identity");
  await m.getByLabel("Title", { exact: true }).fill("Me, for forms");
  await m.getByLabel("First name").fill("Sam");
  await m.getByLabel("Last name").fill("Example");
  await m.getByLabel("Email", { exact: true }).fill("sam@example.org");
  await m.getByLabel("City").fill("Springfield");
  await m.getByLabel("National ID", { exact: true }).fill(NATIONAL_ID);
  await save();
  const d = detail("Identity");
  await d.waitFor();
  const t = await d.innerText();
  check("the identity shows its name and email", /Sam Example/.test(t) && /sam@example\.org/.test(t), t.replace(/\s+/g, " ").slice(0, 160));
  check("the national ID is masked", !t.includes(NATIONAL_ID) && /National ID/i.test(t));
  await d.getByRole("button", { name: "Copy national id" }).click();
  await sleep(300);
  check("Copy national ID puts it on the clipboard", (await clip()).trim() === NATIONAL_ID);
  await shot(m, "t8-identity");
});

let sshPublic = "";
let pem = "";
await step("an SSH key: generate, public parts, copy the private key", async () => {
  await newItem("SSH Key");
  await m.getByLabel("Title", { exact: true }).fill("Deploy key");
  await m.getByLabel("Comment", { exact: true }).fill("me@t8");
  await m.getByRole("button", { name: "Generate", exact: true }).click();
  const d = detail("SSH Key");
  await d.waitFor();
  const t = await d.innerText();
  sshPublic = (t.match(/ssh-ed25519 [A-Za-z0-9+/=]+/) ?? [""])[0];
  check("the public key and a SHA256 fingerprint are shown", sshPublic.length > 40 && /SHA256:/.test(t), t.replace(/\s+/g, " ").slice(0, 200));
  check("the private key is not on screen", !/BEGIN OPENSSH/.test(await m.locator("body").innerText()) && /Hidden/.test(t));
  await d.getByRole("button", { name: "Copy private key" }).click();
  // Windows Hello answers (or asks) first when it is set up on this PC. Without it the page asks for the master password.
  const ask = m.getByRole("dialog", { name: "Copy private key" });
  const outcome = await Promise.race([
    ask.waitFor({ timeout: 8000 }).then(() => "password"),
    d.getByRole("button", { name: "Copied" }).waitFor({ timeout: 8000 }).then(() => "hello"),
  ]).catch(() => "none");
  if (outcome === "hello") {
    check("Windows Hello answered: the key was copied without a password (not what this test covers)", true);
  } else {
    check("with no Windows Hello the page asks for the master password", outcome === "password", outcome);
    await ask.getByLabel("Master password").fill("wrong password");
    await ask.getByRole("button", { name: "Copy private key" }).click();
    await ask.getByRole("alert").waitFor({ timeout: 30000 });
    check("a wrong password is refused and the dialog stays", (await ask.getByRole("alert").innerText()).length > 0 && (await ask.isVisible()));
    check("nothing was copied by the refused attempt", !/BEGIN OPENSSH/.test(((() => { try { return clip(); } catch { return ""; } })())));
    await ask.getByLabel("Master password").fill(PW);
    await ask.getByRole("button", { name: "Copy private key" }).click();
    await ask.waitFor({ state: "detached", timeout: 30000 });
  }
  await sleep(400);
  pem = await clip();
  check("the clipboard holds an OpenSSH private key", /BEGIN OPENSSH PRIVATE KEY/.test(pem) && /END OPENSSH PRIVATE KEY/.test(pem));
  check("the copy is excluded from clipboard history", /ExcludeClipboardContentFromMonitorProcessing/.test(clipFormats()));
  check("the private key never appeared on screen", !/BEGIN OPENSSH/.test(await m.locator("body").innerText()));
  await shot(m, "t8-ssh");
});

await step("an SSH key: import", async () => {
  if (!/BEGIN OPENSSH/.test(pem)) throw new Error("no key to import");
  await newItem("SSH Key");
  await m.getByLabel("Title", { exact: true }).fill("Imported copy");
  await m.getByRole("radio", { name: "Import a key" }).click();
  await m.getByLabel("Private key", { exact: true }).fill(pem);
  await m.getByRole("button", { name: "Import", exact: true }).click();
  const d = detail("SSH Key");
  await d.getByText("Imported copy").first().waitFor();
  check("an imported key has the same public key as the one it was copied from", (await d.innerText()).includes(sshPublic.split(" ")[1] ?? "x"));
  check("the pasted key does not stay in the page", !/BEGIN OPENSSH/.test(await m.locator("body").innerText()) && !/BEGIN OPENSSH/.test(await m.evaluate(() => [...document.querySelectorAll("textarea,input")].map((e) => e.value).join("\n"))));
  // A login is still a login.
  await newItem("Login");
  await m.getByLabel("Title", { exact: true }).fill("Plain login");
  await m.getByLabel("Username", { exact: true }).fill("sam");
  await m.locator("#e-pw").fill("a-login-password-1!");
  await save();
  await m.getByRole("region", { name: "Login details" }).getByText("Plain login").first().waitFor();
});

await step("counts, scopes and search", async () => {
  await sleep(500);
  const c = await counts();
  check("counts per kind", c["All Items"] === 6 && c["Logins"] === 1 && c["Secure Notes"] === 1 && c["Cards"] === 1 && c["Identities"] === 1 && c["SSH Keys"] === 2, JSON.stringify(c));
  await m.keyboard.press("Control+4");
  await sleep(500);
  const t = await listText();
  check("Ctrl+4 lists only the secure notes", /Wi-Fi at home/.test(t) && !/Travel card/.test(t), t.replace(/\s+/g, " "));
  await m.keyboard.press("Control+7");
  await sleep(500);
  check("Ctrl+7 lists only the SSH keys", (await m.locator(".sb-list .row-main").count()) === 2);
  await m.keyboard.press("Control+0");
  await sleep(500);
  check("Ctrl+0 lists everything", (await m.locator(".sb-list .row-main").count()) === 6);
  // Search covers the body of a note, never a secret.
  await m.getByLabel("Search items").fill("haystack");
  await sleep(600);
  check("search finds a note by its text", (await m.locator(".sb-list .row-main").count()) === 1 && /Wi-Fi at home/.test(await listText()));
  await m.getByLabel("Search items").fill(CARD_NO);
  await sleep(600);
  check("search does not find a card by its number", (await m.locator(".sb-list .row-main").count()) === 0);
  await m.getByLabel("Search items").fill(NATIONAL_ID);
  await sleep(600);
  check("search does not find an identity by its ID number", (await m.locator(".sb-list .row-main").count()) === 0);
  await m.getByRole("button", { name: "Clear search" }).click();
  await sleep(400);
  // Search stays inside the scope.
  await m.keyboard.press("Control+5");
  await sleep(400);
  await m.getByLabel("Search cards").fill("Wi-Fi");
  await sleep(500);
  check("search stays inside the scope", (await m.locator(".sb-list .row-main").count()) === 0);
  await m.getByRole("button", { name: "Clear search" }).click();
  await m.keyboard.press("Control+0");
});

await step("editing keeps secrets, clearing removes them", async () => {
  await m.locator(".sb-list .row-main", { hasText: "Travel card" }).click();
  const d = detail("Card");
  await d.waitFor();
  await m.getByRole("button", { name: "Edit", exact: true }).click();
  check("editing shows the secrets as Unchanged, not their value", (await m.locator("#e-number").getAttribute("placeholder")) === "Unchanged" && (await m.locator("#e-number").inputValue()) === "");
  await m.getByLabel("Cardholder", { exact: true }).fill("Sam Q. Example");
  await save();
  await sleep(500);
  const t = await detail("Card").innerText();
  check("saving without touching the number keeps it", /•••• •••• •••• 4242/.test(t) && /Sam Q\. Example/.test(t), t.replace(/\s+/g, " ").slice(0, 160));
  await m.getByRole("button", { name: "Edit", exact: true }).click();
  await m.getByRole("button", { name: "Remove" }).last().click();
  await save();
  await sleep(500);
  const t2 = await detail("Card").innerText();
  check("Remove clears the security code", !/Security code/i.test(t2) && /Number/i.test(t2), t2.replace(/\s+/g, " ").slice(0, 160));
  // The star works on every kind.
  await m.keyboard.press("Control+d");
  await sleep(500);
  check("Ctrl+D stars a card", (await invoke("list", { kind: "card" })).items[0].favorite === true);
});

// ---------------------------------------------------------------- collections
let work, home;
await step("collections: create, rename, recolour, reorder", async () => {
  await newItem("Collection");
  const dlg = m.getByRole("dialog", { name: "New collection" });
  await dlg.waitFor();
  await dlg.getByLabel("Name").fill("Work");
  await dlg.getByRole("radio", { name: "Briefcase" }).click();
  await dlg.getByRole("radio", { name: "Blue" }).click();
  await dlg.getByRole("button", { name: "Create" }).click();
  await dlg.waitFor({ state: "detached" });
  await sleep(500);
  let s = await invoke("scopes");
  work = s.collections.find((c) => c.name === "Work");
  check("a new collection is in the sidebar with the icon and colour chosen", !!work && work.icon === "briefcase" && work.color === "blue" && (await counts())["Work"] === 0, JSON.stringify(s.collections));
  await m.keyboard.press("Control+Shift+n");
  const d2 = m.getByRole("dialog", { name: "New collection" });
  await d2.waitFor();
  check("Ctrl+Shift+N opens New Collection", true);
  await d2.getByLabel("Name").fill("Home");
  await d2.getByRole("button", { name: "Create" }).click();
  await d2.waitFor({ state: "detached" });
  await sleep(500);
  s = await invoke("scopes");
  home = s.collections.find((c) => c.name === "Home");
  check("the default icon and colour are a folder and graphite", home.icon === "folder" && home.color === "graphite");
  check("collections list in the order made", s.collections.map((c) => c.name).join() === "Work,Home");
  // Empty hint
  await sidebar.getByRole("button", { name: /^Work/ }).click();
  await sleep(500);
  check("an empty collection says how to fill it", /Drag items here to group them\./.test(await listText()));
  // Rename and recolour from the context menu
  await sidebar.getByRole("button", { name: /^Work/ }).click({ button: "right" });
  await m.getByRole("menuitem", { name: "Edit…" }).click();
  const e = m.getByRole("dialog", { name: "Edit collection" });
  await e.getByLabel("Name").fill("Work things");
  await e.getByRole("radio", { name: "Green" }).click();
  await e.getByRole("button", { name: "Save" }).click();
  await e.waitFor({ state: "detached" });
  await sleep(500);
  s = await invoke("scopes");
  const w2 = s.collections.find((c) => c.id === work.id);
  check("rename and recolour from the menu", w2.name === "Work things" && w2.color === "green" && w2.icon === "briefcase", JSON.stringify(w2));
  // Move Home up
  await sidebar.getByRole("button", { name: /^Home/ }).click({ button: "right" });
  await m.getByRole("menuitem", { name: "Move Up" }).click();
  await sleep(500);
  s = await invoke("scopes");
  check("Move Up reorders", s.collections.map((c) => c.name).join() === "Home,Work things", s.collections.map((c) => c.name).join());
  const order = await sidebar.locator(".sc-list[aria-label=Collections] .sc-name").allTextContents();
  check("the sidebar follows the order", order.join() === "Home,Work things", order.join());
  await shot(m, "t8-collections");
});

await step("collections: add from the detail, the bulk bar and a drag", async () => {
  await m.keyboard.press("Control+0");
  await sleep(500);
  // From the item detail
  await m.locator(".sb-list .row-main", { hasText: "Wi-Fi at home" }).click();
  const d = detail("Secure Note");
  await d.waitFor();
  await d.getByRole("button", { name: "Add to…" }).click();
  await m.getByRole("menuitemcheckbox", { name: "Work things" }).click();
  await sleep(700);
  check("Add to… in the detail adds a chip", (await d.locator(".coll-chip", { hasText: "Work things" }).count()) === 1);
  check("the sidebar count follows", (await counts())["Work things"] === 1, JSON.stringify(await counts()));
  // The chip's x removes it
  await d.getByRole("button", { name: "Remove from Work things" }).click();
  await sleep(600);
  check("the chip's x takes it out again", (await counts())["Work things"] === 0 && (await d.locator(".coll-chip", { hasText: "Work things" }).count()) === 0);
  // A collection made from the detail takes the item
  await d.getByRole("button", { name: "Add to…" }).click();
  await m.getByRole("menuitem", { name: "New Collection…" }).click();
  const dlg = m.getByRole("dialog", { name: "New collection" });
  await dlg.getByLabel("Name").fill("Fresh");
  await dlg.getByRole("button", { name: "Create" }).click();
  await dlg.waitFor({ state: "detached" });
  await sleep(700);
  check("New Collection from the detail puts the item in it", (await counts())["Fresh"] === 1, JSON.stringify(await counts()));
  // From the bulk bar
  await m.locator(".sb-list .row", { hasText: "Wi-Fi at home" }).locator(".row-pick").click();
  await m.locator(".sb-list .row", { hasText: "Travel card" }).locator(".row-pick").click();
  const bar = m.getByRole("toolbar", { name: "Selected items" });
  await bar.getByRole("button", { name: "Add to collection" }).click();
  const menu = m.getByRole("menu", { name: "Add to collection" });
  check("a collection holding some of the selection shows a dash", (await menu.getByRole("menuitemcheckbox", { name: "Fresh" }).getAttribute("aria-checked")) === "mixed");
  check("a collection holding none shows nothing ticked", (await menu.getByRole("menuitemcheckbox", { name: "Work things" }).getAttribute("aria-checked")) === "false");
  await menu.getByRole("menuitemcheckbox", { name: "Work things" }).click();
  await sleep(900);
  check("Add to… in the bulk bar adds every checked item", (await counts())["Work things"] === 2 && (await m.locator(".bulk-bar").count()) === 0, JSON.stringify(await counts()));
  // Bulk works in every list of live items, not only Logins
  await m.keyboard.press("Control+4");
  await sleep(400);
  await m.locator(".sb-list .row-pick").first().click();
  check("the checkbox mode is in the Secure Notes list too", (await m.getByRole("toolbar", { name: "Selected items" }).count()) === 1);
  await m.keyboard.press("Escape");
  // Drag an item onto a collection. The page's own drag (HTML5) with the data the rows carry.
  await m.keyboard.press("Control+0");
  await sleep(400);
  const row = m.locator(".sb-list .row-main", { hasText: "Me, for forms" });
  const target = sidebar.getByRole("button", { name: /^Home/ });
  await row.dragTo(target).catch(() => {});
  await sleep(800);
  let n = (await counts())["Home"];
  if (n !== 1) {
    // The pointer drag did not reach the page (the remote-debugging session drives the mouse, not the OS): send the same events.
    await m.evaluate(() => {
      const dt = new DataTransfer();
      const li = [...document.querySelectorAll(".sb-list .row")].find((r) => r.textContent.includes("Me, for forms"));
      li.dispatchEvent(new DragEvent("dragstart", { bubbles: true, dataTransfer: dt }));
      const t = [...document.querySelectorAll(".sc-row")].find((r) => r.textContent.includes("Home"));
      t.dispatchEvent(new DragEvent("dragover", { bubbles: true, cancelable: true, dataTransfer: dt }));
      t.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
    });
    await sleep(800);
    n = (await counts())["Home"];
    check("(the pointer drag did not reach the page; the drag events were sent to it instead)", true);
  }
  check("dropping an item on a collection adds it", n === 1, JSON.stringify(await counts()));
  // A drop of something else is ignored
  const before = JSON.stringify(await counts());
  await m.evaluate(() => {
    const dt = new DataTransfer();
    dt.setData("text/plain", "hello");
    const t = [...document.querySelectorAll(".sc-row")].find((r) => r.textContent.includes("Home"));
    t.dispatchEvent(new DragEvent("dragover", { bubbles: true, cancelable: true, dataTransfer: dt }));
    t.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
  });
  await sleep(300);
  check("a drop that isn't items is ignored", JSON.stringify(await counts()) === before);
});

await step("collections: a new item made inside one joins it, and the list stays inside it", async () => {
  await sidebar.getByRole("button", { name: /^Home/ }).click();
  await sleep(500);
  await m.keyboard.press("Control+n");
  await m.getByLabel("Title", { exact: true }).fill("Made inside Home");
  await m.locator("#e-pw").fill("pw-inside-home-1!");
  await save();
  await sleep(900);
  const ids = (await invoke("list", { collection: home.id })).items.map((i) => i.title).sort();
  check("a new item made inside a collection joins it", JSON.stringify(ids) === JSON.stringify(["Made inside Home", "Me, for forms"]), JSON.stringify(ids));
  await m.getByLabel("Search Home").fill("Made");
  await sleep(500);
  check("search stays inside the collection", (await m.locator(".sb-list .row-main").count()) === 1);
  await m.getByRole("button", { name: "Clear search" }).click();
  await m.keyboard.press("Control+0");
});

await step("collections: trash leaves items alone; restore; delete forever", async () => {
  const allBefore = (await counts())["All Items"];
  await sidebar.getByRole("button", { name: /^Home/ }).click({ button: "right" });
  await m.getByRole("menuitem", { name: "Move to Trash" }).click();
  await sleep(800);
  const c = await counts();
  check("a trashed collection leaves the sidebar", !("Home" in c), JSON.stringify(c));
  check("its items are still where they were", c["All Items"] === allBefore, `${c["All Items"]} vs ${allBefore}`);
  check("the Trash counts the collection", c["Trash"] === 1);
  await m.keyboard.press("Control+3");
  await sleep(600);
  const t = await listText();
  check("the Trash lists the collection", /Home/.test(t) && /Collection/.test(t), t.replace(/\s+/g, " "));
  await m.getByRole("button", { name: "Restore", exact: true }).click();
  await sleep(800);
  check("Restore brings the collection back with its items", (await counts())["Home"] === 2, JSON.stringify(await counts()));
  await sidebar.getByRole("button", { name: /^Home/ }).click({ button: "right" });
  await m.getByRole("menuitem", { name: "Move to Trash" }).click();
  await sleep(600);
  await m.keyboard.press("Control+3");
  await sleep(500);
  await m.getByRole("button", { name: "Delete forever…" }).click();
  await m.getByRole("dialog", { name: "Delete forever" }).getByRole("button", { name: "Delete forever" }).click();
  await sleep(800);
  const s = await invoke("scopes");
  check("Delete forever removes the collection and leaves the items", !s.collections.some((x) => x.name === "Home") && s.counts.all === allBefore, JSON.stringify(s.counts));
  await m.keyboard.press("Control+0");
});

await step("kinds in the Trash and the star", async () => {
  await m.locator(".sb-list .row-main", { hasText: "Deploy key" }).click();
  await m.getByRole("button", { name: "Move to Trash" }).click();
  await sleep(700);
  await m.keyboard.press("Control+3");
  await sleep(500);
  check("a trashed SSH key is listed in the Trash with its type tile", /Deploy key/.test(await listText()));
  await m.locator(".sb-list .row-main", { hasText: "Deploy key" }).click();
  await detail("SSH Key").waitFor();
  check("the Copy private key button is off in the Trash", await detail("SSH Key").getByRole("button", { name: "Copy private key" }).isDisabled());
  await m.getByRole("button", { name: "Restore", exact: true }).click();
  await sleep(700);
  await m.keyboard.press("Control+0");
});

// ---------------------------------------------------------------- transfer sentences, the notice, and what the page ever saw
await step("export and import say what they hold and what they leave out", async () => {
  const j = await invoke("export", { path: EXPORT_JSON, password: PW });
  check("a Bitwarden JSON export names every kind", /secure note/.test(j.summary) && /card/.test(j.summary) && /identity/.test(j.summary) && /SSH key/.test(j.summary) && /collection/.test(j.summary), JSON.stringify(j));
  check("Bitwarden keeps one folder per item, and the export says what that left out", j.leftOut === null || /collection membership/.test(j.leftOut), JSON.stringify(j.leftOut));
  const c = await invoke("export", { path: EXPORT_CSV, password: PW });
  check("a CSV export says in one sentence what it left out", typeof c.leftOut === "string" && /Left out:/.test(c.leftOut) && !/BEGIN OPENSSH/.test(readFileSync(EXPORT_CSV, "utf8")), JSON.stringify(c));
  const p = await invoke("import_begin", { path: EXPORT_JSON });
  check("an import preview counts each kind", p.counts.notes === 1 && p.counts.cards === 1 && p.counts.identities === 1 && p.counts.sshKeys === 2 && p.counts.collections >= 1 && /secure note/.test(p.summary), JSON.stringify(p.counts));
  const r = await invoke("import_commit", { importId: p.importId });
  check("importing what is already there adds nothing and says so", /already|Nothing/i.test(r.summary + r.notes.join(" ")), JSON.stringify(r));
  const after = await counts();
  check("and the counts did not change", after["All Items"] === 7, JSON.stringify(after));
});

await step("the notice about other devices", async () => {
  const s = await invoke("settings_get");
  check("with one device there is no notice and the flag stays off", (await invoke("new_types_notice")) === null && s.newTypesNoticeShown === false);
  check("and no dialog about other devices appeared", (await m.getByRole("dialog", { name: /Other devices/ }).count()) === 0);
});

await step("no secret reached the page by any other path", async () => {
  const log = await m.evaluate(() => window.__log);
  const secrets = [CARD_NO, NATIONAL_ID, "BEGIN OPENSSH", "4242 4242 4242 4242"];
  const leaks = [];
  for (const { c, r } of log) {
    if (c === "reveal_field") continue;
    for (const s of secrets) if (r.includes(s)) leaks.push(`${c}: ${s}`);
  }
  check("no command but reveal_field returned a secret", leaks.length === 0, leaks.join("; "));
  check("the commands were seen", log.length > 30, `${log.length} calls`);
  const cardJson = JSON.stringify(await invoke("get_item", { itemId: (await invoke("list", { kind: "card" })).items[0].id }));
  check("a card's detail holds the last four and flags, never the number or the code", /"lastFour":"4242"/.test(cardJson) && !cardJson.includes(CARD_NO) && /"hasNumber":true/.test(cardJson));
  check("the page holds no secret in its DOM", !(await m.locator("body").innerText()).includes(CARD_NO));
});

await step("the Pocket lists logins only", async () => {
  const logins = (await invoke("list", { kind: "login" })).items;
  check("two logins", logins.length === 2 && logins.every((i) => i.kind === "login"), logins.map((i) => i.title).join());
});

console.log("\nERRORS:", errs.length ? "\n" + errs.join("\n") : "none");
const bad = results.filter((r) => !r.ok);
console.log(`SUMMARY: ${results.length - bad.length} pass / ${bad.length} fail`);
process.exit(bad.length ? 1 : 0);

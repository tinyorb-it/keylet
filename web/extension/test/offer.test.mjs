// Save offers on realistic page shapes (happy-dom): two-step logins, phone/email-only steps, echoed usernames,
// sign-ups without a <form>, sign-ups submitted via fetch (the DOM changes, nothing navigates), shadow DOM.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Window } from "happy-dom";
import { scan } from "../src/content/detect.ts";
import { createOffers, readCredentials, readUsername, looksLikeSubmit } from "../src/content/offer.ts";
import { createStepUsers, STEP_USER_TTL_MS } from "../src/userstep.ts";

const fixture = (name) => readFileSync(new URL(`./fixtures/${name}.html`, import.meta.url), "utf8");
function page(htmlOrName, url = "https://example.com/") {
  const win = new Window({ url });
  win.document.body.innerHTML = htmlOrName.includes("<") ? htmlOrName : fixture(htmlOrName);
  return win.document;
}
const $ = (doc, sel) => doc.querySelector(sel);
const tick = () => new Promise((r) => setTimeout(r, 0));

/** A harness: the "background" memory is shared across pages, as it is in the real extension. */
function world() {
  const sent = [];
  const remembered = [];
  let stored = "";
  const memory = {
    remember: (u) => {
      remembered.push(u);
      stored = u;
    },
    recall: () => Promise.resolve(stored),
  };
  const open = (doc) => {
    let detection = scan(doc);
    const offers = createOffers(() => detection, (c) => sent.push(c), () => Promise.resolve(false), memory);
    const type = (el, value) => {
      el.value = value;
      offers.onInput(el);
    };
    return {
      offers,
      type,
      rescan: () => {
        detection = scan(doc);
        offers.onRescan();
      },
      get detection() {
        return detection;
      },
    };
  };
  return { sent, remembered, memory, open };
}

test("two-step login (Google style): the username typed on step 1 is used on the password page", async () => {
  const w = world();
  const p1 = w.open(page("google-email"));
  const doc1 = p1.detection;
  assert.equal(doc1.forms[0].step, "username");
  const email = [...doc1.forms[0].scope.ownerDocument.querySelectorAll("#identifierId")][0];
  p1.type(email, "me@gmail.com");
  p1.offers.onSubmitLike(email.closest("form").querySelector("button"), true);
  assert.deepEqual(w.remembered, ["me@gmail.com"]);
  assert.deepEqual(w.sent, [], "a username step never offers a save");

  // Full page load: new document, new content script, same memory in the background.
  const doc2 = page("google-password", "https://example.com/pw");
  const p2 = w.open(doc2);
  assert.equal(p2.detection.forms[0].step, "password");
  p2.type($(doc2, "#pw"), "correct horse battery");
  p2.offers.onSubmitLike($(doc2, "button"), true);
  await tick();
  assert.deepEqual(w.sent, [{ username: "me@gmail.com", password: "correct horse battery", signup: undefined }]);
});

test("two-step login (Microsoft style, submit input): Enter in the username field remembers it once", async () => {
  const w = world();
  const doc = page("microsoft");
  const p = w.open(doc);
  assert.equal(p.detection.forms[0].step, "username");
  p.type($(doc, "#i0116"), "me@outlook.com");
  p.offers.onSubmitLike($(doc, "#i0116"), true); // Enter
  p.offers.onSubmitLike($(doc, "#idSIButton9"), true); // then the form's submit
  assert.deepEqual(w.remembered, ["me@outlook.com"]);

  const doc2 = page("microsoft-password");
  const p2 = w.open(doc2);
  p2.type($(doc2, "#i0118"), "Passw0rd!x");
  p2.offers.onSubmitLike($(doc2, "#idSIButton9"), true);
  await tick();
  assert.equal(w.sent.length, 1);
  assert.equal(w.sent[0].username, "me@outlook.com");
});

test("phone login: a tel step is remembered and used for the password step", async () => {
  const w = world();
  const doc = page("phone-login");
  const p = w.open(doc);
  assert.equal(p.detection.forms[0].step, "username");
  assert.equal(p.detection.forms[0].username, $(doc, "#phone"));
  p.type($(doc, "#phone"), "+15551234567");
  p.offers.onSubmitLike($(doc, "button"), true);
  assert.deepEqual(w.remembered, ["+15551234567"]);

  const doc2 = page("google-password");
  const p2 = w.open(doc2);
  p2.type($(doc2, "#pw"), "pw-for-phone-user");
  p2.offers.onSubmitLike($(doc2, "button"), true);
  await tick();
  assert.equal(w.sent[0].username, "+15551234567");
});

test("email-only first step (Amazon): remembered, and the echoed hidden email wins on the password page", async () => {
  const w = world();
  const doc = page("amazon-email");
  const p = w.open(doc);
  const user = p.detection.forms[0].username;
  assert.ok(user);
  p.type(user, "me@example.com");
  p.offers.onSubmitLike(user, true);
  assert.deepEqual(w.remembered, ["me@example.com"]);

  const doc2 = page("amazon-password");
  const p2 = w.open(doc2);
  assert.equal(p2.detection.forms[0].username, null);
  assert.equal(readUsername(p2.detection.forms[0]), "me@example.com");
  p2.type($(doc2, "#ap_password"), "amazon-pass-1");
  p2.offers.onSubmitLike($(doc2, "#signInSubmit"), true);
  await tick();
  assert.equal(w.sent[0].username, "me@example.com");
});

test("a form with its own username never takes the remembered one", async () => {
  const w = world();
  w.memory.remember("someone.else@example.com");
  const doc = page("simple");
  const p = w.open(doc);
  p.type($(doc, "#u"), "bob");
  p.type($(doc, "#p"), "pw-1");
  p.offers.onSubmitLike($(doc, "button, input[type=submit]") ?? $(doc, "form"), true);
  await tick();
  assert.equal(w.sent[0].username, "bob");
});

test("username choice: autocomplete first, then the nearest text field; read-only echo as the last resort", () => {
  const doc = page("nearest-user");
  const forms = scan(doc).forms;
  assert.equal(forms[0].username, $(doc, "#second"), "no hints: the field nearest the password");
  assert.equal(forms[1].username, $(doc, "#hinted"), "autocomplete=username, captcha field ignored");

  const echo = page("readonly-echo");
  const f = scan(echo).forms[0];
  assert.equal(f.username, null);
  assert.equal(f.echoed.length, 1, "the read-only name counts, the CSRF token does not");
  assert.equal(readUsername(f), "sam.reader@example.org");
  $(echo, "#pw").value = "secret-1";
  assert.deepEqual(readCredentials(f), { username: "sam.reader@example.org", password: "secret-1" });
});

test("the save offer is deduped: Enter then the submit event send one offer", async () => {
  const w = world();
  const doc = page("simple");
  const p = w.open(doc);
  p.type($(doc, "#u"), "bob");
  p.type($(doc, "#p"), "pw-1");
  p.offers.onSubmitLike($(doc, "#p"), true);
  p.offers.onSubmitLike($(doc, "form"), true);
  await tick();
  assert.equal(w.sent.length, 1);
});

test("untrusted (page-script) submits never offer or remember", async () => {
  const w = world();
  const doc = page("simple");
  const p = w.open(doc);
  p.type($(doc, "#u"), "bob");
  p.type($(doc, "#p"), "pw-1");
  p.offers.onSubmitLike($(doc, "form"), false);
  await tick();
  assert.deepEqual(w.sent, []);
  const d2 = page("google-email");
  const p2 = w.open(d2);
  p2.type($(d2, "#identifierId"), "x@y.z");
  p2.offers.onSubmitLike($(d2, "button"), false);
  assert.deepEqual(w.remembered, []);
});

test("sign-up without a <form>: React-style SPA, fetch submit, the fields are removed", async () => {
  const w = world();
  const doc = page("spa-signup");
  const p = w.open(doc);
  const f = p.detection.forms[0];
  assert.equal(f.step, "signup");
  assert.equal(f.newPasswords.length, 2);
  p.type($(doc, "#e"), "new.user@example.com");
  p.type($(doc, "#p1"), "Sup3r-secret-pass");
  p.type($(doc, "#p2"), "Sup3r-secret-pass");

  // "Get started" is a type=button div-ish control: nothing says submit, and nothing navigates.
  const btn = $(doc, "#go");
  assert.equal(looksLikeSubmit(btn), null);
  p.offers.onActivate($(doc, "#go span"), true);
  await tick();
  assert.deepEqual(w.sent, [], "nothing yet: no submit signal, fields still there");

  // The app swaps the form for "check your email".
  $(doc, "main").innerHTML = "<h1>Check your email</h1>";
  p.rescan();
  await tick();
  assert.deepEqual(w.sent, [{ username: "new.user@example.com", password: "Sup3r-secret-pass", signup: true }]);
  p.rescan();
  await tick();
  assert.equal(w.sent.length, 1, "once");
});

test("sign-up where the fields are only hidden (route stays mounted) is still caught", async () => {
  const w = world();
  const doc = page("spa-signup");
  const p = w.open(doc);
  p.type($(doc, "#e"), "a@b.co");
  p.type($(doc, "#p1"), "Hidden-route-pw1");
  p.type($(doc, "#p2"), "Hidden-route-pw1");
  $(doc, "main").setAttribute("hidden", "");
  p.rescan();
  await tick();
  assert.equal(w.sent.length, 1);
  assert.equal(w.sent[0].signup, true);
});

test("sign-up: URL change after a click (history.pushState) and pagehide offer; without a click they do not", async () => {
  const w = world();
  const doc = page("spa-signup");
  const p = w.open(doc);
  p.type($(doc, "#e"), "a@b.co");
  p.type($(doc, "#p1"), "Route-change-pw1");
  p.type($(doc, "#p2"), "Route-change-pw1");
  p.offers.onNavigate(); // the user clicked a link to /login: not a sign-up
  p.offers.onPageHide();
  await tick();
  assert.deepEqual(w.sent, []);

  p.offers.onActivate($(doc, "#go"), true);
  p.offers.onNavigate();
  await tick();
  assert.equal(w.sent.length, 1);
  assert.equal(w.sent[0].signup, true);

  const doc2 = page("spa-signup");
  const p2 = w.open(doc2);
  p2.type($(doc2, "#e"), "c@d.co");
  p2.type($(doc2, "#p1"), "Pagehide-pw-12");
  p2.type($(doc2, "#p2"), "Pagehide-pw-12");
  p2.offers.onActivate($(doc2, "#go"), true);
  p2.offers.onPageHide();
  await tick();
  assert.equal(w.sent.length, 2);
});

test("sign-up: confirm that does not match offers nothing", async () => {
  const w = world();
  const doc = page("spa-signup");
  const p = w.open(doc);
  p.type($(doc, "#e"), "a@b.co");
  p.type($(doc, "#p1"), "one-password");
  p.type($(doc, "#p2"), "another-password");
  p.offers.onActivate($(doc, "#go"), true);
  $(doc, "main").remove();
  p.rescan();
  await tick();
  assert.deepEqual(w.sent, []);
});

test("form-less sign-up with the button in a footer outside the field group", async () => {
  const w = world();
  const doc = page("formless-signup-footer");
  const p = w.open(doc);
  const f = p.detection.forms[0];
  assert.equal(f.step, "signup");
  assert.equal(f.newPasswords.length, 2, "two plain password fields = new + confirm");
  assert.equal(f.username, $(doc, "#handle"));
  p.type($(doc, "#handle"), "newhandle");
  p.type($(doc, "#p1"), "Footer-pass-99");
  p.type($(doc, "#p2"), "Footer-pass-99");
  const btn = looksLikeSubmit($(doc, "#create"));
  assert.ok(btn);
  p.offers.onSubmitLike(btn, true);
  await tick();
  assert.deepEqual(w.sent, [{ username: "newhandle", password: "Footer-pass-99", signup: true }]);
});

test("password fields that appear after a first step: the step 1 email becomes the sign-up username", async () => {
  const w = world();
  const doc = page("spa-steps");
  const p = w.open(doc);
  assert.equal(p.detection.forms[0].step, "username");
  p.type($(doc, "#mail"), "step.one@example.com");
  p.offers.onSubmitLike($(doc, "#next"), true);
  assert.deepEqual(w.remembered, ["step.one@example.com"]);

  // The SPA swaps step 1 for the password step in place (same document).
  $(doc, "#app").innerHTML = fixture("spa-step2");
  p.rescan();
  const f = p.detection.forms[0];
  assert.equal(f.step, "signup");
  assert.equal(f.username, null);
  p.type($(doc, "#np"), "Second-step-pw1");
  p.type($(doc, "#np2"), "Second-step-pw1");
  p.offers.onSubmitLike(looksLikeSubmit($(doc, "#finish")), true);
  await tick();
  assert.deepEqual(w.sent, [{ username: "step.one@example.com", password: "Second-step-pw1", signup: true }]);
});

test("shadow DOM sign-up: inputs in an open shadow root", async () => {
  const w = world();
  const doc = page('<div id="host"></div>');
  const sr = $(doc, "#host").attachShadow({ mode: "open" });
  sr.innerHTML =
    '<div class="box"><input type="email" id="em" autocomplete="email"><input type="password" id="a" autocomplete="new-password">' +
    '<input type="password" id="b" autocomplete="new-password"><button type="button" id="go">Sign up</button></div>';
  const p = w.open(doc);
  const f = p.detection.forms[0];
  assert.equal(f.step, "signup");
  assert.equal(f.username, sr.querySelector("#em"));
  p.type(sr.querySelector("#em"), "shadow@example.com");
  p.type(sr.querySelector("#a"), "Shadow-pass-1");
  p.type(sr.querySelector("#b"), "Shadow-pass-1");
  p.offers.onSubmitLike(sr.querySelector("#go"), true);
  await tick();
  assert.deepEqual(w.sent, [{ username: "shadow@example.com", password: "Shadow-pass-1", signup: true }]);
});

test("a password Keylet filled is never offered back", async () => {
  const sent = [];
  const doc = page("simple");
  const d = scan(doc);
  const offers = createOffers(() => d, (c) => sent.push(c), () => Promise.resolve(true));
  $(doc, "#u").value = "bob";
  $(doc, "#p").value = "filled";
  offers.onInput($(doc, "#p"));
  offers.onSubmitLike($(doc, "form"), true);
  await tick();
  assert.deepEqual(sent, []);
});

test("step usernames: per tab, per site, expire after 5 min, cleared on forget/navigation; no passwords", () => {
  let t = 1_000;
  const same = (a, b) => new URL(a).hostname.split(".").slice(-2).join(".") === new URL(b).hostname.split(".").slice(-2).join(".");
  const m = createStepUsers(same, () => t);
  m.remember(7, "https://accounts.example.com", "  me@example.com ");
  assert.equal(m.recall(7, "https://login.example.com"), "me@example.com", "same site");
  assert.equal(m.recall(7, "https://evil.test"), "", "other site");
  assert.equal(m.recall(8, "https://accounts.example.com"), "", "other tab");
  t += STEP_USER_TTL_MS - 1;
  assert.equal(m.recall(7, "https://accounts.example.com"), "me@example.com");
  t += 2;
  assert.equal(m.recall(7, "https://accounts.example.com"), "", "expired");
  m.remember(7, "https://accounts.example.com", "a");
  m.navigated(7, "https://accounts.example.com/next");
  assert.equal(m.recall(7, "https://accounts.example.com"), "a");
  m.navigated(7, "https://other.test");
  assert.equal(m.recall(7, "https://accounts.example.com"), "");
  m.remember(9, "https://accounts.example.com", "b");
  m.forget(9);
  assert.equal(m.recall(9, "https://accounts.example.com"), "");
  m.remember(9, "https://accounts.example.com", "   ");
  assert.equal(m.recall(9, "https://accounts.example.com"), "", "blank is not stored");
});

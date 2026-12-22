// Field detection + fill + save-offer reading on HTML fixtures (happy-dom). Node strips the TS types.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Window } from "happy-dom";
import { scan, iconTargets } from "../src/content/detect.ts";
import { fillPage } from "../src/content/fill.ts";
import { readCredentials, looksLikeSubmit } from "../src/content/offer.ts";

function load(name) {
  const win = new Window({ url: "https://example.com/login" });
  win.document.body.innerHTML = readFileSync(new URL(`./fixtures/${name}.html`, import.meta.url), "utf8");
  return win.document;
}
const $ = (doc, sel) => doc.querySelector(sel);

/** Records input/change events per element. */
function spy(doc) {
  const log = new Map();
  for (const type of ["input", "change"]) {
    doc.addEventListener(type, (e) => {
      const t = e.composedPath()[0];
      const l = log.get(t) ?? {};
      l[type] = { n: (l[type]?.n ?? 0) + 1, bubbles: e.bubbles, composed: e.composed };
      log.set(t, l);
    }, true);
  }
  return log;
}
const CRED = { username: "me@example.com", password: "hunter2-Correct-Horse" };

test("simple form: username before password", () => {
  const doc = load("simple");
  const d = scan(doc);
  assert.equal(d.forms.length, 1);
  assert.equal(d.forms[0].step, "login");
  assert.equal(d.forms[0].username, $(doc, "#u"));
  assert.equal(d.forms[0].password, $(doc, "#p"));
  assert.deepEqual(iconTargets(d), [$(doc, "#u"), $(doc, "#p")]);
});

test("simple form: fill sets values and fires input + change (bubbling, composed)", () => {
  const doc = load("simple");
  const log = spy(doc);
  assert.equal(fillPage(doc, CRED), true);
  assert.equal($(doc, "#u").value, CRED.username);
  assert.equal($(doc, "#p").value, CRED.password);
  for (const sel of ["#u", "#p"]) {
    const l = log.get($(doc, sel));
    assert.equal(l.input.n, 1);
    assert.equal(l.change.n, 1);
    assert.ok(l.input.bubbles && l.input.composed && l.change.bubbles && l.change.composed);
  }
});

test("github-like: autocomplete username wins, hidden tokens ignored", () => {
  const doc = load("github");
  const d = scan(doc);
  assert.equal(d.forms.length, 1);
  assert.equal(d.forms[0].username, $(doc, "#login_field"));
  assert.equal(d.forms[0].password, $(doc, "#password"));
});

test("google email-first step: username only, hidden password not seen", () => {
  const doc = load("google-email");
  const d = scan(doc);
  assert.equal(d.forms.length, 1);
  assert.equal(d.forms[0].step, "username");
  assert.equal(d.forms[0].username, $(doc, "#identifierId"));
  assert.equal(d.forms[0].password, null);
  fillPage(doc, CRED);
  assert.equal($(doc, "#identifierId").value, CRED.username);
  assert.equal($(doc, 'input[name="Passwd"]').value, "", "hidden password stays empty");
});

test("microsoft-like username step (no autocomplete, Next button)", () => {
  const doc = load("microsoft");
  const d = scan(doc);
  assert.equal(d.forms.length, 1);
  assert.equal(d.forms[0].step, "username");
  assert.equal(d.forms[0].username, $(doc, "#i0116"));
  fillPage(doc, CRED);
  assert.equal($(doc, "#i0116").value, CRED.username);
});

test("amazon-ish: email step, then password step with no visible username", () => {
  const one = load("amazon-email");
  const d1 = scan(one);
  assert.equal(d1.forms[0].step, "username");
  assert.equal(d1.forms[0].username, $(one, "#ap_email_login"));

  const two = load("amazon-password");
  const d2 = scan(two);
  assert.equal(d2.forms.length, 1);
  assert.equal(d2.forms[0].step, "password");
  assert.equal(d2.forms[0].username, null);
  assert.equal(d2.forms[0].password, $(two, "#ap_password"));
  fillPage(two, CRED);
  assert.equal($(two, "#ap_password").value, CRED.password);
  assert.equal($(two, 'input[name="email"]').value, "me@example.com", "hidden email untouched");
});

test("react-like markup with no <form>: wrapper divs, placeholder heuristics", () => {
  const doc = load("react-div");
  const d = scan(doc);
  assert.equal(d.forms.length, 1);
  assert.equal(d.forms[0].username, $(doc, "#user"));
  assert.equal(d.forms[0].password, $(doc, "#pass"));
  const log = spy(doc);
  fillPage(doc, CRED);
  assert.equal($(doc, "#pass").value, CRED.password);
  assert.equal(log.get($(doc, "#user")).input.n, 1);
});

test("login + signup on one page: fill goes to the login form only", () => {
  const doc = load("login-signup");
  const d = scan(doc);
  assert.equal(d.forms.length, 2);
  const login = d.forms.find((f) => f.scope.id === "login");
  const signup = d.forms.find((f) => f.scope.id === "signup");
  assert.equal(login.step, "login");
  assert.equal(login.password, $(doc, "#login-pw"));
  assert.equal(signup.step, "signup");
  assert.equal(signup.password, null);
  assert.deepEqual(signup.newPasswords, [$(doc, "#su-pw"), $(doc, "#su-pw2")]);
  assert.equal(signup.username, $(doc, "#su-email"), "full name is not a username");
  assert.deepEqual(iconTargets(d), [$(doc, "#login-email"), $(doc, "#login-pw")]);
  fillPage(doc, CRED);
  assert.equal($(doc, "#login-pw").value, CRED.password);
  assert.equal($(doc, "#su-pw").value, "");
  assert.equal($(doc, "#su-pw2").value, "");
  assert.equal($(doc, "#su-email").value, "");
});

test("focus in the signup form does not make us fill its new-password fields", () => {
  const doc = load("login-signup");
  $(doc, "#su-email").focus();
  fillPage(doc, CRED);
  assert.equal($(doc, "#su-pw").value, "");
  assert.equal($(doc, "#login-pw").value, CRED.password);
});

test("password-only re-auth", () => {
  const doc = load("reauth");
  const d = scan(doc);
  assert.equal(d.forms.length, 1);
  assert.equal(d.forms[0].step, "password");
  assert.equal(d.forms[0].username, null);
  fillPage(doc, CRED);
  assert.equal($(doc, "#reauth").value, CRED.password);
});

test("one-time code: single field takes the TOTP", () => {
  const doc = load("otp-single");
  const d = scan(doc);
  assert.equal(d.forms.length, 0);
  assert.equal(d.otps.length, 1);
  assert.deepEqual(d.otps[0].inputs, [$(doc, "#code")]);
  const log = spy(doc);
  assert.equal(fillPage(doc, { username: "", password: "", totp: "123456" }), true);
  assert.equal($(doc, "#code").value, "123456");
  assert.equal(log.get($(doc, "#code")).change.n, 1);
});

test("one-time code: six split inputs get one digit each", () => {
  const doc = load("otp-split");
  const d = scan(doc);
  assert.equal(d.otps.length, 1);
  assert.equal(d.otps[0].inputs.length, 6);
  fillPage(doc, { username: "", password: "", totp: "804913" });
  assert.equal([...doc.querySelectorAll("input")].map((i) => i.value).join(""), "804913");
});

test("login page with a TOTP: fills credentials and the code field together", () => {
  const doc = load("simple");
  doc.querySelector("form").insertAdjacentHTML("beforeend", '<input name="otp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" id="c">');
  fillPage(doc, { ...CRED, totp: "111222" });
  assert.equal($(doc, "#c").value, "111222");
  assert.equal($(doc, "#p").value, CRED.password);
});

test("open shadow DOM login", () => {
  const doc = load("shadow");
  const host = $(doc, "#host");
  const root = host.attachShadow({ mode: "open" });
  root.append($(doc, "#tpl").content.cloneNode(true));
  const d = scan(doc);
  assert.equal(d.forms.length, 1);
  assert.equal(d.forms[0].username, root.querySelector("#su"));
  assert.equal(d.forms[0].password, root.querySelector("#sp"));
  fillPage(doc, CRED);
  assert.equal(root.querySelector("#sp").value, CRED.password);
  assert.equal(root.querySelector("#su").value, CRED.username);
});

test("honeypot username/password fields are ignored", () => {
  const doc = load("honeypot");
  const d = scan(doc);
  assert.equal(d.forms.length, 1);
  assert.equal(d.forms[0].username, $(doc, "#real-user"));
  assert.equal(d.forms[0].password, $(doc, "#real-pw"));
  fillPage(doc, CRED);
  assert.equal($(doc, "#trap-user").value, "");
  assert.equal($(doc, "#trap-user2").value, "");
  assert.equal($(doc, "#trap-pw").value, "");
});

test("search box and newsletter email are not usernames", () => {
  const doc = load("search-header");
  const d = scan(doc);
  assert.equal(d.forms.length, 1);
  assert.equal(d.forms[0].username, $(doc, "#lu"));
  assert.equal(d.forms[0].password, $(doc, "#lp"));
  fillPage(doc, CRED);
  assert.equal($(doc, "#q").value, "");
  assert.equal($(doc, "#nl").value, "");
});

test("fill uses the native setter (React-style value tracker sees the change)", () => {
  const doc = load("simple");
  const el = $(doc, "#p");
  let tracked = "";
  // What React does: shadow the instance value property with a tracker.
  const proto = Object.getOwnPropertyDescriptor(el.constructor.prototype, "value");
  Object.defineProperty(el, "value", {
    configurable: true,
    get: () => proto.get.call(el),
    set: (v) => {
      tracked = v;
      proto.set.call(el, v);
    },
  });
  fillPage(doc, CRED);
  assert.equal(el.value, CRED.password);
  assert.equal(tracked, "", "instance setter bypassed, as React's tracker needs");
});

test("never fills when there is no form and no code field", () => {
  const win = new Window({ url: "https://example.com/" });
  win.document.body.innerHTML = '<input type="text" name="q"><p>hi</p>';
  assert.equal(fillPage(win.document, CRED), false);
});

test("readCredentials: login, signup (confirm equal / differs), change password", () => {
  const login = load("simple");
  $(login, "#u").value = "bob";
  $(login, "#p").value = "pw-1";
  assert.deepEqual(readCredentials(scan(login).forms[0]), { username: "bob", password: "pw-1" });

  const empty = load("simple");
  assert.equal(readCredentials(scan(empty).forms[0]), null);

  const su = load("login-signup");
  const f = scan(su).forms.find((x) => x.step === "signup");
  $(su, "#su-email").value = "new@example.com";
  $(su, "#su-pw").value = "abc";
  $(su, "#su-pw2").value = "abc";
  assert.deepEqual(readCredentials(f), { username: "new@example.com", password: "abc", signup: true });
  $(su, "#su-pw2").value = "abd";
  assert.equal(readCredentials(f), null);

  const cp = load("change-password");
  const form = scan(cp).forms[0];
  assert.equal(form.password, $(cp, "#old"));
  assert.deepEqual(form.newPasswords, [$(cp, "#new1"), $(cp, "#new2")]);
  $(cp, "#old").value = "old";
  $(cp, "#new1").value = "new";
  $(cp, "#new2").value = "new";
  assert.equal(readCredentials(form).password, "new");
});

test("submit-like controls", () => {
  const doc = load("simple");
  assert.ok(looksLikeSubmit($(doc, "button")));
  const rd = load("react-div");
  assert.ok(looksLikeSubmit($(rd, ".btn")));
  assert.equal(looksLikeSubmit($(rd, "h1")), null);
});

test("fill is only accepted for the origin it was approved for", async () => {
  const { shouldAcceptFill } = await import("../src/content/fill.ts");
  assert.equal(shouldAcceptFill({ origin: "https://example.com" }, "https://example.com"), true);
  assert.equal(shouldAcceptFill({ origin: "https://evil.test" }, "https://example.com"), false);
  assert.equal(shouldAcceptFill({}, "https://example.com"), false);
  assert.equal(shouldAcceptFill({ origin: 5 }, "https://example.com"), false);
});

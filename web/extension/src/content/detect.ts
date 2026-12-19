// Login-form detection. Pure DOM reads: no globals, no side effects, no value reads, so it runs
// under happy-dom in tests. Walks open shadow roots. Never looks at hidden or disabled fields.

export type Step = "login" | "username" | "password" | "signup";

export interface LoginForm {
  /** The <form> or the nearest container that holds the group. */
  scope: Element;
  /** What it is: both fields, a username-only first step, a password-only re-auth, or a new account/password. */
  step: Step;
  username: HTMLInputElement | null;
  /**
   * Echoed identity: read-only or hidden inputs that repeat the username the site already knows (Amazon's password
   * step has `<input type=hidden name=email>`). Only offered when `username` is null. Detection never reads values.
   */
  echoed: HTMLInputElement[];
  /** The existing-password field (never an autocomplete="new-password" one). */
  password: HTMLInputElement | null;
  /** autocomplete="new-password" fields and sign-up confirm fields. Never filled with an existing password. */
  newPasswords: HTMLInputElement[];
}

export interface OtpField {
  /** One input, or the digits of a split code in order. */
  inputs: HTMLInputElement[];
}

export interface Detection {
  forms: LoginForm[];
  otps: OtpField[];
}

const TEXTY = new Set(["text", "email", "tel", ""]);
const USER_RE = /user|e-?mail|login|log-?in|account|identifier|phone|handle|\bid\b|member/i;
const NOT_USER_RE =
  /search|query|captcha|coupon|promo|zip|postal|otp|totp|2fa|mfa|first.?name|last.?name|full.?name|given|family|surname|address|city|country|company|newsletter|subscribe|\bq\b|honeypot|verification|passcode/i;
const CONFIRM_RE = /confirm|repeat|re-?type|verify|again|check/i;
const STRONG_OTP_RE = /otp|totp|2fa|mfa|one.?time|verification.?code|security.?code|auth(?:enticator|entication)?.?code|sms.?code|login.?code/i;
const WEAK_OTP_RE = /code|token|pin\b/i;
const NOT_OTP_RE = /promo|zip|postal|coupon|discount|country|area|voucher|gift|referral|invite|captcha/i;
const STEP_BUTTON_RE = /next|continue|sign.?in|log.?in|submit|proceed|go\b|weiter|suivant/i;

function attr(el: Element, name: string): string {
  return el.getAttribute(name) ?? "";
}
function hints(el: Element): string {
  return [attr(el, "name"), attr(el, "id"), attr(el, "placeholder"), attr(el, "aria-label"), attr(el, "autocomplete"), attr(el, "data-testid")].join(" ");
}
function isInput(el: Element): el is HTMLInputElement {
  return el.localName === "input";
}
function tokens(el: Element): string[] {
  return attr(el, "autocomplete").toLowerCase().split(/\s+/).filter(Boolean);
}

/** The parent in the flat-ish tree: crosses shadow boundaries. */
export function parentOf(n: Node): Node | null {
  const p = n.parentNode;
  if (p && (p as ShadowRoot).host) return (p as ShadowRoot).host;
  return p;
}
export function containsDeep(scope: Node, el: Node): boolean {
  for (let n: Node | null = el; n; n = parentOf(n)) if (n === scope) return true;
  return false;
}

/** Layout is only there in a real browser; headless DOMs report zero everywhere. */
function hasLayout(doc: Document): boolean {
  const b = doc.body?.getBoundingClientRect();
  const h = doc.documentElement.getBoundingClientRect();
  return (b?.height ?? 0) > 0 || h.height > 0;
}

export function isVisible(el: Element, layout = hasLayout(el.ownerDocument)): boolean {
  const view = el.ownerDocument.defaultView;
  for (let n: Node | null = el; n; n = parentOf(n)) {
    if (n.nodeType !== 1) continue;
    const e = n as Element;
    if (e.hasAttribute("hidden") || attr(e, "aria-hidden") === "true") return false;
    if (e.localName === "template") return false;
    const cs = view?.getComputedStyle(e);
    if (cs && (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse")) return false;
    if (cs && e === el && cs.opacity === "0") return false;
  }
  if (layout) {
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return false;
    // Parked far off-screen: a classic honeypot.
    if (r.right < -100 || r.bottom < -100) return false;
  }
  return true;
}

/** Every <input> in document order, inside open shadow roots too. */
export function allInputs(root: Document | ShadowRoot | Element): HTMLInputElement[] {
  const out: HTMLInputElement[] = [];
  const walk = (r: Document | ShadowRoot | Element): void => {
    for (const el of r.querySelectorAll("*")) {
      if (isInput(el)) out.push(el);
      const sr = (el as Element).shadowRoot;
      if (sr) walk(sr);
    }
  };
  walk(root);
  return out;
}

function usable(el: HTMLInputElement, layout: boolean): boolean {
  return !el.disabled && !el.readOnly && isVisible(el, layout);
}

function otpLike(el: HTMLInputElement): boolean {
  const type = (attr(el, "type") || "text").toLowerCase();
  if (type !== "text" && type !== "tel" && type !== "number" && type !== "password") return false;
  if (tokens(el).includes("one-time-code")) return true;
  const h = hints(el);
  if (NOT_OTP_RE.test(h)) return false;
  const max = Number(attr(el, "maxlength")) || 0;
  const numeric = /numeric|decimal/.test(attr(el, "inputmode")) || attr(el, "pattern").includes("\\d") || attr(el, "pattern").includes("0-9");
  if (STRONG_OTP_RE.test(h) && type !== "password") return true;
  if (WEAK_OTP_RE.test(h) && type !== "password" && (numeric || (max >= 6 && max <= 8))) return true;
  return false;
}

function splitOtpGroups(inputs: HTMLInputElement[]): HTMLInputElement[][] {
  const cands = inputs.filter((i) => {
    const type = (attr(i, "type") || "text").toLowerCase();
    return (type === "text" || type === "tel" || type === "number") && Number(attr(i, "maxlength")) === 1;
  });
  const groups: HTMLInputElement[][] = [];
  for (const c of cands) {
    const host = c.parentElement?.parentElement ?? c.parentElement;
    const last = groups[groups.length - 1];
    if (last && last[0] && (last[0].parentElement?.parentElement ?? last[0].parentElement) === host) last.push(c);
    else groups.push([c]);
  }
  return groups.filter((g) => g.length >= 4 && g.length <= 8);
}

function userScore(el: HTMLInputElement): number {
  const type = (attr(el, "type") || "text").toLowerCase();
  if (!TEXTY.has(type)) return -1;
  if (attr(el, "role") === "search" || attr(el, "role") === "combobox") return -1;
  if (Number(attr(el, "maxlength")) === 1) return -1;
  const h = hints(el);
  const ac = tokens(el);
  if (ac.includes("new-password") || ac.includes("one-time-code")) return -1;
  if (ac.some((t) => t === "name" || t === "given-name" || t === "family-name" || t === "street-address" || t === "postal-code")) return -1;
  if (NOT_USER_RE.test(h.replace(/autocomplete/g, "")) && !ac.includes("username") && !ac.includes("email")) return -1;
  if (el.closest?.('[role="search"],[class*="captcha" i]')) return -1;
  let s = 0;
  if (ac.includes("username") || ac.includes("webauthn")) s += 10;
  if (ac.includes("email")) s += 8;
  if (type === "email") s += 4;
  if (USER_RE.test(h)) s += 5;
  if (type === "tel") s -= 1;
  return s;
}

function scopeButtons(scope: Element): string {
  const parts: string[] = [];
  for (const b of scope.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"], a[role="button"]')) {
    parts.push((b.textContent ?? "") + " " + attr(b, "value") + " " + attr(b, "aria-label") + " " + attr(b, "type") + " " + attr(b, "id"));
  }
  return parts.join(" | ");
}

/**
 * Finds the container that holds a password field and its username: the <form>, else the first ancestor
 * that also holds a username candidate before the password.
 */
function scopeFor(pw: HTMLInputElement, order: Map<HTMLInputElement, number>, cands: HTMLInputElement[], passwords: HTMLInputElement[]): Element {
  if (pw.form) return pw.form;
  const at = order.get(pw) ?? 0;
  let a: Node | null = parentOf(pw);
  let fallback: Element | null = null;
  for (let hops = 0; a && a.nodeType === 1 && hops < 8; a = parentOf(a), hops++) {
    const el = a as Element;
    if (el === el.ownerDocument.body || el === el.ownerDocument.documentElement) break;
    fallback ??= el;
    if (cands.some((c) => (order.get(c) ?? 0) < at && containsDeep(el, c))) return el;
  }
  // No username to anchor on (a password-only step, or a sign-up whose fields sit in separate wrappers): the
  // closest ancestor that also holds the other password fields, as long as it holds no other text field.
  if (passwords.length > 1) {
    let b: Node | null = parentOf(pw);
    for (let hops = 0; b && b.nodeType === 1 && hops < 4; b = parentOf(b), hops++) {
      const el = b as Element;
      if (el === el.ownerDocument.body || el === el.ownerDocument.documentElement) break;
      if (cands.some((c) => containsDeep(el, c))) break;
      const inside = passwords.filter((p) => containsDeep(el, p));
      if (inside.length > 3) break;
      if (inside.length > 1) return el;
    }
  }
  return fallback ?? pw.ownerDocument.documentElement;
}

const NOT_ECHO_RE = /token|csrf|xsrf|nonce|authenticity|session|state|captcha|honeypot|search|query/i;
/** Read-only or hidden inputs in `scope` before `anchor` that carry the username the site already knows. */
function echoedFor(scope: Element, anchor: HTMLInputElement, inputs: HTMLInputElement[], order: Map<HTMLInputElement, number>): HTMLInputElement[] {
  const at = order.get(anchor) ?? 0;
  const out: HTMLInputElement[] = [];
  for (const i of inputs) {
    if (i === anchor || i.disabled || (order.get(i) ?? 0) >= at || !containsDeep(scope, i)) continue;
    const type = (attr(i, "type") || "text").toLowerCase();
    const hidden = type === "hidden";
    if (!hidden && !(i.readOnly && TEXTY.has(type))) continue;
    const ac = tokens(i);
    const h = hints(i);
    if (NOT_ECHO_RE.test(h.replace(/autocomplete/g, "")) && !ac.includes("username") && !ac.includes("email")) continue;
    if (ac.includes("username") || ac.includes("email") || type === "email" || USER_RE.test(h)) out.push(i);
  }
  // Explicit autocomplete first, then document order.
  return out.sort((a, b) => Number(tokens(b).some((t) => t === "username" || t === "email")) - Number(tokens(a).some((t) => t === "username" || t === "email")));
}

/** Scans one document (and its open shadow roots). */
export function scan(doc: Document): Detection {
  const layout = hasLayout(doc);
  const inputs = allInputs(doc);
  const order = new Map<HTMLInputElement, number>();
  inputs.forEach((i, n) => order.set(i, n));

  const live = inputs.filter((i) => usable(i, layout));
  const liveSet = new Set(live);

  // One-time codes first: they are never usernames or passwords.
  const otps: OtpField[] = [];
  const otpClaimed = new Set<HTMLInputElement>();
  for (const g of splitOtpGroups(live)) {
    otps.push({ inputs: g });
    g.forEach((i) => otpClaimed.add(i));
  }
  for (const i of live) if (!otpClaimed.has(i) && otpLike(i)) {
    otps.push({ inputs: [i] });
    otpClaimed.add(i);
  }

  const passwords = live.filter((i) => (attr(i, "type") || "").toLowerCase() === "password" && !otpClaimed.has(i));
  const cands = live.filter((i) => !otpClaimed.has(i) && userScore(i) >= 0);

  const forms: LoginForm[] = [];
  const claimedUser = new Set<HTMLInputElement>();
  const done = new Set<HTMLInputElement>();

  const pickUser = (scope: Element, before: HTMLInputElement): HTMLInputElement | null => {
    const at = order.get(before) ?? 0;
    let best: HTMLInputElement | null = null;
    let bestScore = -Infinity;
    for (const c of cands) {
      if (claimedUser.has(c) || (order.get(c) ?? 0) >= at || !containsDeep(scope, c)) continue;
      const s = userScore(c) + 0.001 * (order.get(c) ?? 0); // nearest wins ties
      if (s > bestScore) {
        best = c;
        bestScore = s;
      }
    }
    return best;
  };

  for (const pw of passwords) {
    if (done.has(pw)) continue;
    const scope = scopeFor(pw, order, cands, passwords);
    const group = passwords.filter((p) => !done.has(p) && containsDeep(scope, p));
    group.forEach((p) => done.add(p));

    const hinted = group.filter((p) => tokens(p).includes("new-password"));
    const rest = group.filter((p) => !hinted.includes(p));
    const confirms = rest.filter((p) => CONFIRM_RE.test(hints(p)));
    const plain = rest.filter((p) => !confirms.includes(p));
    let current: HTMLInputElement | null = null;
    let fresh: HTMLInputElement[] = [];
    if (hinted.length) {
      fresh = [...hinted, ...confirms];
      current = plain[0] ?? null;
    } else if (confirms.length) {
      const last = plain.pop();
      fresh = last ? [last, ...confirms] : [...confirms];
      current = plain[0] ?? null;
    } else if (plain.length >= 2) {
      fresh = plain;
    } else {
      current = plain[0] ?? null;
    }
    const anchor = current ?? fresh[0] ?? pw;
    const username = pickUser(scope, anchor);
    if (username) claimedUser.add(username);
    const step: Step = current ? (username ? "login" : "password") : "signup";
    const echoed = username ? [] : echoedFor(scope, anchor, inputs, order);
    forms.push({ scope, step, username, echoed, password: current, newPasswords: fresh });
  }

  // Username-only steps (Google, Microsoft, Apple, Amazon style): no password in view yet.
  const newScopes = forms.filter((f) => f.newPasswords.length).map((f) => f.scope);
  for (const c of cands) {
    if (claimedUser.has(c) || !liveSet.has(c)) continue;
    const ac = tokens(c);
    const scope: Element = c.form ?? ((): Element => {
      let n: Node | null = parentOf(c);
      let top: Element | null = null;
      for (let h = 0; n && n.nodeType === 1 && h < 4; n = parentOf(n), h++) {
        const el = n as Element;
        if (el === el.ownerDocument.body) break;
        top = el;
        if (el.querySelector('button, input[type="submit"], [role="button"]')) return el;
      }
      return top ?? c.ownerDocument.documentElement;
    })();
    if (newScopes.some((s) => containsDeep(s, c) || containsDeep(scope, s as Node))) continue;
    const strong = ac.includes("username") || ac.includes("webauthn");
    const looksUser = USER_RE.test(hints(c)) || attr(c, "type").toLowerCase() === "email" || ac.includes("email");
    const nextish = STEP_BUTTON_RE.test(scopeButtons(scope));
    const textsInScope = cands.filter((x) => containsDeep(scope, x)).length;
    if (strong || (looksUser && nextish && textsInScope === 1)) {
      claimedUser.add(c);
      forms.push({ scope, step: "username", username: c, echoed: [], password: null, newPasswords: [] });
    }
  }

  forms.sort((a, b) => {
    const ai = order.get((a.username ?? a.password ?? a.newPasswords[0]) as HTMLInputElement) ?? 0;
    const bi = order.get((b.username ?? b.password ?? b.newPasswords[0]) as HTMLInputElement) ?? 0;
    return ai - bi;
  });
  return { forms, otps };
}

/** Fields that get the Keylet icon: logins only, never sign-up or new-password fields. */
export function iconTargets(d: Detection): HTMLInputElement[] {
  const out: HTMLInputElement[] = [];
  for (const f of d.forms) {
    if (f.step === "signup") continue;
    if (f.username) out.push(f.username);
    if (f.password) out.push(f.password);
  }
  return out;
}

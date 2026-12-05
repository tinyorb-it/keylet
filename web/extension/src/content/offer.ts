// Save offers: notices a login/signup submission and hands the credentials to the background once.
// Everything typed lives in this closure, never on window or in the page.
import { containsDeep, isVisible, parentOf } from "./detect.ts";
import type { Detection, LoginForm } from "./detect.ts";

export interface Credentials {
  username: string;
  password: string;
  /** A new account or new password (sign-up / change-password form): the bar says "Save new login". */
  signup?: boolean;
}

/**
 * The username of a form: the field detection picked (autocomplete=username/email first, then the nearest text
 * field before the password), else a read-only or hidden input that echoes the name the site already knows.
 */
export function readUsername(f: LoginForm): string {
  const own = f.username?.value.trim();
  if (own) return own;
  if (f.username) return "";
  for (const e of f.echoed) {
    const v = e.value.trim();
    if (v) return v;
  }
  return "";
}

/** What the form holds right now. Sign-up and change-password forms give the new password. */
export function readCredentials(f: LoginForm): Credentials | null {
  let password = "";
  if (f.newPasswords.length) {
    const vals = f.newPasswords.map((p) => p.value).filter(Boolean);
    const first = vals[0];
    if (first === undefined || vals.some((v) => v !== first)) return null; // empty, or confirm does not match
    password = first;
  } else if (f.password) {
    password = f.password.value;
  }
  if (!password) return null;
  const c: Credentials = { username: readUsername(f), password };
  if (f.newPasswords.length > 0 && !f.password) c.signup = true;
  return c;
}

interface Typed {
  username: string;
  password: string;
  signup: boolean;
  at: number;
  offeredKey: string;
  /** The password inputs, to notice when the page removes or hides them. */
  fields: HTMLInputElement[];
  /** A trusted click or Enter happened after the typing: the user pressed something. */
  armed: boolean;
}
interface StepUser {
  username: string;
  at: number;
  sent: string;
}

const SUBMITISH = /sign.?in|log.?in|submit|continue|next|sign.?up|create|register|join|save|update|change|reset|confirm|weiter|anmelden/i;
const BUTTONISH = 'button, input[type="submit"], input[type="button"], input[type="image"], [role="button"], a';
const TYPED_TTL = 120_000;

/** Where a username typed on a first step is kept until the password step asks for it. */
export interface UserMemory {
  remember(username: string): void;
  recall(): Promise<string>;
}

export interface Offers {
  onInput(target: Element): void;
  /** A submit event, Enter in a field, or a click on a submit-like control. */
  onSubmitLike(target: Element, trusted: boolean): void;
  /** Any trusted click or Enter: the user pressed something after typing (covers custom div buttons). */
  onActivate(target: Element, trusted: boolean): void;
  /** After every rescan: catches SPA logins whose form vanished. */
  onRescan(): void;
  /** The URL changed without a page load (history API, hash, Navigation API). */
  onNavigate(): void;
  /** The page is going away (reload, navigation, tab close). */
  onPageHide(): void;
}

export function createOffers(
  getDetection: () => Detection,
  send: (c: Credentials) => void,
  /** True when the password is the one Keylet just filled. */
  wasFilled: (password: string) => Promise<boolean>,
  memory: UserMemory = { remember: () => {}, recall: () => Promise.resolve("") },
): Offers {
  const typed = new Map<Element, Typed>();
  const steps = new Map<Element, StepUser>();

  const anchorOf = (f: LoginForm): HTMLInputElement | null => f.username ?? f.password ?? f.newPasswords[0] ?? null;

  /** The form that holds `el`; for a control outside every scope (form-less fields, a footer button) the one form near it. */
  const formFor = (el: Element): LoginForm | null => {
    const forms = getDetection().forms;
    for (let n: Node | null = el; n; n = parentOf(n)) {
      for (const f of forms) if (n === f.scope) return f;
    }
    let n: Node | null = parentOf(el);
    for (let hops = 0; n && n.nodeType === 1 && hops < 4; n = parentOf(n), hops++) {
      const e = n as Element;
      if (e === e.ownerDocument.body || e === e.ownerDocument.documentElement) break;
      const near = forms.filter((f) => {
        const a = anchorOf(f);
        return a !== null && containsDeep(e, a);
      });
      if (near.length === 1) return near[0] ?? null;
      if (near.length > 1) return null; // ambiguous
    }
    return null;
  };

  const offer = (scope: Element, c: Credentials | null): void => {
    if (!c) return;
    const t = typed.get(scope);
    const key = c.username + "\0" + c.password;
    if (t?.offeredKey === key) return; // once per submission
    if (t) t.offeredKey = key;
    else typed.set(scope, { username: c.username, password: c.password, signup: c.signup === true, at: Date.now(), offeredKey: key, fields: [], armed: true });
    void wasFilled(c.password).then(async (same) => {
      if (same) return;
      // A password-only step (Google, Microsoft, Apple, banks): the name was typed on the step before.
      const username = c.username || (await memory.recall().catch(() => ""));
      send({ username, password: c.password, signup: c.signup });
    });
  };

  const rememberStep = (scope: Element): void => {
    const s = steps.get(scope);
    if (!s || !s.username || s.sent === s.username) return;
    s.sent = s.username;
    memory.remember(s.username);
  };

  const goneNow = (scope: Element, t: Typed): boolean =>
    !scope.isConnected || (t.fields.length > 0 && t.fields.every((p) => !p.isConnected || !isVisible(p)));

  /** Offers every typed, not yet offered login; `only` narrows it to records that qualify. */
  const flush = (only: (t: Typed) => boolean): void => {
    for (const [scope, t] of typed) {
      if (t.password && t.offeredKey === "" && only(t)) {
        offer(scope, { username: t.username, password: t.password, signup: t.signup });
        typed.delete(scope);
      }
    }
  };

  return {
    onInput(target) {
      const f = formFor(target);
      if (!f) return;
      if (f.step === "username") {
        const username = readUsername(f);
        const s = steps.get(f.scope);
        if (s) Object.assign(s, { username, at: Date.now() });
        else steps.set(f.scope, { username, at: Date.now(), sent: "" });
        return;
      }
      const c = readCredentials(f);
      const t = typed.get(f.scope);
      const username = readUsername(f);
      const fields = [f.password, ...f.newPasswords].filter((x): x is HTMLInputElement => x !== null);
      if (!c) {
        // Emptied, or the confirm field disagrees: there is no password worth offering until it is typed again.
        if (t) Object.assign(t, { username, password: "" });
        return;
      }
      if (t) Object.assign(t, { username: c.username, password: c.password, signup: c.signup === true, at: Date.now(), fields, armed: false });
      else typed.set(f.scope, { username: c.username, password: c.password, signup: c.signup === true, at: Date.now(), offeredKey: "", fields, armed: false });
    },
    onSubmitLike(target, trusted) {
      if (!trusted) return; // page script can't trigger an offer
      const f = formFor(target);
      if (!f) return;
      if (f.step === "username") {
        const username = readUsername(f);
        if (username) {
          const s = steps.get(f.scope);
          if (s) Object.assign(s, { username, at: Date.now() });
          else steps.set(f.scope, { username, at: Date.now(), sent: "" });
        }
        rememberStep(f.scope);
        return;
      }
      offer(f.scope, readCredentials(f) ?? snapshot(typed.get(f.scope)));
    },
    onActivate(target, trusted) {
      if (!trusted || !target.closest(BUTTONISH)) return;
      for (const t of typed.values()) t.armed = true;
    },
    onRescan() {
      const now = Date.now();
      for (const [scope, t] of typed) {
        if (now - t.at > TYPED_TTL) {
          typed.delete(scope);
        } else if (goneNow(scope, t)) {
          if (t.password && t.offeredKey === "") offer(scope, { username: t.username, password: t.password, signup: t.signup });
          typed.delete(scope);
        }
      }
      for (const [scope, s] of steps) {
        if (now - s.at > TYPED_TTL) steps.delete(scope);
        else if (!scope.isConnected) {
          rememberStep(scope); // the step vanished (SPA): that is a submit
          steps.delete(scope);
        }
      }
    },
    onNavigate() {
      for (const scope of steps.keys()) rememberStep(scope);
      flush((t) => t.armed);
    },
    onPageHide() {
      for (const scope of steps.keys()) rememberStep(scope);
      flush((t) => t.armed);
    },
  };
}

function snapshot(t: Typed | undefined): Credentials | null {
  return t?.password ? { username: t.username, password: t.password, signup: t.signup } : null;
}

/** Is this click target a control that would submit a login? */
export function looksLikeSubmit(target: Element): Element | null {
  const el = target.closest('button, input[type="submit"], input[type="button"], [role="button"], a');
  if (!el) return null;
  const type = (el.getAttribute("type") ?? "").toLowerCase();
  if (type === "submit") return el;
  if (el.localName === "button" && type !== "button" && type !== "reset" && !el.hasAttribute("form")) return el; // default type is submit
  const text = (el.textContent ?? "") + " " + (el.getAttribute("value") ?? "") + " " + (el.getAttribute("aria-label") ?? "");
  return SUBMITISH.test(text) ? el : null;
}

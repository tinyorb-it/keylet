// Save offers: notices a login/signup submission and hands the credentials to the background once.
// Everything typed lives in this closure, never on window or in the page.
import { parentOf } from "./detect.ts";
import type { Detection, LoginForm } from "./detect.ts";

export interface Credentials {
  username: string;
  password: string;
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
  return { username: f.username?.value ?? "", password };
}

interface Typed {
  username: string;
  password: string;
  at: number;
  offeredKey: string;
}

const SUBMITISH = /sign.?in|log.?in|submit|continue|next|sign.?up|create|register|join|save|update|change|reset|confirm|weiter|anmelden/i;
const TYPED_TTL = 60_000;

export interface Offers {
  onInput(target: Element): void;
  /** A submit event, Enter in a field, or a click on a submit-like control. */
  onSubmitLike(target: Element, trusted: boolean): void;
  /** After every rescan: catches SPA logins whose form vanished. */
  onRescan(): void;
}

export function createOffers(
  getDetection: () => Detection,
  send: (c: Credentials) => void,
  /** True when the password is the one Keylet just filled. */
  wasFilled: (password: string) => Promise<boolean>,
): Offers {
  const typed = new Map<Element, Typed>();

  const formFor = (el: Element): LoginForm | null => {
    let best: LoginForm | null = null;
    for (const f of getDetection().forms) {
      for (let n: Node | null = el; n; n = parentOf(n)) {
        if (n === f.scope) {
          best = f;
          break;
        }
      }
      if (best) break;
    }
    return best;
  };

  const offer = (scope: Element, c: Credentials | null): void => {
    if (!c) return;
    const t = typed.get(scope);
    const key = c.username + "\0" + c.password;
    if (t?.offeredKey === key) return; // once per submission
    if (t) t.offeredKey = key;
    else typed.set(scope, { username: c.username, password: c.password, at: Date.now(), offeredKey: key });
    void wasFilled(c.password).then((same) => {
      if (!same) send(c);
    });
  };

  return {
    onInput(target) {
      const f = formFor(target);
      if (!f || f.step === "username") return;
      const c = readCredentials(f);
      const t = typed.get(f.scope);
      const username = f.username?.value ?? "";
      if (!c) {
        if (t) t.username = username;
        return;
      }
      if (t) Object.assign(t, c, { at: Date.now() });
      else typed.set(f.scope, { ...c, at: Date.now(), offeredKey: "" });
    },
    onSubmitLike(target, trusted) {
      if (!trusted) return; // page script can't trigger an offer
      const f = formFor(target);
      if (!f || f.step === "username") return;
      offer(f.scope, readCredentials(f) ?? snapshot(typed.get(f.scope)));
    },
    onRescan() {
      const now = Date.now();
      for (const [scope, t] of typed) {
        if (now - t.at > TYPED_TTL) {
          typed.delete(scope);
          continue;
        }
        const gone = !scope.isConnected;
        if (gone && t.password && t.offeredKey === "") {
          offer(scope, { username: t.username, password: t.password });
          typed.delete(scope);
        } else if (gone) {
          typed.delete(scope);
        }
      }
    },
  };
}

function snapshot(t: Typed | undefined): Credentials | null {
  return t?.password ? { username: t.username, password: t.password } : null;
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

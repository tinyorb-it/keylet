// Filling. Sets values through the native setter so React/Vue/Angular see a real edit.
import { isVisible, parentOf, scan } from "./detect.ts";
import type { Detection, LoginForm, OtpField } from "./detect.ts";

export interface FillData {
  username: string;
  password: string;
  totp?: string;
}

/** The focused element, looking through open shadow roots. */
export function deepActive(doc: Document): Element | null {
  let a: Element | null = doc.activeElement;
  while (a?.shadowRoot?.activeElement) a = a.shadowRoot.activeElement;
  return a;
}

function mk(win: Window & typeof globalThis, type: string, init: EventInit & { inputType?: string; data?: string }): Event {
  const Ctor = (type === "input" || type === "beforeinput") && typeof win.InputEvent === "function" ? win.InputEvent : null;
  return Ctor ? new Ctor(type, init) : new win.Event(type, init);
}

export function setValue(el: HTMLInputElement, value: string): void {
  const win = el.ownerDocument.defaultView as (Window & typeof globalThis) | null;
  if (!win) return;
  const setter = Object.getOwnPropertyDescriptor(win.HTMLInputElement.prototype, "value")?.set;
  const base = { bubbles: true, composed: true } as const;
  const key = (type: string): Event => new win.KeyboardEvent(type, { ...base, key: "Unidentified", code: "" });
  // Frameworks (Apple's, Angular, some React forms) only take a value typed into a focused field: focus it,
  // then send the events a paste would (beforeinput/input carry the text), then change.
  if (el.ownerDocument.activeElement !== el) {
    try {
      el.focus({ preventScroll: true });
    } catch {
      /* detached or not focusable */
    }
  }
  el.dispatchEvent(key("keydown"));
  el.dispatchEvent(mk(win, "beforeinput", { ...base, cancelable: true, inputType: "insertReplacementText", data: value }));
  if (setter) setter.call(el, value);
  else el.value = value;
  el.dispatchEvent(mk(win, "input", { ...base, inputType: "insertReplacementText", data: value }));
  el.dispatchEvent(key("keyup"));
  el.dispatchEvent(new win.Event("change", base));
}

function fillOtp(o: OtpField, code: string): void {
  if (o.inputs.length === 1) {
    const only = o.inputs[0];
    if (only) setValue(only, code);
    return;
  }
  const digits = [...code];
  o.inputs.forEach((el, i) => setValue(el, digits[i] ?? ""));
}

function owns(f: LoginForm, el: Element): boolean {
  for (let n: Node | null = el; n; n = parentOf(n)) if (n === f.scope) return true;
  return false;
}

/** The form the user is in (focused), else the first one that can take a login. */
export function pickForm(d: Detection, active: Element | null): LoginForm | null {
  const fillable = d.forms.filter((f) => f.step !== "signup" && (f.username || f.password));
  if (active) {
    const hit = fillable.find((f) => f.username === active || f.password === active || owns(f, active));
    if (hit) return hit;
  }
  return fillable.find((f) => f.step === "login") ?? fillable[0] ?? null;
}

/** Fills the focused login form, else the first detected one. Returns whether anything was filled. */
export function fillPage(doc: Document, data: FillData): boolean {
  const d = scan(doc);
  const form = pickForm(d, deepActive(doc));
  let did = false;
  if (form) {
    if (form.username && data.username) {
      setValue(form.username, data.username);
      did = true;
    }
    if (form.password && form.step !== "username" && data.password) {
      setValue(form.password, data.password);
      did = true;
    }
  }
  if (data.totp) {
    const otp = d.otps.find((o) => o.inputs.every((i) => isVisible(i))) ?? null;
    if (otp) {
      fillOtp(otp, data.totp);
      did = true;
    }
  }
  return did;
}

/** A fill is only applied in the frame whose origin it was approved for. */
export function shouldAcceptFill(msg: { origin?: unknown }, origin: string): boolean {
  return typeof msg.origin === "string" && msg.origin === origin;
}

// Content script stub (step 7 builds the real one). Answers {type:"fill"} only.
// It never reads page fields back to the background and never logs values.
import type { ToContent } from "./types.ts";

function visible(el: HTMLInputElement): boolean {
  const r = el.getBoundingClientRect();
  return !el.disabled && !el.readOnly && r.width > 0 && r.height > 0;
}
function setValue(el: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter) setter.call(el, value);
  else el.value = value;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

function fill(username: string, password: string, totp?: string): boolean {
  const pws = [...document.querySelectorAll<HTMLInputElement>('input[type="password"]')].filter(visible);
  const active = document.activeElement;
  const pw = (active instanceof HTMLInputElement && pws.includes(active) ? active : pws[0]) ?? null;
  const scope: ParentNode = pw?.form ?? document;
  const texts = [
    ...scope.querySelectorAll<HTMLInputElement>('input:not([type]), input[type="text"], input[type="email"], input[type="tel"]'),
  ].filter(visible);
  let user: HTMLInputElement | null = null;
  if (active instanceof HTMLInputElement && texts.includes(active)) user = active;
  else if (pw) user = [...texts].reverse().find((t) => t.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) ?? null;
  else user = texts[0] ?? null;
  if (user && username) setValue(user, username);
  if (pw) setValue(pw, password);
  if (totp) {
    const otp = [...document.querySelectorAll<HTMLInputElement>('input[autocomplete="one-time-code"]')].find(visible);
    if (otp) setValue(otp, totp);
  }
  return !!(user || pw);
}

chrome.runtime.onMessage.addListener((msg: ToContent, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !msg || msg.type !== "fill") return false;
  sendResponse({ ok: fill(String(msg.username ?? ""), String(msg.password ?? ""), msg.totp) });
  return false;
});

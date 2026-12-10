// Agent Bridge fills (ADR 0009 v1, with ADR 0012 §5.5 and the security review's S4/S5). Background only: content.js
// is unchanged and fills through its normal `fill` message, which re-checks the frame's origin.
//
// The app sends {"ev":"agent","call":"fill","call_id","origin","kind"} only after the owner approved a grant. This
// module finds the active tab on exactly that origin, inspects its top document (https, the form's effective submit
// target), and only then asks the app for the secret with `agent_fill`, which the app releases to this connection
// alone and only with the granted fields (the code only for kind "totp"). The form's submit targets go along as
// `actions`: whether each is on the same site is decided by the app with the real public suffix list (no second
// list in here), and it refuses before releasing anything. The secret goes to that one document by its documentId. The result goes back with `agent_result`. Nothing here is reachable from a page or from the
// owner's fill paths, and those paths never reach the agent ops (S1).
import type { ToContent } from "./types.ts";

export interface FormCheck {
  origin: string;
  /** Why the page can't take an agent fill, or null when it can. */
  refuse: string | null;
  /** The distinct https origins the page's forms can submit to. The app checks each against the granted site. */
  actions: string[];
}

export interface Inspection extends FormCheck {
  documentId: string;
}

export interface AgentDeps {
  request(op: string, args: Record<string, unknown>): Promise<Record<string, unknown>>;
  /** Ids of the active, non-incognito tabs whose URL is on `origin`, the last focused window first. */
  tabsOn(origin: string): Promise<number[]>;
  /** Runs `inspectPage(kind)` in the tab's top frame and `judge`s it; null when there is no scriptable top document. */
  inspect(tabId: number, origin: string, kind: "login" | "totp"): Promise<Inspection | null>;
  /** Sends to exactly that document. True when its content script filled something. */
  deliver(tabId: number, documentId: string, msg: ToContent): Promise<boolean>;
}

/**
 * Runs in the page (isolated world, top frame). Self-contained: no imports, no closures. Looks at every form that
 * holds the fields an agent fill would touch and at each way it can be submitted (each submit button with its
 * formaction/formmethod/formtarget, or the form's own attributes). Refuses when any of them would send the secret
 * with GET or to a dialog, to another window, off https, or (checked by the caller) to another site.
 */
export function inspectPage(kind: string): { origin: string; refuse: string | null; actions: string[] } {
  const origin = location.origin;
  if (location.protocol !== "https:") return { origin, refuse: "not_https", actions: [] };
  const looksOtp = (i: HTMLInputElement): boolean =>
    i.autocomplete === "one-time-code" || /otp|totp|2fa|mfa|one.?time|verif|code/i.test(`${i.name} ${i.id}`);
  const forms = new Set<HTMLFormElement>();
  for (const i of Array.from(document.querySelectorAll("input"))) {
    const want = kind === "totp" ? looksOtp(i) : i.type === "password";
    if (want && i.form) forms.add(i.form);
  }
  const baseTarget = document.querySelector("base[target]")?.getAttribute("target") ?? "";
  const actions: string[] = [];
  for (const form of forms) {
    const submitters: (HTMLButtonElement | HTMLInputElement | null)[] = [null];
    for (const el of Array.from(form.elements)) {
      if (el instanceof HTMLButtonElement && el.type === "submit") submitters.push(el);
      else if (el instanceof HTMLInputElement && (el.type === "submit" || el.type === "image")) submitters.push(el);
    }
    for (const b of submitters) {
      const method = b?.hasAttribute("formmethod") ? b.formMethod : form.method;
      const action = b?.hasAttribute("formaction") ? b.formAction : form.action;
      const target = (b?.getAttribute("formtarget") ?? form.getAttribute("target") ?? baseTarget).toLowerCase();
      if (method === "get" || method === "dialog") return { origin, refuse: "form_refused", actions };
      if (target !== "" && target !== "_self") return { origin, refuse: "form_refused", actions };
      let url: URL;
      try {
        url = new URL(action || location.href);
      } catch {
        return { origin, refuse: "form_refused", actions };
      }
      if (url.protocol !== "https:") return { origin, refuse: "form_refused", actions };
      actions.push(url.origin);
    }
  }
  return { origin, refuse: null, actions };
}

/**
 * The page's answer. Whether a submit target is on the granted origin's site is NOT decided here: that needs the
 * public suffix list (`a.github.io` and `b.github.io` are different sites), which only the app ships. The targets
 * are passed on to `agent_fill`, where the app refuses before releasing the secret.
 */
export function judge(origin: string, r: { origin: string; refuse: string | null; actions: string[] }): FormCheck {
  if (r.origin !== origin) return { origin: r.origin, refuse: "no_tab", actions: [] };
  if (r.refuse) return { origin: r.origin, refuse: r.refuse, actions: [] };
  return { origin: r.origin, refuse: null, actions: [...new Set(r.actions)] };
}

export function createAgentBg(deps: AgentDeps) {
  async function report(callId: string, filled: boolean, reason: string): Promise<void> {
    await deps.request("agent_result", { call_id: callId, filled, reason }).catch(() => {});
  }

  async function fill(callId: string, origin: string, kind: "login" | "totp"): Promise<void> {
    const tabs = await deps.tabsOn(origin).catch(() => [] as number[]);
    const tabId = tabs[0];
    if (tabId === undefined) return report(callId, false, "no_tab");
    const page = await deps.inspect(tabId, origin, kind).catch(() => null);
    if (!page) return report(callId, false, "no_tab");
    if (page.refuse) return report(callId, false, page.refuse);
    let secret: Record<string, unknown>;
    try {
      secret = await deps.request("agent_fill", { call_id: callId, origin, actions: page.actions, tab_id: tabId });
    } catch {
      return; // the app refused and already told the agent why
    }
    const msg: Extract<ToContent, { type: "fill" }> =
      kind === "totp"
        ? { type: "fill", origin, username: "", password: "", totp: String(secret.totp ?? "") }
        : { type: "fill", origin, username: String(secret.username ?? ""), password: String(secret.password ?? "") };
    secret.password = "";
    secret.totp = "";
    let ok = false;
    try {
      ok = await deps.deliver(tabId, page.documentId, msg);
    } catch {
      ok = false;
    }
    msg.password = "";
    msg.totp = undefined;
    await report(callId, ok, ok ? "" : "not_filled");
  }

  return {
    /** A sealed `{"ev":"agent"}` from the app. Anything malformed is ignored. */
    onEvent(o: Record<string, unknown>): void {
      if (o.call !== "fill" || typeof o.call_id !== "string" || typeof o.origin !== "string") return;
      if (o.kind !== "login" && o.kind !== "totp") return;
      void fill(o.call_id, o.origin, o.kind).catch(() => {});
    },
  };
}

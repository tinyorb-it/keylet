// What the owner set in Keylet › Settings › Autofill (blocked sites, the inline list). The app owns them; the
// background asks for them (`prefs` op, ADR 0006 §4), keeps them in memory and in `storage.session` (so a service
// worker restart doesn't lose them) and answers the content scripts. Not secrets, but never in `storage.local`.

export interface Prefs {
  /** Normalised domains (lowercase, no scheme/path/www); each covers its subdomains. */
  blocked: string[];
  /** Open the inline list when a login field gets focus. */
  showList: boolean;
}

export const DEFAULT_PREFS: Prefs = { blocked: [], showList: true };

/** The app's `prefs` reply (or anything stored earlier), checked: unknown shapes fall back to the defaults. */
export function parsePrefs(raw: unknown): Prefs {
  if (!raw || typeof raw !== "object") return DEFAULT_PREFS;
  const o = raw as Record<string, unknown>;
  const blocked = Array.isArray(o.blocked)
    ? o.blocked.filter((d): d is string => typeof d === "string" && d.length > 0 && d.length <= 253).slice(0, 200).map((d) => d.toLowerCase())
    : [];
  return { blocked, showList: o.show_list !== false && o.showList !== false };
}

/** True when `host` is one of `blocked` or a subdomain of one. `notexample.com` is not `example.com`. */
export function isBlocked(host: string, blocked: readonly string[]): boolean {
  const h = host.toLowerCase().replace(/\.+$/, "");
  return blocked.some((d) => h === d || h.endsWith("." + d));
}

/** What a content script needs to know about its page. `off`: no icon, no list, no save offer. */
export function pagePrefs(prefs: Prefs, hosts: readonly string[]): { off: boolean; list: boolean } {
  return { off: hosts.some((h) => isBlocked(h, prefs.blocked)), list: prefs.showList };
}

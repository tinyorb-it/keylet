// Two-step logins (username page, then password page): the username typed on the first step is kept here, in
// service-worker memory only, per tab and site, for a few minutes. It is never written anywhere and never holds a
// password. The password step asks for it when its own page has no username to read.

export const STEP_USER_TTL_MS = 5 * 60_000;

interface Entry {
  origin: string;
  username: string;
  expires: number;
}

export interface StepUsers {
  remember(tabId: number, origin: string, username: string): void;
  /** The remembered name for this tab, only if `origin` is on the same site it was typed on. */
  recall(tabId: number, origin: string): string;
  forget(tabId: number): void;
  /** The tab navigated: drop the name unless it is still on the same site. */
  navigated(tabId: number, origin: string | null): void;
}

export function createStepUsers(sameSite: (a: string, b: string) => boolean, now: () => number = Date.now): StepUsers {
  const byTab = new Map<number, Entry>();
  const sweep = (): void => {
    const t = now();
    for (const [k, v] of byTab) if (v.expires < t) byTab.delete(k);
  };
  return {
    remember(tabId, origin, username) {
      sweep();
      const u = username.trim().slice(0, 1024);
      if (!u) return;
      byTab.set(tabId, { origin, username: u, expires: now() + STEP_USER_TTL_MS });
    },
    recall(tabId, origin) {
      sweep();
      const e = byTab.get(tabId);
      return e && sameSite(e.origin, origin) ? e.username : "";
    },
    forget(tabId) {
      byTab.delete(tabId);
    },
    navigated(tabId, origin) {
      const e = byTab.get(tabId);
      if (e && (!origin || !sameSite(e.origin, origin))) byTab.delete(tabId);
    },
  };
}

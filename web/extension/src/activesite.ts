// Debounced "active site" reports (ADR 0006 §8): compute the state when the timer fires, send only if it changed.
export interface Site {
  origin: string | null;
  focused: boolean;
  title: string;
}
export interface ReporterDeps {
  compute(): Promise<Site> | Site;
  /** Returns false when it could not send (no open session): the state is then not remembered and goes out later. */
  send(site: Site): boolean | Promise<boolean>;
  setTimer(fn: () => void, ms: number): unknown;
  clearTimer(t: unknown): void;
  delay?: number;
}
export function createActiveSiteReporter(d: ReporterDeps): { schedule(): void; resend(): void; flush(): Promise<void> } {
  const delay = d.delay ?? 250;
  let timer: unknown;
  let last: Site | null = null;
  const same = (a: Site, b: Site): boolean => a.origin === b.origin && a.focused === b.focused && a.title === b.title;
  const flush = async (): Promise<void> => {
    timer = undefined;
    let now: Site;
    try {
      now = await d.compute();
    } catch {
      return;
    }
    if (last && same(last, now)) return;
    if (await d.send(now)) last = now;
  };
  const schedule = (): void => {
    if (timer !== undefined) d.clearTimer(timer);
    timer = d.setTimer(() => void flush(), delay);
  };
  return {
    schedule,
    /** A session just opened: whatever the app knew is gone, so report the current state again. */
    resend(): void {
      last = null;
      schedule();
    },
    flush,
  };
}

/** Title for the report: capped, and empty unless the tab is a normal http(s) one. */
export function siteTitle(title: string | undefined, origin: string | null): string {
  if (!origin || !title) return "";
  // eslint-disable-next-line no-control-regex
  return title.replace(/[\u0000-\u001f\u007f-\u009f]/g, " ").trim().slice(0, 120);
}

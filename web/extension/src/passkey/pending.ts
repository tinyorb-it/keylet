// Registry of conditional-mediation passkey requests waiting for the user to pick one in the inline menu.
// Keyed by (tab, frame); entries expire; cleared on navigation. Holds no secrets (options and candidate titles only).
export interface PendingEntry<T> {
  rid: string;
  expires: number;
  data: T;
}
export class PendingRegistry<T> {
  private map = new Map<string, PendingEntry<T>[]>();
  private now: () => number;
  private ttl: number;
  private maxPerFrame: number;
  constructor(now: () => number = Date.now, ttl = 5 * 60_000, maxPerFrame = 4) {
    this.now = now;
    this.ttl = ttl;
    this.maxPerFrame = maxPerFrame;
  }

  private key = (tab: number, frame: number): string => `${tab}:${frame}`;

  register(tab: number, frame: number, rid: string, data: T): void {
    const k = this.key(tab, frame);
    const list = (this.map.get(k) ?? []).filter((e) => e.expires > this.now() && e.rid !== rid);
    list.push({ rid, expires: this.now() + this.ttl, data });
    while (list.length > this.maxPerFrame) list.shift();
    this.map.set(k, list);
  }
  /** The newest live request of the frame. */
  latest(tab: number, frame: number): PendingEntry<T> | undefined {
    const k = this.key(tab, frame);
    const list = (this.map.get(k) ?? []).filter((e) => e.expires > this.now());
    if (list.length) this.map.set(k, list);
    else this.map.delete(k);
    return list[list.length - 1];
  }
  remove(tab: number, frame: number, rid: string): boolean {
    const k = this.key(tab, frame);
    const list = this.map.get(k);
    if (!list) return false;
    const next = list.filter((e) => e.rid !== rid);
    if (next.length) this.map.set(k, next);
    else this.map.delete(k);
    return next.length !== list.length;
  }
  clearTab(tab: number): void {
    for (const k of [...this.map.keys()]) if (k.startsWith(`${tab}:`)) this.map.delete(k);
  }
  get size(): number {
    let n = 0;
    for (const l of this.map.values()) n += l.length;
    return n;
  }
}

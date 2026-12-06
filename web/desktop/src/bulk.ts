// The multi-select mode of the Logins list (round 8, #29), the same rules as the Mac's BulkSelection:
// clicking a row's icon turns it on and checks that row; the icon of every row then toggles it.
// Plain values and pure functions (each returns the next value), so the list holds one in $state and
// the rules can be tested without a UI. The list passes its display order where a range or "all" needs it.

export interface Bulk {
  /** The checkbox mode is on. It stays on with nothing checked until Done or Esc. */
  readonly active: boolean;
  readonly ids: ReadonlySet<string>;
  /** The row a Shift-click range starts from: the one checked last by a plain click. */
  readonly anchor: string | null;
}

export const NONE: Bulk = { active: false, ids: new Set(), anchor: null };

/** A click on a row's icon: turns the mode on (checking that row) or flips that row. */
export function toggle(b: Bulk, id: string): Bulk {
  const ids = new Set(b.ids);
  if (!ids.delete(id)) ids.add(id);
  return { active: true, ids, anchor: id };
}

/** Shift-click on an icon: checks every row from the anchor to `id` in `order`. Without an anchor (or
 * one that is no longer listed) it behaves like a plain click. */
export function extend(b: Bulk, id: string, order: readonly string[]): Bulk {
  const a = b.anchor === null ? -1 : order.indexOf(b.anchor);
  const z = order.indexOf(id);
  if (!b.active || a < 0 || z < 0) return toggle(b, id);
  const ids = new Set(b.ids);
  for (const x of order.slice(Math.min(a, z), Math.max(a, z) + 1)) ids.add(x);
  return { active: true, ids, anchor: b.anchor };
}

/** Ctrl+A while the mode is on. */
export function selectAll(b: Bulk, order: readonly string[]): Bulk {
  if (!b.active) return b;
  return { active: true, ids: new Set(order), anchor: b.anchor ?? order[0] ?? null };
}

/** Done, Esc, a section change or the end of the action. */
export function exit(): Bulk {
  return NONE;
}

/** Drops checked rows that are no longer listed (trashed, deleted by a sync, filtered out by a search).
 * Returns the same value when nothing changed, so an effect that calls it does not loop. */
export function prune(b: Bulk, order: readonly string[]): Bulk {
  if (!b.active) return b;
  const live = new Set(order);
  const ids = new Set([...b.ids].filter((x) => live.has(x)));
  const anchor = b.anchor !== null && live.has(b.anchor) ? b.anchor : null;
  if (ids.size === b.ids.size && anchor === b.anchor) return b;
  return { active: true, ids, anchor };
}

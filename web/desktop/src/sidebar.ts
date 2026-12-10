// The sidebar's width rules (round 8, #23): the same numbers as the Mac's split view.

/** The width the sidebar opens at, and the one a double click on the divider returns to. */
export const SIDEBAR_DEFAULT = 280;
export const SIDEBAR_MIN = 220;
export const SIDEBAR_MAX = 420;
/** Dragging within this many pixels of the default width lands exactly on it. */
export const SIDEBAR_SNAP = 12;
/** The detail pane never gets narrower than this, so the sidebar's room depends on the window. */
export const DETAIL_MIN = 380;

/** The scopes column (All Items, the kinds, Collections, Trash) in front of the list, in the same sidebar. */
export const SCOPES_W = 208;

/** The widest the sidebar may be in a window `windowWidth` px wide. */
export function sidebarMax(windowWidth: number): number {
  return Math.max(SIDEBAR_MIN, Math.min(SIDEBAR_MAX, windowWidth - DETAIL_MIN));
}

/** `width` limited to the allowed range, then snapped to the default when close to it. */
export function snapWidth(width: number, max: number = SIDEBAR_MAX): number {
  const w = Math.min(max, Math.max(SIDEBAR_MIN, Math.round(width)));
  return Math.abs(w - SIDEBAR_DEFAULT) <= SIDEBAR_SNAP && SIDEBAR_DEFAULT <= max ? SIDEBAR_DEFAULT : w;
}

/** A stored width if it is a sensible one, else the default. */
export function restoreWidth(raw: string | null | undefined): number {
  const v = Number(raw);
  return raw != null && raw !== "" && Number.isFinite(v) && v >= SIDEBAR_MIN && v <= SIDEBAR_MAX ? Math.round(v) : SIDEBAR_DEFAULT;
}

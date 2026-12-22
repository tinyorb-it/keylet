// Where the field icon and the inline menu go. Geometry only: no chrome.* here, so it runs under happy-dom
// with stubbed layout. The icon sits on the field's inline-end edge (right in LTR, left in RTL), in front of any
// control the site already put there (show-password eye, clear button, a country-code picker), and never over
// anything clickable: the final spot is checked with elementsFromPoint, and if the field has no room the icon
// goes just outside the field's end edge.
import { containsDeep, parentOf } from "./detect.ts";

export interface IconSpot {
  left: number;
  top: number;
  size: number;
  /** Placed beside the field instead of inside it. */
  outside: boolean;
  rtl: boolean;
}

const EDGE = 6;
const GAP = 4;
/** Space the text keeps once the icon is inside the field. */
const MIN_TEXT = 56;
/** Wrapper controls we steer around. */
const CONTROL = 'button, a, select, summary, [role="button"], [role="switch"], [role="checkbox"], [tabindex], input[type="button"], input[type="submit"], input[type="image"], input[type="checkbox"], input[type="reset"], svg, img';
/** What a click would reach. */
const CLICKABLE = 'button, a, select, textarea, summary, label, input, [role="button"], [role="switch"], [role="checkbox"], [role="link"], [tabindex], [onclick]';

export function isRtl(field: Element): boolean {
  return field.ownerDocument.defaultView?.getComputedStyle(field).direction === "rtl";
}

/**
 * The box the user sees as the field. Some sites (Yahoo) draw the border on a wrapper around a short bare
 * input; then the icon belongs inside the wrapper's end edge. Only a close wrapper holding no other field counts.
 */
export function visualRect(field: HTMLInputElement): DOMRect {
  const r = field.getBoundingClientRect();
  if (r.height >= 26) return r;
  let el = field.parentElement;
  for (let i = 0; el && i < 3; el = el.parentElement, i++) {
    const w = el.getBoundingClientRect();
    if (w.height < r.height || w.height > 64 || w.width > r.width + 160 || w.width < r.width) break;
    const others = [...el.querySelectorAll("input, textarea, select")].filter((x) => x !== field && (x as HTMLInputElement).type !== "hidden");
    if (others.length) break;
    if (w.height >= 26) return w;
  }
  return r;
}

/** Would a click at an element hit something other than the field, i.e. is it a clickable thing sitting there? */
function clickableOver(el: Element, field: Element, ignore: Element | null): Element | null {
  if (el === field || el === ignore || (ignore && containsDeep(ignore, el))) return null;
  if (containsDeep(el, field)) return null; // the field's own wrappers
  for (let n: Node | null = el; n && n.nodeType === 1; n = parentOf(n)) {
    const e = n as Element;
    if (containsDeep(e, field)) break; // walked up to the field's own wrapper
    if (e.matches(CLICKABLE)) return e;
    if (e.ownerDocument.defaultView?.getComputedStyle(e).cursor === "pointer") return e;
  }
  return null;
}

/** Distance from the field's end edge inward to the near side of a control. */
function reach(rtl: boolean, r: DOMRect, c: DOMRect): number {
  return rtl ? c.right - r.left : r.right - c.left;
}

/** Site controls on the end side of the field: siblings and children of its close wrappers. */
function trailingReach(field: HTMLInputElement, r: DOMRect, rtl: boolean): number {
  let max = 0;
  const seen = new Set<Element>();
  let w: Element | null = field.parentElement;
  for (let hops = 0; w && hops < 3; w = w.parentElement, hops++) {
    const wr = w.getBoundingClientRect();
    if (hops > 0 && (wr.width > r.width + 200 || wr.height > r.height + 40)) break;
    for (const c of w.querySelectorAll(CONTROL)) {
      if (seen.has(c) || c === field || c.contains(field)) continue;
      seen.add(c);
      const cr = c.getBoundingClientRect();
      if (cr.width < 4 || cr.height < 4 || cr.width > r.width / 2 || cr.bottom <= r.top || cr.top >= r.bottom) continue;
      // Only things in the end half of the field (or hanging into it) count.
      const inEndHalf = rtl ? cr.left < r.left + r.width / 2 : cr.right > r.left + r.width / 2;
      if (!inEndHalf) continue;
      const d = reach(rtl, r, cr);
      if (d > 0) max = Math.max(max, d);
    }
  }
  return max;
}

function probe(doc: Document, x: number, y: number): Element[] {
  return typeof doc.elementsFromPoint === "function" ? doc.elementsFromPoint(x, y) : [];
}

/** The clickable element under any of the icon's sample points, if there is one. */
function blocker(doc: Document, field: Element, ignore: Element | null, left: number, top: number, size: number): Element | null {
  const pts: Array<[number, number]> = [
    [left + size / 2, top + size / 2],
    [left + 2, top + 2],
    [left + size - 2, top + 2],
    [left + 2, top + size - 2],
    [left + size - 2, top + size - 2],
  ];
  for (const [x, y] of pts) {
    for (const el of probe(doc, x, y)) {
      if (el === field) break; // everything below the field is not in the way
      const hit = clickableOver(el, field, ignore);
      if (hit) return hit;
    }
  }
  return null;
}

/** Where the icon for `field` goes, or null when it should be hidden. `ignore` is our own icon host. */
export function placeIcon(field: HTMLInputElement, vw: number, vh: number, ignore: Element | null = null): IconSpot | null {
  const doc = field.ownerDocument;
  const r = visualRect(field);
  const size = Math.min(20, Math.floor(r.height) - 6);
  if (!(field.isConnected && r.width >= 110 && size >= 14 && r.bottom > 0 && r.top < vh && r.right > 0 && r.left < vw)) return null;
  const view = doc.defaultView;
  const cs = view?.getComputedStyle(field);
  const rtl = cs?.direction === "rtl";
  const top = Math.round(r.top + (r.height - size) / 2);
  const at = (o: number): number => Math.round(rtl ? r.left + o : r.right - o - size); // o: icon's end side, inward from the field's end edge

  // Room the site reserved for its own control, plus controls we can see in the wrappers.
  const padEnd = Number.parseFloat((rtl ? cs?.paddingLeft : cs?.paddingRight) ?? "") || 0;
  let o = padEnd > 16 ? padEnd + GAP : EDGE;
  // Edge draws its own reveal button inside password fields; no DOM node to find.
  if (field.type === "password" && /\bEdg\//.test(view?.navigator.userAgent ?? "")) o = Math.max(o, 36);
  o = Math.max(o, trailingReach(field, r, rtl) + GAP);

  // Verify against what is really there; step past whatever is clickable.
  for (let i = 0; i < 4 && r.width - o - size >= MIN_TEXT; i++) {
    const hit = blocker(doc, field, ignore, at(o), top, size);
    if (!hit) return { left: at(o), top, size, outside: false, rtl };
    const d = reach(rtl, r, hit.getBoundingClientRect());
    o = Math.max(o + GAP, d + GAP);
  }

  // No room inside: just outside the end edge, if nothing clickable is there and it is on screen.
  const left = Math.round(rtl ? r.left - GAP - size : r.right + GAP);
  if (left < 0 || left + size > vw) return null;
  if (blocker(doc, field, ignore, left, top, size)) return null;
  return { left, top, size, outside: true, rtl };
}

/** Left edge of the inline menu: aligned to the field's start edge in LTR, to its right edge in RTL. */
export function menuLeft(r: { left: number; right: number }, vw: number, width: number, rtl: boolean): number {
  const x = rtl ? r.right - width : r.left;
  return Math.max(8, Math.min(x, vw - width - 8));
}

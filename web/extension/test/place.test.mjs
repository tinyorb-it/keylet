// Icon and menu placement under happy-dom with stubbed layout and hit testing. The icon must sit before the
// site's own trailing controls (show-password eye), mirror in RTL, never cover a clickable element, and fall
// back to just outside the field when there is no room.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Window } from "happy-dom";
import { scan, iconTargets } from "../src/content/detect.ts";
import { placeIcon, menuLeft, isRtl } from "../src/content/place.ts";

const fixture = (name) => readFileSync(new URL(`./fixtures/${name}.html`, import.meta.url), "utf8");
const VW = 1000;
const VH = 800;

/** rects: [selector, left, top, width, height]; `order` is the stacking order, topmost first. */
function layout(html, rects, order) {
  const win = new Window({ url: "https://example.com/" });
  const doc = win.document;
  doc.body.innerHTML = html.includes("<") ? html : fixture(html);
  const map = new Map();
  for (const [sel, left, top, width, height] of rects) {
    const el = doc.querySelector(sel);
    assert.ok(el, `fixture has ${sel}`);
    const r = { left, top, width, height, right: left + width, bottom: top + height, x: left, y: top };
    map.set(el, r);
    el.getBoundingClientRect = () => r;
  }
  doc.elementsFromPoint = (x, y) =>
    order
      .map((s) => doc.querySelector(s))
      .filter((el) => {
        const r = map.get(el);
        return r && x >= r.left && x < r.right && y >= r.top && y < r.bottom;
      });
  return { doc, win, map };
}

/** The independent check: nothing clickable under any point of the icon (what the owner cares about). */
function assertNothingClickableUnder(doc, field, spot) {
  for (let dx = 0; dx <= spot.size; dx += spot.size / 2) {
    for (let dy = 0; dy <= spot.size; dy += spot.size / 2) {
      const x = Math.min(spot.left + dx, spot.left + spot.size - 1);
      const y = Math.min(spot.top + dy, spot.top + spot.size - 1);
      for (const el of doc.elementsFromPoint(x, y)) {
        if (el === field) break;
        assert.equal(el.closest("button, a, [role=button]"), null, `icon would cover ${el.id || el.localName} at ${x},${y}`);
      }
    }
  }
}

const FIELD = ["#pw", 100, 100, 300, 40];

test("plain field: icon sits at the end edge, like before", () => {
  const { doc } = layout("<div><input type=password id=pw></div>", [FIELD], ["#pw"]);
  const s = placeIcon(doc.querySelector("#pw"), VW, VH);
  assert.deepEqual(s && { left: s.left, top: s.top, size: s.size, outside: s.outside, rtl: s.rtl }, { left: 374, top: 110, size: 20, outside: false, rtl: false });
});

test("field with a show-password eye button: the icon goes before it", () => {
  const { doc } = layout("eye-button", [FIELD, ["#group", 100, 100, 300, 40], ["#eye", 364, 106, 28, 28], ["#eyesvg", 368, 110, 20, 20]], ["#eyesvg", "#eye", "#pw", "#group"]);
  const field = doc.querySelector("#pw");
  const s = placeIcon(field, VW, VH);
  assert.ok(s && !s.outside);
  assert.ok(s.left + s.size <= 364, `icon ends at ${s.left + s.size}, eye starts at 364`);
  assertNothingClickableUnder(doc, field, s);
});

test("eye the DOM scan cannot see (overlay in another subtree): hit testing still steps past it", () => {
  const html = '<div><input type=password id=pw></div><button type=button id=eye aria-label="Show">&#128065;</button>';
  const { doc } = layout(html, [FIELD, ["#eye", 360, 106, 32, 28]], ["#eye", "#pw"]);
  const field = doc.querySelector("#pw");
  const s = placeIcon(field, VW, VH);
  assert.ok(s && !s.outside && s.left + s.size <= 360, JSON.stringify(s));
  assertNothingClickableUnder(doc, field, s);
});

test("padding-inline-end reserved by the site for its own control is respected", () => {
  const { doc } = layout('<div><input type=password id=pw style="padding-right:44px"></div>', [FIELD], ["#pw"]);
  const s = placeIcon(doc.querySelector("#pw"), VW, VH);
  assert.ok(s && !s.outside && s.left + s.size <= 400 - 44, JSON.stringify(s));
});

test("a floating label or full-width decoration over the field does not push the icon away", () => {
  const html = '<div id=g><label id=lab for=pw>Password</label><input type=password id=pw></div>';
  const { doc } = layout(html, [FIELD, ["#g", 100, 100, 300, 40], ["#lab", 100, 100, 300, 40]], ["#pw", "#g"]); // label has pointer-events:none: not hit
  const s = placeIcon(doc.querySelector("#pw"), VW, VH);
  assert.ok(s && !s.outside && s.left === 374, JSON.stringify(s));
});

test("narrow field with an eye: the icon goes just outside the end edge", () => {
  const { doc } = layout("eye-button", [["#pw", 100, 100, 112, 40], ["#group", 100, 100, 112, 40], ["#eye", 176, 106, 28, 28]], ["#eye", "#pw", "#group"]);
  const field = doc.querySelector("#pw");
  const s = placeIcon(field, VW, VH);
  assert.ok(s && s.outside);
  assert.equal(s.left, 212 + 4);
  assertNothingClickableUnder(doc, field, s);
});

test("no room inside and something clickable outside: the icon hides rather than cover it", () => {
  const html = '<div><input type=password id=pw></div><button id=side type=button>?</button><button id=eye type=button>o</button>';
  const { doc } = layout(html, [["#pw", 100, 100, 112, 40], ["#eye", 176, 106, 28, 28], ["#side", 214, 104, 40, 32]], ["#side", "#eye", "#pw"]);
  assert.equal(placeIcon(doc.querySelector("#pw"), VW, VH), null);
});

test("outside placement that would leave the viewport hides the icon", () => {
  const { doc } = layout("eye-button", [["#pw", 880, 100, 112, 40], ["#group", 880, 100, 112, 40], ["#eye", 956, 106, 28, 28]], ["#eye", "#pw", "#group"]);
  assert.equal(placeIcon(doc.querySelector("#pw"), 1000, VH), null);
});

test("our own icon host is not an obstacle", () => {
  const html = '<div><input type=password id=pw></div><div id=host></div>';
  const { doc } = layout(html, [FIELD, ["#host", 374, 110, 20, 20]], ["#host", "#pw"]);
  const s = placeIcon(doc.querySelector("#pw"), VW, VH, doc.querySelector("#host"));
  assert.ok(s && s.left === 374);
});

test("short bare input inside a bordered wrapper: icon follows the wrapper's end edge", () => {
  const html = '<div id=w><input type=password id=pw></div>';
  const { doc } = layout(html, [["#pw", 110, 110, 260, 20], ["#w", 100, 100, 300, 40]], ["#pw", "#w"]);
  const s = placeIcon(doc.querySelector("#pw"), VW, VH);
  assert.ok(s && s.left === 400 - 6 - 20 && s.top === 100 + 10, JSON.stringify(s));
});

test("hidden when too small or off-screen", () => {
  const a = layout("<div><input type=password id=pw></div>", [["#pw", 100, 100, 80, 40]], ["#pw"]);
  assert.equal(placeIcon(a.doc.querySelector("#pw"), VW, VH), null);
  const b = layout("<div><input type=password id=pw></div>", [["#pw", 100, 900, 300, 40]], ["#pw"]);
  assert.equal(placeIcon(b.doc.querySelector("#pw"), VW, VH), null);
});

// ------------------------------------------------------------------ RTL

test("RTL field: direction comes from the computed style; the icon mirrors to the left edge", () => {
  const { doc } = layout('<div dir=rtl><input type=password id=pw style="direction:rtl"></div>', [FIELD], ["#pw"]);
  const field = doc.querySelector("#pw");
  assert.equal(isRtl(field), true);
  const s = placeIcon(field, VW, VH);
  assert.deepEqual(s && { left: s.left, outside: s.outside, rtl: s.rtl }, { left: 106, outside: false, rtl: true });
});

test("RTL Arabic page with an eye button on the left: icon goes after it, nothing covered", () => {
  const rects = [["#pw", 100, 100, 300, 40], ["#wrap", 100, 100, 300, 40], ["#eye", 104, 106, 28, 28], ["#eyesvg", 108, 110, 20, 20]];
  const { doc } = layout("rtl-arabic", rects, ["#eyesvg", "#eye", "#pw", "#wrap"]);
  const d = scan(doc);
  assert.deepEqual(iconTargets(d), [doc.querySelector("#u"), doc.querySelector("#pw")], "Arabic labels do not confuse detection");
  const field = doc.querySelector("#pw");
  const s = placeIcon(field, VW, VH);
  assert.ok(s && s.rtl && !s.outside);
  assert.ok(s.left >= 132, `icon starts at ${s.left}, eye ends at 132`);
  assert.ok(s.left + s.size < 400 - 40, "still inside the field, away from the text end");
  assertNothingClickableUnder(doc, field, s);
});

test("RTL narrow field: outside means beyond the LEFT edge", () => {
  const rects = [["#pw", 300, 100, 110, 40], ["#wrap", 300, 100, 110, 40], ["#eye", 304, 106, 28, 28]];
  const { doc } = layout("rtl-arabic", rects, ["#eye", "#pw", "#wrap"]);
  const s = placeIcon(doc.querySelector("#pw"), VW, VH);
  assert.ok(s && s.outside && s.rtl);
  assert.equal(s.left, 300 - 4 - s.size);
});

test("RTL field with padding-left reserved for the site's control", () => {
  const { doc } = layout('<div dir=rtl><input type=password id=pw style="direction:rtl;padding-left:48px"></div>', [FIELD], ["#pw"]);
  const s = placeIcon(doc.querySelector("#pw"), VW, VH);
  assert.ok(s && s.rtl && s.left >= 100 + 48, JSON.stringify(s));
});

test("menu: aligned to the field's left edge in LTR and its right edge in RTL, kept on screen", () => {
  const r = { left: 100, right: 400 };
  assert.equal(menuLeft(r, 1000, 320, false), 100);
  assert.equal(menuLeft(r, 1000, 320, true), 80);
  assert.equal(menuLeft({ left: 700, right: 990 }, 1000, 320, false), 672);
  assert.equal(menuLeft({ left: 10, right: 200 }, 1000, 320, true), 8);
});

---
version: 1
slug: "design-prototypes-pocket-index-html"
primary_target: "design/prototypes/pocket/index.html"
related_targets: []
---

# Surface brief — the Pocket

## Scope
- Surface: the Pocket, Keylet's main panel. The same structure appears in the Mac menu bar dropdown, the browser-extension popup, the iPhone/Android home screen and the Windows/Linux tray flyout.
- Visitor mode: **Operate**. Build path: **code-led** (an Operate surface).
- Reference build: `design/prototypes/pocket/index.html` (web). The native builds (SwiftUI, Compose) inherit this brief.

## Audience, job, constraints
- Everyday switchers (PRODUCT.md). Opened dozens of times a day, usually by keyboard (⇧⌥Space, ⇧⌘L).
- Job: get the right secret into the right field in under two seconds, or find anything else by typing.
- Constraints: Apple HIG Liquid Glass rules (glass on the functional layer only, no glass-on-glass, one tinted primary action, Reduce Transparency/Increase Contrast/Reduce Motion fallbacks). On native, use **system** glass (`glassEffect`, `NSGlassEffectView`), never hand-rolled CSS-style glass. Android uses Material 3 tonal surfaces, not glass. The Chrome extension popup can't see the desktop behind it, so it uses the Reduce Transparency rendering (opaque paper) or a tonal approximation.
- Performance: PLAN.md §8. Keyboard-opened UI never animates.

## Direction contract
THESIS: The Pocket gives one answer first, the right secret for the site you're on, on a single sheet of glass. It refuses the category default of a vault list under a search bar.

OWN-WORLD: One regular Liquid Glass panel (radius 24) hanging from the menu bar. Content sits directly on the glass: monochrome ink labels, vibrant fills for groups. Colour comes only from the site monogram and its faint wash, plus one lining-violet prominent button (#5B45E0 light / #9D8FFF dark). SF Pro for UI, SF Pro Rounded for the site name and code digits, SF Mono for secrets. Round Blip-like device avatars with status dots in the footer.

STORY: The visitor sees the site they're on, trusts that Keylet has its password, passkey and code, and acts with one press (⏎). Typing turns the panel into command-style search over everything.

FIRST VIEWPORT: Search/command field across the top. Centred 84 pt site monogram, then site name and account, then passkey/2-step chips. Full-width "Copy password" (primary, ⏎), "Use passkey" below it, then the live code with a draining ring. Footer: overlapping device avatars + "3 of 4 synced" on the left; Codes · Generate · Devices · Settings icon buttons on the right.

FORM: Focus (prototype round 1, variant 3) with the Liquid glass treatment (round 2: "For sure liquid go ahead"). Signature interactions: the keylet (a saved item folds into the pocket) and the footer icon morphing into its sheet inside the same glass. seed: none (pinned): "I liked the Focus one because it's small and close enough to blip and make it more glassy too like blip and apple design system"

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## Decided after the contract
- Glass: **Liquid** (Frosted is its automatic fallback where refraction isn't supported).
- The prototype stays in the repo as the visual reference for the native builds.
- Type in the web reference: `ui-rounded` renders SF Pro Rounded only in Safari; Chromium falls back to system-ui. The reference **approximates** the rounded face. Native builds use the system rounded design (`.fontDesign(.rounded)`), and the extension/desktop web UI bundles a ~20 KB rounded subset for titles and code digits (PLAN.md §7.4).
- Hero monogram: **84 pt**, the size the finish review shipped (the contract first said 72 pt; 84 fills the 360 pt panel better and keeps the site recognisable at a glance). Corner radius 26 (ratio .3).
- Icon vocabulary: clock = Codes only · shield = 2-step (chip, row meta, copy-code in rows) · dice = Generate · copy = copy.

## Unresolved
- Extension popup treatment: opaque paper or tonal approximation (decide in Phase 5).

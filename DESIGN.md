---
name: Tuck
description: A free, local-first password manager whose one panel, the Pocket, is a single sheet of Liquid Glass with colour only from the site you are on.
colors:
  paper: "#F7F7FA"
  paper-dark: "#0F1014"
  ink: "#14161C"
  ink-dark: "#ECEEF3"
  ink-2: "#323847"
  ink-2-dark: "#CDD2DD"
  ink-2-contrast: "#2C313E"
  ink-2-contrast-dark: "#D5DAE4"
  lining: "#5B45E0"
  lining-dark: "#9D8FFF"
  lining-on: "#FFFFFF"
  lining-on-dark: "#0F1014"
  lining-ink: "#3D2BB5"
  lining-ink-dark: "#BDB4FF"
  ok: "#0A6A3F"
  ok-dark: "#4ADE96"
  warn: "#6E3D00"
  warn-dark: "#FFB547"
  danger: "#B02432"
  danger-dark: "#FF7A80"
  glass-fill: "rgba(255,255,255,.8)"
  glass-fill-dark: "rgba(22,22,27,.68)"
  glass-fill-contrast: "rgba(255,255,255,.88)"
  glass-fill-contrast-dark: "rgba(20,20,24,.88)"
  vibrant-fill: "rgba(20,22,28,.07)"
  vibrant-fill-dark: "rgba(255,255,255,.08)"
  vibrant-fill-2: "rgba(20,22,28,.12)"
  vibrant-fill-2-dark: "rgba(255,255,255,.13)"
  hairline: "rgba(20,22,28,.12)"
  hairline-dark: "rgba(255,255,255,.14)"
  segment-on: "rgba(255,255,255,.88)"
  segment-on-dark: "rgba(255,255,255,.13)"
  highlight: "rgba(255,255,255,.7)"
  highlight-dark: "rgba(255,255,255,.24)"
  avatar-ring: "rgba(244,245,251,.97)"
  avatar-ring-dark: "rgba(48,49,58,.97)"
  monogram-text: "#FFFFFF"
  monogram-rose: "#BE123C"
  monogram-orange: "#C2410C"
  monogram-amber: "#A16207"
  monogram-green: "#15803D"
  monogram-teal: "#0F766E"
  monogram-blue: "#0369A1"
  monogram-indigo: "#4338CA"
  monogram-purple: "#7E22CE"
typography:
  display:
    fontFamily: "ui-rounded, 'SF Pro Rounded', system-ui, -apple-system, sans-serif"
    fontSize: "26px"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.015em"
  headline:
    fontFamily: "ui-rounded, 'SF Pro Rounded', system-ui, -apple-system, sans-serif"
    fontSize: "20px"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.01em"
  code:
    fontFamily: "ui-rounded, 'SF Pro Rounded', system-ui, -apple-system, sans-serif"
    fontSize: "28px"
    fontWeight: 600
    lineHeight: 1
    letterSpacing: "0.03em"
    fontFeature: "tnum"
  title:
    fontFamily: "system-ui, -apple-system, 'SF Pro Text', 'Segoe UI', Roboto, sans-serif"
    fontSize: "13.5px"
    fontWeight: 600
    lineHeight: 1.35
  body:
    fontFamily: "system-ui, -apple-system, 'SF Pro Text', 'Segoe UI', Roboto, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.35
  input:
    fontFamily: "system-ui, -apple-system, 'SF Pro Text', 'Segoe UI', Roboto, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.35
  label:
    fontFamily: "system-ui, -apple-system, 'SF Pro Text', 'Segoe UI', Roboto, sans-serif"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: "0.05em"
  secret:
    fontFamily: "ui-monospace, 'SF Mono', Menlo, Consolas, monospace"
    fontSize: "17px"
    fontWeight: 500
    lineHeight: 1.5
    letterSpacing: "0.01em"
rounded:
  row: "10px"
  chip: "10px"
  button: "12px"
  button-xl: "16px"
  card: "16px"
  field: "22px"
  panel: "24px"
  monogram-hero: "26px"
  full: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "20px"
components:
  panel:
    backgroundColor: "{colors.glass-fill}"
    textColor: "{colors.ink}"
    rounded: "{rounded.panel}"
    width: "360px"
    height: "560px"
  field-search:
    backgroundColor: "{colors.vibrant-fill}"
    textColor: "{colors.ink-2}"
    typography: "{typography.input}"
    rounded: "{rounded.field}"
    height: "44px"
    padding: "0 10px 0 12px"
  button-primary:
    backgroundColor: "{colors.lining}"
    textColor: "{colors.lining-on}"
    typography: "{typography.title}"
    rounded: "{rounded.button-xl}"
    height: "48px"
  button-primary-dark:
    backgroundColor: "{colors.lining-dark}"
    textColor: "{colors.lining-on-dark}"
  button-secondary:
    backgroundColor: "{colors.vibrant-fill}"
    textColor: "{colors.ink}"
    typography: "{typography.title}"
    rounded: "{rounded.button-xl}"
    height: "48px"
  button-secondary-hover:
    backgroundColor: "{colors.vibrant-fill-2}"
  icon-button-footer:
    backgroundColor: "{colors.vibrant-fill}"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.button}"
    size: "36px"
  row:
    textColor: "{colors.ink}"
    typography: "{typography.title}"
    rounded: "{rounded.row}"
    height: "46px"
    padding: "5px 8px"
  row-selected:
    backgroundColor: "{colors.vibrant-fill-2}"
  badge:
    backgroundColor: "{colors.vibrant-fill}"
    textColor: "{colors.ink}"
    rounded: "{rounded.full}"
    height: "22px"
    padding: "0 8px 0 6px"
  chip:
    backgroundColor: "{colors.vibrant-fill}"
    textColor: "{colors.ink-2}"
    rounded: "{rounded.chip}"
    height: "30px"
    padding: "0 12px"
  chip-pressed:
    backgroundColor: "{colors.vibrant-fill-2}"
    textColor: "{colors.ink}"
  monogram-hero:
    backgroundColor: "{colors.monogram-indigo}"
    textColor: "{colors.monogram-text}"
    rounded: "{rounded.monogram-hero}"
    size: "84px"
  code-well:
    backgroundColor: "{colors.vibrant-fill}"
    textColor: "{colors.ink}"
    typography: "{typography.code}"
    rounded: "{rounded.card}"
    padding: "10px 10px 10px 16px"
  avatar-device:
    backgroundColor: "{colors.monogram-indigo}"
    textColor: "{colors.monogram-text}"
    rounded: "{rounded.full}"
    size: "26px"
---

# Design System: Tuck

Recorded from the built Pocket (`design/prototypes/pocket/index.html`, Liquid variant, the `.pg`/`.pgl` stylesheet) after the finish review (final verdict: ship). The desktop wallpapers, the fake menu bar and the keyboard-hint pill in that file are staging, not system. Frontmatter is normative; the prose names values only as context. Dark values carry a `-dark` suffix; Increase Contrast values a `-contrast` suffix.

## Overview

**Creative North Star: "The Pocket"**

One small pocket-sized sheet of glass answers one question first: *which secret for the site I'm on?* The same structure appears in the Mac menu bar, the browser popup, on phones and in the Windows/Linux tray. It is friendly and rounded, close to Blip in feel without copying its brand, artwork or trade dress (PRODUCT.md), and it sits on the platform's own material rather than painting a card of its own.

The panel is one regular Liquid Glass surface (radius 24). Content sits directly on it: monochrome ink labels, groups held by vibrant fills and 1px hairlines, never a second blurred layer. Colour is rationed. The only hues are the site's monogram, a faint wash of that monogram colour behind the hero, and one lining-violet prominent button. Rounded type carries the site name and the code digits; monospace carries secrets. Motion is quick and physical (the tuck, sheets that grow out of their footer icon) and disappears entirely when the user opens or types by keyboard.

**Key Characteristics:**
- One glass surface, no glass-on-glass; groups are fills and hairlines.
- Ink is monochrome; colour comes only from the monogram, its wash, and the single lining-violet action.
- Rounded face for names and code digits, SF Mono for secrets, system UI face for everything else.
- Sheets (Codes, Generate, Devices, Settings, New login) morph inside the same glass from the control that opened them.
- Each platform draws the material itself: system glass on Apple, tonal surfaces on Android, the Reduce Transparency rendering in the Chrome popup.

## Colors

Cool near-white paper and near-black ink, one violet accent, and eight saturated monogram hues; everything else is a translucent fill of ink over glass.

### Primary
- **Lining Violet** (#5B45E0 light / #9D8FFF dark): the single prominent action in a view ("Copy password", or the view's one primary) and the draining code ring. Label on it is white (#FFFFFF) light and paper (#0F1014) dark. Button carries a faint top highlight (white at .24 light / .30 dark, fading by 52%).
- **Lining Ink** (#3D2BB5 light / #BDB4FF dark): the same hue pushed to text legibility on glass; used for digit characters in generated passwords and the legend.

### Neutral
- **Paper** (#F7F7FA light / #0F1014 dark): fallback surface when glass is unavailable, and the Reduce Transparency panel.
- **Ink** (#14161C light / #ECEEF3 dark): primary text and icon colour.
- **Soft Ink** (#323847 light / #CDD2DD dark): secondary text inside glass. Deliberately darker/lighter than the pre-glass #5A6070 / #A3A9B7 because the legibility gate forced it over a lit, bright backdrop. Increase Contrast moves it to #2C313E / #D5DAE4.
- **Glass Fill** (rgba(255,255,255,.8) light / rgba(22,22,27,.68) dark): the panel body tint, laid over the blurred backdrop. Increase Contrast raises it to .88 / .88.
- **Vibrant Fill** (rgba(20,22,28,.07) light / rgba(255,255,255,.08) dark) and **Vibrant Fill 2** (.12 / .13): search field, secondary buttons, badges, chips, code well, selected row (fill 2). The only way groups are drawn.
- **Hairline** (rgba(20,22,28,.12) light / rgba(255,255,255,.14) dark): 1px inset rings on fields, buttons, chips, selected rows. Under Increase Contrast it becomes solid Soft Ink.
- **Segment On** (rgba(255,255,255,.88) light / rgba(255,255,255,.13) dark): selected segment of segmented controls.

### Status
- **OK** (#0A6A3F / #4ADE96), **Warn** (#6E3D00 / #FFB547), **Danger** (#B02432 / #FF7A80): copy confirmations, sync dots, "code expires soon", strength meter, offline device lines. The light-mode values are deeper than the pre-glass #16794A / #9A5B00 / #C62E3A for the same legibility reason. Status never stands alone: it comes with an icon, a word, or an underline/weight change.

### Monogram hues
Eight saturated hues, assigned to a site by a stable hash of its domain, each with white text (#FFFFFF): Rose #BE123C, Orange #C2410C, Amber #A16207, Green #15803D, Teal #0F766E, Blue #0369A1, Indigo #4338CA, Purple #7E22CE. The same hue washes the top of the panel (radial gradient, 30% light / 36% dark of the hue, fading to transparent by 72%) and fills device avatars.

### Named Rules
**The One Tint Rule.** A view has at most one lining-violet filled control. Every other button is a vibrant fill with a hairline.
**The Colour From The Site Rule.** Apart from lining violet and status, hue enters the panel only through the site monogram, its wash and device avatars. Ink labels are never coloured.
**The Ink On Glass Rule.** On the translucent panel use the darker/lighter in-glass ink and status values; the pre-glass paper-based values fail over a bright backdrop.

## Typography

**Display Font:** SF Pro Rounded, approximated on web by `ui-rounded` (Safari only; Chromium falls back to system-ui). Native uses `.fontDesign(.rounded)`; the extension and desktop web UI bundle a ~20 KB rounded subset for titles and code digits.
**Body Font:** system UI (SF Pro Text / Segoe UI / Roboto).
**Mono Font:** SF Mono (`ui-monospace`, Menlo, Consolas) for secrets and generated passwords.

**Character:** Rounded where the product is friendly and personal (site names, 2-step digits); plain system face for operation; monospace only where characters must be unambiguous.

### Hierarchy
- **Display** (700, 26px, 1.15, -0.015em, rounded): the site name in the hero.
- **Headline** (700, 20px, 1.2, -0.01em, rounded): sheet titles (Generate, Devices, pairing).
- **Code** (600, 28px hero / 19–22px elsewhere, tabular figures, +0.03em, rounded): live 2-step code digits.
- **Title** (600, 13.5px, 1.35): row titles, button labels (15px on the 48px buttons), segmented labels.
- **Body** (400, 13px, 1.35): account names, secondary lines (12px in Soft Ink), status line (12.5px).
- **Input** (400, 14px): search and form fields.
- **Label** (600, 11px, +0.05em, uppercase): results-group headings ("Logins", "Actions") and form field captions, in Soft Ink.
- **Secret** (500, 17px, 1.5, SF Mono): generated passwords and revealed secrets; digit characters take Lining Ink in bold, symbols are underlined in Warn, so characters differ by weight or underline and not colour alone.

### Named Rules
**The Three Voices Rule.** Rounded for names and code digits, system for operation, mono for secrets. A fourth face is not added.
**The Not By Colour Rule.** Secret character classes differ by weight and underline as well as colour.

## Layout

The Pocket is a fixed 360px-wide column (`min(360px, 100vw - 24px)`), 560px tall by default and never taller than the viewport minus 66px. Top to bottom: search field row (padding 12/12/8), a scrolling body, and a 58px footer. In the hero state the body centres a 84px monogram, name, account, passkey/2-step badges, a full-width primary, a secondary, then the code well. Typing replaces the hero with grouped results and the panel snaps to hug them (minimum 240px, top-anchored like Spotlight).

Spacing runs on a 4px base with 6/8/10/12 as the working steps: rows 46px tall with 10px icon gap, list inset 8px, group headings 10px/4px, sheet body padding 4px 14px 16px. Hit targets: desktop controls 28px (rows) to 36px (footer), coarse pointers 44px with enlarged invisible hit areas. The scroll edges fade into the glass with a 24px mask rather than a bar behind the content. Sheets open over the same panel, resizing it to their content (min 300px) with a soft spring. The layout is RTL-safe.

## Elevation & Depth

Depth is one glass sheet floating over the desktop, with fills and hairlines inside it. Nothing inside the panel casts a shadow except the primary button and the hero monogram.

### Glass recipe (web reference)
- **Panel** (`backdrop-filter: blur(28px) saturate(1.6) contrast(.8) brightness(1.08)` light; `contrast(1) brightness(.56)` dark) over Glass Fill. Liquid adds a refraction filter (rounded-rect displacement map, strongest at the rim, with chromatic split; scale 46/40/34, crisp blur 3, soft blur 24) wherever Chromium allows `url()` in `backdrop-filter`; the Frosted blur above is the automatic fallback, and is used during height animation.
- **Edge**: 1px gradient ring (white .98 → .34 at 38% → .16 at 70% → .5 light; .55 → .14 → .06 → .22 dark) and a pointer-following specular blob (260px, opacity .55 light / .4 dark).
- **Panel shadow**: `0 34px 90px -18px rgba(15,16,20,.26), 0 10px 28px -6px rgba(15,16,20,.12), 0 0 0 .5px rgba(20,22,40,.12)` light; `0 34px 90px -14px rgba(0,0,0,.65), 0 10px 28px -6px rgba(0,0,0,.4), 0 0 0 .5px rgba(255,255,255,.1)` dark.
- **Primary button** `0 8px 18px -8px rgba(15,16,20,.32)` with an inset 1px top highlight; **hero monogram** `0 10px 24px -8px rgba(15,16,20,.34)` plus an inset top highlight.

### Native
On Apple builds the glass comes from the system (`glassEffect`, `GlassEffectContainer`, `NSGlassEffectView`), never hand-rolled; the recipe above is the web reference, not a spec for SwiftUI. Android uses Material 3 tonal surfaces, not glass. The Chrome extension popup cannot see the desktop, so it uses the Reduce Transparency rendering.

### Fallbacks
- **Reduce Transparency**: opaque Paper panel, no blur, no refraction, no specular.
- **Increase Contrast**: Glass Fill .88, vibrant fills .13/.22 (light) or .16/.25 (dark), hairlines and edge become solid Soft Ink, Soft Ink darkens.
- **Reduce Motion**: see Components, Motion.

### Named Rules
**The One Pane Rule.** Glass belongs only to the panel (the functional layer). Groups inside it use vibrant fills and hairlines, never a nested blur.
**The System Glass Rule.** Native Apple builds use the OS material; do not imitate it with blur, gradients and rim lights.

## Shapes

Squircle-feel rounded rectangles nested by size: panel 24, card/code well 16, 48px buttons 16, 36–40px buttons 12, search field a full pill (22 at 44px), rows and chips 10, segmented outer 14 with 11 inside, badges and sliders fully round, device avatars circles. Monograms are rounded squares at 30% of their side (26px at the 84px hero, which uses a fixed radius). `corner-shape: squircle` is applied where supported. Selected rows add a hairline ring; focus on the search field is a 1.5px ink ring at 55%, elsewhere a 2px Lining Violet outline with a 2px offset.

## Components

### Buttons
- **Shape:** 12px radius at 36px height; 16px radius at 48px ("xl", 15px label, 600). Full width in the hero.
- **Primary:** Lining Violet fill, white label (paper on dark), faint top highlight, soft drop shadow, a keyboard cap chip (⏎) at the right on a darkened or lightened plate (`rgba(0,0,0,.16)` light / `rgba(255,255,255,.24)` dark). Hover mixes 10% ink into the violet.
- **Secondary:** vibrant fill, hairline ring, inset top highlight. Hover is vibrant fill 2.
- **Press (Liquid):** scale .97 over 160ms ease-out and the highlight brightens.
- **Copy morph:** the icon crossfades to a check over 150ms ease-out (opacity, scale .8, 2px blur).

### Inputs / Fields
- **Search/command field:** 44px pill, vibrant fill, hairline ring, magnifier at left and a "New login" (plus) icon button at right; placeholder "Search, or type a command". Focus: 1.5px ink ring.
- **Form fields (New login):** 36px, 10px radius, vibrant fill, hairline, focus 1.5px ink ring.

### Rows (results and Codes)
46px minimum, 10px radius, 28px monogram at left, title (600) over account (Soft Ink). At rest a trailing meta (passkey icon, shield for 2-step); on hover/selection the meta is replaced by copy actions (username, code, password) and a hint ("⏎ Copy"). Selected: vibrant fill 2 plus hairline. A newly tucked row flashes a lining wash that fades over 1.4s.

### Badges and chips
- **Badge:** 22px, fully round, vibrant fill with hairline, ink label 11.5px/600 and a Soft Ink icon (13px); 28px when it is a button.
- **Chip (toggle):** 30px, 10px radius, vibrant fill; pressed state is fill 2, a 1.5px Soft Ink ring, ink text and a leading check.

### Code well
Rounded-16 vibrant fill, 28px rounded tabular digits at left, a draining 26px ring at right (30s linear; Lining Violet, Warn in the last seconds with digits turning Warn; stepped under Reduce Motion), and a caption.

### Footer
58px. At left, overlapping 26px round device avatars (2px ring in Avatar Ring, 8px status dot: filled OK = online, hollow OK ring = idle, Warn = offline) and "3 of 4 synced". At right, a toolbar of 36px icon buttons: Codes (clock), Generate (dice), Devices (phone), Settings (sliders). A pressed button reads as vibrant fill 2 with highlight. Icon vocabulary: clock means Codes only; shield means 2-step; dice means Generate; copy means copy.

### Segmented control and slider
Vibrant-fill track, 34px segments, selected segment Segment On with a hairline and 1px shadow. Range inputs use Soft Ink accent.

### Sheets (signature)
A sheet is not a new surface. It clips open inside the same glass from the control that triggered it (inset clip-path from the icon's rect, round to half its short side, to the full 24px panel: 300ms open, 240ms close, ease-out), the hero wash fades out over 200ms, and the panel resizes with a 260ms soft spring. Header: rounded 20px title and an X.

### The tuck (signature)
Saving a new login folds its form into one row at the top of the results: a ghost of the form flies to the row's slot with a 360ms spring (translate and scale), fading out after the first 45%, while the new row fades in from 35% and siblings slide aside with the same spring. It ends with "Saved and tucked away." and the row's wash. Under Reduce Motion it is a 180ms crossfade.

### Motion
- **Easings:** ease-out cubic-bezier(0.23,1,0.32,1), ease-in-out (0.77,0,0.175,1), drawer (0.32,0.72,0,1); springs `linear()` curves for the tuck and the soft height spring.
- **Panel open** 180ms (opacity, scale .97 → 1, 6px blur → 0); under Reduce Motion a 150ms fade.
- **Keyboard**: anything triggered by keyboard (open shortcut, typing to filter, arrow selection) never animates; the panel snaps.
- **Reduce Motion**: no scale on press, copy morph and sheets become crossfades, ping pulse stops, specular blob stays put.

### Named Rules
**The Silent Keyboard Rule.** Keyboard-opened and keyboard-driven changes are instant.
**The Same Glass Rule.** Detail, pairing and settings views open inside the panel, grown from their trigger; no separate window or surface layer.

## Do's and Don'ts

### Do:
- **Do** answer first: the site's monogram, its name, and one primary action at the top of the first view.
- **Do** draw groups with vibrant fills and 1px hairlines, and keep exactly one Lining Violet filled control per view.
- **Do** use the in-glass ink and status values (#323847, #0A6A3F, #6E3D00, #B02432 light; #CDD2DD dark) over translucent surfaces.
- **Do** give every icon-only control an accessible name and a 44px coarse-pointer hit area.
- **Do** provide the three fallbacks: Reduce Transparency (opaque paper), Increase Contrast (solid hairlines, stronger fills), Reduce Motion (crossfades and stepped ring).
- **Do** use the system material on Apple, Material 3 tonal surfaces on Android, and Reduce Transparency rendering in the Chrome popup.
- **Do** keep the voice warm and plain ("Copied. Clears in 30 seconds.", "Saved and tucked away.").

### Don't:
- **Don't** stack glass on glass or give inner groups their own backdrop blur.
- **Don't** add a second accent colour or colour ink labels; hue belongs to the monogram, its wash and the one action.
- **Don't** animate anything the keyboard triggered.
- **Don't** use the Frosted/Liquid CSS recipe on native Apple builds; call the system API.
- **Don't** copy Blip's brand, artwork or trade dress.
- **Don't** carry meaning by colour alone (secret characters, sync dots, status text).
- **Don't** reuse an icon outside its meaning (clock only for Codes, shield only for 2-step, dice only for Generate).

## Known minor items

- About 40px of slack sits above the hint strip in short result lists.
- The 44px coarse-pointer hit areas of `.segsmall` segments may overlap in tightly stacked rows; unverified.
- Not canonized: the uppercase tracked Label is recorded only for results-group headings and form field captions as built; it is not a pattern for eyebrows or kickers on new surfaces.
- Not canonized: the pre-glass Focus/list stylesheet (tab bar, pinned card, `.crow`, frosted `.glass` field) still ships in the file but is overridden or unused by the Liquid panel.

## Token sync needed

`design/tokens.json` (feeds `tools/gen-tokens.mjs`) predates the glass round and lacks or contradicts the built world:
1. **Glass values**: panel fill, blur 28px, saturate 1.6, contrast .8/1, brightness 1.08/.56, refraction scales (46/40/34, blur 3/24), edge gradient, highlight, specular opacity, primary highlight .24/.30, panel and button shadows.
2. **Vibrant fills and hairline**: fill .07/.08, fill 2 .12/.13, hairline .12/.14, segment-on, avatar ring, contrast-mode variants.
3. **In-glass inks and status**: ink-2 #323847/#CDD2DD, ok #0A6A3F, warn #6E3D00, danger #B02432 (light), lining-ink #3D2BB5/#BDB4FF, Increase Contrast ink-2 #2C313E/#D5DAE4. tokens.json still has #5A6070/#A3A9B7, #16794A, #9A5B00, #C62E3A, and its contrast pairs test ink-2 against paper, not against glass.
4. **Monogram hues**: the build uses eight different values (#BE123C, #C2410C, #A16207, #15803D, #0F766E, #0369A1, #4338CA, #7E22CE) than tokens.json (#D13A47 … #C93D8F); the build is source of truth.
5. **Radii**: add field pill 22, button 12, button-xl 16, chip 10, monogram ratio .3 (hero 26 at 84px). Existing row 10 / card 16 / sheet 24 match.
6. **Motion**: durations press 160 (colour 120), pop 150–180, copy 150, sheet open 300 / close 240, height fit 260, tuck 360, drain 30s; two `linear()` springs (tuck, soft) instead of tokens.json's single `{duration .4, bounce .15}`.
7. **Type and spacing**: size/weight ramp above, tabular code digits, SF Mono secret style; spacing scale 4/8/12/16/20; panel 360×560, footer 58, hero monogram 84 (brief said 72).

---
name: Keylet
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
  lining-dark: "#A99CFF"
  lining-on: "#FFFFFF"
  lining-on-dark: "#0F1014"
  lining-ink: "#3D2BB5"
  lining-ink-dark: "#BDB4FF"
  ok: "#03673C"
  ok-dark: "#4ADE96"
  warn: "#6E3D00"
  warn-dark: "#FFB547"
  danger: "#AD202F"
  danger-dark: "#FF8589"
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

# Design System: Keylet

Recorded from the built Pocket (`design/prototypes/pocket/index.html`, Liquid variant, the `.pg`/`.pgl` stylesheet) after the finish review (final verdict: ship). The desktop wallpapers, the fake menu bar and the keyboard-hint pill in that file are staging, not system. Frontmatter is normative; the prose names values only as context. Dark values carry a `-dark` suffix; Increase Contrast values a `-contrast` suffix.

## Overview

**Creative North Star: "The Pocket"**

One small pocket-sized sheet of glass answers one question first: *which secret for the site I'm on?* The same structure appears in the Mac menu bar, the browser popup, on phones and in the Windows/Linux tray. It is friendly and rounded, close to Blip in feel without copying its brand, artwork or trade dress (PRODUCT.md), and it sits on the platform's own material rather than painting a card of its own.

The panel is one regular Liquid Glass surface (radius 24). Content sits directly on it: monochrome ink labels, groups held by vibrant fills and 1px hairlines, never a second blurred layer. Colour is rationed. The only hues are the site's monogram, a faint wash of that monogram colour behind the hero, and one lining-violet prominent button. Rounded type carries the site name and the code digits; monospace carries secrets. Motion is quick and physical (the keylet, sheets that grow out of their footer icon) and disappears entirely when the user opens or types by keyboard.

**Key Characteristics:**
- One glass surface, no glass-on-glass; groups are fills and hairlines.
- Ink is monochrome; colour comes only from the monogram, its wash, and the single lining-violet action.
- Rounded face for names and code digits, SF Mono for secrets, system UI face for everything else.
- Sheets (Codes, Generate, Devices, Settings, New login) morph inside the same glass from the control that opened them.
- Each platform draws the material itself: system glass on Apple, tonal surfaces on Android, the Reduce Transparency rendering in the Chrome popup.

## Colors

Cool near-white paper and near-black ink, one violet accent, and eight saturated monogram hues; everything else is a translucent fill of ink over glass.

### Primary
- **Lining Violet** (#5B45E0 light / #A99CFF dark): the single prominent action in a view ("Copy password", or the view's one primary) and the draining code ring. Label on it is white (#FFFFFF) light and paper (#0F1014) dark. Dark was #9D8FFF until the ring's arc over its track dropped to 2.72:1 on a bright backdrop (3:1 is the minimum for a UI part); #A99CFF gives 3.10:1 there and 8.05:1 for the label. Button carries a faint top highlight (white at .24 light / .30 dark, fading by 52%).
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
- **OK** (#03673C / #4ADE96), **Warn** (#6E3D00 / #FFB547), **Danger** (#AD202F / #FF8589): copy confirmations, sync dots, "code expires soon", strength meter, offline device lines. The light-mode values are deeper than the pre-glass #16794A / #9A5B00 / #C62E3A for the same legibility reason. Status never stands alone: it comes with an icon, a word, or an underline/weight change. OK and Danger text sit on the panel or on paper, never on a Fill: on Fill over glass they drop to about 4.0:1 (light) and 3.6:1 (dark danger), so `tools/check-contrast.mjs` checks ink, ink-2, Warn and Lining Ink on Fill, not OK or Danger.

### Monogram hues
Eight saturated hues, assigned to a site by a stable hash of its domain, each with white text (#FFFFFF): Rose #BE123C, Orange #C2410C, Amber #A16207, Green #15803D, Teal #0F766E, Blue #0369A1, Indigo #4338CA, Purple #7E22CE. The same hue washes the top of the panel (radial gradient, 30% light / 36% dark of the hue, fading to transparent by 72%) and fills device avatars. Devices draw from six of them (never Green or Amber, which sit next to the OK and Warn status colours), each device on a screen getting its own while hues last.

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

### Devices page (Mac)
The detail column shows it instead of a login when the Devices button, View > Devices and Recovery Kit (⌘4) or Settings asks for it; picking a login or another section, or Esc, closes it.
- **Column:** at most 520 wide, left-aligned, 20 padding all round, 16 between blocks. Title in Display.
- **Top to bottom:** the constellation, the summary line ("2 of 3 up to date"), This device, Other devices, a Removed disclosure, Add a device, then the Recovery Kit card.
- **Row:** 30 avatar with a status badge, name in Title, "platform · status" in Body Soft Ink, then "Last seen 5 minutes ago" for another active device ("Not seen yet" before the first sync; this Mac's own row has none). "Last seen" is the last time this Mac saw the device up to date, kept on this Mac. Removed and lost devices sit under the disclosure, with no actions. This device has no Remove action.
- **Remove:** the context menu, then the in-place step with the master password; the core also refuses to remove this device.
- **Add a device:** replaces the list in place with these steps: six words (three a line) and "Waiting for the new device…" · four pictures with They match / They don't match · master password · Done. A wrong password stays on the password step. Any handshake failure ends it with one sentence and Try Again, which makes a new code.
- **Recovery Kit card:** Fill, radius 16. One sentence says what rotating does ("Making a new Recovery Kit gives you a new set of codes, and the old kit stops working."), one says why there is no "show it again" (Keylet never keeps a copy), and one button opens the existing flow, which asks for the master password first. Without a kit the card warns and the button reads "Set up a Recovery Kit…".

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
46px minimum, 10px radius, 28px monogram at left (the site's own icon once it is known, below), title (600) over account (Soft Ink). At rest a trailing meta (passkey icon, shield for 2-step); on hover/selection the meta is replaced by copy actions (username, code, password) and a hint ("⏎ Copy"). Selected: vibrant fill 2 plus hairline. A newly saved row flashes a lining wash that fades over 1.4s.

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
A sheet is not a new surface. It clips open inside the same glass from the control that triggered it (inset clip-path from the icon's rect, round to half its short side, to the full 24px panel: 280ms open, 240ms close, ease-out), the hero wash fades out over 200ms, and the panel resizes with a 260ms soft spring. Header: rounded 20px title and an X.

### The keylet (signature)
Saving a new login folds its form into one row at the top of the results: a ghost of the form flies to the row's slot with a 360ms spring (translate and scale), fading out after the first 45%, while the new row fades in from 35% and siblings slide aside with the same spring. It ends with "Saved and locked away." and the row's wash. Under Reduce Motion it is a 180ms crossfade.

### Motion
- **Easings:** ease-out cubic-bezier(0.23,1,0.32,1), ease-in-out (0.77,0,0.175,1), drawer (0.32,0.72,0,1); springs `linear()` curves for the keylet and the soft height spring.
- **Panel open** 180ms (opacity, scale .97 → 1, 6px blur → 0); under Reduce Motion a 150ms fade.
- **Keyboard**: anything triggered by keyboard (open shortcut, typing to filter, arrow selection) never animates; the panel snaps.
- **Reduce Motion**: no scale on press, copy morph and sheets become crossfades, ping pulse stops, specular blob stays put.

### Named Rules
**The Silent Keyboard Rule.** Keyboard-opened and keyboard-driven changes are instant.
**The Same Glass Rule.** Detail, pairing and settings views open inside the panel, grown from their trigger; no separate window or surface layer.

## Main window (Mac reference)

The Mac vault window is the reference look; the Windows/Linux app matches these numbers. Everything below is read from `apple/KeyletKit/Sources/KeyletUI` (`VaultWindowView`, `ItemRow`, `ItemDetailView`, `Style`, `SidebarSnap`) and the generated tokens. Sizes are points on Mac and CSS px on Windows; the system draws the toolbar, search field and selection on Mac, so Windows draws those to match.

### Frame
- **Window (Mac, ADR 0011 app phase):** default 1040 × 620, minimum 820 wide. Three columns: scopes, list, detail. Sheets are 440 wide (item editors, generator), 400 (collection editor) or 460 (recovery kit, change password, import/export) and never taller than the window minus 48 (at most 580, 620 for the 460 ones).
- **Scope sidebar:** default 220, minimum 190, maximum 300. Double-click on the divider resets it to 220. On Mac the show/hide button is a 34 glass circle fixed beside the traffic lights: it never moves or disappears while the sidebar slides, and the sidebar opens in one continuous move at every window width. Quick clicks all count, and the first click works while Keylet is in the background. Top to bottom: All Items, Logins, Secure Notes, Cards, Identities, SSH Keys, Codes (each with its icon and a count at the trailing edge, hidden at 0), a **Collections** section (header with a `plus`; each row is the collection's icon in its own colour, its name and its count), then Trash. Collection rows take dropped items (a fill highlight while a drag hovers), can be dragged to reorder, and have a context menu (Edit Collection…, Move Up, Move Down, Move to Trash). With no collections the section says "Drag items here to group them."
- **List column:** 280 to 480 wide. Rows scroll under the search field and the window's buttons with the system's soft edge blur (no solid band). Rows are the same 46-pitch rows for every kind; the icon is the site icon or monogram for a login and a tinted SF Symbol tile for the other kinds, and the line under the title is the core's subtitle (a card shows "Visa •••• 4242", an identity its name, an SSH key its type and fingerprint; never a secret). Checkbox mode (click an icon) works in every live list; its bar has **Add to…** (a menu of collections: check = every selected item is in it, dash = some are; choosing one adds or removes it for all), Favourite, Move to Trash and Done. In the Trash, collections come first (restore, or delete forever; their items are untouched), then items. A read-only banner and the one-time "other devices may not show this yet" notice sit above the list, 12 padding, one under the other.
- **Detail:** a column at most 520 wide, left-aligned, 20 padding all round, 16 between blocks. One view per kind: login (as before), secure note (the text, selectable), card (number masked as "•••• •••• •••• 4242" until revealed; expiry flagged "Expired"), identity (name, contact, address, then masked ID numbers), SSH key (public key and fingerprint with copy; the private key is never shown, its copy button asks for Touch ID or, without it, the master password). Under every kind, collection chips (tap to add or remove) and a New Collection chip.

### Toolbar
System toolbar, icon-only items with a tooltip that carries the shortcut. Leading: **New** (`plus`, a menu: Login ⌘N, Secure Note, Card, Identity, SSH Key, then Collection ⇧⌘N), Edit Collection (`pencil`, only inside a collection), Devices and Recovery Kit (`laptopcomputer.and.iphone`, ⌘4; toggles the Devices page), Password Generator (`dice`, ⌥⌘G), Empty Trash (`trash.slash`, only in Trash with something in it) and Lock (`lock`, ⌘L). Detail: Edit (`pencil`) and Move to Trash (`trash`); in Trash, Restore (`arrow.uturn.backward`) and Delete Forever (`trash`, confirmation first). Search is the system toolbar search field (prompt "Search") and stays inside the chosen scope. View menu: All Items ⌘1, Logins ⌘2, Codes ⌘3 (the other scopes have no shortcut). No custom background material behind the detail toolbar. Disabled (read-only vault) items stay visible.

### List row
| Part | Value |
|---|---|
| Pitch | 46 (38 content + the sidebar's 4 above and below); the same for every row, with or without an account line |
| Icon column | 28 square, radius 30% of the side (8.4), 12 to the text |
| Title | Title style, 13.5 / 600, ink, one line, truncated at the end |
| Account | Body, 13 / 400, Soft Ink, one line, truncated in the middle (an email keeps its domain), digits tabular |
| Meta column | pinned to the trailing edge, 8 from the text: a favourite star slot, then a has-a-code shield slot, each 16 wide with 4 between, 12 pt medium SF Symbol in Soft Ink; an absent icon leaves its slot empty, so icons line up row to row |
| Selected | the system's sidebar selection (Windows: Fill 2, radius 10) |
| Hover | Fill, radius 10, 4 inset from the row's sides; not on the selected row |

Icon column, selection and hover also apply to Pocket rows (30 monogram, 46 tall, same title/account styles). Truncation is the rule everywhere: no list row wraps or changes height.

### Site icon (replaces the letter tile)
The site's own icon sits on a white tile of the monogram's size and radius: inset to 72% of the side, or full-bleed for a touch icon, with a 1px inside ring of black at 12% (so a white icon doesn't vanish). It never appears on the 84 hero, where a 16px favicon scaled up only looks blurry. While it loads, or when there is none, the letter tile stays (no layout shift: same size). Icons are fetched only from the site's own pages over HTTPS, never from a favicon service; Settings › Show website icons (default on) turns it off and deletes the saved ones.

### Detail
- **Header:** 56 monogram or icon (radius 16.8), 16 gap, name in Display (26 / 700, rounded), host in Body Soft Ink below.
- **Field card:** one block, radius 16, rows 1 apart (hairline gap showing the paper), each row Fill, padding 12, at least 56 tall. Caption in Label style (11 / 600, +0.05em, uppercase, Soft Ink), 2 above the value. Value in Body (13) or Secret (17, SF Mono) for the password; the one-time code in Headline (20 / 700, rounded). Trailing actions are icon buttons: eye / eye.slash (reveal), doc.on.doc (copy), 2 apart. A passkey row shows `person.badge.key` in Soft Ink and no action.
- **Order:** Username, Password, One-time code, Passkey, Websites, Notes.
- **History (round 8 #35):** under the field card, a second card of the same radius: one 44 pt row "HISTORY" (Label style) with "N earlier values" and a chevron, closed by default, hidden when the login has no past values. Open (180 ms ease-out fade, chevron turns 90°; instant from the keyboard or under Reduce Motion), it lists the fields that have history in reading order (Username, Password, One-time code secret, Website, Notes, Name), each a Label-style caption row over value rows, newest first. A value row is 56 tall: the old value (Body, or Secret masked as twelve dots for passwords and code secrets, with eye / eye.slash), "Set 5 Dec 2026, 14:03 · this device" in Soft Ink, then copy (same morph as everywhere) and a text "Restore" (a quiet plate on hover). Restore writes the old value as the current one; the value it replaces joins the history. Reveals close when the card closes or the app is no longer active.
- **Generator history (round 8 #26):** below the generator's Copy button, the same card pattern ("HISTORY", "N values"), closed by default, masked values with reveal and copy, "Kept on this device only." and a "Clear History" text button that asks first. Only values that were copied (or saved as a login's password) are kept, never a slider tick; 50 at most.

### Buttons
| Kind | Spec |
|---|---|
| Primary | the system prominent button, large control size, tinted Lining Violet; one per view (The One Tint Rule). Disabled: Soft Ink label on Fill 2 with a hairline, capsule |
| Secondary | min height 36, 12 horizontal padding, radius 12, Fill (Fill 2 on hover or press), Title label (13.5 / 600), full width in its container; press scales to .98 over 160 ms (not under Reduce Motion) |
| Icon | 32 × 32 hit area (28 in rows), radius 12, 14 pt medium symbol; Soft Ink at rest, Ink when selected, background Fill (Fill 2 pressed or selected); 92% opacity at rest |
| Destructive | no red fill. Trash and Delete Forever are toolbar icons; Delete Forever and Empty Trash ask first in a confirmation dialog whose destructive action is the system red. Inline (iOS): Secondary with a Danger label |
| Text field | min 42 (button height + 6), radius 12, Fill, 12 horizontal padding, 1px hairline at rest, 1.5px Ink ring when focused |

### Icon sizes and weights
SF Symbols, always one weight family: 12 / medium for row meta, 14 / medium in icon buttons, the system toolbar size in the toolbar, 13 in badges. Soft Ink at rest, Ink when active; colour only for status (OK check, Warn, Danger). Windows uses one icon set drawn to SF Symbols' stroke weights (round caps, about 1.5px at 14).

### Spacing, radii
- **Spacing:** 4 · 8 · 12 · 16 · 20 (`xs sm md lg xl`). 12 between a row's icon and text, 8 before its meta, 12 inside cards and fields, 16 between detail blocks, 20 around the detail.
- **Radii:** rows and chips 10, buttons and fields 12, cards 16, sheets 24, monogram 30% of the side (hero fixed 26).

### Windows today, where it differs
Round 8, wave 2 (`web/desktop/src/app.css`, "Round 8, wave 2") moved the Windows list and detail to the numbers above: rows are 38 high with 4 above and below (pitch 46), titles 13.5 / 600 over accounts 13 in Soft Ink, a 16-wide meta slot pair (favourite, 2FA) that is always laid out so a star never moves the account, the selected row on Fill 2, emails cut in the middle, tabular digits. Codes copy by pressing the code (digits and "Copied" are stacked in one grid cell, so nothing moves), the generator is a segmented Password / Passphrase / PIN with toggle chips and a strength meter, and the toolbar and search blur what scrolls under them (a strip with `backdrop-filter`, a feathered mask, no tint, shown only once the list has scrolled). With Windows' "Transparency effects" off, or forced colours, the strip is the sidebar's own surface, solid.

Still different on purpose: the system font is Segoe UI Variable / the bundled UI font, not SF; icons are the Windows set drawn to SF Symbols' stroke; the title bar is drawn by the app. Motion follows the Silent Keyboard Rule through `html[data-input="key"]` (set by `motion.ts`): a change that a key press caused never animates, and a pointer that has not really moved does not count as a pointer.

## Settings (Mac reference)

Read from `apple/KeyletKit/Sources/KeyletUI/SettingsComponents.swift` and `MacSettings.swift`. The Settings window (⌘,) is 460 × 680 and the Pocket's Settings sheet shows the same content at 360 wide; Windows should match the structure.

- **Sections, top to bottom:** General · Security (only while unlocked) · Autofill & browsers (when the browser bridge exists) · Devices · Appearance · Advanced. 20 between sections, 16 around.
- **Card:** a section title (Title style, Soft Ink, 12 in from the card edge; sentence case, not the uppercase Label) over one block, radius 16, Fill, rows separated by a 1 hairline that starts at the text, not at the tile.
- **Row:** at least 48 tall, 12 horizontal and 10 vertical padding. Tile 28 (radius 30%, a white SF Symbol at half the side, medium) in one of the eight monogram hues; Title (13.5 / 600) with an optional one-line help in Body Soft Ink; the control at the trailing edge. When the row is too narrow the control drops under the text instead of squeezing it.
- **Controls:** switch for on/off, a menu picker for long choices ("Stay unlocked"), a segmented control for short ones (Clear clipboard, Auto-lock), secondary buttons ("Change…", "Open") for actions. No filled Lining Violet button on this screen (The One Tint Rule belongs to the sheet that follows).
- **Help only where it earns its place:** a line when the consequence isn't obvious (restart, stay unlocked, list on focus), a warning-colour line when something is missing (no Recovery Kit). No paragraph under a switch whose name says it.
- **Previews:** choices you can see are drawn: Auto-lock shows an idle track that grows with the choice (a lock at its end); Website icons shows two sample rows, letters and site icons, as selectable cards (a 2 Lining Violet ring and a check when chosen).
- **Drawers:** a row can open a drawer under it for steps or a list (Default password manager, Blocked websites, Keylet Sync), lined up with the row's text. The chevron turns 90° over 180 ms; under Reduce Motion nothing animates.
- **Honesty rule:** a row never claims to change what Keylet can't change. The browser's own password saving is shown as steps with the address to copy, not as a switch.

## Settings and bulk selection (Windows)

Built in round 8 wave 3 from the Mac reference above, in `web/desktop/src/Settings.svelte`, `SettingsCard.svelte`, `SettingsRow.svelte`, `Segmented.svelte` and `bulk.ts`.

- **Frame:** Settings is a sheet 560 wide with a fixed height (760, or the window less 64): the title stays and the page scrolls under it, its edges feathered 12 and 20, so nothing resizes while you work. The same numbers as the Mac for card (radius 16, Fill), row (48 tall, 12 / 10 padding), tile (28, 30% radius, a white icon of 14 on one of the eight monogram hues) and hairline (starts at the text, 52 in). The section title is Title style in Soft Ink, 12 in.
- **Narrow:** the card is a container. Under 500 wide a control that is wide (a segmented choice, a field) drops under the text, in line with it, instead of squeezing it.
- **Sections:** General (Lock now, Open at login, Clear clipboard, Pocket shortcut) · Security (Windows Hello, Windows sign-in, Password after restart, Stay unlocked, Auto-lock and Lock with Windows while "While I'm using this PC", Master password, Recovery Kit, Save account history) · Autofill & browsers (Default password manager, Open the list on focus, Blocked websites, Passkeys in Windows, one row per browser, connected browsers, Load the extension by hand) · Devices (Manage opens the Devices sheet) · Appearance (Website icons, Theme) · Advanced (Keylet Sync opens Devices, Import, Export). Not on Windows: "Master password every 14 days" (the rule isn't built here, and a row never claims what Keylet doesn't do), and the Mac's Touch ID, PIN and "Unlock with my Mac".
- **Controls:** a switch for on or off, a segmented radio group for short choices (Clear clipboard: Never, 10 s, 30 s, 1 min, 90 s, 2 min; Auto-lock: Never, 1, 5, 15, 30 min, 1 hr; Theme), a menu for Stay unlocked, secondary buttons for actions. No filled Lining Violet button on the page. The accessible name of every control is its visible title, so a screen reader and a voice command say the same word as the screen.
- **Previews:** Auto-lock draws a track from an open to a closed lock, the fill growing over 200 ms with the choice (a transform, not a width); "Never" leaves it empty. Website icons is two sample cards (Letters, Site icons) with a 2 Lining Violet ring and a check on the chosen one.
- **Drawers:** Default password manager (three numbered steps: only "Connect your browser" can show a check, because Keylet can't see the others; addresses to copy, with the copy morph), Blocked websites (a field, a Block button, the list with a remove button each, one line saying it includes subdomains), a browser's other actions, Load by hand. The chevron turns 90 degrees over 180 ms.
- **Honest copy:** the browser's own password saving is steps, not a switch. "Other apps can't use Keylet to fill passwords yet." The history switch says, when off, that history already saved stays and devices that haven't updated keep saving (ADR 0010).

Bulk selection (Logins only):
- **The icon is the checkbox.** Its own button, 28 in the same place, so nothing moves. Hover or focus crossfades the monogram into an empty circle (150 ms, scale .8, 2 blur); in the mode every row shows one. Checked is a Lining Violet disc of 19 with a check, and the row takes Fill 2. The keyboard has no extra tab stops: Space on a focused row checks it, Shift+Space a range.
- **Gestures:** click an icon to start, Shift-click for a range from the last click, Ctrl+A for all listed, Esc or Done to leave. A search, a sync or a section change drops checked rows that are no longer listed.
- **The bar** sits at the foot of the sidebar while the mode is on: "N selected" (tabular figures, "None selected" when empty), Favorite (a star that fills when every checked login is already a favorite, and then takes the star away), Move to Trash, Done. Export of a subset isn't in the core, so it isn't offered. Trash and Codes have no checkbox.

## Do's and Don'ts

### Do:
- **Do** answer first: the site's monogram, its name, and one primary action at the top of the first view.
- **Do** draw groups with vibrant fills and 1px hairlines, and keep exactly one Lining Violet filled control per view.
- **Do** use the in-glass ink and status values (#323847, #03673C, #6E3D00, #AD202F light; #CDD2DD dark) over translucent surfaces.
- **Do** give every icon-only control an accessible name and a 44px coarse-pointer hit area.
- **Do** provide the three fallbacks: Reduce Transparency (opaque paper), Increase Contrast (solid hairlines, stronger fills), Reduce Motion (crossfades and stepped ring).
- **Do** use the system material on Apple, Material 3 tonal surfaces on Android, and Reduce Transparency rendering in the Chrome popup.
- **Do** keep the voice warm and plain ("Copied. Clears in 30 seconds.", "Saved and locked away.").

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

## Token sync

`design/tokens.json` (feeds `tools/gen-tokens.mjs`) is in sync with the build as of 2026-11-16: glass recipe, vibrant fills and hairline (with Increase Contrast variants), in-glass inks and status, the eight monogram hues (keys rose, orange, amber, green, teal, blue, indigo, purple, as named here since the prototype's palette is unnamed), radii, spacing, layout sizes (hero monogram 84, now also in the surface brief), motion durations and the two `linear()` springs, and the type ramp. Glass and shadows are emitted to web CSS only (Apple uses the system material, Android tonal surfaces); native gets the springs as durations only. Left out on purpose: the desktop wallpapers, menu bar and hint pill (staging), the scrim, and the pre-glass Focus/list stylesheet. `tools/check-contrast.mjs` (88 pairs since round 8) tests text at 4.5:1 and UI parts (focus ring, status marks, the code ring's arc over its track) at 3:1, and also tests every in-glass colour against a worst case (the panel over a uniform black, grey or white backdrop, through its contrast/brightness filters); to pass it, light ok and danger were deepened (#0A6A3F → #03673C, #B02432 → #AD202F) and dark danger lightened (#FF7A80 → #FF8589), about 1% OKLCH lightness each, hue unchanged.

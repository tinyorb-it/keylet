# Apple design review: Keylet macOS app (PLAN.md step 2.5)

Date 2026-11-17. Branch `milestone-a`. Scope: menu-bar Pocket panel, vault window, onboarding, unlock, Recovery Kit entry points. Method: apple-design skill (HIG pages in `~/.claude/skills/apple-design/references/hig/`), DESIGN.md, the Pocket surface brief, plus a live Debug build driven through System Events. Screenshots are in the session scratchpad `review/` folder (names quoted below). No source was edited.

## Verdict

**Ship-ready in structure, not yet in finish.** Nothing is broken or leaks secrets: passwords are masked by default, the Pocket closes on sleep/screen lock, the kit is not selectable. The Pocket's home, results and sheets read as a coherent single glass panel. The gaps are mostly rule leaks (violet accent beyond the one primary, no visible focus ring, secret-character styling missing) and a few real layout/keyboard bugs (editor sheet taller than its window, Return dead on the confirm step, search field lingering over sheets). Fix the six High items before calling 2.5 done.

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 6 |
| Medium | 10 |
| Low | 6 |

## Findings

### High

**H1. Violet accent leaks past the one primary action.** Where: `generate-dark-0.png`, `sheet-settings-dark-0.png`, `editor-new-dark-0.png`; `PocketView.swift:101` and `VaultWindowView.swift:19` apply `.tint(lining)` to the whole tree. What: the selected segment of every segmented picker (Generate type, Auto-lock, Clipboard), the checkboxes, the slider, the caret and the selected footer icon all take violet, so Generate shows 5+ violet controls beside the primary "Copy". Breaks: DESIGN.md "The One Tint Rule", "Colour From The Site Rule", segmented control spec (Segment On = translucent white, not violet); HIG `color.md` (accent for key actions only), `toggles.md`. Fix: remove the root `.tint`; apply `.tint(KeyletTokens.Colors.lining)` only inside `keyletPrimaryButton()` (it already does). Give pickers/toggles/sliders `.tint(KeyletInk2())` or a neutral ink, and style segments with `KeyletTokens.Fills.segmentOn` if system segmented can't be neutralised. Keep lining for the code ring.

**H2. New/Edit login and Recovery Kit sheets are taller than the vault window.** Where: `editor-new-dark-0.png` (sheet bottom hangs about 50 pt below the window); `VaultWindowView.swift:92` (`420x580`) and `:96` (`460x620`) versus window `minHeight: 440` (`:18`). What: fixed-size sheets ignore the window, so on the default 580 pt window the Cancel/Save row sits outside it, and on a small window it is clipped. Breaks: HIG `sheets.md` (sheet fits its parent window), `windows.md`. Fix: `.frame(width: 420).frame(minHeight: 360, idealHeight: 520, maxHeight: 640)` with the form in a ScrollView and the button row pinned; raise window `minHeight` to at least 560 or size the sheet from `GeometryReader`.

**H3. No visible keyboard focus ring on text fields.** Where: unlock (`locked-pocket-dark-*.png`), editor (`editor-new-dark-0.png`), onboarding (`onb-weak-light-0.png`), Pocket search; `UnlockView.swift:36-42`, `ItemEditorView.swift:130-134`, `OnboardingView.swift:165-170`, `PocketView.swift:212-237`. What: `.textFieldStyle(.plain)` plus a fill removes the system ring, leaving only a caret. Breaks: DESIGN.md Inputs ("Focus: 1.5px ink ring"); HIG `text-fields.md`, `accessibility.md` (visible focus). Fix: add a shared `keyletFieldBackground(focused:)` modifier: `@FocusState`, then `.overlay(RoundedRectangle(...).strokeBorder(KeyletTokens.Colors.ink, lineWidth: 1.5).opacity(focused ? 1 : 0))` with a hairline ring at rest (solid ink-2 under Increase Contrast).

**H4. Pocket search field stays on screen and focused while a sheet is open.** Where: `generate-dark-0.png`, `sheet-codes-dark-0.png`, `sheet-settings-dark-0.png`; `PocketView.swift:166-167`. What: the empty "Search or type a command" field with a live caret sits above Generate/Codes/Devices/Settings and the editor. Typing there silently runs a hidden search, and for the editor (a form) it looks like the focused field is wrong. Breaks: DESIGN.md Sheets ("header: title and X", the sheet owns the panel); HIG `modality.md` (one task at a time), `search-fields.md`. Fix: render `searchField` only when `sheet == nil`; move focus into the sheet (first control) on open, return it on close; keep the back chevron plus title as the header.

**H5. Return does nothing on the onboarding confirm step.** Where: observed twice in `onb-confirm-mismatch-light-0.png` flow (matching passwords, Return, no progress); `OnboardingView.swift:172` (`onSubmit` only handles `field == .password`), button at `:145-148`. What: the SecureField consumes Return and the handler is empty for `.confirm`, so the `.defaultAction` shortcut never fires. Breaks: HIG `keyboards.md`, `entering-data.md` (Return confirms the default). Fix: in `onSubmit`, `case .confirm: if check.isAcceptable && !model.isWorking { create() }`.

**H6. Generated secrets are not character-classed.** Where: `generate-dark-0.png`; `PocketSheets.swift:162-167`. What: the password is one plain mono string. DESIGN.md requires digits in Lining Ink bold and symbols underlined in Warn so classes differ by weight/underline, not colour alone (also helps telling `0/O`, `l/1`). Breaks: DESIGN.md Secret type and "The Not By Colour Rule". Fix: build an `AttributedString` from `output.text` (digits: `.font(.bold)`, `.foregroundColor(liningInk)`; symbols: `.underlineStyle = .single`, `.underlineColor` warn); reuse in the detail reveal at `ItemDetailView.swift:122` and the editor reveal.

### Medium

**M1. Increase Contrast not honoured by the glass panel and hairlines.** Where: `PocketView.swift:106-116` (no `colorSchemeContrast` branch), footer hairline `PocketView.swift:410` uses fixed `Fills.hairline`. DESIGN.md Fallbacks: Glass Fill .88, hairlines become solid Soft Ink. Code review only (could not toggle the setting). Fix: read `\.colorSchemeContrast`, overlay a `glass-fill-contrast` tint on the shape, and swap hairlines for `KeyletInk2()`. HIG `accessibility.md`, `materials.md`.

**M2. Logins/Trash segmented control jumps when the list is empty.** Where: `trash-empty-dark-0.png` vs `vault-detail-dark-0.png`; `VaultWindowView.swift:46-66`. The `VStack` centres `ContentUnavailableView` and the picker moves from the top to mid-sidebar. Also a segmented control is not a sidebar navigation pattern. Fix: pin the picker outside the conditional (`.safeAreaInset(edge: .top)`), or move it to a toolbar `Picker` (`.pickerStyle(.segmented)` in `ToolbarItem(placement: .principal)`), or use sidebar sections. HIG `sidebars.md`, `toolbars.md`, `segmented-controls.md`.

**M3. Pocket home lacks parts of the first-viewport contract.** Where: `pocket-dark-0.png`; `PocketView.swift:207-241, 495-504`. Missing: "New login" plus button at the right of the search field, the ⏎ keycap chip on "Copy password", the "Use passkey" secondary (may be deferred; confirm), results group headings ("Logins", "Actions"). Fix: add trailing plus `Button` (`.help("New login (⌘N)")`) to `searchField`; add a keycap `Text("⏎")` capsule in the primary label; add 11 pt tracked label headings to `resultsScroll`. DESIGN.md Components (Inputs, Buttons, Rows).

**M4. Selected result row is too quiet.** Where: `results-dark-0.png`; `PocketView.swift:356, 605`. Uses fill 1 only; DESIGN.md row-selected is fill 2 plus a hairline, and a "⏎ Copy" hint on hover/selection. Fix: `KeyletFill(strong: true)` plus `.overlay(RoundedRectangle(cornerRadius: row).stroke(KeyletTokens.Fills.hairline))`.

**M5. Row mini-buttons shrink below the 28 pt desktop target.** Where: `PocketView.swift:617-623` (`.scaleEffect(0.85)` on a 32 pt style gives about 27 pt, and the scaled hit area is smaller still). HIG `pointing-devices.md`, DESIGN.md Do's. Fix: size via `.frame` instead of `scaleEffect`; keep 28 pt minimum.

**M6. Premature "passwords don't match" while typing the confirmation.** Where: `onb-confirm-mismatch-light-0.png`; `OnboardingView.swift:128-132`. Warns after the first character. Fix: show only when `confirmation.count >= password.count` or after blur/submit. HIG `entering-data.md`, `writing.md`.

**M7. Onboarding content block shifts as messages appear.** Where: `onb-weak-light-0.png` vs `onb-strong-light-0.png` (title moves about 14 pt). The container is vertically centred (`OnboardingView.swift:37`). Fix: top-align with a fixed top inset, or reserve space for the message/strength rows.

**M8. Strength meter shows nothing for "Weak".** Where: `onb-weak-light-0.png`, `editor-err-dark-0.png`; `Style.swift:` `StrengthMeter` (`i < max(level,0)`). Level 0 and 1 read as an empty, inert track. Fix: fill at least one segment for any non-empty password (`max(level, 1)`), in Danger, keeping the word label (not colour alone).

**M9. No Settings scene or ⌘, on the Mac.** Where: `KeyletApp.swift:54-62`; settings exist only inside the Pocket. HIG `settings.md`, `the-menu-bar.md` (App menu › Settings…). Fix: add a `Settings { }` scene hosting the same `SettingsSheet` content and keep the Pocket entry. Also add "Lock Keylet" and "Show Pocket" items to the menu (Lock already ⌘L).

**M10. Detail actions and unlock button are off-pattern.** Where: `vault-detail-dark-0.png` (Edit and Move to Trash as a button row in the page; HIG prefers toolbar items for window-level actions: `toolbars.md`); `locked-win-dark-0.png`, `unlock-wrong-dark-0.png` (Unlock is a small pill, DESIGN.md primary is 48 pt, full width; `UnlockView.swift:50-61`). Fix: move Edit/Trash/Lock to `.toolbar`; give the unlock button `.frame(maxWidth: .infinity, minHeight: 48)`.

### Low

**L1.** Lockout message could not be observed: after 6 wrong attempts (`freeAttempts = 4`, `Policies.swift:37`) `unlock-backoff-dark-0.png` still shows the generic wrong-password line, not "Too many tries…". Verify the lockout is applied and surfaced (`UnlockView.swift:96-107`).
**L2.** Masked password length leaks up to 20 dots (`ItemDetailView.swift:122`); use a fixed-length mask. HIG `privacy.md`.
**L3.** Sheet open duration is 0.30 s (`KeyletTokens.swift:132`), brief says under 300 ms; use 0.28.
**L4.** Hard-coded `.system(size:)` fonts (key hints `PocketView.swift:384`, codes `PocketSheets.swift:82`, hero icons) skip the token ramp; fine for fixed panels but route through `keyletType`.
**L5.** Onboarding title bar is white while the body is Paper (`onb-welcome-light-0.png`); extend the background under the title bar (`.ignoresSafeArea()` / `.containerBackground`).
**L6.** "Select a login" shows over an empty Trash (`trash-empty-dark-0.png`); say "Nothing to restore". Disabled primary buttons (Continue, Create vault) nearly vanish in light (`onb-weak-light-0.png`); raise disabled contrast.

## Done well (keep)

- One regular system glass panel (`glassEffect(.regular, in:)`) with an opaque Paper fallback for Reduce Transparency; no nested blur; groups are fills.
- Keyboard-driven changes never animate (`PocketMotion.animates`, `change(viaKeyboard:)`); Reduce Motion handled in press, ring and sheets.
- Panel is non-activating, closes on resign key, sleep and screen lock; passwords masked by default and hidden on scene change.
- Hero (84 pt monogram, name, account, 2-step chip, primary, live code well with draining ring) matches the contract; icon vocabulary is respected (clock, shield, dice).
- Copy and tone are warm and plain; error text uses words plus colour; destructive actions use confirmation dialogs with a safe default.
- Accessibility labels on all icon-only buttons; combined rows with custom actions; recovery kit not selectable and warns clearly.
- Strong-password path (Suggest a passphrase, Show toggle) and the unlock error copy.

## What I could not check

- Reduce Transparency and Increase Contrast live: I did not toggle `com.apple.universalaccess` defaults (risk to the owner's system); M1 is from code. Nothing was changed, so nothing needed restoring.
- Light-mode Pocket, vault list and sheets, and the Settings > Recovery Kit flow (password gate, show, confirm): a late relaunch with `--show-recovery-kit` did not present a window under automation, so those screens are unreviewed visually (code read only: `RecoveryKitViews.swift`). Light mode was seen only in onboarding.
- Edit-login sheet (the AX click on "Edit" did not fire), OTP validation error visuals (code read), wrong-password back-off message (L1), VoiceOver, Dynamic Type (not applicable on macOS), multi-display placement.
- Disclosure: while driving the panel, the display layout changed and one coordinate click landed in another app's window (a Discord element, no text typed). I stopped coordinate clicks and used keyboard and element-addressed actions only. All screenshots are Keylet windows only.
- Temp vaults were deleted and the app quit.

## Fix log (2026-11-17)

Verified with `swift test` (45 + 28 tests), the macOS Debug build, the `KeyletiOS` simulator build, and live captures in light and dark (Keylet windows only, element-addressed driving).

**L1 first (security).** Back-off was enforced, not missing: `AppModel.unlock` and `verifyPassword` refuse attempts while `lockedUntil` is in the future, and a live run showed "Too many tries" with correct passwords refused. Two UI gaps made it look absent: the Unlock button stayed enabled and ⏎ was refused silently, and once the (5 s) wait ran out the stale "wrong password" line came back, which is what a slow screenshot after six attempts shows. Fixed: `LockoutAware` and `LockoutNotice` (`LockoutViews.swift`) read the observed `lockedOutUntil`; the button is disabled and reads "Try again in N s"; after the wait the text becomes "You can try again now."; the same view is used by the Recovery Kit password gate (`AppModel.verifyPassword` shares one back-off with unlock). The count lives in `AppModel`, so it survives locking and closing/reopening the window. It resets on app relaunch (in-memory only for Milestone A). Tests: `passwordChecksBackOffLikeUnlockAndSurviveALock`, `lockoutStateCountsDownAndEnds`. Captures: `fixed/unlock-lockout-*.png`.

**High**
- H1 fixed: root `.tint(lining)` removed from the Pocket and vault window; `keyletNeutralControls()` (ink-2) for pickers, checkboxes, slider and caret; lining stays in `keyletPrimaryButton`; selected footer icon is ink. Segmented control still uses the system selected look, not `Fills.segmentOn` (partly).
- H2 fixed: vault sheets are sized from the window height (`sheetHeight`), window `minHeight` 520, forms scroll with Cancel/Save pinned.
- H3 fixed: shared `keyletField(focused:)` (fill, hairline, 1.5 px ink ring; 55% on search) on every text field (unlock, onboarding, editor, Recovery, kit, Pocket search).
- H4 fixed: the Pocket search field is not rendered while a sheet is open; the sheet host takes focus (editor focuses Title) so Esc and typing go to the sheet.
- H5 fixed: ⏎ on the confirm step creates the vault; focus is also set after the step appears.
- H6 fixed: `secretAttributed` (digits bold Lining Ink, symbols underlined Warn) in Generate and the detail reveal. The editor's reveal is a text field, so it gets a classed preview line under it instead (partly).

**Medium**
- M1 fixed: Increase Contrast panel fill (.88) and solid hairlines (`KeyletHairline`). Code only; not toggled live.
- M2 fixed: picker pinned at the top of the sidebar for list and empty states.
- M3 partly fixed: plus (New login) in the search field, ⏎ keycap on Copy password, "Logins" and "Actions" headings. "Use passkey" deferred (no passkeys in Milestone A).
- M4 fixed: selected row is fill 2 plus hairline, with a "⏎ Copy" chip.
- M5 fixed: row mini-buttons are 28 pt frames, no `scaleEffect`.
- M6 fixed: mismatch shows only once the confirmation is as long as the password (`MasterPasswordCheck.showsMismatch`, tested).
- M7 fixed: form steps hang from a fixed top inset (macOS); the title no longer moves.
- M8 fixed: the strength meter always fills at least one segment.
- M9 fixed: macOS `Settings` scene (⌘,) with `SettingsView` (same content as the Pocket sheet, which stays); "Lock Keylet" and "Show Pocket" in the Vault menu.
- M10 fixed: Edit, Move to Trash (Restore, Delete Forever in Trash) and Lock are toolbar items on macOS (iOS keeps the inline buttons); Unlock is full width at the 48 pt primary size.

**Low**
- L1 above. L2 fixed: fixed 12-dot mask. L3 fixed: `sheetOpen` 300 to 280 ms in `design/tokens.json`, regenerated (also touches the web and Android token files). L4 deferred: hard-coded sizes left in fixed panels. L5 fixed: `containerBackground(.window)` for onboarding and unlock. L6 fixed: "Nothing to restore" for an empty Trash; disabled primary buttons use a legible fill, ink-2 text and hairline.

**`--show-recovery-kit`.** The window did open; the kit screen did not because the flag only acts while the vault does not exist, so a reused `--vault-path` fell through to Unlock. DEBUG now unlocks an existing demo vault and opens the Settings Recovery Kit sheet instead. A fresh path still opens onboarding at the kit step.

import SwiftUI
import KeyletKit

enum PocketSheet: Hashable {
    case codes, generate, devices, settings
    case editor(EditorRequest)

    var title: String {
        switch self {
        case .codes: "Codes"
        case .generate: "Generate"
        case .devices: "Devices"
        case .settings: "Settings"
        case .editor(.new): "New login"
        case .editor(.newKind(let kind)): "New \(kind.singular.lowercased())"
        case .editor(.edit): "Edit"
        }
    }
}

extension PocketSheet {
    /// DEBUG `--pocket-sheet codes|generate|devices|settings`: open the Pocket on that screen, for window screenshots.
    static var debugInitial: PocketSheet? {
        #if DEBUG
        let args = ProcessInfo.processInfo.arguments
        guard let i = args.firstIndex(of: "--pocket-sheet"), i + 1 < args.count else { return nil }
        return switch args[i + 1] {
        case "codes": .codes
        case "generate": .generate
        case "devices": .devices
        case "settings": .settings
        default: nil
        }
        #else
        return nil
        #endif
    }
}

/// An entry in the results list: an item, or a command such as "Generate a password".
private enum PocketResult: Hashable {
    case item(ItemSummary)
    case command(PocketCommand)
}

private enum PocketCommand: String, CaseIterable {
    case generate, codes, devices, settings

    var label: String {
        switch self {
        case .generate: "Generate a password"
        case .codes: "Show all codes"
        case .devices: "Your devices"
        case .settings: "Settings"
        }
    }
    var detail: String {
        switch self {
        case .generate: "A strong one, made right here"
        case .codes: "Live one-time codes"
        case .devices: "Where your vault lives"
        case .settings: "Locking and clipboard"
        }
    }
    var symbol: String {
        switch self {
        case .generate: "dice"
        case .codes: "clock"
        case .devices: "laptopcomputer.and.iphone"
        case .settings: "slider.horizontal.3"
        }
    }
    var keywords: String {
        switch self {
        case .generate: "generate password passphrase random make strong"
        case .codes: "codes totp 2fa one-time authenticator"
        case .devices: "devices sync pair phone ipad mac"
        case .settings: "settings preferences lock clipboard"
        }
    }
    var sheet: PocketSheet {
        switch self {
        case .generate: .generate
        case .codes: .codes
        case .devices: .devices
        case .settings: .settings
        }
    }
}

/// The Pocket: one glass panel, search first, one answer first.
public struct PocketView: View {
    let model: AppModel

    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.openVaultWindow) private var openVaultWindow
    @Environment(\.pocketPresentation) private var presentation

    public init(model: AppModel) { self.model = model }

    public var body: some View {
        Group {
            switch model.phase {
            case .starting:
                ProgressView().controlSize(.small).frame(maxWidth: .infinity, maxHeight: .infinity)
            case .noVault:
                setupPrompt
            case .locked:
                UnlockView(model: model, compact: true)
            case .unlocked:
                PocketMain(model: model)
                    .id(model.sessionID)
            case .removed:
                RemovedDeviceView(model: model, compact: true)
            }
        }
        .frame(width: KeyletTokens.Layout.panelWidth)
        .frame(maxHeight: .infinity, alignment: .top)
        .clipShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.sheet, style: .continuous))
        .background { panelBackground }
        .scaleEffect(presentation.isShown ? 1 : 0.96, anchor: .top)
        .keyletNeutralControls()
        .siteIcons(model)
        .environment(\.liveCodesVisible, presentation.isVisible)
        .onPreferenceChange(PocketFitKey.self) { fit in presentation.report(fit) }
    }

    /// One regular system glass sheet; the opaque paper fallback applies under Reduce Transparency.
    @ViewBuilder private var panelBackground: some View {
        let shape = RoundedRectangle(cornerRadius: KeyletTokens.Radii.sheet, style: .continuous)
        if reduceTransparency {
            shape.fill(KeyletTokens.Colors.paper)
        } else {
            // The glass is composited by the window server, so the window's own pixels would be fully transparent and
            // clicks would fall through to the app underneath. A near-invisible fill keeps the whole panel hittable.
            Color.clear.glassEffect(.regular, in: shape)
                .background(shape.fill(Color.black.opacity(0.004)))
                // Increase Contrast: DESIGN.md glass-fill-contrast (.88).
                .overlay { if contrast == .increased { shape.fill(KeyletTokens.Colors.paper.opacity(0.88)) } }
        }
    }

    private var setupPrompt: some View {
        VStack(spacing: KeyletTokens.Spacing.md) {
            Image(systemName: "lock.rectangle.stack")
                .font(.system(size: 32))
                .foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            Text("Set up Keylet").keyletType(KeyletTokens.Typography.headline)
            Text("Make a vault to keep your passwords and codes on this device.")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .multilineTextAlignment(.center)
            Button("Get started") { openVaultWindow() }
                .keyletPrimaryButton()
        }
        .padding(KeyletTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct PocketMain: View {
    let model: AppModel

    @State private var query = ""
    @State private var results: [PocketResult] = []
    @State private var selection = 0
    @State private var sheet: PocketSheet? = PocketSheet.debugInitial
    @State private var searchTask: Task<Void, Never>?
    /// Nil until a search for the current typing session has finished, so "nothing found" never flashes mid-search.
    @State private var settled = false
    /// The home body's measured height; kept while searching so home ↔ results never flashes another height.
    @State private var homeBody: CGFloat?
    /// The read-only notice's measured height (with its padding); part of the home body while it shows.
    @State private var bannerHeight: CGFloat = 0
    @State private var fitTrigger = PocketTrigger.keyboard
    @FocusState private var searchFocused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.pocketPresentation) private var presentation
    @Environment(\.dismissPocket) private var dismissPocket
    @Environment(\.activateBrowser) private var activateBrowser
    /// The highlighted row of the site section (Return fills it).
    @State private var siteSelection = 0
    @State private var siteTicker = CodeTicker()

    private var isSearching: Bool { !query.trimmingCharacters(in: .whitespaces).isEmpty }

    private var homeFitBody: CGFloat? {
        PocketLayout.homeBody(content: homeBody, banner: model.canEdit ? nil : bannerHeight)
    }

    /// The site section's rows in display order (exact, then similar).
    private var siteRows: [SiteRow] { model.siteSections.exact + model.siteSections.similar }

    /// The site section replaces the hero while the user is on a site with logins (ADR 0006 §8).
    private var showsSite: Bool {
        sheet == nil && !isSearching && model.currentSite != nil && !siteRows.isEmpty
    }

    /// What the panel height should hug (see `PocketLayout`).
    private var fitKind: PocketFitKind {
        if sheet != nil { return .sheet }
        guard isSearching else {
            if showsSite {
                return .results(count: siteRows.count, headings: model.siteSections.similar.isEmpty ? 1 : 2)
            }
            return .home(bodyHeight: homeFitBody)
        }
        if !results.isEmpty { return .results(count: results.count, headings: groups.count) }
        return settled ? .empty : .home(bodyHeight: homeFitBody)
    }

    var body: some View {
        VStack(spacing: 0) {
            // A sheet owns the panel: its header (back and title) replaces the search field.
            if sheet == nil { searchField }
            ZStack {
                if let sheet {
                    PocketSheetHost(model: model, sheet: sheet, close: { close(viaKeyboard: false) })
                        #if os(macOS)
                        // Settings › Devices opens the Pocket's Devices sheet (the main-window panel comes later).
                        .environment(\.openDevices) { open(.devices, viaKeyboard: false) }
                        #endif
                        .transition(sheetTransition)
                } else if isSearching {
                    resultsList
                } else if showsSite, let site = model.currentSite {
                    siteList(site)
                } else {
                    homeContent
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .clipped()
            footer
        }
        .preference(key: PocketFitKey.self, value: PocketFit(kind: fitKind, trigger: fitTrigger))
        .onAppear { searchFocused = true }
        .onChange(of: presentation.showTick) {
            // Every opening starts fresh: nothing typed, no sheet (unless DEBUG `--pocket-sheet`), search focused.
            fitTrigger = .keyboard
            query = ""
            sheet = PocketSheet.debugInitial
            siteSelection = 0
            searchFocused = true
        }
        // Signed in while the Pocket was open or closed: the controller resolves the site before showing the panel.
        .task { if model.currentSite == nil { await model.refreshCurrentSite() } }
        .onChange(of: model.siteSections) { siteSelection = 0 }
        .onChange(of: model.findTick) {
            if sheet != nil { sheet = nil }
            searchFocused = true
        }
        .onChange(of: query) { runSearch() }
        .onKeyPress(.escape) { escape() }
    }

    /// The hero or the empty prompt, under the read-only notice when the vault can't be edited.
    private var homeContent: some View {
        VStack(spacing: 0) {
            if !model.canEdit {
                ReadOnlyBanner()
                    .padding(KeyletTokens.Spacing.md)
                    .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { bannerHeight = $0 }
            }
            if let hero = model.hero {
                HeroView(model: model, item: hero.item, reason: hero.reason, onHeight: { homeBody = $0 })
            } else {
                EmptyHero(model: model, add: { open(.editor(.new), viaKeyboard: false) },
                          canEdit: model.canEdit, onHeight: { homeBody = $0 })
            }
        }
    }

    private var sheetTransition: AnyTransition {
        reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 8))
    }

    // MARK: Search

    private var searchField: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            TextField("Search or type a command", text: $query)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($searchFocused)
                .accessibilityLabel("Search")
                .onKeyPress(keys: [.upArrow, .downArrow], phases: [.down, .repeat]) { press in
                    move(press.key == .downArrow ? 1 : -1)
                    return .handled
                }
                .onKeyPress(.return, phases: .down) { press in
                    enter(press.modifiers)
                    return .handled
                }
            if isSearching {
                Button { fitTrigger = .pointer; query = ""; searchFocused = true } label: {
                    Image(systemName: "xmark.circle.fill")
                }
                .buttonStyle(.plain)
                .foregroundStyle(KeyletInk2())
                .accessibilityLabel("Clear search")
                .help("Clear search")
            }
            Button { open(.editor(.new), viaKeyboard: false) } label: { Image(systemName: "plus") }
                .buttonStyle(KeyletIconButtonStyle(compact: true))
                .keyboardShortcut("n")
                .accessibilityLabel("New login")
                .help("New login (⌘N)")
                .disabled(!model.canEdit)
        }
        .padding(.trailing, KeyletTokens.Spacing.xs)
        .keyletField(focused: searchFocused, minHeight: KeyletTokens.Layout.searchHeight,
                   radius: KeyletTokens.Radii.field, ringOpacity: 0.55)
        .frame(height: KeyletTokens.Layout.searchHeight)
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .padding(.top, KeyletTokens.Spacing.md)
        .padding(.bottom, KeyletTokens.Spacing.sm)
    }

    private func runSearch() {
        searchTask?.cancel()
        selection = 0
        let q = query
        if isSearching { fitTrigger = .keyboard }  // typing never animates; the clear button sets .pointer itself
        guard isSearching else { results = []; settled = false; return }
        model.noteActivity()
        searchTask = Task {
            let found = await model.search(q, loginsOnly: true)
            guard !Task.isCancelled else { return }
            let lower = q.lowercased()
            let commands = PocketCommand.allCases.filter {
                $0.label.lowercased().contains(lower) || $0.keywords.contains(lower)
            }
            results = found.map(PocketResult.item) + commands.map(PocketResult.command)
            settled = true
            selection = 0
        }
    }

    private func move(_ delta: Int) {
        if showsSite {
            siteSelection = min(siteRows.count - 1, max(0, siteSelection + delta))
            return
        }
        guard sheet == nil, results.count > 1 else { return }
        selection = min(results.count - 1, max(0, selection + delta))
    }

    private func enter(_ modifiers: EventModifiers) {
        model.noteActivity()
        if sheet != nil { return }
        if showsSite, !isSearching, siteRows.indices.contains(siteSelection) {
            let row = siteRows[siteSelection]
            if modifiers.contains(.option), row.item.hasTotp {
                Task { await model.copy(.code, itemID: row.id) }
            } else if modifiers.contains(.shift), !row.item.username.isEmpty {
                Task { await model.copy(.username, itemID: row.id) }
            } else if modifiers.contains(.command) {
                Task { await model.copy(.password, itemID: row.id) }
            } else {
                fill(row)
            }
            return
        }
        let kind: CopyKind = modifiers.contains(.option) ? .code : modifiers.contains(.shift) ? .username : .password
        if isSearching {
            guard results.indices.contains(selection) else { return }
            switch results[selection] {
            case .item(let item): Task { await model.copy(kind, itemID: item.id) }
            case .command(let c): open(c.sheet, viaKeyboard: true)
            }
        } else if let hero = model.hero {
            Task { await model.copy(kind, itemID: hero.item.id) }
        }
    }

    private func escape() -> KeyPress.Result {
        if sheet != nil { close(viaKeyboard: true); return .handled }
        if isSearching { fitTrigger = .keyboard; query = ""; return .handled }
        dismissPocket()
        return .handled
    }

    // MARK: Site section (ADR 0006 §8)

    /// Asks the browser to fill the login, closes the Pocket and brings the browser forward.
    private func fill(_ row: SiteRow) {
        guard let site = model.currentSite else { return }
        Task {
            let sent = await model.fillInBrowser(itemID: row.id)
            dismissPocket()
            if sent { activateBrowser(site.browserName) }
        }
    }

    private func siteList(_ site: BrowserSite) -> some View {
        let exact = model.siteSections.exact
        let similar = model.siteSections.similar
        return VStack(spacing: 0) {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 2) {
                        SiteHeader(site: site)
                        ForEach(Array(exact.enumerated()), id: \.element.id) { index, row in
                            siteRow(row, index: index, site: site)
                        }
                        if !similar.isEmpty {
                            Text("Similar")
                                .keyletType(KeyletTokens.Typography.label)
                                .foregroundStyle(KeyletInk2())
                                .padding(.horizontal, KeyletTokens.Spacing.md)
                                .frame(maxWidth: .infinity, minHeight: PocketLayout.headingHeight, alignment: .bottomLeading)
                                .accessibilityAddTraits(.isHeader)
                            ForEach(Array(similar.enumerated()), id: \.element.id) { offset, row in
                                siteRow(row, index: exact.count + offset, site: site)
                            }
                        }
                    }
                    .padding(.horizontal, KeyletTokens.Spacing.sm)
                    .padding(.vertical, PocketLayout.listVerticalPadding / 2)
                }
                .onChange(of: siteSelection) { proxy.scrollTo(siteRows[min(siteSelection, siteRows.count - 1)].id) }
            }
            siteKeysBar(browser: site.browserName)
        }
        .liveCodes(siteTicker, ids: siteRows.filter(\.item.hasTotp).map(\.id), model: model)
    }

    private func siteRow(_ row: SiteRow, index: Int, site: BrowserSite) -> some View {
        SiteItemRow(
            row: row, browser: site.browserName, selected: index == siteSelection,
            code: siteTicker.codes[row.id], copied: model.isCopied(.code, itemID: row.id),
            animated: model.lastCopy?.animated ?? true, fill: { fill(row) },
            copy: { kind in Task { await model.copy(kind, itemID: row.id) } })
            .id(row.id)
    }

    private func siteKeysBar(browser: String) -> some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            keyHint("⏎", "fill in \(browser)")
            keyHint("⌘⏎", "password")
            keyHint("⌥⏎", "code")
            keyHint("↑↓", "move")
        }
        .keyletType(KeyletTokens.Typography.body)
        .foregroundStyle(KeyletInk2())
        .frame(height: PocketLayout.keysBarHeight)
        .accessibilityHidden(true)
    }

    // MARK: Results

    private var resultsList: some View {
        VStack(spacing: 0) {
            if results.isEmpty {
                if settled { emptyState }
            } else {
                resultsScroll
                keysBar
            }
        }
    }

    /// Results in two runs, items then commands, each under its heading.
    private var groups: [(title: String, range: Range<Int>)] {
        let items = results.prefix { if case .item = $0 { true } else { false } }.count
        var out: [(String, Range<Int>)] = []
        if items > 0 { out.append(("Logins", 0..<items)) }
        if items < results.count { out.append(("Actions", items..<results.count)) }
        return out
    }

    private var emptyState: some View {
        VStack(spacing: KeyletTokens.Spacing.sm) {
            Text("Nothing like that yet.").keyletType(KeyletTokens.Typography.title)
            Text("No match for “\(query)”. Want to make one?")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .lineLimit(2)
                .multilineTextAlignment(.center)
            Button("New login", systemImage: "plus") { open(.editor(.new), viaKeyboard: false) }
                .keyletPrimaryButton()
                .disabled(!model.canEdit)
        }
        .padding(KeyletTokens.Spacing.xl)
        .frame(maxWidth: .infinity)
        .frame(height: PocketLayout.emptyBodyHeight)
        .frame(maxHeight: .infinity)
    }

    private var resultsScroll: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 2) {
                    ForEach(groups, id: \.title) { group in
                        Text(group.title)
                            .keyletType(KeyletTokens.Typography.label)
                            .foregroundStyle(KeyletInk2())
                            .padding(.horizontal, KeyletTokens.Spacing.md)
                            .frame(maxWidth: .infinity, minHeight: PocketLayout.headingHeight, alignment: .bottomLeading)
                            .accessibilityAddTraits(.isHeader)
                        ForEach(group.range, id: \.self) { index in
                            resultRow(results[index], selected: index == selection)
                                .id(index)
                        }
                    }
                }
                .padding(.horizontal, KeyletTokens.Spacing.sm)
                .padding(.vertical, PocketLayout.listVerticalPadding / 2)
            }
            .onChange(of: selection) { proxy.scrollTo(selection) }
        }
    }

    @ViewBuilder private func resultRow(_ result: PocketResult, selected: Bool) -> some View {
        switch result {
        case .item(let item):
            ResultRow(item: item, selected: selected,
                      copy: { kind in Task { await model.copy(kind, itemID: item.id) } })
        case .command(let c):
            Button { open(c.sheet, viaKeyboard: false) } label: {
                HStack(spacing: KeyletTokens.Spacing.md) {
                    Image(systemName: c.symbol)
                        .frame(width: 30, height: 30)
                        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.chip))
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 0) {
                        Text(c.label).keyletType(KeyletTokens.Typography.title)
                        Text(c.detail).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    }
                    Spacer()
                }
                .padding(.horizontal, KeyletTokens.Spacing.md)
                .frame(height: KeyletTokens.Layout.rowHeight)
                .selectedRowChrome(selected)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
    }

    private var keysBar: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            keyHint("⏎", "password")
            keyHint("⇧⏎", "username")
            keyHint("⌥⏎", "code")
            keyHint("↑↓", "move")
        }
        .keyletType(KeyletTokens.Typography.body)
        .foregroundStyle(KeyletInk2())
        .frame(height: PocketLayout.keysBarHeight)
        .accessibilityHidden(true)
    }

    private func keyHint(_ key: String, _ label: String) -> some View {
        HStack(spacing: 4) {
            Text(key)
                .padding(.horizontal, 5)
                .background(KeyletFill(strong: true), in: RoundedRectangle(cornerRadius: 5))
            Text(label)
        }
        .font(.system(size: 11))
    }

    // MARK: Footer

    private var footer: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            Image(systemName: DeviceInfo.symbol)
                .font(.system(size: 13))
                .foregroundStyle(KeyletInk2())
                .frame(width: KeyletTokens.Layout.deviceAvatar, height: KeyletTokens.Layout.deviceAvatar)
                .background(Circle().fill(KeyletTokens.Fills.avatarRing))
                .overlay(Circle().stroke(KeyletHairline(), lineWidth: 1))
                .accessibilityHidden(true)
            SyncStatusLine(model: model, offText: "This \(DeviceInfo.kind.replacingOccurrences(of: "This ", with: "")) only")
            Spacer(minLength: KeyletTokens.Spacing.sm)
            footerButton(.codes, symbol: "clock", label: "Codes")
            footerButton(.generate, symbol: "dice", label: "Generate")
            footerButton(.devices, symbol: "laptopcomputer.and.iphone", label: "Devices")
            footerButton(.settings, symbol: "slider.horizontal.3", label: "Settings")
        }
        .padding(.horizontal, KeyletTokens.Spacing.lg)
        .frame(height: KeyletTokens.Layout.footerHeight)
        .overlay(alignment: .top) { Rectangle().fill(KeyletHairline()).frame(height: 0.5) }
    }

    private func footerButton(_ target: PocketSheet, symbol: String, label: String) -> some View {
        Button { toggle(target) } label: { Image(systemName: symbol) }
            .buttonStyle(KeyletIconButtonStyle(selected: sheet == target))
            .accessibilityLabel(label)
            .help(label)
    }

    // MARK: Sheet navigation (keyboard-triggered changes never animate)

    private func toggle(_ target: PocketSheet) {
        if sheet == target { close(viaKeyboard: false) } else { open(target, viaKeyboard: false) }
    }

    private func open(_ target: PocketSheet, viaKeyboard: Bool) {
        model.noteActivity()
        change(viaKeyboard: viaKeyboard, duration: KeyletTokens.Motion.sheetOpenDuration) {
            query = ""
            sheet = target
        }
    }

    private func close(viaKeyboard: Bool) {
        change(viaKeyboard: viaKeyboard, duration: KeyletTokens.Motion.sheetCloseDuration) {
            sheet = nil
            searchFocused = true
        }
    }

    private func change(viaKeyboard: Bool, duration: Double, _ body: () -> Void) {
        fitTrigger = viaKeyboard ? .keyboard : .pointer
        if viaKeyboard || reduceMotion {
            var t = Transaction(animation: nil)
            t.disablesAnimations = true
            withTransaction(t, body)
        } else {
            withAnimation(.keylet(duration), body)
        }
    }
}

// MARK: - Hero

struct HeroView: View {
    let model: AppModel
    let item: ItemSummary
    let reason: HeroSelection.Reason
    /// Natural height of the hero (so the Mac panel can hug it).
    var onHeight: ((CGFloat) -> Void)?
    @State private var ticker = CodeTicker()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var copied: CopyKind? {
        model.lastCopy?.itemID == item.id ? model.lastCopy?.kind : nil
    }

    var body: some View {
        VStack(spacing: KeyletTokens.Spacing.md) {
            Monogram(item: item, size: KeyletTokens.Layout.monogramHero)
                .accessibilityHidden(true)
            VStack(spacing: 2) {
                Text(item.title)
                    .keyletType(KeyletTokens.Typography.headline)
                    .lineLimit(2)
                if !item.username.isEmpty {
                    Text(item.username)
                        .keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletInk2())
                        .lineLimit(2)
                        .minimumScaleFactor(0.6)
                        .textSelection(.disabled)
                }
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel(reason.accessibilityPrefix + item.title)
            .accessibilityAddTraits(.isHeader)
            .accessibilityValue(item.username)
            if item.hasTotp {
                Label("2-step", systemImage: "shield")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
                    .padding(.horizontal, KeyletTokens.Spacing.md)
                    .frame(minHeight: 24)
                    .background(KeyletFill(), in: Capsule())
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("2-step")
                    #if os(macOS)
                    .accessibilityAddTraits(.isStaticText)  // the Mac exposes it with no role otherwise
                    #endif
            }

            Button {
                Task { await model.copy(.password, itemID: item.id) }
            } label: {
                Label {
                    Text(copied == .password ? "Copied" : "Copy password")
                        .contentTransition(.opacity)
                } icon: {
                    CopyIcon(copied: copied == .password, animated: model.lastCopy?.animated ?? true)
                }
                    .animation(CopyFeedback.animation(reduceMotion: reduceMotion, animated: model.lastCopy?.animated ?? true),
                               value: copied == .password)
                    .frame(maxWidth: .infinity, minHeight: KeyletTokens.Layout.buttonXlHeight - 16)
                    .foregroundStyle(KeyletTokens.Colors.liningOn)
                    #if os(macOS)
                    .overlay(alignment: .trailing) { keycap("⏎").padding(.trailing, KeyletTokens.Spacing.sm) }
                    #endif
            }
            .keyletPrimaryButton()
            .help("Copy password (Return)")
            .padding(.top, KeyletTokens.Spacing.sm)

            if item.hasTotp {
                Button {
                    Task { await model.copy(.code, itemID: item.id) }
                } label: {
                    HStack {
                        // The code is the control: it reads "Copied" for 1.5 s, no copy icon (#22).
                        LiveCodeLabel(code: ticker.codes[item.id], copied: copied == .code,
                                      animated: model.lastCopy?.animated ?? true)
                        Spacer()
                    }
                    .padding(.horizontal, KeyletTokens.Spacing.lg)
                    .frame(minHeight: 56)
                    .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Copy code")
                .accessibilityValue(copied == .code ? "Copied" : ticker.codes[item.id].map(spokenCode) ?? "Loading")
                .help("Copy code (Option-Return)")
            }
        }
        .padding(.horizontal, KeyletTokens.Spacing.xl)
        .padding(.top, KeyletTokens.Spacing.md)
        .padding(.bottom, KeyletTokens.Spacing.lg)
        .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { onHeight?($0) }
        .frame(maxHeight: .infinity, alignment: .top)
        .background(alignment: .top) {
            RadialGradient(
                colors: [MonogramHash.color(for: item).opacity(0.16), .clear],
                center: .top, startRadius: 0, endRadius: 260)
            .allowsHitTesting(false)
        }
        .liveCodes(ticker, ids: item.hasTotp ? [item.id] : [], model: model)
    }
}

private struct EmptyHero: View {
    let model: AppModel
    let add: () -> Void
    var canEdit = true
    var onHeight: ((CGFloat) -> Void)?

    var body: some View {
        VStack(spacing: KeyletTokens.Spacing.md) {
            Image(systemName: "plus.rectangle.on.rectangle")
                .font(.system(size: 40))
                .foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            Text("Add your first login").keyletType(KeyletTokens.Typography.headline)
            Text("Save a password and it will be waiting here, one press away.")
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .multilineTextAlignment(.center)
            Button("Add a login", systemImage: "plus", action: add)
                .keyletPrimaryButton()
                .disabled(!canEdit)
        }
        .padding(KeyletTokens.Spacing.xl)
        .frame(maxWidth: .infinity)
        .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { onHeight?($0) }
        .frame(maxHeight: .infinity)
    }
}

// MARK: - Result row

private struct ResultRow: View {
    let item: ItemSummary
    let selected: Bool
    let copy: (CopyKind) -> Void
    @State private var hovering = false

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            Monogram(item: item, size: 30)
            VStack(alignment: .leading, spacing: 0) {
                Text(item.title).keyletType(KeyletTokens.Typography.title).lineLimit(1)
                if !item.username.isEmpty {
                    Text(item.username).keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletInk2()).lineLimit(1).truncationMode(.middle)
                }
            }
            Spacer(minLength: 4)
            if item.hasTotp {
                Image(systemName: "shield")
                    .foregroundStyle(KeyletInk2())
                    .accessibilityLabel("Has a code")
            }
            if selected || hovering {
                if selected { keycap("⏎ Copy").foregroundStyle(KeyletInk2()).accessibilityHidden(true) }
                if !item.username.isEmpty {
                    miniButton("person", "Copy username") { copy(.username) }
                }
                if item.hasTotp {
                    miniButton("shield.lefthalf.filled", "Copy code") { copy(.code) }
                }
            }
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .frame(height: KeyletTokens.Layout.rowHeight)
        .selectedRowChrome(selected, hovering: hovering)
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .onTapGesture { copy(.password) }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityHint("Copies the password")
        .accessibilityAction(named: "Copy username") { copy(.username) }
        .accessibilityAction(named: "Copy code") { if item.hasTotp { copy(.code) } }
    }

    private func miniButton(_ symbol: String, _ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Image(systemName: symbol) }
            .buttonStyle(KeyletIconButtonStyle(compact: true))
            .accessibilityLabel(label)
            .help(label)
    }
}

private extension HeroSelection.Reason {
    /// The hero no longer shows an eyebrow label; VoiceOver still hears why this login leads.
    var accessibilityPrefix: String {
        switch self {
        case .recent: "Recently used: "
        case .favourite: "Favourite: "
        case .first: "Your first login: "
        }
    }
}

// MARK: - Shared bits

/// A small keycap chip ("⏎") for the primary action and the selected row.
func keycap(_ key: String) -> some View {
    Text(key)
        .font(.system(size: 11, weight: .semibold))
        .padding(.horizontal, 6)
        .frame(minHeight: 18)
        .background(KeyletFill(strong: true), in: RoundedRectangle(cornerRadius: 5))
        .accessibilityHidden(true)
}

extension View {
    /// Row-selected: fill 2 plus a hairline (DESIGN.md Rows); hover alone is the quieter fill 1.
    func selectedRowChrome(_ selected: Bool, hovering: Bool = false) -> some View {
        let shape = RoundedRectangle(cornerRadius: KeyletTokens.Radii.row)
        return background(
            selected ? AnyShapeStyle(KeyletFill(strong: true)) : hovering ? AnyShapeStyle(KeyletFill()) : AnyShapeStyle(Color.clear),
            in: shape)
            .overlay { if selected { shape.strokeBorder(KeyletHairline(), lineWidth: 1) } }
    }
}

import SwiftUI
import TuckKit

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
        case .editor(.edit): "Edit login"
        }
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
    @Environment(\.openVaultWindow) private var openVaultWindow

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
            }
        }
        .frame(width: TuckTokens.Layout.panelWidth, height: TuckTokens.Layout.panelHeight)
        .background { panelBackground }
        .tint(TuckTokens.Colors.lining)
    }

    /// One regular system glass sheet; the opaque paper fallback applies under Reduce Transparency.
    @ViewBuilder private var panelBackground: some View {
        let shape = RoundedRectangle(cornerRadius: TuckTokens.Radii.sheet, style: .continuous)
        if reduceTransparency {
            shape.fill(TuckTokens.Colors.paper)
        } else {
            Color.clear.glassEffect(.regular, in: shape)
        }
    }

    private var setupPrompt: some View {
        VStack(spacing: TuckTokens.Spacing.md) {
            Image(systemName: "lock.rectangle.stack")
                .font(.system(size: 32))
                .foregroundStyle(TuckInk2())
                .accessibilityHidden(true)
            Text("Set up Tuck").tuckType(TuckTokens.Typography.headline)
            Text("Make a vault to keep your passwords and codes on this device.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .multilineTextAlignment(.center)
            Button("Get started") { openVaultWindow() }
                .tuckPrimaryButton()
        }
        .padding(TuckTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

private struct PocketMain: View {
    let model: AppModel

    @State private var query = ""
    @State private var results: [PocketResult] = []
    @State private var selection = 0
    @State private var sheet: PocketSheet?
    @State private var searchTask: Task<Void, Never>?
    @FocusState private var searchFocused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var isSearching: Bool { !query.trimmingCharacters(in: .whitespaces).isEmpty }

    var body: some View {
        VStack(spacing: 0) {
            searchField
            ZStack {
                if let sheet {
                    PocketSheetHost(model: model, sheet: sheet, close: { close(viaKeyboard: false) })
                        .transition(sheetTransition)
                } else if isSearching {
                    resultsList
                } else if let hero = model.hero {
                    HeroView(model: model, item: hero.item, reason: hero.reason)
                } else {
                    EmptyHero(model: model, add: { open(.editor(.new), viaKeyboard: false) })
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .clipped()
            footer
        }
        .onAppear { searchFocused = true }
        .onChange(of: model.findTick) {
            if sheet != nil { sheet = nil }
            searchFocused = true
        }
        .onChange(of: query) { runSearch() }
        .onKeyPress(.escape) { escape() }
    }

    private var sheetTransition: AnyTransition {
        reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 8))
    }

    // MARK: Search

    private var searchField: some View {
        HStack(spacing: TuckTokens.Spacing.sm) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(TuckInk2())
                .accessibilityHidden(true)
            TextField("Search or type a command", text: $query)
                .textFieldStyle(.plain)
                .tuckType(TuckTokens.Typography.input)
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
                Button { query = ""; searchFocused = true } label: {
                    Image(systemName: "xmark.circle.fill")
                }
                .buttonStyle(.plain)
                .foregroundStyle(TuckInk2())
                .accessibilityLabel("Clear search")
                .help("Clear search")
            }
        }
        .padding(.horizontal, TuckTokens.Spacing.lg)
        .frame(height: TuckTokens.Layout.searchHeight)
        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.field, style: .continuous))
        .padding(.horizontal, TuckTokens.Spacing.md)
        .padding(.top, TuckTokens.Spacing.md)
        .padding(.bottom, TuckTokens.Spacing.sm)
    }

    private func runSearch() {
        searchTask?.cancel()
        selection = 0
        let q = query
        guard isSearching else { results = []; return }
        model.noteActivity()
        searchTask = Task {
            let found = await model.search(q)
            guard !Task.isCancelled else { return }
            let lower = q.lowercased()
            let commands = PocketCommand.allCases.filter {
                $0.label.lowercased().contains(lower) || $0.keywords.contains(lower)
            }
            results = found.map(PocketResult.item) + commands.map(PocketResult.command)
            selection = 0
        }
    }

    private func move(_ delta: Int) {
        guard sheet == nil, results.count > 1 else { return }
        selection = min(results.count - 1, max(0, selection + delta))
    }

    private func enter(_ modifiers: EventModifiers) {
        model.noteActivity()
        if sheet != nil { return }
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
        if isSearching { query = ""; return .handled }
        return .ignored
    }

    // MARK: Results

    private var resultsList: some View {
        VStack(spacing: 0) {
            if results.isEmpty {
                VStack(spacing: TuckTokens.Spacing.sm) {
                    Text("Nothing like that yet.").tuckType(TuckTokens.Typography.title)
                    Text("No match for “\(query)”. Want to make one?")
                        .tuckType(TuckTokens.Typography.body)
                        .foregroundStyle(TuckInk2())
                    Button("New login", systemImage: "plus") { open(.editor(.new), viaKeyboard: false) }
                        .tuckPrimaryButton()
                }
                .padding(TuckTokens.Spacing.xl)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            ForEach(Array(results.enumerated()), id: \.offset) { index, result in
                                resultRow(result, selected: index == selection)
                                    .id(index)
                            }
                        }
                        .padding(.horizontal, TuckTokens.Spacing.sm)
                    }
                    .onChange(of: selection) { proxy.scrollTo(selection) }
                }
                keysBar
            }
        }
    }

    @ViewBuilder private func resultRow(_ result: PocketResult, selected: Bool) -> some View {
        switch result {
        case .item(let item):
            ResultRow(item: item, selected: selected,
                      copy: { kind in Task { await model.copy(kind, itemID: item.id) } })
        case .command(let c):
            Button { open(c.sheet, viaKeyboard: false) } label: {
                HStack(spacing: TuckTokens.Spacing.md) {
                    Image(systemName: c.symbol)
                        .frame(width: 30, height: 30)
                        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.chip))
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 0) {
                        Text(c.label).tuckType(TuckTokens.Typography.title)
                        Text(c.detail).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                    }
                    Spacer()
                }
                .padding(.horizontal, TuckTokens.Spacing.md)
                .frame(height: TuckTokens.Layout.rowHeight)
                .background(selected ? AnyShapeStyle(TuckFill()) : AnyShapeStyle(Color.clear),
                            in: RoundedRectangle(cornerRadius: TuckTokens.Radii.row))
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
    }

    private var keysBar: some View {
        HStack(spacing: TuckTokens.Spacing.md) {
            keyHint("⏎", "password")
            keyHint("⇧⏎", "username")
            keyHint("⌥⏎", "code")
            keyHint("↑↓", "move")
        }
        .tuckType(TuckTokens.Typography.body)
        .foregroundStyle(TuckInk2())
        .padding(.vertical, TuckTokens.Spacing.sm)
        .accessibilityHidden(true)
    }

    private func keyHint(_ key: String, _ label: String) -> some View {
        HStack(spacing: 4) {
            Text(key)
                .padding(.horizontal, 5)
                .background(TuckFill(strong: true), in: RoundedRectangle(cornerRadius: 5))
            Text(label)
        }
        .font(.system(size: 11))
    }

    // MARK: Footer

    private var footer: some View {
        HStack(spacing: TuckTokens.Spacing.sm) {
            Image(systemName: DeviceInfo.symbol)
                .font(.system(size: 13))
                .foregroundStyle(TuckInk2())
                .frame(width: TuckTokens.Layout.deviceAvatar, height: TuckTokens.Layout.deviceAvatar)
                .background(Circle().fill(TuckTokens.Fills.avatarRing))
                .overlay(Circle().stroke(TuckTokens.Fills.hairline, lineWidth: 1))
                .accessibilityHidden(true)
            Text("This \(DeviceInfo.kind.replacingOccurrences(of: "This ", with: "")) only")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .lineLimit(1)
            Spacer(minLength: TuckTokens.Spacing.sm)
            footerButton(.codes, symbol: "clock", label: "Codes")
            footerButton(.generate, symbol: "dice", label: "Generate")
            footerButton(.devices, symbol: "laptopcomputer.and.iphone", label: "Devices")
            footerButton(.settings, symbol: "slider.horizontal.3", label: "Settings")
        }
        .padding(.horizontal, TuckTokens.Spacing.lg)
        .frame(height: TuckTokens.Layout.footerHeight)
        .overlay(alignment: .top) { Rectangle().fill(TuckTokens.Fills.hairline).frame(height: 0.5) }
    }

    private func footerButton(_ target: PocketSheet, symbol: String, label: String) -> some View {
        Button { toggle(target) } label: { Image(systemName: symbol) }
            .buttonStyle(TuckIconButtonStyle(selected: sheet == target))
            .accessibilityLabel(label)
            .help(label)
    }

    // MARK: Sheet navigation (keyboard-triggered changes never animate)

    private func toggle(_ target: PocketSheet) {
        if sheet == target { close(viaKeyboard: false) } else { open(target, viaKeyboard: false) }
    }

    private func open(_ target: PocketSheet, viaKeyboard: Bool) {
        model.noteActivity()
        change(viaKeyboard: viaKeyboard, duration: TuckTokens.Motion.sheetOpenDuration) {
            query = ""
            sheet = target
        }
    }

    private func close(viaKeyboard: Bool) {
        change(viaKeyboard: viaKeyboard, duration: TuckTokens.Motion.sheetCloseDuration) {
            sheet = nil
            searchFocused = true
        }
    }

    private func change(viaKeyboard: Bool, duration: Double, _ body: () -> Void) {
        if viaKeyboard || reduceMotion {
            var t = Transaction(animation: nil)
            t.disablesAnimations = true
            withTransaction(t, body)
        } else {
            withAnimation(.tuck(duration), body)
        }
    }
}

// MARK: - Hero

struct HeroView: View {
    let model: AppModel
    let item: ItemSummary
    let reason: HeroSelection.Reason
    @State private var ticker = CodeTicker()

    private var copied: CopyKind? {
        model.lastCopy?.itemID == item.id ? model.lastCopy?.kind : nil
    }

    var body: some View {
        VStack(spacing: TuckTokens.Spacing.md) {
            Text(reason == .recent ? "Recent" : reason == .favourite ? "Favourite" : "Your first login")
                .tuckType(TuckTokens.Typography.label)
                .foregroundStyle(TuckInk2())
            Monogram(item: item, size: TuckTokens.Layout.monogramHero)
            VStack(spacing: 2) {
                Text(item.title)
                    .tuckType(TuckTokens.Typography.headline)
                    .lineLimit(1)
                if !item.username.isEmpty {
                    Text(item.username)
                        .tuckType(TuckTokens.Typography.body)
                        .foregroundStyle(TuckInk2())
                        .lineLimit(1)
                        .textSelection(.disabled)
                }
            }
            if item.hasTotp {
                Label("2-step", systemImage: "shield")
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckInk2())
                    .padding(.horizontal, TuckTokens.Spacing.md)
                    .frame(height: 24)
                    .background(TuckFill(), in: Capsule())
            }

            Button {
                Task { await model.copy(.password, itemID: item.id) }
            } label: {
                Label(copied == .password ? "Copied" : "Copy password",
                      systemImage: copied == .password ? "checkmark" : "doc.on.doc")
                    .frame(maxWidth: .infinity, minHeight: TuckTokens.Layout.buttonXlHeight - 16)
            }
            .tuckPrimaryButton()
            .help("Copy password (Return)")
            .padding(.top, TuckTokens.Spacing.sm)

            if item.hasTotp {
                Button {
                    Task { await model.copy(.code, itemID: item.id) }
                } label: {
                    HStack {
                        LiveCodeLabel(code: ticker.codes[item.id])
                        Spacer()
                        Image(systemName: copied == .code ? "checkmark" : "doc.on.doc")
                            .foregroundStyle(TuckInk2())
                    }
                    .padding(.horizontal, TuckTokens.Spacing.lg)
                    .frame(minHeight: 56)
                    .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.card))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Copy one-time code")
                .help("Copy one-time code (Option-Return)")
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, TuckTokens.Spacing.xl)
        .padding(.top, TuckTokens.Spacing.md)
        .background(alignment: .top) {
            RadialGradient(
                colors: [MonogramHash.color(for: item).opacity(0.16), .clear],
                center: .top, startRadius: 0, endRadius: 260)
            .allowsHitTesting(false)
        }
        .task(id: item.id) {
            ticker = CodeTicker()
            if item.hasTotp { await ticker.run(ids: [item.id], model: model) }
        }
    }
}

private struct EmptyHero: View {
    let model: AppModel
    let add: () -> Void

    var body: some View {
        VStack(spacing: TuckTokens.Spacing.md) {
            Image(systemName: "plus.rectangle.on.rectangle")
                .font(.system(size: 40))
                .foregroundStyle(TuckInk2())
                .accessibilityHidden(true)
            Text("Add your first login").tuckType(TuckTokens.Typography.headline)
            Text("Save a password and it will be waiting here, one press away.")
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckInk2())
                .multilineTextAlignment(.center)
            Button("Add a login", systemImage: "plus", action: add)
                .tuckPrimaryButton()
        }
        .padding(TuckTokens.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

// MARK: - Result row

private struct ResultRow: View {
    let item: ItemSummary
    let selected: Bool
    let copy: (CopyKind) -> Void
    @State private var hovering = false

    var body: some View {
        HStack(spacing: TuckTokens.Spacing.md) {
            Monogram(item: item, size: 30)
            VStack(alignment: .leading, spacing: 0) {
                Text(item.title).tuckType(TuckTokens.Typography.title).lineLimit(1)
                if !item.username.isEmpty {
                    Text(item.username).tuckType(TuckTokens.Typography.body)
                        .foregroundStyle(TuckInk2()).lineLimit(1)
                }
            }
            Spacer(minLength: 4)
            if item.hasTotp {
                Image(systemName: "shield")
                    .foregroundStyle(TuckInk2())
                    .accessibilityLabel("Has a code")
            }
            if selected || hovering {
                if !item.username.isEmpty {
                    miniButton("person", "Copy username") { copy(.username) }
                }
                if item.hasTotp {
                    miniButton("shield.lefthalf.filled", "Copy code") { copy(.code) }
                }
            }
        }
        .padding(.horizontal, TuckTokens.Spacing.md)
        .frame(height: TuckTokens.Layout.rowHeight)
        .background(selected || hovering ? AnyShapeStyle(TuckFill()) : AnyShapeStyle(Color.clear),
                    in: RoundedRectangle(cornerRadius: TuckTokens.Radii.row))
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
            .buttonStyle(TuckIconButtonStyle())
            .scaleEffect(0.85)
            .accessibilityLabel(label)
            .help(label)
    }
}

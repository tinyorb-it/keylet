import SwiftUI
import TuckKit

/// Header (back + title) and body of a Pocket sheet. The sheet replaces the panel body in place.
struct PocketSheetHost: View {
    let model: AppModel
    let sheet: PocketSheet
    let close: () -> Void
    /// Keyboard focus lands on the sheet itself (the editor focuses its first field), so typing never reaches the
    /// search field behind it and Esc still reaches the panel.
    @FocusState private var hostFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Button(action: close) { Image(systemName: "chevron.left") }
                    .buttonStyle(TuckIconButtonStyle())
                    .accessibilityLabel("Back")
                    .help("Back (Esc)")
                Text(sheet.title).tuckType(TuckTokens.Typography.headline)
                Spacer()
            }
            .padding(.horizontal, TuckTokens.Spacing.md)
            .padding(.vertical, TuckTokens.Spacing.sm)

            switch sheet {
            case .codes: CodesSheet(model: model)
            case .generate: GenerateSheet(model: model)
            case .devices: DevicesView(model: model, compact: true)
            case .settings: SettingsSheet(model: model)
            case .editor(let request):
                ItemEditorView(model: model, request: request, onDone: close)
            }
        }
        .focusable()
        .focusEffectDisabled()
        .focused($hostFocused)
        .onAppear { if case .editor = sheet {} else { hostFocused = true } }
    }
}

// MARK: - Codes

struct CodesSheet: View {
    let model: AppModel
    @State private var ticker = CodeTicker()

    private var withCodes: [ItemSummary] { model.items.filter(\.hasTotp) }

    var body: some View {
        Group {
            if withCodes.isEmpty {
                VStack(spacing: TuckTokens.Spacing.sm) {
                    Text("No codes yet").tuckType(TuckTokens.Typography.title)
                    Text("Add a one-time code to a login and it will show up here.")
                        .tuckType(TuckTokens.Typography.body)
                        .foregroundStyle(TuckInk2())
                        .multilineTextAlignment(.center)
                }
                .padding(TuckTokens.Spacing.xl)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(withCodes, id: \.id) { item in codeRow(item) }
                    }
                    .padding(.horizontal, TuckTokens.Spacing.sm)
                }
            }
        }
        .liveCodes(ticker, ids: withCodes.map(\.id), model: model)
    }

    private func codeRow(_ item: ItemSummary) -> some View {
        Button {
            Task { await model.copy(.code, itemID: item.id) }
        } label: {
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
                Text(ticker.codes[item.id].map { groupedCode($0.code) } ?? "--- ---")
                    .font(.system(size: 16, weight: .semibold, design: .rounded).monospacedDigit())
                    .contentTransition(.identity)
                if let code = ticker.codes[item.id] {
                    CodeRing(remaining: Int(code.secondsRemaining), period: Int(code.period), size: 18)
                }
            }
            .padding(.horizontal, TuckTokens.Spacing.md)
            .frame(height: TuckTokens.Layout.rowHeight + 4)
            .background(model.lastCopy?.itemID == item.id && model.lastCopy?.kind == .code
                        ? AnyShapeStyle(TuckFill(strong: true)) : AnyShapeStyle(TuckFill()),
                        in: RoundedRectangle(cornerRadius: TuckTokens.Radii.row))
            .contentShape(Rectangle())
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(item.username.isEmpty ? item.title : "\(item.title), \(item.username)")
            .accessibilityValue(ticker.codes[item.id].map(spokenCode) ?? "Loading")
        }
        .buttonStyle(.plain)
        .accessibilityHint("Copies the code")
        .padding(.vertical, 1)
    }
}

// MARK: - Generate

@Observable
final class GeneratorModel {
    enum Mode: String, CaseIterable { case password = "Password", passphrase = "Passphrase" }

    var mode = Mode.password { didSet { regenerate() } }
    var length = 20.0 { didSet { regenerate() } }
    var lowercase = true { didSet { regenerate() } }
    var uppercase = true { didSet { regenerate() } }
    var digits = true { didSet { regenerate() } }
    var symbols = true { didSet { regenerate() } }
    var avoidAmbiguous = false { didSet { regenerate() } }
    var words = 5.0 { didSet { regenerate() } }
    var capitalize = false { didSet { regenerate() } }
    var includeNumber = false { didSet { regenerate() } }

    private(set) var output: Generated?
    private(set) var error: String?

    init() { regenerate() }

    var rating: EntropyRating? { output.map { Generator.rating(forEntropyBits: $0.entropyBits) } }

    func regenerate() {
        do {
            switch mode {
            case .password:
                // At least one class must stay on; fall back to lowercase.
                if !(lowercase || uppercase || digits || symbols) { lowercase = true; return }
                output = try Generator.password(PasswordOptions(
                    length: UInt32(length), lowercase: lowercase, uppercase: uppercase,
                    digits: digits, symbols: symbols, avoidAmbiguous: avoidAmbiguous))
            case .passphrase:
                output = try Generator.passphrase(PassphraseOptions(
                    words: UInt32(words), separator: "-", capitalize: capitalize, includeNumber: includeNumber))
            }
            error = nil
        } catch {
            output = nil
            self.error = (error as? LocalizedError)?.errorDescription ?? "Couldn't generate that."
        }
    }
}

struct GenerateSheet: View {
    let model: AppModel
    @State private var gen = GeneratorModel()

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
                Picker("Type", selection: $gen.mode) {
                    ForEach(GeneratorModel.Mode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Type")

                HStack {
                    Text(gen.output.map { secretAttributed($0.text) } ?? AttributedString(" "))
                        .tuckType(TuckTokens.Typography.secret)
                        .lineLimit(3)
                        .minimumScaleFactor(0.8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                        .accessibilityLabel("Generated password")
                        .accessibilityValue(Text(verbatim: gen.output?.text ?? "").speechSpellsOutCharacters(gen.mode == .password))
                    Button { gen.regenerate() } label: { Image(systemName: "arrow.clockwise") }
                        .buttonStyle(TuckIconButtonStyle())
                        .accessibilityLabel("Generate another")
                        .help("Generate another")
                }
                .padding(TuckTokens.Spacing.md)
                .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.card))

                if let rating = gen.rating {
                    StrengthMeter(level: Int(rating.level), label: rating.label)
                }
                if let error = gen.error {
                    Text(error).foregroundStyle(TuckTokens.Colors.danger).tuckType(TuckTokens.Typography.body)
                }

                if gen.mode == .password {
                    sliderRow("Length", value: $gen.length, range: 8...64, shown: Int(gen.length))
                    toggleGrid
                } else {
                    sliderRow("Words", value: $gen.words, range: 3...10, shown: Int(gen.words))
                    Toggle("Capitalise words", isOn: $gen.capitalize)
                    Toggle("Add a number", isOn: $gen.includeNumber)
                }

                Button {
                    if let text = gen.output?.text { model.copyText(text) }
                } label: {
                    Label("Copy", systemImage: "doc.on.doc")
                        .frame(maxWidth: .infinity, minHeight: TuckTokens.Layout.buttonXlHeight - 16)
                }
                .tuckPrimaryButton()
                .disabled(gen.output == nil)
            }
            #if os(macOS)
            .toggleStyle(.checkbox)
            #endif
            .tuckType(TuckTokens.Typography.body)
            .padding(.horizontal, TuckTokens.Spacing.lg)
            .padding(.bottom, TuckTokens.Spacing.md)
        }
    }

    private func sliderRow(_ title: String, value: Binding<Double>, range: ClosedRange<Double>, shown: Int) -> some View {
        HStack {
            Text(title).frame(minWidth: 52, alignment: .leading)
            Slider(value: value, in: range, step: 1)
            Text("\(shown)").monospacedDigit().frame(minWidth: 26, alignment: .trailing)
        }
        // One adjustable element for the caption, slider and number, so VoiceOver reads "Length, 20" once.
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue("\(shown)")
        .accessibilityAdjustableAction { direction in
            switch direction {
            case .increment: value.wrappedValue = min(range.upperBound, value.wrappedValue + 1)
            case .decrement: value.wrappedValue = max(range.lowerBound, value.wrappedValue - 1)
            @unknown default: break
            }
        }
    }

    private var toggleGrid: some View {
        Grid(alignment: .leading, horizontalSpacing: TuckTokens.Spacing.lg, verticalSpacing: TuckTokens.Spacing.sm) {
            GridRow {
                Toggle("A–Z", isOn: $gen.uppercase).accessibilityLabel("Uppercase letters")
                Toggle("a–z", isOn: $gen.lowercase).accessibilityLabel("Lowercase letters")
            }
            GridRow {
                Toggle("0–9", isOn: $gen.digits).accessibilityLabel("Digits")
                Toggle("Symbols", isOn: $gen.symbols)
            }
            GridRow {
                Toggle("Skip look-alikes", isOn: $gen.avoidAmbiguous).gridCellColumns(2)
            }
        }
    }
}

// MARK: - Settings

struct SettingsSheet: View {
    let model: AppModel
    @Environment(\.openVaultWindow) private var openVaultWindow
    #if os(iOS)
    @State private var kitRequest: RecoveryKitRequest?
    @State private var changingPassword = false
    @State private var importing = false
    @State private var exporting = false
    #endif

    var body: some View {
        @Bindable var settings = model.settings
        ScrollView {
            VStack(alignment: .leading, spacing: TuckTokens.Spacing.lg) {
                Button { model.lock() } label: {
                    Label("Lock now", systemImage: "lock")
                }
                .buttonStyle(TuckButtonStyle())

                #if os(macOS)
                if model.phase == .unlocked {
                    QuickUnlockSection(model: model)
                }
                if model.extensionBridge != nil {
                    BrowserSection(model: model)
                }
                #endif

                VStack(alignment: .leading, spacing: TuckTokens.Spacing.sm) {
                    Text("Auto-lock after").tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
                        .accessibilityHidden(true)
                    Picker("Auto-lock after", selection: $settings.autoLockMinutes) {
                        ForEach(TuckSettings.autoLockChoices, id: \.self) {
                            Text($0 == 60 ? "1 hr" : "\($0) min").tag($0)
                        }
                    }
                    .tuckSettingPicker()
                }

                VStack(alignment: .leading, spacing: TuckTokens.Spacing.sm) {
                    Text("Clear clipboard after").tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
                        .accessibilityHidden(true)
                    Picker("Clear clipboard after", selection: $settings.clipboardClearSeconds) {
                        ForEach(TuckSettings.clipboardClearChoices, id: \.self) {
                            Text($0 == 0 ? "Never" : "\($0) s").tag($0)
                        }
                    }
                    .tuckSettingPicker()
                }

                passwordRow

                recoveryKitRow

                importExportRow

                SyncSection(model: model)

                #if os(iOS)
                Text("Keylet also locks as soon as you leave the app when auto-lock is 1 min, and whenever the device locks. Copied items stay on this device and clear on their own.")
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckInk2())
                #endif

                #if os(macOS)
                Button { openVaultWindow() } label: {
                    Label("Open the vault window", systemImage: "macwindow")
                }
                .buttonStyle(TuckButtonStyle())
                #endif
            }
            .padding(.horizontal, TuckTokens.Spacing.lg)
        }
        .task { await model.refreshRecovery() }
        #if os(iOS)
        .sheet(isPresented: $changingPassword) {
            ChangePasswordView(model: model) { changingPassword = false }
                .tint(TuckTokens.Colors.lining)
                .privacyCover()
        }
        .sheet(isPresented: $importing) {
            ImportView(model: model) { importing = false }
                .tint(TuckTokens.Colors.lining)
                .privacyCover()
        }
        .sheet(isPresented: $exporting) {
            ExportView(model: model) { exporting = false }
                .tint(TuckTokens.Colors.lining)
                .privacyCover()
        }
        .sheet(item: $kitRequest) { request in
            RecoveryKitSheet(model: model, request: request) { kitRequest = nil }
                .tint(TuckTokens.Colors.lining)
                .privacyCover()
        }
        #endif
    }

    private var passwordRow: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.sm) {
            Text("Password").tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
            Text("Change the master password that unlocks this vault.")
                .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)
            Button { openChangePassword() } label: {
                Label("Change Password…", systemImage: "key")
            }
            .buttonStyle(TuckButtonStyle())
            .disabled(model.phase != .unlocked)
            .accessibilityIdentifier("settings.changePassword")
        }
        .padding(TuckTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.card))
        .accessibilityElement(children: .contain)
    }

    private var importExportRow: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.sm) {
            Text("Import & Export").tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
            Text("Bring in logins from another password manager, or save a copy of your vault.")
                .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)
            Button { openTransfer(export: false) } label: {
                Label("Import…", systemImage: "square.and.arrow.down")
            }
            .buttonStyle(TuckButtonStyle())
            .disabled(!model.canImport)
            .accessibilityIdentifier("settings.import")
            Button { openTransfer(export: true) } label: {
                Label("Export…", systemImage: "square.and.arrow.up")
            }
            .buttonStyle(TuckButtonStyle())
            .disabled(model.phase != .unlocked)
            .accessibilityIdentifier("settings.export")
        }
        .padding(TuckTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.card))
        .accessibilityElement(children: .contain)
    }

    private func openTransfer(export: Bool) {
        #if os(macOS)
        if export { model.exportRequested = true } else { model.importRequested = true }
        openVaultWindow()
        #else
        if export { exporting = true } else { importing = true }
        #endif
    }

    private func openChangePassword() {
        #if os(macOS)
        model.changePasswordRequested = true
        openVaultWindow()
        #else
        changingPassword = true
        #endif
    }

    private var recoveryKitRequest: RecoveryKitRequest { model.hasRecovery ? .replace : .setUp }

    /// A calm row when a kit exists, a warning-style one when it doesn't.
    private var recoveryKitRow: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.sm) {
            Text("Recovery Kit").tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
            if model.hasRecovery {
                Text("The way back in if you forget your master password.")
                    .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                    .fixedSize(horizontal: false, vertical: true)
                Button { openKit() } label: {
                    Label("Make a new Recovery Kit", systemImage: "doc.badge.plus")
                }
                .buttonStyle(TuckButtonStyle())
            } else {
                Text("Without one, a forgotten master password can't be recovered.")
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
                Button { openKit() } label: {
                    Label("Set up a Recovery Kit", systemImage: "exclamationmark.triangle")
                }
                .buttonStyle(TuckButtonStyle())
            }
        }
        .padding(TuckTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.card))
        .accessibilityElement(children: .contain)
    }

    private func openKit() {
        #if os(macOS)
        // The Pocket is a small panel, so the kit (and its print panel) opens in the vault window.
        model.recoveryKitRequest = recoveryKitRequest
        openVaultWindow()
        #else
        kitRequest = recoveryKitRequest
        #endif
    }
}

/// Server field, status line and "Sync Now".
private struct SyncSection: View {
    let model: AppModel
    @State private var draft = ""
    @State private var problem: String?
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.sm) {
            Text("Sync").tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
            TextField("https://sync.example.com", text: $draft)
                .textFieldStyle(.plain)
                .tuckType(TuckTokens.Typography.input)
                .focused($focused)
                .autocorrectionDisabled().tuckNoAutocapitalization()
                .onSubmit(commit)
                .tuckField(focused: focused)
                .accessibilityLabel("Keylet Sync server")
                .accessibilityIdentifier("sync.server")
            if let problem {
                Text(problem).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
            TimelineView(.periodic(from: .now, by: 30)) { context in
                Text(SyncStatusText.detail(model.syncStatus, now: context.date))
                    .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("sync.status")
            }
            Button { Task { await model.syncNow() } } label: {
                Label("Sync Now", systemImage: "arrow.triangle.2.circlepath")
            }
            .buttonStyle(TuckButtonStyle())
            .disabled(model.syncServer == nil || model.phase != .unlocked || model.syncStatus == .syncing)
            .accessibilityIdentifier("sync.now")
        }
        .padding(TuckTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.card))
        .accessibilityElement(children: .contain)
        .onAppear { draft = model.syncServer?.absoluteString ?? "" }
        .onChange(of: focused) { _, now in if !now { commit() } }
    }

    private func commit() {
        let text = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.isEmpty {
            problem = nil
            model.syncServer = nil
            return
        }
        guard let url = URL(string: text), SyncSettings.isAllowed(url) else {
            problem = SyncSettings.rejectionMessage
            return
        }
        problem = nil
        if model.syncServer != url { model.syncServer = url }
    }
}

private extension View {
    /// Segmented on the Mac; a menu on iPhone where four segments don't fit large text.
    func tuckSettingPicker() -> some View {
        #if os(iOS)
        pickerStyle(.menu).labelsHidden()
        #else
        pickerStyle(.segmented).labelsHidden()
        #endif
    }
}

#if os(macOS)
/// The Mac Settings window (⌘,): the same content as the Pocket's Settings sheet.
public struct SettingsView: View {
    let model: AppModel
    public init(model: AppModel) { self.model = model }

    public var body: some View {
        SettingsSheet(model: model)
            .padding(.vertical, TuckTokens.Spacing.lg)
            .tuckType(TuckTokens.Typography.body)
            .tuckNeutralControls()
            // Tall enough for every card at the default text size (fits a 13-inch MacBook); it scrolls beyond that.
            .frame(width: 460, height: 680)
            .background(TuckTokens.Colors.paper)
    }
}
#endif

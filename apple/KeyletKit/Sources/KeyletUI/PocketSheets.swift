import SwiftUI
import KeyletKit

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
                    .buttonStyle(KeyletIconButtonStyle())
                    .accessibilityLabel("Back")
                    .help("Back (Esc)")
                Text(sheet.title).keyletType(KeyletTokens.Typography.headline)
                Spacer()
            }
            .padding(.horizontal, KeyletTokens.Spacing.md)
            .padding(.vertical, KeyletTokens.Spacing.sm)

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
                VStack(spacing: KeyletTokens.Spacing.sm) {
                    Text("No codes yet").keyletType(KeyletTokens.Typography.title)
                    Text("Add a one-time code to a login and it will show up here.")
                        .keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletInk2())
                        .multilineTextAlignment(.center)
                }
                .padding(KeyletTokens.Spacing.xl)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(withCodes, id: \.id) { item in codeRow(item) }
                    }
                    .padding(.horizontal, KeyletTokens.Spacing.sm)
                }
            }
        }
        .liveCodes(ticker, ids: withCodes.map(\.id), model: model)
    }

    private func codeRow(_ item: ItemSummary) -> some View {
        Button {
            Task { await model.copy(.code, itemID: item.id) }
        } label: {
            HStack(spacing: KeyletTokens.Spacing.md) {
                Monogram(item: item, size: 30)
                VStack(alignment: .leading, spacing: 0) {
                    Text(item.title).keyletType(KeyletTokens.Typography.title).lineLimit(1)
                    if !item.username.isEmpty {
                        Text(item.username).keyletType(KeyletTokens.Typography.body)
                            .foregroundStyle(KeyletInk2()).lineLimit(1)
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
            .padding(.horizontal, KeyletTokens.Spacing.md)
            .frame(height: KeyletTokens.Layout.rowHeight + 4)
            .background(model.lastCopy?.itemID == item.id && model.lastCopy?.kind == .code
                        ? AnyShapeStyle(KeyletFill(strong: true)) : AnyShapeStyle(KeyletFill()),
                        in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.row))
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

/// Grows or shrinks a generated password by a few characters (#24), keeping what is already there.
enum PasswordResizer {
    /// Whether `c` belongs to a class the options turned on, and which.
    private enum Class: CaseIterable { case lower, upper, digit, symbol }

    private static func classOf(_ c: Character) -> Class? {
        if c.isASCII, c.isLowercase { return .lower }
        if c.isASCII, c.isUppercase { return .upper }
        if c.isASCII, c.isNumber { return .digit }
        if !c.isLetter, !c.isNumber { return .symbol }
        return nil
    }

    private static func enabled(_ options: PasswordOptions) -> [Class] {
        Class.allCases.filter {
            switch $0 {
            case .lower: options.lowercase
            case .upper: options.uppercase
            case .digit: options.digits
            case .symbol: options.symbols
            }
        }
    }

    /// `text` at `length` characters. Longer: `fresh(n)` supplies `n` new random characters that follow the options
    /// (the caller draws them from the secure generator). Shorter: the end is cut, and if that dropped a whole class
    /// the options turned on, one character from a class that has spare ones is swapped for a fresh one of it.
    static func resize(_ text: String, to length: Int, options: PasswordOptions,
                       fresh: (_ count: Int) throws -> [Character]) rethrows -> String {
        var chars = Array(text)
        if length > chars.count {
            chars += try fresh(length - chars.count)
        } else if length < chars.count {
            chars.removeLast(chars.count - length)
        }
        let wanted = enabled(options)
        for missing in wanted where !chars.contains(where: { classOf($0) == missing }) {
            // A character of the missing class, from a fresh sample.
            var replacement: Character?
            for _ in 0..<8 where replacement == nil {
                replacement = try fresh(max(8, length)).first { classOf($0) == missing }
            }
            guard let replacement else { continue }
            var counts: [Class: Int] = [:]
            for c in chars { if let k = classOf(c) { counts[k, default: 0] += 1 } }
            // Only swap out a character whose class keeps another one (or whose class is not wanted at all).
            let spare = chars.indices.filter {
                guard let k = classOf(chars[$0]) else { return true }
                return !wanted.contains(k) || (counts[k] ?? 0) > 1
            }
            if let at = spare.randomElement() { chars[at] = replacement }
        }
        return String(chars)
    }
}

@Observable
final class GeneratorModel {
    enum Mode: String, CaseIterable { case password = "Password", passphrase = "Passphrase" }

    // A setter fires `didSet` even when the value did not change (a slider held at its end writes the same value
    // on every drag event), so each one compares with the old value first.
    var mode = Mode.password { didSet { if mode != oldValue { regenerate() } } }
    /// Dragging changes the length by whole characters; the current password grows or shrinks, it is not replaced.
    var length = 20.0 {
        didSet { if Int(length) != Int(oldValue) { resizeCurrent() } }
    }
    var lowercase = true { didSet { if lowercase != oldValue { regenerate() } } }
    var uppercase = true { didSet { if uppercase != oldValue { regenerate() } } }
    var digits = true { didSet { if digits != oldValue { regenerate() } } }
    var symbols = true { didSet { if symbols != oldValue { regenerate() } } }
    var avoidAmbiguous = false { didSet { if avoidAmbiguous != oldValue { regenerate() } } }
    var words = 5.0 { didSet { if Int(words) != Int(oldValue) { regenerate() } } }
    var capitalize = false { didSet { if capitalize != oldValue { regenerate() } } }
    var includeNumber = false { didSet { if includeNumber != oldValue { regenerate() } } }

    private(set) var output: Generated?
    private(set) var error: String?

    init() { regenerate() }

    var rating: EntropyRating? { output.map { Generator.rating(forEntropyBits: $0.entropyBits) } }

    private var passwordOptions: PasswordOptions {
        PasswordOptions(length: UInt32(length), lowercase: lowercase, uppercase: uppercase,
                        digits: digits, symbols: symbols, avoidAmbiguous: avoidAmbiguous)
    }

    /// The length changed: append or cut characters of the current password. Falls back to a fresh one when there
    /// is none yet.
    func resizeCurrent() {
        guard mode == .password, let current = output?.text, !current.isEmpty else { return regenerate() }
        let options = passwordOptions
        do {
            let text = try PasswordResizer.resize(current, to: Int(length), options: options) { count in
                var sample = try Generator.password(PasswordOptions(
                    length: UInt32(max(8, count)), lowercase: options.lowercase, uppercase: options.uppercase,
                    digits: options.digits, symbols: options.symbols, avoidAmbiguous: options.avoidAmbiguous)).text
                defer { sample = "" }
                return Array(sample.shuffled().prefix(max(count, 0)))
            }
            // The entropy of a random password depends only on its options and length.
            let bits = try Generator.password(options).entropyBits
            output = Generated(text: text, entropyBits: bits)
            error = nil
        } catch {
            regenerate()
        }
    }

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
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Picker("Type", selection: $gen.mode) {
                    ForEach(GeneratorModel.Mode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Type")

                HStack {
                    Text(gen.output.map { secretAttributed($0.text) } ?? AttributedString(" "))
                        .keyletType(KeyletTokens.Typography.secret)
                        .lineLimit(3)
                        .minimumScaleFactor(0.8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                        .accessibilityLabel("Generated password")
                        .accessibilityValue(Text(verbatim: gen.output?.text ?? "").speechSpellsOutCharacters(gen.mode == .password))
                    Button { gen.regenerate() } label: { Image(systemName: "arrow.clockwise") }
                        .buttonStyle(KeyletIconButtonStyle())
                        .accessibilityLabel("Generate another")
                        .help("Generate another")
                }
                .padding(KeyletTokens.Spacing.md)
                .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))

                if let rating = gen.rating {
                    StrengthMeter(level: Int(rating.level), label: rating.label)
                }
                if let error = gen.error {
                    Text(error).foregroundStyle(KeyletTokens.Colors.danger).keyletType(KeyletTokens.Typography.body)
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
                        .frame(maxWidth: .infinity, minHeight: KeyletTokens.Layout.buttonXlHeight - 16)
                }
                .keyletPrimaryButton()
                .disabled(gen.output == nil)
            }
            #if os(macOS)
            .toggleStyle(.checkbox)
            #endif
            .keyletType(KeyletTokens.Typography.body)
            .padding(.horizontal, KeyletTokens.Spacing.lg)
            .padding(.bottom, KeyletTokens.Spacing.md)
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
        Grid(alignment: .leading, horizontalSpacing: KeyletTokens.Spacing.lg, verticalSpacing: KeyletTokens.Spacing.sm) {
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
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.lg) {
                Button { model.lock() } label: {
                    Label("Lock now", systemImage: "lock")
                }
                .buttonStyle(KeyletButtonStyle())

                #if os(macOS)
                if model.phase == .unlocked {
                    QuickUnlockSection(model: model)
                }
                if model.extensionBridge != nil {
                    BrowserSection(model: model)
                }
                #endif

                #if os(macOS)
                VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
                    Text("Stay unlocked").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                        .accessibilityHidden(true)
                    Picker("Stay unlocked", selection: $settings.stayUnlocked) {
                        ForEach(StayUnlocked.allCases) { Text($0.title).tag($0) }
                    }
                    .keyletSettingPicker()
                    .accessibilityIdentifier("settings.stayUnlocked")
                    Text(settings.stayUnlocked.summary)
                        .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                        .fixedSize(horizontal: false, vertical: true)
                }
                #endif

                #if os(macOS)
                if settings.stayUnlocked == .whileUsing { autoLockPicker(settings) }
                #else
                autoLockPicker(settings)
                #endif

                VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
                    Text("Clear clipboard after").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                        .accessibilityHidden(true)
                    Picker("Clear clipboard after", selection: $settings.clipboardClearSeconds) {
                        ForEach(KeyletSettings.clipboardClearChoices, id: \.self) {
                            Text($0 == 0 ? "Never" : "\($0) s").tag($0)
                        }
                    }
                    .keyletSettingPicker()
                }

                #if os(macOS)
                siteIconsRow
                #endif

                passwordRow

                recoveryKitRow

                importExportRow

                SyncSection(model: model)

                #if os(iOS)
                Text("Keylet also locks as soon as you leave the app when auto-lock is 1 min, and whenever the device locks. Copied items stay on this device and clear on their own.")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
                #endif

                #if os(macOS)
                Button { openVaultWindow() } label: {
                    Label("Open the vault window", systemImage: "macwindow")
                }
                .buttonStyle(KeyletButtonStyle())
                #endif
            }
            .padding(.horizontal, KeyletTokens.Spacing.lg)
        }
        .task { await model.refreshRecovery() }
        #if os(iOS)
        .sheet(isPresented: $changingPassword) {
            ChangePasswordView(model: model) { changingPassword = false }
                .tint(KeyletTokens.Colors.lining)
                .privacyCover()
        }
        .sheet(isPresented: $importing) {
            ImportView(model: model) { importing = false }
                .tint(KeyletTokens.Colors.lining)
                .privacyCover()
        }
        .sheet(isPresented: $exporting) {
            ExportView(model: model) { exporting = false }
                .tint(KeyletTokens.Colors.lining)
                .privacyCover()
        }
        .sheet(item: $kitRequest) { request in
            RecoveryKitSheet(model: model, request: request) { kitRequest = nil }
                .tint(KeyletTokens.Colors.lining)
                .privacyCover()
        }
        #endif
    }

    #if os(macOS)
    private var siteIconsRow: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Toggle("Show website icons", isOn: Binding(
                get: { model.settings.showSiteIcons }, set: { model.setShowSiteIcons($0) }))
                .accessibilityIdentifier("settings.showSiteIcons")
            Text("Keylet asks each website for its own icon, straight from that site, and keeps it on this Mac, encrypted. Addresses on your network and IP addresses are never asked.")
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
        }
    }
    #endif

    private func autoLockPicker(_ settings: KeyletSettings) -> some View {
        @Bindable var settings = settings
        return VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text("Auto-lock after").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            Picker("Auto-lock after", selection: $settings.autoLockMinutes) {
                ForEach(KeyletSettings.autoLockChoices, id: \.self) {
                    Text($0 == 60 ? "1 hr" : "\($0) min").tag($0)
                }
            }
            .keyletSettingPicker()
        }
    }

    private var passwordRow: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text("Password").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            Text("Change the master password that unlocks this vault.")
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            Button { openChangePassword() } label: {
                Label("Change Password…", systemImage: "key")
            }
            .buttonStyle(KeyletButtonStyle())
            .disabled(model.phase != .unlocked)
            .accessibilityIdentifier("settings.changePassword")
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
        .accessibilityElement(children: .contain)
    }

    private var importExportRow: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text("Import & Export").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            Text("Bring in logins from another password manager, or save a copy of your vault.")
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            Button { openTransfer(export: false) } label: {
                Label("Import…", systemImage: "square.and.arrow.down")
            }
            .buttonStyle(KeyletButtonStyle())
            .disabled(!model.canImport)
            .accessibilityIdentifier("settings.import")
            Button { openTransfer(export: true) } label: {
                Label("Export…", systemImage: "square.and.arrow.up")
            }
            .buttonStyle(KeyletButtonStyle())
            .disabled(model.phase != .unlocked)
            .accessibilityIdentifier("settings.export")
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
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
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text("Recovery Kit").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            if model.hasRecovery {
                Text("The way back in if you forget your master password.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
                Button { openKit() } label: {
                    Label("Make a new Recovery Kit", systemImage: "doc.badge.plus")
                }
                .buttonStyle(KeyletButtonStyle())
            } else {
                Text("Without one, a forgotten master password can't be recovered.")
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
                Button { openKit() } label: {
                    Label("Set up a Recovery Kit", systemImage: "exclamationmark.triangle")
                }
                .buttonStyle(KeyletButtonStyle())
            }
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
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
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text("Sync").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            TextField("https://sync.example.com", text: $draft)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($focused)
                .autocorrectionDisabled().keyletNoAutocapitalization()
                .onSubmit(commit)
                .keyletField(focused: focused)
                .accessibilityLabel("Keylet Sync server")
                .accessibilityIdentifier("sync.server")
            if let problem {
                Text(problem).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
            TimelineView(.periodic(from: .now, by: 30)) { context in
                Text(SyncStatusText.detail(model.syncStatus, now: context.date))
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("sync.status")
            }
            Button { Task { await model.syncNow() } } label: {
                Label("Sync Now", systemImage: "arrow.triangle.2.circlepath")
            }
            .buttonStyle(KeyletButtonStyle())
            .disabled(model.syncServer == nil || model.phase != .unlocked || model.syncStatus == .syncing)
            .accessibilityIdentifier("sync.now")
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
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
    func keyletSettingPicker() -> some View {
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
            .padding(.vertical, KeyletTokens.Spacing.lg)
            .keyletType(KeyletTokens.Typography.body)
            .keyletNeutralControls()
            // Tall enough for every card at the default text size (fits a 13-inch MacBook); it scrolls beyond that.
            .frame(width: 460, height: 680)
            .background(KeyletTokens.Colors.paper)
    }
}
#endif

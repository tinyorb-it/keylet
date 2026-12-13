#if os(macOS)
import AppKit
import ServiceManagement
import SwiftUI
import KeyletKit

/// The Mac Settings (⌘, and the Pocket's Settings sheet): grouped cards, one icon per row, short labels, a line of help
/// only where it earns its place, and a preview for the choices you can see (auto-lock, website icons).
/// Sections: General · Security · Autofill & browsers · Agents · Devices · Appearance · Advanced.
struct MacSettingsView: View {
    let model: AppModel
    @Environment(\.openVaultWindow) private var openVaultWindow

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.xl) {
                GeneralSettings(model: model)
                if model.phase == .unlocked { SecuritySettings(model: model) }
                if model.phase == .unlocked, model.protection != nil { VaultProtectionSettings(model: model) }
                if model.extensionBridge != nil { AutofillSettings(model: model) }
                if model.phase == .unlocked, let agents = model.agents { AgentsSettings(agents: agents) }
                DevicesSettings(model: model)
                AppearanceSettings(model: model)
                AdvancedSettings(model: model)
            }
            .padding(.horizontal, KeyletTokens.Spacing.lg)
            .padding(.bottom, KeyletTokens.Spacing.lg)
        }
        .task {
            await model.refreshRecovery()
            if model.phase == .unlocked {
                await model.refreshDevices()
                await model.refreshProtection()
            }
        }
    }
}

// MARK: - General

private struct GeneralSettings: View {
    let model: AppModel
    @Environment(\.openVaultWindow) private var openVaultWindow
    @State private var loginStatus = SMAppService.mainApp.status
    @State private var loginError: String?

    var body: some View {
        @Bindable var settings = model.settings
        SettingsCard(title: "General") {
            SettingsRow(symbol: "lock", hue: SettingsHue.indigo, title: "Lock now") {
                SettingsActionButton(title: "Lock", identifier: "settings.lockNow") { model.lock() }
                    .disabled(model.phase != .unlocked)
            }
            if model.phase == .unlocked { LockAllRow(model: model) }
            VStack(spacing: 0) {
                SettingsToggleRow(
                    symbol: "power", hue: SettingsHue.teal, title: "Open at login", detail: loginDetail,
                    isOn: loginBinding, identifier: "settings.openAtLogin")
                if loginStatus == .requiresApproval {
                    SettingsDrawer {
                        SettingsActionButton(title: "Open Login Items") { SMAppService.openSystemSettingsLoginItems() }
                    }
                }
            }
            SettingsRow(symbol: "doc.on.clipboard", hue: SettingsHue.orange, title: "Clear clipboard", wideControl: true) {
                Picker("Clear clipboard after", selection: $settings.clipboardClearSeconds) {
                    ForEach(KeyletSettings.clipboardClearChoices, id: \.self) {
                        Text($0 == 0 ? "Never" : "\($0) s").tag($0)
                    }
                }
                .pickerStyle(.segmented).labelsHidden()
                .fixedSize()
                .accessibilityLabel("Clear clipboard after")
            }
            SettingsRow(symbol: "macwindow", hue: SettingsHue.blue, title: "Vault window") {
                SettingsActionButton(title: "Open") { openVaultWindow() }
            }
        }
        .task { loginStatus = SMAppService.mainApp.status }
    }

    private var loginDetail: String? {
        if let loginError { return loginError }
        return loginStatus == .requiresApproval ? "Approve Keylet in System Settings › General › Login Items." : nil
    }

    private var loginBinding: Binding<Bool> {
        Binding(
            get: { loginStatus == .enabled || loginStatus == .requiresApproval },
            set: { on in
                loginError = nil
                do {
                    if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
                } catch {
                    loginError = on ? "Couldn't turn on Open at login." : "Couldn't turn off Open at login."
                }
                loginStatus = SMAppService.mainApp.status
            })
    }
}

// MARK: - Lock all devices (ADR 0008 §2)

/// "Lock all devices": every other device locks when it next syncs. "Lock this device too" starts on. No password;
/// the core allows one every 30 seconds and says how long to wait.
struct LockAllRow: View {
    let model: AppModel
    @State private var lockSelf = true
    @State private var sending = false

    var body: some View {
        VStack(spacing: 0) {
            SettingsRow(
                symbol: "lock.rectangle.stack", hue: SettingsHue.indigo, title: "Lock all devices",
                detail: model.lockAllMessage
            ) {
                SettingsActionButton(title: "Lock All", identifier: "settings.lockAll") {
                    sending = true
                    let lockSelf = lockSelf
                    Task {
                        await model.lockAllDevices(includeSelf: lockSelf)
                        sending = false
                    }
                }
                .disabled(sending || model.phase != .unlocked)
            }
            SettingsDrawer {
                Toggle("Lock this device too", isOn: $lockSelf)
                    .toggleStyle(.checkbox)
                    .keyletType(KeyletTokens.Typography.body)
                    .accessibilityIdentifier("settings.lockAll.self")
            }
        }
    }
}

// MARK: - Security

private struct SecuritySettings: View {
    let model: AppModel
    @Environment(\.openVaultWindow) private var openVaultWindow
    @State private var request: QuickUnlockSection.Request?
    @State private var historyRequest: PasswordConfirmRequest?
    /// Shows `AccountHistory.deletedNotice` after "Delete existing history…" went through.
    @State private var historyDeleted = false

    var body: some View {
        @Bindable var settings = model.settings
        SettingsCard(title: "Security") {
            if model.quickUnlockNeedsReenable {
                SettingsRow(
                    symbol: "exclamationmark.triangle", hue: SettingsHue.amber, title: "Quick unlock is off",
                    detail: "Your password changed. Turn it back on below.", warn: true)
                    .accessibilityIdentifier("settings.quickUnlock.reenable")
            }
            if QuickUnlockStore.isTouchIDAvailable {
                SettingsToggleRow(
                    symbol: "touchid", hue: SettingsHue.green, title: "Touch ID",
                    isOn: binding(.touchID, .touchID), identifier: "settings.touchID")
            }
            SettingsRow(
                symbol: "circle.grid.3x3.fill", hue: SettingsHue.teal, title: "PIN",
                detail: model.quickUnlock.contains(.pin) ? "On" : nil
            ) {
                HStack(spacing: KeyletTokens.Spacing.sm) {
                    SettingsActionButton(
                        title: model.quickUnlock.contains(.pin) ? "Change…" : "Set…", identifier: "settings.pin.set"
                    ) { request = .pin }
                    if model.quickUnlock.contains(.pin) {
                        SettingsActionButton(title: "Remove", identifier: "settings.pin.remove") {
                            model.disableQuickUnlock(.pin)
                        }
                    }
                }
            }
            SettingsToggleRow(
                symbol: "laptopcomputer", hue: SettingsHue.blue, title: "Unlock with my Mac",
                detail: "Opens Keylet when you unlock your Mac.",
                isOn: binding(.macLogin, .macLogin), identifier: "settings.macLogin")
            SettingsToggleRow(
                symbol: "arrow.clockwise", hue: SettingsHue.orange, title: "Password after restart",
                detail: "After a restart, Touch ID and PIN wait until you've typed your master password once.",
                isOn: $settings.requireMasterAfterRestart, identifier: "settings.requireMasterAfterRestart")
            SettingsRow(
                symbol: "hourglass", hue: SettingsHue.purple, title: "Stay unlocked", detail: settings.stayUnlocked.summary,
                wideControl: true
            ) {
                Picker("Stay unlocked", selection: $settings.stayUnlocked) {
                    ForEach(StayUnlocked.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.menu).labelsHidden().fixedSize()
                .accessibilityLabel("Stay unlocked")
                .accessibilityIdentifier("settings.stayUnlocked")
            }
            if settings.stayUnlocked == .whileUsing {
                AutoLockRow(minutes: $settings.autoLockMinutes)
            }
            SettingsRow(symbol: "key", hue: SettingsHue.rose, title: "Master password") {
                SettingsActionButton(title: "Change…", identifier: "settings.changePassword") {
                    model.changePasswordRequested = true
                    openVaultWindow()
                }
                .disabled(model.phase != .unlocked)
            }
            SettingsRow(
                symbol: model.hasRecovery ? "lifepreserver" : "exclamationmark.triangle",
                hue: model.hasRecovery ? SettingsHue.green : SettingsHue.amber, title: "Recovery Kit",
                detail: model.hasRecovery ? "Your way back in." : "Without one, a forgotten password can't be recovered.",
                warn: !model.hasRecovery
            ) {
                // Recovery Kit screens (view again, rotate) are built by another agent; this opens today's sheet.
                SettingsActionButton(title: model.hasRecovery ? "New kit…" : "Set up…", identifier: "settings.recoveryKit") {
                    model.recoveryKitRequest = model.hasRecovery ? .replace : .setUp
                    openVaultWindow()
                }
            }
            // "Save account history" (#34, ADR 0010 B): one setting for the whole vault, synced to every device.
            SettingsToggleRow(
                symbol: "clock.arrow.circlepath", hue: SettingsHue.teal, title: "Save account history",
                detail: "Keeps earlier usernames, passwords and notes so you can see or restore them.",
                isOn: accountHistoryBinding, identifier: "settings.accountHistory")
                .disabled(model.phase != .unlocked || !model.canEdit)
            if !model.accountHistoryOn {
                SettingsDrawer {
                    Text("Values entered from now on aren't kept when they change. History saved before stays, and devices that haven't updated Keylet keep saving until they do.")
                        .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("settings.accountHistory.note")
                }
            }
            SettingsRow(
                symbol: "trash", hue: SettingsHue.rose, title: "Delete existing history",
                detail: "Removes earlier values from every login. Current values stay."
            ) {
                SettingsActionButton(title: "Delete existing history…", identifier: "settings.deleteHistory") {
                    historyDeleted = false
                    historyRequest = PasswordConfirmRequest(kind: .all)
                }
                .disabled(model.phase != .unlocked || !model.canEdit)
            }
            if historyDeleted {
                SettingsDrawer {
                    Text(AccountHistory.deletedNotice)
                        .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("settings.deleteHistory.note")
                }
            }
            SettingsRow(
                symbol: "calendar.badge.clock", hue: SettingsHue.indigo, title: "Master password every 14 days",
                detail: "Keylet asks for it now and then, and to change security settings.")
        }
        .sheet(item: $request) { r in
            QuickUnlockSheet(model: model, kind: r) { request = nil }
                .tint(KeyletTokens.Colors.lining)
        }
        .sheet(item: $historyRequest) { r in
            PasswordConfirmSheet(model: model, request: r, cancel: { historyRequest = nil }) {
                historyRequest = nil
                historyDeleted = true
            }
            .tint(KeyletTokens.Colors.lining)
        }
        .onChange(of: model.sessionID) { request = nil; historyRequest = nil; historyDeleted = false }
        .task { await model.refreshQuickUnlock() }
    }

    private var accountHistoryBinding: Binding<Bool> {
        Binding(
            get: { model.accountHistoryOn },
            set: { on in Task { await model.setAccountHistory(on) } })
    }

    private func binding(_ method: QuickUnlockMethod, _ kind: QuickUnlockSection.Request) -> Binding<Bool> {
        Binding(
            get: { model.quickUnlock.contains(method) },
            set: { on in
                if on { request = kind } else { model.disableQuickUnlock(method) }
            })
    }
}

/// Auto-lock: the choices, and a track that shows how long the idle wait is.
private struct AutoLockRow: View {
    @Binding var minutes: Int
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var index: Int { KeyletSettings.autoLockChoices.firstIndex(of: minutes) ?? 0 }

    private var spoken: String { minutes == 60 ? "1 hour" : "\(minutes) minute\(minutes == 1 ? "" : "s")" }

    var body: some View {
        VStack(spacing: 0) {
            SettingsRow(
                symbol: "timer", hue: SettingsHue.indigo, title: "Auto-lock", detail: "After \(spoken) without use.",
                wideControl: true
            ) {
                Picker("Auto-lock after", selection: $minutes) {
                    ForEach(KeyletSettings.autoLockChoices, id: \.self) {
                        Text($0 == 60 ? "1 hr" : "\($0) min").tag($0)
                    }
                }
                .pickerStyle(.segmented).labelsHidden().fixedSize()
                .accessibilityLabel("Auto-lock after")
            }
            SettingsDrawer { track }
        }
    }

    /// An idle stretch from "now" to a lock, drawn to the scale of the four choices.
    private var track: some View {
        let stops = KeyletSettings.autoLockChoices
        let fraction = Double(index + 1) / Double(stops.count)
        return HStack(spacing: KeyletTokens.Spacing.sm) {
            Image(systemName: "lock.open").font(.system(size: 12, weight: .medium)).foregroundStyle(KeyletInk2())
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(KeyletFill(strong: true))
                    Capsule().fill(KeyletTokens.Colors.lining)
                        .frame(width: max(8, geo.size.width * fraction))
                        .animation(reduceMotion ? nil : .keylet(0.2), value: minutes)
                }
            }
            .frame(height: 6)
            Image(systemName: "lock.fill").font(.system(size: 12, weight: .medium)).foregroundStyle(KeyletTokens.Colors.ink)
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Autofill & browsers

private struct AutofillSettings: View {
    let model: AppModel
    @State private var browsers: [PairedBrowser] = []
    @State private var needsUpdate: Set<String> = []
    @State private var defaultOpen = false
    @State private var blockedOpen = false
    @State private var draft = ""
    @State private var problem: String?
    @FocusState private var draftFocused: Bool

    var body: some View {
        @Bindable var settings = model.settings
        SettingsCard(title: "Autofill & browsers") {
            SettingsDisclosureRow(
                symbol: "checkmark.shield", hue: SettingsHue.indigo, title: "Default password manager",
                detail: defaultDetail, expanded: $defaultOpen
            ) { EmptyView() } drawer: {
                defaultSteps
            }
            SettingsToggleRow(
                symbol: "list.bullet.rectangle", hue: SettingsHue.blue, title: "Open the list on focus",
                detail: "Click a login field and Keylet's list opens. Off: only the key icon shows.",
                isOn: $settings.showListOnFocus, identifier: "settings.showListOnFocus")
            SettingsDisclosureRow(
                symbol: "nosign", hue: SettingsHue.rose, title: "Blocked websites",
                detail: settings.blockedSites.isEmpty
                    ? "Keylet works everywhere."
                    : "\(settings.blockedSites.count) \(settings.blockedSites.count == 1 ? "site" : "sites") where Keylet stays quiet.",
                expanded: $blockedOpen
            ) { EmptyView() } drawer: {
                blockedEditor
            }
            browsersRows
        }
        .task { await reload() }
    }

    // Default password manager

    private var defaultDetail: String {
        browsers.isEmpty ? "Connect a browser, then turn off its own saving." : "Fills in \(browserNames). Turn off the browser's own saving."
    }

    private var browserNames: String {
        let names = Array(Set(browsers.map(\.name))).sorted()
        return names.isEmpty ? "your browser" : ListFormatter.localizedString(byJoining: names)
    }

    private var defaultSteps: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            step(
                1, done: !browsers.isEmpty, "Connect your browser",
                browsers.isEmpty ? "Install Keylet's extension and pair it with this app." : "\(browserNames) is connected.")
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
                step(
                    2, done: false, "Turn off your browser's own saving",
                    "Keylet can't change this for you. Paste the address in a new tab and switch off saving passwords.")
                ForEach(BrowserSavingPage.all) { page in
                    HStack(spacing: KeyletTokens.Spacing.sm) {
                        Text(page.browser).keyletType(KeyletTokens.Typography.title)
                        Spacer(minLength: 0)
                        Text(page.address).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                            .lineLimit(1).truncationMode(.middle)
                        Button { copy(page.address) } label: { Image(systemName: "doc.on.doc") }
                            .buttonStyle(KeyletIconButtonStyle(compact: true))
                            .help("Copy address")
                            .accessibilityLabel("Copy \(page.browser) address")
                    }
                    .padding(.leading, KeyletTokens.Spacing.xl)
                }
            }
            step(
                3, done: false, "Safari and other Mac apps",
                "Needs a Keylet AutoFill extension for the Mac, which isn't available yet.")
        }
    }

    /// A numbered step. Only a step Keylet can see is finished gets the check; the others stay numbered, because they
    /// happen outside Keylet and it can't know.
    private func step(_ number: Int, done: Bool, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .top, spacing: KeyletTokens.Spacing.sm) {
            Image(systemName: done ? "checkmark.circle.fill" : "\(number).circle")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(done ? AnyShapeStyle(KeyletTokens.Colors.ok) : AnyShapeStyle(KeyletInk2()))
                .accessibilityLabel(done ? "Step \(number), done" : "Step \(number)")
            VStack(alignment: .leading, spacing: 1) {
                Text(title).keyletType(KeyletTokens.Typography.title)
                Text(detail).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    // Blocked websites

    private var blockedEditor: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            HStack(spacing: KeyletTokens.Spacing.sm) {
                TextField("example.com", text: $draft)
                    .textFieldStyle(.plain)
                    .keyletType(KeyletTokens.Typography.input)
                    .focused($draftFocused)
                    .autocorrectionDisabled()
                    .onSubmit(addDraft)
                    .keyletField(focused: draftFocused)
                    .accessibilityLabel("Website to block")
                    .accessibilityIdentifier("settings.blocked.field")
                SettingsActionButton(title: "Block", identifier: "settings.blocked.add", action: addDraft)
                    .disabled(draft.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            if let problem {
                Text(problem).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
            }
            ForEach(model.settings.blockedSites, id: \.self) { site in
                HStack(spacing: KeyletTokens.Spacing.sm) {
                    Text(site).keyletType(KeyletTokens.Typography.body).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 0)
                    Button { remove(site) } label: { Image(systemName: "xmark") }
                        .buttonStyle(KeyletIconButtonStyle(compact: true))
                        .help("Allow \(site) again")
                        .accessibilityLabel("Stop blocking \(site)")
                }
            }
            Text("Includes subdomains. No key icon, no list and no save offers there.")
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func addDraft() {
        let current = model.settings.blockedSites
        guard let next = BlockedSites.adding(draft, to: current) else {
            problem = current.count >= BlockedSites.limit ? "That's the most Keylet can hold." : "Enter a website, like example.com."
            return
        }
        if next == current {
            problem = "Already blocked."
            return
        }
        problem = nil
        draft = ""
        model.settings.blockedSites = next
    }

    private func remove(_ site: String) {
        model.settings.blockedSites = model.settings.blockedSites.filter { $0 != site }
    }

    // Paired browsers

    @ViewBuilder private var browsersRows: some View {
        if browsers.isEmpty {
            SettingsRow(
                symbol: "globe", hue: SettingsHue.teal, title: "Browsers", detail: "None connected yet.")
                .accessibilityIdentifier("settings.browser.empty")
        } else {
            ForEach(browsers, id: \.pub) { b in
                let row = PairedBrowserCopy.detail(b, needsUpdate: needsUpdate.contains(b.pub))
                SettingsRow(symbol: "globe", hue: SettingsHue.teal, title: b.name, detail: row.text, warn: row.warn) {
                    SettingsActionButton(title: "Remove", identifier: "settings.browser.remove") { removeBrowser(b) }
                        .accessibilityLabel("Remove \(b.name)")
                }
            }
        }
    }

    private func reload() async {
        browsers = await model.extensionBridge?.pairedBrowsers() ?? []
        needsUpdate = await model.extensionBridge?.browsersNeedingUpdate() ?? []
    }

    private func removeBrowser(_ b: PairedBrowser) {
        Task {
            await model.extensionBridge?.removePaired(pub: b.pub)
            await reload()
        }
    }
}

/// Where each browser keeps its own password saving. A browser's internal pages can't be opened from another app,
/// so Settings shows the address to paste.
struct BrowserSavingPage: Identifiable, Equatable {
    let browser: String
    let address: String
    var id: String { browser }

    static let all = [
        BrowserSavingPage(browser: "Chrome", address: "chrome://password-manager/settings"),
        BrowserSavingPage(browser: "Edge", address: "edge://settings/passwords"),
        BrowserSavingPage(browser: "Brave", address: "brave://settings/passwords"),
        BrowserSavingPage(browser: "Firefox", address: "about:preferences#privacy"),
    ]
}

// MARK: - Vault protection

/// "Vault protection" (ADR 0013 3e): Upgrade vault protection, Reset vault keys, the paused and admin-key
/// warnings, the new Recovery Kit prompt, the "removed automatically" notice and the 90-day countdown.
private struct VaultProtectionSettings: View {
    let model: AppModel
    @Environment(\.openVaultWindow) private var openVaultWindow
    @State private var mode: VaultProtectionMode?
    @State private var kitAfterFlow = false
    @State private var askingEarlier = false
    @State private var reviewingUnknown = false

    var body: some View {
        let items = model.protectionItems(names: model.deviceNames)
        Group {
            if !items.isEmpty {
                SettingsCard(title: "Vault protection") {
                    ForEach(items) { item in
                        SettingsRow(
                            symbol: item.symbol, hue: item.warn ? SettingsHue.amber : SettingsHue.indigo,
                            title: item.title, detail: item.detail, warn: item.warn
                        ) {
                            if let secondary = item.secondary, let title = item.secondaryTitle {
                                SettingsActionButton(title: title, identifier: "settings.protection.\(item.id).dismiss") {
                                    perform(secondary)
                                }
                            }
                            if let action = item.action, let title = item.actionTitle {
                                SettingsActionButton(title: title, identifier: "settings.protection.\(item.id)") {
                                    perform(action)
                                }
                                .disabled(model.isWorking)
                            }
                        }
                    }
                }
            }
        }
        .sheet(item: $mode, onDismiss: {
            if kitAfterFlow { kitAfterFlow = false; openKit() }
        }) { m in
            VaultProtectionSheet(model: model, mode: m, close: { mode = nil }) {
                kitAfterFlow = true
                mode = nil
            }
            .frame(minWidth: 440, minHeight: 380)
            .tint(KeyletTokens.Colors.lining)
        }
        .sheet(isPresented: $askingEarlier) {
            EarlierPasswordSheet(model: model) { askingEarlier = false }
                .frame(minWidth: 440, minHeight: 380)
                .tint(KeyletTokens.Colors.lining)
        }
        .sheet(isPresented: $reviewingUnknown) {
            UnknownInviteesSheet(model: model) { reviewingUnknown = false }
                .frame(minWidth: 440, minHeight: 380)
                .tint(KeyletTokens.Colors.lining)
        }
        .onChange(of: model.sessionID) {
            mode = nil; kitAfterFlow = false; askingEarlier = false; reviewingUnknown = false
        }
    }

    private func perform(_ action: VaultProtectionItem.Action) {
        switch action {
        case .upgrade: mode = .upgrade
        case .reset: mode = .reset
        case .newKit: openKit()
        case .dismissRemoved: model.dismissRemovedNotice()
        case .earlierPassword: askingEarlier = true
        case .dismissEarlier: model.dismissEarlierPassword()
        case .changePassword:
            model.dismissPasswordChangeSuggestion()
            model.changePasswordRequested = true
            openVaultWindow()
        case .dismissPasswordChange: model.dismissPasswordChangeSuggestion()
        case .unknownInvitees: reviewingUnknown = true
        }
    }

    /// The kit opens in the vault window, like the other Recovery Kit screens (it has the print panel).
    private func openKit() {
        model.recoveryKitRequest = .chain
        openVaultWindow()
    }
}

// MARK: - Devices

private struct DevicesSettings: View {
    let model: AppModel
    @Environment(\.openDevices) private var pocketDevices
    @Environment(\.openVaultWindow) private var openVaultWindow

    private var count: Int { model.devices.count }

    /// The Pocket opens its sibling Devices sheet; the Settings window opens the vault window's Devices page.
    private var openDevices: (@MainActor () -> Void)? {
        if let pocketDevices { return pocketDevices }
        let openVaultWindow = openVaultWindow
        return {
            model.devicesPageRequested = true
            openVaultWindow()
        }
    }

    var body: some View {
        SettingsCard(title: "Devices") {
            SettingsRow(
                symbol: "laptopcomputer.and.iphone", hue: SettingsHue.green, title: "Your devices",
                detail: detail
            ) {
                if let openDevices {
                    SettingsActionButton(title: "Manage", identifier: "settings.devices", action: openDevices)
                }
            }
        }
    }

    private var detail: String {
        let countText = model.phase == .unlocked && count > 0 ? "\(count) \(count == 1 ? "device" : "devices"). " : ""
        return openDevices == nil ? countText + "Manage them from Keylet's menu bar panel." : countText + "Add one, or remove a lost one."
    }
}

// MARK: - Appearance

private struct AppearanceSettings: View {
    let model: AppModel

    var body: some View {
        SettingsCard(title: "Appearance") {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                HStack(spacing: KeyletTokens.Spacing.md) {
                    SettingsTile(symbol: "photo", hue: SettingsHue.purple)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Website icons").keyletType(KeyletTokens.Typography.title)
                        Text("Each site's own icon, kept encrypted on this Mac. Never from a favicon service.")
                            .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                }
                HStack(spacing: KeyletTokens.Spacing.md) {
                    IconStylePreview(title: "Letters", icons: false, selected: !model.settings.showSiteIcons) {
                        model.setShowSiteIcons(false)
                    }
                    IconStylePreview(title: "Site icons", icons: true, selected: model.settings.showSiteIcons) {
                        model.setShowSiteIcons(true)
                    }
                }
            }
            .padding(KeyletTokens.Spacing.md)
            .accessibilityElement(children: .contain)
        }
    }
}

/// A sample row in one of the two icon styles; clicking it picks the style.
private struct IconStylePreview: View {
    let title: String
    let icons: Bool
    let selected: Bool
    let action: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Button(action: action) {
            VStack(spacing: KeyletTokens.Spacing.sm) {
                VStack(spacing: 2) {
                    sample("Bank", "person@mail.com", hue: KeyletTokens.Monogram.blue, symbol: "building.columns")
                    sample("Shop", "person@mail.com", hue: KeyletTokens.Monogram.orange, symbol: "bag")
                }
                HStack(spacing: 4) {
                    if selected { Image(systemName: "checkmark").font(.system(size: 11, weight: .bold)) }
                    Text(title).keyletType(KeyletTokens.Typography.title)
                }
                .foregroundStyle(selected ? AnyShapeStyle(KeyletTokens.Colors.ink) : AnyShapeStyle(KeyletInk2()))
            }
            .padding(KeyletTokens.Spacing.sm)
            .frame(maxWidth: .infinity)
            .background(KeyletTokens.Colors.paper, in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.button, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: KeyletTokens.Radii.button, style: .continuous)
                    .strokeBorder(selected ? AnyShapeStyle(KeyletTokens.Colors.lining) : AnyShapeStyle(KeyletHairline()),
                                  lineWidth: selected ? 2 : 1)
            }
            .animation(reduceMotion ? nil : .keylet(0.15), value: selected)
            .contentShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.button, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title == "Letters" ? "Letters" : "Website icons")
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        .accessibilityIdentifier(icons ? "settings.showSiteIcons" : "settings.showLetters")
    }

    private func sample(_ name: String, _ account: String, hue: Color, symbol: String) -> some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            let radius = 24 * KeyletTokens.Monogram.radiusRatio
            ZStack {
                if icons {
                    RoundedRectangle(cornerRadius: radius, style: .continuous).fill(Color.white)
                        .overlay(RoundedRectangle(cornerRadius: radius, style: .continuous).strokeBorder(Color.black.opacity(0.12), lineWidth: 1))
                    Image(systemName: symbol).font(.system(size: 12, weight: .medium)).foregroundStyle(hue)
                } else {
                    RoundedRectangle(cornerRadius: radius, style: .continuous).fill(hue)
                    Text(String(name.prefix(1)))
                        .font(.system(size: 11, weight: .semibold, design: .rounded))
                        .foregroundStyle(KeyletTokens.Monogram.text)
                }
            }
            .frame(width: 24, height: 24)
            VStack(alignment: .leading, spacing: 0) {
                Text(name).font(.system(size: 11.5, weight: .semibold)).foregroundStyle(KeyletTokens.Colors.ink)
                Text(account).font(.system(size: 10.5)).foregroundStyle(KeyletInk2()).lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .accessibilityHidden(true)
    }
}

// MARK: - Advanced

private struct AdvancedSettings: View {
    let model: AppModel
    @Environment(\.openVaultWindow) private var openVaultWindow
    @State private var draft = ""
    @State private var problem: String?
    @FocusState private var focused: Bool

    var body: some View {
        SettingsCard(title: "Advanced") {
            VStack(spacing: 0) {
                SettingsRow(
                    symbol: "arrow.triangle.2.circlepath", hue: SettingsHue.blue, title: "Keylet Sync",
                    detail: problem
                        ?? (model.syncServer == nil ? "Add your own server to sync over the internet." : nil),
                    warn: problem != nil
                ) {
                    SettingsActionButton(title: "Sync Now", identifier: "sync.now") { Task { await model.syncNow() } }
                        .disabled(model.syncServer == nil || model.phase != .unlocked || model.syncStatus == .syncing)
                }
                SettingsDrawer {
                    TextField("https://sync.example.com", text: $draft)
                        .textFieldStyle(.plain)
                        .keyletType(KeyletTokens.Typography.input)
                        .focused($focused)
                        .autocorrectionDisabled()
                        .onSubmit(commit)
                        .keyletField(focused: focused)
                        .accessibilityLabel("Keylet Sync server")
                        .accessibilityIdentifier("sync.server")
                    if model.syncServer != nil {
                        TimelineView(.periodic(from: .now, by: 30)) { context in
                            Text(SyncStatusText.detail(model.syncStatus, now: context.date))
                                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                                .fixedSize(horizontal: false, vertical: true)
                                .accessibilityIdentifier("sync.status")
                        }
                    }
                }
            }
            SettingsRow(symbol: "square.and.arrow.down", hue: SettingsHue.green, title: "Import", detail: "From another password manager.") {
                SettingsActionButton(title: "Import…", identifier: "settings.import") {
                    model.importRequested = true
                    openVaultWindow()
                }
                .disabled(!model.canImport)
            }
            SettingsRow(symbol: "square.and.arrow.up", hue: SettingsHue.orange, title: "Export", detail: "A copy of your vault.") {
                SettingsActionButton(title: "Export…", identifier: "settings.export") {
                    model.exportRequested = true
                    openVaultWindow()
                }
                .disabled(model.phase != .unlocked)
            }
        }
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
#endif

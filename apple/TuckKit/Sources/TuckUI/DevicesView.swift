import SwiftUI
import TuckKit

/// The words and symbols for the device list, kept pure so they can be tested.
enum DeviceCopy {
    static let unnamed = "Unnamed device"
    static let removedConfirmation = "Removed. Your other devices get the change when they next sync."
    static let pairingNote = "Pairing a new phone or computer arrives in a later update."
    static let readOnlyNote = "This device can't make changes, so it can't remove other devices."
    static let removeBody = "It stops getting your new changes. What's already on it stays there, so if it was lost or stolen, change your most important passwords."

    /// "2 of 3 up to date" across active devices (this one counts as up to date), or "Only this device".
    static func summary(_ devices: [DeviceSummary]) -> String {
        let active = devices.filter { $0.status == .active }
        guard active.count > 1 else { return "Only this device" }
        let current = active.filter { $0.isThisDevice || $0.upToDate }.count
        return "\(current) of \(active.count) up to date"
    }

    static func symbol(platform: String?) -> String {
        switch platform {
        case "macOS": "laptopcomputer"
        case "iOS": "iphone"
        case "iPadOS": "ipad"
        default: "desktopcomputer"
        }
    }

    static func name(_ d: DeviceSummary) -> String {
        if let n = d.name, !n.isEmpty { return n }
        return d.isThisDevice ? DeviceInfo.name : unnamed
    }

    static func platform(_ d: DeviceSummary) -> String {
        if let p = d.platform, !p.isEmpty { return p }
        return d.isThisDevice ? DeviceMeta.current.platform : "Device"
    }

    static func status(_ d: DeviceSummary) -> String {
        switch d.status {
        case .removed: "Removed"
        case .lost: "Lost"
        case .active: d.isThisDevice ? "This device" : (d.upToDate ? "Up to date" : "Waiting to sync")
        }
    }

    static func warnings(_ d: DeviceSummary) -> [String] {
        var out: [String] = []
        if d.clockDrift { out.append("Its clock looks wrong") }
        if d.equivocation { out.append("Sent conflicting changes") }
        if !d.trusted { out.append("Couldn't be verified") }
        return out
    }

    static func accessibilityValue(_ d: DeviceSummary) -> String {
        ([platform(d), status(d)] + warnings(d)).joined(separator: ", ")
    }
}

/// Settings > Devices on both platforms: who has the vault, who is up to date, and removing a lost or retired one.
struct DevicesView: View {
    let model: AppModel
    /// The Mac Pocket's tighter layout.
    var compact = false

    @State private var showRemoved = false
    @State private var removing: DeviceSummary?
    @State private var confirmation: String?

    private var thisDevice: DeviceSummary? { model.devices.first(where: \.isThisDevice) }
    private var others: [DeviceSummary] { model.devices.filter { !$0.isThisDevice && $0.status == .active } }
    private var removed: [DeviceSummary] { model.devices.filter { !$0.isThisDevice && $0.status != .active } }

    var body: some View {
        content
            .task { await model.refreshDevices() }
            .onChange(of: model.sessionID) { removing = nil; confirmation = nil }
            .onDisappear { confirmation = nil }
            #if os(iOS)
            .sheet(item: $removing) { device in
                RemoveDeviceSheet(model: model, device: device, cancel: { removing = nil }, done: didRemove)
            }
            #endif
    }

    private func didRemove() {
        removing = nil
        confirmation = DeviceCopy.removedConfirmation
    }

    private func startRemoving(_ d: DeviceSummary) {
        confirmation = nil
        removing = d
    }

    private func canRemove(_ d: DeviceSummary) -> Bool {
        model.canEdit && !d.isThisDevice && d.status == .active
    }

    // MARK: Layout

    #if os(iOS)
    private var content: some View {
        List {
            Section {
                summaryLine
                confirmationLine
            }
            .listRowBackground(Color.clear)
            Section {
                if let thisDevice { row(thisDevice) }
            } header: { sectionHeader("This device") }
            if !others.isEmpty {
                Section { ForEach(others) { row($0) } } header: { sectionHeader("Other devices") }
            }
            if !removed.isEmpty {
                Section {
                    DisclosureGroup("Removed (\(removed.count))", isExpanded: $showRemoved) {
                        ForEach(removed) { row($0) }
                    }
                }
            }
            Section { footer }.listRowBackground(Color.clear)
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(TuckTokens.Colors.paper)
    }

    /// The system header grey fails contrast on paper; ink-2 is the checked pair.
    private func sectionHeader(_ title: String) -> some View {
        Text(title).tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
    }
    #else
    /// The Pocket is a panel that closes when another window takes focus, so a real sheet would vanish on the first
    /// click into it. The remove step shows in place instead, like the Pocket's other screens.
    @ViewBuilder private var content: some View {
        if let removing {
            RemoveDeviceSheet(model: model, device: removing, cancel: { self.removing = nil }, done: didRemove)
        } else {
            list
        }
    }

    private var list: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
                summaryLine
                confirmationLine
                if let thisDevice { section("This device") { row(thisDevice) } }
                if !others.isEmpty {
                    section("Other devices") { ForEach(others) { row($0) } }
                }
                if !removed.isEmpty {
                    DisclosureGroup("Removed (\(removed.count))", isExpanded: $showRemoved) {
                        VStack(spacing: TuckTokens.Spacing.xs) { ForEach(removed) { row($0) } }
                            .padding(.top, TuckTokens.Spacing.xs)
                    }
                    .tuckType(TuckTokens.Typography.title)
                }
                footer
            }
            .padding(.horizontal, TuckTokens.Spacing.lg)
            .padding(.bottom, TuckTokens.Spacing.lg)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func section<Content: View>(_ title: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.xs) {
            Text(title).tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
                .accessibilityAddTraits(.isHeader)
            content()
        }
    }
    #endif

    private var summaryLine: some View {
        Text(DeviceCopy.summary(model.devices))
            .tuckType(TuckTokens.Typography.title)
            .accessibilityIdentifier("devices.summary")
    }

    @ViewBuilder private var confirmationLine: some View {
        if let confirmation {
            Text(confirmation)
                .tuckType(TuckTokens.Typography.body)
                .foregroundStyle(TuckTokens.Colors.ok)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("devices.removed")
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.sm) {
            Button { } label: { Label("Add a device", systemImage: "plus") }
                .buttonStyle(TuckButtonStyle())
                .disabled(true)
            Text(DeviceCopy.pairingNote)
                .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)
            if !model.canEdit {
                Text(DeviceCopy.readOnlyNote)
                    .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    // MARK: Row

    @ViewBuilder private func row(_ d: DeviceSummary) -> some View {
        let base = DeviceRow(device: d, compact: compact)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(DeviceCopy.name(d))
            .accessibilityValue(DeviceCopy.accessibilityValue(d))
            #if os(macOS)
            // A bare element has no AppKit role there: VoiceOver and the audit see a nameless type, and the value drops.
            .accessibilityAddTraits(.isStaticText)
            #endif
        if canRemove(d) {
            #if os(iOS)
            // Swipe or long-press, as on the vault list. VoiceOver gets the swipe action, so no explicit one (it would show twice).
            // No destructive role on the swipe button: List then animates the row out as deleted, and since the row
            // stays until the sheet confirms, UICollectionView traps on the item count. Red tint looks the same.
            base
                .contextMenu { Button("Remove…", role: .destructive) { startRemoving(d) } }
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                    Button("Remove…") { startRemoving(d) }.tint(.red)
                }
            #else
            // No swipe on the Mac: the explicit action is the one; the context menu is mouse-only.
            base
                .contextMenu { Button("Remove…", role: .destructive) { startRemoving(d) } }
                .accessibilityAction(named: "Remove…") { startRemoving(d) }
            #endif
        } else {
            base
        }
    }
}

/// One device: avatar with a status dot, name, "<platform> · <status>" and any warnings.
private struct DeviceRow: View {
    let device: DeviceSummary
    let compact: Bool

    private var warnings: [String] { DeviceCopy.warnings(device) }

    var body: some View {
        HStack(spacing: TuckTokens.Spacing.md) {
            avatar
            VStack(alignment: .leading, spacing: 2) {
                Text(DeviceCopy.name(device)).tuckType(TuckTokens.Typography.title)
                Text("\(DeviceCopy.platform(device)) · \(DeviceCopy.status(device))")
                    .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                ForEach(warnings, id: \.self) { w in
                    Text(w).tuckType(TuckTokens.Typography.body).foregroundStyle(TuckTokens.Colors.warn)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(compact ? TuckTokens.Spacing.sm : 0)
        .frame(maxWidth: .infinity, alignment: .leading)
        .frame(minHeight: TuckMetrics.rowMonogram)
        #if os(macOS)
        .padding(.horizontal, TuckTokens.Spacing.xs)
        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.row, style: .continuous))
        #endif
        .contentShape(Rectangle())
    }

    private var avatar: some View {
        let size = TuckTokens.Layout.deviceAvatar
        return Image(systemName: DeviceCopy.symbol(platform: DeviceCopy.platform(device)))
            .font(.system(size: 12))
            .foregroundStyle(TuckTokens.Colors.ink)
            .frame(width: size, height: size)
            .background(Circle().fill(TuckTokens.Fills.avatarRing))
            .overlay(Circle().strokeBorder(TuckHairline(), lineWidth: 1))
            .overlay(alignment: .bottomTrailing) { statusDot.offset(x: 2, y: 2) }
            .accessibilityHidden(true)
    }

    /// Filled OK = up to date, hollow OK ring = waiting to sync, Warn = a warning. Removed devices get none.
    @ViewBuilder private var statusDot: some View {
        if device.status == .active {
            if !warnings.isEmpty {
                Circle().fill(TuckTokens.Colors.warn).frame(width: 8, height: 8)
            } else if device.isThisDevice || device.upToDate {
                Circle().fill(TuckTokens.Colors.ok).frame(width: 8, height: 8)
            } else {
                Circle().fill(TuckTokens.Colors.paper).frame(width: 8, height: 8)
                    .overlay(Circle().strokeBorder(TuckTokens.Colors.ok, lineWidth: 1.5))
            }
        }
    }
}

/// "Remove <name>?": why, a master-password check, then the removal and key rotation.
/// A sheet on iOS; on the Mac it replaces the list inside the Pocket.
struct RemoveDeviceSheet: View {
    let model: AppModel
    let device: DeviceSummary
    let cancel: () -> Void
    let done: () -> Void

    @State private var lost = false
    @State private var password = ""
    @FocusState private var focused: Bool

    private var canSubmit: Bool { !password.isEmpty && !model.isWorking }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: TuckTokens.Spacing.md) {
                Text("Remove \(DeviceCopy.name(device))?")
                    .tuckType(TuckTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)

                Picker("Why", selection: $lost) {
                    Text("Replacing or retiring it").tag(false)
                    Text("Lost or stolen").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Why you're removing it")

                Text(DeviceCopy.removeBody)
                    .tuckType(TuckTokens.Typography.body)
                    .foregroundStyle(TuckInk2())
                    .fixedSize(horizontal: false, vertical: true)

                SecureField("Master password", text: $password)
                    .textFieldStyle(.plain)
                    .tuckType(TuckTokens.Typography.input)
                    .focused($focused)
                    .tuckField(focused: focused)
                    .disabled(model.isWorking)
                    .accessibilityLabel("Master password")
                    .accessibilityIdentifier("removeDevice.password")
                    .onSubmit { if canSubmit { submit() } }
                LockoutAware(model: model) { state in
                    LockoutNotice(state: state, error: model.errorMessage)
                }

                LockoutAware(model: model) { state in
                    AdaptiveButtonRow {
                        Button("Cancel", action: cancel).buttonStyle(TuckButtonStyle()).fixedSize()
                    } trailing: {
                        Button(role: .destructive, action: submit) {
                            if model.isWorking {
                                HStack(spacing: TuckTokens.Spacing.sm) {
                                    ProgressView().controlSize(.small)
                                    Text("Removing…")
                                }
                            } else if case .waiting(let seconds) = state {
                                Text("Try again in \(seconds) s")
                            } else {
                                Text("Remove Device")
                            }
                        }
                        .tuckPrimaryButton()
                        .disabled(!canSubmit || state.isWaiting)
                        .accessibilityIdentifier("removeDevice.submit")
                    }
                }
            }
            #if os(iOS)
            .padding(TuckTokens.Spacing.xl)
            #else
            .padding(.horizontal, TuckTokens.Spacing.lg)
            .padding(.bottom, TuckTokens.Spacing.lg)
            #endif
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .task { model.clearError(); focused = true }
        .onChange(of: model.sessionID) { password = ""; cancel() }
        .onDisappear { password = "" }
        #if os(iOS)
        .background(TuckTokens.Colors.paper)
        .presentationDetents([.medium, .large])
        #endif
    }

    private func submit() {
        guard canSubmit, model.remainingLockout() == 0 else { return }
        let (pw, wasLost, id) = (password, lost, device.id)
        Task {
            if await model.removeDevice(id: id, password: pw, lost: wasLost) {
                password = ""
                done()
            } else {
                focused = true
            }
        }
    }
}

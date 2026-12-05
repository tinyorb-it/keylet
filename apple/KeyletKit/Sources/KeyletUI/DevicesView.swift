import SwiftUI
import KeyletKit

/// The words and symbols for the device list, kept pure so they can be tested.
enum DeviceCopy {
    static let unnamed = "Unnamed device"
    static let removedConfirmation = "Removed. Your other devices get the change when they next sync."
    static let addDeviceTitle = "Add a device"
    static let addDeviceBody = "A new phone or computer joins over your home or office network with a six-word code. This device can't start that pairing yet, so for now add this vault from a device that can, and it will appear here when it syncs."
    static let addDeviceSteps = [
        "Open Keylet on the new device and choose to join an existing vault.",
        "Keep both devices on the same network.",
        "Enter the six-word code the vault shows, then confirm the pictures match.",
    ]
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

    static func accessibilityValue(_ d: DeviceSummary, seen: String? = nil) -> String {
        ([platform(d), status(d)] + [seen].compactMap { $0 } + warnings(d)).joined(separator: ", ")
    }

    /// "Last seen 5 minutes ago" for another active device. `seen` is the last time this device saw it up to date.
    static func lastSeen(_ d: DeviceSummary, seen: Date?, now: Date = .now, locale: Locale = .current) -> String? {
        guard !d.isThisDevice, d.status == .active else { return nil }
        guard let seen else { return "Not seen yet" }
        guard now.timeIntervalSince(seen) >= 60 else { return "Last seen just now" }
        let f = RelativeDateTimeFormatter()
        f.locale = locale
        f.unitsStyle = .full
        return "Last seen \(f.localizedString(for: seen, relativeTo: now))"
    }
}

/// Settings > Devices on both platforms: who has the vault, who is up to date, and removing a lost or retired one.
struct DevicesView: View {
    let model: AppModel
    /// The Mac Pocket's tighter layout.
    var compact = false
    /// The vault window's Devices page: a title, a readable column and the Recovery Kit under the list.
    var page = false

    @State private var showRemoved = false
    @State private var removing: DeviceSummary?
    @State private var confirmation: String?

    private var thisDevice: DeviceSummary? { model.devices.first(where: \.isThisDevice) }
    private var others: [DeviceSummary] { model.devices.filter { !$0.isThisDevice && $0.status == .active } }
    private var removed: [DeviceSummary] { model.devices.filter { !$0.isThisDevice && $0.status != .active } }
    private var hues: [Data: Int] { DeviceCopy.hueIndices(model.devices) }

    var body: some View {
        content
            .task { await model.refreshDevices() }
            .onChange(of: model.sessionID) { removing = nil; confirmation = nil }
            .onDisappear { confirmation = nil; model.endAddDevice() }
            #if os(iOS)
            .sheet(item: $removing) { device in
                RemoveDeviceSheet(model: model, device: device, cancel: { removing = nil }, done: didRemove)
            }
            .sheet(isPresented: Binding(get: { model.addDeviceRequested }, set: { if !$0 { model.endAddDevice() } })) {
                AddDeviceStep(done: model.endAddDevice)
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
                constellation
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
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
        .background(KeyletTokens.Colors.paper)
    }

    /// The system header grey fails contrast on paper; ink-2 is the checked pair.
    private func sectionHeader(_ title: String) -> some View {
        Text(title).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
    }
    #else
    /// The Pocket is a panel that closes when another window takes focus, so a real sheet would vanish on the first
    /// click into it. The remove step shows in place instead, like the Pocket's other screens.
    @ViewBuilder private var content: some View {
        if let removing {
            RemoveDeviceSheet(model: model, device: removing, page: page, cancel: { self.removing = nil }, done: didRemove)
        } else if let flow = model.addDevice {
            AddDeviceFlowView(model: model, flow: flow, page: page, close: model.endAddDevice)
        } else {
            list
        }
    }

    private var list: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                if page {
                    Text("Devices")
                        .keyletType(KeyletTokens.Typography.display)
                        .accessibilityAddTraits(.isHeader)
                        .accessibilityIdentifier("devices.title")
                }
                constellation
                summaryLine
                confirmationLine
                if let thisDevice { section("This device") { row(thisDevice) } }
                if !others.isEmpty {
                    section("Other devices") { ForEach(others) { row($0) } }
                }
                if !removed.isEmpty {
                    DisclosureGroup("Removed (\(removed.count))", isExpanded: $showRemoved) {
                        VStack(spacing: KeyletTokens.Spacing.xs) { ForEach(removed) { row($0) } }
                            .padding(.top, KeyletTokens.Spacing.xs)
                    }
                    .keyletType(KeyletTokens.Typography.title)
                }
                footer
                if page { RecoveryKitSection(model: model) }
            }
            .padding(.horizontal, page ? KeyletTokens.Spacing.xl : KeyletTokens.Spacing.lg)
            .padding(.vertical, page ? KeyletTokens.Spacing.xl : 0)
            .padding(.bottom, page ? 0 : KeyletTokens.Spacing.lg)
            .frame(maxWidth: page ? 520 : .infinity, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func section<Content: View>(_ title: String, @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.xs) {
            Text(title).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .accessibilityAddTraits(.isHeader)
            content()
        }
    }
    #endif

    private var constellation: some View {
        DeviceConstellation(thisDevice: thisDevice, others: others, hues: hues, compact: compact)
    }

    private var summaryLine: some View {
        Text(DeviceCopy.summary(model.devices))
            .keyletType(KeyletTokens.Typography.title)
            .frame(maxWidth: .infinity)
            .multilineTextAlignment(.center)
            .accessibilityIdentifier("devices.summary")
    }

    @ViewBuilder private var confirmationLine: some View {
        if let confirmation {
            Text(confirmation)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletTokens.Colors.ok)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("devices.removed")
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Button(action: model.beginAddDevice) { Label(DeviceCopy.addDeviceTitle, systemImage: "plus") }
                .buttonStyle(KeyletButtonStyle())
                .disabled(!model.canEdit)
                .accessibilityIdentifier("devices.add")
            if !model.canEdit {
                Text(DeviceCopy.readOnlyNote)
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    // MARK: Row

    @ViewBuilder private func row(_ d: DeviceSummary) -> some View {
        let seen = DeviceCopy.lastSeen(d, seen: model.devicesLastSeen[d.id])
        let base = DeviceRow(device: d, compact: compact || page, hue: hues[d.id], seen: seen)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(DeviceCopy.name(d))
            .accessibilityValue(DeviceCopy.accessibilityValue(d, seen: seen))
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

/// One device: avatar with a status badge, name, "<platform> · <status>" and any warnings.
private struct DeviceRow: View {
    let device: DeviceSummary
    let compact: Bool
    let hue: Int?
    var seen: String?

    private var warnings: [String] { DeviceCopy.warnings(device) }

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            avatar
            VStack(alignment: .leading, spacing: 2) {
                Text(DeviceCopy.name(device)).keyletType(KeyletTokens.Typography.title)
                Text("\(DeviceCopy.platform(device)) · \(DeviceCopy.status(device))")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                if let seen {
                    Text(seen).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                }
                ForEach(warnings, id: \.self) { w in
                    Text(w).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(compact ? KeyletTokens.Spacing.sm : 0)
        .frame(maxWidth: .infinity, alignment: .leading)
        .frame(minHeight: KeyletMetrics.rowMonogram)
        #if os(macOS)
        .padding(.horizontal, KeyletTokens.Spacing.xs)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous))
        #endif
        .contentShape(Rectangle())
    }

    /// Same hue and badge as the picture; removed devices stay neutral and badge-less.
    private var avatar: some View {
        DeviceAvatar(device: device, size: KeyletTokens.Layout.deviceAvatar, badge: 10, hue: hue)
    }
}

/// What "Add a device" shows. A sheet on iOS; on the Mac it replaces the list inside the Pocket.
struct AddDeviceStep: View {
    let done: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text(DeviceCopy.addDeviceTitle)
                    .keyletType(KeyletTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityIdentifier("addDevice.title")
                Text(DeviceCopy.addDeviceBody)
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: KeyletTokens.Spacing.xs) {
                    ForEach(Array(DeviceCopy.addDeviceSteps.enumerated()), id: \.offset) { i, step in
                        Text("\(i + 1). \(step)")
                            .keyletType(KeyletTokens.Typography.body)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Button("Done", action: done)
                    .keyletPrimaryButton()
                    .accessibilityIdentifier("addDevice.done")
            }
            #if os(iOS)
            .padding(KeyletTokens.Spacing.xl)
            #else
            .padding(.horizontal, KeyletTokens.Spacing.lg)
            .padding(.bottom, KeyletTokens.Spacing.lg)
            #endif
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        #if os(iOS)
        .background(KeyletTokens.Colors.paper)
        .presentationDetents([.medium, .large])
        #endif
    }
}

/// "Remove <name>?": why, a master-password check, then the removal and key rotation.
/// A sheet on iOS; on the Mac it replaces the list inside the Pocket.
struct RemoveDeviceSheet: View {
    let model: AppModel
    let device: DeviceSummary
    /// In the vault window's Devices page: the same readable column as the list.
    var page = false
    let cancel: () -> Void
    let done: () -> Void

    @State private var lost = false
    @State private var password = ""
    @FocusState private var focused: Bool

    private var canSubmit: Bool { !password.isEmpty && !model.isWorking }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
                Text("Remove \(DeviceCopy.name(device))?")
                    .keyletType(KeyletTokens.Typography.headline)
                    .accessibilityAddTraits(.isHeader)

                Picker("Why", selection: $lost) {
                    Text("Replacing or retiring it").tag(false)
                    Text("Lost or stolen").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .accessibilityLabel("Why you're removing it")

                Text(DeviceCopy.removeBody)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)

                SecureField("Master password", text: $password)
                    .textFieldStyle(.plain)
                    .keyletType(KeyletTokens.Typography.input)
                    .focused($focused)
                    .keyletField(focused: focused)
                    .disabled(model.isWorking)
                    .accessibilityLabel("Master password")
                    .accessibilityIdentifier("removeDevice.password")
                    .onSubmit { if canSubmit { submit() } }
                LockoutAware(model: model) { state in
                    LockoutNotice(state: state, error: model.errorMessage)
                }

                LockoutAware(model: model) { state in
                    AdaptiveButtonRow {
                        Button("Cancel", action: cancel).buttonStyle(KeyletButtonStyle()).fixedSize()
                    } trailing: {
                        Button(role: .destructive, action: submit) {
                            if model.isWorking {
                                HStack(spacing: KeyletTokens.Spacing.sm) {
                                    ProgressView().controlSize(.small)
                                    Text("Removing…")
                                }
                            } else if case .waiting(let seconds) = state {
                                Text("Try again in \(seconds) s")
                            } else {
                                Text("Remove Device")
                            }
                        }
                        .keyletPrimaryButton()
                        .disabled(!canSubmit || state.isWaiting)
                        .accessibilityIdentifier("removeDevice.submit")
                    }
                }
            }
            #if os(iOS)
            .padding(KeyletTokens.Spacing.xl)
            #else
            .padding(.horizontal, page ? KeyletTokens.Spacing.xl : KeyletTokens.Spacing.lg)
            .padding(.top, page ? KeyletTokens.Spacing.xl : 0)
            .padding(.bottom, KeyletTokens.Spacing.lg)
            .frame(maxWidth: page ? 520 : .infinity, alignment: .leading)
            #endif
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .task { model.clearError(); focused = true }
        .onChange(of: model.sessionID) { password = ""; cancel() }
        .onDisappear { password = "" }
        #if os(iOS)
        .background(KeyletTokens.Colors.paper)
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

import SwiftUI
import KeyletKit

/// The words and symbols for the device list, kept pure so they can be tested.
enum DeviceCopy {
    static let unnamed = "Unnamed device"
    static let removedConfirmation = "Removed. Your other devices get the change when they next sync."
    static let addDeviceTitle = "Add a device"
    static let addDeviceBody = "A new phone or computer joins over your home or office network with a six-word code. This device can't start that pairing yet. To use one vault on this device and your computer, go back and choose “Use another device's vault”."
    static let addDeviceSteps = [
        "Open Keylet on the new device and choose to join an existing vault.",
        "Keep both devices on the same network.",
        "Enter the six-word code the vault shows, then confirm the pictures match.",
    ]
    static let readOnlyNote = "This device can't make changes, so it can't remove other devices."
    static let removeBody = "It stops getting your new changes. What's already on it stays there, so if it was lost or stolen, change your most important passwords."
    static let wipedConfirmation = "Removed. Each device erases its copy the next time it's unlocked online."
    /// The offline limit, in one sentence (ADR 0008 §1, review: "the next time it is unlocked online").
    static let wipeBody = "They stop getting your changes now, and each one erases its vault, keys and quick unlock the next time it is unlocked online. A device that is never unlocked online again keeps what it already had, protected by your master password."
    static let wipeWord = "wipe"
    // A join or removal that broke off (ADR 0003 §9).
    static let unfinishedJoin = "Didn't finish joining. Remove it if you don't recognize it or didn't finish."
    static let unfinishedRemovalActive = "Removing this device didn't finish. Remove it again."
    static let unfinishedRemovalGone = "Removing this device didn't finish, so your vault key may be unchanged. If it was lost or stolen, change your master password and your most important passwords."
    static let unfinishedRemovalTitle = "Check your devices"
    static let unfinishedRemovalBody = "Keylet couldn't finish removing this device. Lock Keylet, unlock it and look at Devices again: if the device is still listed as one of your other devices, remove it again. If it was lost or stolen, change your master password and your most important passwords."
    static let unfinishedWipeBody = "Keylet couldn't finish removing these devices. Lock Keylet, unlock it and look at Devices again: if any of them is still listed as one of your other devices, remove it again. If one was lost or stolen, change your master password and your most important passwords."
    static let maybeAdded = "A device may have been added. Check the list below."

    /// What a device's row says about a join or removal that didn't finish; nil when nothing is open. The removal
    /// comes first: it is the one that needs doing.
    static func mark(_ d: DeviceSummary, unfinishedJoin join: Bool, unfinishedRemoval removal: Bool) -> String? {
        let active = d.status == .active
        if removal { return active ? unfinishedRemovalActive : unfinishedRemovalGone }
        return join && active ? unfinishedJoin : nil
    }

    static let cantReceiveLockAll = "Can't receive Lock all yet"

    /// The wipe sheet's title.
    static func wipeTitle(_ devices: [DeviceSummary]) -> String {
        devices.count == 1 ? "Remove and wipe \(name(devices[0]))?" : "Remove and wipe \(devices.count) devices?"
    }

    /// What to type to confirm: the device's name or "wipe" for one device, "wipe" for several.
    static func wipePrompt(_ devices: [DeviceSummary]) -> String {
        devices.count == 1
            ? "Type \u{201C}\(name(devices[0]))\u{201D} or \u{201C}\(wipeWord)\u{201D} to confirm"
            : "Type \u{201C}\(wipeWord)\u{201D} to confirm"
    }

    /// True when `typed` confirms the wipe: "wipe", or the one device's name (case and outer spaces ignored).
    static func wipeConfirmed(_ typed: String, devices: [DeviceSummary]) -> Bool {
        let t = typed.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !t.isEmpty, !devices.isEmpty else { return false }
        if t == wipeWord { return true }
        return devices.count == 1 && t == name(devices[0]).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// "2 of 3 up to date" across active devices (this one counts as up to date), or "Only this device".
    static func summary(_ devices: [DeviceSummary]) -> String {
        let active = devices.filter { $0.status == .active }
        guard active.count > 1 else { return "Only this device" }
        // Never a count that can't be right: some devices don't tell.
        guard active.allSatisfy({ $0.isThisDevice || $0.syncKnown }) else { return "\(active.count) devices" }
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
        switch (d.status, d.wipe) {
        case (_, .pending): "Removed \u{2014} wipe pending"
        case (_, .reported(let at)): "Device reported wiped on \(at.formatted(date: .abbreviated, time: .omitted))"
        case (.removed, _): "Removed"
        case (.lost, _): "Lost"
        case (.active, _) where d.isThisDevice: "This device"
        case (.active, _) where !d.syncKnown: "Sync status unknown"
        case (.active, _): d.upToDate ? "Up to date" : "Waiting to sync"
        }
    }

    /// Plain notes under a row (not warnings). "Can't receive Lock all yet" only with sync on: without it no device
    /// can, and saying so on every row would be noise.
    static func notes(_ d: DeviceSummary, syncOn: Bool) -> [String] {
        syncOn && d.status == .active && !d.isThisDevice && !d.receivesLockAll ? [cantReceiveLockAll] : []
    }

    static func warnings(_ d: DeviceSummary) -> [String] {
        var out: [String] = []
        if d.clockDrift { out.append("Its clock looks wrong") }
        if d.equivocation { out.append("Sent conflicting changes") }
        if !d.trusted { out.append("Couldn't be verified") }
        return out
    }

    static func accessibilityValue(
        _ d: DeviceSummary, seen: String? = nil, syncOn: Bool = false, mark: String? = nil
    ) -> String {
        ([platform(d), status(d)] + [mark].compactMap { $0 } + [seen].compactMap { $0 } + notes(d, syncOn: syncOn) + warnings(d))
            .joined(separator: ", ")
    }

    /// "Last seen 5 minutes ago" for another active device. `seen` is the last time this device saw it up to date,
    /// so a device whose sync status isn't known has none, rather than "Not seen yet".
    static func lastSeen(_ d: DeviceSummary, seen: Date?, now: Date = .now, locale: Locale = .current) -> String? {
        guard !d.isThisDevice, d.status == .active, d.syncKnown else { return nil }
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
    /// Multi-select for "Remove and wipe…".
    @State private var selecting = false
    @State private var selected: Set<Data> = []
    @State private var wiping: WipeRequest?
    @State private var movingVault = false
    @State private var restoringVault = false

    private var thisDevice: DeviceSummary? { model.devices.first(where: \.isThisDevice) }
    private var others: [DeviceSummary] { model.devices.filter { !$0.isThisDevice && $0.status == .active } }
    /// The "Other devices" section: also a device that is off the list while its removal may not have been saved.
    /// It must not disappear into the folded "Removed" group.
    private var listed: [DeviceSummary] {
        others + model.devices.filter { !$0.isThisDevice && $0.status != .active && model.unfinishedRemovals.contains($0.id) }
    }
    private var removed: [DeviceSummary] {
        model.devices.filter { !$0.isThisDevice && $0.status != .active && !model.unfinishedRemovals.contains($0.id) }
    }
    private var hues: [Data: Int] { DeviceCopy.hueIndices(model.devices) }

    var body: some View {
        content
            .task {
                await model.refreshDevices()
                await model.refreshPreviousVaults()
            }
            // A broken-off wipe can leave picked devices that are no longer active.
            .onChange(of: others.map(\.id)) { _, ids in selected.formIntersection(ids) }
            .onChange(of: model.sessionID) { removing = nil; confirmation = nil; wiping = nil; endSelecting() }
            .onDisappear { confirmation = nil; model.endAddDevice() }
            #if os(iOS)
            .sheet(item: $removing) { device in
                RemoveDeviceSheet(model: model, device: device, cancel: { removing = nil }, done: didRemove)
            }
            .sheet(item: $wiping) { request in
                WipeDevicesSheet(model: model, devices: request.devices, cancel: { wiping = nil }, done: didWipe)
            }
            .sheet(isPresented: Binding(get: { model.addDeviceRequested }, set: { if !$0 { model.endAddDevice() } })) {
                AddDeviceStep(done: model.endAddDevice)
            }
            .sheet(isPresented: $movingVault) {
                ReplaceVaultSheet(model: model) { movingVault = false }
            }
            .sheet(isPresented: $restoringVault) {
                RestoreVaultSheet(model: model) { restoringVault = false }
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

    private func didWipe() {
        wiping = nil
        endSelecting()
        confirmation = DeviceCopy.wipedConfirmation
    }

    private func startWiping(_ devices: [DeviceSummary]) {
        guard !devices.isEmpty else { return }
        confirmation = nil
        wiping = WipeRequest(devices: devices)
    }

    private func endSelecting() {
        selecting = false
        selected = []
    }

    private func toggle(_ d: DeviceSummary) {
        if selected.contains(d.id) { selected.remove(d.id) } else { selected.insert(d.id) }
    }

    private var selectedDevices: [DeviceSummary] { others.filter { selected.contains($0.id) } }

    /// "Select" over the other devices, then "Remove and Wipe… (n)". The two buttons stack when they don't fit side by
    /// side (large text).
    @ViewBuilder private var selectionBar: some View {
        if model.canEdit, !others.isEmpty {
            if selecting {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: KeyletTokens.Spacing.sm) {
                        cancelSelecting.fixedSize()
                        wipeSelected.fixedSize()
                    }
                    VStack(spacing: KeyletTokens.Spacing.sm) {
                        cancelSelecting
                        wipeSelected
                    }
                }
            } else {
                Button("Select\u{2026}") { confirmation = nil; selecting = true }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityHint("Choose devices to remove and wipe")
                    .accessibilityIdentifier("devices.select")
            }
        }
    }

    private var cancelSelecting: some View {
        Button("Cancel") { endSelecting() }
            .buttonStyle(KeyletButtonStyle())
            .accessibilityIdentifier("devices.select.cancel")
    }

    private var wipeSelected: some View {
        Button(role: .destructive) { startWiping(selectedDevices) } label: {
            Text(selected.isEmpty ? "Remove and Wipe\u{2026}" : "Remove and Wipe (\(selected.count))\u{2026}")
        }
        .buttonStyle(KeyletButtonStyle())
        .disabled(selected.isEmpty)
        .accessibilityIdentifier("devices.wipe")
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
                maybeAddedLine
                confirmationLine
            }
            .listRowBackground(Color.clear)
            Section {
                if let thisDevice { row(thisDevice) }
            } header: { sectionHeader("This device") }
            if !listed.isEmpty {
                Section {
                    ForEach(listed) { row($0) }
                    selectionBar
                } header: { sectionHeader("Other devices") }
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
        if let wiping {
            WipeDevicesSheet(model: model, devices: wiping.devices, page: page, cancel: { self.wiping = nil }, done: didWipe)
        } else if let removing {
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
                maybeAddedLine
                confirmationLine
                if let thisDevice { section("This device") { row(thisDevice) } }
                if !listed.isEmpty {
                    section("Other devices") {
                        ForEach(listed) { row($0) }
                        selectionBar.padding(.top, KeyletTokens.Spacing.xs)
                    }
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

    @ViewBuilder private var maybeAddedLine: some View {
        if model.deviceMayHaveBeenAdded {
            HStack(alignment: .firstTextBaseline, spacing: KeyletTokens.Spacing.sm) {
                Text(DeviceCopy.maybeAdded)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("devices.maybeAdded")
                Spacer(minLength: 0)
                Button("OK") { model.dismissDeviceMayHaveBeenAdded() }
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityIdentifier("devices.maybeAdded.ok")
            }
        }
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
            #if os(iOS)
            Button { movingVault = true } label: { Label(ReplaceVaultCopy.entry, systemImage: "arrow.triangle.merge") }
                .buttonStyle(KeyletButtonStyle())
                .disabled(!model.canEdit)
                .accessibilityIdentifier("devices.useOther")
            if !model.previousVaults.isEmpty {
                Button { restoringVault = true } label: {
                    Label(RestoreVaultCopy.entry, systemImage: "clock.arrow.circlepath")
                }
                .buttonStyle(KeyletButtonStyle())
                .accessibilityIdentifier("devices.restorePrevious")
            }
            #endif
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
        let syncOn = model.syncServer != nil
        let mark = mark(d)
        let base = DeviceRow(
            device: d, compact: compact || page, hue: hues[d.id], seen: seen, syncOn: syncOn, mark: mark)
        if selecting, canRemove(d) {
            Button { toggle(d) } label: {
                HStack(spacing: KeyletTokens.Spacing.sm) {
                    Image(systemName: selected.contains(d.id) ? "checkmark.circle.fill" : "circle")
                        .font(.system(size: 18))
                        .foregroundStyle(selected.contains(d.id) ? AnyShapeStyle(KeyletTokens.Colors.lining) : AnyShapeStyle(KeyletInk2()))
                        .accessibilityHidden(true)
                    base
                }
            }
            .buttonStyle(.plain)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(DeviceCopy.name(d))
            .accessibilityValue(DeviceCopy.accessibilityValue(d, seen: seen, syncOn: syncOn, mark: mark))
            .accessibilityAddTraits(selected.contains(d.id) ? [.isButton, .isSelected] : .isButton)
        } else {
            plainRow(d, base: base, seen: seen, mark: mark)
        }
    }

    private func mark(_ d: DeviceSummary) -> String? {
        DeviceCopy.mark(
            d, unfinishedJoin: model.unfinishedJoins.contains(d.id),
            unfinishedRemoval: model.unfinishedRemovals.contains(d.id))
    }

    @ViewBuilder private func plainRow(
        _ d: DeviceSummary, base: DeviceRow, seen: String?, mark: String?
    ) -> some View {
        let base = base
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(DeviceCopy.name(d))
            .accessibilityValue(DeviceCopy.accessibilityValue(d, seen: seen, syncOn: model.syncServer != nil, mark: mark))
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
                .contextMenu {
                    Button("Remove…", role: .destructive) { startRemoving(d) }
                    Button("Remove and Wipe…", role: .destructive) { startWiping([d]) }
                }
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                    Button("Remove…") { startRemoving(d) }.tint(.red)
                }
            #else
            // No swipe on the Mac: the explicit action is the one; the context menu is mouse-only.
            base
                .contextMenu {
                    Button("Remove…", role: .destructive) { startRemoving(d) }
                    Button("Remove and Wipe…", role: .destructive) { startWiping([d]) }
                }
                .accessibilityAction(named: "Remove…") { startRemoving(d) }
                .accessibilityAction(named: "Remove and Wipe…") { startWiping([d]) }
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
    var syncOn = false
    /// A join or removal that didn't finish.
    var mark: String?

    private var warnings: [String] { [mark].compactMap { $0 } + DeviceCopy.warnings(device) }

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
                ForEach(DeviceCopy.notes(device, syncOn: syncOn), id: \.self) { n in
                    Text(n).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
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

    @State private var unfinished = false
    @State private var lost = false
    @State private var password = ""
    @FocusState private var focused: Bool

    private var canSubmit: Bool { !password.isEmpty && !model.isWorking }

    var body: some View {
        ScrollView {
            Group {
                if unfinished {
                    UnfinishedRemovalNotice(message: DeviceCopy.unfinishedRemovalBody, close: cancel)
                } else {
                    form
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
        // A fresh scroll view for the notice, so it opens at its title and not where the form was scrolled to.
        .id(unfinished)
        .task { model.clearError(); focused = true }
        .adminSheet(model)
        .onChange(of: model.sessionID) { password = ""; cancel() }
        .onDisappear { password = "" }
        #if os(iOS)
        .background(KeyletTokens.Colors.paper)
        .presentationDetents([.medium, .large])
        #endif
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text("Remove \(DeviceCopy.name(device))?")
                .keyletType(KeyletTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)

            Picker("Why you're removing it", selection: $lost) {
                Text("Replacing or retiring it").tag(false)
                Text("Lost or stolen").tag(true)
            }
            .pickerStyle(.segmented)
            .labelsHidden()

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
    }

    private func submit() {
        guard canSubmit, model.remainingLockout() == 0 else { return }
        let (pw, wasLost, id) = (password, lost, device.id)
        Task {
            switch await model.removeDevice(id: id, password: pw, lost: wasLost) {
            case .removed: password = ""; done()
            case .unfinished: password = ""; unfinished = true
            case .refused: focused = true
            }
        }
    }
}

/// In place of a remove or wipe form whose removal broke off: neither "Removed" nor "nothing changed" would be true.
private struct UnfinishedRemovalNotice: View {
    let message: String
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(DeviceCopy.unfinishedRemovalTitle)
                .keyletType(KeyletTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)
            Text(message)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletTokens.Colors.warn)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("devices.removalUnfinished")
            Button("Close", action: close)
                .keyletPrimaryButton()
                .accessibilityIdentifier("devices.removalUnfinished.close")
        }
    }
}

/// The devices picked for "Remove and wipe…".
struct WipeRequest: Identifiable {
    let id = UUID()
    let devices: [DeviceSummary]
}

/// "Remove and wipe <name>?": the offline limit in one sentence, the devices, typing the name or "wipe", the master
/// password, then one transaction that removes them, orders each to erase itself and rotates the vault key
/// (ADR 0008 §3). A sheet on iOS; on the Mac it replaces the list inside the Pocket.
struct WipeDevicesSheet: View {
    let model: AppModel
    let devices: [DeviceSummary]
    var page = false
    let cancel: () -> Void
    let done: () -> Void

    @State private var unfinished = false
    @State private var typed = ""
    @State private var password = ""
    @FocusState private var focus: Field?
    private enum Field { case confirm, password }

    private var confirmed: Bool { DeviceCopy.wipeConfirmed(typed, devices: devices) }
    private var canSubmit: Bool { confirmed && !password.isEmpty && !model.isWorking }

    var body: some View {
        ScrollView {
            Group {
                if unfinished {
                    UnfinishedRemovalNotice(message: devices.count == 1 ? DeviceCopy.unfinishedRemovalBody : DeviceCopy.unfinishedWipeBody, close: cancel)
                } else {
                    form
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
        // A fresh scroll view for the notice, so it opens at its title and not where the form was scrolled to.
        .id(unfinished)
        .task { model.clearError(); focus = .confirm }
        .adminSheet(model)
        .onChange(of: model.sessionID) { password = ""; typed = ""; cancel() }
        .onDisappear { password = "" }
        #if os(iOS)
        .background(KeyletTokens.Colors.paper)
        .presentationDetents([.large])
        #endif
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            Text(DeviceCopy.wipeTitle(devices))
                .keyletType(KeyletTokens.Typography.headline)
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("wipeDevices.title")
            if devices.count > 1 {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(devices) { d in
                        Text("\u{2022} \(DeviceCopy.name(d))").keyletType(KeyletTokens.Typography.body)
                    }
                }
            }
            Text(DeviceCopy.wipeBody)
                .keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("wipeDevices.offlineLimit")

            Text(DeviceCopy.wipePrompt(devices))
                .keyletType(KeyletTokens.Typography.label)
                .foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityHidden(true)
            TextField(DeviceCopy.wipePrompt(devices), text: $typed)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($focus, equals: .confirm)
                .keyletField(focused: focus == .confirm)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .disabled(model.isWorking)
                .accessibilityLabel(DeviceCopy.wipePrompt(devices))
                .accessibilityIdentifier("wipeDevices.confirm")
                .onSubmit { focus = .password }

            SecureField("Master password", text: $password)
                .textFieldStyle(.plain)
                .keyletType(KeyletTokens.Typography.input)
                .focused($focus, equals: .password)
                .keyletField(focused: focus == .password)
                .disabled(model.isWorking)
                .accessibilityLabel("Master password")
                .accessibilityIdentifier("wipeDevices.password")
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
                                Text("Removing\u{2026}")
                            }
                        } else if case .waiting(let seconds) = state {
                            Text("Try again in \(seconds) s")
                        } else {
                            Text("Remove and Wipe")
                        }
                    }
                    .keyletPrimaryButton()
                    .disabled(!canSubmit || state.isWaiting)
                    .accessibilityIdentifier("wipeDevices.submit")
                }
            }
        }
    }

    private func submit() {
        guard canSubmit, model.remainingLockout() == 0 else { return }
        let (pw, ids) = (password, devices.map(\.id))
        Task {
            switch await model.wipeDevices(ids: ids, password: pw) {
            case .removed: password = ""; done()
            case .unfinished: password = ""; unfinished = true
            case .refused: focus = .password
            }
        }
    }
}

extension View {
    /// Marks an admin sheet (remove, wipe, change password) as open while shown: a remote lock waits for it to close
    /// (ADR 0008 review S3).
    func adminSheet(_ model: AppModel) -> some View {
        onAppear { Task { await model.adminSheetChanged(open: true) } }
            .onDisappear { Task { await model.adminSheetChanged(open: false) } }
    }
}

import SwiftUI
import KeyletKit

// Account history (#35): a quiet card under a login's fields that opens into a timeline of its past values, grouped by
// field, newest first. Passwords stay masked until asked. Copy morphs like everywhere else; "Restore" writes the old
// value back as the current one, an ordinary edit. DESIGN.md: Main window > Detail (field card), Motion.

/// "History · 4 earlier values", closed by default. Hidden entirely when there is nothing to show.
struct AccountHistoryCard: View {
    let model: AppModel
    let itemID: String
    let sections: [HistorySection]
    /// False for a read-only device and for a login in the Trash.
    let canRestore: Bool

    @State private var open = false
    /// Entries whose secret is showing. Cleared when the card closes and when the app is no longer active.
    @State private var revealed: Set<String> = []
    @State private var flash = CopyFlash()
    @State private var removeRequest: PasswordConfirmRequest?
    /// Shows `AccountHistory.deletedNotice` under the card after a value and its older ones were removed.
    @State private var removed = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase

    private var total: Int { AccountHistory.count(in: sections) }
    private var summary: String { total == 1 ? "1 earlier value" : "\(total) earlier values" }

    var body: some View {
        VStack(spacing: 1) {
            header
            if open {
                ForEach(sections) { section in
                    sectionTitle(section)
                    ForEach(section.entries) { entry in row(entry, in: section) }
                }
                .transition(.opacity)
            }
            if removed {
                Text(AccountHistory.deletedNotice)
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(KeyletTokens.Spacing.md)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(KeyletFill())
                    .accessibilityIdentifier("detail.history.deletedNote")
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
        .onChange(of: scenePhase) { if scenePhase != .active { revealed = [] } }
        .sheet(item: $removeRequest) { r in
            PasswordConfirmSheet(model: model, request: r, cancel: { removeRequest = nil }) {
                removeRequest = nil
                removed = true
                AccessibilityNotification.Announcement("Removed").post()
            }
        }
        .onChange(of: model.sessionID) { removeRequest = nil }
        .accessibilityElement(children: .contain)
    }

    // MARK: Header

    private var header: some View {
        Button(action: toggle) {
            HStack(spacing: KeyletTokens.Spacing.md) {
                Text("History").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                Spacer(minLength: 0)
                Text(summary).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(KeyletInk2())
                    .rotationEffect(.degrees(open ? 90 : 0))
                    .accessibilityHidden(true)
            }
            .padding(KeyletTokens.Spacing.md)
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(HistoryHeaderStyle())
        .accessibilityLabel("History")
        .accessibilityValue("\(summary), \(open ? "shown" : "hidden")")
        .accessibilityHint(open ? "Hides the earlier values" : "Shows the earlier values")
        .accessibilityIdentifier("detail.history")
    }

    private func toggle() {
        // Occasional, so it eases; never when the keyboard asked (The Silent Keyboard Rule) or under Reduce Motion.
        let animation: Animation? = reduceMotion || InputOrigin.isKeyboard ? nil : .keylet(KeyletTokens.Motion.popDuration)
        withAnimation(animation) { open.toggle() }
        if !open { revealed = [] }
    }

    // MARK: Rows

    private func sectionTitle(_ section: HistorySection) -> some View {
        HStack {
            Text(section.title).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .padding(.top, KeyletTokens.Spacing.md)
        .padding(.bottom, KeyletTokens.Spacing.xs)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill())
        .accessibilityAddTraits(.isHeader)
    }

    /// Always the same length, so the mask never says how long the old password was.
    private static let mask = String(repeating: "•", count: 12)

    private func row(_ entry: HistoryValue, in section: HistorySection) -> some View {
        let shown = !section.isSecret || revealed.contains(entry.id)
        let when = entry.date.formatted(date: .abbreviated, time: .shortened)
        let meta = "Set \(when) · \(deviceLabel(entry))"
        return HStack(spacing: KeyletTokens.Spacing.md) {
            VStack(alignment: .leading, spacing: 2) {
                value(entry, secret: section.isSecret, shown: shown)
                Text(meta).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Earlier \(section.title.lowercased())")
            .accessibilityValue(spoken(entry, secret: section.isSecret, shown: shown, meta: meta))
            Spacer(minLength: 0)
            HStack(spacing: 2) {
                if section.isSecret { revealButton(entry, shown: shown) }
                if !entry.value.isEmpty { copyButton(entry, title: section.title) }
                if canRestore {
                    removeButton(entry, in: section)
                    restoreButton(entry, title: section.title, when: when)
                }
            }
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .padding(.vertical, KeyletTokens.Spacing.sm)
        .frame(maxWidth: .infinity, minHeight: 56, alignment: .leading)
        .background(KeyletFill())
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder private func value(_ entry: HistoryValue, secret: Bool, shown: Bool) -> some View {
        if entry.value.isEmpty {
            Text("Empty").keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
        } else if secret {
            Text(shown ? secretAttributed(entry.value) : AttributedString(Self.mask))
                .keyletType(KeyletTokens.Typography.secret)
                .lineLimit(2)
                .textSelection(.enabled)
        } else {
            Text(entry.value).keyletType(KeyletTokens.Typography.body).lineLimit(4).textSelection(.enabled)
        }
    }

    private func deviceLabel(_ entry: HistoryValue) -> String {
        if entry.thisDevice { return "this device" }
        return entry.deviceName ?? "another device"
    }

    private func spoken(_ entry: HistoryValue, secret: Bool, shown: Bool, meta: String) -> Text {
        if entry.value.isEmpty { return Text("Empty, \(meta)") }
        if secret && !shown { return Text("Hidden, \(meta)") }
        return Text(verbatim: "\(entry.value), \(meta)")
    }

    private func revealButton(_ entry: HistoryValue, shown: Bool) -> some View {
        Button {
            if shown { revealed.remove(entry.id) } else { revealed.insert(entry.id) }
            Haptics.play(.toggle)
        } label: { Image(systemName: shown ? "eye.slash" : "eye") }
            .buttonStyle(KeyletIconButtonStyle(compact: true))
            .accessibilityLabel(shown ? "Hide earlier value" : "Show earlier value")
            .help(shown ? "Hide" : "Show")
    }

    private func copyButton(_ entry: HistoryValue, title: String) -> some View {
        Button { model.copyText(entry.value); flash.fire(entry.id) } label: {
            CopyIcon(copied: flash.isActive(entry.id), animated: flash.animated)
        }
        .buttonStyle(KeyletIconButtonStyle(compact: true))
        .accessibilityLabel("Copy earlier \(title.lowercased())")
        .accessibilityValue(flash.isActive(entry.id) ? "Copied" : "")
        .help("Copy")
    }

    private func removeButton(_ entry: HistoryValue, in section: HistorySection) -> some View {
        Button { removed = false; removeRequest = PasswordConfirmRequest(
            kind: .valueAndOlder(itemID: itemID, entry: entry, fieldTitle: section.title)) } label: {
            Image(systemName: "trash")
        }
        .buttonStyle(KeyletIconButtonStyle(compact: true))
        .accessibilityLabel("Remove this \(section.title.lowercased()) and older ones")
        .accessibilityIdentifier("history.removeOlder")
        .help("Remove this and older values")
    }

    private func restoreButton(_ entry: HistoryValue, title: String, when: String) -> some View {
        Button("Restore") {
            let field = entry.field, value = entry.value
            Task {
                if await model.restoreHistoryValue(itemID: itemID, field: field, value: value) {
                    AccessibilityNotification.Announcement("Restored").post()
                }
            }
        }
        .buttonStyle(CodeCopyStyle())
        .keyletType(KeyletTokens.Typography.title)
        .foregroundStyle(KeyletTokens.Colors.ink)
        .accessibilityLabel("Restore \(title.lowercased()) from \(when)")
        .help("Make this the current \(title.lowercased()) again")
    }
}

/// The card's header: a plain row with a quiet plate on hover, so it reads as pressable without a button's weight.
private struct HistoryHeaderStyle: ButtonStyle {
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(KeyletFill(strong: hovering || configuration.isPressed))
            .onHover { hovering = $0 }
    }
}

/// The History card's place when "Save account history" is off and the login has no earlier values (ADR 0010 B).
struct AccountHistoryOffNote: View {
    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.md) {
            Text("History").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            Spacer(minLength: 0)
            Text("History is off").keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
        .background(KeyletFill(strong: false))
        .clipShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("detail.history.off")
    }
}


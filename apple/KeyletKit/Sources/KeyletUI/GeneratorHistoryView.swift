import SwiftUI
import KeyletKit

// The generator's history (#26): the last 50 values the person copied or used, kept on this device only, encrypted in
// the vault and never synced. Quiet by default: closed, values masked, copy and "Clear history". Shown under the
// generator in the Mac sheet and the Pocket.

struct GeneratorHistoryList: View {
    let model: AppModel
    let entries: [GeneratorEntryRecord]
    let clear: () async -> Void

    @State private var open = false
    @State private var revealed: Set<Int64> = []
    @State private var flash = CopyFlash()
    @State private var confirmClear = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase

    private var summary: String { entries.count == 1 ? "1 value" : "\(entries.count) values" }

    var body: some View {
        VStack(spacing: 1) {
            header
            if open {
                ForEach(Array(entries.enumerated()), id: \.offset) { _, entry in row(entry) }
                    .transition(.opacity)
                footer.transition(.opacity)
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
        .onChange(of: scenePhase) { if scenePhase != .active { revealed = [] } }
        .confirmationDialog("Clear the generator history?", isPresented: $confirmClear) {
            Button("Clear History", role: .destructive) {
                Task { await clear(); open = false; revealed = [] }
            }
        } message: {
            Text("This removes the last \(entries.count) generated values from this device. They were never synced.")
        }
    }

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
        .buttonStyle(GeneratorHistoryHeaderStyle())
        .accessibilityLabel("Generator history")
        .accessibilityValue("\(summary), \(open ? "shown" : "hidden")")
        .accessibilityHint(open ? "Hides the list" : "Shows the values you copied or used")
        .accessibilityIdentifier("generator.history")
    }

    private func toggle() {
        let animation: Animation? = reduceMotion || InputOrigin.isKeyboard ? nil : .keylet(KeyletTokens.Motion.popDuration)
        withAnimation(animation) { open.toggle() }
        if !open { revealed = [] }
    }

    /// Always the same length, so the mask never says how long a password was.
    private static let mask = String(repeating: "•", count: 12)

    private func row(_ entry: GeneratorEntryRecord) -> some View {
        let key = entry.atMs
        let shown = revealed.contains(key)
        let kind = entry.kind == .passphrase ? "Passphrase" : "Password"
        let when = Date(timeIntervalSince1970: TimeInterval(entry.atMs) / 1000).formatted(date: .abbreviated, time: .shortened)
        let flashKey = "\(entry.atMs)"
        return HStack(spacing: KeyletTokens.Spacing.md) {
            VStack(alignment: .leading, spacing: 2) {
                Text(shown ? secretAttributed(entry.value) : AttributedString(Self.mask))
                    .keyletType(KeyletTokens.Typography.secret)
                    .lineLimit(2)
                    .textSelection(.enabled)
                Text("\(kind) · \(when)").keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Generated \(kind.lowercased())")
            .accessibilityValue(shown ? Text(verbatim: "\(entry.value), \(when)") : Text("Hidden, \(when)"))
            Spacer(minLength: 0)
            HStack(spacing: 2) {
                Button {
                    if shown { revealed.remove(key) } else { revealed.insert(key) }
                    Haptics.play(.toggle)
                } label: { Image(systemName: shown ? "eye.slash" : "eye") }
                    .buttonStyle(KeyletIconButtonStyle(compact: true))
                    .accessibilityLabel(shown ? "Hide value" : "Show value")
                    .help(shown ? "Hide" : "Show")
                Button { model.copyText(entry.value); flash.fire(flashKey) } label: {
                    CopyIcon(copied: flash.isActive(flashKey), animated: flash.animated)
                }
                .buttonStyle(KeyletIconButtonStyle(compact: true))
                .accessibilityLabel("Copy \(kind.lowercased())")
                .accessibilityValue(flash.isActive(flashKey) ? "Copied" : "")
                .help("Copy")
            }
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .padding(.vertical, KeyletTokens.Spacing.sm)
        .frame(maxWidth: .infinity, minHeight: 56, alignment: .leading)
        .background(KeyletFill())
        .accessibilityElement(children: .contain)
    }

    private var footer: some View {
        HStack {
            Text("Kept on this device only.").keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
            Spacer(minLength: 0)
            Button("Clear History") { confirmClear = true }
                .buttonStyle(CodeCopyStyle())
                .keyletType(KeyletTokens.Typography.title)
                .foregroundStyle(KeyletTokens.Colors.ink)
                .accessibilityIdentifier("generator.history.clear")
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .padding(.vertical, KeyletTokens.Spacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill())
    }
}

private struct GeneratorHistoryHeaderStyle: ButtonStyle {
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(KeyletFill(strong: hovering || configuration.isPressed))
            .onHover { hovering = $0 }
    }
}

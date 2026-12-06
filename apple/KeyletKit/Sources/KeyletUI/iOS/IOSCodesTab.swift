#if os(iOS)
import SwiftUI
import KeyletKit

/// Codes tab: every login with a one-time code; live codes with draining rings, tap to copy.
struct IOSCodesTab: View {
    let model: AppModel
    @Binding var showSettings: Bool
    @State private var ticker = CodeTicker()

    private var withCodes: [ItemSummary] { model.logins.filter(\.hasTotp) }

    var body: some View {
        NavigationStack {
            List(withCodes, id: \.id) { item in
                CodeRow(item: item, code: ticker.codes[item.id],
                        copied: model.lastCopy?.itemID == item.id && model.lastCopy?.kind == .code) {
                    Task { await model.copy(.code, itemID: item.id) }
                }
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .background(KeyletTokens.Colors.paper)
            .overlay {
                if withCodes.isEmpty {
                    ContentUnavailableView(
                        "No codes yet", systemImage: "clock",
                        description: Text("Add a one-time code to a login and it will show up here."))
                }
            }
            .navigationTitle("Codes")
            .settingsToolbarItem(show: $showSettings)
            .liveCodes(ticker, ids: withCodes.map(\.id), model: model)
        }
    }
}

private struct CodeRow: View {
    let item: ItemSummary
    let code: TotpCode?
    let copied: Bool
    let copy: () -> Void
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        Button(action: copy) {
            let layout = typeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: KeyletTokens.Spacing.sm))
                : AnyLayout(HStackLayout(spacing: KeyletTokens.Spacing.md))
            layout {
                ItemIdentity(item: item)
                if typeSize.isAccessibilitySize == false { Spacer(minLength: KeyletTokens.Spacing.sm) }
                HStack(spacing: KeyletTokens.Spacing.sm) {
                    Text(code.map { groupedCode($0.code) } ?? "--- ---")
                        .keyletType(KeyletTokens.Typography.headline)
                        .monospacedDigit()
                        .contentTransition(.identity)
                    if let code {
                        CodeRing(remaining: Int(code.secondsRemaining), period: Int(code.period))
                    }
                    if copied { Image(systemName: "checkmark").foregroundStyle(KeyletTokens.Colors.liningInk) }
                }
            }
            .frame(minHeight: KeyletTokens.HitTargets.mobile)
            .contentShape(Rectangle())
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(item.username.isEmpty ? item.title : "\(item.title), \(item.username)")
            .accessibilityValue(code.map(spokenCode) ?? "Loading")
        }
        .buttonStyle(.plain)
        .accessibilityHint("Copies the code")
    }
}

#if DEBUG
#Preview("Codes") {
    KeyletiOSRootView(model: PreviewSupport.model())
}
#endif
#endif

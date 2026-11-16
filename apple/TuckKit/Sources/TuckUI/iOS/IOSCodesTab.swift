#if os(iOS)
import SwiftUI
import TuckKit

/// Codes tab: every login with a one-time code; live codes with draining rings, tap to copy.
struct IOSCodesTab: View {
    let model: AppModel
    @Binding var showSettings: Bool
    @State private var ticker = CodeTicker()

    private var withCodes: [ItemSummary] { model.items.filter(\.hasTotp) }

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
            .background(TuckTokens.Colors.paper)
            .overlay {
                if withCodes.isEmpty {
                    ContentUnavailableView(
                        "No codes yet", systemImage: "clock",
                        description: Text("Add a one-time code to a login and it will show up here."))
                }
            }
            .navigationTitle("Codes")
            .settingsToolbarItem(show: $showSettings)
            .task(id: withCodes.map(\.id)) { await ticker.run(ids: withCodes.map(\.id), model: model) }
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
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: TuckTokens.Spacing.sm))
                : AnyLayout(HStackLayout(spacing: TuckTokens.Spacing.md))
            layout {
                ItemIdentity(item: item)
                if typeSize.isAccessibilitySize == false { Spacer(minLength: TuckTokens.Spacing.sm) }
                HStack(spacing: TuckTokens.Spacing.sm) {
                    Text(code.map { groupedCode($0.code) } ?? "--- ---")
                        .tuckType(TuckTokens.Typography.headline)
                        .monospacedDigit()
                        .contentTransition(.identity)
                    if let code {
                        CodeRing(remaining: Int(code.secondsRemaining), period: Int(code.period))
                    }
                    if copied { Image(systemName: "checkmark").foregroundStyle(TuckTokens.Colors.liningInk) }
                }
            }
            .frame(minHeight: TuckTokens.HitTargets.mobile)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(item.title) code")
        .accessibilityValue(code.map {
            "\($0.code.map(String.init).joined(separator: " ")), \($0.secondsRemaining) seconds left"
        } ?? "Loading")
        .accessibilityHint("Copies the code")
    }
}

#if DEBUG
#Preview("Codes") {
    TuckiOSRootView(model: PreviewSupport.model())
}
#endif
#endif

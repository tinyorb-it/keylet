#if os(macOS)
import SwiftUI
import TuckKit

/// Settings > Browser (macOS): the browsers paired with Keylet's extension (ADR 0006).
struct BrowserSection: View {
    let model: AppModel
    @State private var browsers: [PairedBrowser] = []

    var body: some View {
        VStack(alignment: .leading, spacing: TuckTokens.Spacing.sm) {
            Text("Browser").tuckType(TuckTokens.Typography.label).foregroundStyle(TuckInk2())
            Text("Keylet's browser extension fills passwords from this app.")
                .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                .fixedSize(horizontal: false, vertical: true)
            if browsers.isEmpty {
                Text("No browsers are connected yet.")
                    .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                    .accessibilityIdentifier("settings.browser.empty")
            }
            ForEach(browsers, id: \.pub) { b in
                HStack {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(b.name)
                        Text("Connected \(b.pairedDate.formatted(date: .abbreviated, time: .omitted))")
                            .tuckType(TuckTokens.Typography.body).foregroundStyle(TuckInk2())
                    }
                    Spacer()
                    Button("Remove") { remove(b) }
                        .buttonStyle(TuckButtonStyle())
                        .accessibilityLabel("Remove \(b.name)")
                        .accessibilityIdentifier("settings.browser.remove")
                }
            }
        }
        .padding(TuckTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(TuckFill(), in: RoundedRectangle(cornerRadius: TuckTokens.Radii.card))
        .accessibilityElement(children: .contain)
        .task { await reload() }
    }

    private func reload() async {
        browsers = await model.extensionBridge?.pairedBrowsers() ?? []
    }

    private func remove(_ b: PairedBrowser) {
        Task {
            await model.extensionBridge?.removePaired(pub: b.pub)
            await reload()
        }
    }
}
#endif

#if os(macOS)
import SwiftUI
import KeyletKit

/// Settings > Browser (macOS): the browsers paired with Keylet's extension (ADR 0006).
struct BrowserSection: View {
    let model: AppModel
    @State private var browsers: [PairedBrowser] = []

    var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            Text("Browser").keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            Text("Keylet's browser extension fills passwords from this app.")
                .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .fixedSize(horizontal: false, vertical: true)
            if browsers.isEmpty {
                Text("No browsers are connected yet.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    .accessibilityIdentifier("settings.browser.empty")
            }
            ForEach(browsers, id: \.pub) { b in
                HStack {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(b.name)
                        Text("Connected \(b.pairedDate.formatted(date: .abbreviated, time: .omitted))")
                            .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                    }
                    Spacer()
                    Button("Remove") { remove(b) }
                        .buttonStyle(KeyletButtonStyle())
                        .accessibilityLabel("Remove \(b.name)")
                        .accessibilityIdentifier("settings.browser.remove")
                }
            }
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.card))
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

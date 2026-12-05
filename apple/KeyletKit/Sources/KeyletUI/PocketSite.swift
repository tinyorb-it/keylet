import SwiftUI
import KeyletKit

/// "github.com · Yab": which site the section is for, and which browser it will fill in.
struct SiteHeader: View {
    let site: BrowserSite

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: site.origin.isSecure ? "globe" : "exclamationmark.triangle")
                .foregroundStyle(KeyletInk2())
                .accessibilityHidden(true)
            Text(site.host).keyletType(KeyletTokens.Typography.title).lineLimit(1)
            Text("· \(site.browserName)").keyletType(KeyletTokens.Typography.body)
                .foregroundStyle(KeyletInk2()).lineLimit(1)
            if !site.origin.isSecure {
                Text("Not secure").keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, minHeight: PocketLayout.headingHeight, alignment: .bottomLeading)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Logins for \(site.host) in \(site.browserName)\(site.origin.isSecure ? "" : ", not secure")")
        .accessibilityAddTraits(.isHeader)
    }
}

/// A login in the site section: the primary action fills it in the browser; copying stays in the menu.
struct SiteItemRow: View {
    let row: SiteRow
    let browser: String
    let selected: Bool
    let code: TotpCode?
    /// The code was just copied (shows "Copied" in place of the digits).
    var copied = false
    var animated = true
    let fill: () -> Void
    let copy: (CopyKind) -> Void
    @State private var hovering = false

    private var item: ItemSummary { row.item }

    var body: some View {
        HStack(spacing: KeyletTokens.Spacing.sm) {
            Monogram(item: item, size: 30)
            VStack(alignment: .leading, spacing: 0) {
                Text(item.title).keyletType(KeyletTokens.Typography.title).lineLimit(1)
                if !item.username.isEmpty {
                    Text(item.username).keyletType(KeyletTokens.Typography.body)
                        .foregroundStyle(KeyletInk2()).lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            Spacer(minLength: 4)
            if row.hasPasskey {
                Image(systemName: "person.badge.key")
                    .foregroundStyle(KeyletInk2())
                    .accessibilityLabel("Has a passkey")
                    .help("Has a passkey")
            }
            if item.hasTotp { inlineCode }
            if selected {
                Button(action: fill) {
                    Text("Fill in \(browser)")
                        .font(.system(size: 11, weight: .semibold))
                        .lineLimit(1)
                        .padding(.horizontal, 8)
                        .frame(minHeight: 22)
                        .background(KeyletFill(strong: true), in: Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Fill in \(browser)")
            }
            if selected || hovering { copyMenu }
        }
        .padding(.horizontal, KeyletTokens.Spacing.md)
        .frame(height: KeyletTokens.Layout.rowHeight)
        .selectedRowChrome(selected, hovering: hovering)
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .onTapGesture(perform: fill)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityHint("Fills it in \(browser)")
        .accessibilityAction(named: "Copy password") { copy(.password) }
        .accessibilityAction(named: "Copy username") { if !item.username.isEmpty { copy(.username) } }
        .accessibilityAction(named: "Copy code") { if item.hasTotp { copy(.code) } }
    }

    /// The live one-time code; click it to copy (it reads "Copied" for 1.5 s, no icon).
    private var inlineCode: some View {
        CodeCopyButton(
            code: code, copied: copied,
            animated: animated,
            font: .system(size: 12, weight: .semibold, design: .monospaced), ringSize: nil
        ) { copy(.code) }
    }

    private var copyMenu: some View {
        Menu {
            Button("Copy password") { copy(.password) }
            if !item.username.isEmpty { Button("Copy username") { copy(.username) } }
            if item.hasTotp { Button("Copy code") { copy(.code) } }
        } label: {
            Image(systemName: "ellipsis")
        }
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .buttonStyle(KeyletIconButtonStyle(compact: true))
        .fixedSize()
        .accessibilityLabel("Copy")
        .help("Copy…")
    }
}

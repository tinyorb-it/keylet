import SwiftUI
import KeyletKit

/// The one-time notice that other devices may not show the new kinds yet (ADR 0011 §7). It names the devices, says
/// what an old one does, and gets out of the way: it blocks nothing.
struct NewTypesBanner: View {
    let notice: NewTypesNotice
    let dismiss: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: KeyletTokens.Spacing.sm) {
            Image(systemName: "laptopcomputer.and.iphone")
                .keyletType(KeyletTokens.Typography.title)
                .foregroundStyle(KeyletTokens.Colors.warn)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(NewTypesNotice.title)
                    .keyletType(KeyletTokens.Typography.title)
                    .foregroundStyle(KeyletTokens.Colors.ink)
                Text(notice.message)
                    .keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2())
                Button("Got It", action: dismiss)
                    .buttonStyle(KeyletButtonStyle())
                    .fixedSize()
                    .padding(.top, KeyletTokens.Spacing.xs)
                    .accessibilityIdentifier("newTypes.dismiss")
            }
            .layoutPriority(1)
            Spacer(minLength: 0)
        }
        .padding(KeyletTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(KeyletFill(), in: RoundedRectangle(cornerRadius: KeyletTokens.Radii.row, style: .continuous))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("newTypes.banner")
    }
}

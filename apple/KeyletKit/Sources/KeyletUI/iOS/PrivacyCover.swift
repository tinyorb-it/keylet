#if os(iOS)
import SwiftUI
import KeyletKit

/// Hides everything behind a plain paper view whenever the scene isn't active, so the app-switcher
/// snapshot (and screen sharing while inactive) never shows secrets. No animation: the cover must be
/// in place before the system takes the snapshot.
/// The paper-coloured view with the app mark.
struct PrivacyCoverContent: View {
    var body: some View {
        ZStack {
            KeyletTokens.Colors.paper
            VStack(spacing: KeyletTokens.Spacing.md) {
                Image(systemName: "lock.rectangle.stack")
                    .font(.system(size: 44))
                    .foregroundStyle(KeyletTokens.Colors.liningInk)
                Text("Keylet").keyletType(KeyletTokens.Typography.display)
            }
            .accessibilityHidden(true)
        }
        .ignoresSafeArea()
    }
}

struct PrivacyCover: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase

    func body(content: Content) -> some View {
        let covered = scenePhase != .active
        content
            .accessibilityHidden(covered)
            .overlay {
                if covered { PrivacyCoverContent().transaction { $0.animation = nil } }
            }
    }
}

extension View {
    /// Apply to the app root and to the root of every sheet (sheets are separate presentations).
    func privacyCover() -> some View { modifier(PrivacyCover()) }
}
#endif

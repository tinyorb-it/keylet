#if os(iOS) && DEBUG
import SwiftUI
import KeyletKit

#Preview("Onboarding") {
    OnboardingView(model: PreviewSupport.model(seeded: false))
}

#Preview("Onboarding, accessibility size") {
    OnboardingView(model: PreviewSupport.model(seeded: false))
        .dynamicTypeSize(.accessibility5)
}

#Preview("Unlock") {
    UnlockView(model: PreviewSupport.model(seeded: false))
}

#Preview("Unlock, accessibility size") {
    UnlockView(model: PreviewSupport.model(seeded: false))
        .dynamicTypeSize(.accessibility5)
}

#Preview("Privacy cover") {
    PrivacyCoverContent()
}
#endif

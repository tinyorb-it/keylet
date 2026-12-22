#if os(iOS)
import SwiftUI
import KeyletKit

/// Generate tab: the shared generator, centred and capped to a readable width on iPad.
struct IOSGenerateTab: View {
    let model: AppModel
    @Binding var showSettings: Bool

    var body: some View {
        NavigationStack {
            GenerateSheet(model: model)
                .frame(maxWidth: 560)
                .frame(maxWidth: .infinity)
                .background(KeyletTokens.Colors.paper)
                .navigationTitle("Generate")
                .settingsToolbarItem(show: $showSettings)
        }
    }
}

#if DEBUG
#Preview("Generate") {
    NavigationStack {
        GenerateSheet(model: PreviewSupport.model(seeded: false))
    }
    .dynamicTypeSize(.xxxLarge)
}
#endif
#endif

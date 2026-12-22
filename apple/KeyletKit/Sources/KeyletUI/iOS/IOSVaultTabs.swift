#if os(iOS)
import SwiftUI
import KeyletKit

/// The unlocked app: Vault, Codes, Generate and Devices in the system tab bar (Liquid Glass comes from the OS).
/// Settings opens from a toolbar button on every tab; the editor is one shared sheet.
struct IOSVaultTabs: View {
    let model: AppModel
    @State private var showSettings = false

    var body: some View {
        @Bindable var model = model
        TabView {
            Tab("Vault", systemImage: "key") {
                IOSVaultTab(model: model, showSettings: $showSettings)
            }
            Tab("Codes", systemImage: "clock") {
                IOSCodesTab(model: model, showSettings: $showSettings)
            }
            Tab("Generate", systemImage: "dice") {
                IOSGenerateTab(model: model, showSettings: $showSettings)
            }
            Tab("Devices", systemImage: "laptopcomputer.and.iphone") {
                NavigationStack {
                    DevicesView(model: model)
                        .navigationTitle("Devices")
                        .settingsToolbarItem(show: $showSettings)
                }
            }
        }
        .sheet(item: $model.editorRequest) { request in
            NavigationStack {
                ItemEditorView(model: model, request: request) { model.editorRequest = nil }
                    .navigationTitle(request == .new ? "New login" : "Edit login")
                    .navigationBarTitleDisplayMode(.inline)
                    .background(KeyletTokens.Colors.paper)
            }
            .tint(KeyletTokens.Colors.lining)
            .privacyCover()
        }
        .sheet(isPresented: $showSettings) {
            NavigationStack {
                SettingsSheet(model: model)
                    .navigationTitle("Settings")
                    .navigationBarTitleDisplayMode(.inline)
                    .background(KeyletTokens.Colors.paper)
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Done") { showSettings = false }
                        }
                    }
            }
            .tint(KeyletTokens.Colors.lining)
            .privacyCover()
        }
    }
}

extension View {
    /// The Settings button every tab carries in its navigation bar.
    func settingsToolbarItem(show: Binding<Bool>) -> some View {
        toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button { show.wrappedValue = true } label: { Image(systemName: "gearshape") }
                    .accessibilityLabel("Settings")
            }
        }
    }
}

#if DEBUG
#Preview("Tabs") {
    KeyletiOSRootView(model: PreviewSupport.model())
}
#endif
#endif

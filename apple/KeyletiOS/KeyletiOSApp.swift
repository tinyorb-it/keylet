import SwiftUI
import KeyletKit
import KeyletUI

@main
struct KeyletiOSApp: App {
    @State private var model: AppModel
    @State private var lockObserver: ProtectedDataLockObserver

    init() {
        let service: VaultService
        do {
            service = try VaultService(url: LaunchOptions.current.vaultURL)
        } catch {
            fatalError("Keylet couldn't prepare its vault location: \(error.localizedDescription)")
        }
        let defaults = LaunchOptions.current.settingsDefaults()
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: defaults), clipboard: SystemClipboard(),
            syncSettings: SyncSettings(defaults: defaults), usage: ItemUsageStore(defaults: defaults))
        AppModel.sweepExportLeftovers()
        _model = State(initialValue: model)
        _lockObserver = State(initialValue: ProtectedDataLockObserver(model: model))
        Task {
            await model.start()
            #if DEBUG
            await DebugBootstrap.run(model: model, launch: LaunchOptions.current)
            #endif
        }
    }

    /// `--appearance light|dark` (DEBUG): screenshots in either theme without changing the Simulator's settings.
    private static var forcedScheme: ColorScheme? {
        switch LaunchOptions.current.appearance {
        case .light: .light
        case .dark: .dark
        case nil: nil
        }
    }

    var body: some Scene {
        WindowGroup {
            KeyletiOSRootView(model: model)
                .preferredColorScheme(Self.forcedScheme)
        }
    }
}

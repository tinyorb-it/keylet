import SwiftUI
import TuckKit
import TuckUI

@main
struct TuckiOSApp: App {
    @State private var model: AppModel
    @State private var lockObserver: ProtectedDataLockObserver

    init() {
        let service: VaultService
        do {
            service = try VaultService(url: LaunchOptions.current.vaultURL)
        } catch {
            fatalError("Tuck couldn't prepare its vault location: \(error.localizedDescription)")
        }
        let model = AppModel(service: service, clipboard: SystemClipboard())
        _model = State(initialValue: model)
        _lockObserver = State(initialValue: ProtectedDataLockObserver(model: model))
        Task {
            await model.start()
            #if DEBUG
            await DebugBootstrap.run(model: model, launch: LaunchOptions.current)
            #endif
        }
    }

    var body: some Scene {
        WindowGroup {
            TuckiOSRootView(model: model)
        }
    }
}

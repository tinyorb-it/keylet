import AppKit
import SwiftUI
import TuckKit
import TuckUI

@main
struct TuckApp: App {
    @State private var model: AppModel
    @State private var lockObserver: SystemLockObserver
    private let launch = LaunchOptions.current

    init() {
        let service: VaultService
        do {
            service = try VaultService(url: LaunchOptions.current.vaultURL)
        } catch {
            fatalError("Tuck couldn't prepare its vault location: \(error.localizedDescription)")
        }
        let model = AppModel(service: service, clipboard: SystemClipboard())
        _model = State(initialValue: model)
        _lockObserver = State(initialValue: SystemLockObserver(model: model))
        Task {
            await model.start()
            #if DEBUG
            await DebugBootstrap.run(model: model, launch: LaunchOptions.current)
            #endif
        }
    }

    var body: some Scene {
        // TODO(2.2): a global hotkey (⌥⇧Space) can't open a MenuBarExtra with public API; revisit in Phase 2.2.
        MenuBarExtra {
            PocketView(model: model)
                .modifier(VaultWindowOpener())
        } label: {
            Image(systemName: "lock.rectangle.stack")
        }
        .menuBarExtraStyle(.window)

        Window("Tuck", id: WindowID.vault) {
            VaultWindowView(model: model)
                .modifier(VaultWindowOpener())
                #if DEBUG
                .modifier(DebugPocketWindowOpener(enabled: launch.pocketWindow))
                #endif
        }
        .defaultSize(width: 860, height: 580)
        .defaultLaunchBehavior(.presented)
        .commands { TuckCommands(model: model) }

        #if DEBUG
        Window("Pocket", id: WindowID.pocket) {
            PocketView(model: model)
                .modifier(VaultWindowOpener())
                .fixedSize()
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.suppressed)
        #endif
    }
}

enum WindowID {
    static let vault = "vault"
    static let pocket = "pocket"
}

/// Supplies the `openVaultWindow` action to the views that show a "Open the vault window" button.
struct VaultWindowOpener: ViewModifier {
    @Environment(\.openWindow) private var openWindow

    func body(content: Content) -> some View {
        content.environment(\.openVaultWindow) {
            openWindow(id: WindowID.vault)
            NSApp.activate()
        }
    }
}

struct TuckCommands: Commands {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Login") {
                openWindow(id: WindowID.vault)
                NSApp.activate()
                model.editorRequest = .new
            }
            .keyboardShortcut("n")
            .disabled(model.phase != .unlocked)
        }
        CommandMenu("Vault") {
            Button("Lock") { model.lock() }
                .keyboardShortcut("l")
                .disabled(model.phase != .unlocked)
            Button("Find") { model.requestFind() }
                .keyboardShortcut("f")
                .disabled(model.phase != .unlocked)
        }
    }
}

#if DEBUG
/// `--pocket-window`: also shows the Pocket in a normal window so it can be screenshotted.
struct DebugPocketWindowOpener: ViewModifier {
    let enabled: Bool
    @Environment(\.openWindow) private var openWindow

    func body(content: Content) -> some View {
        content.task {
            if enabled { openWindow(id: WindowID.pocket) }
        }
    }
}
#endif

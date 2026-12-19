import AppKit
import SwiftUI
import KeyletKit
import KeyletUI

/// The model and the menu-bar controller, created once at launch (the controller needs AppKit's launch to finish).
@MainActor
final class KeyletAppContext {
    static let shared = KeyletAppContext()

    let model: AppModel
    private let lockObserver: SystemLockObserver
    var pocket: PocketController?

    private init() {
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
        self.model = model
        lockObserver = SystemLockObserver(model: model)
        startExtensionBridge(service: service, model: model)
        Task {
            await model.start()
            #if DEBUG
            await DebugBootstrap.run(model: model, launch: LaunchOptions.current)
            #endif
        }
    }
}

extension KeyletAppContext {
    /// The browser extension channel (ADR 0006): a socket in the app's container, locked and unlocked with the vault.
    private func startExtensionBridge(service: VaultService, model: AppModel) {
        let host = AppExtensionHost(model: model) {
            if let pocket = KeyletAppContext.shared.pocket, !pocket.isOpen { pocket.show(trigger: .keyboard) }
        }
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        guard let bridge = try? ExtensionBridge(
            service: service, host: host, appVersion: version, usage: model.usage,
            namespace: LaunchOptions.current.extNamespace) else { return }
        #if DEBUG
        if let url = LaunchOptions.current.pocketSite, let origin = ExtensionOrigin(url.absoluteString) {
            model.debugSite = BrowserSite(
                connectionID: -1, browserName: LaunchOptions.current.pocketSiteBrowser ?? "Browser",
                origin: origin, title: "")
        }
        #endif
        model.extensionBridge = bridge
        service.wipeExecutor.addFiles(bridge.pairingFiles)
        bridge.start()
        // The Agent Bridge (ADR 0009) rides on the extension channel: it fills only through a paired browser.
        let agentBridge = AgentBridge(service: service, extensionCore: bridge.core, host: AppAgentHost(model: model))
        model.agents = AgentsModel(bridge: agentBridge)
        model.onPhaseChange = { phase in
            bridge.lockChanged(locked: phase != .unlocked)
            // Locking ends session grants, closes prompts and fails pending fills.
            if phase != .unlocked { Task { await agentBridge.vaultLocked() } }
        }
        Task { await agentBridge.start(namespace: LaunchOptions.current.extNamespace) }
    }
}

@MainActor
final class KeyletAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        #if DEBUG
        switch LaunchOptions.current.appearance {
        case .light: NSApp.appearance = NSAppearance(named: .aqua)
        case .dark: NSApp.appearance = NSAppearance(named: .darkAqua)
        case nil: break
        }
        #endif
        let context = KeyletAppContext.shared
        let pocket = PocketController(model: context.model)
        context.pocket = pocket
        // A remote lock closes the Pocket (ADR 0008 §2); the vault window shows the lock screen on its own.
        context.model.onRemoteLock = { [weak pocket] in pocket?.close(trigger: .keyboard) }
        // SwiftUI skips the vault window's `.presented` launch behaviour when state restoration comes back empty
        // (e.g. -ApplePersistenceIgnoreState). A reopen event to this process brings it, as a Dock click would.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { Self.presentVaultWindowIfMissing() }
    }

    /// Closing the vault window keeps Keylet running in the menu bar (the Pocket, the browser extension and the
    /// global shortcut all need the process). Stated here so a SwiftUI default can never quit the app instead;
    /// Quit Keylet (⌘Q, or the menu bar item's menu) is the way out. The Dock icon and the Pocket's "Open the vault
    /// window" bring the window back.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    private static func presentVaultWindowIfMissing() {
        let shown = NSApp.windows.contains { $0.identifier?.rawValue.contains(WindowID.vault) == true && $0.isVisible }
        guard !shown else { return }
        let me = NSAppleEventDescriptor(processIdentifier: ProcessInfo.processInfo.processIdentifier)
        let reopen = NSAppleEventDescriptor(
            eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(kAEReopenApplication),
            targetDescriptor: me, returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID))
        _ = try? reopen.sendEvent(options: [.noReply], timeout: 1)
    }
}

@main
struct KeyletApp: App {
    @NSApplicationDelegateAdaptor(KeyletAppDelegate.self) private var delegate
    private let model = KeyletAppContext.shared.model

    var body: some Scene {
        Window("Keylet", id: WindowID.vault) {
            VaultWindowView(model: model)
                .modifier(VaultWindowOpener())
        }
        .defaultSize(width: 1040, height: 620)
        // The window can't be made smaller than its content's minimum (the three columns, or onboarding/unlock).
        .windowResizability(.contentMinSize)
        .defaultLaunchBehavior(.presented)
        .commands { KeyletCommands(model: model) }

        // App menu › Settings… (⌘,): the same content as the Pocket's Settings sheet.
        Settings { SettingsView(model: model).modifier(VaultWindowOpener()) }
    }
}

enum WindowID {
    static let vault = "vault"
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

struct KeyletCommands: Commands {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow
    @FocusedValue(\.selectedVaultItem) private var selected
    @FocusedBinding(\.vaultScope) private var vaultScope

    private var unlocked: Bool { model.phase == .unlocked }
    private var canCreate: Bool { unlocked && model.canEdit }

    private func newItem(_ request: EditorRequest) {
        showVaultWindow()
        model.editorRequest = request
    }

    /// All Items ⌘1, Logins ⌘2, Codes ⌘3 (as Logins, Codes and Trash were before); the kinds in between have none.
    private static func shortcut(for scope: ListScope) -> KeyEquivalent? {
        switch scope {
        case .filter(.all): "1"
        case .filter(.logins): "2"
        case .codes: "3"
        default: nil
        }
    }

    private func showVaultWindow() {
        openWindow(id: WindowID.vault)
        NSApp.activate()
    }

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            Button("New Login") { newItem(.new) }
                .keyboardShortcut("n")
                .disabled(!canCreate)
            Button("New Secure Note") { newItem(.newKind(.note)) }
                .disabled(!canCreate)
            Button("New Card") { newItem(.newKind(.card)) }
                .disabled(!canCreate)
            Button("New Identity") { newItem(.newKind(.identity)) }
                .disabled(!canCreate)
            Button("New SSH Key") { newItem(.newKind(.sshKey)) }
                .disabled(!canCreate)
            Divider()
            Button("New Collection…") {
                showVaultWindow()
                model.collectionEditorRequest = .new
            }
            .keyboardShortcut("n", modifiers: [.command, .shift])
            .disabled(!canCreate)
        }
        CommandGroup(before: .sidebar) {
            // ⌘1 to ⌘3 for the three views people reach for most; the rest are in the menu.
            ForEach(ListScope.menuScopes, id: \.self) { scope in
                Button(scope.menuTitle) { vaultScope = scope }
                    .modifier(OptionalShortcut(key: Self.shortcut(for: scope)))
                    .disabled(!unlocked || vaultScope == nil)
            }
            Divider()
            Button("Devices and Recovery Kit") { model.devicesPageRequested = true; showVaultWindow() }
                .keyboardShortcut("4", modifiers: .command)
                .disabled(!unlocked)
            Divider()
        }
        CommandMenu("Vault") {
            Button("Lock Keylet") { model.lock() }
                .keyboardShortcut("l")
                .disabled(model.phase != .unlocked)
            Button("Lock All Devices…") { LockAllPrompt.run(model: model) }
                .disabled(model.phase != .unlocked)
            Button("Sync Now") { Task { await model.syncNow() } }
                .keyboardShortcut("s", modifiers: [.command, .shift])
                .disabled(model.phase != .unlocked || model.syncServer == nil || model.syncStatus == .syncing)
            Button("Show Pocket") { KeyletAppContext.shared.pocket?.toggle(trigger: .keyboard) }
            Button("Find") { model.requestFind() }
                .keyboardShortcut("f")
                .disabled(model.phase != .unlocked)
            Divider()
            Button("Password Generator…") { model.generatorRequested = true; showVaultWindow() }
                .keyboardShortcut("g", modifiers: [.command, .option])
                .disabled(!unlocked)
            Divider()
            Button("Import…") { model.importRequested = true; showVaultWindow() }
                .disabled(!model.canImport)
            Button("Export…") { model.exportRequested = true; showVaultWindow() }
                .disabled(!unlocked)
            Button("Change Master Password…") { model.changePasswordRequested = true; showVaultWindow() }
                .disabled(!unlocked)
            Button("Recovery Kit…") {
                model.recoveryKitRequest = model.hasRecovery ? .replace : .setUp
                showVaultWindow()
            }
            .disabled(!unlocked)
            Divider()
            Button("Empty Trash…") { model.emptyTrashRequested = true; showVaultWindow() }
                .disabled(!unlocked || !model.canEdit || (model.trashedItems.isEmpty && model.trashedCollections.isEmpty))
        }
        CommandMenu("Item") {
            let item = selected
            let live = unlocked && item != nil
            let inTrash = item?.trashed ?? false
            let isLogin = item?.kind == .login
            Button("Edit") { if let item { model.editorRequest = .edit(item.id) } }
                .keyboardShortcut("e")
                .disabled(!live || inTrash || !model.canEdit)
            Divider()
            // Always the core-backed copy (concealed clipboard, auto-clear); plain ⌘C is left to text fields.
            Button("Copy Username") { if let item { Task { await model.copy(.username, itemID: item.id) } } }
                .keyboardShortcut("c", modifiers: [.command, .option])
                .disabled(!live || inTrash || !isLogin)
            Button("Copy Password") { if let item { Task { await model.copy(.password, itemID: item.id) } } }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(!live || inTrash || !isLogin)
            Button("Copy One-Time Code") { if let item { Task { await model.copy(.code, itemID: item.id) } } }
                .keyboardShortcut("c", modifiers: [.command, .control])
                .disabled(!live || inTrash || !isLogin)
            Divider()
            Button("Move to Trash") { item?.moveToTrash() }
                .keyboardShortcut(.delete, modifiers: .command)
                .disabled(!live || inTrash || !model.canEdit || item?.editingText == true)
            Button("Restore") { item?.restore() }
                .disabled(!live || !inTrash || !model.canEdit)
            Button("Delete Forever…") { if let item { model.deleteForeverRequest = .init(id: item.id) } }
                .keyboardShortcut(.delete, modifiers: [.command, .option])
                .disabled(!live || !inTrash || !model.canEdit)
        }
    }
}

/// A ⌘-shortcut that only some menu entries have.
private struct OptionalShortcut: ViewModifier {
    let key: KeyEquivalent?

    func body(content: Content) -> some View {
        if let key { content.keyboardShortcut(key, modifiers: .command) } else { content }
    }
}

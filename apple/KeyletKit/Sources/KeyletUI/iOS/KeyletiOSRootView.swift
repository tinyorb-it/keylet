#if os(iOS)
import SwiftUI
import KeyletKit

/// The iPhone/iPad app: onboarding, unlock or the tabbed vault, plus auto-lock on backgrounding,
/// the privacy cover and copy haptics.
public struct KeyletiOSRootView: View {
    let model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    /// When the app left the foreground. A monotonic clock, so changing the date can't dodge the lock.
    @State private var backgroundedAt: ContinuousClock.Instant?

    public init(model: AppModel) { self.model = model }

    public var body: some View {
        Group {
            switch model.phase {
            case .starting: ProgressView()
            case .noVault: OnboardingView(model: model)
            case .locked: UnlockView(model: model)
            case .unlocked: IOSVaultTabs(model: model).id(model.sessionID)
            case .removed: RemovedDeviceView(model: model)
            }
        }
        .background(KeyletTokens.Colors.paper)
        .tint(KeyletTokens.Colors.lining)
        .privacyCover()
        .sensoryFeedback(.success, trigger: model.copyTick)
        .simultaneousGesture(DragGesture(minimumDistance: 0).onChanged { _ in model.noteActivity() })
        .alert(
            model.vaultMoveTitle ?? ReplaceVaultCopy.doneTitle,
            isPresented: Binding(
                get: { model.vaultMoveMessage != nil && model.phase == .unlocked },
                set: { if !$0 { model.vaultMoveMessage = nil } })
        ) { Button("OK") { model.vaultMoveMessage = nil } } message: { Text(model.vaultMoveMessage ?? "") }
        .onChange(of: scenePhase) { _, phase in handle(phase) }
    }

    private func handle(_ phase: ScenePhase) {
        switch phase {
        case .background:
            guard model.phase == .unlocked else { return }
            backgroundedAt = .now
            if BackgroundLockPolicy.locksImmediately(autoLockMinutes: model.settings.autoLockMinutes) {
                model.lock()
            }
        case .active:
            defer { backgroundedAt = nil }
            guard model.phase == .unlocked, let since = backgroundedAt else { return }
            if BackgroundLockPolicy.shouldLock(
                elapsed: .now - since, autoLockMinutes: model.settings.autoLockMinutes) {
                model.lock()
            }
        default:
            break
        }
    }
}
#endif

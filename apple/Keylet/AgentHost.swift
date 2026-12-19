import AppKit
import SwiftUI
import UserNotifications
import KeyletKit
import KeyletUI

/// The Mac app's half of the Agent Bridge (ADR 0009): approval and strict-mode panels, notifications, and keeping
/// Settings › Agents current. Each prompt is its own floating panel; a cancelled task (the agent left, the broker
/// timed out, the vault locked) closes it.
@MainActor
final class AppAgentHost: AgentHost {
    private let model: AppModel
    private let authenticator: any LocalAuthenticator = BiometricAuthenticator()
    private var askedForNotifications = false

    init(model: AppModel) { self.model = model }

    func askAccess(_ prompt: AgentAccessPrompt) async -> AgentDecision {
        switch await show(.access(prompt)) {
        case .allowed(let origin, let scope, let totp): .allow(origin: origin, scope: scope, totp: totp)
        case .timedOut: .timeout
        case .denied: .deny
        }
    }

    func askConsent(_ prompt: AgentConsentPrompt) async -> Bool {
        if case .allowed = await show(.consent(prompt)) { return true }
        return false
    }

    func confirmPresence(_ order: AgentFillOrder) async -> Bool {
        if case .allowed = await show(.presence(order)) { return true }
        return false
    }

    func notify(title: String, body: String) async {
        let center = UNUserNotificationCenter.current()
        if !askedForNotifications {
            askedForNotifications = true
            _ = try? await center.requestAuthorization(options: [.alert])
        }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        try? await center.add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }

    func agentsChanged() async {
        await model.agents?.refresh()
    }

    // MARK: Panels

    private func show(_ kind: AgentPromptModel.Kind) async -> AgentPromptModel.Outcome {
        let service = model.service
        let box = PromptBox()
        let outcome = await withTaskCancellationHandler {
            await withCheckedContinuation { (c: CheckedContinuation<AgentPromptModel.Outcome, Never>) in
                let m = AgentPromptModel(
                    kind, authenticator: authenticator,
                    verify: { (try? await service.verifyPassword($0)) ?? false },
                    finish: { c.resume(returning: $0) })
                box.model = m
                let p = NSPanel(
                    contentRect: .zero, styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
                p.titleVisibility = .hidden
                p.titlebarAppearsTransparent = true
                p.isFloatingPanel = true
                p.level = .modalPanel
                p.hidesOnDeactivate = false
                p.isReleasedWhenClosed = false
                p.contentViewController = NSHostingController(rootView: AgentPromptView(model: m))
                p.center()
                NSApp.activate()
                p.makeKeyAndOrderFront(nil)
                box.panel = p
            }
        } onCancel: {
            Task { @MainActor in box.model?.cancel() }
        }
        box.panel?.close()
        return outcome
    }
}

/// The open prompt, for the cancellation handler (which runs off the main actor and only hops back to it).
private final class PromptBox: @unchecked Sendable {
    @MainActor var model: AgentPromptModel?
    @MainActor var panel: NSPanel?
}

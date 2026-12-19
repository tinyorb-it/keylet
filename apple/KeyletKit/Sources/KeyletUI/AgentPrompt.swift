#if os(macOS)
import SwiftUI
import KeyletKit

/// One Agent Bridge question for the owner (ADR 0009): a grant, the list-everything consent, or strict mode's
/// confirmation of one fill. Trusted fields (the label chosen at Connect, the item, the exact origin, the scope) come
/// first; what the agent wrote (purpose, its self-reported name) is shown below them as quoted, one-line, untrusted
/// text. 60 s without an answer is a denial; Return does nothing. An Allow needs Touch ID, or the master password when
/// Touch ID is unavailable or declined.
@MainActor @Observable
public final class AgentPromptModel {
    public enum Kind {
        case access(AgentAccessPrompt)
        case consent(AgentConsentPrompt)
        case presence(AgentFillOrder)
    }

    public enum Outcome: Equatable {
        case denied, timedOut
        case allowed(origin: String, scope: AgentScope, totp: Bool)
    }

    public static let timeout: Duration = .seconds(60)

    public let kind: Kind
    public var origin: String
    public var scope: AgentScope = .oneUse
    public var totp: Bool
    public var password = ""
    /// Touch ID was unavailable or declined: the master password confirms instead.
    public private(set) var needsPassword = false
    public private(set) var busy = false
    public private(set) var error: String?
    public private(set) var secondsLeft = 60

    private let authenticator: any LocalAuthenticator
    private let verify: (String) async -> Bool
    private var finish: ((Outcome) -> Void)?
    private var timer: Task<Void, Never>?

    public init(
        _ kind: Kind, authenticator: any LocalAuthenticator, verify: @escaping (String) async -> Bool,
        finish: @escaping (Outcome) -> Void
    ) {
        self.kind = kind
        self.authenticator = authenticator
        self.verify = verify
        self.finish = finish
        switch kind {
        case .access(let p):
            origin = p.origins.first ?? ""
            totp = p.wantsTotp && p.hasTotp
        case .consent:
            origin = ""
            totp = false
        case .presence(let o):
            origin = o.origin
            totp = false
        }
        let deadline = ContinuousClock.now + Self.timeout
        timer = Task { [weak self] in
            while !Task.isCancelled {
                let left = max(0, Int((deadline - ContinuousClock.now).components.seconds))
                self?.secondsLeft = left
                if left == 0 {
                    self?.end(.timedOut)
                    return
                }
                try? await Task.sleep(for: .milliseconds(250))
            }
        }
    }

    public var agentLabel: String {
        switch kind {
        case .access(let p): p.agentLabel
        case .consent(let p): p.agentLabel
        case .presence(let o): o.agentLabel
        }
    }

    /// The trusted line under the title.
    public var title: String {
        switch kind {
        case .access: "\(agentLabel) wants to sign in"
        case .consent: "\(agentLabel) wants to see your logins"
        case .presence: "Confirm this fill"
        }
    }

    /// The reason in the system's Touch ID sheet: it carries the item and the origin.
    public var touchIDReason: String {
        switch kind {
        case .access(let p): "let \(agentLabel) fill \(p.itemTitle) on \(origin)"
        case .consent: "let \(agentLabel) see the titles and sites of all your logins"
        case .presence(let o): "let \(agentLabel) fill \(o.itemTitle) on \(o.origin) in a browser under automation"
        }
    }

    /// The one sentence about what an approval really allows (review B1).
    public var notice: String? {
        guard case .access(let p) = kind else { return nil }
        return agentPromptNotice(agent: agentLabel, origin: origin, username: p.username)
    }

    public func deny() { end(.denied) }

    /// Allow: Touch ID first; the password field when that isn't possible or was declined.
    public func allow() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        error = nil
        if needsPassword {
            guard !password.isEmpty else { return }
            let ok = await verify(password)
            password = ""
            guard ok else {
                error = "That's not your master password."
                return
            }
        } else {
            switch await authenticator.authenticate(reason: touchIDReason) {
            case .approved: break
            case .cancelled, .unavailable:
                needsPassword = true
                return
            }
        }
        end(.allowed(origin: origin, scope: scope, totp: totp))
    }

    /// The prompt went away for another reason (the agent left, the broker timed it out, the vault locked).
    public func cancel() { end(.denied) }

    private func end(_ outcome: Outcome) {
        timer?.cancel()
        timer = nil
        password = ""
        let f = finish
        finish = nil
        f?(outcome)
    }
}

public struct AgentPromptView: View {
    @Bindable var model: AgentPromptModel

    public init(model: AgentPromptModel) { self.model = model }

    public var body: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.md) {
            HStack(spacing: KeyletTokens.Spacing.sm) {
                Image(systemName: "key.viewfinder").font(.system(size: 22, weight: .medium))
                    .foregroundStyle(KeyletTokens.Colors.ink).accessibilityHidden(true)
                Text(model.title).keyletType(KeyletTokens.Typography.headline)
                    .foregroundStyle(KeyletTokens.Colors.ink)
            }
            trusted
            untrusted
            if let notice = model.notice {
                Text(notice).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if model.needsPassword {
                SecureField("Master password", text: $model.password)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { Task { await model.allow() } }
                    .accessibilityIdentifier("agent.prompt.password")
            }
            if let e = model.error {
                Text(e).keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.warn)
            }
            HStack {
                Text("Closes in \(model.secondsLeft) s").keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2()).monospacedDigit()
                Spacer()
                Button("Deny") { model.deny() }
                    .keyboardShortcut(.cancelAction)
                    .buttonStyle(KeyletButtonStyle()).fixedSize()
                    .accessibilityIdentifier("agent.prompt.deny")
                // Not bound to Return (review S2): an approval is always a deliberate click.
                Button(model.needsPassword ? "Allow with Password" : "Allow…") { Task { await model.allow() } }
                    .keyletPrimaryButton()
                    .disabled(model.busy || (model.needsPassword && model.password.isEmpty))
                    .accessibilityIdentifier("agent.prompt.allow")
            }
        }
        .padding(KeyletTokens.Spacing.lg)
        .frame(width: 440)
    }

    @ViewBuilder private var trusted: some View {
        VStack(alignment: .leading, spacing: KeyletTokens.Spacing.sm) {
            switch model.kind {
            case .access(let p):
                field("Login", "\(p.itemTitle)\(p.username.isEmpty ? "" : " · \(p.username)")")
                if p.origins.count > 1 {
                    Picker("Website", selection: $model.origin) {
                        ForEach(p.origins, id: \.self) { Text($0).tag($0) }
                    }
                    .accessibilityIdentifier("agent.prompt.origin")
                } else {
                    field("Website", model.origin)
                }
                Picker("Allow", selection: $model.scope) {
                    Text("One use").tag(AgentScope.oneUse)
                    Text("15 minutes").tag(AgentScope.fifteenMinutes)
                    Text("Until Keylet locks").tag(AgentScope.session)
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("agent.prompt.scope")
                if p.hasTotp {
                    Toggle("Also fill the one-time code", isOn: $model.totp)
                }
            case .consent:
                Text("It will see the title and website of every login, never a password or a full username.")
                    .keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletTokens.Colors.ink)
                    .fixedSize(horizontal: false, vertical: true)
            case .presence(let o):
                field("Login", o.itemTitle)
                field("Website", o.origin)
                Text(AgentBridge.strictPromise).keyletType(KeyletTokens.Typography.body)
                    .foregroundStyle(KeyletInk2()).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    @ViewBuilder private var untrusted: some View {
        switch model.kind {
        case .access(let p):
            quoted("Purpose, as the agent wrote it", p.purpose)
            if !p.clientName.isEmpty { quoted("The agent calls itself", p.clientName) }
        case .consent(let p):
            if !p.clientName.isEmpty { quoted("The agent calls itself", p.clientName) }
        case .presence:
            EmptyView()
        }
    }

    private func field(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
                .frame(width: 70, alignment: .leading)
            Text(value).keyletType(KeyletTokens.Typography.title).foregroundStyle(KeyletTokens.Colors.ink)
                .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
        }
    }

    private func quoted(_ label: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).keyletType(KeyletTokens.Typography.label).foregroundStyle(KeyletInk2())
            Text("“\(text)”").keyletType(KeyletTokens.Typography.body).foregroundStyle(KeyletInk2())
                .lineLimit(1).truncationMode(.tail)
        }
    }
}
#endif

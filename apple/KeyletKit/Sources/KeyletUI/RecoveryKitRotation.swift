import Foundation
import Observation
import KeyletKit

/// The steps of making a new Recovery Kit from an unlocked vault, kept out of the views so the
/// cancel paths can be tested.
///
/// Order: master password (always asked for a Kit rotation, since the new kit must re-seal the
/// vault's admin key; skipped only for the offer right after recovery) → a warning that the current
/// kit stops working (only when replacing) → the new kit is made but not stored → the person
/// confirms they saved it → it is stored. Any exit before the last step calls `cancel()`, so the
/// current kit keeps working.
@MainActor @Observable
final class RecoveryKitRotation {
    enum Stage: Equatable {
        case password
        case warning
        case working
        case kit(String)
        case committing
        case done
        case failed(String)
    }

    private(set) var stage: Stage
    /// Set when storing the confirmed kit failed; the kit stays on screen so the person can try again.
    private(set) var commitError: String?
    let replacing: Bool
    /// The upgraded vault's kit (ADR 0013 V6): made without the password, stored with it, so the
    /// password is kept until the kit is stored or cancelled. No warning: no chain kit exists yet.
    let chain: Bool
    @ObservationIgnored private let model: AppModel
    @ObservationIgnored private var hasPending = false
    @ObservationIgnored private var started = false
    /// The verified master password, kept only until the kit is made, stored or cancelled.
    @ObservationIgnored private var password: String?

    /// - Parameters:
    ///   - replacing: true when a kit exists, so the person is warned that it will stop working.
    ///   - requirePassword: false for the offer right after recovery, where the password was just set.
    init(model: AppModel, replacing: Bool, requirePassword: Bool = true, warn: Bool? = nil, chain: Bool = false) {
        self.model = model
        self.replacing = replacing && !chain
        self.chain = chain
        if requirePassword || chain {
            stage = .password
        } else if warn ?? replacing {
            stage = .warning
        } else {
            stage = .working
        }
    }

    /// Runs the first automatic step if the flow starts at `working`. Safe to call repeatedly.
    func start() async {
        guard !started, stage == .working else { return }
        started = true
        await begin()
    }

    /// Checks the master password; on success moves on to the warning or the new kit.
    func submitPassword(_ password: String) async {
        guard stage == .password, await model.verifyPassword(password) else { return }
        self.password = password
        if replacing {
            stage = .warning
        } else {
            started = true
            await begin()
        }
    }

    /// "Make a new kit" on the warning step.
    func confirmWarning() async {
        guard stage == .warning else { return }
        started = true
        await begin()
    }

    private func begin() async {
        stage = .working
        let kit: String?
        if chain {
            kit = await model.beginChainRecoveryKit()
        } else {
            kit = await model.beginRecoveryRotation(password: password)
            password = nil
        }
        if let kit {
            hasPending = true
            stage = .kit(kit)
        } else {
            stage = .failed(model.errorMessage ?? "Something went wrong. Please try again.")
        }
    }

    /// The person typed a group back correctly: store the new kit. The old one stops working.
    func confirmSaved() async {
        guard case .kit(let kit) = stage else { return }
        stage = .committing
        commitError = nil
        let stored = chain
            ? await model.commitChainRecoveryKit(password: password ?? "")
            : await model.commitRecoveryRotation()
        if stored {
            password = nil
            hasPending = false
            stage = .done
        } else {
            commitError = model.errorMessage
                ?? (chain ? "Something went wrong. Please try again." : "Something went wrong. Your current Recovery Kit still works.")
            stage = .kit(kit)
        }
    }

    /// Back, cancel, close, dismissed sheet or lock: drop the pending kit. Does nothing after a commit.
    func cancel() async {
        password = nil
        guard hasPending else { return }
        hasPending = false
        // A chain kit is only held in memory until stored; the next one replaces it.
        if !chain { await model.cancelRecoveryRotation() }
    }

    /// For `onDisappear`, which can't await.
    func cancelInBackground() {
        password = nil
        guard hasPending else { return }
        Task { await cancel() }
    }

    var successMessage: String {
        if chain { return "Your new Recovery Kit is ready. Use it for your upgraded vault." }
        return replacing ? "Your new Recovery Kit is ready. The old one no longer works." : "Your Recovery Kit is ready."
    }
}

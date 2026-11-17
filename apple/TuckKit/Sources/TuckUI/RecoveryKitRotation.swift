import Foundation
import Observation
import TuckKit

/// The steps of making a new Recovery Kit from an unlocked vault, kept out of the views so the
/// cancel paths can be tested.
///
/// Order: master password (unless entered within the last two minutes) → a warning that the current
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
    @ObservationIgnored private let model: AppModel
    @ObservationIgnored private var hasPending = false
    @ObservationIgnored private var started = false

    /// - Parameters:
    ///   - replacing: true when a kit exists, so the person is warned that it will stop working.
    ///   - requirePassword: false for the offer right after recovery, where the password was just set.
    init(model: AppModel, replacing: Bool, requirePassword: Bool = true, warn: Bool? = nil) {
        self.model = model
        self.replacing = replacing
        if requirePassword && !model.isRecentlyAuthenticated {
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
        if let kit = await model.beginRecoveryRotation() {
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
        if await model.commitRecoveryRotation() {
            hasPending = false
            stage = .done
        } else {
            commitError = model.errorMessage ?? "Something went wrong. Your current Recovery Kit still works."
            stage = .kit(kit)
        }
    }

    /// Back, cancel, close, dismissed sheet or lock: drop the pending kit. Does nothing after a commit.
    func cancel() async {
        guard hasPending else { return }
        hasPending = false
        await model.cancelRecoveryRotation()
    }

    /// For `onDisappear`, which can't await.
    func cancelInBackground() {
        guard hasPending else { return }
        Task { await cancel() }
    }

    var successMessage: String {
        replacing ? "Your new Recovery Kit is ready. The old one no longer works." : "Your Recovery Kit is ready."
    }
}

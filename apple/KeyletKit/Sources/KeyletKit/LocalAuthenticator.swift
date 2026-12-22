import Foundation
import LocalAuthentication

/// What a fresh local check said.
public enum LocalAuthResult: Equatable, Sendable {
    /// The person passed Touch ID just now.
    case approved
    /// The person cancelled, or failed the check. Nothing may be revealed.
    case cancelled
    /// Biometrics can't be used here (none enrolled, no sensor, locked out): ask for the master password instead.
    case unavailable
}

/// A fresh check of the person at the keyboard, asked before the most sensitive reveals (ADR 0011 §11: copying an
/// SSH private key). Behind a protocol so tests can answer for it.
public protocol LocalAuthenticator: Sendable {
    func authenticate(reason: String) async -> LocalAuthResult
}

/// Touch ID through `LAContext`. Every call makes a new context, so a check from a minute ago never counts.
public struct BiometricAuthenticator: LocalAuthenticator {
    public init() {}

    public func authenticate(reason: String) async -> LocalAuthResult {
        let context = LAContext()
        // No "Enter Password" fallback button: the device password is not the Keylet master password.
        context.localizedFallbackTitle = ""
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return .unavailable
        }
        do {
            let ok = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
            return ok ? .approved : .cancelled
        } catch let e as LAError {
            switch e.code {
            case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet: return .unavailable
            default: return .cancelled
            }
        } catch {
            return .cancelled
        }
    }
}

/// An authenticator whose answer is fixed. For previews, tests and the debug launch options.
public final class FixedAuthenticator: LocalAuthenticator, @unchecked Sendable {
    private let lock = NSLock()
    private var answer: LocalAuthResult
    private var asked = 0

    public init(_ answer: LocalAuthResult) { self.answer = answer }

    /// How many times it was asked.
    public var timesAsked: Int { lock.withLock { asked } }

    public func set(_ answer: LocalAuthResult) { lock.withLock { self.answer = answer } }

    public func authenticate(reason: String) async -> LocalAuthResult {
        lock.withLock {
            asked += 1
            return answer
        }
    }
}

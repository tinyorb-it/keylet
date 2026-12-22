import SwiftUI
import KeyletKit

/// Where the master-password back-off stands (CRYPTO.md §5.1), as the views need it.
enum LockoutState: Equatable {
    /// Never locked out since the last success.
    case none
    /// Attempts are refused for this many more seconds.
    case waiting(seconds: Int)
    /// A lockout just ended; the next attempt is allowed.
    case expired

    var isWaiting: Bool { if case .waiting = self { true } else { false } }

    /// State at `date` for a lockout ending at `until`.
    static func at(_ date: Date, until: Date?) -> LockoutState {
        guard let until else { return .none }
        let left = until.timeIntervalSince(date)
        return left > 0 ? .waiting(seconds: Int(left.rounded(.up))) : .expired
    }
}

/// Hands its content the live lockout state, ticking once a second only while a lockout is on record.
/// Reads `lockedOutUntil` (observed), so a new failure redraws it at once.
struct LockoutAware<Content: View>: View {
    private let until: @MainActor () -> Date?
    private let content: (LockoutState) -> Content

    init(model: AppModel, @ViewBuilder content: @escaping (LockoutState) -> Content) {
        until = { model.lockedOutUntil }
        self.content = content
    }

    /// For a counter other than the unlock screen's. `until` is read in `body`, so changes redraw.
    init(until: @escaping @MainActor () -> Date?, @ViewBuilder content: @escaping (LockoutState) -> Content) {
        self.until = until
        self.content = content
    }

    var body: some View {
        if let until = until() {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                content(.at(context.date, until: until))
            }
        } else {
            content(.none)
        }
    }
}

/// The one-line status under a master-password field: the lockout countdown, else the last error.
/// A stale "wrong password" never shows once a lockout has been served.
struct LockoutNotice: View {
    let state: LockoutState
    let error: String?

    var body: some View {
        Group {
            switch state {
            case .waiting(let seconds):
                Text(AppModel.lockoutMessage(seconds: seconds))
                    .foregroundStyle(KeyletTokens.Colors.warn)
            case .expired:
                Text("You can try again now.").foregroundStyle(KeyletInk2())
            case .none:
                if let error { Text(error).foregroundStyle(KeyletTokens.Colors.danger) }
                else { Text(" ").accessibilityHidden(true) }
            }
        }
        .keyletType(KeyletTokens.Typography.body)
        .fixedSize(horizontal: false, vertical: true)
        .frame(minHeight: 18)
    }
}

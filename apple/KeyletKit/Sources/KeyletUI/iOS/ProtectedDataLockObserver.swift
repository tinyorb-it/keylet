#if os(iOS)
import UIKit

/// Locks the vault when the device locks (protected data is about to become unavailable).
public final class ProtectedDataLockObserver {
    private var token: NSObjectProtocol?

    public init(model: AppModel) {
        token = NotificationCenter.default.addObserver(
            forName: UIApplication.protectedDataWillBecomeUnavailableNotification,
            object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated { model.lock() }
        }
    }

    isolated deinit {
        if let token { NotificationCenter.default.removeObserver(token) }
    }
}
#endif

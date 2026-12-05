import Foundation
#if canImport(AppKit)
import AppKit
#elseif canImport(UIKit)
import UIKit
import UniformTypeIdentifiers
#endif

/// The platform clipboard, behind a protocol so the app model is testable and iOS can supply `UIPasteboard`.
public protocol Clipboard: AnyObject {
    /// Places `text` marked as concealed/transient (clipboard managers must not record it).
    /// Returns a token identifying this write for `clearIfUnchanged`.
    func copyConcealed(_ text: String, expiresIn: TimeInterval?) -> Int
    /// Clears the clipboard only if nothing else has been copied since `token`.
    func clearIfUnchanged(since token: Int)
    /// True if the system expires the item itself (iOS `expirationDate`), so no timer is needed.
    var expiresNatively: Bool { get }
}

#if canImport(AppKit)
/// `NSPasteboard` with the nspasteboard.org markers for concealed and transient data.
public final class SystemClipboard: Clipboard {
    private let pasteboard: NSPasteboard
    public var expiresNatively: Bool { false }

    public init(pasteboard: NSPasteboard = .general) {
        self.pasteboard = pasteboard
    }

    public func copyConcealed(_ text: String, expiresIn: TimeInterval?) -> Int {
        let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
        let transient = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")
        pasteboard.clearContents()
        pasteboard.declareTypes([.string, concealed, transient], owner: nil)
        pasteboard.setString(text, forType: .string)
        pasteboard.setData(Data(), forType: concealed)
        pasteboard.setData(Data(), forType: transient)
        return pasteboard.changeCount
    }

    public func clearIfUnchanged(since token: Int) {
        guard pasteboard.changeCount == token else { return }
        pasteboard.clearContents()
    }
}
#elseif canImport(UIKit)
/// `UIPasteboard` kept on this device only, with a system expiry.
public final class SystemClipboard: Clipboard {
    private var writes = 0
    public var expiresNatively: Bool { true }
    public init() {}

    public func copyConcealed(_ text: String, expiresIn: TimeInterval?) -> Int {
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if let expiresIn { options[.expirationDate] = Date(timeIntervalSinceNow: expiresIn) }
        UIPasteboard.general.setItems([[UTType.plainText.identifier: text]], options: options)
        writes += 1
        return writes
    }

    public func clearIfUnchanged(since token: Int) {}
}
#endif

/// A clipboard that lives in memory. Used by tests and previews.
public final class InMemoryClipboard: Clipboard {
    public private(set) var contents: String?
    public private(set) var changeCount = 0
    public private(set) var lastExpiry: TimeInterval?
    public var expiresNatively: Bool { false }
    public init() {}

    public func copyConcealed(_ text: String, expiresIn: TimeInterval?) -> Int {
        contents = text
        lastExpiry = expiresIn
        changeCount += 1
        return changeCount
    }

    public func clearIfUnchanged(since token: Int) {
        guard token == changeCount else { return }
        contents = nil
        changeCount += 1
    }

    /// Simulates another app copying something.
    public func foreignCopy(_ text: String) {
        contents = text
        changeCount += 1
    }
}

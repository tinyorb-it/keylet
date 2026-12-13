import Foundation

/// Settings › Browser words for a paired extension (ADR 0013 Phase 5b), the same as the desktop's
/// `web/desktop/src/extension.ts`.
public enum PairedBrowserCopy {
    /// Shown when the app refused an old (v1) handshake from this extension, until it connects with v2.
    public static let updateNote = "Update the Keylet extension in this browser."

    /// The paired browser's row help: the update note in the warning colour, or when it connected.
    public static func detail(_ b: PairedBrowser, needsUpdate: Bool) -> (text: String, warn: Bool) {
        if needsUpdate { return (updateNote, true) }
        return ("Connected \(b.pairedDate.formatted(date: .abbreviated, time: .omitted))", false)
    }
}

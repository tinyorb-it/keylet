import SwiftUI
import CoreTransferable
import UniformTypeIdentifiers

// What a drag inside the vault window carries. Both are declared in the Mac target's Info.plist
// (UTExportedTypeDeclarations) and stay inside Keylet: only ids travel, never any item content.

nonisolated extension UTType {
    static let keyletItems = UTType(exportedAs: "app.keylet.dragged-items")
    static let keyletCollection = UTType(exportedAs: "app.keylet.dragged-collection")
}

/// Items dragged from the list onto a collection in the sidebar.
nonisolated struct DraggedItems: Codable, Transferable {
    let ids: [String]

    static var transferRepresentation: some TransferRepresentation {
        CodableRepresentation(contentType: .keyletItems)
    }
}

/// A collection dragged to a new place in the sidebar.
nonisolated struct DraggedCollection: Codable, Transferable {
    let id: String

    static var transferRepresentation: some TransferRepresentation {
        CodableRepresentation(contentType: .keyletCollection)
    }
}

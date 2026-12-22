import Testing
import KeyletKit
@testable import KeyletUI

/// The vault window's sidebar entries and the import button's wording (ADR 0011 app phase).
@MainActor
@Suite struct VaultScopesTests {
    @Test func theSidebarListsEveryKindThenCodes() {
        #expect(VaultScopes.library == [
            .filter(.all), .filter(.logins), .filter(.notes), .filter(.cards), .filter(.identities), .filter(.sshKeys), .codes,
        ])
        #expect(VaultScopes.menu.last == .trash)
    }

    @Test func onlyLiveItemListsOfferCheckboxes() {
        #expect(ListScope.filter(.notes).allowsBulk)
        #expect(ListScope.collection("c").allowsBulk)
        #expect(!ListScope.codes.allowsBulk)
        #expect(!ListScope.trash.allowsBulk)
    }

    @Test func eachEntryHasASymbol() {
        for scope in VaultScopes.menu { #expect(!scope.symbolName.isEmpty) }
        #expect(ListScope.filter(.sshKeys).symbolName == ItemKind.sshKey.symbolName)
    }

    @Test func importButtonCountsWhatTheFileHolds() {
        #expect(ImportView.importTitle(TransferCounts(logins: 1)) == "Import 1 Login")
        #expect(ImportView.importTitle(TransferCounts(logins: 12)) == "Import 12 Logins")
        #expect(ImportView.importTitle(TransferCounts(logins: 2, notes: 1)) == "Import 3 Items")
        #expect(ImportView.importTitle(TransferCounts(cards: 1)) == "Import 1 Item")
        // Collections are not items: a file of logins and collections still says logins.
        #expect(ImportView.importTitle(TransferCounts(logins: 4, collections: 2)) == "Import 4 Logins")
    }
}

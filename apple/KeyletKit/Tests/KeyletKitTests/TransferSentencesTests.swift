import Foundation
import Testing
@testable import KeyletKit

@Suite struct TransferSentencesTests {
    @Test func countsReadAsOneSentence() {
        #expect(TransferCounts().sentence == "nothing")
        #expect(TransferCounts(logins: 1).sentence == "1 login")
        #expect(TransferCounts(logins: 12, passkeys: 2, notes: 3, cards: 2, identities: 1, sshKeys: 1, collections: 4).sentence
                == "12 logins (2 with a passkey), 3 secure notes, 2 cards, 1 identity, 1 SSH key and 4 collections")
        #expect(TransferCounts(notes: 1, collections: 1).sentence == "1 secure note and 1 collection")
        #expect(TransferCounts(logins: 2, passkeys: 1).sentence == "2 logins (1 with a passkey)")
    }

    @Test func totals() {
        let c = TransferCounts(logins: 2, notes: 3, cards: 1, identities: 1, sshKeys: 1, collections: 9)
        #expect(c.items == 8)
        #expect(c.otherItems == 6)
    }

    private func result(added: UInt32 = 0, others: UInt32 = 0, collections: UInt32 = 0, duplicates: UInt32 = 0,
                        invalid: UInt32 = 0, collectionsSkipped: UInt32 = 0) -> ImportResult {
        ImportResult(added: added, passkeysAlreadyPresent: 0, duplicatesSkipped: duplicates, otherItemsAdded: others,
                     collectionsAdded: collections, collectionsSkipped: collectionsSkipped, invalidSkipped: invalid)
    }

    @Test func anImportResultNamesEachKindWhenEverythingCameIn() {
        let file = TransferCounts(logins: 12, passkeys: 1, notes: 3, cards: 2, identities: 1, sshKeys: 1, collections: 4)
        #expect(TransferSentences.added(result(added: 12, others: 7, collections: 4), file: file)
                == "Added 12 logins, 3 secure notes, 2 cards, 1 identity, 1 SSH key and 4 collections.")
    }

    @Test func whenSomeEntriesWereRefusedTheSplitIsNotGuessed() {
        let file = TransferCounts(logins: 2, notes: 3, cards: 2)
        #expect(TransferSentences.added(result(added: 2, others: 4, invalid: 1), file: file)
                == "Added 2 logins and 4 other items.")
        #expect(TransferSentences.added(result(added: 0, others: 1, invalid: 4), file: file) == "Added 1 other item.")
    }

    @Test func nothingNewIsSaidPlainly() {
        #expect(TransferSentences.added(result(), file: TransferCounts(logins: 3)) == "Nothing new was added.")
    }

    @Test func importNotesNameDuplicatesRefusalsAndSkippedCollections() {
        #expect(TransferSentences.addedNotes(result()).isEmpty)
        let notes = TransferSentences.addedNotes(result(duplicates: 2, invalid: 1, collectionsSkipped: 1))
        #expect(notes.count == 3)
        #expect(notes[0].hasPrefix("2 logins were already in your vault"))
        #expect(notes[1].hasPrefix("1 item broke a rule"))
        #expect(notes[2].hasPrefix("1 collection wasn't created"))
    }

    private func summary(logins: UInt32 = 0, passkeys: UInt32 = 0, passkeysOut: UInt32 = 0, notes: UInt32 = 0, cards: UInt32 = 0,
                         identities: UInt32 = 0, ssh: UInt32 = 0, collections: UInt32 = 0, itemsOut: UInt32 = 0,
                         membershipsOut: UInt32 = 0, unknown: UInt32 = 0, trashed: UInt32 = 0) -> ExportSummary {
        ExportSummary(logins: logins, passkeys: passkeys, passkeysLeftOut: passkeysOut, notes: notes, cards: cards,
                      identities: identities, sshKeys: ssh, collections: collections, itemsLeftOut: itemsOut,
                      membershipsLeftOut: membershipsOut, unknownFieldsLeftOut: unknown, trashedLeftOut: trashed)
    }

    @Test func anExportNamesWhatItWrote() {
        #expect(TransferSentences.exported(summary(logins: 3, passkeys: 1, notes: 2, collections: 1))
                == "Exported 3 logins (1 with a passkey), 2 secure notes and 1 collection.")
        #expect(TransferSentences.exported(summary()) == "Exported nothing.")
    }

    @Test func anExportSaysWhatWasLeftOutInOneSentence() {
        #expect(TransferSentences.leftOut(summary(logins: 3), format: .keyletArchive) == nil)
        let bw = TransferSentences.leftOut(summary(logins: 3, membershipsOut: 4), format: .bitwardenJson)
        #expect(bw == "Left out: 4 collection memberships (Bitwarden keeps one folder per item).")
        let csv = TransferSentences.leftOut(summary(passkeysOut: 1, itemsOut: 2, trashed: 3), format: .csv)
        #expect(csv?.hasPrefix("Left out: 2 items the format can't hold") == true)
        #expect(csv?.contains(" and 3 items and collections in the Trash.") == true)
        #expect(csv?.filter { $0 == "." }.count == 1)  // one sentence
    }
}

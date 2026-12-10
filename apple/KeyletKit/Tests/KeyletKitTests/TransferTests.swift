import Foundation
import Testing
@testable import KeyletKit

@Suite struct TransferTests {
    private func makeService() throws -> (VaultService, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keylet-transfer-\(UUID().uuidString)", directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return (try VaultService(pqKeys: .memory(), url: dir.appending(path: "vault.keyletdb"), kdfClass: .constrained), dir)
    }

    private func login(_ title: String) -> LoginInput {
        LoginInput(
            title: title, username: "me@example.com", password: "s3cret-s3cret",
            urls: ["https://\(title.lowercased()).example.com"], notes: "", totp: nil, favorite: false)
    }

    private let pw = "correct horse"

    @Test func csvExportReadCommitRoundTrip() async throws {
        let (a, dirA) = try makeService()
        let (b, dirB) = try makeService()
        defer { try? FileManager.default.removeItem(at: dirA); try? FileManager.default.removeItem(at: dirB) }
        _ = try await a.create(password: pw)
        _ = try await a.add(login("Alpha"))
        _ = try await a.add(login("Beta"))

        let file = dirA.appending(path: "out.csv").path
        let summary = try await a.export(toPath: file, format: .csv, masterPassword: pw, exportPassword: nil)
        #expect(summary.logins == 2)
        let attrs = try FileManager.default.attributesOfItem(atPath: file)
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)

        await #expect(throws: VaultError.fileExists) {
            try await a.export(toPath: file, format: .csv, masterPassword: pw, exportPassword: nil)
        }

        let preview = try await b.readImport(path: file, password: nil)
        #expect(preview.format == .bitwardenCsv)
        #expect(preview.loginCount == 2)
        _ = try await b.create(password: pw)
        let result = try await b.commitImport(preview)
        #expect(result.added == 2)
        #expect(try await b.items().count == 2)
    }

    @Test func wrongMasterPasswordWritesNothing() async throws {
        let (a, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await a.create(password: pw)
        let file = dir.appending(path: "no.csv").path
        await #expect(throws: VaultError.wrongPassword) {
            try await a.export(toPath: file, format: .csv, masterPassword: "nope nope nope", exportPassword: nil)
        }
        #expect(!FileManager.default.fileExists(atPath: file))
    }

    @Test func archivePasswordErrors() async throws {
        let (a, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try await a.create(password: pw)
        _ = try await a.add(login("Alpha"))
        let file = dir.appending(path: "out.keylet").path
        let exportPw = "purple tractor quietly orbiting"
        _ = try await a.export(toPath: file, format: .keyletArchive, masterPassword: pw, exportPassword: exportPw)

        await #expect(throws: VaultError.archivePasswordRequired) {
            try await a.readImport(path: file, password: nil)
        }
        await #expect(throws: VaultError.archiveWrongPassword) {
            try await a.readImport(path: file, password: "wrong wrong wrong")
        }
        let preview = try await a.readImport(path: file, password: exportPw)
        #expect(preview.format == .keyletArchive)
        #expect(preview.loginCount == 1)
        preview.discard()
        #expect(preview.pending.loginCount() == 0)
    }

    /// Bitwarden's password-protected JSON (fixture made by tools/bitwarden-fixtures/gen.mjs) asks for its
    /// password like a .keylet file, and a wrong one is an archive error, never the master-password back-off.
    @Test func passwordProtectedBitwardenJSON() async throws {
        let (a, dir) = try makeService()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "../../core/keylet-import/tests/fixtures/bitwarden_protected_pbkdf2.json")
            .standardizedFileURL.path
        await #expect(throws: VaultError.archivePasswordRequired) {
            try await a.readImport(path: file, password: nil)
        }
        await #expect(throws: VaultError.archiveWrongPassword) {
            try await a.readImport(path: file, password: "not the password")
        }
        let preview = try await a.readImport(path: file, password: "correct horse battery staple")
        #expect(preview.format == .bitwardenJsonProtected)
        #expect(preview.format.displayName == "Bitwarden (password-protected JSON)")
        #expect(preview.loginCount > 0)
        preview.discard()
    }

    @Test func errorMessagesAndFormats() {
        #expect(VaultError.importEncryptedBitwarden(passwordProtected: true).errorDescription?.contains("password-protected") == true)
        #expect(VaultError.importEncryptedBitwarden(passwordProtected: false).errorDescription?.contains("locked to your Bitwarden") == true)
        #expect(ExportFormat.keyletArchive.fileExtension == "keylet" && ExportFormat.keyletArchive.isEncrypted)
        #expect(ExportFormat.csv.fileExtension == "csv" && !ExportFormat.csv.isEncrypted)
        #expect(ImportFormat.chromeCsv.displayName == "Chrome, Edge or Brave (CSV)")
    }

    @Test func skipNotesPluralisation() {
        let none = ImportSkipped(notes: 0, cards: 0, identities: 0, sshKeys: 0, otherTypes: 0, empty: 0, tooLarge: 0, passkeysUnsupported: 0, invalid: 0, fieldsDropped: 0)
        #expect(ImportSkipNotes.lines(none).isEmpty)
        var s = none
        s.notes = 3; s.cards = 1; s.sshKeys = 2; s.otherTypes = 4; s.empty = 5; s.tooLarge = 1; s.passkeysUnsupported = 1; s.invalid = 2; s.fieldsDropped = 1
        let lines = ImportSkipNotes.lines(s)
        #expect(lines.contains("3 secure notes weren't imported. Keylet can't import notes from this kind of file."))
        #expect(lines.contains("1 card wasn't imported. Keylet can't import cards from this kind of file."))
        #expect(lines.contains("2 SSH keys weren't imported. Keylet can't import SSH keys from this kind of file."))
        #expect(lines.contains("4 other items of a kind Keylet doesn't know weren't imported."))
        #expect(lines.contains("5 empty entries were skipped."))
        #expect(lines.contains("1 entry was too large to import."))
        #expect(lines.contains("1 passkey couldn't be imported because its key wasn't usable. Its login was still imported."))
        #expect(lines.contains("2 items weren't imported because their details weren't usable (for example a card number or an SSH key)."))
        #expect(lines.contains("1 value, such as a card expiry date, couldn't be read and was left empty."))
        var one = none
        one.empty = 1; one.identities = 1
        #expect(ImportSkipNotes.lines(one).contains("1 empty entry was skipped."))
        #expect(ImportSkipNotes.lines(one).contains("1 identity wasn't imported. Keylet can't import identities from this kind of file."))
    }
}

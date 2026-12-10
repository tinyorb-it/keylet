import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

@MainActor
@Suite(.serialized) struct TransferModelTests {
    private let pw = "correct horse battery staple"

    private func makeModel() throws -> (AppModel, URL, UserDefaults) {
        let name = "keyletui-tr-\(UUID().uuidString)"
        let dir = FileManager.default.temporaryDirectory.appending(path: name, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let suite = TestDefaults.make(name: name)
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: suite), clipboard: InMemoryClipboard(),
            syncSettings: SyncSettings(defaults: suite))
        return (model, dir, suite)
    }

    private func cleanUp(_ dir: URL, _ suite: UserDefaults) {
        try? FileManager.default.removeItem(at: dir)
        suite.removePersistentDomain(forName: dir.lastPathComponent)
    }

    private func seed(_ model: AppModel) async {
        await model.start()
        await model.createVault(password: pw)
        await model.save(
            LoginInput(title: "Alpha", username: "me", password: "s3cret-s3cret",
                       urls: ["https://alpha.example.com"], notes: "", totp: nil, favorite: false), id: nil)
    }

    private func perms(_ url: URL) -> Int? {
        ((try? FileManager.default.attributesOfItem(atPath: url.path))?[.posixPermissions] as? NSNumber)?.intValue
    }

    @Test func wrongMasterPasswordRecordsFailure() async throws {
        let (model, dir, suite) = try makeModel()
        defer { cleanUp(dir, suite) }
        await seed(model)
        let r = await model.export(format: .csv, masterPassword: "not it", exportPassword: nil)
        #expect(r == nil)
        #expect(model.errorMessage == VaultError.wrongPassword.errorDescription)
        for _ in 0..<4 { _ = await model.export(format: .csv, masterPassword: "not it", exportPassword: nil) }
        #expect(model.lockedOutUntil != nil)
    }

    @Test func archiveWrongPasswordDoesNotTouchBackoff() async throws {
        let (model, dir, suite) = try makeModel()
        defer { cleanUp(dir, suite) }
        await seed(model)
        let out = await model.export(
            format: .keyletArchive, masterPassword: pw, exportPassword: "purple tractor quietly orbiting",
            to: dir.appending(path: "a.keylet"))
        #expect(out?.isTemporary == false)
        let file = dir.appending(path: "a.keylet")

        let none = await model.readImport(from: file, password: nil)
        #expect(none == nil)
        #expect(model.importNeedsPassword)
        #expect(model.errorMessage == nil)

        let bad = await model.readImport(from: file, password: "wrong wrong wrong")
        #expect(bad == nil)
        #expect(model.importNeedsPassword, "stays on the password step")
        #expect(model.errorMessage == VaultError.archiveWrongPassword.errorDescription)
        #expect(model.lockedOutUntil == nil)
    }

    @Test func tempExportPermissionsAndLockCleanup() async throws {
        let (model, dir, suite) = try makeModel()
        defer { cleanUp(dir, suite) }
        await seed(model)
        let out = try #require(await model.export(format: .csv, masterPassword: pw, exportPassword: nil))
        #expect(out.isTemporary)
        let folder = out.fileURL.deletingLastPathComponent()
        #expect(folder.lastPathComponent.hasPrefix("KeyletExport-"))
        #expect(perms(folder) == 0o700)
        #expect(perms(out.fileURL) == 0o600)
        #expect(out.summary.logins == 1)

        // A pending import is discarded on lock.
        let preview = try #require(await model.readImport(from: out.fileURL, password: nil))
        #expect(preview.loginCount == 1)
        model.lock()
        #expect(!FileManager.default.fileExists(atPath: folder.path))
        #expect(preview.loginCount == 1)  // copied at creation
        #expect(preview.pending.loginCount() == 0)
    }

    @Test func finishExportRemovesFolder() async throws {
        let (model, dir, suite) = try makeModel()
        defer { cleanUp(dir, suite) }
        await seed(model)
        let out = try #require(await model.export(format: .csv, masterPassword: pw, exportPassword: nil))
        model.finishExport()
        #expect(!FileManager.default.fileExists(atPath: out.fileURL.deletingLastPathComponent().path))
    }

    @Test func importCommitsAndRefreshes() async throws {
        let (model, dir, suite) = try makeModel()
        defer { cleanUp(dir, suite) }
        await seed(model)
        let out = try #require(await model.export(format: .csv, masterPassword: pw, exportPassword: nil))
        let preview = try #require(await model.readImport(from: out.fileURL, password: nil))
        #expect(model.canImport)
        let r = await model.commitImport(preview)
        // Re-importing our own export: the exact copy is skipped, not added twice.
        #expect(r?.added == 0)
        #expect(r?.duplicatesSkipped == 1)
        #expect(model.items.count == 1)
        model.finishExport()
    }

    @Test func sweepRemovesOnlyExportFolders() throws {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory
        let planted = tmp.appending(path: "KeyletExport-sweeptest-\(UUID().uuidString)")
        let other = tmp.appending(path: "other-sweeptest-\(UUID().uuidString)")
        try fm.createDirectory(at: planted, withIntermediateDirectories: true)
        try fm.createDirectory(at: other, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: other); try? fm.removeItem(at: planted) }
        AppModel.sweepExportLeftovers()
        #expect(!fm.fileExists(atPath: planted.path))
        #expect(fm.fileExists(atPath: other.path))
    }
}

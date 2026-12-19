import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

@MainActor
@Suite(.serialized) struct CopyFeedbackTests {
    // MARK: Timing

    @Test func copiedStateLastsOneAndAHalfSeconds() {
        #expect(CopyFeedback.visibleFor == .milliseconds(1500))
    }

    @Test func flashShowsThenClears() async throws {
        let flash = CopyFlash(visibleFor: .milliseconds(60))
        #expect(!flash.isActive("Username"))
        flash.fire("Username")
        #expect(flash.isActive("Username"))
        #expect(!flash.isActive("Password"))
        try await Task.sleep(for: .milliseconds(250))
        #expect(!flash.isActive("Username"))
    }

    @Test func copyingAgainRestartsTheTimer() async throws {
        let flash = CopyFlash(visibleFor: .milliseconds(150))
        flash.fire("a")
        try await Task.sleep(for: .milliseconds(100))
        flash.fire("a")  // the first timer would end at 150 ms
        try await Task.sleep(for: .milliseconds(100))
        #expect(flash.isActive("a"))  // 200 ms in, but only 100 ms since the last copy
        try await Task.sleep(for: .milliseconds(250))
        #expect(!flash.isActive("a"))
    }

    @Test func aSecondKeyReplacesTheFirst() {
        let flash = CopyFlash(visibleFor: .seconds(5))
        flash.fire("Username")
        flash.fire("Password")
        #expect(!flash.isActive("Username"))
        #expect(flash.isActive("Password"))
    }

    // MARK: Motion

    @Test func theMorphIsInstantUnderReduceMotionAndForKeyboardCopies() {
        #expect(CopyFeedback.animation(reduceMotion: false, animated: true) != nil)
        #expect(CopyFeedback.animation(reduceMotion: true, animated: true) == nil)
        #expect(CopyFeedback.animation(reduceMotion: false, animated: false) == nil)
        #expect(CopyFeedback.animation(reduceMotion: true, animated: false) == nil)
    }

    // MARK: The model

    private func makeModel() throws -> (AppModel, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keyletui-copyfeedback-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let defaults = TestDefaults.make("keyletui-copyfeedback")
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: defaults),
            clipboard: InMemoryClipboard(), syncSettings: SyncSettings(defaults: defaults))
        return (model, dir)
    }

    private func login(_ title: String) -> LoginInput {
        LoginInput(title: title, username: "me@example.com", password: "pw-\(title)",
                   urls: ["https://\(title.lowercased()).example.com"], notes: "", totp: nil, favorite: false)
    }

    @Test func copySaveAndDeletePlayTheirHaptics() async throws {
        let (model, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        let rec = HapticRecorder()
        try await Haptics.$recorder.withValue(rec) {

            await model.start()
            await model.createVault(password: "correct horse battery staple")
            let id = try #require(await model.save(login("Alpha"), id: nil))
            #expect(rec.played == [.save])

            await model.copy(.password, itemID: id)
            model.copyText("generated")
            #expect(rec.played == [.save, .copy, .copy])

            await model.trash(id: id)
            #expect(rec.played.last == .delete)
            _ = await model.deleteForever(id: id, password: "correct horse battery staple")
            #expect(rec.played.suffix(2) == [.delete, .delete])
        }
    }

    @Test func restoringAnOldValueFromHistoryPlaysTheSaveHapticOnlyWhenItWorked() async throws {
        let (model, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        let rec = HapticRecorder()
        try await Haptics.$recorder.withValue(rec) {
            await model.start()
            await model.createVault(password: "correct horse battery staple")
            let id = try #require(await model.save(login("Alpha"), id: nil))
            _ = await model.save(login("Beta"), id: id)
            rec.played = []

            #expect(await model.restoreHistoryValue(itemID: id, field: .password, value: "pw-Alpha"))
            #expect(rec.played == [.save])
            rec.played = []
            #expect(!(await model.restoreHistoryValue(itemID: String(repeating: "0", count: 32), field: .password, value: "x")))
            #expect(rec.played.isEmpty)
        }
    }

    @Test func aCopiedLoginIsMarkedCopiedForAboutOneAndAHalfSeconds() async throws {
        let (model, dir) = try makeModel()
        defer { try? FileManager.default.removeItem(at: dir) }
        try await Haptics.$recorder.withValue(HapticRecorder()) {
            await model.start()
            await model.createVault(password: "correct horse battery staple")
            let id = try #require(await model.save(login("Alpha"), id: nil))

            await model.copy(.password, itemID: id)
            #expect(model.isCopied(.password, itemID: id))
            #expect(!model.isCopied(.code, itemID: id))
            #expect(model.lastCopy?.animated == true)  // not from the keyboard

            try await Task.sleep(for: .milliseconds(1300))
            #expect(model.isCopied(.password, itemID: id))
            try await Task.sleep(for: .milliseconds(500))
            #expect(!model.isCopied(.password, itemID: id))
        }
    }
}

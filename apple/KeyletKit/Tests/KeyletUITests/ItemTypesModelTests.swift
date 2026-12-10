import Foundation
import Testing
import KeyletKit
@testable import KeyletUI

/// Notes, cards, identities, SSH keys and collections through the app model (ADR 0011 app phase).
@MainActor
@Suite(.serialized) struct ItemTypesModelTests {
    private let password = "correct horse battery staple"

    private struct Rig {
        let model: AppModel
        let clipboard: InMemoryClipboard
        let auth: FixedAuthenticator
        let defaults: UserDefaults
        let dir: URL
    }

    private func makeRig(auth answer: LocalAuthResult = .approved) async throws -> Rig {
        let dir = FileManager.default.temporaryDirectory
            .appending(path: "keyletui-types-\(UUID().uuidString)", directoryHint: .isDirectory)
        let service = try VaultService(pqKeys: .memory(), url: dir.appending(path: "v.keyletdb"), kdfClass: .constrained)
        let defaults = TestDefaults.make("keyletui-types")
        let clipboard = InMemoryClipboard()
        let auth = FixedAuthenticator(answer)
        let model = AppModel(
            service: service, settings: KeyletSettings(defaults: defaults), clipboard: clipboard,
            syncSettings: SyncSettings(defaults: defaults), authenticator: auth)
        await model.start()
        await model.createVault(password: password)
        return Rig(model: model, clipboard: clipboard, auth: auth, defaults: defaults, dir: dir)
    }

    private func addNote(_ m: AppModel, _ title: String, body: String = "") async throws -> String {
        try #require(await m.save(NoteInput(title: title, body: body, favorite: false), id: nil))
    }

    private func addCard(_ m: AppModel, _ title: String, number: String = "4242 4242 4242 4242") async throws -> String {
        var d = CardDraft()
        d.title = title
        d.holder = "Alex Morgan"
        d.number = number
        d.code = "123"
        return try #require(await m.save(d.input, id: nil))
    }

    private func addLogin(_ m: AppModel, _ title: String) async throws -> String {
        try #require(await m.save(
            LoginInput(title: title, username: "me@example.com", password: "pw-\(title)", urls: ["https://\(title.lowercased()).example.com"],
                       notes: "", totp: nil, favorite: false), id: nil))
    }

    // MARK: Showing every kind

    @Test func theListShowsEveryKindWithItsOwnSubtitle() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        _ = try await addLogin(m, "GitHub")
        _ = try await addNote(m, "Wi-Fi", body: "Network: home\nPassword: hunter2")
        _ = try await addCard(m, "Visa")
        var identity = IdentityDraft()
        identity.title = "Me"
        identity.firstName = "Alex"
        identity.lastName = "Morgan"
        #expect(await m.save(identity.input, id: nil) != nil)
        var ssh = SshKeyDraft()
        ssh.title = "deploy"
        let made = await m.create(ssh)
        #expect(made.id != nil && made.error == nil)

        #expect(m.items.count == 5)
        for filter in ItemFilter.allCases { #expect(filter.count(in: m.items) == (filter == .all ? 5 : 1)) }
        #expect(m.logins.count == 1)
        let card = try #require(m.items.first { $0.kind == .card })
        #expect(card.rowSubtitle == "Visa •••• 4242")
        let person = try #require(m.items.first { $0.kind == .identity })
        #expect(person.rowSubtitle == "Alex Morgan")
        let key = try #require(m.items.first { $0.kind == .sshKey })
        #expect(key.rowSubtitle.hasPrefix("ED25519 · SHA256:"))
        let note = try #require(m.items.first { $0.kind == .note })
        #expect(note.rowSubtitle == "Network: home")
    }

    @Test func searchFindsNoteBodiesAndEveryKindButCanBeKeptToLogins() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        _ = try await addLogin(m, "Router")
        _ = try await addNote(m, "Wi-Fi", body: "the router admin page is at 192.168.1.1")
        _ = try await addCard(m, "Router card")
        let all = await m.search("router")
        #expect(Set(all.map(\.kind)) == [.login, .note, .card])
        let note = try #require(all.first { $0.kind == .note })
        #expect(note.rowSubtitle.contains("router admin page"))
        let logins = await m.search("router", loginsOnly: true)
        #expect(logins.map(\.kind) == [.login])
    }

    @Test func searchNeverMatchesTheCardNumberOrCode() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        _ = try await addCard(r.model, "Visa")
        #expect(await r.model.search("4242 4242").isEmpty)
        #expect(await r.model.search("4242424242424242").isEmpty)
    }

    @Test func editingEachKindRoundTrips() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let noteID = try await addNote(m, "Safe", body: "1234")
        #expect(await m.save(NoteInput(title: "Safe", body: "5678", favorite: true), id: noteID) == noteID)
        let note = try #require(await m.note(id: noteID))
        #expect(note.body == "5678" && note.favorite)

        let cardID = try await addCard(m, "Visa")
        var d = CardDraft(try #require(await m.card(id: cardID)))
        d.expiryMonth = 4
        d.expiryYear = 2031
        #expect(await m.save(d.input, id: cardID) == cardID)
        let card = try #require(await m.card(id: cardID))
        #expect(card.expiryMonth == 4 && card.expiryYear == 2031 && card.number == "4242424242424242")
    }

    @Test func aBadCardNumberIsRefusedByTheCoreEvenIfTheFormMissedIt() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        var d = CardDraft()
        d.title = "Bad"
        d.number = "123"
        #expect(await r.model.save(d.input, id: nil) == nil)
        #expect(r.model.errorMessage != nil)
        #expect(r.model.items.isEmpty)
    }

    @Test func bulkFavouriteWorksAcrossKinds() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let ids = [try await addLogin(m, "A"), try await addNote(m, "B"), try await addCard(m, "C")]
        var ssh = SshKeyDraft()
        ssh.title = "D"
        let key = try #require(await m.create(ssh).id)
        var identity = IdentityDraft()
        identity.title = "E"
        let person = try #require(await m.save(identity.input, id: nil))
        let all = ids + [key, person]
        #expect(await m.setFavorite(true, ids: all) == 5)
        #expect(m.items.allSatisfy { $0.favorite })
        #expect(await m.setFavorite(true, ids: all) == 0)
        #expect(await m.setFavorite(false, ids: all) == 5)
        #expect(m.items.allSatisfy { !$0.favorite })
        let card = try #require(await m.card(id: ids[2]))
        #expect(card.number == "4242424242424242")
    }

    @Test func bulkTrashAndRestoreWorkForEveryKind() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let a = try await addNote(m, "A")
        let b = try await addCard(m, "B")
        await m.trash(ids: [a, b])
        #expect(m.items.isEmpty && m.trashedItems.count == 2)
        await m.restore(id: b)
        #expect(m.items.map(\.id) == [b])
    }

    // MARK: Collections

    @Test func collectionsAreCreatedRenamedRecolouredAndCounted() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let work = try #require(await m.createCollection(name: "  Work ", icon: "briefcase", color: "blue"))
        let home = try #require(await m.createCollection(name: "Home", icon: "", color: ""))
        #expect(m.liveCollections.map(\.name) == ["Work", "Home"])
        #expect(m.collection(id: home)?.icon == "folder" && m.collection(id: home)?.color == "graphite")
        #expect(await m.updateCollection(id: work, name: "Office", icon: "house", color: "green"))
        let c = try #require(m.collection(id: work))
        #expect(c.name == "Office" && c.icon == "house" && c.color == "green" && c.itemCount == 0)
        let note = try await addNote(m, "N")
        #expect(await m.setCollections(ids: [note], add: [work]) == 1)
        #expect(m.collection(id: work)?.itemCount == 1)
        #expect(m.items.first?.collections == [work])
    }

    @Test func aBlankCollectionNameIsRefused() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        #expect(await r.model.createCollection(name: "   ", icon: "", color: "") == nil)
        #expect(r.model.collections.isEmpty)
    }

    @Test func oneItemCanBeInSeveralCollectionsAndSelectingFilters() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let a = try #require(await m.createCollection(name: "A", icon: "", color: ""))
        let b = try #require(await m.createCollection(name: "B", icon: "", color: ""))
        let n1 = try await addNote(m, "n1"), c1 = try await addCard(m, "c1"), l1 = try await addLogin(m, "l1")
        #expect(await m.setCollections(ids: [n1, c1], add: [a, b]) == 2)
        #expect(await m.setCollections(ids: [l1], add: [b]) == 1)
        let inA = ListScope.collection(a).items(live: m.items, trashed: m.trashedItems)
        let inB = ListScope.collection(b).items(live: m.items, trashed: m.trashedItems)
        #expect(Set(inA.map(\.id)) == [n1, c1])
        #expect(Set(inB.map(\.id)) == [n1, c1, l1])
        #expect(m.collection(id: b)?.itemCount == 3)
    }

    @Test func bulkAddToAndRemoveFromCollections() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let a = try #require(await m.createCollection(name: "A", icon: "", color: ""))
        let ids = [try await addNote(m, "n"), try await addCard(m, "c"), try await addLogin(m, "l")]
        let selected = { m.items.filter { ids.contains($0.id) } }
        // Nothing yet: clicking A adds to every selected item.
        var step = CollectionMembership.toggle(a, for: selected())
        #expect(await m.setCollections(ids: ids, add: step.add, remove: step.remove) == 3)
        #expect(CollectionMembership.state(of: a, in: selected()) == .all)
        // Doing it again changes nothing.
        #expect(await m.setCollections(ids: ids, add: [a]) == 0)
        // Every item is in A: clicking A removes it from all of them.
        step = CollectionMembership.toggle(a, for: selected())
        #expect(await m.setCollections(ids: ids, add: step.add, remove: step.remove) == 3)
        #expect(CollectionMembership.state(of: a, in: selected()) == .none)
        #expect(m.collection(id: a)?.itemCount == 0)
        // Some of them: the click adds the rest.
        _ = await m.setCollections(ids: [ids[0]], add: [a])
        #expect(CollectionMembership.state(of: a, in: selected()) == .some)
        step = CollectionMembership.toggle(a, for: selected())
        #expect(step.add == [a] && step.remove.isEmpty)
        #expect(await m.setCollections(ids: ids, add: step.add, remove: step.remove) == 2)
        #expect(CollectionMembership.state(of: a, in: selected()) == .all)
    }

    @Test func droppingItemsOnACollectionAddsThem() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let a = try #require(await m.createCollection(name: "A", icon: "", color: ""))
        let ids = [try await addNote(m, "n"), try await addLogin(m, "l")]
        #expect(await m.setCollections(ids: ids, add: [a]) == 2)
        #expect(Set(ListScope.collection(a).items(live: m.items, trashed: []).map(\.id)) == Set(ids))
    }

    @Test func reorderingCollections() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let a = try #require(await m.createCollection(name: "A", icon: "", color: ""))
        let b = try #require(await m.createCollection(name: "B", icon: "", color: ""))
        let c = try #require(await m.createCollection(name: "C", icon: "", color: ""))
        #expect(m.liveCollections.map(\.id) == [a, b, c])
        #expect(await m.moveCollection(c, onto: a))
        #expect(m.liveCollections.map(\.id) == [c, a, b])
        #expect(await m.moveCollection(c, onto: b))
        #expect(m.liveCollections.map(\.id) == [a, b, c])
        #expect(await m.moveCollection(a, by: 1))
        #expect(m.liveCollections.map(\.id) == [b, a, c])
        #expect(await m.moveCollection(b, by: -1) == false)
        #expect(m.liveCollections.map(\.id) == [b, a, c])
    }

    @Test func trashingACollectionKeepsItsItemsAndRestoreBringsTheGroupingBack() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let a = try #require(await m.createCollection(name: "A", icon: "", color: ""))
        let note = try await addNote(m, "n")
        _ = await m.setCollections(ids: [note], add: [a])
        #expect(await m.trashCollection(id: a))
        #expect(m.liveCollections.isEmpty)
        #expect(m.trashedCollections.map(\.id) == [a])
        #expect(m.items.map(\.id) == [note], "the item stays")
        #expect(m.items.first?.collections.isEmpty == true, "the trashed collection's membership is hidden")
        #expect(await m.restoreCollection(id: a))
        #expect(m.liveCollections.map(\.id) == [a])
        #expect(m.items.first?.collections == [a])
        #expect(m.collection(id: a)?.itemCount == 1)
    }

    @Test func emptyingTheTrashDeletesTrashedCollectionsToo() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let a = try #require(await m.createCollection(name: "A", icon: "", color: ""))
        let note = try await addNote(m, "n")
        _ = await m.setCollections(ids: [note], add: [a])
        _ = await m.trashCollection(id: a)
        await m.trash(id: note)
        _ = await m.emptyTrash(password: password)
        #expect(m.collections.isEmpty && m.trashedItems.isEmpty)
    }

    // MARK: SSH private key

    @Test func copyingAPrivateKeyAsksTouchIDAndUsesTheConcealedClipboard() async throws {
        let r = try await makeRig(auth: .approved)
        defer { try? FileManager.default.removeItem(at: r.dir) }
        var ssh = SshKeyDraft()
        ssh.title = "deploy"
        let id = try #require(await r.model.create(ssh).id)
        #expect(await r.model.copySshPrivateKey(id: id) == .copied)
        #expect(r.auth.timesAsked == 1)
        #expect(r.clipboard.contents?.contains("BEGIN OPENSSH PRIVATE KEY") == true)
        #expect(r.clipboard.lastExpiry == TimeInterval(r.model.settings.clipboardClearSeconds))
        #expect(r.model.lastCopy?.kind == .privateKey)
    }

    @Test func aCancelledCheckCopiesNothing() async throws {
        let r = try await makeRig(auth: .cancelled)
        defer { try? FileManager.default.removeItem(at: r.dir) }
        var ssh = SshKeyDraft()
        ssh.title = "deploy"
        let id = try #require(await r.model.create(ssh).id)
        #expect(await r.model.copySshPrivateKey(id: id) == .cancelled)
        #expect(r.clipboard.contents == nil)
        #expect(r.model.lastCopy == nil)
    }

    @Test func withoutBiometricsThePasswordFallbackCopiesAndAWrongOneDoesNot() async throws {
        let r = try await makeRig(auth: .unavailable)
        defer { try? FileManager.default.removeItem(at: r.dir) }
        var ssh = SshKeyDraft()
        ssh.title = "deploy"
        let id = try #require(await r.model.create(ssh).id)
        #expect(await r.model.copySshPrivateKey(id: id) == .needsPassword)
        #expect(r.clipboard.contents == nil)
        #expect(await r.model.copySshPrivateKey(id: id, masterPassword: "nope nope nope") == .failed)
        #expect(r.model.errorMessage == VaultError.wrongPassword.errorDescription)
        #expect(r.clipboard.contents == nil)
        #expect(await r.model.copySshPrivateKey(id: id, masterPassword: password) == .copied)
        #expect(r.clipboard.contents?.contains("BEGIN OPENSSH PRIVATE KEY") == true)
    }

    @Test func theGenericCopyNeverReturnsAPrivateKey() async throws {
        let r = try await makeRig(auth: .approved)
        defer { try? FileManager.default.removeItem(at: r.dir) }
        var ssh = SshKeyDraft()
        ssh.title = "deploy"
        let id = try #require(await r.model.create(ssh).id)
        await r.model.copy(.privateKey, itemID: id)
        #expect(r.clipboard.contents == nil)
        #expect(r.auth.timesAsked == 0)
    }

    @Test func importingAnSSHKeyNeedsItsPassphraseWhenProtected() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        var ssh = SshKeyDraft()
        ssh.source = .import
        ssh.title = "x"
        ssh.privateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot a key\n-----END OPENSSH PRIVATE KEY-----"
        let bad = await r.model.create(ssh)
        #expect(bad.id == nil)
        #expect(bad.error != nil)
        #expect(r.model.items.isEmpty)
    }

    @Test func aGeneratedKeyShowsItsPublicSideAndFingerprint() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        var ssh = SshKeyDraft()
        ssh.title = "deploy"
        ssh.comment = "alex@laptop"
        ssh.commentEdited = true
        let id = try #require(await r.model.create(ssh).id)
        let key = try #require(await r.model.sshKey(id: id))
        #expect(key.keyType == "ED25519")
        #expect(key.comment == "alex@laptop")
        #expect(key.publicKey.hasSuffix("alex@laptop"))
        #expect(key.fingerprint.hasPrefix("SHA256:"))
    }

    // MARK: The old-devices notice

    @Test func noNoticeWhileThisIsTheOnlyDevice() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        _ = try await addNote(r.model, "first")
        #expect(r.model.newTypesNotice == nil)
        #expect(!r.model.settings.newTypesNoticeShown, "asked again next time, in case a device joined meanwhile")
    }

    @Test func otherDevicesGetOneNoticeOnTheFirstNewKindOnly() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let request = try VaultService.makeJoinRequest(pqKeys: .memory(), meta: DeviceMeta(name: "Sam's iPad", platform: "iPadOS", model: "iPad14,1"))
        _ = try await m.service.sponsor(password: password, joinerRecord: request.record)

        _ = try await addLogin(m, "A login is not a new kind")
        #expect(m.newTypesNotice == nil)

        _ = try await addNote(m, "first note")
        let notice = try #require(m.newTypesNotice)
        #expect(notice.deviceNames == ["Sam's iPad"])
        #expect(m.settings.newTypesNoticeShown)

        m.newTypesNotice = nil
        _ = try await addCard(m, "second kind")
        _ = await m.createCollection(name: "C", icon: "", color: "")
        #expect(m.newTypesNotice == nil, "never twice")
    }

    @Test func aFirstCollectionAlsoTriggersTheNotice() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        let request = try VaultService.makeJoinRequest(pqKeys: .memory(), meta: DeviceMeta(name: "Work PC", platform: "Windows", model: "PC"))
        _ = try await m.service.sponsor(password: password, joinerRecord: request.record)
        _ = await m.createCollection(name: "Work", icon: "", color: "")
        #expect(m.newTypesNotice?.deviceNames == ["Work PC"])
    }

    @Test func lockingClearsEverythingDecrypted() async throws {
        let r = try await makeRig()
        defer { try? FileManager.default.removeItem(at: r.dir) }
        let m = r.model
        _ = await m.createCollection(name: "Work", icon: "", color: "")
        _ = try await addNote(m, "n")
        m.lock()
        #expect(m.items.isEmpty && m.collections.isEmpty && m.newTypesNotice == nil)
    }
}

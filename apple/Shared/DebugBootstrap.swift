#if DEBUG
import Foundation
import KeyletKit
import KeyletUI
import SQLite3

/// DEBUG-only: creates or unlocks a throwaway vault and fills it with obviously fake logins.
enum DebugBootstrap {
    static let password = "correct horse battery staple"
    /// The master password of the vault `--seed-previous-vault` keeps.
    static let previousPassword = "old staple battery horse"
    /// The RFC 6238 test secret ("12345678901234567890" in base32).
    private static let rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    @MainActor
    static func run(model: AppModel, launch: LaunchOptions) async {
        if let server = launch.syncServer { model.syncServerOverride = server }
        model.debugImportURL = launch.importURL
        model.debugExportURL = launch.exportURL
        await seed(model: model, launch: launch)
        if let title = launch.addLogin, model.phase == .unlocked {
            // The same save path as the editor, so the auto-sync after an edit runs too.
            await model.save(login(title, "\(title.lowercased().filter(\.isLetter)).example.com", user: "sam@example.com"), id: nil)
            print("DEBUG added login")
        }
        if let url = launch.seedLoginsURL, model.phase == .unlocked {
            await seedLogins(model: model, from: url)
        }
        await seedDevices(model: model, launch: launch)
        await seedUnfinishedJoin(model: model, launch: launch)
        breakNextRemoval(model: model, launch: launch)
        await seedPreviousVault(model: model, launch: launch)
        await pair(model: model, launch: launch)
        if launch.showDevices, model.phase == .unlocked {
            model.devicesPageRequested = true
            if launch.showAddDevice { model.beginAddDevice() }
        }
    }

    /// `--seed-logins FILE`: adds each `{title, username, password, urls, totp?, favorite?}` from a JSON array, once
    /// per vault (titles already present are skipped). For extension tests against many real sites.
    @MainActor private static func seedLogins(model: AppModel, from url: URL) async {
        struct Entry: Decodable { let title: String; let username: String; let password: String; let urls: [String]
            let totp: String?; let favorite: Bool? }
        guard let data = try? Data(contentsOf: url), let entries = try? JSONDecoder().decode([Entry].self, from: data) else {
            print("DEBUG --seed-logins: can't read \(url.path)")
            return
        }
        let have = Set(model.items.map(\.title))
        var added = 0
        for e in entries where !have.contains(e.title) {
            await model.save(LoginInput(title: e.title, username: e.username, password: e.password, urls: e.urls,
                                        notes: "", totp: e.totp, favorite: e.favorite ?? false), id: nil)
            added += 1
        }
        print("DEBUG seeded \(added) logins")
    }

    /// Two devices that were sponsored but never join (no Welcome is handed over). They show "Waiting to sync" once
    /// the vault changes after they were added, as it does with `--seed-demo`.
    @MainActor
    private static func seedDevices(model: AppModel, launch: LaunchOptions) async {
        guard launch.seedDemoDevices, model.phase == .unlocked, model.canEdit, model.devices.count <= 1 else { return }
        let metas = [
            DeviceMeta(name: "Sam's iPad", platform: "iPadOS", model: "iPad14,1"),
            DeviceMeta(name: "Work MacBook", platform: "macOS", model: "Mac15,3"),
        ]
        do {
            for meta in metas {
                let request = try VaultService.makeJoinRequest(meta: meta)
                _ = try await model.service.sponsor(password: password, joinerRecord: request.record)
            }
            await model.refreshDevices()
            print("DEBUG seeded demo devices")
        } catch {
            print("DEBUG --seed-demo-devices failed: \(String(reflecting: error))")
        }
    }

    /// `--seed-unfinished-join`: the real sponsor flow against a stand-in connection that breaks after the device was
    /// let in, so Devices shows it as added but not finished (ADR 0003 §9).
    @MainActor
    private static func seedUnfinishedJoin(model: AppModel, launch: LaunchOptions) async {
        guard launch.seedUnfinishedJoin, model.phase == .unlocked, model.canEdit else { return }
        do {
            let request = try VaultService.makeJoinRequest(
                meta: DeviceMeta(name: "Kitchen iPad", platform: "iPadOS", model: "iPad14,1"))
            let flow = AddDeviceModel(host: BrokenPairingHost(model: model, record: request.record), pollInterval: .milliseconds(20))
            await flow.start()
            let deadline = ContinuousClock.now + .seconds(10)
            while ContinuousClock.now < deadline {
                if case .confirm = flow.step { break }
                try await Task.sleep(for: .milliseconds(20))
            }
            _ = await flow.submit(password: password)
            print("DEBUG unfinished join: \(flow.step)")
        } catch {
            print("DEBUG --seed-unfinished-join failed: \(String(reflecting: error))")
        }
    }

    /// `--break-next-removal`: holds the throwaway vault file's write lock from a second connection until a removal
    /// has failed on it, so the core's real "couldn't save" path runs. Only with `--vault-path`.
    @MainActor
    private static func breakNextRemoval(model: AppModel, launch: LaunchOptions) {
        guard launch.breakNextRemoval, let vault = launch.vaultURL, model.phase == .unlocked else { return }
        var db: OpaquePointer?
        guard sqlite3_open_v2(vault.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK,
            sqlite3_exec(db, "BEGIN IMMEDIATE", nil, nil, nil) == SQLITE_OK
        else {
            print("DEBUG --break-next-removal: can't lock the vault file")
            sqlite3_close(db)
            return
        }
        print("DEBUG the next removal can't be saved")
        Task { @MainActor in
            while model.unfinishedRemovals.isEmpty { try? await Task.sleep(for: .milliseconds(50)) }
            sqlite3_exec(db, "ROLLBACK", nil, nil, nil)
            sqlite3_close(db)
        }
    }

    /// `--seed-previous-vault`: one kept vault beside the throwaway one (ADR 0014), holding one login.
    /// Only with `--vault-path`, so it never touches the real vault's folder.
    @MainActor
    private static func seedPreviousVault(model: AppModel, launch: LaunchOptions) async {
        guard launch.seedPreviousVault, let vault = launch.vaultURL, model.phase == .unlocked else { return }
        guard await model.service.previousVaults().isEmpty else { return }
        let directory = vault.deletingLastPathComponent()
        let file = VaultLocation.previousVaultsDirectory(in: directory)
            .appending(path: UUID().uuidString, directoryHint: .isDirectory)
            .appending(path: "vault.keyletdb", directoryHint: .notDirectory)
        do {
            // The device keys go where the live vault's service looks for them after a restore.
            let kept = try VaultService(url: file, deviceKeys: FileDeviceKeyStore(directory: directory))
            _ = try await kept.create(password: previousPassword)
            _ = try await kept.add(login("Old vault login", "old.example.com", user: "sam@example.com"))
            await kept.lock()
            await model.refreshPreviousVaults()
            print("DEBUG seeded a previous vault")
        } catch {
            print("DEBUG --seed-previous-vault failed: \(String(reflecting: error))")
        }
    }

    // MARK: Pairing (file-based, for a Mac app and a Simulator app on the same machine)

    @MainActor
    private static func pair(model: AppModel, launch: LaunchOptions) async {
        guard let dir = launch.pairDir, let role = launch.pairRole else { return }
        let fm = FileManager.default
        do { try fm.createDirectory(at: dir, withIntermediateDirectories: true) } catch {
            print("DEBUG pairing: can't use \(dir.path): \(error.localizedDescription)")
            return
        }
        switch role {
        case .joiner: await joinerPairing(model: model, dir: dir)
        case .sponsor: await sponsorPairing(model: model, dir: dir)
        }
    }

    /// Polls (every 0.5 s, up to 10 minutes) until `ready` returns a value.
    @MainActor private static func poll<T>(_ ready: () -> T?) async -> T? {
        for _ in 0..<1200 {
            if let v = ready() { return v }
            try? await Task.sleep(for: .milliseconds(500))
        }
        return nil
    }

    @MainActor
    private static func joinerPairing(model: AppModel, dir: URL) async {
        guard model.phase == .noVault else { print("DEBUG pairing (joiner): a vault already exists here."); return }
        do {
            let request = try VaultService.makeJoinRequest()
            try request.record.write(to: dir.appending(path: "joiner-record.bin"), options: .atomic)
            let welcomeURL = dir.appending(path: "welcome.bin"), exportURL = dir.appending(path: "export.bin")
            let files: (Data, Data)? = await poll {
                guard let w = try? Data(contentsOf: welcomeURL), let e = try? Data(contentsOf: exportURL) else { return nil }
                return (w, e)
            }
            guard let (welcome, export) = files else { print("DEBUG pairing (joiner): timed out waiting for the sponsor."); return }
            try await model.service.join(request, welcome: welcome, password: password, export: export)
            await model.vaultJoined()
            try Data().write(to: dir.appending(path: "joined.ok"))
            print("DEBUG paired (joiner)")
        } catch {
            print("DEBUG pairing (joiner) failed: \(error.localizedDescription)")
        }
    }

    @MainActor
    private static func sponsorPairing(model: AppModel, dir: URL) async {
        if model.phase == .locked { await model.unlock(password: password) }
        guard model.phase == .unlocked else { print("DEBUG pairing (sponsor): the vault isn't unlocked."); return }
        let recordURL = dir.appending(path: "joiner-record.bin")
        let record: Data? = await poll { try? Data(contentsOf: recordURL) }
        guard let record, !record.isEmpty else { print("DEBUG pairing (sponsor): timed out waiting for a joiner."); return }
        do {
            let bundle = try await model.service.sponsor(password: password, joinerRecord: record)
            try writeAtomically(bundle.export, to: dir.appending(path: "export.bin"))
            try writeAtomically(bundle.welcome, to: dir.appending(path: "welcome.bin"))
            print("DEBUG paired (sponsor)")
        } catch {
            print("DEBUG pairing (sponsor) failed: \(error.localizedDescription)")
        }
    }

    private static func writeAtomically(_ data: Data, to url: URL) throws {
        let tmp = url.appendingPathExtension("tmp")
        try data.write(to: tmp)
        _ = try FileManager.default.replaceItemAt(url, withItemAt: tmp)
    }

    @MainActor
    private static func seed(model: AppModel, launch: LaunchOptions) async {
        if launch.showRecoveryKit {
            if model.phase == .noVault {
                model.debugOnboardingKit = await model.beginVault(password: password)
                return
            }
            // The kit step only exists while a vault is being created, so with a vault already on disk (a reused
            // --vault-path) the flag used to do nothing. Unlock it with the demo password instead and open the
            // Settings > Recovery Kit sheet, so the flow is still reproducible.
            if model.phase == .locked { await model.unlock(password: password) }
            if model.phase == .unlocked { model.recoveryKitRequest = .replace }
            else { print("DEBUG --show-recovery-kit: this vault wasn't made with the demo password; use a fresh --vault-path.") }
            return
        }
        guard launch.seedDemo else { return }
        if model.phase == .noVault {
            // The kit is shown once and never stored; DEBUG seeding prints it so a demo vault can be recovered.
            if let kit = await model.createVault(password: password) { print("DEBUG recovery kit: \(kit)") }
        }
        if model.phase == .locked { await model.unlock(password: password) }
        guard model.phase == .unlocked, model.items.isEmpty else { return }
        // Devices first: a device only shows "Waiting to sync" once the vault changes after it was added.
        await seedDevices(model: model, launch: launch)
        for demo in demos {
            await model.save(demo, id: nil)
        }
        do { try await model.debugSeedPasskey() } catch {
            print("DEBUG --seed-demo passkey failed: \(error.localizedDescription)")
        }
    }

    private static func login(
        _ title: String, _ host: String, user: String, totp: String? = nil, favorite: Bool = false
    ) -> LoginInput {
        LoginInput(
            title: title, username: user, password: "demo-\(title.lowercased())-Passw0rd!",
            urls: ["https://\(host)"], notes: "", totp: totp, favorite: favorite)
    }

    private static let demos = [
        login("Acme Mail", "mail.acme.example.com", user: "sam@example.com", totp: rfcSecret, favorite: true),
        login("Orchard Bank", "bank.orchard.example.com", user: "sam.rivers", totp: rfcSecret),
        login("Pine Photos", "photos.pine.example.com", user: "sam@example.com"),
        login("Birch Notes", "notes.birch.example.com", user: "sam@example.com"),
        login("Cedar Music", "music.cedar.example.com", user: "samr"),
        login("Maple Shop", "shop.maple.example.com", user: "sam@example.com", favorite: true),
        login("Willow Travel", "travel.willow.example.com", user: "sam.rivers@example.com"),
        login("Elm Games", "play.elm.example.com", user: "samr_99"),
    ]
}

/// DEBUG-only: the vault behind "Add a device", with a connection that never delivers.
@MainActor
private final class BrokenPairingHost: SponsorPairingHost {
    private let model: AppModel
    private let record: Data

    init(model: AppModel, record: Data) {
        self.model = model
        self.record = record
    }

    func startSponsorPairing() async throws -> any PairingSession { BrokenPairing(record: record) }
    func admit(
        joinerRecord: Data, password: String, mayAdmit: @escaping @Sendable () -> Bool
    ) async -> AdmitOutcome {
        await model.admit(joinerRecord: joinerRecord, password: password, mayAdmit: mayAdmit)
    }
    func finishedJoining(_ ids: Set<Data>) { model.finishedJoining(ids) }
    func didPair() async { await model.didPair() }
}

private final class BrokenPairing: PairingSession {
    let code: String? = "demo"
    private let record: Data

    init(record: Data) { self.record = record }

    func state() -> PairingState { PairingState(phase: .confirm, sas: ["🐶", "🔑", "🌵", "🚀"], peer: "Kitchen iPad") }
    func joinerRecord() -> Data? { record }
    func deliver(welcome: Data, export: Data) async throws { throw CancellationError() }
    func takeArtifacts(waitSeconds: Int) async throws -> (welcome: Data, export: Data) { throw CancellationError() }
    func finish() {}
    func cancel() {}
}
#endif

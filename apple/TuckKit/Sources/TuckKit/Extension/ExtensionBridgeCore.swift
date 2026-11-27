import Foundation
import os

/// What the bridge needs from the app that it cannot do itself (ADR 0006 §2 and §4).
public protocol ExtensionHost: Sendable {
    /// Shows "Does `name` show `code`?" and returns whether the owner allowed the pairing.
    func confirmPairing(name: String, code: String) async -> Bool
    /// Copies one field through the app's own concealed, auto-clearing clipboard path.
    func copy(_ field: ExtensionCopyField, itemID: String) async
    /// Brings the app's unlock UI forward.
    func showUnlock() async
}

public enum ExtensionCopyField: String, Sendable { case username, password, totp }

/// One accepted connection, as the protocol sees it. Frames are unframed JSON; the transport adds the length.
public protocol ExtensionConnection: Sendable {
    func send(_ json: Data)
    func close()
}

/// The ADR 0006 protocol: pairing (§2), sessions (§3) and requests (§4). Sans-IO: a transport hands it
/// frames and connections, so tests drive it without a socket.
public actor ExtensionBridgeCore {
    private enum Stage {
        case fresh
        case pairing
        case session(ExtSession, confirmed: Bool)
    }

    private struct Conn {
        let sink: any ExtensionConnection
        var stage: Stage = .fresh
        var extPub: String?
        /// The app unlocked before this session's first valid frame, so the event is owed after it.
        var owesUnlocked = false
    }

    private let service: VaultService
    private let store: ExtensionStore
    private let host: any ExtensionHost
    private let appVersion: String
    private let now: @Sendable () -> Date
    private let log = Logger(subsystem: "app.tuck.Tuck", category: "extension")

    private var conns: [Int: Conn] = [:]
    private var nextID = 0
    private var pairingPending = false
    /// Mirrors the app's lock state, set by the app on every change. Starts locked.
    private var locked = true

    init(
        service: VaultService, store: ExtensionStore, host: any ExtensionHost, appVersion: String,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.service = service
        self.store = store
        self.host = host
        self.appVersion = appVersion
        self.now = now
    }

    // MARK: Transport side

    public func connect(_ sink: any ExtensionConnection) -> Int {
        nextID += 1
        conns[nextID] = Conn(sink: sink)
        return nextID
    }

    public func disconnect(_ id: Int) {
        conns[id] = nil
    }

    public func pairedBrowsers() -> [PairedBrowser] { store.paired() }

    /// Forgets a browser and closes its sessions.
    public func removePaired(pub: String) {
        try? store.remove(pub: pub)
        for (id, c) in conns where c.extPub == pub { drop(id) }
    }

    /// The app locked or unlocked. A lock tells every session, then closes them all (§3); an unlock
    /// tells the sessions that were opened while locked.
    public func lockChanged(locked newValue: Bool) {
        guard newValue != locked else { return }
        locked = newValue
        for id in Array(conns.keys) {
            guard case .session(_, let confirmed) = conns[id]?.stage else { continue }
            if newValue {
                if confirmed { sendSealed(id, ["ev": "locked"]) }
                drop(id)
            } else if confirmed {
                sendSealed(id, ["ev": "unlocked"])
            } else {
                conns[id]?.owesUnlocked = true
            }
        }
    }

    private func drop(_ id: Int) {
        guard let c = conns.removeValue(forKey: id) else { return }
        c.sink.close()
    }

    // MARK: Frames

    /// One frame from connection `id`. Frames of one connection must be delivered in order, one at a time.
    public func receive(_ id: Int, frame: Data) async {
        guard let conn = conns[id] else { return }
        guard let obj = (try? JSONSerialization.jsonObject(with: frame)) as? [String: Any],
            let t = obj["t"] as? String
        else { return drop(id) }
        switch (conn.stage, t) {
        case (.fresh, "pair1"): await pair(id, obj)
        case (.fresh, "open"): open(id, obj)
        case (.session(let s, _), "m"): await sealedFrame(id, session: s, obj)
        default: drop(id)
        }
    }

    // MARK: Pairing (§2)

    private func pair(_ id: Int, _ m: [String: Any]) async {
        guard m["v"] as? Int == 1, let extPub = bytes(m["ext_pk"], 32), let nE = bytes(m["n_e"], 16) else {
            return drop(id)
        }
        guard !pairingPending else {
            send(id, ["t": "busy"])
            return drop(id)
        }
        let name = Self.cleanName(m["name"] as? String)
        let nA = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        let appSecret: Data
        let appPub: Data
        let sas: UInt32
        do {
            appSecret = try store.appSecret()
            appPub = try extStaticPublic(secret: appSecret)
            sas = try extPairSas(appSecret: appSecret, extPub: extPub, nE: nE, nA: nA)
        } catch {
            log.error("pairing failed: could not derive keys")
            return drop(id)
        }
        pairingPending = true
        conns[id]?.stage = .pairing
        send(id, ["t": "pair2", "app_pk": Base64URL.encode(appPub), "n_a": Base64URL.encode(nA)])
        let allowed = await host.confirmPairing(name: name, code: Self.format(sas: sas))
        pairingPending = false
        // The connection went away while the dialog was up: nothing to answer, nothing stored.
        guard conns[id] != nil else { return }
        var ok = allowed
        if ok {
            do { try store.add(pub: extPub, name: name, at: now()) } catch { ok = false }
        }
        conns[id]?.stage = .fresh
        send(id, ["t": "pair3", "ok": ok])
    }

    /// `123 456`, zero-padded.
    public static func format(sas: UInt32) -> String {
        let s = String(format: "%06u", sas % 1_000_000)
        return "\(s.prefix(3)) \(s.suffix(3))"
    }

    /// A label for the list: at most 40 characters, no control characters.
    static func cleanName(_ raw: String?) -> String {
        let kept = (raw ?? "").unicodeScalars.filter { $0.properties.generalCategory != .control }
        let name = String(String.UnicodeScalarView(kept)).trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? "Browser" : String(name.prefix(40))
    }

    // MARK: Handshake (§3)

    private func open(_ id: Int, _ m: [String: Any]) {
        guard m["v"] as? Int == 1, let extPub = bytes(m["ext_pk"], 32), let eph = bytes(m["eph"], 32),
            let n = bytes(m["n"], 16)
        else { return drop(id) }
        guard store.isPaired(pub: extPub) else {
            send(id, ["t": "unpaired"])
            return drop(id)
        }
        do {
            let r = try extOpen(appSecret: try store.appSecret(), extPub: extPub, ephPub: eph, n: n)
            conns[id]?.stage = .session(r.session, confirmed: false)
            conns[id]?.extPub = Base64URL.encode(extPub)
            send(id, ["t": "open2", "eph": Base64URL.encode(r.appEphPub), "conf": Base64URL.encode(r.conf)])
        } catch {
            drop(id)
        }
    }

    private func sealedFrame(_ id: Int, session: ExtSession, _ m: [String: Any]) async {
        guard let d = (m["d"] as? String).flatMap(Base64URL.decode),
            let plain = try? session.open(ct: d),
            let req = (try? JSONSerialization.jsonObject(with: plain)) as? [String: Any]
        else { return drop(id) }
        // The first valid frame proves the extension holds its static key (§3).
        let owed = conns[id]?.owesUnlocked ?? false
        conns[id]?.stage = .session(session, confirmed: true)
        conns[id]?.owesUnlocked = false
        let response = await handle(req)
        sendSealed(id, response)
        if owed, !locked { sendSealed(id, ["ev": "unlocked"]) }
    }

    private func send(_ id: Int, _ obj: [String: Any]) {
        guard let c = conns[id], let data = try? JSONSerialization.data(withJSONObject: obj) else { return }
        c.sink.send(data)
    }

    private func sendSealed(_ id: Int, _ obj: [String: Any]) {
        guard let c = conns[id], case .session(let s, _) = c.stage,
            let plain = try? JSONSerialization.data(withJSONObject: obj),
            let ct = try? s.seal(pt: plain)
        else { return }
        send(id, ["t": "m", "d": Base64URL.encode(ct)])
    }

    private func bytes(_ v: Any?, _ count: Int) -> Data? {
        guard let s = v as? String, let d = Base64URL.decode(s), d.count == count else { return nil }
        return d
    }

    // MARK: Requests (§4)

    private func fail(_ id: Any, _ err: String) -> [String: Any] { ["id": id, "ok": false, "err": err] }

    private func handle(_ req: [String: Any]) async -> [String: Any] {
        let id: Any = req["id"] as? Int ?? NSNull()
        guard req["id"] is Int, let op = req["op"] as? String else { return fail(id, "bad_request") }
        do {
            if op == "status" {
                return ["id": id, "ok": true, "locked": await isLocked(), "app_version": appVersion]
            }
            if op == "unlock" {
                if await isLocked() { await host.showUnlock() }
                return ["id": id, "ok": true]
            }
            guard !(await isLocked()) else { return fail(id, "locked") }
            var out = try await run(op, req)
            out["id"] = id
            out["ok"] = true
            return out
        } catch let e as RequestError {
            return fail(id, e.rawValue)
        } catch let e as VaultError {
            switch e {
            case .locked: return fail(id, "locked")
            case .notFound: return fail(id, "not_found")
            case .invalidInput: return fail(id, "bad_request")
            case .readOnly: return fail(id, "denied")
            default: return fail(id, "busy")
            }
        } catch {
            return fail(id, "busy")
        }
    }

    private enum RequestError: String, Error {
        case locked, not_found, no_match, bad_request, denied, busy
    }

    private func isLocked() async -> Bool {
        if locked { return true }
        return !(await service.isUnlocked)
    }

    private func origin(_ req: [String: Any], _ key: String = "origin") throws -> ExtensionOrigin {
        guard let s = req[key] as? String, let o = ExtensionOrigin(s) else { throw RequestError.bad_request }
        return o
    }

    /// Core host matches, narrowed for `http:` origins (ADR 0006 §4): only items with a stored URL that is
    /// explicitly `http://` and has exactly this host. Scheme-less stored URLs count as https.
    private func matches(_ o: ExtensionOrigin) async throws -> [ItemSummary] {
        let all = try await service.matches(forHost: o.host)
        if o.scheme != "http" { return all }
        var out: [ItemSummary] = []
        for item in all {
            let urls = try await service.login(id: item.id).urls
            if urls.contains(where: { Self.isHTTPURL($0, host: o.host) }) { out.append(item) }
        }
        return out
    }

    static func isHTTPURL(_ text: String, host: String) -> Bool {
        let t = text.trimmingCharacters(in: .whitespaces)
        guard t.lowercased().hasPrefix("http://"), let c = URLComponents(string: t),
            let h = c.host?.lowercased()
        else { return false }
        return h == host.lowercased()
    }

    private func str(_ req: [String: Any], _ key: String) throws -> String {
        guard let s = req[key] as? String else { throw RequestError.bad_request }
        return s
    }

    private func run(_ op: String, _ req: [String: Any]) async throws -> [String: Any] {
        switch op {
        case "matches":
            let o = try origin(req)
            return ["items": try await matches(o).map(Self.row)]

        case "list":
            var offset = 0
            if let c = req["cursor"] {
                guard let s = c as? String, let n = Int(s), n >= 0 else { throw RequestError.bad_request }
                offset = n
            }
            let query = (req["query"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let all = try await (query.isEmpty ? service.items() : service.search(query)).filter { !$0.trashed }
            let end = min(all.count, offset + Self.pageSize)
            let page = offset < end ? all[offset..<end] : []
            var out: [String: Any] = ["items": page.map { ["id": $0.id, "title": $0.title] }]
            if end < all.count { out["next"] = String(end) }
            return out

        case "item":
            let r = try await service.login(id: try str(req, "item_id"))
            // The response's own `id` is the request id, so the login's id goes in `item_id`.
            return [
                "item_id": r.id, "title": r.title, "username": r.username, "urls": r.urls,
                "has_totp": await hasTotp(r),
            ]

        case "fill":
            let o = try origin(req)
            let frame = try origin(req, "frame_origin")
            guard frame == o else { throw RequestError.denied }
            let force = req["force"] as? Bool ?? false
            if force && !o.isSecure { throw RequestError.denied }
            let id = try str(req, "item_id")
            if !force {
                guard try await matches(o).contains(where: { $0.id == id }) else {
                    throw RequestError.no_match
                }
            }
            let r = try await service.login(id: id)
            var out: [String: Any] = ["username": r.username, "password": r.password]
            if let t = try await service.totp(id: id) { out["totp"] = t.code }
            return out

        case "copy":
            let id = try str(req, "item_id")
            guard let field = ExtensionCopyField(rawValue: try str(req, "field")) else {
                throw RequestError.bad_request
            }
            let r = try await service.login(id: id)
            switch field {
            case .username: if r.username.isEmpty { throw RequestError.not_found }
            case .password: if r.password.isEmpty { throw RequestError.not_found }
            case .totp: if try await service.totp(id: id) == nil { throw RequestError.not_found }
            }
            await host.copy(field, itemID: id)
            return [:]

        case "totp":
            guard let t = try await service.totp(id: try str(req, "item_id")) else { throw RequestError.not_found }
            return ["code": t.code, "period": Int(t.period), "remaining": Int(t.secondsRemaining)]

        case "generate":
            return ["password": try Generator.password(.standard).text]

        case "save_check":
            let o = try origin(req)
            let username = try str(req, "username")
            let password = try str(req, "password")
            let same = try await matches(o).filter { $0.username == username }
            guard !same.isEmpty else { return ["state": "new"] }
            for s in same {
                if try await service.login(id: s.id).password == password {
                    return ["state": "same", "item_id": s.id]
                }
            }
            return ["state": "changed", "item_id": same[0].id]

        case "save_commit":
            let o = try origin(req)
            let username = try str(req, "username")
            let password = try str(req, "password")
            guard !password.isEmpty else { throw RequestError.bad_request }
            if let id = req["item_id"] as? String {
                guard try await matches(o).contains(where: { $0.id == id }) else {
                    throw RequestError.no_match
                }
                let r = try await service.login(id: id)
                try await service.update(
                    id: id,
                    LoginInput(
                        title: r.title, username: r.username, password: password, urls: r.urls,
                        notes: r.notes, totp: r.totp, favorite: r.favorite))
                return ["item_id": id]
            }
            guard req["item_id"] == nil else { throw RequestError.bad_request }
            let title = o.host.hasPrefix("www.") ? String(o.host.dropFirst(4)) : o.host
            let id = try await service.add(
                LoginInput(
                    title: title, username: username, password: password, urls: [o.string], notes: "",
                    totp: nil, favorite: false))
            return ["item_id": id]

        default:
            throw RequestError.bad_request
        }
    }

    private func hasTotp(_ r: LoginRecord) async -> Bool {
        (try? await service.totp(id: r.id)) != nil
    }

    static let pageSize = 50

    private static func row(_ s: ItemSummary) -> [String: Any] {
        ["id": s.id, "title": s.title, "username": s.username, "has_totp": s.hasTotp]
    }
}

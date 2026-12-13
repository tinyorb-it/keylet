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

/// What the Agent Bridge (ADR 0009) answers to the extension's `agent_fill`: the granted fields only, or a
/// refusal code. Owner-initiated fills never come through here (S1).
public enum AgentRelease: Sendable {
    case secret(username: String, password: String, totp: String)
    case refused(String)
}

/// The Agent Bridge's side of the extension channel. The bridge core forwards `agent_fill` and `agent_result`
/// with the connection they came on; the handler checks that it routed that call to that connection.
public protocol ExtensionAgentHandler: Sendable {
    func release(conn: Int, callID: String, origin: String, actions: [String], tabID: Int64) async -> AgentRelease
    func result(conn: Int, callID: String, filled: Bool, reason: String) async
}

/// The site a browser last reported through `active_site` (ADR 0006 §8).
struct ActiveSite: Equatable, Sendable {
    var origin: ExtensionOrigin?
    var focused: Bool
    var title: String
    var reportedAt: Date
}

/// The site the user is on, as the Pocket sees it: one browser's current tab (ADR 0006 §8).
public struct BrowserSite: Equatable, Sendable {
    public init(connectionID: Int, browserName: String, origin: ExtensionOrigin, title: String) {
        self.connectionID = connectionID
        self.browserName = browserName
        self.origin = origin
        self.title = title
    }

    /// The bridge connection that reported it; `requestFill` goes back to the same one.
    public let connectionID: Int
    /// The paired browser's label ("Yab", "Chrome").
    public let browserName: String
    public let origin: ExtensionOrigin
    /// The tab title, at most 120 characters. Display only.
    public let title: String
    public var host: String { origin.host }
}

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
        /// What `active_site` last said (§8).
        var site: ActiveSite?
        /// The native-messaging host reported that its browser runs under automation (ADR 0009 strict mode).
        var automation = false
        /// Any frame arrived; the host's frame counts only as the very first one.
        var gotFrame = false
        /// The session came from `open` v2, so its first valid frame pins the pairing (ADR 0013 Phase 5b).
        var v2 = false
    }

    private let service: VaultService
    private let store: ExtensionStore
    private let host: any ExtensionHost
    private let appVersion: String
    private let usage: ItemUsageStore
    private let now: @Sendable () -> Date
    private let log = Logger(subsystem: "app.keylet.Keylet", category: "extension")

    private var conns: [Int: Conn] = [:]
    private var nextID = 0
    private var pairingPending = false
    /// Mirrors the app's lock state, set by the app on every change. Starts locked.
    private var locked = true
    private var lastPrune = Date.distantPast
    /// What the owner asked the extension to do on pages (blocked sites, inline list). Set by the app.
    private var preferences = ExtensionPreferences.default
    /// The Agent Bridge, when it runs (ADR 0009).
    private var agent: (any ExtensionAgentHandler)?
    /// Refuse `open` v1 even while the core still accepts it (tests of the closed window).
    private var refuseV1 = false
    /// Paired extensions (base64url `E_s`) whose `open` v1 was refused since their last v2 session: Settings ›
    /// Browser asks the owner to update them (ADR 0013 Phase 5b). Memory only; an old extension retries.
    private var updateNeeded: Set<String> = []

    init(
        service: VaultService, store: ExtensionStore, host: any ExtensionHost, appVersion: String,
        usage: ItemUsageStore = ItemUsageStore(), now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.usage = usage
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

    /// Paired extensions that tried the old (v1) handshake and were refused since their last v2 session.
    public func browsersNeedingUpdate() -> Set<String> { updateNeeded }

    /// The app changed Settings › Autofill. Confirmed sessions get `{"ev":"prefs"}` and ask again (`prefs`).
    public func setPreferences(_ new: ExtensionPreferences) {
        guard new != preferences else { return }
        preferences = new
        for (id, c) in conns {
            if case .session(_, true) = c.stage { sendSealed(id, ["ev": "prefs"]) }
        }
    }

    public func currentPreferences() -> ExtensionPreferences { preferences }

    /// Forgets a browser and closes its sessions.
    public func removePaired(pub: String) {
        try? store.remove(pub: pub)
        updateNeeded.remove(pub)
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

    // MARK: The site you're on (§8)

    /// A report older than this, from an unfocused window, no longer counts.
    static let focusGrace: TimeInterval = 2

    /// The site the Pocket should show now: among the connections whose latest report is `focused` or
    /// lost focus less than 2 s ago, the most recently reported one. Nil when that report has no
    /// http(s) origin (a private window, a browser page) or nothing qualifies.
    public func currentSite() -> BrowserSite? {
        let t = now()
        var best: (id: Int, site: ActiveSite)?
        for (id, c) in conns {
            guard let s = c.site, s.focused || t.timeIntervalSince(s.reportedAt) < Self.focusGrace else { continue }
            if let b = best, (b.site.reportedAt, b.id) >= (s.reportedAt, id) { continue }
            best = (id, s)
        }
        guard let best, let origin = best.site.origin else { return nil }
        let name = conns[best.id]?.extPub.flatMap { pub in store.paired().first { $0.pub == pub }?.name } ?? "Browser"
        return BrowserSite(connectionID: best.id, browserName: name, origin: origin, title: best.site.title)
    }

    /// The Pocket's site section for `site`: exact host matches (core `matches_for_host` plus the §4 scheme
    /// rule), then similar logins, each ordered by usage. Forgets usage of logins that no longer exist.
    public func siteSections(for site: BrowserSite) async throws -> SiteSections {
        guard !(await isLocked()) else { throw VaultError.locked }
        let exact = Set(try await matches(site.origin).map(\.id))
        // Forget usage of deleted logins now and then (not on every open: the list is the slow part).
        if now().timeIntervalSince(lastPrune) > 60 {
            lastPrune = now()
            usage.prune(keeping: Set(try await service.items().map(\.id)))
        }
        // One core call filters in Rust and returns only what can rank here (no passwords cross over).
        let label = SiteRanking.mainLabel(host: site.host) ?? ""
        let candidates = try await service.siteCandidates(host: site.host, label: label).map {
            SiteCandidate(summary: $0.summary, urls: $0.urls, hasPasskey: $0.hasPasskey)
        }
        return SiteRanking.sections(
            host: site.host, exactIDs: exact, candidates: candidates, usage: usage.all, now: now())
    }

    /// Asks the browser behind `site` to fill `itemID` into its active tab (sealed `{"ev":"fill"}`). The
    /// extension fills only if that tab's origin still equals `site.origin`, through the normal `fill` op.
    /// False when the connection is gone.
    @discardableResult
    public func requestFill(itemID: String, site: BrowserSite) async -> Bool {
        guard conns[site.connectionID] != nil, !(await isLocked()) else { return false }
        sendSealed(site.connectionID, ["ev": "fill", "item_id": itemID, "origin": site.origin.string])
        return true
    }

    // MARK: Agent Bridge (ADR 0009)

    public func setAgentHandler(_ handler: (any ExtensionAgentHandler)?) { agent = handler }

    /// Whether the browser behind `connection` runs under automation (strict mode).
    public func isAutomated(_ connection: Int) -> Bool { conns[connection]?.automation ?? false }

    /// The confirmed session whose latest `active_site` is exactly `origin`: the most recently reported one,
    /// focused first. Nil when no browser is on that origin.
    public func agentTarget(origin: String) -> (connection: Int, automated: Bool)? {
        var best: (id: Int, site: ActiveSite)?
        for (id, c) in conns {
            guard case .session(_, true) = c.stage, let s = c.site, s.origin?.string == origin else { continue }
            if let b = best, (b.site.focused ? 1 : 0, b.site.reportedAt, b.id) >= (s.focused ? 1 : 0, s.reportedAt, id) {
                continue
            }
            best = (id, s)
        }
        guard let best else { return nil }
        return (best.id, conns[best.id]?.automation ?? false)
    }

    /// Sends an agent fill to one browser (sealed `{"ev":"agent","call":"fill",...}`). The extension finds the
    /// tab on `origin`, checks the form, then asks for the secret with `agent_fill`. False when the session is gone.
    public func sendAgentFill(connection: Int, callID: String, origin: String, kind: String) -> Bool {
        guard case .session(_, true) = conns[connection]?.stage, !locked else { return false }
        sendSealed(connection, ["ev": "agent", "call": "fill", "call_id": callID, "origin": origin, "kind": kind])
        return true
    }

    // MARK: Frames

    /// One frame from connection `id`. Frames of one connection must be delivered in order, one at a time.
    public func receive(_ id: Int, frame: Data) async {
        guard let conn = conns[id] else { return }
        conns[id]?.gotFrame = true
        guard let obj = (try? JSONSerialization.jsonObject(with: frame)) as? [String: Any],
            let t = obj["t"] as? String
        else { return drop(id) }
        switch (conn.stage, t) {
        // The native-messaging host's own report, before anything from the browser (the host drops a `host`
        // message coming from the extension, so a second one is a fault).
        case (.fresh, "host") where !conn.gotFrame && obj["v"] as? Int == 1:
            conns[id]?.automation = obj["automation"] as? Bool == true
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

    /// Ends the `open` v1 window on this bridge now, as the release after ADR 0013 Phase 5 will
    /// everywhere. For tests; the shipped policy is the core's `extVersionAccepted`.
    func refuseV1Now() { refuseV1 = true }

    /// `open` v1 (classical, for one release cycle) or v2 (X25519 + ML-KEM-768, ADR 0013 §4.2). The
    /// version is the extension's alone: the app answers in the version asked or closes, and a v1
    /// `open` carrying `kem_pk` (or a v2 one without it) is malformed.
    private func open(_ id: Int, _ m: [String: Any]) {
        guard let num = m["v"] as? NSNumber, CFGetTypeID(num) != CFBooleanGetTypeID(),
            let v = Int(exactly: num), v == 1 || v == 2,
            let extPub = bytes(m["ext_pk"], 32), let eph = bytes(m["eph"], 32), let n = bytes(m["n"], 16)
        else { return drop(id) }
        let kemPk: Data?
        switch (v, m["kem_pk"]) {
        case (1, nil): kemPk = nil
        case (2, let k?):
            guard let k = bytes(k, 1184) else { return drop(id) }
            kemPk = k
        default: return drop(id)
        }
        let pairing = store.find(pub: extPub)
        guard extOpenAccepted(v: Int64(v), v2Pinned: pairing?.v2 ?? false), !(v == 1 && refuseV1) else {
            // A paired extension still speaking v1 is out of date: say so in Settings. The note is all an
            // unauthenticated peer can cause; it never touches the pin.
            if let pairing { updateNeeded.insert(pairing.pub) }
            return drop(id)
        }
        guard pairing != nil else {
            send(id, ["t": "unpaired"])
            return drop(id)
        }
        do {
            if let kemPk {
                let r = try extOpenV2(appSecret: try store.appSecret(), extPub: extPub, ephPub: eph, n: n, kemPk: kemPk)
                conns[id]?.stage = .session(r.session, confirmed: false)
                conns[id]?.v2 = true
                conns[id]?.extPub = Base64URL.encode(extPub)
                send(id, [
                    "t": "open2", "eph": Base64URL.encode(r.appEphPub), "kem_ct": Base64URL.encode(r.kemCt),
                    "conf": Base64URL.encode(r.conf),
                ])
            } else {
                let r = try extOpen(appSecret: try store.appSecret(), extPub: extPub, ephPub: eph, n: n)
                conns[id]?.stage = .session(r.session, confirmed: false)
                conns[id]?.extPub = Base64URL.encode(extPub)
                send(id, ["t": "open2", "eph": Base64URL.encode(r.appEphPub), "conf": Base64URL.encode(r.conf)])
            }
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
        // A confirmed v2 session pins its pairing to v2 and clears the update note (ADR 0013 Phase 5b). Only here:
        // after `conf` and a frame sealed under the v2 keys.
        if case .session(_, false) = conns[id]?.stage, conns[id]?.v2 == true, let pub = conns[id]?.extPub {
            updateNeeded.remove(pub)
            try? store.pinV2(pub: pub)
        }
        conns[id]?.stage = .session(session, confirmed: true)
        conns[id]?.owesUnlocked = false
        let response = await handle(req, conn: id)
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

    private func fail(_ id: Any, _ err: String, security: Bool = false) -> [String: Any] {
        var r: [String: Any] = ["id": id, "ok": false, "err": err]
        if security { r["security"] = true }
        return r
    }

    private func handle(_ req: [String: Any], conn: Int) async -> [String: Any] {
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
            // Preferences aren't secrets and the extension must honour them while the vault is locked (no icon on a
            // blocked site), so this op works locked like `status`.
            if op == "prefs" {
                return ["id": id, "ok": true, "blocked": preferences.blockedSites, "show_list": preferences.showListOnFocus]
            }
            guard !(await isLocked()) else { return fail(id, "locked") }
            var out = try await run(op, req, conn: conn)
            out["id"] = id
            out["ok"] = true
            return out
        } catch let e as RequestError {
            return fail(id, e.rawValue)
        } catch let e as AgentRefusal {
            return fail(id, e.code)
        } catch let e as VaultError {
            switch e {
            case .locked: return fail(id, "locked")
            case .notFound: return fail(id, "not_found")
            case .invalidInput: return fail(id, "bad_request")
            case .readOnly: return fail(id, "denied")
            // The RP ID or origin check failed in core: the shim turns it into a SecurityError (§7).
            case .passkeyNotAllowed: return fail(id, "bad_request", security: true)
            case .passkeyExcluded: return fail(id, "exists")
            case .passkeyUnsupported, .passkeyUserVerificationRequired: return fail(id, "bad_request")
            case .passkeyOccupied: return fail(id, "denied")
            default: return fail(id, "busy")
            }
        } catch {
            return fail(id, "busy")
        }
    }

    private enum RequestError: String, Error {
        case locked, not_found, no_match, bad_request, denied, busy
    }

    /// The broker's refusal code for `agent_fill` (letters, digits and `_` only).
    private struct AgentRefusal: Error { let code: String }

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

    private func run(_ op: String, _ req: [String: Any], conn: Int) async throws -> [String: Any] {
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
                "has_totp": await hasTotp(r), "has_passkey": r.passkey != nil,
            ]

        case "fill":
            let o = try origin(req)
            let frame = try origin(req, "frame_origin")
            // The top page, or a frame on the same site (e.g. Apple's sign-in frame on idmsa.apple.com inside
            // account.apple.com): same scheme and registrable domain. The login must match the frame's host.
            guard frame == o || o.isSameSite(as: frame) else { throw RequestError.denied }
            let force = req["force"] as? Bool ?? false
            if force && (!o.isSecure || frame != o) { throw RequestError.denied }
            let id = try str(req, "item_id")
            if !force {
                guard try await matches(frame).contains(where: { $0.id == id }) else {
                    throw RequestError.no_match
                }
            }
            let r = try await service.login(id: id)
            var out: [String: Any] = ["username": r.username, "password": r.password]
            if let t = try await service.totp(id: id) { out["totp"] = t.code }
            usage.record(id, at: now())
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
            usage.record(id, at: now())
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

        case "active_site":
            // An origin that is missing, null or not http(s) means "no site" (§8).
            let origin = (req["origin"] as? String).flatMap(ExtensionOrigin.init)
            let title = Self.cleanTitle(req["title"] as? String)
            conns[conn]?.site = ActiveSite(
                origin: origin, focused: req["focused"] as? Bool ?? false, title: title, reportedAt: now())
            return [:]

        // The Agent Bridge (ADR 0009, S4): the secret for one routed agent call, only the granted fields. The
        // broker checks that this call went to this connection and that `origin` is the granted one.
        case "agent_fill":
            guard let agent else { throw RequestError.bad_request }
            let callID = try str(req, "call_id")
            let origin = try str(req, "origin")
            guard let tab = req["tab_id"] as? Int else { throw RequestError.bad_request }
            // Every submit target of the page's form. Required, so a build that doesn't report them can't skip the
            // same-site check: the core decides it with the public suffix list (ADR 0012 review S5).
            guard let actions = req["actions"] as? [String] else { throw RequestError.bad_request }
            switch await agent.release(conn: conn, callID: callID, origin: origin, actions: actions, tabID: Int64(tab)) {
            case .secret(let username, let password, let totp):
                return ["username": username, "password": password, "totp": totp]
            case .refused(let code):
                throw AgentRefusal(code: code)
            }

        case "agent_result":
            guard let agent else { throw RequestError.bad_request }
            let callID = try str(req, "call_id")
            guard let filled = req["filled"] as? Bool else { throw RequestError.bad_request }
            await agent.result(conn: conn, callID: callID, filled: filled, reason: req["reason"] as? String ?? "")
            return [:]

        case "passkey_candidates":
            let caller = try passkeyCaller(req)
            let rp = try str(req, "rp_id")
            let allow = try binaries(req["allow_credentials"])
            let found = try await service.passkeyCandidates(caller: caller, rpId: rp, allowCredentials: allow)
            return ["items": found.map(Self.candidateRow)]

        case "passkey_get":
            let caller = try passkeyCaller(req)
            let rp = try str(req, "rp_id")
            let item = try str(req, "item_id")
            let hash = try binary(req["client_data_hash"])
            // The RP check runs inside the candidates call too, so a bad origin fails before anything else.
            guard try await service.passkeyCandidates(caller: caller, rpId: rp).contains(where: { $0.itemId == item })
            else { throw RequestError.no_match }
            let a = try await service.passkeyAssert(
                caller: caller, rpId: rp, itemId: item, clientDataHash: hash, userVerified: true,
                userVerificationRequired: req["uv_required"] as? Bool ?? false)
            usage.record(item, at: now())
            return [
                "credential_id": Base64URL.encode(a.credentialId),
                "authenticator_data": Base64URL.encode(a.authenticatorData),
                "signature": Base64URL.encode(a.signature),
                "user_handle": Base64URL.encode(a.userHandle),
            ]

        case "passkey_create":
            let caller = try passkeyCaller(req)
            guard let rp = req["rp"] as? [String: Any], let user = req["user"] as? [String: Any],
                let algs = req["algorithms"] as? [NSNumber]
            else { throw RequestError.bad_request }
            let rpID = try str(rp, "id")
            let input = PasskeyCreateInput(
                rpId: rpID, rpName: (rp["name"] as? String) ?? rpID,
                userHandle: try binary(user["id"]), userName: try str(user, "name"),
                userDisplayName: (user["display_name"] as? String) ?? "",
                algorithms: algs.map(\.int64Value), clientDataHash: try binary(req["client_data_hash"]),
                userVerified: true, userVerificationRequired: req["uv_required"] as? Bool ?? false,
                excludeCredentials: try binaries(req["exclude_credentials"]), attachTo: nil)
            let r = try await service.passkeyRegister(caller: caller, input)
            return [
                "item_id": r.itemId, "credential_id": Base64URL.encode(r.credentialId),
                "authenticator_data": Base64URL.encode(r.authenticatorData),
                "attestation_object": Base64URL.encode(r.attestationObject),
                "public_key_spki_der": Base64URL.encode(r.publicKeySpkiDer), "algorithm": Int(r.algorithm),
            ]

        default:
            throw RequestError.bad_request
        }
    }

    // MARK: Passkey helpers (§7)

    /// The web caller for core: `origin` from the extension's sender, `top_origin` when it was sent. Both
    /// must be http(s). Cross-origin use is never allowed, and core makes that call.
    private func passkeyCaller(_ req: [String: Any]) throws -> PasskeyCaller {
        let o = try origin(req)
        var top: String?
        if let t = req["top_origin"], !(t is NSNull) {
            top = try origin(req, "top_origin").string
        }
        return .web(origin: o.string, topOrigin: top, crossOriginAllowed: false)
    }

    private func binary(_ v: Any?) throws -> Data {
        guard let s = v as? String, let d = Base64URL.decode(s) else { throw RequestError.bad_request }
        return d
    }

    private func binaries(_ v: Any?) throws -> [Data] {
        guard let v, !(v is NSNull) else { return [] }
        guard let list = v as? [String] else { throw RequestError.bad_request }
        return try list.map { try binary($0) }
    }

    private static func candidateRow(_ c: PasskeyCandidate) -> [String: Any] {
        [
            "item_id": c.itemId, "credential_id": Base64URL.encode(c.credentialId), "title": c.title,
            "user_name": c.userName,
        ]
    }

    /// At most 120 characters, no control characters.
    static func cleanTitle(_ raw: String?) -> String {
        let kept = (raw ?? "").unicodeScalars.filter { $0.properties.generalCategory != .control }
        return String(String(String.UnicodeScalarView(kept)).prefix(120))
    }

    private func hasTotp(_ r: LoginRecord) async -> Bool {
        (try? await service.totp(id: r.id)) != nil
    }

    static let pageSize = 50

    private static func row(_ s: ItemSummary) -> [String: Any] {
        ["id": s.id, "title": s.title, "username": s.username, "has_totp": s.hasTotp]
    }
}

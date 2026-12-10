#if os(macOS)
import Darwin
import Foundation
import Security

/// The Agent Bridge's peer check (ADR 0009): besides being the same user, the process on the other end of
/// `ag.sock` must be the `keylet-agent` shipped inside this app. Its code is checked against the helper's own
/// designated requirement, read from the bundle; with ad-hoc signing that requirement is the helper's cdhash,
/// so only that exact binary passes.
enum AgentPeerCheck {
    /// Where the app embeds the helper.
    static var helperURL: URL { Bundle.main.bundleURL.appending(path: "Contents/Helpers/keylet-agent") }

    /// The designated requirement of the helper at `url`, if it is there and validly signed.
    static func requirement(helper url: URL) -> SecRequirement? {
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess, let staticCode,
            SecStaticCodeCheckValidity(staticCode, [], nil) == errSecSuccess
        else { return nil }
        var req: SecRequirement?
        guard SecCodeCopyDesignatedRequirement(staticCode, [], &req) == errSecSuccess else { return nil }
        return req
    }

    /// The peer's audit token (`LOCAL_PEERTOKEN`), which names the process exactly (no pid reuse race).
    static func auditToken(_ fd: Int32) -> Data? {
        var token = audit_token_t()
        var len = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) == 0 else { return nil }
        return withUnsafeBytes(of: &token) { Data($0) }
    }

    /// True when the running code behind `fd` satisfies `requirement`.
    static func verify(_ fd: Int32, against requirement: SecRequirement) -> Bool {
        guard let token = auditToken(fd) else { return false }
        var code: SecCode?
        let attrs = [kSecGuestAttributeAudit: token] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    /// The admission rule for `ag.sock`. With the helper present, only it gets in. Without it (DEBUG runs from
    /// `swift test` or a bare build), DEBUG admits any same-user peer, marked unverified; Release refuses all.
    static func admit(requirement: SecRequirement?) -> @Sendable (Int32) -> SocketPeer? {
        nonisolated(unsafe) let requirement = requirement
        return { fd in
            let pid = ExtensionSocketServer.peerPID(fd)
            guard let requirement else {
                #if DEBUG
                return SocketPeer(pid: pid, codeVerified: false)
                #else
                return nil
                #endif
            }
            return verify(fd, against: requirement) ? SocketPeer(pid: pid, codeVerified: true) : nil
        }
    }
}
#endif

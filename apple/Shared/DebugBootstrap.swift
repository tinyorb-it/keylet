#if DEBUG
import Foundation
import TuckKit
import TuckUI

/// DEBUG-only: creates or unlocks a throwaway vault and fills it with obviously fake logins.
enum DebugBootstrap {
    static let password = "correct horse battery staple"
    /// The RFC 6238 test secret ("12345678901234567890" in base32).
    private static let rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    @MainActor
    static func run(model: AppModel, launch: LaunchOptions) async {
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
        for demo in demos {
            await model.save(demo, id: nil)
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
#endif

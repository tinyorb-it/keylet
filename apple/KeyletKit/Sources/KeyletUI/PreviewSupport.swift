#if DEBUG
import Foundation
import SwiftUI
import KeyletKit

/// Throwaway models for `#Preview`s: a vault in a temp folder, optionally unlocked and filled with fake logins.
enum PreviewSupport {
    static let password = "correct horse battery staple"

    static func model(seeded: Bool = true) -> AppModel {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("keylet-preview-\(UUID().uuidString)", isDirectory: true)
        try? VaultLocation.prepareDirectory(dir)
        // Previews can't recover from a missing temp folder; this is DEBUG-only and never touches real data.
        let service = try! VaultService(pqKeys: .memory(), 
            url: dir.appendingPathComponent("vault.keyletdb"), deviceKeys: InMemoryDeviceKeyStore())
        let model = AppModel(service: service, clipboard: InMemoryClipboard())
        if seeded {
            Task {
                await model.start()
                await model.createVault(password: password)
                for (title, host, totp) in [("Acme Mail", "mail.acme.example.com", true),
                                            ("Orchard Bank", "bank.orchard.example.com", true),
                                            ("Pine Photos", "photos.pine.example.com", false)] {
                    await model.save(LoginInput(
                        title: title, username: "sam@example.com", password: "demo-Passw0rd!",
                        urls: ["https://\(host)"], notes: "",
                        totp: totp ? "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" : nil, favorite: totp), id: nil)
                }
            }
        }
        return model
    }
}
#endif

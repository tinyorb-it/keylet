package app.keylet.platform

import app.keylet.AppModel
import app.keylet.BuildConfig
import app.keylet.core.ffi.LoginInput

/** Debug only (`seedDemo`): a throwaway vault filled with obviously fake logins, as Apple's `--seed-demo`. */
object DebugSeed {
    const val PASSWORD = "correct horse battery staple"

    /** The RFC 6238 test secret ("12345678901234567890" in base32). */
    private const val RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    suspend fun run(model: AppModel) {
        if (!BuildConfig.DEBUG) return
        if (model.phase.value == AppModel.Phase.NoVault) {
            if (model.createVault(PASSWORD)) model.completeOnboarding()
        }
        if (model.phase.value == AppModel.Phase.Locked) model.unlock(PASSWORD)
        if (model.phase.value != AppModel.Phase.Unlocked || model.items.value.isNotEmpty()) return
        for (demo in demos()) model.save(demo, null)
    }

    private fun login(title: String, host: String, user: String, totp: String? = null, favorite: Boolean = false) =
        LoginInput(
            title = title, username = user, password = "demo-${title.lowercase()}-Passw0rd!",
            urls = listOf("https://$host"), notes = "", totp = totp, favorite = favorite,
        )

    private fun demos() = listOf(
        login("Acme Mail", "mail.acme.example.com", "sam@example.com", RFC_SECRET, favorite = true),
        login("Orchard Bank", "bank.orchard.example.com", "sam.rivers", RFC_SECRET),
        login("Pine Photos", "photos.pine.example.com", "sam@example.com"),
        login("Birch Notes", "notes.birch.example.com", "sam@example.com"),
        login("Cedar Music", "music.cedar.example.com", "samr"),
        login("Maple Shop", "shop.maple.example.com", "sam@example.com", favorite = true),
        login("Willow Travel", "travel.willow.example.com", "sam.rivers@example.com"),
        login("Elm Games", "play.elm.example.com", "samr_99"),
    )
}

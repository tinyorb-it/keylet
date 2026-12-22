package app.keylet

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ToolsTest : KeyletUiTest() {

    private fun seededUnlocked() {
        launch(seedDemo = true)
        waitForText("Acme Mail")
    }

    private fun generated(prefix: String): String {
        val node = rule.onNode(descriptionMatches(Regex("^$prefix: "))).fetchSemanticsNode()
        return node.config[SemanticsProperties.ContentDescription].first().substringAfter(": ")
    }

    /** 7. Regenerate changes the password; passphrase mode shows words. */
    @Test
    fun generate_regenerateChangesPasswordAndPassphraseShowsWords() {
        seededUnlocked()
        tab(s(R.string.tab_generate))
        val label = s(R.string.gen_result_password)
        waitForMatch(descriptionMatches(Regex("^$label: ")), FAST_MS)
        val first = generated(label)
        assertTrue("20 characters, spoken with commas: $first", first.split(", ").size == 20)
        shot("10-generate")

        click(s(R.string.gen_another))
        rule.waitUntil(FAST_MS) { generated(label) != first }
        assertNotEquals(first, generated(label))

        click(s(R.string.gen_passphrase))
        val phrase = s(R.string.gen_result_passphrase)
        waitForMatch(descriptionMatches(Regex("^$phrase: [A-Za-z]+(-[A-Za-z]+){4}$")), FAST_MS)
    }

    /** 8. Auto-lock and clipboard choices, and the sync server address check. */
    @Test
    fun settings_choicesAndSyncServerValidation() {
        seededUnlocked()
        tab(s(R.string.tab_settings))
        waitForText(s(R.string.settings_lock_now), FAST_MS)
        shot("11-settings")

        reveal(rule.onNode(hasText(s(R.string.settings_minutes, 15)))).assertIsSelected()
        reveal(rule.onNode(hasText(s(R.string.settings_minutes, 5)))).also { it.performClick() }.assertIsSelected()
        reveal(rule.onNode(hasText(s(R.string.settings_seconds, 90)))).assertIsSelected()
        reveal(rule.onNode(hasText(s(R.string.settings_seconds, 30)))).also { it.performClick() }.assertIsSelected()

        val label = s(R.string.settings_sync_label)
        type(label, "http://example.com")
        waitForText("Use https, or http only for a server on your own network.", FAST_MS)
        assertDisabled(s(R.string.settings_sync_save))

        type(label, "https://sync.example.com")
        rule.onNode(hasText("Use https, or http only for a server on your own network.")).assertDoesNotExist()
        assertEnabled(s(R.string.settings_sync_save))
        click(s(R.string.settings_sync_save))
        waitForText(s(R.string.settings_sync_saved), FAST_MS)
    }

    /** 9. Change Password: wrong current password, a valid change, then lock and unlock with the new one only. */
    @Test
    fun changePassword_wrongCurrentThenValidThenNewPasswordUnlocks() {
        seededUnlocked()
        tab(s(R.string.tab_settings))
        click(s(R.string.settings_change_password))
        waitForText(s(R.string.chpw_old), FAST_MS)

        type(s(R.string.chpw_old), "not the current one")
        type(s(R.string.chpw_new), STRONG_1)
        type(s(R.string.chpw_confirm), STRONG_1)
        click(s(R.string.chpw_submit))
        waitForText("That password didn't unlock this vault.")

        type(s(R.string.chpw_old), DEMO_PASSWORD)
        type(s(R.string.chpw_new), STRONG_1)
        type(s(R.string.chpw_confirm), STRONG_1)
        click(s(R.string.chpw_submit))
        waitForText(s(R.string.chpw_done_title))
        click(s(R.string.done))

        click(s(R.string.settings_lock_now))
        waitForText(s(R.string.unlock_title), FAST_MS)
        unlock(DEMO_PASSWORD)
        waitForText("That password didn't unlock this vault.")
        unlock(STRONG_1)
        waitForText("Acme Mail")
    }

    /** 10. Make a new Recovery Kit from Settings: password, warning, new kit, confirm one group, done. */
    @Test
    fun recoveryKitRotation_fromSettings() {
        seededUnlocked()
        tab(s(R.string.tab_settings))
        click(s(R.string.settings_kit_make))
        waitForText(s(R.string.rot_password_body), FAST_MS)
        type(s(R.string.rot_password_label), DEMO_PASSWORD)
        click(s(R.string.continue_label))

        waitForText(s(R.string.rot_warning_title))
        click(s(R.string.rot_make))
        waitForText(s(R.string.kit_title_new))
        val kit = readKit()
        assertTrue("29 symbols: $kit", kit.length == 29)
        click(s(R.string.kit_stored))
        typeKitGroup(kit)
        click(s(R.string.kit_done))

        waitForText(s(R.string.rot_done_replace))
        click(s(R.string.done))
        waitForText(s(R.string.settings_lock_now), FAST_MS)
    }
}

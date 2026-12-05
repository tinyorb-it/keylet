package app.keylet

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VaultItemsTest : KeyletUiTest() {

    /** 4. Add a login with a one-time code secret, then check the detail: hidden, reveal, copy, TOTP. */
    @Test
    fun addLogin_appearsInListAndDetailShowsPasswordCopyAndCode() {
        launch(seedDemo = true)
        waitForText("Acme Mail")

        clickDescription(s(R.string.vault_new_login))
        waitForText(s(R.string.editor_title_new), FAST_MS)
        type(s(R.string.editor_title_label), "Aaa Test")
        type(s(R.string.editor_username_label), "zeta@example.com")
        type(s(R.string.editor_password_label), "S3cretPass-word42")
        type(s(R.string.editor_website_n, 1), "zeta.example.org")
        type(s(R.string.editor_otp_label), "JBSWY3DPEHPK3PXP")
        waitForMatch(textMatches(Regex("6 digits, every 30 s")), FAST_MS)
        shot("07-editor")
        click(s(R.string.editor_save))

        // A new login opens its detail; Back returns to the list, where it is shown.
        waitForText(s(R.string.detail_password), FAST_MS)
        clickDescription(s(R.string.back))
        waitForText("Aaa Test", FAST_MS)
        click("Aaa Test")

        waitForText(s(R.string.detail_password), FAST_MS)
        rule.onNodeWithText("S3cretPass-word42").assertDoesNotExist()
        clickDescription(s(R.string.detail_show_password))
        waitForText("S3cretPass-word42", FAST_MS)
        shot("08-detail-revealed")
        clickDescription(s(R.string.detail_hide_password))
        waitGone("S3cretPass-word42", FAST_MS)

        clickDescription(s(R.string.detail_copy_password))
        // "Copied" shows for only 1.6 s, so a slow poll on a loaded host can miss it; the model's copy count is durable.
        val model = (androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
            .applicationContext as KeyletApp).model()
        rule.waitUntil(FAST_MS) { exists(s(app.keylet.ui.R.string.ui_copied)) || model.copyCount > 0 }

        waitForMatch(textMatches(Regex("\\d{3} \\d{3}")), FAST_MS)
    }

    /** 5. Edit the title, move the login to the Trash, find it in Settings > Trash and restore it. */
    @Test
    fun editThenTrashThenRestore() {
        launch(seedDemo = true)
        waitForText("Pine Photos")
        click("Pine Photos")
        waitForText(s(R.string.detail_password), FAST_MS)

        clickDescription(s(R.string.detail_edit))
        waitForText(s(R.string.editor_title_edit), FAST_MS)
        type(s(R.string.editor_title_label), "Pine Renamed")
        click(s(R.string.editor_save))
        waitForText("Pine Renamed", FAST_MS)

        clickDescription(s(R.string.detail_trash))
        waitForText(s(R.string.detail_trash_title), FAST_MS)
        click(s(R.string.detail_trash_confirm))
        waitForText("Acme Mail", FAST_MS)
        waitGone("Pine Renamed", FAST_MS)

        tab(s(R.string.tab_settings))
        click(s(R.string.settings_trash_count, 1))
        waitForText("Pine Renamed", FAST_MS)
        clickDescription(s(R.string.trash_restore_item, "Pine Renamed"))
        waitForText(s(R.string.trash_empty_title), FAST_MS)
        clickDescription(s(R.string.back))

        tab(s(R.string.tab_vault))
        waitForText("Pine Renamed", FAST_MS)
        rule.onNodeWithText("Pine Renamed").assertIsDisplayed()
    }

    /** 6. Codes tab: each demo TOTP row is one clickable node with a spelled-out label. */
    @Test
    fun codesTab_rowsAreSingleClickableNodesWithSpelledLabels() {
        launch(seedDemo = true)
        waitForText("Acme Mail")
        tab(s(R.string.tab_codes))
        val spelled = Regex("Code (\\d ){5}\\d\\. \\d+ seconds? left")
        waitForMatch(descriptionMatches(spelled), FAST_MS)
        shot("09-codes")

        val rows = rule.onAllNodes(hasClickAction() and descriptionMatches(Regex("^(Acme Mail|Orchard Bank)")))
            .fetchSemanticsNodes()
        assertEquals("Acme Mail and Orchard Bank, one node each", 2, rows.size)
        rows.forEach { node ->
            val label = node.config[androidx.compose.ui.semantics.SemanticsProperties.ContentDescription].single()
            assertTrue("spelled digits: $label", Regex("\\. Code (\\d ){5}\\d\\.").containsMatchIn(label))
        }
        // The same name is not also exposed as a second, non-merged node.
        assertEquals(2, rule.onAllNodes(descriptionMatches(spelled)).fetchSemanticsNodes().size)
    }
}

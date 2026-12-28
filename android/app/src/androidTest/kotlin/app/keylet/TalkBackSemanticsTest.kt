package app.keylet

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** What TalkBack is told, asserted on the semantics tree (the Android counterpart of the iOS VoiceOver checks). */
@RunWith(AndroidJUnit4::class)
class TalkBackSemanticsTest : KeyletUiTest() {

    private val isHeading = SemanticsMatcher.keyIsDefined(SemanticsProperties.Heading)

    private fun assertHeading(text: String) {
        rule.onNode(hasText(text) and isHeading, useUnmergedTree = true).assertExists("'$text' is a heading")
    }

    private fun seeded() {
        launch(seedDemo = true)
        waitForText("Acme Mail")
    }

    @Test
    fun passwordRowReadsHiddenUntilShown_andCaptionAndValueAreOneNode() {
        seeded()
        click("Acme Mail")
        waitForText(s(R.string.detail_password), FAST_MS)

        // Hidden: caption "Password" and the spoken value "Hidden" are one node; the dots are never exposed.
        val row = rule.onNode(hasText(s(R.string.detail_password)) and hasContentDescription("Hidden"))
        row.assertExists()
        assertTrue(rule.onAllNodes(textMatches(Regex("•"))).fetchSemanticsNodes().isEmpty())
        assertTrue(rule.onAllNodes(hasText("demo-acme mail-Passw0rd!")).fetchSemanticsNodes().isEmpty())

        clickDescription(s(R.string.detail_show_password))
        waitForText("demo-acme mail-Passw0rd!", FAST_MS)
        rule.onNode(hasText(s(R.string.detail_password)) and hasText("demo-acme mail-Passw0rd!")).assertExists()
        assertTrue(rule.onAllNodes(hasContentDescription("Hidden")).fetchSemanticsNodes().isEmpty())

        // Username and website: caption and value merged into one node each, and not also exposed separately.
        rule.onNode(hasText(s(R.string.detail_username)) and hasText("sam@example.com")).assertExists()
        rule.onNode(hasText(s(R.string.detail_website)) and hasText("https://mail.acme.example.com")).assertExists()
        assertEquals(1, rule.onAllNodes(hasText(s(R.string.detail_username))).fetchSemanticsNodes().size)
    }

    @Test
    fun codesRowsAreOneClickableNodeWithSpelledCode() {
        seeded()
        tab(s(R.string.tab_codes))
        val spelled = Regex("^(Acme Mail|Orchard Bank), sam.*\\. Code (\\d ){5}\\d\\. \\d+ seconds? left")
        waitForMatch(descriptionMatches(spelled), FAST_MS)
        val rows = rule.onAllNodes(hasClickAction() and descriptionMatches(spelled)).fetchSemanticsNodes()
        assertEquals(2, rows.size)
        // Merged and unmerged trees agree: the row's children are not separate nodes.
        assertEquals(2, rule.onAllNodes(descriptionMatches(spelled), useUnmergedTree = true).fetchSemanticsNodes().size)
        assertTrue(rule.onAllNodes(hasText("Acme Mail")).fetchSemanticsNodes().isEmpty())
    }

    @Test
    fun generatorLengthIsOneAdjustableNodeWithAValue() {
        seeded()
        tab(s(R.string.tab_generate))
        val length = s(R.string.gen_length)
        val node = rule.onNode(hasContentDescription(length))
        node.assertExists()
        val config = node.fetchSemanticsNode().config
        assertEquals("20", config[SemanticsProperties.StateDescription])
        assertNotNull(config.getOrNull(SemanticsProperties.ProgressBarRangeInfo))
        assertNotNull(config.getOrNull(SemanticsActions.SetProgress))
        assertEquals(1, rule.onAllNodes(hasContentDescription(length), useUnmergedTree = true).fetchSemanticsNodes().size)

        rule.runOnUiThread { config[SemanticsActions.SetProgress].action!!.invoke(24f) }
        rule.waitUntil(FAST_MS) {
            rule.onNode(hasContentDescription(length)).fetchSemanticsNode().config[SemanticsProperties.StateDescription] == "24"
        }
    }

    @Test
    fun screenTitlesAreHeadings() {
        // Unlock.
        launch(seedDemo = true)
        waitForText("Acme Mail")
        assertHeading(s(R.string.tab_vault))
        // Detail.
        click("Acme Mail")
        waitForText(s(R.string.detail_password), FAST_MS)
        assertHeading("Acme Mail")
        // Editor.
        clickDescription(s(R.string.detail_edit))
        waitForText(s(R.string.editor_title_edit), FAST_MS)
        assertHeading(s(R.string.editor_title_edit))
        clickDescription(s(R.string.cancel))
        waitForText(s(R.string.detail_password), FAST_MS)
        clickDescription(s(R.string.back))
        // Tabs.
        tab(s(R.string.tab_codes)); assertHeading(s(R.string.tab_codes))
        tab(s(R.string.tab_generate)); assertHeading(s(R.string.tab_generate))
        tab(s(R.string.tab_settings)); assertHeading(s(R.string.tab_settings))
        assertHeading(s(R.string.settings_password_title))
        click(s(R.string.settings_trash_count, 0))
        waitForText(s(R.string.trash_empty_title), FAST_MS)
        assertHeading(s(R.string.trash_title))
        clickDescription(s(R.string.back))
        click(s(R.string.settings_change_password))
        waitForText(s(R.string.chpw_old), FAST_MS)
        assertHeading(s(R.string.chpw_title))
        clickDescription(s(R.string.back))
        lock()
        assertHeading(s(R.string.unlock_title))
        click(s(R.string.unlock_forgot))
        waitForText(s(R.string.recovery_title))
        assertHeading(s(R.string.recovery_title))
    }

    @Test
    fun devicesAndTheCodeAreReadable() {
        seeded()
        openDevices()
        assertHeading(s(R.string.devices_title))
        assertHeading(s(R.string.devices_this))
        val words = openCode()
        assertHeading(s(R.string.add_code_title))
        rule.onNodeWithContentDescription(s(R.string.add_qr)).assertExists()
        // Each word is read with its number; none can be pressed, so nothing copies it.
        words.forEachIndexed { i, word ->
            rule.onNode(hasText(s(R.string.add_word, i + 1, word))).assertExists()
            assertTrue(rule.onAllNodes(hasText(word, substring = true) and hasClickAction()).fetchSemanticsNodes().isEmpty())
        }
    }

    @Test
    fun onboardingTitlesAreHeadings() {
        launch()
        waitForText(s(R.string.onboarding_get_started))
        assertHeading(s(R.string.onboarding_welcome_title))
        click(s(R.string.onboarding_get_started))
        waitForText(s(R.string.onboarding_choose_title))
        assertHeading(s(R.string.onboarding_choose_title))
    }

    @Test
    fun iconButtonsHaveContentDescriptions() {
        seeded()
        for (d in listOf(s(R.string.lock), s(R.string.vault_new_login))) rule.onNodeWithContentDescription(d).assertExists()
        click("Acme Mail")
        waitForText(s(R.string.detail_password), FAST_MS)
        for (d in listOf(
            s(R.string.back), s(R.string.detail_edit), s(R.string.detail_trash),
            s(R.string.detail_show_password), s(R.string.detail_copy_password), s(R.string.detail_copy_username),
        )) rule.onNodeWithContentDescription(d).assertExists()
        // Every clickable node without text must be named by a description.
        val unnamed = rule.onAllNodes(hasClickAction(), useUnmergedTree = false).fetchSemanticsNodes().filter {
            it.config.getOrNull(SemanticsProperties.ContentDescription).isNullOrEmpty() &&
                it.config.getOrNull(SemanticsProperties.Text).isNullOrEmpty()
        }
        assertTrue("clickable nodes with no name: ${unnamed.map { it.id }}", unnamed.isEmpty())
    }
}

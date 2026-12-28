package app.keylet

import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.accessibility.disableAccessibilityChecks
import androidx.compose.ui.test.junit4.accessibility.enableAccessibilityChecks
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.test.tryPerformAccessibilityChecks
import androidx.compose.ui.text.TextLayoutResult
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.keylet.platform.DebugSeed
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckPreset
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckResult.AccessibilityCheckResultType
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityViewCheckResult
import com.google.android.apps.common.testing.accessibility.framework.integrations.espresso.AccessibilityValidator
import java.util.concurrent.CopyOnWriteArrayList
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Accessibility Test Framework checks (touch targets, labels, contrast, duplicate bounds, ...) on every main
 * screen, plus a layout check that no text is cut off. The same flows run at font scale 1 and 2
 * ([FontScale2Test]); the scale is a debug launch extra, never an emulator setting.
 */
@RunWith(AndroidJUnit4::class)
open class AccessibilityTest : KeyletUiTest() {
    open val fontScale = 1f

    private val findings = CopyOnWriteArrayList<AccessibilityViewCheckResult>()
    private val validator = AccessibilityValidator()
        .setCheckPreset(AccessibilityCheckPreset.LATEST)
        .setThrowExceptionForErrors(false)
        .addCheckListener(AccessibilityValidator.AccessibilityCheckListener { _, results -> findings.addAll(results) })

    protected fun open(seedDemo: Boolean) = launch(seedDemo = seedDemo, fontScale = fontScale)

    /**
     * Runs the ATF checks on what is on screen now, asserts that the key texts are reachable and displayed, and
     * that no text is cut off. [scrolling] repeats this for every screenful of the main scroll container.
     */
    protected fun checkpoint(name: String, vararg keyTexts: String, scrolling: Boolean = false) {
        rule.waitForIdle()
        keyTexts.forEach { text ->
            val node = rule.onAllNodes(hasText(text) or hasContentDescription(text, substring = true))[0]
            reveal(node).assertIsDisplayed()
        }
        if (scrolling) scrollToTop()
        var step = 0
        while (true) {
            runAtf("$name${if (scrolling) "#$step" else ""}")
            assertNoClippedText(name)
            if (!scrolling || !scrollOneScreen() || ++step > 12) break
        }
        if (scrolling) scrollToTop()
    }

    private fun runAtf(label: String) {
        findings.clear()
        rule.enableAccessibilityChecks(validator)
        try {
            rule.onRoot().tryPerformAccessibilityChecks()
        } finally {
            rule.disableAccessibilityChecks()
        }
        // Canary: a validator that is not wired up reports nothing at all, which must not pass as "clean".
        assertTrue("ATF ran no checks on $label", findings.isNotEmpty())
        val bad = findings
            .filter { it.type == AccessibilityCheckResultType.ERROR || it.type == AccessibilityCheckResultType.WARNING }
            .filterNot { isWhitelisted(it) }
            .map { describe(it) }
            .distinct()
        assertTrue("ATF findings on $label (font scale $fontScale):\n" + bad.joinToString("\n"), bad.isEmpty())
    }

    private fun describe(r: AccessibilityViewCheckResult): String {
        val e = r.element
        val node = e?.let { "text='${it.text}' desc='${it.contentDescription}' class=${it.className} bounds=${it.boundsInScreen}" }
        return "${r.type} ${r.accessibilityHierarchyCheck?.simpleName ?: r.sourceCheckClass.simpleName}: ${r.message} [$node]"
    }

    /**
     * Findings judged false positives, each narrowed to one check and one element. Empty unless a comment on the
     * entry says why. See the report in the Round 4 notes.
     */
    private fun isWhitelisted(r: AccessibilityViewCheckResult): Boolean = WHITELIST.any { it.matches(r) }

    private class Whitelisted(val check: String, val reason: String, val element: (AccessibilityViewCheckResult) -> Boolean) {
        fun matches(r: AccessibilityViewCheckResult) =
            (r.accessibilityHierarchyCheck?.simpleName ?: r.sourceCheckClass.simpleName) == check && element(r)
    }

    /** Fails when any text is truncated (maxLines/ellipsis) or overflows its box; ATF cannot see this. */
    private fun assertNoClippedText(name: String) {
        val clipped = mutableListOf<String>()
        val nodes = rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.GetTextLayoutResult), useUnmergedTree = true)
            .fetchSemanticsNodes()
        rule.runOnUiThread {
            nodes.forEach { node ->
                val results = mutableListOf<TextLayoutResult>()
                node.config.getOrNull(SemanticsActions.GetTextLayoutResult)?.action?.invoke(results)
                val text = node.config.getOrNull(SemanticsProperties.Text)?.joinToString("") { it.text }.orEmpty()
                results.firstOrNull { cutReason(it) != null }?.let { clipped += "'$text' (${it.lineCount} lines, size ${it.size}): ${cutReason(it)}" }
            }
        }
        assertTrue("Clipped text on $name (font scale $fontScale): ${clipped.joinToString()}", clipped.isEmpty())
    }

    /**
     * Text that is cut off: a line ends in an ellipsis, maxLines dropped lines, the box is shorter than the text, or
     * a line runs past the right edge. (hasVisualOverflow is not used: it reports true for any text that is narrower
     * than its constraint.)
     */
    private fun cutReason(r: TextLayoutResult): String? = when {
        r.multiParagraph.didExceedMaxLines -> "exceeded maxLines"
        (0 until r.lineCount).any { r.isLineEllipsized(it) } -> "ellipsized"
        (0 until r.lineCount).any { r.getLineRight(it) - r.getLineLeft(it) > r.size.width + 1f } ->
            "line wider than its ${r.size.width}px box"
        r.size.height + 1 < r.multiParagraph.height -> "height ${r.size.height} < ${r.multiParagraph.height}"
        else -> null
    }

    private fun mainScroller() = rule
        .onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.VerticalScrollAxisRange))
        .fetchSemanticsNodes()
        .maxByOrNull { it.size.height }

    private fun scrollToTop() {
        repeat(12) {
            val range = mainScroller()?.config?.getOrNull(SemanticsProperties.VerticalScrollAxisRange) ?: return
            if (range.value() <= 0f) return
            rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.VerticalScrollAxisRange))[0]
                .performTouchInput { swipeDown() }
            rule.waitForIdle()
        }
    }

    /** Swipes up one screenful. False when the container is already at the bottom (or does not scroll). */
    private fun scrollOneScreen(): Boolean {
        val range = mainScroller()?.config?.getOrNull(SemanticsProperties.VerticalScrollAxisRange) ?: return false
        if (range.value() >= range.maxValue()) return false
        val before = range.value()
        rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.VerticalScrollAxisRange))[0]
            .performTouchInput { swipeUp(startY = height * 0.8f, endY = height * 0.3f) }
        rule.waitForIdle()
        Thread.sleep(300)
        rule.waitForIdle()
        val after = mainScroller()?.config?.getOrNull(SemanticsProperties.VerticalScrollAxisRange)?.value() ?: before
        return after > before
    }

    private val wrongPassword = "That password didn't unlock this vault."

    private fun seededAndLocked() {
        open(seedDemo = true)
        waitForText("Acme Mail")
        lock()
    }

    private fun scaled(name: String) = if (fontScale > 1f) shot(name, "screens-fontscale2") else Unit

    @Test
    fun onboarding_welcomeCreatePasswordAndRecoveryKit() {
        open(seedDemo = false)
        waitForText(s(R.string.onboarding_get_started))
        checkpoint("welcome", s(R.string.onboarding_get_started), scrolling = true)
        click(s(R.string.onboarding_get_started))
        waitForText(s(R.string.onboarding_choose_title))
        type(s(R.string.onboarding_password_label), STRONG_1)
        type(s(R.string.onboarding_confirm_label), STRONG_1)
        checkpoint("create-password", s(R.string.onboarding_create), scrolling = true)
        click(s(R.string.onboarding_create))
        waitForText(s(R.string.kit_title))
        checkpoint("recovery-kit", s(R.string.kit_stored), scrolling = true)
    }

    @Test
    fun unlock_withAndWithoutErrorAndRecovery() {
        seededAndLocked()
        checkpoint("unlock", s(R.string.unlock_button), s(R.string.unlock_forgot), scrolling = true)
        scaled("01-unlock")
        unlock("not the password")
        waitForText(wrongPassword)
        checkpoint("unlock-error", wrongPassword, s(R.string.unlock_forgot), scrolling = true)
        click(s(R.string.unlock_forgot))
        waitForText(s(R.string.recovery_title))
        checkpoint("recovery", s(R.string.recovery_title), s(R.string.continue_label), scrolling = true)
    }

    @Test
    fun vault_searchDetailAndEditor() {
        open(seedDemo = true)
        waitForText("Acme Mail")
        waitForText("Maple Shop", FAST_MS)
        checkpoint("vault-list", "Acme Mail", s(R.string.tab_settings), scrolling = true)
        scaled("02-vault-list")

        type(s(R.string.vault_search), "zzzzqq")
        waitForText(s(R.string.vault_no_match_title), FAST_MS)
        checkpoint("search-no-results", s(R.string.vault_no_match_title), scrolling = true)
        clickDescription(s(R.string.vault_clear_search))
        waitForText("Acme Mail", FAST_MS)

        click("Acme Mail")
        waitForText(s(R.string.detail_password), FAST_MS)
        waitForMatch(textMatches(Regex("\\d{3} \\d{3}")), FAST_MS)
        checkpoint("detail-hidden", s(R.string.detail_username), s(R.string.detail_password), scrolling = true)
        scaled("03-detail")
        clickDescription(s(R.string.detail_show_password))
        waitForText("demo-acme mail-Passw0rd!", FAST_MS)
        checkpoint("detail-revealed", "demo-acme mail-Passw0rd!", scrolling = true)

        clickDescription(s(R.string.detail_edit))
        waitForText(s(R.string.editor_title_edit), FAST_MS)
        checkpoint("editor", s(R.string.editor_title_label), s(R.string.editor_save), scrolling = true)
    }

    @Test
    fun codesGenerateSettingsChangePasswordAndTrash() {
        open(seedDemo = true)
        waitForText("Pine Photos")
        click("Pine Photos")
        waitForText(s(R.string.detail_password), FAST_MS)
        clickDescription(s(R.string.detail_trash))
        waitForText(s(R.string.detail_trash_title), FAST_MS)
        click(s(R.string.detail_trash_confirm))
        waitForText("Acme Mail", FAST_MS)

        tab(s(R.string.tab_codes))
        waitForMatch(descriptionMatches(Regex("Code (\\d ){5}\\d\\. \\d+ seconds? left")), FAST_MS)
        checkpoint("codes", "Orchard Bank", scrolling = true)
        scaled("06-codes")

        tab(s(R.string.tab_generate))
        waitForMatch(descriptionMatches(Regex("^${s(R.string.gen_result_password)}: ")), FAST_MS)
        checkpoint("generate", s(R.string.gen_another), scrolling = true)
        scaled("04-generate")
        click(s(R.string.gen_passphrase))
        waitForMatch(descriptionMatches(Regex("^${s(R.string.gen_result_passphrase)}: ")), FAST_MS)
        checkpoint("generate-passphrase", s(R.string.gen_another), scrolling = true)

        tab(s(R.string.tab_settings))
        waitForText(s(R.string.settings_change_password))
        checkpoint("settings", s(R.string.settings_lock_now), s(R.string.settings_change_password), scrolling = true)
        scaled("05-settings")

        click(s(R.string.settings_trash_count, 1))
        waitForText("Pine Photos", FAST_MS)
        checkpoint("trash", "Pine Photos", scrolling = true)
        clickDescription(s(R.string.back))

        click(s(R.string.settings_change_password))
        waitForText(s(R.string.chpw_old), FAST_MS)
        checkpoint("change-password", s(R.string.chpw_old), s(R.string.chpw_submit), scrolling = true)
    }

    @Test
    fun devices_listAddConfirmAndRemove() {
        open(seedDemo = true)
        waitForText("Acme Mail")
        openDevices()
        checkpoint("devices", s(R.string.devices_this), s(R.string.devices_add), scrolling = true)
        TestJoiner().use { joiner ->
            val words = openCode()
            checkpoint("add-code", s(R.string.add_qr), s(R.string.add_waiting), scrolling = true)
            scaled("07-add-code")
            joiner.type(words)
            waitForText(s(R.string.add_confirm_intro))
            checkpoint("add-confirm", s(R.string.add_match), s(R.string.join_no_match), scrolling = true)
            joiner.accept(DebugSeed.PASSWORD)
            type(s(R.string.unlock_password_label), DebugSeed.PASSWORD)
            click(s(R.string.add_match))
            waitForText(s(R.string.add_done_title))
            joiner.awaitJoined()
            checkpoint("add-done", s(R.string.add_done_body), s(R.string.done), scrolling = true)
            click(s(R.string.done))
        }
        waitForText(s(R.string.devices_remove), FAST_MS)
        checkpoint("devices-two", s(R.string.devices_remove), s(R.string.devices_add), scrolling = true)
        click(s(R.string.devices_remove))
        waitForText(s(R.string.remove_why), FAST_MS)
        checkpoint("remove-device", s(R.string.remove_why), s(R.string.remove_submit), scrolling = true)
    }

    private companion object {
        /**
         * Narrow whitelist of ATF findings that are not real problems. Empty: every finding so far was fixed in the
         * app. Add an entry only with the check name, an element matcher and the reason.
         */
        val WHITELIST = listOf<Whitelisted>()
    }
}

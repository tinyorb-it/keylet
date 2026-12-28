package app.keylet

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import androidx.annotation.StringRes
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.test.core.app.ActivityScenario
import app.keylet.platform.DebugOptions
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.services.storage.TestStorage
import androidx.compose.ui.test.printToString
import org.junit.Rule
import org.junit.rules.ExternalResource
import org.junit.rules.RuleChain
import org.junit.rules.TestWatcher
import org.junit.runner.Description

/** Shared plumbing for the Compose UI tests: launch with debug extras, find nodes by text, wait for Argon2. */
@OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)
abstract class KeyletUiTest {
    private val composeRule = createEmptyComposeRule()
    val rule get() = composeRule

    /** Outermost closes the scenario; the watcher sits innermost, inside the compose rule, so the UI is still up when a failure is captured. */
    @get:Rule
    val rules: RuleChain = RuleChain
        .outerRule(object : ExternalResource() {
            override fun after() { scenario?.close() }
        })
        .around(composeRule)
        .around(object : TestWatcher() {
            override fun failed(e: Throwable?, description: Description) { captureFailure(description.methodName) }
        })

    protected val ctx: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private var scenario: ActivityScenario<MainActivity>? = null

    private fun captureFailure(name: String) {
        runCatching {
            val bitmap = composeRule.onRoot().captureToImage().asAndroidBitmap()
            TestStorage().openOutputFile("failures/$name.png").use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
        }
        runCatching {
            val tree = composeRule.onRoot(useUnmergedTree = true).printToString(maxDepth = 40)
            TestStorage().openOutputFile("failures/$name.txt").use { it.write(tree.toByteArray()) }
        }
    }

    /** Starts the app with a private vault and settings domain. [seedDemo] ends unlocked with the demo items. */
    protected fun launch(seedDemo: Boolean = false, fontScale: Float = 1f) {
        val id = java.util.UUID.randomUUID().toString().take(8)
        val intent = Intent(ctx, MainActivity::class.java)
            .putExtra("vaultPath", java.io.File(ctx.cacheDir, "ui-$id/vault.keylet").path)
            .putExtra("settingsName", "ui-test-$id")
            .putExtra("seedDemo", seedDemo)
            .putExtra("allowScreenshots", true)
            .putExtra("fontScale", fontScale)
        scenario = ActivityScenario.launch(intent)
    }

    /** The add-a-device screen as it comes back after process death: its saved state is there, the pairing is not. */
    protected fun restoreWithoutPairing() {
        scenario!!.onActivity {
            val model = (it.application as KeyletApp).model(DebugOptions.from(it.intent, it.cacheDir))
            model.sponsorModel!!.cancel()
        }
        scenario!!.recreate()
    }

    protected fun s(@StringRes id: Int, vararg args: Any): String = ctx.getString(id, *args)

    // region Waiting

    protected fun waitForText(text: String, timeoutMs: Long = SLOW_MS) =
        rule.waitUntilAtLeastOneExists(hasText(text), timeoutMs)

    protected fun waitForMatch(matcher: SemanticsMatcher, timeoutMs: Long = SLOW_MS) =
        rule.waitUntilAtLeastOneExists(matcher, timeoutMs)

    protected fun waitGone(text: String, timeoutMs: Long = SLOW_MS) =
        rule.waitUntilDoesNotExist(hasText(text), timeoutMs)

    protected fun exists(text: String): Boolean = rule.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    // endregion

    // region Finding and acting

    /** A button (or tab, or row) by its visible text; skips headings and labels that repeat the words. */
    protected fun clickable(text: String): SemanticsNodeInteraction = rule.onNode(hasText(text) and hasClickAction())

    protected fun click(text: String) {
        waitForMatch(hasText(text) and hasClickAction(), FAST_MS)
        waitUntilSettled(clickable(text))
        reveal(clickable(text)).performClick()
    }

    /**
     * Waits until the node has held the same bounds for a few frames. A click on a node that is still moving (the
     * soft keyboard sliding in or out after a lock or an autofocus) lands on stale coordinates and is dropped.
     */
    private fun waitUntilSettled(node: SemanticsNodeInteraction, timeoutMs: Long = FAST_MS) {
        val deadline = System.currentTimeMillis() + timeoutMs
        var last: androidx.compose.ui.geometry.Rect? = null
        var stable = 0
        while (stable < 4 && System.currentTimeMillis() < deadline) {
            rule.waitForIdle()
            val now = runCatching { node.fetchSemanticsNode().boundsInRoot }.getOrNull()
            if (now != null && now == last) stable++ else stable = 0
            last = now
            Thread.sleep(100)
        }
    }

    /** Scrolls the node into view when it sits in a scrolling container; otherwise leaves it. */
    protected fun reveal(node: SemanticsNodeInteraction): SemanticsNodeInteraction {
        runCatching { node.performScrollTo() }
        return node
    }

    protected fun clickDescription(description: String) {
        rule.onNodeWithContentDescription(description).performClick()
    }

    protected fun tab(label: String) { rule.onNode(hasText(label) and hasClickAction()).performClick() }

    /** Replaces the text of the field with this label. */
    protected fun type(label: String, text: String) {
        reveal(rule.onNode(hasText(label) and hasSetTextAction())).performTextReplacement(text)
    }

    protected fun assertEnabled(text: String) { clickable(text).assertIsEnabled() }
    protected fun assertDisabled(text: String) { clickable(text).assertIsNotEnabled() }

    protected fun textMatches(regex: Regex) = SemanticsMatcher("text matches $regex") { node ->
        node.config.getOrNull(SemanticsProperties.Text)?.any { regex.containsMatchIn(it.text) } == true
    }

    protected fun descriptionMatches(regex: Regex) = SemanticsMatcher("description matches $regex") { node ->
        node.config.getOrNull(SemanticsProperties.ContentDescription)?.any { regex.containsMatchIn(it) } == true
    }

    // endregion

    // region Flows shared by several tests

    protected fun lock() { clickDescription(s(R.string.lock)); waitForText(s(R.string.unlock_title)) }

    protected fun unlock(password: String) {
        type(s(R.string.unlock_password_label), password)
        click(s(R.string.unlock_button))
    }

    /** Creates a vault through the UI and returns its Recovery Kit (read from the screen); ends on the Vault tab. */
    protected fun onboard(password: String): String {
        launch()
        waitForText(s(R.string.onboarding_get_started))
        click(s(R.string.onboarding_get_started))
        type(s(R.string.onboarding_password_label), password)
        type(s(R.string.onboarding_confirm_label), password)
        click(s(R.string.onboarding_create))
        waitForText(s(R.string.kit_title))
        val kit = readKit()
        click(s(R.string.kit_stored))
        typeKitGroup(kit)
        click(s(R.string.kit_done))
        waitForText(s(R.string.vault_empty_title))
        return kit
    }

    /** The kit as drawn on screen: the four-character groups, joined. */
    protected fun readKit(): String {
        val groups = rule.onAllNodes(descriptionMatches(Regex("^Group \\d+ of \\d+: ")), useUnmergedTree = true)
            .fetchSemanticsNodes()
        return groups.joinToString("") { n ->
            n.config.getOrNull(SemanticsProperties.Text)?.joinToString("") { it.text }.orEmpty()
        }
    }

    /** On the "check your copy" step: reads which group is asked for from its label, and types it back. */
    protected fun typeKitGroup(kit: String) {
        val label = Regex("^Group (\\d+)$")
        val field = rule.onNode(textMatches(label) and hasSetTextAction())
        val n = field.fetchSemanticsNode().config.getOrNull(SemanticsProperties.Text)!!
            .firstNotNullOf { label.find(it.text) }.groupValues[1].toInt()
        field.performTextReplacement(kit.chunked(4)[n - 1])
    }

    // endregion

    // region Devices

    /** From any tab of the unlocked app to Settings > Devices. */
    protected fun openDevices() {
        TestJoiner.allowLocalNetwork()
        tab(s(R.string.tab_settings))
        click(s(R.string.devices_title))
        waitForText(s(R.string.devices_only_this), FAST_MS)
    }

    /** Opens "Add a device" and waits for the code; returns the six words as shown. */
    protected fun openCode(): List<String> {
        click(s(R.string.devices_add))
        waitForText(s(R.string.add_waiting), FAST_MS)
        return shownWords()
    }

    protected fun shownWords(): List<String> = rule.onAllNodesWithTag("add.word").fetchSemanticsNodes()
        .map { node -> node.config[SemanticsProperties.Text].joinToString("") { it.text }.substringAfter(". ") }

    // endregion

    // region Screenshots

    /** Writes the root of the screen to `<dir>/<name>.png` in the test-storage output (light theme only). */
    protected fun shot(name: String, dir: String = "screens") {
        rule.waitForIdle()
        var bitmap: Bitmap? = null
        repeat(3) {
            if (bitmap == null) bitmap = runCatching { rule.onRoot().captureToImage().asAndroidBitmap() }.getOrNull()
            if (bitmap == null) Thread.sleep(500)
        }
        val png = bitmap ?: return  // a screenshot that cannot be taken must not fail the flow it documents
        TestStorage().openOutputFile("$dir/$name.png").use { png.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    // endregion

    companion object {
        /** Argon2 (64 MiB) on the emulator: create, unlock and change password. */
        const val SLOW_MS = 40_000L
        const val FAST_MS = 10_000L
        const val DEMO_PASSWORD = "correct horse battery staple"
        const val STRONG_1 = "xK9#mQ2vLp7\$wZ4nR8"
        const val STRONG_2 = "bT5!hY8cNe3&uD6sJ1"
    }
}

package app.keylet

import android.os.Build
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.unit.Density
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.KeyletException
import app.keylet.data.InMemoryPrefStore
import app.keylet.data.KeyletSettings
import app.keylet.data.VaultException
import app.keylet.data.VaultGateway
import app.keylet.data.VaultMessages
import app.keylet.pairing.JoinModel
import app.keylet.pairing.JoinStep
import app.keylet.pairing.PairingArtifacts
import app.keylet.pairing.PairingPhase
import app.keylet.pairing.PairingSession
import app.keylet.pairing.PairingState
import app.keylet.platform.SecretClipboard
import app.keylet.policy.InMemoryBackoffStore
import app.keylet.policy.UnlockBackoff
import app.keylet.screens.OnboardingScreen
import app.keylet.ui.KeyletTheme
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Anything a join doesn't reach fails the test. */
private fun unused(): VaultGateway = java.lang.reflect.Proxy.newProxyInstance(
    VaultGateway::class.java.classLoader, arrayOf(VaultGateway::class.java),
) { _, method, _ -> throw AssertionError("unexpected call: ${method.name}") } as VaultGateway

/** A pairing that shows the pictures at once and sends the vault when asked. */
private class JoinFakeSession : PairingSession {
    override fun state() = PairingState(PairingPhase.CONFIRM, listOf("🐶", "🐱", "🔑", "🚀"), "macOS")
    override suspend fun takeArtifacts(waitSeconds: Int) = PairingArtifacts(byteArrayOf(1), byteArrayOf(2))
    override fun finish() {}
    override fun cancel() {}
    override fun close() {}
}

private class JoinFakeVault(private val unfinishedSetup: Boolean) : VaultGateway by unused() {
    var starts = 0
    override suspend fun vaultExists(): Boolean {
        if (unfinishedSetup) throw VaultException.Storage("leftover")
        return false
    }
    override suspend fun startJoinerPairing(code: String, hosts: List<String>): PairingSession {
        starts++
        return JoinFakeSession()
    }
    override suspend fun join(welcome: ByteArray, export: ByteArray, password: String) {
        if (password != "right") throw KeyletException.WrongPassword()
    }
    override suspend fun cancelJoin() {}
    override suspend fun canEdit() = true
    override suspend fun hasRecovery() = true
    override suspend fun items() = emptyList<ItemSummary>()
    override suspend fun lock() {}
}

/** Joining a vault from onboarding, with a fake pairing (no network, no camera). */
@RunWith(AndroidJUnit4::class)
class JoinVaultTest {
    @get:Rule val rule = createAndroidComposeRule<ComponentActivity>()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private lateinit var vault: JoinFakeVault
    private lateinit var model: AppModel

    private fun s(id: Int, vararg args: Any) = context.getString(id, *args)

    @Before fun allowLocalNetwork() {
        if (Build.VERSION.SDK_INT >= 37) {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, "android.permission.ACCESS_LOCAL_NETWORK")
        }
    }

    private fun show(fontScale: Float = 1f, unfinishedSetup: Boolean = false) {
        vault = JoinFakeVault(unfinishedSetup)
        val clipboard = object : SecretClipboard {
            override fun copy(text: String, clearAfterSeconds: Int) = throw AssertionError("copied")
        }
        model = AppModel(
            vault, KeyletSettings(InMemoryPrefStore()), clipboard, UnlockBackoff(InMemoryBackoffStore()),
            MainScope(), monotonicMs = { 0L },
        )
        runBlocking { model.start() }
        rule.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                KeyletTheme { OnboardingScreen(model, strengthScore = { 4 }) }
            }
        }
    }

    private fun click(id: Int) {
        val node = rule.onNode(hasText(s(id)) and hasClickAction())
        runCatching { node.performScrollTo() }
        node.performClick()
    }

    private fun type(labelId: Int, text: String) {
        val node = rule.onNode(hasText(s(labelId)) and hasSetTextAction())
        node.performScrollTo()
        node.performTextReplacement(text)
    }

    @OptIn(androidx.compose.ui.test.ExperimentalTestApi::class)
    private fun waitFor(text: String) = rule.waitUntilAtLeastOneExists(hasText(text), 10_000)

    private fun toPictures() {
        click(R.string.onboarding_join)
        click(R.string.join_use_words)
        type(R.string.join_words_label, "one two three four five six")
        click(R.string.continue_label)
        waitFor(s(R.string.join_confirm_intro))
    }

    private fun sendPassword(password: String) {
        type(R.string.unlock_password_label, password)
        click(R.string.join_match)
    }

    @Test fun entryAndCancel() {
        show()
        click(R.string.onboarding_join)
        rule.onNodeWithText(s(R.string.join_intro)).assertIsDisplayed()
        click(R.string.cancel)
        rule.onNodeWithText(s(R.string.onboarding_get_started)).assertIsDisplayed()
        assertEquals(JoinStep.Cancelled, model.joinModel!!.step.value)

        click(R.string.onboarding_join)
        waitFor(s(R.string.join_intro))  // back before the screen shows would leave the app
        rule.activityRule.scenario.onActivity { it.onBackPressedDispatcher.onBackPressed() }
        waitFor(s(R.string.onboarding_get_started))
    }

    @Test fun wrongWordsSayWhatIsMissing() {
        show()
        click(R.string.onboarding_join)
        click(R.string.join_use_words)
        type(R.string.join_words_label, "one two")
        click(R.string.continue_label)
        waitFor(JoinModel.SIX_WORDS_MESSAGE)
        assertEquals(0, vault.starts)
    }

    @Test fun showsFourNamedPictures() {
        show()
        toPictures()
        listOf("Dog", "Cat", "Key", "Rocket").forEachIndexed { i, name ->
            rule.onNodeWithContentDescription(s(R.string.join_picture, i + 1, name)).performScrollTo().assertIsDisplayed()
        }
        assertEquals(4, rule.onAllNodesWithTag("join.picture").fetchSemanticsNodes().size)
    }

    @Test fun theyDontMatchStops() {
        show()
        toPictures()
        click(R.string.join_no_match)
        waitFor(JoinModel.STOPPED_MESSAGE)
    }

    @Test fun wrongPasswordThenRight() {
        show()
        toPictures()
        sendPassword("wrong")
        waitFor(VaultMessages.WRONG_PASSWORD)
        type(R.string.unlock_password_label, "right")
        click(R.string.join_submit)
        rule.waitUntil(10_000) { model.phase.value == AppModel.Phase.Unlocked }
    }

    @Test fun cancelAtThePicturesSaysToRemoveTheOtherEntry() {
        show()
        toPictures()
        click(R.string.cancel)
        waitFor(JoinModel.LEFTOVER_MESSAGE)
        click(R.string.cancel)
        waitFor(s(R.string.onboarding_get_started))
        assertEquals(JoinStep.Cancelled, model.joinModel!!.step.value)
    }

    @Test fun failedThenTryAgain() {
        show()
        toPictures()
        click(R.string.join_no_match)
        waitFor(s(R.string.join_failed_title))
        click(R.string.join_retry)
        waitFor(s(R.string.join_intro))
    }

    @Test fun onboardingShowsTheSetupError() {
        show(unfinishedSetup = true)
        rule.onNodeWithText(AppModel.UNFINISHED_SETUP_MESSAGE).performScrollTo().assertIsDisplayed()
    }

    @Test fun largeTextStillReachesEveryControl() {
        show(fontScale = 2f)
        toPictures()
        rule.onNode(hasContentDescription(s(R.string.join_picture, 4, "Rocket"))).performScrollTo().assertIsDisplayed()
        rule.onNodeWithText(s(R.string.join_no_match)).performScrollTo().assertIsDisplayed()
        rule.onNodeWithText(s(R.string.cancel)).performScrollTo().assertIsDisplayed()
    }
}

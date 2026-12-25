package app.keylet

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.keylet.core.ffi.ItemKind
import app.keylet.core.ffi.ItemSummary
import app.keylet.data.KeyletSettings
import app.keylet.data.InMemoryPrefStore
import app.keylet.data.VaultGateway
import app.keylet.platform.SecretClipboard
import app.keylet.policy.InMemoryBackoffStore
import app.keylet.policy.UnlockBackoff
import app.keylet.screens.ItemDetailScreen
import app.keylet.screens.VaultTab
import app.keylet.ui.KeyletTheme
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.runBlocking
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** A card (Android has no screens for one) is listed, and opening it shows only its title and a notice. */
@RunWith(AndroidJUnit4::class)
class OtherKindTest {
    @get:Rule val rule = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val card = ItemSummary(
        "1", ItemKind.CARD, "Travel card", "Visa 4242", "", null, false, false, 1, false, emptyList(),
    )

    /** Only what these screens reach; anything else (loading a login, say) fails the test. */
    private fun model(): AppModel {
        val vault = java.lang.reflect.Proxy.newProxyInstance(
            VaultGateway::class.java.classLoader, arrayOf(VaultGateway::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "vaultExists", "canEdit", "hasRecovery" -> true
                "items" -> listOf(card)
                "unlock" -> Unit
                else -> throw AssertionError("unexpected call: ${method.name}")
            }
        } as VaultGateway
        val clipboard = object : SecretClipboard {
            override fun copy(text: String, clearAfterSeconds: Int) = throw AssertionError("copied")
        }
        val model = AppModel(
            vault, KeyletSettings(InMemoryPrefStore()), clipboard, UnlockBackoff(InMemoryBackoffStore()),
            MainScope(), monotonicMs = { 0L },
        )
        runBlocking { model.start(); model.unlock("pw") }
        return model
    }

    @Test fun listShowsTitleAndSubtitle() {
        val model = model()
        rule.setContent { KeyletTheme { VaultTab(model, onOpen = {}, onNew = null) } }
        rule.onNodeWithText("Travel card").assertIsDisplayed()
        rule.onNodeWithText("Visa 4242").assertIsDisplayed()
    }

    @Test fun detailShowsTheNoticeAndNoEditing() {
        val model = model()
        rule.setContent { KeyletTheme { ItemDetailScreen(model, "1", onBack = {}, onEdit = {}) } }
        rule.onNodeWithText("Travel card").assertIsDisplayed()
        rule.onNodeWithText(context.getString(R.string.detail_other_kind)).assertIsDisplayed()
        rule.onNodeWithContentDescription(context.getString(R.string.detail_edit)).assertDoesNotExist()
        rule.onNodeWithText(context.getString(R.string.detail_password)).assertDoesNotExist()
        rule.onNodeWithContentDescription(context.getString(R.string.detail_trash)).performClick()
        rule.onNodeWithText(context.getString(R.string.detail_trash_title_item)).assertIsDisplayed()
    }
}

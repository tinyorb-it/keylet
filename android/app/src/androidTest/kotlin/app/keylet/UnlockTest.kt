package app.keylet

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class UnlockTest : KeyletUiTest() {
    private val wrongPassword = "That password didn't unlock this vault."

    /** seedDemo creates the vault, unlocks it and adds the demo logins, so the tests lock it first. */
    private fun seededAndLocked() {
        launch(seedDemo = true)
        waitForText("Elm Games")  // added last; locking earlier would stop the seeding half way
        lock()
    }

    /** 2. Wrong password, right password, demo items, search and the empty-search state. */
    @Test
    fun unlock_wrongThenRightThenSearch() {
        seededAndLocked()
        shot("04-unlock")

        unlock("not the password")
        waitForText(wrongPassword)
        shot("05-unlock-error")

        unlock(DEMO_PASSWORD)
        waitForText("Acme Mail")
        waitForText("Orchard Bank", FAST_MS)
        waitForText("Maple Shop", FAST_MS)
        shot("06-vault-list")

        type(s(R.string.vault_search), "orchard")
        waitGone("Acme Mail", FAST_MS)
        rule.onNodeWithText("Orchard Bank").assertIsDisplayed()  // no "no match" flash while the search is pending

        type(s(R.string.vault_search), "zzzzqq")
        waitForText(s(R.string.vault_no_match_title), FAST_MS)
        rule.onNodeWithText(s(R.string.vault_no_match_body, "zzzzqq")).assertIsDisplayed()

        clickDescription(s(R.string.vault_clear_search))
        waitForText("Acme Mail", FAST_MS)
    }

    /** 3. Four free wrong passwords, then a 5 s back-off: the countdown shows and Unlock is disabled. */
    @Test
    fun backoff_afterFourWrongPasswordsUnlockIsDisabledWithCountdown() {
        seededAndLocked()
        repeat(4) { i ->
            unlock("wrong password $i")
            // Each attempt must finish (error back AND the button enabled again) before the next one is typed.
            rule.waitUntil(SLOW_MS) {
                exists(wrongPassword) &&
                    rule.onAllNodes(hasText(s(R.string.unlock_button)) and hasClickAction() and isEnabled())
                        .fetchSemanticsNodes().isNotEmpty()
            }
        }
        unlock("wrong password 5")
        waitForMatch(textMatches(Regex("^Try again in \\d+ s$")), FAST_MS)
        waitForMatch(textMatches(Regex("^Too many tries\\. Try again in \\d+ seconds?\\.$")), FAST_MS)
        rule.onNode(textMatches(Regex("^Try again in \\d+ s$")) and hasClickAction())
            .assertIsNotEnabled()
        assertTrue(rule.onAllNodesWithText(s(R.string.unlock_button)).fetchSemanticsNodes().isEmpty())
    }

    /** 12. The Lock button on the app bar returns to the unlock screen. */
    @Test
    fun lockButton_goesToUnlockScreen() {
        launch(seedDemo = true)
        waitForText("Acme Mail")
        clickDescription(s(R.string.lock))
        waitForText(s(R.string.unlock_title), FAST_MS)
        rule.onNodeWithText(s(R.string.unlock_title)).assertIsDisplayed()
        assertTrue(!exists("Acme Mail"))
        assertTrue(rule.onAllNodesWithText("Acme Mail").fetchSemanticsNodes().isEmpty())
        rule.onNode(hasText(s(R.string.unlock_button))).assertIsDisplayed()
    }
}

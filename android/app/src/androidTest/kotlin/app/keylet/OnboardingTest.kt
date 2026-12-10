package app.keylet

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class OnboardingTest : KeyletUiTest() {

    /** 1. Create a vault: weak passwords are refused, the kit is read back, and the Vault tab is empty. */
    @Test
    fun onboarding_createsVaultAndLandsOnEmptyVault() {
        launch()
        waitForText(s(R.string.onboarding_get_started), FAST_MS)
        shot("01-welcome")
        click(s(R.string.onboarding_get_started))

        type(s(R.string.onboarding_password_label), "abc")
        waitForText("Use at least 10 characters.", FAST_MS)
        assertDisabled(s(R.string.onboarding_create))

        type(s(R.string.onboarding_password_label), "password12345")
        type(s(R.string.onboarding_confirm_label), "password12345")
        waitForText("That one is easy to guess. Try a few unrelated words, or tap Suggest.", FAST_MS)
        assertDisabled(s(R.string.onboarding_create))

        type(s(R.string.onboarding_password_label), STRONG_1)
        type(s(R.string.onboarding_confirm_label), STRONG_1)
        shot("02-password")
        assertEnabled(s(R.string.onboarding_create))
        click(s(R.string.onboarding_create))

        waitForText(s(R.string.kit_title))
        val kit = readKit()
        assertEquals("29 symbols are shown", 29, kit.length)
        shot("03-kit")
        click(s(R.string.kit_stored))

        // A wrong group keeps Done disabled; the right one enables it.
        waitForText(s(R.string.kit_check_title), FAST_MS)
        rule.onNode(textMatches(Regex("^Group \\d+$")) and androidx.compose.ui.test.hasSetTextAction())
            .performTextReplacement("2222")
        assertDisabled(s(R.string.kit_done))
        typeKitGroup(kit)
        waitForText(s(R.string.kit_check_match), FAST_MS)
        click(s(R.string.kit_done))

        waitForText(s(R.string.vault_empty_title))
        rule.onNodeWithText(s(R.string.vault_empty_title)).assertIsDisplayed()
        rule.onNodeWithText(s(R.string.vault_add_first)).assertIsDisplayed()
    }

    /** 11. Forgot the master password: the kit and a new password unlock the vault; the new password works later. */
    @Test
    fun forgotPassword_kitAndNewPasswordUnlock() {
        val kit = onboard(STRONG_1)
        lock()

        click(s(R.string.unlock_forgot))
        waitForText(s(R.string.recovery_title), FAST_MS)
        type(s(R.string.recovery_kit_label), kit)
        waitForText(s(R.string.recovery_valid), FAST_MS)
        click(s(R.string.continue_label))

        type(s(R.string.recovery_new_label), STRONG_2)
        type(s(R.string.recovery_confirm_label), STRONG_2)
        click(s(R.string.recovery_set))
        waitForText(s(R.string.recovery_done_title))
        click(s(R.string.recovery_not_now))
        waitForText(s(R.string.vault_empty_title))

        lock()
        unlock(STRONG_1)
        waitForText("That password didn't unlock this vault.", SLOW_MS)
        unlock(STRONG_2)
        waitForText(s(R.string.vault_empty_title))
    }
}

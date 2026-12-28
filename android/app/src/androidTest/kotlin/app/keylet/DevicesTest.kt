package app.keylet

import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.keylet.data.VaultMessages
import app.keylet.platform.DebugSeed
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test
import org.junit.runner.RunWith

/** Settings > Devices: listing, adding by code (against a real joiner in this process) and removing. */
@RunWith(AndroidJUnit4::class)
class DevicesTest : KeyletUiTest() {
    private fun seeded() {
        launch(seedDemo = true)
        waitForText("Acme Mail")
    }

    @Test
    fun listShowsThisDeviceOnly() {
        seeded()
        openDevices()
        reveal(rule.onNode(hasText(s(R.string.devices_this)))).assertIsDisplayed()
        reveal(rule.onNode(hasText(s(R.string.devices_only_this)))).assertIsDisplayed()
        assertEquals(false, exists(s(R.string.devices_remove)))
    }

    @Test
    fun addShowsCodeAndReopeningGivesANewOne() {
        seeded()
        openDevices()
        val first = openCode()
        assertEquals(6, first.size)
        reveal(rule.onNodeWithContentDescription(s(R.string.add_qr))).assertIsDisplayed()
        clickDescription(s(R.string.back))
        waitForText(s(R.string.devices_only_this), FAST_MS)
        val second = openCode()
        assertNotEquals(first, second)
    }

    @Test
    fun aRestoredScreenShowsNoCodeByItself() {
        seeded()
        openDevices()
        openCode()
        restoreWithoutPairing()
        waitForText(s(R.string.devices_only_this), FAST_MS)
        assertEquals(false, exists(s(R.string.add_words_intro)))
        assertEquals(6, openCode().size)
    }

    @Test
    fun addThenRemoveADevice() {
        seeded()
        openDevices()
        TestJoiner().use { joiner ->
            joiner.type(openCode())
            waitForText(s(R.string.add_confirm_intro))
            rule.waitUntil(FAST_MS) { joiner.confirming }
            assertEquals(4, rule.onAllNodesWithTag("join.picture").fetchSemanticsNodes().size)
            // In order, one by one: the same picture can come up twice.
            joiner.pictures.forEachIndexed { i, picture ->
                rule.onAllNodesWithTag("join.picture", useUnmergedTree = true)[i]
                    .assert(hasAnyDescendant(hasText(picture)))
            }
            joiner.accept(DebugSeed.PASSWORD)

            type(s(R.string.unlock_password_label), "not the password")
            click(s(R.string.add_match))
            waitForText(VaultMessages.WRONG_PASSWORD)
            type(s(R.string.unlock_password_label), DebugSeed.PASSWORD)
            click(s(R.string.add_match))
            waitForText(s(R.string.add_done_title))
            joiner.awaitJoined()
            click(s(R.string.done))
        }
        waitForText(s(R.string.devices_remove), FAST_MS)
        reveal(rule.onNode(hasText(s(R.string.devices_remove)))).assertIsDisplayed()

        click(s(R.string.devices_remove))
        waitForText(s(R.string.remove_why), FAST_MS)
        type(s(R.string.unlock_password_label), DebugSeed.PASSWORD)
        click(s(R.string.remove_submit))
        waitForText(s(R.string.devices_removed, 1))
        waitForText(s(R.string.devices_only_this), FAST_MS)
    }
}

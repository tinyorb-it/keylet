package app.keylet.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RecoveryKitTextTest {
    private val kit = "7KQ29WXMABCDEFGHJKMNPQRSTVWXY"

    @Test fun groupsOfFourWithShortLast() {
        val g = RecoveryKitText.groups(kit)
        assertEquals(8, g.size)
        assertEquals("7KQ2", g[0])
        assertEquals(1, g.last().length)
        assertEquals("7KQ2-9WXM", RecoveryKitText.formatted(kit).substring(0, 9))
    }

    @Test fun confirmationIgnoresCaseAndLookAlikes() {
        assertTrue(RecoveryKitText.confirms("7kq2", 0, kit))
        assertTrue(RecoveryKitText.confirms("9wxm", 1, kit))
        assertFalse(RecoveryKitText.confirms("", 0, kit))
        assertFalse(RecoveryKitText.confirms("7KQ3", 0, kit))
        assertFalse(RecoveryKitText.confirms("7KQ2", 99, kit))
    }

    @Test fun confirmIndexSkipsShortGroup() {
        assertFalse(7 in RecoveryKitText.confirmableGroupIndexes(kit))
    }
}

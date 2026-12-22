package app.keylet.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MasterPasswordCheckTest {
    private fun check(p: String, c: String, score: Int = 4) = MasterPasswordCheck(p, c) { score }

    @Test fun shortPasswordBlocksFirst() {
        val c = check("abc", "abc", score = 0)
        assertEquals("Use at least 10 characters.", c.blockingMessage(true))
        assertFalse(c.isAcceptable)
    }

    @Test fun weakPasswordBlocksSecond() {
        val c = check("aaaaaaaaaa", "aaaaaaaaaa", score = 2)
        assertEquals("That one is easy to guess. Try a few unrelated words, or tap Suggest.", c.blockingMessage(true))
    }

    @Test fun mismatchBlocksOnlyWhenConfirming() {
        val c = check("correct horse", "correct hors")
        assertNull(c.blockingMessage(false))
        assertEquals("The two passwords don't match.", c.blockingMessage(true))
        assertFalse(c.isAcceptable)
    }

    @Test fun goodPasswordIsAcceptable() {
        val c = check("correct horse battery", "correct horse battery", score = 3)
        assertTrue(c.isAcceptable)
        assertNull(c.blockingMessage(true))
    }

    @Test fun mismatchShownOnlyOnceConfirmationIsAsLong() {
        assertFalse(check("correct horse", "").showsMismatch)
        assertFalse(check("correct horse", "corr").showsMismatch)
        assertTrue(check("correct horse", "correct horsX").showsMismatch)
        assertFalse(check("correct horse", "correct horse").showsMismatch)
        assertTrue(check("correct horse", "correct horse!").showsMismatch)
    }

    @Test fun emptyPasswordNeverCallsTheScorer() {
        val c = MasterPasswordCheck("", "") { error("no") }
        assertEquals(0, c.score)
    }

    @Test fun lengthCountsCharactersNotUtf16Units() {
        assertEquals(1, check("😀", "").length)
        assertEquals(10, check("😀😀😀😀😀😀😀😀😀😀", "").length)
    }
}

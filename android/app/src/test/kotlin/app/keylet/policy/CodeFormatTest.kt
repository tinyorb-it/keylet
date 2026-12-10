package app.keylet.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CodeFormatTest {
    @Test fun groupsSixDigits() = assertEquals("123 456", CodeFormat.grouped("123456"))
    @Test fun leavesOtherLengths() = assertEquals("12345678", CodeFormat.grouped("12345678"))
    @Test fun spellsDigits() = assertEquals("1 2 2 7 1 0", CodeFormat.spelled("122710"))

    @Test fun changeSummaryCases() {
        assertTrue(PasswordChangeCopy.summary(false, 0, 0).startsWith("Password changed on this device only"))
        assertTrue(PasswordChangeCopy.summary(true, 0, 0).startsWith("Password changed. Your Recovery Kit"))
        assertTrue("Your 3 other devices" in PasswordChangeCopy.summary(true, 3, 0))
        assertTrue("2 devices couldn't" in PasswordChangeCopy.summary(true, 1, 2))
    }
}

package app.keylet.platform

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class SensitiveClipboardTest {
    private class FakePort : ClipboardPort {
        var text: String? = null
        var stamp: Long? = null
        var readable = true
        var clears = 0
        private var next = 100L
        override fun setSensitive(text: String) { this.text = text; stamp = next++ }
        override fun currentTimestamp(): Long? = if (readable) stamp else null
        override fun clear() { text = null; stamp = null; clears++ }
    }

    private val port = FakePort()

    @Test fun clearsAfterTheDelay() = runTest {
        val c = SensitiveClipboard(port, TestScope(StandardTestDispatcher(testScheduler)))
        c.copy("secret", 30)
        advanceTimeBy(29_999); testScheduler.runCurrent()
        assertEquals("secret", port.text)
        advanceTimeBy(2); testScheduler.runCurrent()
        assertEquals(null, port.text)
    }

    @Test fun neverMeansNever() = runTest {
        val c = SensitiveClipboard(port, TestScope(StandardTestDispatcher(testScheduler)))
        c.copy("secret", 0)
        advanceTimeBy(10_000_000); testScheduler.runCurrent()
        assertEquals("secret", port.text)
    }

    @Test fun leavesAnotherCopyAlone() = runTest {
        val c = SensitiveClipboard(port, TestScope(StandardTestDispatcher(testScheduler)))
        c.copy("secret", 30)
        port.setSensitive("someone else")  // different timestamp
        advanceTimeBy(31_000); testScheduler.runCurrent()
        assertEquals("someone else", port.text)
        assertEquals(0, port.clears)
    }

    @Test fun unreadableDescriptionClearsAnyway() = runTest {
        val c = SensitiveClipboard(port, TestScope(StandardTestDispatcher(testScheduler)))
        c.copy("secret", 30)
        port.readable = false
        advanceTimeBy(31_000); testScheduler.runCurrent()
        assertEquals(1, port.clears)
    }

    @Test fun aNewCopyReplacesThePendingClear() = runTest {
        val c = SensitiveClipboard(port, TestScope(StandardTestDispatcher(testScheduler)))
        c.copy("one", 30)
        advanceTimeBy(20_000); testScheduler.runCurrent()
        c.copy("two", 30)
        advanceTimeBy(20_000); testScheduler.runCurrent()
        assertEquals("two", port.text)
        advanceTimeBy(11_000); testScheduler.runCurrent()
        assertEquals(null, port.text)
        assertEquals(1, port.clears)
    }
}

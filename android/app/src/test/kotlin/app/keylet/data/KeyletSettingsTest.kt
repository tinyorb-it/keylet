package app.keylet.data

import app.keylet.policy.BackoffState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyletSettingsTest {
    private val store = InMemoryPrefStore()
    private fun settings() = KeyletSettings(store)

    @Test fun defaults() {
        val s = settings()
        assertEquals(15, s.autoLockMinutes)
        assertEquals(90, s.clipboardClearSeconds)
        assertNull(s.lastUsedItemId)
        assertNull(s.syncServer)
    }

    @Test fun valuesPersistAndNormalize() {
        val s = settings()
        s.autoLockMinutes = 5
        s.clipboardClearSeconds = 0
        s.lastUsedItemId = "abc"
        val again = settings()
        assertEquals(5, again.autoLockMinutes)
        assertEquals(0, again.clipboardClearSeconds)
        assertEquals("abc", again.lastUsedItemId)
        s.autoLockMinutes = 7
        assertEquals(15, s.autoLockMinutes)
        s.clipboardClearSeconds = 12
        assertEquals(90, s.clipboardClearSeconds)
        s.lastUsedItemId = null
        assertNull(settings().lastUsedItemId)
    }

    @Test fun invalidStoredValuesFallBack() {
        store.putInt("keylet.autoLockMinutes", 3)
        store.putInt("keylet.clipboardClearSeconds", 5)
        assertEquals(15, settings().autoLockMinutes)
        assertEquals(90, settings().clipboardClearSeconds)
    }

    @Test fun syncServerStoredOnlyWhenAllowed() {
        val s = settings()
        assertFalse(s.setSyncServer("http://evil.example.com"))
        assertNull(s.syncServer)
        assertNull(store.getString("keylet.syncServer"))
        assertTrue(s.setSyncServer("https://sync.example.com"))
        assertEquals("https://sync.example.com", settings().syncServer)
        assertFalse(s.setSyncServer("http://evil.example.com"))
        assertEquals("https://sync.example.com", s.syncServer)
        assertTrue(s.setSyncServer(null))
        assertNull(settings().syncServer)
    }

    @Test fun disallowedStoredServerIsIgnoredOnRead() {
        store.putString("keylet.syncServer", "http://evil.example.com")
        assertNull(settings().syncServer)
    }

    @Test fun backoffStoreRoundTrips() {
        val b = SharedPrefsBackoffStore(store)
        assertEquals(BackoffState(), b.load())
        b.save(BackoffState(6, 12_345L))
        assertEquals(BackoffState(6, 12_345L), SharedPrefsBackoffStore(store).load())
        b.save(BackoffState(0, null))
        assertEquals(BackoffState(), b.load())
    }
}

package app.keylet.data

import app.keylet.core.ffi.KeyletException
import app.keylet.core.ffi.LoginInput
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import javax.crypto.KeyGenerator
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** Letting devices in and removing them, with the real Rust core. */
class VaultSponsorTest {
    private val pw = "correct horse battery staple"
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val opened = mutableListOf<VaultRepository>()
    private lateinit var root: File

    @Before fun setUp() { root = Files.createTempDirectory(File("/private/tmp").toPath(), "keyletadmit").toFile() }

    @After fun tearDown() = runBlocking {
        opened.forEach { it.close() }
        root.deleteRecursively()
        Unit
    }

    private fun repo(name: String): VaultRepository {
        val dir = File(root, name)
        return VaultRepository(File(dir, "vault.keyletdb"), KeystoreDeviceKeyStore(dir) { key }, { key }, io = Dispatchers.IO)
            .also { opened += it }
    }

    private suspend fun owner() = repo("owner").also {
        it.create(pw)
        it.add(LoginInput("Shared", "me", "s3cret", listOf("https://m.example.com"), "", null, false))
    }

    /** The public record of a new device that wants to join. */
    private suspend fun record(name: String) = repo(name).beginJoin()

    private suspend inline fun <reified E : Throwable> refuses(body: () -> Unit): E {
        try { body() } catch (e: Throwable) { if (e is E) return e else throw e }
        fail("expected ${E::class.simpleName}")
        throw AssertionError()
    }

    @Test fun admittingAddsOneDeviceAndReturnsWhatToSend() = runBlocking {
        val r = owner()
        val before = r.devices().map { it.id }.toSet()
        var asked = 0
        val admission = r.admitDevice(pw, record("a")) { asked++; true }
        assertEquals(1, asked)
        assertEquals(r.devices().map { it.id }.toSet() - before, admission.added)
        assertEquals(1, admission.added.size)
        assertTrue(admission.artifacts.welcome.isNotEmpty())
        assertTrue(admission.artifacts.export.isNotEmpty())
        admission.artifacts.wipe()
    }

    @Test fun sayingNoAtTheLastMomentSavesNothing() = runBlocking {
        val r = owner()
        val before = r.devices()
        val record = record("a")
        refuses<VaultException.PairingStopped> { r.admitDevice(pw, record) { false } }
        assertEquals(before, r.devices())
    }

    @Test fun aWrongPasswordAddsNothing() = runBlocking {
        val r = owner()
        val before = r.devices()
        val record = record("a")
        refuses<KeyletException.WrongPassword> { r.admitDevice("wrong password", record) { true } }
        assertEquals(before, r.devices())
    }

    @Test fun aGarbageRecordFailsAndAddsNothing() = runBlocking {
        val r = owner()
        val before = r.devices()
        refuses<Exception> { r.admitDevice(pw, ByteArray(64) { 7 }) { true } }
        assertEquals(before, r.devices())
    }

    @Test fun aLockedVaultAdmitsAndListsNothing() = runBlocking {
        val r = owner()
        val record = record("a")
        r.lock()
        refuses<KeyletException.Locked> { r.admitDevice(pw, record) { true } }
        refuses<KeyletException.Locked> { r.devices() }
        refuses<KeyletException.Locked> { r.startSponsorPairing() }
        r.unlock(pw)
        assertEquals(1, r.devices().size)
    }

    @Test fun removingNeedsThePasswordAndMarksTheDevice() = runBlocking {
        val r = owner()
        val gone = r.admitDevice(pw, record("a")) { true }.added.single()
        val lost = r.admitDevice(pw, record("b")) { true }.added.single()
        fun List<DeviceEntry>.state(id: String) = single { it.id == id }.state

        refuses<KeyletException.WrongPassword> { r.removeDevice(gone, "wrong password", false) }
        assertEquals(DeviceState.ACTIVE, r.devices().state(gone))

        r.removeDevice(gone, pw, false)
        r.removeDevice(lost, pw, true)
        val after = r.devices()
        assertEquals(DeviceState.REMOVED, after.state(gone))
        assertEquals(DeviceState.LOST, after.state(lost))
        assertEquals(DeviceState.ACTIVE, after.single { it.thisDevice }.state)
        // The vault is still readable under its new key.
        r.lock()
        r.unlock(pw)
        assertEquals("s3cret", r.login(r.items().single().id).password)
    }

    /** Starts [call] while another call holds the vault, cancels it as it waits its turn, then lets it go on. */
    private suspend fun cancelWhileQueued(r: VaultRepository, call: suspend () -> Unit) = coroutineScope {
        val busy = CountDownLatch(1)
        val release = CountDownLatch(1)
        val record = record("busy")
        val first = launch(Dispatchers.IO) {
            runCatching { r.admitDevice(pw, record) { busy.countDown(); release.await(); false } }
        }
        withContext(Dispatchers.IO) { busy.await() }
        val job = launch(start = CoroutineStart.UNDISPATCHED) { call() }
        job.cancel()
        release.countDown()
        joinAll(first, job)
    }

    @Test fun cancellingTheCallerDoesNotStopAnAdmission() = runBlocking {
        val r = owner()
        val record = record("a")
        cancelWhileQueued(r) { r.admitDevice(pw, record) { true } }
        assertEquals(2, r.devices().size)
    }

    /** Runs [body] while another connection holds the vault file's write lock, so the core can't save. */
    private suspend fun whileNothingCanBeSaved(name: String, body: suspend () -> Unit) {
        val sqlite = ProcessBuilder("sqlite3", File(root, "$name/vault.keyletdb").path).redirectErrorStream(true).start()
        try {
            sqlite.outputStream.write("BEGIN IMMEDIATE;\nSELECT 'held';\n".toByteArray())
            sqlite.outputStream.flush()
            assertEquals("held", sqlite.inputStream.bufferedReader().readLine())
            body()
        } finally {
            sqlite.destroy()
            sqlite.waitFor()
        }
    }

    @Test fun aRemovalThatCouldNotBeSavedIsUndoneByALock() = runBlocking {
        val r = owner()
        val id = r.admitDevice(pw, record("a")) { true }.added.single()
        whileNothingCanBeSaved("owner") {
            refuses<KeyletException> { r.removeDevice(id, pw, true) }
            // What the screen must not take for a finished removal.
            assertEquals(DeviceState.LOST, r.devices().single { it.id == id }.state)
            r.lock()
        }
        r.unlock(pw)
        assertEquals(DeviceState.ACTIVE, r.devices().single { it.id == id }.state)
        r.removeDevice(id, pw, true)
        r.lock()
        r.unlock(pw)
        assertEquals(DeviceState.LOST, r.devices().single { it.id == id }.state)
    }

    @Test fun anAdmissionThatCouldNotBeSavedNamesTheDevice() = runBlocking {
        val r = owner()
        val before = r.devices().map { it.id }.toSet()
        val record = record("a")
        whileNothingCanBeSaved("owner") {
            val e = refuses<VaultException.DeviceMaybeAdded> { r.admitDevice(pw, record) { true } }
            assertEquals(r.devices().map { it.id }.toSet() - before, e.ids)
            assertEquals(1, e.ids.size)
        }
    }

    @Test fun cancellingTheCallerDoesNotStopARemoval() = runBlocking {
        val r = owner()
        val id = r.admitDevice(pw, record("a")) { true }.added.single()
        cancelWhileQueued(r) { r.removeDevice(id, pw, false) }
        assertEquals(DeviceState.REMOVED, r.devices().single { it.id == id }.state)
    }
}

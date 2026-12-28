package app.keylet

import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import app.keylet.data.KeystoreDeviceKeyStore
import app.keylet.data.VaultRepository
import app.keylet.pairing.PairingPhase
import app.keylet.pairing.PairingSession
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.crypto.KeyGenerator
import kotlin.concurrent.thread
import kotlinx.coroutines.runBlocking

/** A real joining device in the test process: the real core, over 127.0.0.1. */
class TestJoiner : AutoCloseable {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val root = File(context.cacheDir, "joiner-${java.util.UUID.randomUUID().toString().take(8)}")
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val repo = File(root, "vault").let { dir ->
        VaultRepository(File(dir, "vault.keyletdb"), KeystoreDeviceKeyStore(dir) { key }, { key })
    }
    private var session: PairingSession? = null
    private var done: CompletableFuture<Unit>? = null

    /** Types the six words; the pictures then show on both sides. */
    fun type(words: List<String>) {
        session = runBlocking { repo.startJoinerPairing(words.joinToString(" "), listOf("127.0.0.1")) }
    }

    val pictures: List<String> get() = session!!.state().sas
    val confirming: Boolean get() = session!!.state().phase == PairingPhase.CONFIRM

    /** "They match": waits in the background for the vault, then joins it. */
    fun accept(password: String) {
        val current = session!!
        val result = CompletableFuture<Unit>()
        done = result
        thread {
            try {
                runBlocking {
                    val got = current.takeArtifacts(90)
                    repo.join(got.welcome, got.export, password)
                    got.wipe()
                }
                current.finish()
                result.complete(Unit)
            } catch (e: Throwable) {
                result.completeExceptionally(e)
            }
        }
    }

    fun awaitJoined() { done!!.get(60, TimeUnit.SECONDS) }

    override fun close() {
        session?.close()
        runBlocking { repo.close() }
        root.deleteRecursively()
    }

    companion object {
        fun allowLocalNetwork() {
            if (Build.VERSION.SDK_INT >= 37) {
                val instrumentation = InstrumentationRegistry.getInstrumentation()
                instrumentation.uiAutomation.grantRuntimePermission(
                    instrumentation.targetContext.packageName, "android.permission.ACCESS_LOCAL_NETWORK",
                )
            }
        }
    }
}

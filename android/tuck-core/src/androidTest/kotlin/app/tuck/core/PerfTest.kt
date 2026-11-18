package app.tuck.core

import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import app.tuck.core.ffi.KdfClass
import app.tuck.core.ffi.TuckVault
import app.tuck.core.ffi.generateDeviceKeys
import app.tuck.core.ffi.newVaultId
import java.io.File
import java.util.UUID
import org.junit.Test

/** Times Argon2 (KdfClass.PHONE) on the device; read the numbers from logcat tag TuckPerf. */
class PerfTest {
    @Test
    fun argon2Timing() {
        val cache = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir
        val dir = File(cache, "tuck-perf-${UUID.randomUUID()}").also { it.mkdirs() }
        try {
            val keys = generateDeviceKeys()
            val path = File(dir, "vault").absolutePath
            val t0 = System.nanoTime()
            TuckVault.create(path, "correct horse battery staple", KdfClass.PHONE, keys, newVaultId()).use { it.lock() }
            Log.i("TuckPerf", "create ms=${(System.nanoTime() - t0) / 1_000_000}")
            TuckVault.open(path).use { vault ->
                repeat(5) {
                    val t = System.nanoTime()
                    vault.unlock("correct horse battery staple", keys)
                    Log.i("TuckPerf", "unlock#$it ms=${(System.nanoTime() - t) / 1_000_000}")
                    vault.lock()
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}

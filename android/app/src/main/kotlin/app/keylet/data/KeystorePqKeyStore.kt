package app.keylet.data

import app.keylet.core.ffi.KeyletException
import app.keylet.core.ffi.PqKeySlot
import app.keylet.core.ffi.PqKeyStore
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import javax.crypto.SecretKey

/**
 * One vault's post-quantum seeds (ADR 0004 section 2): `pq-<slot>-<vault id>.bin`, sealed by the device-key
 * Keystore key with the slot and vault id in the AAD. [vaultId] is [PENDING] while a join hasn't learnt it yet.
 * A full slot is never overwritten, and a blob that doesn't open is an error, never "empty".
 */
class KeystorePqKeyStore(
    private val directory: File,
    keyProvider: () -> SecretKey,
    private val durable: DurableFiles,
    val vaultId: String,
) : PqKeyStore {
    private val sealed = SealedBlob(keyProvider)

    init {
        require(vaultId == PENDING || VAULT_ID.matches(vaultId)) { "malformed vault id" }
    }

    fun file(slot: PqKeySlot): File = File(directory, "pq-${name(slot)}-$vaultId.bin")

    override fun isRealKeystore(): Boolean = true

    override fun load(slot: PqKeySlot): ByteArray? = ffi {
        val file = file(slot)
        if (durable.isAbsent(file)) return@ffi null
        val seed = sealed.open(file.readBytes(), aad(slot))
        if (seed.size != SEED_SIZE) {
            seed.fill(0)
            throw KeyletException.Corrupt()
        }
        seed
    }

    /** Zero-fills [secret]: the core hands over its own copy. */
    override fun store(slot: PqKeySlot, secret: ByteArray): Unit = try {
        ffi {
            if (secret.size != SEED_SIZE) throw KeyletException.InvalidInput("seed must be 32 bytes")
            val file = file(slot)
            if (!durable.isAbsent(file)) throw KeyletException.InvalidInput("key slot already holds a seed")
            durable.write(file, sealed.seal(secret, aad(slot)))
        }
    } finally {
        secret.fill(0)
    }

    private fun aad(slot: PqKeySlot) = "keylet/v1/android-pq/${name(slot)}/$vaultId".toByteArray(Charsets.UTF_8)

    /** Only a `KeyletException` may cross back into the core. */
    private fun <T> ffi(body: () -> T): T = try {
        body()
    } catch (e: KeyletException) {
        throw e
    } catch (_: GeneralSecurityException) {
        throw KeyletException.Corrupt()
    } catch (_: IOException) {
        throw KeyletException.Io("post-quantum seed file")
    } catch (_: Throwable) {
        throw KeyletException.Internal("post-quantum key store")
    }

    companion object {
        const val PENDING = "pending"
        private const val SEED_SIZE = 32
        private val VAULT_ID = Regex("[0-9a-f]{32}")

        private fun name(slot: PqKeySlot) = when (slot) {
            PqKeySlot.ML_DSA_SEED -> "mldsa"
            PqKeySlot.X_WING_SEED -> "xwing"
        }
    }
}

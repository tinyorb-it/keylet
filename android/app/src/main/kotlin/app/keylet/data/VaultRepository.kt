package app.keylet.data

import android.content.Context
import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.KdfClass
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.LoginRecord
import app.keylet.core.ffi.PasswordChangeReport
import app.keylet.core.ffi.RecoveryKitCheck
import app.keylet.core.ffi.TotpCode
import app.keylet.core.ffi.KeyletException
import app.keylet.core.ffi.KeyletVault
import app.keylet.core.ffi.checkRecoveryKit
import app.keylet.core.ffi.generateDeviceKeys
import app.keylet.core.ffi.newVaultId
import app.keylet.core.ffi.vaultExists as coreVaultExists
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Owns the vault (mirrors Apple's VaultService). Every core call can block (Argon2 takes about half a
 * second), so each runs on [io] under a mutex that serialises access, as Apple's actor does.
 */
class VaultRepository(
    private val vaultFile: File,
    private val deviceKeys: DeviceKeyStore,
    private val kdfClass: KdfClass = KdfClass.PHONE,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : VaultGateway {
    private val mutex = Mutex()
    private var vault: KeyletVault? = null

    private suspend fun <T> guarded(body: () -> T): T = withContext(io) { mutex.withLock { body() } }

    private fun needVault(): KeyletVault = vault ?: throw KeyletException.Locked()

    override suspend fun vaultExists(): Boolean = guarded { coreVaultExists(vaultFile.path) }

    /** Creates a new vault, leaves it unlocked and returns its Recovery Kit text (shown once, never stored). */
    override suspend fun create(password: String): String = guarded {
        if (coreVaultExists(vaultFile.path)) throw VaultException.AlreadyExists()
        val dir = vaultFile.parentFile ?: throw VaultException.Storage("no directory")
        if (!dir.isDirectory && !dir.mkdirs()) throw VaultException.Storage("cannot create directory")
        // Keys are stored before the vault exists, so a crash never leaves a vault whose keys were not saved.
        val id = newVaultId()
        val keys = generateDeviceKeys()
        try {
            try {
                deviceKeys.save(keys)
            } catch (e: Exception) {
                throw VaultException.Storage("device keys could not be saved")
            }
            val created = try {
                KeyletVault.create(vaultFile.path, password, kdfClass, keys, id)
            } catch (e: Throwable) {
                runCatching { deviceKeys.delete() }
                throw e
            }
            vault?.destroy()
            vault = created
            created.takeRecoveryKit() ?: throw KeyletException.Internal("missing recovery kit")
        } finally {
            keys.fill(0)
        }
    }

    private fun openVault(): KeyletVault {
        vault?.let { return it }
        if (!coreVaultExists(vaultFile.path)) throw VaultException.NoVault()
        return KeyletVault.open(vaultFile.path).also { vault = it }
    }

    /** This device's keys for [v]; if there are none, fresh ones are made and saved (the vault then opens read-only). */
    private fun keysFor(v: KeyletVault): ByteArray {
        deviceKeys.load()?.let { return it }
        // A stored blob that can't be opened (say, a transient Keystore error) is never overwritten: this
        // session gets throwaway keys, so the vault opens read-only, and the next unlock tries the blob again.
        if (deviceKeys.exists()) return generateDeviceKeys()
        val fresh = generateDeviceKeys()
        try {
            deviceKeys.save(fresh)
        } catch (e: IOException) {
            fresh.fill(0)
            throw VaultException.Storage("device keys could not be saved")
        }
        return fresh
    }

    override suspend fun unlock(password: String) = guarded {
        val v = openVault()
        val keys = keysFor(v)
        try { v.unlock(password, keys) } finally { keys.fill(0) }
    }

    override suspend fun unlockWithSecret(secret: ByteArray) = guarded {
        val v = openVault()
        val keys = keysFor(v)
        try { v.unlockWithSecret(secret, keys) } finally { keys.fill(0) }
    }

    override suspend fun unlockSecret(): ByteArray = guarded { needVault().unlockSecret() }

    override suspend fun vaultId(): String = guarded { openVault().vaultId() }

    /** Locks the vault and zeroizes its keys and decrypted items. Always safe to call. */
    override suspend fun lock() = guarded { runCatching { vault?.lock() }; Unit }

    override suspend fun canEdit(): Boolean = guarded { vault?.canEdit() ?: false }

    /** Works while locked. */
    override suspend fun hasRecovery(): Boolean = guarded {
        runCatching { openVault().hasRecovery() }.getOrDefault(false)
    }

    override suspend fun items(): List<ItemSummary> = guarded { needVault().list() }
    override suspend fun search(query: String): List<ItemSummary> = guarded { needVault().search(query) }
    override suspend fun login(id: String): LoginRecord = guarded { needVault().get(id) }
    override suspend fun matchesForHost(host: String): List<ItemSummary> = guarded { needVault().matchesForHost(host) }
    override suspend fun add(input: LoginInput): String = guarded { needVault().add(input) }
    override suspend fun update(id: String, input: LoginInput) = guarded { needVault().update(id, input) }
    override suspend fun trash(id: String) = guarded { needVault().trash(id) }
    override suspend fun restore(id: String) = guarded { needVault().restore(id) }
    override suspend fun deleteForever(id: String) = guarded { needVault().deleteForever(id) }

    override suspend fun totp(id: String, unixSecs: Long): TotpCode? =
        guarded { needVault().totp(id, maxOf(0L, unixSecs).toULong()) }

    override suspend fun changePassword(old: String, new: String): PasswordChangeReport =
        guarded { needVault().changePassword(old, new) }

    override suspend fun verifyPassword(password: String): Boolean = guarded { needVault().verifyPassword(password) }

    /** Forgot the master password: unlocks with the kit text and sets a new master password. */
    override suspend fun recover(kit: String, newPassword: String) = guarded {
        val v = openVault()
        val keys = keysFor(v)
        try { v.recover(RecoveryKitText.normalized(kit), newPassword, keys) } finally { keys.fill(0) }
    }

    override suspend fun beginRecoveryRotation(password: String?): String =
        guarded { needVault().beginRecoveryRotation(password) }

    override suspend fun commitRecoveryRotation() = guarded { needVault().commitRecoveryRotation() }

    override suspend fun cancelRecoveryRotation() = guarded { runCatching { vault?.cancelRecoveryRotation() }; Unit }

    override fun checkKit(text: String): RecoveryKitCheck = checkRecoveryKit(RecoveryKitText.normalized(text))

    /** Teardown: locks and releases the native object. */
    override suspend fun close() = guarded {
        runCatching { vault?.lock() }
        vault?.destroy()
        vault = null
    }

    companion object {
        const val VAULT_DIR = "vault"
        const val VAULT_FILE = "vault.keyletdb"  // Apple's file name

        /** `noBackupFilesDir/vault/vault.keyletdb` (ADR 0004 section 3: never backed up). */
        fun defaultVaultFile(context: Context): File = File(File(context.noBackupFilesDir, VAULT_DIR), VAULT_FILE)
    }
}

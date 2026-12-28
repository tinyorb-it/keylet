package app.keylet.data

import android.content.Context
import app.keylet.core.ffi.DeviceMetaRecord
import app.keylet.core.ffi.DeviceStatusRecord
import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.KdfClass
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.LoginRecord
import app.keylet.core.ffi.PasswordChangeReport
import app.keylet.core.ffi.PqKeySlot
import app.keylet.core.ffi.RecoveryKitCheck
import app.keylet.core.ffi.TotpCode
import app.keylet.core.ffi.KeyletException
import app.keylet.core.ffi.KeyletVault
import app.keylet.core.ffi.checkRecoveryKit
import app.keylet.core.ffi.generateDeviceKeys
import app.keylet.core.ffi.joinerRecordPq
import app.keylet.core.ffi.newVaultId
import app.keylet.core.ffi.pairStartJoinerAt
import app.keylet.core.ffi.pairStartSponsor
import app.keylet.core.ffi.vaultExists as coreVaultExists
import app.keylet.core.ffi.welcomeCheckPassword
import app.keylet.core.ffi.welcomeVaultId
import app.keylet.pairing.FfiPairingSession
import app.keylet.pairing.FfiSponsorSession
import app.keylet.pairing.PairingArtifacts
import app.keylet.pairing.PairingSession
import app.keylet.pairing.SponsorSession
import java.io.File
import java.io.IOException
import java.security.SecureRandom
import javax.crypto.SecretKey
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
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
    /** The device-key Keystore key, which also seals the post-quantum seeds. */
    private val seedKey: () -> SecretKey,
    private val kdfClass: KdfClass = KdfClass.PHONE,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val durable: DurableFiles = FileDurableFiles,
    private val deviceName: String = "Android phone",
    private val deviceModel: String = "Android",
) : VaultGateway {
    private val mutex = Mutex()
    private var vault: KeyletVault? = null
    private var pendingKeys: ByteArray? = null
    private var recovered = false
    private var cleanupOwed = false

    private val directory = vaultFile.absoluteFile.parentFile!!
    private val marker = File(directory, JOIN_MARKER)
    private val vaultFiles = listOf("", "-wal", "-shm", "-journal").map { File(vaultFile.absolutePath + it) }

    private suspend fun <T> guarded(body: () -> T): T = withContext(io) { mutex.withLock { body() } }

    private fun needVault(): KeyletVault = vault ?: throw KeyletException.Locked()

    private fun seedStore(vaultId: String) = KeystorePqKeyStore(directory, seedKey, durable, vaultId)

    /**
     * Runs before the first operation: an unfinished join (its marker) is cleaned up, and pending seeds and
     * temporary files are dropped. Throws while the clean-up can't be done, so a half-joined vault is never opened.
     */
    private fun recoverAtStart() {
        if (recovered) return
        val names = durable.list(directory) ?: throw VaultException.Storage("cannot read the vault directory")
        if (cleanupOwed || marker.name in names) cleanup()
        cleanupOwed = false
        durable.list(directory)?.filter { it.endsWith(".tmp") || (it.startsWith("pq-") && it.endsWith("-pending.bin")) }
            ?.forEach { runCatching { durable.delete(File(directory, it)) } }
        recovered = true
    }

    /**
     * Removes a vault that was never finished. The vault files go first, and the keys only once those are
     * confirmed absent; the marker goes last.
     */
    private fun cleanup() {
        try {
            var failed = false
            vaultFiles.forEach { file -> runCatching { durable.delete(file) }.onFailure { failed = true } }
            if (failed || !vaultFiles.all(durable::isAbsent)) throw VaultException.Storage("the vault could not be removed")
            deviceKeys.delete()
            deleteSeeds { true }
            durable.delete(marker)
        } catch (e: IOException) {
            throw VaultException.Storage("unfinished vault could not be removed")
        }
    }

    private fun deleteSeeds(which: (String) -> Boolean) {
        val names = durable.list(directory) ?: throw IOException("cannot read the vault directory")
        names.filter { it.startsWith("pq-") && it.endsWith(".bin") && which(it) }
            .forEach { durable.delete(File(directory, it)) }
    }

    private fun dropPending() {
        pendingKeys?.fill(0)
        pendingKeys = null
        val pending = seedStore(KeystorePqKeyStore.PENDING)
        PqKeySlot.entries.forEach { runCatching { durable.delete(pending.file(it)) } }
    }

    private fun confirmNoVault() {
        if (vault != null || coreVaultExists(vaultFile.path)) throw VaultException.AlreadyExists()
        if (!durable.isAbsent(vaultFile)) throw VaultException.Storage("cannot tell whether a vault exists")
    }

    private fun makeDirectory() {
        if (!directory.isDirectory && !directory.mkdirs()) throw VaultException.Storage("cannot create directory")
    }

    override suspend fun vaultExists(): Boolean = guarded {
        recoverAtStart()
        coreVaultExists(vaultFile.path)
    }

    /** Creates a new vault, leaves it unlocked and returns its Recovery Kit text (shown once, never stored). */
    override suspend fun create(password: String): String = guarded {
        recoverAtStart()
        confirmNoVault()
        makeDirectory()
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
                runCatching { cleanup() }  // keeps the keys if the vault files can't be confirmed gone
                throw e
            }
            vault = created
            // The vault exists now: a seed store problem must not cost the user the Recovery Kit.
            runCatching { created.setKeyStore(seedStore(id)) }
            created.takeRecoveryKit() ?: throw KeyletException.Internal("missing recovery kit")
        } finally {
            keys.fill(0)
        }
    }

    /** A new join: pending device keys (memory only) and seeds, and the public record to send. */
    internal suspend fun beginJoin(): ByteArray = guarded { beginJoinLocked() }

    private fun beginJoinLocked(): ByteArray {
        recoverAtStart()
        confirmNoVault()
        makeDirectory()
        checkKeystore()
        dropPending()
        val pending = seedStore(KeystorePqKeyStore.PENDING)
        if (!PqKeySlot.entries.all { durable.isAbsent(pending.file(it)) }) {
            throw VaultException.Storage("old pending keys could not be removed")
        }
        val keys = generateDeviceKeys()
        return try {
            joinerRecordPq(keys, kdfClass, DeviceMetaRecord(deviceName, "Android", deviceModel), pending)
                .also { pendingKeys = keys }
        } catch (e: Throwable) {
            keys.fill(0)
            dropPending()
            throw e
        }
    }

    /** A seal and open with the Keystore key, so pairing doesn't start on a phone that can't keep the keys. */
    private fun checkKeystore() {
        val probe = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val aad = "keylet/v1/android-selftest".toByteArray(Charsets.UTF_8)
        val ok = runCatching {
            val sealed = SealedBlob(seedKey)
            sealed.open(sealed.seal(probe, aad), aad).contentEquals(probe)
        }.getOrDefault(false)
        if (!ok) throw VaultException.Storage("the keystore does not work")
    }

    override suspend fun startJoinerPairing(code: String, hosts: List<String>): PairingSession {
        var session: PairingSession? = null
        try {
            guarded {
                val record = beginJoinLocked()
                try {
                    session = FfiPairingSession(pairStartJoinerAt(code, pendingKeys!!, record, "Android", hosts), io)
                } catch (e: Throwable) {
                    dropPending()
                    throw e
                }
            }
        } catch (e: CancellationException) {
            session?.close()  // nobody will get it, and it holds a port open
            throw e
        }
        return session!!
    }

    override suspend fun join(welcome: ByteArray, export: ByteArray, password: String) = withContext(io) {
        mutex.withLock { withContext(NonCancellable) { joinLocked(welcome, export, password) } }
    }

    private fun joinLocked(welcome: ByteArray, export: ByteArray, password: String) {
        recoverAtStart()
        val keys = pendingKeys ?: throw VaultException.PairingStopped()
        var joined: KeyletVault? = null
        var writing = false
        try {
            if (!welcomeCheckPassword(welcome, password)) throw KeyletException.WrongPassword()
            val id = welcomeVaultId(welcome).joinToString("") { "%02x".format(it) }
            confirmNoVault()  // nothing is written or removed unless this holds
            makeDirectory()
            writing = true
            durable.write(marker, "joining\n".toByteArray(Charsets.UTF_8))
            deviceKeys.delete()  // orphans of an earlier vault
            deleteSeeds { !it.endsWith("-${KeystorePqKeyStore.PENDING}.bin") }
            deviceKeys.save(keys)
            val store = seedStore(id)
            moveSeeds(seedStore(KeystorePqKeyStore.PENDING), store)
            joined = KeyletVault.joinWithKeyStore(vaultFile.path, welcome, password, kdfClass, keys, export, store)
            durable.delete(marker)
        } catch (e: KeyletException.WrongPassword) {
            if (!writing) throw e  // the pending keys stay for another try
            abandonJoin(joined)
            throw e
        } catch (e: Throwable) {
            if (writing) abandonJoin(joined) else dropPending()
            throw if (e is IOException) VaultException.Storage("the vault could not be saved") else e
        }
        vault = joined
        dropPending()
    }

    /** Re-seals the pending seeds under the vault id and reads them back. */
    private fun moveSeeds(from: KeystorePqKeyStore, to: KeystorePqKeyStore) {
        for (slot in PqKeySlot.entries) {
            val seed = from.load(slot) ?: throw VaultException.PairingStopped()
            var back: ByteArray? = null
            try {
                to.store(slot, seed.copyOf())
                back = to.load(slot)
                if (!seed.contentEquals(back)) throw VaultException.Storage("seed did not read back")
            } finally {
                seed.fill(0)
                back?.fill(0)
            }
        }
    }

    private fun abandonJoin(joined: KeyletVault?) {
        runCatching { joined?.lock() }
        joined?.destroy()
        // The marker may already be gone (its removal is what failed): put it back before removing anything.
        runCatching { durable.write(marker, "joining\n".toByteArray(Charsets.UTF_8)) }
        runCatching { cleanup() }.onFailure {
            cleanupOwed = true
            recovered = false
        }
        dropPending()
    }

    override suspend fun cancelJoin() = guarded { dropPending() }

    override suspend fun startSponsorPairing(): SponsorSession {
        var session: SponsorSession? = null
        try {
            guarded {
                val v = needVault()
                val keys = deviceKeys.load() ?: throw VaultException.Storage("no device keys")
                try {
                    session = FfiSponsorSession(pairStartSponsor(v, keys, "Android"), io)
                } finally {
                    keys.fill(0)
                }
            }
        } catch (e: CancellationException) {
            session?.close()  // nobody will get it, and it holds ports open
            throw e
        }
        return session!!
    }

    /** Like [guarded], but the caller being cancelled doesn't stop it: what it did must be reported. */
    private suspend fun <T> toTheEnd(body: () -> T): T = withContext(NonCancellable + io) { mutex.withLock { body() } }

    override suspend fun admitDevice(
        password: String,
        joinerRecord: ByteArray,
        mayAdmit: () -> Boolean,
    ): Admission = toTheEnd {
        val v = needVault()
        val before = deviceIds(v)
        if (!mayAdmit()) throw VaultException.PairingStopped()
        val bundle = try {
            v.sponsor(password, joinerRecord)
        } catch (e: Exception) {
            val added = runCatching { deviceIds(v) - before }.getOrNull()
            // These are refused before anything is written, unless the list shows otherwise.
            val refused = e is KeyletException.WrongPassword || e is KeyletException.TooManyAttempts ||
                e is KeyletException.ReadOnly || e is KeyletException.Locked
            if (refused && added.isNullOrEmpty()) throw e
            throw VaultException.DeviceMaybeAdded(added.orEmpty())
        }
        val artifacts = PairingArtifacts(bundle.welcome, bundle.export)
        val added = try {
            deviceIds(v) - before
        } catch (e: Exception) {
            artifacts.wipe()
            throw VaultException.DeviceMaybeAdded(emptySet())
        }
        if (added.isEmpty()) {  // it couldn't be marked as unfinished, so nothing is sent
            artifacts.wipe()
            throw VaultException.DeviceMaybeAdded(emptySet())
        }
        Admission(added, artifacts)
    }

    private fun deviceIds(v: KeyletVault): Set<String> =
        (v.devices().map { it.id } + v.chainDevices().map { it.id }).mapTo(HashSet()) { it.toHexString() }

    override suspend fun devices(): List<DeviceEntry> = guarded {
        val v = needVault()
        val old = v.devices()
        val chain = v.chainDevices()  // empty until the vault is upgraded
        if (chain.isEmpty()) {
            old.map { deviceEntry(it.id, it.meta, it.thisDevice, it.status) }
        } else {
            val names = old.associate { it.id.toHexString() to it.meta }
            chain.map { deviceEntry(it.id, it.meta ?: names[it.id.toHexString()], it.thisDevice, it.status) }
        }
    }

    private fun deviceEntry(id: ByteArray, meta: DeviceMetaRecord?, thisDevice: Boolean, status: DeviceStatusRecord) =
        DeviceEntry(
            id.toHexString(), meta?.name, meta?.platform, meta?.model, thisDevice,
            when (status) {
                DeviceStatusRecord.ACTIVE -> DeviceState.ACTIVE
                DeviceStatusRecord.REMOVED -> DeviceState.REMOVED
                DeviceStatusRecord.LOST -> DeviceState.LOST
            },
        )

    override suspend fun removeDevice(id: String, password: String, lost: Boolean) =
        toTheEnd { needVault().removeDevice(password, id.hexToByteArray(), lost) }

    private fun openVault(): KeyletVault {
        recoverAtStart()
        vault?.let { return it }
        if (!coreVaultExists(vaultFile.path)) throw VaultException.NoVault()
        val opened = KeyletVault.open(vaultFile.path)
        try {
            opened.setKeyStore(seedStore(opened.vaultId()))
        } catch (e: Throwable) {
            opened.destroy()
            throw e
        }
        return opened.also { vault = it }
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
    override suspend fun deleteForever(id: String, password: String) =
        guarded { needVault().deleteForever(id, password) }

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
        dropPending()
    }

    companion object {
        const val VAULT_DIR = "vault"
        const val JOIN_MARKER = "joining"
        const val VAULT_FILE = "vault.keyletdb"  // Apple's file name

        /** `noBackupFilesDir/vault/vault.keyletdb` (ADR 0004 section 3: never backed up). */
        fun defaultVaultFile(context: Context): File = File(File(context.noBackupFilesDir, VAULT_DIR), VAULT_FILE)
    }
}

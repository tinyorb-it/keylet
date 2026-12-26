package app.keylet

import app.keylet.core.ffi.ItemKind
import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.LoginRecord
import app.keylet.core.ffi.PasswordChangeReport
import app.keylet.core.ffi.RecoveryKitCheck
import app.keylet.core.ffi.TotpCode
import app.keylet.core.ffi.KeyletException
import app.keylet.data.VaultException
import app.keylet.data.VaultGateway
import app.keylet.pairing.PairingArtifacts
import app.keylet.pairing.PairingPhase
import app.keylet.pairing.PairingSession
import app.keylet.pairing.PairingState
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** A pairing the test drives: set [current], complete [artifacts]. */
class FakePairingSession : PairingSession {
    var current = PairingState(PairingPhase.WAITING)
    val artifacts = CompletableDeferred<PairingArtifacts>()
    var cancelCalls = 0
    var finishCalls = 0
    var closeCalls = 0
    override fun state() = current
    override suspend fun takeArtifacts(waitSeconds: Int) = artifacts.await()
    override fun finish() { finishCalls++; current = current.copy(phase = PairingPhase.DONE) }
    override fun cancel() {
        cancelCalls++
        current = PairingState(PairingPhase.FAILED, error = "Pairing was cancelled.")
        artifacts.completeExceptionally(KeyletException.InvalidInput("Pairing was cancelled."))
    }
    override fun close() { closeCalls++; cancel() }
}

/** In-memory vault for model tests; no native library. */
class FakeVault(var exists: Boolean = true, val password: String = "pw") : VaultGateway {
    var unlocked = false
    var unlockAttempts = 0
    var throttleMs: Long? = null
    var secretOk = true
    var luk = byteArrayOf(1, 2, 3)
    var lastSecret: ByteArray? = null
    var lastSecretCopy: ByteArray? = null
    var secretError: Exception? = null
    var lockCalls = 0
    var editable = true
    val items = mutableListOf<ItemSummary>()
    val logins = mutableMapOf<String, LoginRecord>()

    var pairing = FakePairingSession()
    var pairingError: Exception? = null
    var pairingCode: String? = null
    var pairingHosts: List<String>? = null
    var joinPending = false
    var joinError: Exception? = null
    /** When set, [startJoinerPairing] waits on it. */
    var startGate: CompletableDeferred<Unit>? = null
    var existsError: Exception? = null
    /** When set, [join] waits on it, as if the vault were being written. */
    var joinGate: CompletableDeferred<Unit>? = null
    var joinCalls = 0
    var cancelJoinCalls = 0
    /** When set, the calls that check the master password wait on it. */
    var passwordGate: CompletableDeferred<Unit>? = null

    override suspend fun startJoinerPairing(code: String, hosts: List<String>): PairingSession {
        pairingCode = code; pairingHosts = hosts
        pairingError?.let { throw it }
        startGate?.await()
        if (exists) throw VaultException.AlreadyExists()
        joinPending = true
        return pairing
    }
    override suspend fun join(welcome: ByteArray, export: ByteArray, password: String) {
        joinCalls++
        if (!joinPending) throw VaultException.PairingStopped()
        if (password != this.password) throw KeyletException.WrongPassword()
        withContext(NonCancellable) { joinGate?.await() }
        joinPending = false
        joinError?.let { throw it }
        exists = true; unlocked = true
    }
    override suspend fun cancelJoin() { cancelJoinCalls++; joinPending = false }

    fun summary(id: String, title: String, fav: Boolean = false, trashed: Boolean = false, kind: ItemKind = ItemKind.LOGIN) =
        ItemSummary(id, kind, title, "u", "u", null, false, fav, 1, trashed, emptyList())

    override suspend fun vaultExists(): Boolean { existsError?.let { throw it }; return exists }
    override suspend fun create(password: String): String { existsError?.let { throw it }; exists = true; unlocked = true; return "KIT" }
    override suspend fun unlock(password: String) {
        unlockAttempts++
        throttleMs?.let { throw KeyletException.TooManyAttempts(it.toULong()) }
        if (password != this.password) throw KeyletException.WrongPassword()
        unlocked = true
    }
    override suspend fun unlockWithSecret(secret: ByteArray) {
        lastSecret = secret; lastSecretCopy = secret.copyOf()
        secretError?.let { throw it }
        if (!secretOk) throw KeyletException.WrongPassword()
        unlocked = true
    }
    override suspend fun unlockSecret() = luk.copyOf()
    override suspend fun vaultId() = "0123456789abcdef0123456789abcdef"
    override suspend fun lock() { lockCalls++; unlocked = false }
    override suspend fun canEdit() = editable
    override suspend fun hasRecovery() = true
    override suspend fun items() = items.toList()
    override suspend fun search(query: String) = items.filter { it.title.contains(query, true) }
    override suspend fun matchesForHost(host: String) = items.filter { it.primaryHost == host }
    override suspend fun login(id: String) = logins[id] ?: throw KeyletException.NotFound()
    override suspend fun add(input: LoginInput): String {
        val id = "id${items.size + 1}"
        items.add(summary(id, input.title, input.favorite))
        logins[id] = LoginRecord(id, input.title, input.username, input.password, input.urls, input.notes, input.totp, input.favorite, 1, 1, null)
        return id
    }
    override suspend fun update(id: String, input: LoginInput) { if (!editable) throw KeyletException.ReadOnly() }
    override suspend fun trash(id: String) {
        val i = items.indexOfFirst { it.id == id }
        items[i] = items[i].copy(trashed = true)
    }
    override suspend fun restore(id: String) {
        val i = items.indexOfFirst { it.id == id }
        items[i] = items[i].copy(trashed = false)
    }
    var deleteCalls = 0
    override suspend fun deleteForever(id: String, password: String) {
        deleteCalls++
        passwordGate?.await()
        throttleMs?.let { throw KeyletException.TooManyAttempts(it.toULong()) }
        if (password != this.password) throw KeyletException.WrongPassword()
        items.removeAll { it.id == id }
    }
    override suspend fun totp(id: String, unixSecs: Long): TotpCode? = TotpCode("123456", 30u, 30u)
    override suspend fun changePassword(old: String, new: String): PasswordChangeReport {
        passwordGate?.await()
        if (old != password) throw KeyletException.WrongPassword()
        return PasswordChangeReport(0u, 0u, false)
    }
    override suspend fun verifyPassword(password: String): Boolean {
        passwordGate?.await()
        return password == this.password
    }
    override suspend fun recover(kit: String, newPassword: String) {
        if (kit != "GOODKIT") throw KeyletException.WrongRecoveryKey()
        unlocked = true
    }
    override suspend fun beginRecoveryRotation(password: String?) = "NEWKIT"
    override suspend fun commitRecoveryRotation() {}
    override suspend fun cancelRecoveryRotation() {}
    override fun checkKit(text: String) = RecoveryKitCheck.Incomplete
    override suspend fun close() {}
}

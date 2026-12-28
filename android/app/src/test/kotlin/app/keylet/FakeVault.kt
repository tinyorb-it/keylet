package app.keylet

import app.keylet.core.ffi.ItemKind
import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.LoginRecord
import app.keylet.core.ffi.PasswordChangeReport
import app.keylet.core.ffi.RecoveryKitCheck
import app.keylet.core.ffi.TotpCode
import app.keylet.core.ffi.KeyletException
import app.keylet.data.Admission
import app.keylet.data.DeviceEntry
import app.keylet.data.DeviceState
import app.keylet.data.VaultException
import app.keylet.data.VaultGateway
import app.keylet.pairing.PairingArtifacts
import app.keylet.pairing.PairingPhase
import app.keylet.pairing.PairingSession
import app.keylet.pairing.PairingState
import app.keylet.pairing.SponsorSession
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

/** A sponsor pairing the test drives. */
class FakeSponsorSession(private val events: MutableList<String> = mutableListOf()) : SponsorSession {
    var current = PairingState(PairingPhase.WAITING)
    var words: String? = "one two three four five six"
    var qrText: String? = "KEYLET1:first"
    var record: ByteArray? = byteArrayOf(4, 4, 4)
    var deliverError: Exception? = null
    /** When set, [deliver] waits on it; [cancel] fails it. */
    var deliverGate: CompletableDeferred<Unit>? = null
    /** Whether a delivery that returns leaves the session DONE. */
    var deliverSetsDone = true
    var cancelCalls = 0
    var closeCalls = 0
    var deliverCalls = 0
    /** What [deliver] was given, as it was at that moment. */
    var delivered: Pair<List<Byte>, List<Byte>>? = null

    override fun state() = current
    override fun code() = words
    override fun qr() = qrText
    override fun joinerRecord() = record
    override suspend fun deliver(artifacts: PairingArtifacts) {
        deliverCalls++
        delivered = artifacts.welcome.toList() to artifacts.export.toList()
        deliverGate?.await()
        deliverError?.let { throw it }
        if (deliverSetsDone) current = current.copy(phase = PairingPhase.DONE)
    }
    override fun cancel() {
        cancelCalls++
        events += "sessionCancel"
        current = PairingState(PairingPhase.FAILED, error = "Pairing was cancelled.")
        deliverGate?.completeExceptionally(KeyletException.InvalidInput("Pairing was cancelled."))
    }
    override fun close() { closeCalls++ }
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

    /** Calls that matter for ordering, oldest first. */
    val events = mutableListOf<String>()

    var sponsorSession = FakeSponsorSession(events)
    /** Thrown by [startSponsorPairing], one per call, before it succeeds. */
    val sponsorStartErrors = ArrayDeque<Exception>()
    var sponsorStartCalls = 0
    /** When set, [startSponsorPairing] waits on it. */
    var sponsorStartGate: CompletableDeferred<Unit>? = null

    var admitCalls = 0
    var saveCalls = 0
    var admitRecord: ByteArray? = null
    /** Waited on before mayAdmit is asked. */
    var admitGate: CompletableDeferred<Unit>? = null
    /** Waited on after mayAdmit, while the password is checked. */
    var admitCheckGate: CompletableDeferred<Unit>? = null
    /** Waited on after the device was saved. */
    var admitSavedGate: CompletableDeferred<Unit>? = null
    /** Thrown after mayAdmit, instead of saving. */
    var admitError: Exception? = null
    var admittedIds = setOf("new-device")
    var artifacts = PairingArtifacts(byteArrayOf(5, 6, 7), byteArrayOf(8, 9))

    val deviceList = mutableListOf(device("this-device", thisDevice = true))
    var devicesError: Exception? = null
    var devicesGate: CompletableDeferred<Unit>? = null
    var removeCalls = 0
    var removeGate: CompletableDeferred<Unit>? = null
    var removeError: Exception? = null
    /** With [removeError]: the device leaves the list before the error, as when the key renewal fails. */
    var removedBeforeError = false
    var removedLost: Boolean? = null

    fun device(id: String, thisDevice: Boolean = false, state: DeviceState = DeviceState.ACTIVE) =
        DeviceEntry(id, id, "Android", "Phone", thisDevice, state)

    override suspend fun startSponsorPairing(): SponsorSession {
        sponsorStartCalls++
        sponsorStartGate?.await()
        sponsorStartErrors.removeFirstOrNull()?.let { throw it }
        return sponsorSession
    }

    override suspend fun admitDevice(password: String, joinerRecord: ByteArray, mayAdmit: () -> Boolean): Admission =
        withContext(NonCancellable) {
            admitCalls++
            admitRecord = joinerRecord
            admitGate?.await()
            if (!mayAdmit()) throw VaultException.PairingStopped()
            admitCheckGate?.await()
            throttleMs?.let { throw KeyletException.TooManyAttempts(it.toULong()) }
            if (password != this@FakeVault.password) throw KeyletException.WrongPassword()
            admitError?.let { throw it }
            saveCalls++
            admittedIds.forEach { deviceList += device(it) }
            admitSavedGate?.await()
            Admission(admittedIds, artifacts)
        }

    override suspend fun devices(): List<DeviceEntry> {
        devicesGate?.await()
        devicesError?.let { throw it }
        return deviceList.toList()
    }

    override suspend fun removeDevice(id: String, password: String, lost: Boolean) = withContext(NonCancellable) {
        removeCalls++
        removedLost = lost
        removeGate?.await()
        throttleMs?.let { throw KeyletException.TooManyAttempts(it.toULong()) }
        if (password != this@FakeVault.password) throw KeyletException.WrongPassword()
        val mark = {
            val i = deviceList.indexOfFirst { it.id == id }
            deviceList[i] = deviceList[i].copy(state = if (lost) DeviceState.LOST else DeviceState.REMOVED)
        }
        removeError?.let { if (removedBeforeError) mark(); throw it }
        mark()
    }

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
    override suspend fun lock() { lockCalls++; events += "vaultLock"; unlocked = false }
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

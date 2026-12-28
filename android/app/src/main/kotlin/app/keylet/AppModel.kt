package app.keylet

import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.LoginRecord
import app.keylet.core.ffi.PasswordChangeReport
import app.keylet.core.ffi.TotpCode
import app.keylet.core.ffi.KeyletException
import app.keylet.data.DeviceEntry
import app.keylet.data.DeviceState
import app.keylet.data.KeyletSettings
import app.keylet.data.VaultException
import app.keylet.data.VaultGateway
import app.keylet.data.VaultMessages
import app.keylet.pairing.JoinModel
import app.keylet.pairing.JoinNetwork
import app.keylet.pairing.PairingAdvert
import app.keylet.pairing.PasswordGate
import app.keylet.pairing.SponsorModel
import app.keylet.platform.SecretClipboard
import app.keylet.policy.ItemOrder
import app.keylet.policy.RecentAuth
import app.keylet.policy.UnlockBackoff
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * UI state on top of the vault: phase, item list, copy, back-off and recent authentication (port of Apple's
 * AppModel state machine). Holds no passwords. Anything decrypted is cleared on [lock]. Call from the main thread.
 */
class AppModel(
    private val vault: VaultGateway,
    val settings: KeyletSettings,
    private val clipboard: SecretClipboard,
    private val backoff: UnlockBackoff,
    private val scope: CoroutineScope,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val monotonicMs: () -> Long,
    joinNetwork: JoinNetwork = JoinNetwork.None,
    advert: PairingAdvert = PairingAdvert.None,
) {
    sealed interface Phase {
        data object Loading : Phase
        data object NoVault : Phase

        /** The vault exists and is open; the Recovery Kit is shown once. */
        class Onboarding(val kit: String) : Phase {
            override fun toString() = "Onboarding(kit=<redacted>)"
        }

        data object Locked : Phase
        data object Unlocked : Phase
    }

    enum class SecretUnlock { Ok, Stale, Failed }

    /** [Unfinished]: the device left the list, but saving that or renewing the vault key failed. */
    enum class Removal { Removed, Unfinished, Failed }

    private val _phase = MutableStateFlow<Phase>(Phase.Loading)
    val phase: StateFlow<Phase> = _phase.asStateFlow()

    private val _items = MutableStateFlow<List<ItemSummary>>(emptyList())
    /** Live items in display order (favourites first). Cleared on lock. */
    val items: StateFlow<List<ItemSummary>> = _items.asStateFlow()

    private val _trashed = MutableStateFlow<List<ItemSummary>>(emptyList())
    val trashedItems: StateFlow<List<ItemSummary>> = _trashed.asStateFlow()

    private val _isWorking = MutableStateFlow(false)
    val isWorking: StateFlow<Boolean> = _isWorking.asStateFlow()

    private val _errorMessage = MutableStateFlow<String?>(null)
    val errorMessage: StateFlow<String?> = _errorMessage.asStateFlow()

    private val _lockedOutUntil = MutableStateFlow<Long?>(backoff.lockedUntilMs)
    /** Epoch milliseconds until which unlock attempts are refused, or null. */
    val lockedOutUntil: StateFlow<Long?> = _lockedOutUntil.asStateFlow()

    private val _lastCopy = MutableStateFlow<CopyEvent?>(null)
    val lastCopy: StateFlow<CopyEvent?> = _lastCopy.asStateFlow()

    private val _canEdit = MutableStateFlow(true)
    /** False when this device's keys are missing or don't match, so the vault is read-only. */
    val canEdit: StateFlow<Boolean> = _canEdit.asStateFlow()

    private val _hasRecovery = MutableStateFlow(true)
    /** Assumed true until checked so no warning flashes. */
    val hasRecovery: StateFlow<Boolean> = _hasRecovery.asStateFlow()

    private val _syncStatus = MutableStateFlow<SyncStatus>(SyncStatus.Off)
    val syncStatus: StateFlow<SyncStatus> = _syncStatus.asStateFlow()

    private val _sessionId = MutableStateFlow(0L)
    /** Changes on every lock so views can drop state derived from decrypted data. */
    val sessionId: StateFlow<Long> = _sessionId.asStateFlow()

    val syncServer: StateFlow<String?> get() = settings.syncServerFlow

    private val _setupError = MutableStateFlow<String?>(null)
    /** Set when an unfinished setup couldn't be removed at start; creating and joining fail until it can be. */
    val setupError: StateFlow<String?> = _setupError.asStateFlow()

    private val join = JoinModel(scope, vault, joinNetwork, monotonicMs, ::joined)
    /** Joining another device's vault; only while there is no vault. */
    val joinModel: JoinModel? get() = if (_phase.value == Phase.NoVault) join else null

    private val _devices = MutableStateFlow<List<DeviceEntry>>(emptyList())
    /** The vault's devices, removed ones included. Cleared on lock. */
    val devices: StateFlow<List<DeviceEntry>> = _devices.asStateFlow()

    private val sponsor = SponsorModel(scope, vault, advert, monotonicMs, object : PasswordGate {
        override fun remainingLockoutMs() = this@AppModel.remainingLockoutMs()
        override fun right() = recordRightPassword()
        override fun refused(e: Exception) = noteRefusal(e)
        override fun devicesChanged() { scope.launch { refreshDevices() } }
    })
    /** Adding a device to this vault; only while it is open. */
    val sponsorModel: SponsorModel? get() = if (_phase.value == Phase.Unlocked) sponsor else null
    /** Devices that were added but never confirmed to have joined. */
    val unfinishedDevices: StateFlow<Set<String>> get() = sponsor.unfinished

    private val _unfinishedRemovals = MutableStateFlow<Set<String>>(emptySet())
    /** Devices whose removal broke off, until one succeeds. Kept through a lock: nothing may be said while locked. */
    val unfinishedRemovals: StateFlow<Set<String>> = _unfinishedRemovals.asStateFlow()

    private val recentAuth = RecentAuth(monotonicMs)
    private var lastActivityMs = monotonicMs()
    private var started = false
    private var sessionHeld = false
    private var pendingLock: Job? = null
    private var copyCounter = 0L

    /** How many copies this session made; durable, unlike the 1.6 s [lastCopy] flash (tests read it). */
    val copyCount: Long get() = copyCounter

    // region Lifecycle

    /** Works out whether there is a vault. Safe to call more than once. */
    suspend fun start() {
        if (started) return
        started = true
        _phase.value = try {
            if (vault.vaultExists()) Phase.Locked else Phase.NoVault
        } catch (e: VaultException.Storage) {
            _setupError.value = UNFINISHED_SETUP_MESSAGE
            Phase.NoVault
        }
    }

    fun clearError() { _errorMessage.value = null }

    /** Creates the vault and shows the Recovery Kit once ([Phase.Onboarding]). Call [completeOnboarding] after. */
    suspend fun createVault(password: String): Boolean {
        if (_phase.value != Phase.NoVault || _isWorking.value) return false
        _isWorking.value = true
        _errorMessage.value = null
        try {
            val kit = vault.create(password)
            _setupError.value = null
            settings.lastPasswordUnlockAtMs = nowMs()
            sessionHeld = true
            _hasRecovery.value = true
            recentAuth.start()
            _phase.value = Phase.Onboarding(kit)
            return true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            _errorMessage.value = VaultMessages.forError(e)
            return false
        } finally {
            _isWorking.value = false
        }
    }

    /** Leaves the setup screen for the unlocked app (after the kit step). */
    suspend fun completeOnboarding() = completeHeldSession()

    /**
     * Forgot the master password: sets a new one from the Recovery Kit. The app stays on the locked screen so it can
     * offer a new kit; call [completeRecovery] afterwards. Returns true on success.
     */
    suspend fun recover(kit: String, newPassword: String): Boolean {
        if (_phase.value != Phase.Locked || _isWorking.value) return false
        _isWorking.value = true
        _errorMessage.value = null
        try {
            pendingLock?.join()
            vault.recover(kit, newPassword)
            settings.lastPasswordUnlockAtMs = nowMs()
            backoff.recordSuccess()
            _lockedOutUntil.value = null
            sessionHeld = true
            recentAuth.start()
            return true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            _errorMessage.value = VaultMessages.forError(e)
            return false
        } finally {
            _isWorking.value = false
        }
    }

    suspend fun completeRecovery() = completeHeldSession()

    private suspend fun completeHeldSession() {
        if (!sessionHeld) return
        sessionHeld = false
        enterUnlocked()
    }

    /** A join wrote the vault and left it open. */
    private suspend fun joined(mustLock: () -> Boolean) {
        settings.lastPasswordUnlockAtMs = nowMs()
        backoff.recordSuccess()
        _lockedOutUntil.value = null
        _setupError.value = null
        recentAuth.start()
        enterUnlocked(mustLock)
    }

    private suspend fun enterUnlocked(mustLock: () -> Boolean = { false }) {
        val session = _sessionId.value
        val editable = vault.canEdit()
        // A lock that arrived meanwhile wins.
        if (mustLock() || _sessionId.value != session) {
            sessionHeld = true
            lock()
            return
        }
        _canEdit.value = editable
        _phase.value = Phase.Unlocked
        lastActivityMs = monotonicMs()
        // Flipping the phase removes the screen whose scope launched us (Unlock, Recovery), which cancels this
        // coroutine; the first load must still finish or the vault opens showing "no logins".
        withContext(NonCancellable) {
            refreshRecovery()
            refresh()
        }
    }

    // endregion

    // region Unlock and back-off

    suspend fun unlock(password: String) {
        if (_phase.value != Phase.Locked || _isWorking.value || remainingLockoutMs() > 0) return
        _isWorking.value = true
        _errorMessage.value = null
        try {
            pendingLock?.join()
            vault.unlock(password)
            settings.lastPasswordUnlockAtMs = nowMs()
            backoff.recordSuccess()
            _lockedOutUntil.value = null
            recentAuth.start()
            enterUnlocked()
        } catch (e: CancellationException) {
            throw e
        } catch (e: KeyletException.WrongPassword) {
            recordWrongPassword()
            val base = VaultMessages.WRONG_PASSWORD
            _errorMessage.value = if (syncServer.value == null) base else "$base $SYNCED_UNLOCK_HINT"
        } catch (e: Exception) {
            if (!noteThrottle(e)) _errorMessage.value = VaultMessages.forError(e)
        } finally {
            _isWorking.value = false
        }
    }

    /**
     * Unlocks with the biometric-protected secret (ADR 0004 section 1). The array is zero-filled before returning.
     * Does not start the recent-authentication window and does not touch the password back-off. [SecretUnlock.Stale]
     * means the secret no longer matches (the caller falls back to the password once).
     */
    suspend fun unlockWithSecret(secret: ByteArray): SecretUnlock {
        try {
            if (_phase.value != Phase.Locked || _isWorking.value) return SecretUnlock.Failed
            _isWorking.value = true
            _errorMessage.value = null
            try {
                pendingLock?.join()
                vault.unlockWithSecret(secret)
                enterUnlocked()
                return SecretUnlock.Ok
            } catch (e: CancellationException) {
                throw e
            } catch (e: KeyletException.WrongPassword) {
                return SecretUnlock.Stale
            } catch (e: KeyletException.PasswordRequired) {
                return SecretUnlock.Stale
            } catch (e: Exception) {
                _errorMessage.value = VaultMessages.forError(e)
                return SecretUnlock.Failed
            } finally {
                _isWorking.value = false
            }
        } finally {
            secret.fill(0)
        }
    }

    /** Called after Change Password succeeds on this device; the biometric controller drops its stale wrap. */
    var onPasswordChanged: (() -> Unit)? = null

    /** The vault id for the biometric blob's AAD, or null if the vault can't be opened. */
    suspend fun vaultId(): String? = try {
        vault.vaultId()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        null
    }

    /** The unlocked vault's secret for wrapping with the biometric key; the caller zero-fills it. */
    suspend fun unlockSecret(): ByteArray? {
        if (_phase.value != Phase.Unlocked) return null
        return try {
            vault.unlockSecret()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handle(e)
            null
        }
    }

    /** Milliseconds left before another unlock attempt is allowed. */
    fun remainingLockoutMs(): Long = backoff.remaining(nowMs())

    private fun recordWrongPassword() {
        backoff.recordFailure(nowMs())
        _lockedOutUntil.value = backoff.lockedUntilMs
    }

    /** The core's own password throttle: feeds the back-off so the countdown shows. Returns true if handled. */
    private fun noteThrottle(e: Throwable): Boolean {
        if (e !is KeyletException.TooManyAttempts) return false
        recordThrottle(e)
        _errorMessage.value = VaultMessages.forError(e)
        return true
    }

    private fun recordThrottle(e: KeyletException.TooManyAttempts) {
        backoff.recordThrottle(e.retryAfterMs.toLong(), nowMs())
        _lockedOutUntil.value = backoff.lockedUntilMs
    }

    private fun recordRightPassword() {
        backoff.recordSuccess()
        _lockedOutUntil.value = null
    }

    /** What a refused password or write means for the whole app, without an error text: the vault may be locked by now. */
    private fun noteRefusal(e: Exception) {
        when (e) {
            is KeyletException.WrongPassword -> recordWrongPassword()
            is KeyletException.TooManyAttempts -> recordThrottle(e)
            is KeyletException.ReadOnly -> if (_phase.value == Phase.Unlocked) _canEdit.value = false
            is KeyletException.Locked -> if (_phase.value == Phase.Unlocked) lock()
            else -> {}
        }
    }

    // endregion

    // region Recent authentication and sensitive actions

    fun isRecentlyAuthenticated(): Boolean = recentAuth.isActive

    /** Not if the vault was locked while the password was being checked. */
    private fun startRecentAuth(session: Long) {
        if (_sessionId.value == session) recentAuth.start()
    }

    /** Checks the master password for a sensitive action; same message and back-off as unlock. */
    suspend fun verifyPassword(password: String): Boolean {
        if (_isWorking.value) return false
        _errorMessage.value = null
        if (remainingLockoutMs() > 0) return false
        _isWorking.value = true
        try {
            val session = _sessionId.value
            if (vault.verifyPassword(password)) {
                backoff.recordSuccess()
                _lockedOutUntil.value = null
                startRecentAuth(session)
                return true
            }
            recordWrongPassword()
            _errorMessage.value = VaultMessages.WRONG_PASSWORD
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handle(e)
        } finally {
            _isWorking.value = false
        }
        return false
    }

    /** Changes the master password; a wrong old one uses the same message and back-off as unlock. */
    suspend fun changePassword(old: String, new: String): PasswordChangeReport? {
        if (_isWorking.value) return null
        _errorMessage.value = null
        if (remainingLockoutMs() > 0) return null
        _isWorking.value = true
        try {
            val session = _sessionId.value
            val report = vault.changePassword(old, new)
            settings.lastPasswordUnlockAtMs = nowMs()
            backoff.recordSuccess()
            _lockedOutUntil.value = null
            startRecentAuth(session)
            onPasswordChanged?.invoke()
            return report
        } catch (e: CancellationException) {
            throw e
        } catch (e: KeyletException.WrongPassword) {
            recordWrongPassword()
            _errorMessage.value = VaultMessages.WRONG_PASSWORD
        } catch (e: Exception) {
            handle(e)
        } finally {
            _isWorking.value = false
        }
        return null
    }

    /** Starts a new Recovery Kit and returns its text, for view state only. [password] is null only right after a recovery. */
    suspend fun beginRecoveryRotation(password: String?): String? {
        _errorMessage.value = null
        pendingLock?.join()
        return try {
            vault.beginRecoveryRotation(password)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handle(e)
            null
        }
    }

    /** Makes the pending kit the real one; the old kit stops working. Returns false on failure. */
    suspend fun commitRecoveryRotation(): Boolean {
        _errorMessage.value = null
        pendingLock?.join()
        return try {
            vault.commitRecoveryRotation()
            _hasRecovery.value = true
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handle(e)
            false
        }
    }

    /** Drops a pending kit so the current one keeps working. */
    suspend fun cancelRecoveryRotation() = vault.cancelRecoveryRotation()

    suspend fun refreshRecovery() { _hasRecovery.value = vault.hasRecovery() }

    // endregion

    // region Lock and activity

    /** Locks the vault and drops every decrypted value this model holds. Clipboard clearing is not touched. */
    fun lock() {
        join.interrupt()
        sponsor.interrupt()  // before the vault's own lock, which waits for a device that is being added
        _devices.value = emptyList()
        _items.value = emptyList()
        _trashed.value = emptyList()
        _lastCopy.value = null
        _errorMessage.value = null
        recentAuth.clear()
        _sessionId.value += 1
        _canEdit.value = true
        val p = _phase.value
        if (p is Phase.Unlocked || p is Phase.Onboarding || sessionHeld) _phase.value = Phase.Locked
        sessionHeld = false
        pendingLock = scope.launch { vault.lock() }
    }

    /** The whole app left the screen (ON_STOP), whatever the auto-lock setting: no pairing stays open behind it. */
    fun onBackground() {
        join.interrupt()
        sponsor.interrupt()
    }

    /** Call on user interaction; resets the idle timer. */
    fun noteActivity() { lastActivityMs = monotonicMs() }

    /**
     * Locks if idle for longer than the setting. Returns true if it locked. A code waiting for the new device counts
     * as activity, for at most [SponsorModel.LIMIT_MS].
     */
    fun lockIfIdle(): Boolean {
        if (_phase.value != Phase.Unlocked) return false
        val active = maxOf(lastActivityMs, sponsor.lastWaitingMs)
        if (monotonicMs() - active < settings.autoLockMinutes * 60_000L) return false
        lock()
        return true
    }

    // endregion

    // region Items

    suspend fun refresh() {
        if (_phase.value != Phase.Unlocked) return
        try {
            val all = vault.items()
            _items.value = ItemOrder.display(all.filter { !it.trashed })
            _trashed.value = all.filter { it.trashed }.sortedByDescending { it.modifiedMs }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handle(e)
        }
    }

    suspend fun search(query: String): List<ItemSummary> {
        val trimmed = query.trim(' ', '\t')
        if (_phase.value != Phase.Unlocked || trimmed.isEmpty()) return emptyList()
        return try {
            vault.search(trimmed).filter { !it.trashed }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handle(e)
            emptyList()
        }
    }

    /** Autofill candidates for [host] (a prefilter; see CredentialMatcher). Empty unless unlocked. */
    suspend fun matchesForHost(host: String): List<ItemSummary> {
        if (_phase.value != Phase.Unlocked) return emptyList()
        return try {
            vault.matchesForHost(host).filter { !it.trashed }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handle(e)
            emptyList()
        }
    }

    suspend fun login(id: String): LoginRecord? = try {
        vault.login(id)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        handle(e)
        null
    }

    suspend fun totp(id: String): TotpCode? = try {
        vault.totp(id, nowMs() / 1000)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        null
    }

    /** Adds ([id] null) or updates a login. Returns the id on success. */
    suspend fun save(input: LoginInput, id: String?): String? = try {
        val saved = if (id != null) { vault.update(id, input); id } else vault.add(input)
        refresh()
        saved
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        handle(e)
        null
    }

    suspend fun trash(id: String) = mutate { vault.trash(id) }
    suspend fun restore(id: String) = mutate { vault.restore(id) }

    /** Permanently deletes an item; needs the master password, with the same message and back-off as unlock. */
    suspend fun deleteForever(id: String, password: String): Boolean {
        if (_isWorking.value || password.isEmpty()) return false
        _errorMessage.value = null
        if (remainingLockoutMs() > 0) return false
        _isWorking.value = true
        try {
            val session = _sessionId.value
            vault.deleteForever(id, password)
            backoff.recordSuccess()
            _lockedOutUntil.value = null
            startRecentAuth(session)
            refresh()
            return true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handle(e)
        } finally {
            _isWorking.value = false
        }
        return false
    }

    private suspend fun mutate(body: suspend () -> Unit) {
        try {
            body()
            refresh()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handle(e)
        }
    }

    // endregion

    // region Devices

    suspend fun refreshDevices() { readDevices() }

    /** False if the list couldn't be read, or belongs to a session that is over. */
    private suspend fun readDevices(): Boolean {
        if (_phase.value != Phase.Unlocked) return false
        val session = _sessionId.value
        try {
            val all = vault.devices()
            if (session != _sessionId.value) return false
            _devices.value = all
            return true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (session == _sessionId.value) handle(e)
            return false
        }
    }

    /**
     * Removes a device; needs the master password, with the same message and back-off as unlock. Finishes and is
     * reported even if the screen goes away or the vault locks meanwhile.
     */
    suspend fun removeDevice(id: String, password: String, lost: Boolean): Removal =
        scope.async { remove(id, password, lost) }.await()

    private suspend fun remove(id: String, password: String, lost: Boolean): Removal {
        if (_phase.value != Phase.Unlocked || _isWorking.value || password.isEmpty()) return Removal.Failed
        _errorMessage.value = null
        if (remainingLockoutMs() > 0) return Removal.Failed
        _isWorking.value = true
        val session = _sessionId.value
        try {
            vault.removeDevice(id, password, lost)
            recordRightPassword()
            sponsor.forget(id)
            _unfinishedRemovals.value -= id
            refreshDevices()
            return Removal.Removed
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            noteRefusal(e)
            // The core changes its list before it saves and renews the key, so the device can be off the list
            // although neither happened. Unsaved, it is back after the next unlock.
            val seen = session == _sessionId.value && readDevices()
            if (session != _sessionId.value) {  // locked meanwhile, even during that refresh
                if (!e.refusesRemoval()) _unfinishedRemovals.value += id  // said in Devices after the next unlock
                return Removal.Failed
            }
            // A list that can't be read can't say the device is still there, so assume the worse.
            val gone = _devices.value.any { it.id == id && it.state != DeviceState.ACTIVE }
            if (gone || (!seen && !e.refusesRemoval())) {
                _errorMessage.value = null
                _unfinishedRemovals.value += id
                return Removal.Unfinished
            }
            _errorMessage.value = VaultMessages.forError(e)
            return Removal.Failed
        } finally {
            _isWorking.value = false
        }
    }

    /** Answers the core gives before it changes anything. */
    private fun Exception.refusesRemoval() =
        this is KeyletException.WrongPassword || this is KeyletException.TooManyAttempts ||
            this is KeyletException.ReadOnly || this is KeyletException.Locked ||
            this is KeyletException.NotFound || this is KeyletException.InvalidInput

    // endregion

    // region Copy

    suspend fun copy(kind: CopyKind, itemId: String) {
        noteActivity()
        val text: String? = when (kind) {
            CopyKind.Password -> login(itemId)?.password
            CopyKind.Username -> login(itemId)?.username
            CopyKind.Code -> totp(itemId)?.code
        }
        if (text.isNullOrEmpty()) return
        clipboard.copy(text, settings.clipboardClearSeconds)
        settings.lastUsedItemId = itemId
        val event = CopyEvent(++copyCounter, itemId, kind)
        _lastCopy.value = event
        scope.launch {
            delay(COPY_FLASH_MS)
            if (_lastCopy.value == event) _lastCopy.value = null
        }
    }

    /** Copies text that is not a stored item field (a generated password). */
    fun copyText(text: String) {
        noteActivity()
        clipboard.copy(text, settings.clipboardClearSeconds)
    }

    // endregion

    // region Sync server

    /** Saves the sync server address (null clears it). False, and nothing saved, when the policy refuses it. */
    fun setSyncServer(url: String?): Boolean = settings.setSyncServer(url)

    // endregion

    private fun handle(e: Throwable) {
        if (e is KeyletException.Locked) { lock(); return }
        if (e is KeyletException.ReadOnly) _canEdit.value = false
        if (e is KeyletException.WrongPassword) recordWrongPassword()
        if (noteThrottle(e)) return
        _errorMessage.value = VaultMessages.forError(e)
    }

    companion object {
        const val COPY_FLASH_MS = 1_600L

        const val UNFINISHED_SETUP_MESSAGE =
            "An unfinished setup couldn't be removed. Restart your phone and open Keylet again."

        /** Added under the wrong-password message on the unlock screen when sync is on. */
        const val SYNCED_UNLOCK_HINT =
            "If you changed it on another device, this one still opens with the old password until it syncs."

        fun lockoutMessage(seconds: Int) =
            "Too many tries. Try again in $seconds second${if (seconds == 1) "" else "s"}."
    }
}

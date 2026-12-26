package app.keylet.pairing

import app.keylet.core.ffi.KeyletException
import app.keylet.data.VaultGateway
import app.keylet.data.VaultMessages
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** The steps of joining a vault shown by another device. Success is a change of the app's phase, not a step. */
sealed interface JoinStep {
    data class EnterCode(val error: String? = null) : JoinStep
    data object Searching : JoinStep

    /** Both screens show four pictures; submitting the master password says that they match. */
    class Confirm(val sas: List<String>, val peer: String?) : JoinStep {
        override fun toString() = "Confirm(sas=<redacted>)"
    }

    /** Waiting for the other device's owner to confirm and send the vault. */
    data object Waiting : JoinStep
    data class Password(val error: String? = null) : JoinStep
    data object Joining : JoinStep

    /** Ended for good; [JoinModel.restart] or a new code starts again. */
    data class Failed(val message: String) : JoinStep
    data object Cancelled : JoinStep
}

/** How the app looks for the other device while searching. [start] and [stop] bracket the search. */
interface JoinNetwork {
    /** Addresses to try besides broadcast. */
    suspend fun hosts(): List<String> = emptyList()
    fun start() {}
    fun stop() {}

    object None : JoinNetwork
}

/**
 * Joining an existing vault from this phone (ADR 0004 section 9; port of Apple's JoinDeviceModel). Holds what the
 * other device sent only in memory, for wrong-password retries, and wipes it when the attempt ends.
 * Call from the main thread.
 */
class JoinModel(
    private val scope: CoroutineScope,
    private val vault: VaultGateway,
    private val network: JoinNetwork,
    private val monotonicMs: () -> Long,
    /** The vault was joined and is open. [mustLock] turns true if a lock or background event arrived meanwhile. */
    private val onJoined: suspend (mustLock: () -> Boolean) -> Unit,
) {
    private val _step = MutableStateFlow<JoinStep>(JoinStep.EnterCode())
    val step: StateFlow<JoinStep> = _step.asStateFlow()

    /** Changes whenever an attempt ends, so work of an old attempt can tell. */
    private var attempt = 0
    private var session: PairingSession? = null
    private var artifacts: PairingArtifacts? = null
    private var poller: Job? = null
    private var dropping: Job? = null
    private var searching: Job? = null
    private var lockRequested = false
    private var networkStarted = false

    /** A scanned or typed code: looks for the other device. False if nothing was started. */
    fun submit(code: String): Boolean {
        val from = _step.value
        if (from !is JoinStep.EnterCode && from !is JoinStep.Failed) return false
        val clean = pairingCode(code)
        if (clean == null) {
            move(JoinStep.EnterCode(SIX_WORDS_MESSAGE))
            return false
        }
        val mine = ++attempt
        lockRequested = false
        move(JoinStep.Searching)
        poll(mine)
        val previous = searching
        searching = scope.launch { search(mine, clean, previous) }
        return true
    }

    /** "They match, and here is the master password" (or another try after a wrong one). */
    fun submitPassword(password: String): Boolean {
        if (password.isEmpty()) return false
        val mine = attempt
        when (_step.value) {
            is JoinStep.Confirm -> {
                val current = session ?: return false
                stopPolling()
                move(JoinStep.Waiting)
                scope.launch { if (fetch(mine, current)) join(mine, password) }
            }
            is JoinStep.Password -> {
                move(JoinStep.Joining)
                scope.launch { join(mine, password) }
            }
            else -> return false
        }
        return true
    }

    fun theyDontMatch() {
        val now = _step.value
        if (now is JoinStep.Confirm || now == JoinStep.Waiting || now is JoinStep.Password) {
            end(JoinStep.Failed(STOPPED_MESSAGE))
        }
    }

    /** Back to the code with nothing kept. Does nothing while the vault is being written. */
    fun restart() {
        if (_step.value != JoinStep.Joining) end(JoinStep.EnterCode())
    }

    /** Ends the pairing and drops its secrets. Does nothing while the vault is being written. */
    fun cancel() {
        when (_step.value) {
            JoinStep.Joining, JoinStep.Cancelled -> {}
            is JoinStep.Confirm, JoinStep.Waiting, is JoinStep.Password -> endAfterPictures()
            is JoinStep.EnterCode, JoinStep.Searching, is JoinStep.Failed -> end(JoinStep.Cancelled)
        }
    }

    /** The other device can add this phone once the pictures show, so say how to remove it (ADR 0004 section 9). */
    private fun endAfterPictures() = end(JoinStep.Failed(LEFTOVER_MESSAGE))

    /** Lock or background: ends a running pairing, or has a join that is being written end locked. */
    fun interrupt() {
        when (_step.value) {
            JoinStep.Joining -> lockRequested = true
            JoinStep.Searching, is JoinStep.Confirm, JoinStep.Waiting, is JoinStep.Password -> cancel()
            is JoinStep.EnterCode, is JoinStep.Failed, JoinStep.Cancelled -> {}
        }
    }

    private suspend fun search(mine: Int, code: String, previous: Job?) {
        try {
            previous?.join()
            dropping?.join()  // a late clean-up must not drop this attempt's keys
            if (mine != attempt) return
            network.start()
            networkStarted = true
            val hosts = network.hosts()
            if (mine != attempt) return
            val opened = vault.startJoinerPairing(code, hosts)
            // Cancelled while starting: close what was just opened and drop what it made. The next attempt
            // waits for this one, so this can't drop its keys.
            if (mine != attempt) {
                discard(opened)
                vault.cancelJoin()
                return
            }
            session = opened
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (mine == attempt) end(JoinStep.Failed(GENERIC_MESSAGE))
        }
    }

    private fun poll(mine: Int) {
        val deadline = monotonicMs() + ANSWER_LIMIT_MS
        poller = scope.launch {
            while (mine == attempt) {
                delay(POLL_MS)
                if (mine != attempt) break
                session?.let { apply(it.state()) }
                if (mine == attempt && _step.value == JoinStep.Searching && monotonicMs() >= deadline) {
                    end(JoinStep.Failed(NO_ANSWER_MESSAGE))
                }
            }
        }
    }

    private fun apply(state: PairingState) {
        val searching = _step.value == JoinStep.Searching
        when (state.phase) {
            PairingPhase.WAITING, PairingPhase.DONE -> {}
            PairingPhase.CONFIRM -> if (searching) {
                if (state.sas.size == 4) move(JoinStep.Confirm(state.sas, state.peer))
                else end(JoinStep.Failed(GENERIC_MESSAGE))
            }
            // Before the pictures there is nothing that could have failed to match.
            PairingPhase.FAILED -> end(JoinStep.Failed(if (searching) GENERIC_MESSAGE else STOPPED_MESSAGE))
        }
    }

    /** Waits for the vault; true once it is here and the attempt still runs. */
    private suspend fun fetch(mine: Int, current: PairingSession): Boolean {
        val got = try {
            current.takeArtifacts(WAIT_SECONDS)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (mine == attempt) end(JoinStep.Failed(STOPPED_MESSAGE))
            return false
        }
        if (mine != attempt) {
            got.wipe()
            return false
        }
        artifacts = got
        move(JoinStep.Joining)
        return true
    }

    private suspend fun join(mine: Int, password: String) {
        val got = artifacts ?: return
        if (mine != attempt) return
        try {
            vault.join(got.welcome, got.export, password)
        } catch (e: CancellationException) {
            throw e
        } catch (e: KeyletException.WrongPassword) {
            // Nothing was written, so a lock or background that arrived meanwhile ends the pairing now.
            if (lockRequested) endAfterPictures() else move(JoinStep.Password(VaultMessages.WRONG_PASSWORD))
            return
        } catch (e: Exception) {
            end(JoinStep.Failed(NOT_SAVED_MESSAGE))
            return
        }
        session?.finish()
        release()
        onJoined { lockRequested }
    }

    private fun stopPolling() {
        poller?.cancel()
        poller = null
    }

    private fun move(next: JoinStep) {
        val leaving = _step.value == JoinStep.Searching && next != JoinStep.Searching
        _step.value = next
        if (leaving && networkStarted) {
            networkStarted = false
            network.stop()
        }
    }

    /** Cancels and closes the session and wipes what it sent. */
    private fun release() {
        stopPolling()
        session?.let(::discard)
        session = null
        artifacts?.wipe()
        artifacts = null
    }

    private fun discard(s: PairingSession) {
        s.cancel()  // direct, never behind the repository's mutex
        s.close()
    }

    private fun end(next: JoinStep) {
        attempt++
        release()
        move(next)
        val before = dropping
        dropping = scope.launch {
            before?.join()
            runCatching { vault.cancelJoin() }
        }
    }

    companion object {
        const val POLL_MS = 250L
        const val ANSWER_LIMIT_MS = 30_000L
        const val WAIT_SECONDS = 300
        private const val QR_PREFIX = "KEYLET1:"

        const val SIX_WORDS_MESSAGE = "Enter all six words."
        const val STOPPED_MESSAGE =
            "Pairing stopped. If the pictures didn't match, someone else may know the code. Start again with a new code. " +
                "If your other device lists this phone, remove it there under Devices."
        const val LEFTOVER_MESSAGE =
            "Pairing stopped. If your other device lists this phone, remove it there under Devices."
        const val NO_ANSWER_MESSAGE =
            "Your other device didn't answer. Keep Add a device open there, then scan its code again or check the six words."
        const val GENERIC_MESSAGE = "Pairing stopped. Start again with a new code."
        const val NOT_SAVED_MESSAGE =
            "The vault couldn't be saved on this phone. " +
                "Your other device may already list this phone, so remove it there under Devices."

        /** A scanned QR code; null for anything else, typed words included. */
        fun scannedCode(text: String): String? = text.trim().takeIf { it.startsWith(QR_PREFIX) }

        /** A scanned QR code as it is, or six typed words, cleaned; null if it is neither. */
        fun pairingCode(text: String): String? {
            val trimmed = text.trim()
            if (trimmed.startsWith(QR_PREFIX)) return trimmed
            val words = trimmed.lowercase(Locale.ROOT)
                .map { if (it.isWhitespace() || it in "-,._") ' ' else it }
                .joinToString("")
                .split(' ')
                .filter { it.isNotEmpty() }
            return if (words.size == 6) words.joinToString(" ") else null
        }
    }
}

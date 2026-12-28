package app.keylet.pairing

import app.keylet.core.ffi.KeyletException
import app.keylet.data.Admission
import app.keylet.data.VaultException
import app.keylet.data.VaultGateway
import app.keylet.data.VaultMessages
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** The steps of adding a device from this phone. */
sealed interface SponsorStep {
    data object Idle : SponsorStep
    data object Opening : SponsorStep

    /**
     * Waiting for the new device, which types [words] or scans [qr] (null while the core accepts none; the words
     * still work). Both are gone once this step ends.
     */
    class Code(val words: String, val qr: String?) : SponsorStep {
        override fun toString() = "Code(<redacted>)"
    }

    /** Both screens show four pictures; submitting the master password says that they match. */
    class Confirm(val sas: List<String>, val peer: String?, val error: String? = null) : SponsorStep {
        override fun toString() = "Confirm(sas=<redacted>)"
    }

    /** The device is being let into the vault. */
    data object Adding : SponsorStep
    data object Sending : SponsorStep

    /** Stopped while adding or sending; how it ended is known in a moment. */
    data object Stopping : SponsorStep
    data object Done : SponsorStep

    /** Ended with no device added. */
    data class Failed(val message: String) : SponsorStep

    /** Ended with a device that is, or may be, in the vault but wasn't confirmed to have joined. */
    data class Unfinished(val message: String) : SponsorStep
}

/** Tells the local network that a pairing is open, so the other device finds it. */
interface PairingAdvert {
    fun start() {}
    fun stop() {}

    object None : PairingAdvert
}

/** The master-password back-off, kept by the app model. Every result is recorded, even after a lock. */
interface PasswordGate {
    fun remainingLockoutMs(): Long
    fun right()

    /** Records a wrong password or the core's throttle, and a vault that turned out to be read-only. */
    fun refused(e: Exception)

    /** The list of devices may have changed. */
    fun devicesChanged()
}

/**
 * Adding a device from this phone (ADR 0004 section 9). What is sent, the pictures and the new device's record all
 * come from the one session on screen. Letting a device in and sending run to their end even if the screen, the lock
 * or the background gets in between, so a device that was added is never left unmentioned. Call from the main thread;
 * [scope] must outlive the screen.
 */
class SponsorModel(
    private val scope: CoroutineScope,
    private val vault: VaultGateway,
    private val advert: PairingAdvert,
    private val monotonicMs: () -> Long,
    private val gate: PasswordGate,
) {
    private val _step = MutableStateFlow<SponsorStep>(SponsorStep.Idle)
    val step: StateFlow<SponsorStep> = _step.asStateFlow()

    private val _unfinished = MutableStateFlow<Set<String>>(emptySet())
    /** Ids of devices that were added but never confirmed to have joined. Survives a lock; holds no secrets. */
    val unfinished: StateFlow<Set<String>> = _unfinished.asStateFlow()

    /** When the code was last seen waiting: the idle lock counts from here. Cleared if the code ends unused. */
    var lastWaitingMs = Long.MIN_VALUE
        private set

    /** Changes whenever an attempt ends. Read off the main thread just before a device is let in. */
    @Volatile
    private var attempt = 0
    private var session: SponsorSession? = null
    private var record: ByteArray? = null
    private var poller: Job? = null
    private var opening: Job? = null
    private var advertised = false

    /** The screen opened. An unfinished device stays on screen until it was dealt with. */
    fun enter() {
        if (_step.value !is SponsorStep.Unfinished) start()
    }

    /** Shows a new code. Always from a tap, never by itself. */
    fun start() {
        when (_step.value) {
            SponsorStep.Idle, SponsorStep.Done, is SponsorStep.Failed, is SponsorStep.Unfinished -> {}
            else -> return
        }
        val mine = ++attempt
        _step.value = SponsorStep.Opening
        val previous = opening
        opening = scope.launch {
            previous?.join()
            open(mine)
        }
    }

    /** "They match, and here is the master password". Only for the pictures that are on screen. */
    fun submit(shown: SponsorStep.Confirm, password: String): Boolean {
        if (_step.value !== shown || password.isEmpty() || gate.remainingLockoutMs() > 0) return false
        val current = session ?: return false
        val joiner = record ?: return false
        val mine = attempt
        _step.value = SponsorStep.Adding
        scope.launch { add(mine, current, joiner, shown, password) }
        return true
    }

    fun theyDontMatch() {
        if (_step.value is SponsorStep.Confirm) end(SponsorStep.Failed(MISMATCH_MESSAGE))
    }

    /** The user closed the screen. */
    fun cancel() = when (_step.value) {
        SponsorStep.Adding, SponsorStep.Sending -> stopRunning()
        SponsorStep.Stopping -> {}
        else -> end(SponsorStep.Idle)
    }

    /** Lock or background. */
    fun interrupt() = when (_step.value) {
        SponsorStep.Opening, is SponsorStep.Code, is SponsorStep.Confirm -> end(SponsorStep.Failed(LEFT_MESSAGE))
        SponsorStep.Adding, SponsorStep.Sending -> stopRunning()
        SponsorStep.Idle, SponsorStep.Stopping, SponsorStep.Done, is SponsorStep.Failed, is SponsorStep.Unfinished -> {}
    }

    /** The device was removed from the vault. */
    fun forget(id: String) { _unfinished.value -= id }

    private suspend fun open(mine: Int) {
        var tries = 0
        while (mine == attempt) {
            val opened = try {
                vault.startSponsorPairing()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (mine != attempt) return
                // The port of a pairing that just ended can take a moment to become free.
                if (e is KeyletException.InvalidInput && ++tries < OPEN_TRIES) {
                    delay(OPEN_RETRY_MS)
                    continue
                }
                end(SponsorStep.Failed(if (e is KeyletException.InvalidInput) OPEN_MESSAGE else VaultMessages.forError(e)))
                return
            }
            if (mine != attempt) {
                discard(opened)
                return
            }
            session = opened
            advertised = true
            advert.start()
            poll(mine, opened)
            return
        }
    }

    private fun poll(mine: Int, current: SponsorSession) {
        val opened = monotonicMs()
        poller = scope.launch {
            var confirmedAt = 0L
            while (mine == attempt) {
                val state = current.state()
                val now = monotonicMs()
                when (_step.value) {
                    SponsorStep.Opening, is SponsorStep.Code -> when (state.phase) {
                        PairingPhase.WAITING -> showCode(current, opened, now)
                        PairingPhase.CONFIRM -> {
                            confirmedAt = now
                            showPictures(current, state)
                        }
                        PairingPhase.DONE -> end(SponsorStep.Failed(STOPPED_MESSAGE))
                        PairingPhase.FAILED -> end(SponsorStep.Failed(state.error ?: STOPPED_MESSAGE))
                    }
                    is SponsorStep.Confirm ->
                        if (state.phase != PairingPhase.CONFIRM) end(SponsorStep.Failed(STOPPED_MESSAGE))
                        else if (now - confirmedAt >= LIMIT_MS) end(SponsorStep.Failed(EXPIRED_MESSAGE))
                    else -> {}  // adding and sending report their own end
                }
                delay(POLL_MS)
            }
        }
    }

    private fun showCode(current: SponsorSession, opened: Long, now: Long) {
        if (now - opened >= LIMIT_MS) return end(SponsorStep.Failed(EXPIRED_MESSAGE))
        lastWaitingMs = now
        val words = current.code() ?: return
        val qr = current.qr()
        val shown = _step.value as? SponsorStep.Code
        if (shown?.words != words || shown.qr != qr) _step.value = SponsorStep.Code(words, qr)
    }

    private fun showPictures(current: SponsorSession, state: PairingState) {
        stopAdvert()
        val joiner = current.joinerRecord()
        if (state.sas.size != 4 || joiner == null) return end(SponsorStep.Failed(STOPPED_MESSAGE))
        record = joiner
        _step.value = SponsorStep.Confirm(state.sas, cleanDeviceText(state.peer))
    }

    private suspend fun add(
        mine: Int,
        current: SponsorSession,
        joiner: ByteArray,
        shown: SponsorStep.Confirm,
        password: String,
    ) {
        val admission = try {
            vault.admitDevice(password, joiner) {
                mine == attempt && current.state().phase == PairingPhase.CONFIRM
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: VaultException.DeviceMaybeAdded) {
            _unfinished.value += e.ids
            end(SponsorStep.Unfinished(if (e.ids.isEmpty()) MAYBE_MESSAGE else NOT_SENT_MESSAGE))
            gate.devicesChanged()
            return
        } catch (e: Exception) {
            gate.refused(e)
            val retry = e is KeyletException.WrongPassword || e is KeyletException.TooManyAttempts
            when {
                mine != attempt || e is VaultException.PairingStopped -> end(SponsorStep.Failed(STOPPED_MESSAGE))
                // The countdown says the rest for a throttle.
                retry -> _step.value =
                    SponsorStep.Confirm(shown.sas, shown.peer, VaultMessages.WRONG_PASSWORD.takeIf { e is KeyletException.WrongPassword })
                else -> end(SponsorStep.Failed(VaultMessages.forError(e)))
            }
            return
        }
        gate.right()
        _unfinished.value += admission.added
        send(mine, current, admission)
        gate.devicesChanged()
    }

    private suspend fun send(mine: Int, current: SponsorSession, admission: Admission) {
        if (mine != attempt) {
            admission.artifacts.wipe()
            end(SponsorStep.Unfinished(NOT_SENT_MESSAGE))
            return
        }
        _step.value = SponsorStep.Sending
        val limit = scope.launch {
            delay(SEND_LIMIT_MS)
            current.cancel()
        }
        val sent = try {
            current.deliver(admission.artifacts)
            current.state().phase == PairingPhase.DONE
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            false
        } finally {
            limit.cancel()
            admission.artifacts.wipe()
        }
        if (sent) _unfinished.value -= admission.added
        end(if (sent) SponsorStep.Done else SponsorStep.Unfinished(UNCONFIRMED_MESSAGE))
    }

    /** Ends the pairing under an adding or sending that is running; that then settles the step itself. */
    private fun stopRunning() {
        attempt++
        _step.value = SponsorStep.Stopping
        session?.cancel()  // direct, never behind the repository's mutex
    }

    private fun stopAdvert() {
        if (!advertised) return
        advertised = false
        advert.stop()
    }

    private fun discard(s: SponsorSession) {
        s.cancel()
        s.close()
    }

    /** Ends the attempt: its code, session and record are gone before [next] shows. */
    private fun end(next: SponsorStep) {
        // The idle lock only waited for the code. Pictures start it afresh.
        if (_step.value is SponsorStep.Code) lastWaitingMs = Long.MIN_VALUE
        attempt++
        poller?.cancel()
        poller = null
        stopAdvert()
        session?.let(::discard)
        session = null
        record = null
        _step.value = next
    }

    companion object {
        const val POLL_MS = 250L
        const val LIMIT_MS = 5 * 60_000L
        const val SEND_LIMIT_MS = 2 * 60_000L
        const val OPEN_TRIES = 4
        const val OPEN_RETRY_MS = 300L
        private const val MAX_NAME = 40

        const val STOPPED_MESSAGE = "Pairing stopped. Start again with a new code."
        const val EXPIRED_MESSAGE = "This took too long, so pairing stopped. Start again with a new code."
        const val LEFT_MESSAGE = "Pairing stopped because you left Keylet or it locked. Start again with a new code."
        const val MISMATCH_MESSAGE =
            "Pairing stopped. If the pictures didn't match, someone else may know the code. Start again with a new code."
        const val OPEN_MESSAGE = "Keylet couldn't open your network for pairing. Check your Wi-Fi, then try again."
        const val NOT_SENT_MESSAGE =
            "The new device was saved in your vault, but nothing was sent to it. Remove it under Devices, then start again."
        const val MAYBE_MESSAGE = "A device may have been added. Check Devices."
        const val UNCONFIRMED_MESSAGE =
            "We couldn't confirm that this device finished joining. It may have received your vault. If you don't " +
                "recognize it, remove it, then change your master password and your most important passwords."

        /** What a device says about itself, safe to show: no control or invisible characters, and short. */
        fun cleanDeviceText(text: String?): String? = text
            ?.codePoints()?.filter { Character.getType(it).toByte() !in HIDDEN }
            ?.collect(::StringBuilder, StringBuilder::appendCodePoint, StringBuilder::append)?.toString()
            ?.trim()?.take(MAX_NAME)?.trimEnd { it.isHighSurrogate() || it == ' ' }
            ?.takeIf { it.isNotEmpty() }

        // By code point, so hidden characters beyond 16 bits (tags) are caught too.
        private val HIDDEN = setOf(
            Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
            Character.SURROGATE,
        )
    }
}

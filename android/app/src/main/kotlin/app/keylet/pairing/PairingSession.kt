package app.keylet.pairing

import app.keylet.core.ffi.KeyletException
import app.keylet.core.ffi.PairPhase
import app.keylet.core.ffi.PairSession
import app.keylet.core.ffi.SponsorBundle
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext

enum class PairingPhase { WAITING, CONFIRM, DONE, FAILED }

/** A snapshot of a pairing; [sas] is the four pictures, [error] is set only when [phase] is FAILED. */
data class PairingState(
    val phase: PairingPhase,
    val sas: List<String> = emptyList(),
    val peer: String? = null,
    val error: String? = null,
) {
    override fun toString() = "PairingState(phase=$phase, sas=<redacted>)"
}

/** What the sponsor sends to the joiner. [welcome] carries the vault key: [wipe] both when done with them. */
class PairingArtifacts(val welcome: ByteArray, val export: ByteArray) {
    fun wipe() {
        welcome.fill(0)
        export.fill(0)
    }
}

/** A running pairing (ADR 0004 section 9). [state] is cheap to poll. */
interface PairingSession : AutoCloseable {
    fun state(): PairingState

    /** "They match" (only in CONFIRM): waits up to [waitSeconds] for what the other device sends. */
    suspend fun takeArtifacts(waitSeconds: Int): PairingArtifacts

    /** The vault was joined. */
    fun finish()

    /** Safe to call twice, from any thread, while another call is running. */
    fun cancel()

    /** Cancels and destroys the native session. */
    override fun close()
}

/** A running pairing on the device that has the vault. [state] is cheap to poll. */
interface SponsorSession : AutoCloseable {
    fun state(): PairingState

    /** The six words, while waiting. */
    fun code(): String?

    /** The current QR text, while waiting; it changes every minute. */
    fun qr(): String?

    /** The new device's record, from CONFIRM on. */
    fun joinerRecord(): ByteArray?

    /** Sends the vault; blocks until the other device took it, or throws. [cancel] ends it. */
    suspend fun deliver(artifacts: PairingArtifacts)

    /** Safe to call twice, from any thread, while another call is running. */
    fun cancel()

    /** Cancels and destroys the native session. */
    override fun close()
}

/** The core's session, never destroyed while another call is inside it. */
abstract class FfiSession(private val native: PairSession) : AutoCloseable {
    private val lock = Any()
    private var calls = 0
    private var closed = false

    protected fun <T> call(ifClosed: () -> T, body: (PairSession) -> T): T {
        synchronized(lock) {
            if (closed) return ifClosed()
            calls++
        }
        try {
            return body(native)
        } finally {
            release()
        }
    }

    private fun release() {
        val destroy = synchronized(lock) { --calls == 0 && closed }
        if (destroy) native.destroy()
    }

    open fun state(): PairingState = call({ PairingState(PairingPhase.FAILED, error = CANCELLED) }) {
        val s = it.status()
        val phase = when (s.phase) {
            PairPhase.WAITING -> PairingPhase.WAITING
            PairPhase.CONFIRM -> PairingPhase.CONFIRM
            PairPhase.DONE -> PairingPhase.DONE
            PairPhase.FAILED -> PairingPhase.FAILED
        }
        PairingState(phase, s.sas, s.peer, s.error)
    }

    open fun cancel() = call({}) { it.cancel() }

    override fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            calls++
        }
        try {
            native.cancel()
        } finally {
            release()
        }
    }

    protected companion object {
        const val CANCELLED = "Pairing was cancelled."
    }
}

class FfiPairingSession(
    native: PairSession,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : FfiSession(native), PairingSession {
    override suspend fun takeArtifacts(waitSeconds: Int): PairingArtifacts {
        val deadline = System.nanoTime() + waitSeconds * 1_000_000_000L
        while (true) {
            // Short waits, so cancelling the coroutine takes effect between them.
            var timeout: KeyletException? = null
            val got = withContext(io) {
                call({ throw KeyletException.InvalidInput(CANCELLED) }) { s ->
                    try {
                        s.takeArtifacts(SLICE_MS)
                    } catch (e: KeyletException.InvalidInput) {
                        // A timeout leaves the pairing open; anything else is final.
                        if (e.detail != TIMEOUT || s.status().phase == PairPhase.FAILED) throw e
                        timeout = e
                        null
                    }
                }
            }
            if (got != null) return PairingArtifacts(got.welcome, got.export)
            coroutineContext.ensureActive()
            if (System.nanoTime() >= deadline) throw timeout!!
        }
    }

    override fun finish() = call({}) { it.finish() }

    private companion object {
        val SLICE_MS = 500uL
        const val TIMEOUT = "Pairing took too long."  // the core's words (pairing.rs)
    }
}

class FfiSponsorSession(
    native: PairSession,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : FfiSession(native), SponsorSession {
    override fun code(): String? = call({ null }) { it.code() }

    override fun qr(): String? = call({ null }) { it.qr() }

    override fun joinerRecord(): ByteArray? = call({ null }) { it.joinerRecord() }

    override suspend fun deliver(artifacts: PairingArtifacts) = withContext(io) {
        call({ throw KeyletException.InvalidInput(CANCELLED) }) {
            it.deliver(SponsorBundle(artifacts.welcome, artifacts.export))
        }
    }
}

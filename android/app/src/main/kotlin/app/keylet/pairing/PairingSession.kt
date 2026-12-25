package app.keylet.pairing

import app.keylet.core.ffi.KeyletException
import app.keylet.core.ffi.PairPhase
import app.keylet.core.ffi.PairSession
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
)

/** What the other device sent. [welcome] carries the vault key: [wipe] both when done with them. */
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

/** The core's session. It is never destroyed while another call is inside it. */
class FfiPairingSession(
    private val native: PairSession,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) : PairingSession {
    private val lock = Any()
    private var calls = 0
    private var closed = false

    private fun <T> call(ifClosed: () -> T, body: (PairSession) -> T): T {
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

    override fun state(): PairingState = call({ PairingState(PairingPhase.FAILED, error = CANCELLED) }) {
        val s = it.status()
        val phase = when (s.phase) {
            PairPhase.WAITING -> PairingPhase.WAITING
            PairPhase.CONFIRM -> PairingPhase.CONFIRM
            PairPhase.DONE -> PairingPhase.DONE
            PairPhase.FAILED -> PairingPhase.FAILED
        }
        PairingState(phase, s.sas, s.peer, s.error)
    }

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

    override fun cancel() = call({}) { it.cancel() }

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

    private companion object {
        val SLICE_MS = 500uL
        const val TIMEOUT = "Pairing took too long."  // the core's words (pairing.rs)
        const val CANCELLED = "Pairing was cancelled."
    }
}

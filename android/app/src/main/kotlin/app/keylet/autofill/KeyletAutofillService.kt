package app.keylet.autofill

import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import app.keylet.AppModel
import app.keylet.KeyletApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/** Password autofill (PLAN 6.2, ADR 0004 section 8). Save prompts are deferred, so [onSaveRequest] just succeeds. */
class KeyletAutofillService : AutofillService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }
        val app = application as KeyletApp
        val job = scope.launch {
            val response = try {
                val model = app.model()
                model.start()
                // A second caller of start() returns at once, so wait for the first to settle the phase.
                withTimeoutOrNull(START_WAIT_MS) { model.phase.first { it != AppModel.Phase.Loading } }
                val engine = AutofillEngine(this@KeyletAutofillService, model, app.browserVerifier)
                engine.analyse(structure)?.let { engine.response(it) }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                null
            }
            callback.onSuccess(response)
        }
        cancellationSignal.setOnCancelListener { job.cancel() }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private companion object {
        const val START_WAIT_MS = 3_000L
    }
}

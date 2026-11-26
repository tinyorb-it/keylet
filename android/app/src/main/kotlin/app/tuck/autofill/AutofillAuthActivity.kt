package app.tuck.autofill

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Bundle
import android.view.autofill.AutofillManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.IntentCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.tuck.AppModel
import app.tuck.R
import app.tuck.TuckApp
import app.tuck.platform.SecureWindow
import app.tuck.screens.LoadingScreen
import app.tuck.screens.UnlockScreen
import app.tuck.ui.TuckTheme

/**
 * Unlocks Keylet for an autofill request, then returns the full response for the same screen (ADR 0004 section 8).
 * Not exported, `FLAG_SECURE`, excluded from autofill. Cancel or back returns RESULT_CANCELED.
 */
class AutofillAuthActivity : ComponentActivity() {
    private var delivered = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SecureWindow.apply(this)
        val app = application as TuckApp
        val model = app.model()
        val structure = IntentCompat.getParcelableExtra(intent, AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        val engine = AutofillEngine(this, model, app.browserVerifier)
        val request = structure?.let { engine.analyse(it) }
        if (request == null) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }
        setContent {
            TuckTheme {
                val phase by model.phase.collectAsStateWithLifecycle()
                LaunchedEffect(Unit) { model.start() }
                when (phase) {
                    AppModel.Phase.Loading -> LoadingScreen()
                    AppModel.Phase.Locked -> UnlockWithCancel(model, app, onCancel = ::cancel)
                    AppModel.Phase.Unlocked -> {
                        LoadingScreen()
                        LaunchedEffect(Unit) {
                            if (delivered) return@LaunchedEffect
                            delivered = true
                            val response = engine.response(request)
                            if (response == null) cancel() else {
                                setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response))
                                finish()
                            }
                        }
                    }
                    else -> LaunchedEffect(Unit) { cancel() }
                }
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        (application as TuckApp).model().noteActivity()
    }

    private fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }
}

/** The normal unlock screen (password and fingerprint) with a Cancel button, shared by both autofill activities. */
@Composable
internal fun UnlockWithCancel(model: AppModel, app: TuckApp, onCancel: () -> Unit) {
    Box(Modifier.fillMaxSize()) {
        UnlockScreen(model, onForgot = {}, biometric = app.biometric, showForgot = false)
        TextButton(
            onClick = onCancel,
            modifier = Modifier.align(Alignment.TopEnd).safeDrawingPadding().heightIn(min = 48.dp),
        ) { Text(stringResource(R.string.cancel)) }
    }
}

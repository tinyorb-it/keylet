package app.keylet.autofill

import android.app.Activity
import android.app.assist.AssistStructure
import android.widget.Toast
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.core.content.IntentCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.AppModel
import app.keylet.R
import app.keylet.KeyletApp
import app.keylet.core.ffi.LoginInput
import app.keylet.platform.SecureWindow
import app.keylet.screens.LoadingScreen
import app.keylet.screens.VaultTab
import app.keylet.ui.KeyletTheme
import kotlinx.coroutines.launch

/**
 * "Pick a login..." for autofill (ADR 0004 section 8): unlocks if needed, lists logins, confirms, remembers the
 * app or site on the chosen login, and returns that one dataset. Not exported, `FLAG_SECURE`, excluded from autofill.
 */
class AutofillPickActivity : ComponentActivity() {
    private var delivered = false

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SecureWindow.apply(this)
        val app = application as KeyletApp
        val model = app.model()
        // Never trust ids or the target from extras: re-derive both from the structure the system supplies.
        val structure = IntentCompat.getParcelableExtra(intent, AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        val request = structure?.let { AutofillEngine.analyse(packageName, it, app.browserVerifier) }
        if (request == null) {
            cancel()
            return
        }
        val target = request.target
        val fields = request.fields
        val label = displayLabel(target)

        setContent {
            KeyletTheme {
                val phase by model.phase.collectAsStateWithLifecycle()
                LaunchedEffect(Unit) { model.start() }
                when (phase) {
                    AppModel.Phase.Loading -> LoadingScreen()
                    AppModel.Phase.Locked -> UnlockWithCancel(model, app, onCancel = ::cancel)
                    AppModel.Phase.Unlocked -> PickScreen(model, target, label) { id -> pick(model, id, target, fields) }
                    else -> LaunchedEffect(Unit) { cancel() }
                }
            }
        }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun PickScreen(model: AppModel, target: Target, label: String, onChosen: suspend (String) -> Unit) {
        var chosen by remember { mutableStateOf<String?>(null) }
        val scope = androidx.compose.runtime.rememberCoroutineScope()
        Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text(stringResource(R.string.autofill_pick_title), modifier = Modifier.semantics { heading() }) },
                    navigationIcon = {
                        IconButton(onClick = ::cancel) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.cancel))
                        }
                    },
                )
            },
        ) { padding ->
            Column(Modifier.padding(padding)) {
                VaultTab(model, onOpen = { chosen = it }, onNew = null, loginsOnly = true)
            }
        }
        chosen?.let { id ->
            AlertDialog(
                onDismissRequest = { chosen = null },
                title = { Text(stringResource(R.string.autofill_pick_confirm_title, label)) },
                text = {
                    Text(
                        stringResource(
                            if (target is Target.Web) R.string.autofill_pick_confirm_site else R.string.autofill_pick_confirm_app,
                        ),
                    )
                },
                confirmButton = {
                    TextButton(onClick = { chosen = null; scope.launch { onChosen(id) } }) {
                        Text(stringResource(R.string.autofill_pick_confirm_yes))
                    }
                },
                dismissButton = { TextButton(onClick = { chosen = null }) { Text(stringResource(R.string.cancel)) } },
            )
        }
    }

    private suspend fun pick(model: AppModel, id: String, target: Target, fields: ParsedFields<AutofillId>) {
        if (delivered) return
        val login = model.login(id) ?: return
        delivered = true
        // Remember the app or site; if saving fails (read-only vault) the fill still goes ahead.
        if (login.urls.none { UrlRules.matches(it, target) }) {
            val url = when (target) {
                is Target.Web -> "https://${target.host}"
                is Target.App -> UrlRules.appUrl(target.packageName)
            }
            val saved = model.save(
                LoginInput(login.title, login.username, login.password, login.urls + url, login.notes, login.totp, login.favorite),
                login.id,
            ) != null
            if (!saved) Toast.makeText(this, R.string.autofill_remember_failed, Toast.LENGTH_SHORT).show()
        }
        val dataset = AutofillEngine.pickedDataset(this, fields, login)
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
        finish()
    }

    private fun displayLabel(target: Target): String = when (target) {
        is Target.Web -> target.host
        is Target.App -> try {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(target.packageName, 0)).toString()
        } catch (e: PackageManager.NameNotFoundException) {
            target.packageName
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        (application as KeyletApp).model().noteActivity()
    }

    private fun cancel() {
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

}

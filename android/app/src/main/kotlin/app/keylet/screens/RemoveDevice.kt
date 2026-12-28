package app.keylet.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.AppModel
import app.keylet.R
import app.keylet.data.DeviceState
import app.keylet.ui.KeyletTokens
import app.keylet.ui.PasswordField
import kotlinx.coroutines.launch

/** Removing another device: why, and the master password. */
@Composable
fun RemoveDeviceScreen(model: AppModel, id: String, onBack: () -> Unit) {
    val devices by model.devices.collectAsStateWithLifecycle()
    val working by model.isWorking.collectAsStateWithLifecycle()
    val error by model.errorMessage.collectAsStateWithLifecycle()
    val canEdit by model.canEdit.collectAsStateWithLifecycle()
    val seconds = lockoutSeconds(model)
    val waiting = seconds > 0
    val scope = rememberUiScope()
    var password by remember { mutableStateOf("") }  // never saveable
    var revealed by remember { mutableStateOf(false) }
    var lost by rememberSaveable { mutableStateOf(false) }
    var submitted by remember { mutableStateOf(false) }
    var unfinished by remember { mutableStateOf(false) }
    // Only another device that is still in the vault can be the target.
    val target = devices.firstOrNull { it.id == id && !it.thisDevice && it.state == DeviceState.ACTIVE }
    var name by remember { mutableStateOf("") }
    target?.let { name = deviceName(it) }

    LaunchedEffect(Unit) { model.clearError() }
    DisposableEffect(Unit) { onDispose { password = "" } }
    LaunchedEffect(target == null) { if (target == null && !submitted) onBack() }
    // While removing, the answer (and a removal that broke off) must not be missed.
    BackHandler(enabled = submitted && working) {}

    fun submit() {
        if (target == null || !canEdit || password.isEmpty() || working || waiting) return
        val typed = password
        submitted = true
        scope.launch {
            when (model.removeDevice(id, typed, lost)) {
                AppModel.Removal.Removed -> onBack()
                AppModel.Removal.Unfinished -> { password = ""; unfinished = true }
                AppModel.Removal.Failed -> { password = ""; submitted = false }
            }
        }
    }

    if (name.isEmpty()) return
    SubScreen(stringResource(R.string.remove_title, name), onBack = { if (!(submitted && working)) onBack() }) {
        if (unfinished) {
            ErrorText(stringResource(R.string.remove_unfinished))
            Button(onClick = onBack, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text(stringResource(R.string.done)) }
            return@SubScreen
        }
        Section(stringResource(R.string.remove_why)) {
            Column(Modifier.selectableGroup()) {
                listOf(false to R.string.remove_retiring, true to R.string.remove_lost).forEach { (value, label) ->
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp)
                            .selectable(selected = lost == value, enabled = !working, role = Role.RadioButton) { lost = value },
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp),
                    ) {
                        RadioButton(selected = lost == value, onClick = null)
                        Text(stringResource(label), style = MaterialTheme.typography.bodyLarge)
                    }
                }
            }
        }
        BodyText(stringResource(R.string.remove_explain))
        BodyText(stringResource(R.string.remove_still_syncs))
        PasswordField(
            value = password, onValueChange = { password = it; model.clearError() },
            label = stringResource(R.string.unlock_password_label),
            revealed = revealed, onRevealedChange = { revealed = it },
            enabled = !working,
            keyboardActions = KeyboardActions(onDone = { submit() }),
        )
        error?.let { ErrorText(it) }
        if (waiting) ErrorText(AppModel.lockoutMessage(seconds), live = false)
        Button(
            onClick = ::submit,
            enabled = canEdit && password.isNotEmpty() && !working && !waiting,
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Text(
                when {
                    working -> stringResource(R.string.remove_working)
                    waiting -> pluralStringResource(R.plurals.unlock_try_again, seconds, seconds)
                    else -> stringResource(R.string.remove_submit)
                },
            )
        }
    }
}

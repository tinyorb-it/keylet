package app.tuck.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.tuck.AppModel
import app.tuck.BiometricController
import app.tuck.R
import app.tuck.platform.BiometricAvailability
import app.tuck.ui.PasswordField
import app.tuck.ui.TuckTokens
import kotlinx.coroutines.launch

/** Settings: the fingerprint switch (or a hint when no fingerprint is enrolled). Turning on asks for the password. */
@Composable
internal fun BiometricSection(model: AppModel, biometric: BiometricController) {
    val enabled by biometric.enabled.collectAsStateWithLifecycle()
    val availability = remember(enabled) { biometric.availability() }
    var asking by remember { mutableStateOf(false) }
    if (availability == BiometricAvailability.Unavailable && !enabled) return

    Section(stringResource(R.string.bio_settings_title)) {
        when {
            availability == BiometricAvailability.NoneEnrolled && !enabled ->
                BodyText(stringResource(R.string.bio_settings_none_enrolled))
            else -> {
                val label = stringResource(R.string.bio_settings_switch)
                Row(
                    Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .toggleable(value = enabled, role = Role.Switch, onValueChange = { on ->
                            if (on) asking = true else biometric.disable()
                        }),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(label, style = androidx.compose.material3.MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                    Switch(checked = enabled, onCheckedChange = null)
                }
                BodyText(stringResource(R.string.bio_settings_body))
            }
        }
    }
    if (asking) EnableBiometricDialog(model, biometric, onDone = { asking = false })
}

@Composable
private fun EnableBiometricDialog(model: AppModel, biometric: BiometricController, onDone: () -> Unit) {
    var password by remember { mutableStateOf("") }
    var revealed by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
    val working by model.isWorking.collectAsStateWithLifecycle()
    val error by model.errorMessage.collectAsStateWithLifecycle()
    val seconds = lockoutSeconds(model)
    val waiting = seconds > 0
    val scope = rememberCoroutineScope()

    fun submit() {
        if (password.isEmpty() || working || waiting) return
        val pw = password
        password = ""
        failed = false
        scope.launch {
            when (biometric.enable(pw)) {
                BiometricController.EnableOutcome.Enabled -> onDone()
                BiometricController.EnableOutcome.Cancelled -> onDone()
                BiometricController.EnableOutcome.WrongPassword -> {}
                BiometricController.EnableOutcome.Failed -> failed = true
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!working) { model.clearError(); onDone() } },
        title = { Text(stringResource(R.string.bio_enable_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_SM.dp)) {
                BodyText(stringResource(R.string.bio_enable_body))
                PasswordField(
                    value = password, onValueChange = { password = it; model.clearError() },
                    label = stringResource(R.string.unlock_password_label),
                    revealed = revealed, onRevealedChange = { revealed = it },
                    enabled = !working,
                    keyboardActions = androidx.compose.foundation.text.KeyboardActions(onDone = { submit() }),
                )
                error?.let { ErrorText(it) }
                if (waiting) ErrorText(AppModel.lockoutMessage(seconds), live = false)
                if (failed) ErrorText(stringResource(R.string.bio_enable_failed))
            }
        },
        confirmButton = {
            TextButton(onClick = ::submit, enabled = password.isNotEmpty() && !working && !waiting, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.bio_enable_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = { model.clearError(); onDone() }, enabled = !working, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

/** After a stale wrap was dropped (password changed, new enrolment): offer once to seal it again. */
@Composable
internal fun ReEnableBiometricDialog(biometric: BiometricController) {
    val offer by biometric.reEnableOffer.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    if (!offer) return
    AlertDialog(
        onDismissRequest = { biometric.dismissReEnable() },
        title = { Text(stringResource(R.string.bio_reenable_title)) },
        text = { BodyText(stringResource(R.string.bio_reenable_body)) },
        confirmButton = {
            TextButton(onClick = { scope.launch { biometric.reEnable() } }, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.bio_reenable_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = { biometric.dismissReEnable() }, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.bio_reenable_dismiss))
            }
        },
    )
}

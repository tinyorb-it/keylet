package app.tuck.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.tuck.AppModel
import app.tuck.R
import app.tuck.core.ffi.RecoveryKitCheck
import app.tuck.core.ffi.checkRecoveryKit
import app.tuck.data.RecoveryKitText
import app.tuck.policy.MasterPasswordCheck
import app.tuck.ui.PasswordField
import app.tuck.ui.StrengthMeter
import app.tuck.ui.TuckTheme
import app.tuck.ui.TuckTokens
import kotlinx.coroutines.launch

private enum class RecoveryStep { Kit, Password, Done, NewKit }

/** "Forgot your password?": type the Recovery Kit, choose a new password, then offer a fresh kit. */
@Composable
fun RecoveryScreen(model: AppModel, strengthScore: (String) -> Int, onClose: () -> Unit) {
    var step by remember { mutableStateOf(RecoveryStep.Kit) }
    var kitText by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var revealed by remember { mutableStateOf(false) }
    var newKit by remember { mutableStateOf<String?>(null) }
    var makingKit by remember { mutableStateOf(false) }
    var kitError by remember { mutableStateOf<String?>(null) }
    val working by model.isWorking.collectAsStateWithLifecycle()
    val error by model.errorMessage.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val check = remember(password, confirmation) { MasterPasswordCheck(password, confirmation, strengthScore) }
    val kitCheck = remember(kitText) { checkRecoveryKit(RecoveryKitText.normalized(kitText)) }

    fun clear() { kitText = ""; password = ""; confirmation = "" }

    fun recover() {
        val kit = kitText
        val pw = password
        scope.launch {
            if (model.recover(kit, pw)) {
                clear()
                step = RecoveryStep.Done
            } else {
                password = ""; confirmation = ""
                step = RecoveryStep.Kit
            }
        }
    }

    // Once the new password is set the session is held, so back must not leave this flow before it is finished.
    androidx.activity.compose.BackHandler {
        when (step) {
            RecoveryStep.Kit -> { clear(); onClose() }
            RecoveryStep.Password -> if (!working) step = RecoveryStep.Kit
            else -> {}
        }
    }

    AuthScaffold {
        when (step) {
            RecoveryStep.Kit -> {
                Heading(stringResource(R.string.recovery_title))
                BodyText(stringResource(R.string.recovery_body))
                OutlinedTextField(
                    value = kitText,
                    onValueChange = { kitText = RecoveryKitText.formatted(it); model.clearError() },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.recovery_kit_label)) },
                    textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace),
                    keyboardOptions = KeyboardOptions(
                        capitalization = KeyboardCapitalization.Characters,
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Password,
                    ),
                )
                val err = error
                if (err != null) {
                    ErrorText(err)
                } else {
                    when (val c = kitCheck) {
                        RecoveryKitCheck.Valid -> Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Check, contentDescription = null, tint = TuckTheme.extra.ok, modifier = Modifier.padding(end = 6.dp))
                            Text(stringResource(R.string.recovery_valid), style = MaterialTheme.typography.bodyMedium, color = TuckTheme.extra.ok)
                        }
                        RecoveryKitCheck.Incomplete ->
                            BodyText(stringResource(R.string.recovery_incomplete, RecoveryKitText.SYMBOL_COUNT, RecoveryKitText.EXAMPLE))
                        is RecoveryKitCheck.BadCharacter ->
                            WarnText(stringResource(R.string.recovery_bad_char, c.position.toInt() + 1))
                        RecoveryKitCheck.BadChecksum -> WarnText(stringResource(R.string.recovery_bad_checksum))
                        RecoveryKitCheck.TooLong -> WarnText(stringResource(R.string.recovery_too_long, RecoveryKitText.SYMBOL_COUNT))
                    }
                }
                Button(
                    onClick = { step = RecoveryStep.Password },
                    enabled = kitCheck == RecoveryKitCheck.Valid,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(R.string.continue_label)) }
                OutlinedButton(onClick = { clear(); onClose() }, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.back))
                }
            }

            RecoveryStep.Password -> {
                Heading(stringResource(R.string.recovery_new_title))
                BodyText(stringResource(R.string.recovery_new_body))
                PasswordField(
                    value = password, onValueChange = { password = it; model.clearError() },
                    label = stringResource(R.string.recovery_new_label),
                    revealed = revealed, onRevealedChange = { revealed = it },
                    enabled = !working, imeAction = androidx.compose.ui.text.input.ImeAction.Next,
                )
                if (password.isNotEmpty()) {
                    StrengthMeter(check.score)
                    check.blockingMessage(confirming = false)?.let { WarnText(it) }
                }
                PasswordField(
                    value = confirmation, onValueChange = { confirmation = it; model.clearError() },
                    label = stringResource(R.string.recovery_confirm_label),
                    revealed = revealed, onRevealedChange = { revealed = it },
                    enabled = !working,
                    isError = confirmation.isNotEmpty() && !check.matchesConfirmation,
                    supportingText = if (confirmation.isNotEmpty() && !check.matchesConfirmation) stringResource(R.string.password_mismatch) else null,
                )
                error?.let { ErrorText(it) }
                if (working) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_MD.dp)) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 3.dp)
                        Text(stringResource(R.string.unlock_working), style = MaterialTheme.typography.bodyMedium)
                    }
                }
                Button(onClick = ::recover, enabled = check.isAcceptable && !working, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.recovery_set))
                }
                OutlinedButton(onClick = { step = RecoveryStep.Kit }, enabled = !working, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.back))
                }
            }

            RecoveryStep.Done -> {
                Icon(
                    Icons.Filled.Check, contentDescription = null, tint = TuckTheme.extra.ok,
                    modifier = Modifier.size(40.dp),
                )
                Heading(stringResource(R.string.recovery_done_title))
                BodyText(stringResource(R.string.recovery_done_body))
                BodyText(stringResource(R.string.recovery_done_kit))
                (kitError ?: error)?.let { ErrorText(it) }
                Button(
                    onClick = {
                        makingKit = true
                        kitError = null
                        scope.launch {
                            val kit = model.beginRecoveryRotation(null)
                            makingKit = false
                            if (kit != null) { newKit = kit; step = RecoveryStep.NewKit }
                        }
                    },
                    enabled = !makingKit,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(R.string.recovery_make_kit)) }
                OutlinedButton(
                    onClick = { scope.launch { model.completeRecovery() } },
                    enabled = !makingKit,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(R.string.recovery_not_now)) }
            }

            RecoveryStep.NewKit -> {
                kitError?.let { ErrorText(it) }
                newKit?.let { kit ->
                    KitFlow(
                        kit = kit,
                        replacing = true,
                        onFinish = {
                            scope.launch {
                                if (model.commitRecoveryRotation()) model.completeRecovery()
                                else kitError = model.errorMessage.value
                            }
                        },
                        onSkip = {
                            scope.launch {
                                model.cancelRecoveryRotation()
                                model.completeRecovery()
                            }
                        },
                    )
                }
            }
        }
    }
}

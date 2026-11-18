package app.tuck.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.tuck.AppModel
import app.tuck.R
import app.tuck.core.ffi.PasswordChangeReport
import app.tuck.policy.MasterPasswordCheck
import app.tuck.policy.PasswordChangeCopy
import app.tuck.ui.PasswordField
import app.tuck.ui.StrengthMeter
import app.tuck.ui.TuckTheme
import app.tuck.ui.TuckTokens
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Seconds left on the password back-off, ticking while it is active; 0 when free to try. */
@Composable
internal fun lockoutSeconds(model: AppModel): Int {
    val lockedUntil by model.lockedOutUntil.collectAsStateWithLifecycle()
    var remainingMs by remember { mutableLongStateOf(model.remainingLockoutMs()) }
    LaunchedEffect(lockedUntil) {
        while (true) {
            remainingMs = model.remainingLockoutMs()
            if (remainingMs <= 0) break
            delay(250)
        }
    }
    return ((remainingMs + 999) / 1000).toInt()
}

/** Settings > Change password: current password, then a new one under the master-password policy. */
@Composable
fun ChangePasswordScreen(model: AppModel, strengthScore: (String) -> Int, onBack: () -> Unit) {
    var old by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var revealed by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf<PasswordChangeReport?>(null) }
    val working by model.isWorking.collectAsStateWithLifecycle()
    val error by model.errorMessage.collectAsStateWithLifecycle()
    val canEdit by model.canEdit.collectAsStateWithLifecycle()
    val seconds = lockoutSeconds(model)
    val waiting = seconds > 0
    val scope = rememberCoroutineScope()
    val check = remember(new, confirmation) { MasterPasswordCheck(new, confirmation, strengthScore) }
    val sameAsOld = new.isNotEmpty() && new == old
    val canSubmit = old.isNotEmpty() && check.isAcceptable && !sameAsOld && !working && !waiting

    LaunchedEffect(Unit) { model.clearError() }
    DisposableEffect(Unit) { onDispose { old = ""; new = ""; confirmation = "" } }

    fun submit() {
        if (!canSubmit) return
        val (o, n) = old to new
        scope.launch {
            val result = model.changePassword(o, n)
            if (result != null) {
                old = ""; new = ""; confirmation = ""
                report = result
            } else {
                old = ""
            }
        }
    }

    SubScreen(stringResource(R.string.chpw_title), onBack) {
        val done = report
        if (done != null) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_SM.dp)) {
                Icon(Icons.Filled.Check, contentDescription = null, tint = TuckTheme.extra.ok)
                Heading(stringResource(R.string.chpw_done_title))
            }
            Text(
                PasswordChangeCopy.summary(done.sent, done.delivered.toInt(), done.skipped.toInt()),
                style = MaterialTheme.typography.bodyLarge,
            )
            Button(onClick = onBack, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text(stringResource(R.string.done)) }
        } else {
            PasswordField(
                value = old, onValueChange = { old = it; model.clearError() },
                label = stringResource(R.string.chpw_old),
                revealed = revealed, onRevealedChange = { revealed = it },
                enabled = !working, imeAction = ImeAction.Next,
            )
            error?.let { ErrorText(it) }
            if (waiting) ErrorText(AppModel.lockoutMessage(seconds), live = false)

            PasswordField(
                value = new, onValueChange = { new = it },
                label = stringResource(R.string.chpw_new),
                revealed = revealed, onRevealedChange = { revealed = it },
                enabled = !working, imeAction = ImeAction.Next,
            )
            if (new.isNotEmpty()) {
                StrengthMeter(check.score)
                check.blockingMessage(confirming = false)?.let { WarnText(it) }
            }
            PasswordField(
                value = confirmation, onValueChange = { confirmation = it },
                label = stringResource(R.string.chpw_confirm),
                revealed = revealed, onRevealedChange = { revealed = it },
                enabled = !working,
                isError = check.showsMismatch,
                supportingText = if (check.showsMismatch) stringResource(R.string.password_mismatch) else null,
                keyboardActions = androidx.compose.foundation.text.KeyboardActions(onDone = { submit() }),
            )
            if (sameAsOld) WarnText(stringResource(R.string.chpw_same))
            BodyText(stringResource(if (canEdit) R.string.chpw_before_note else R.string.chpw_read_only_note))

            if (working) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_MD.dp)) {
                    CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 3.dp)
                    Text(stringResource(R.string.chpw_working), style = MaterialTheme.typography.bodyMedium)
                }
            }
            Button(onClick = ::submit, enabled = canSubmit, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(
                    if (waiting) pluralStringResource(R.plurals.unlock_try_again, seconds, seconds)
                    else stringResource(R.string.chpw_submit),
                )
            }
            OutlinedButton(onClick = onBack, enabled = !working, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(stringResource(R.string.cancel))
            }
        }
    }
}

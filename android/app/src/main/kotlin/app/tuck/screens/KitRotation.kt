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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.text.KeyboardActions
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.tuck.AppModel
import app.tuck.R
import app.tuck.ui.PasswordField
import app.tuck.ui.TuckTheme
import app.tuck.ui.TuckTokens
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private sealed interface KitStage {
    data object Password : KitStage
    data object Warning : KitStage
    data object Working : KitStage
    class Kit(val text: String) : KitStage
    data object Committing : KitStage
    data object Done : KitStage
    class Failed(val message: String) : KitStage
}

/**
 * Make (or first set up) a Recovery Kit from Settings. Order, as on Apple: master password, a warning that the
 * old kit stops working, the new kit (not stored yet), type a group back, then it is stored. Leaving at any point
 * before the last step drops the pending kit, so the current one keeps working. The core needs the master
 * password to re-seal the vault's admin key, so it is always asked for here, even inside the 120 s recent-auth
 * window.
 */
@Composable
fun KitRotationScreen(model: AppModel, onBack: () -> Unit) {
    val hasRecovery by model.hasRecovery.collectAsStateWithLifecycle()
    val replacing = remember { hasRecovery }
    var stage by remember { mutableStateOf<KitStage>(KitStage.Password) }
    var password by remember { mutableStateOf("") }
    var revealed by remember { mutableStateOf(false) }
    var verified by remember { mutableStateOf<String?>(null) }
    var commitError by remember { mutableStateOf<String?>(null) }
    var hasPending by remember { mutableStateOf(false) }
    val working by model.isWorking.collectAsStateWithLifecycle()
    val error by model.errorMessage.collectAsStateWithLifecycle()
    val seconds = lockoutSeconds(model)
    val waiting = seconds > 0
    val scope = rememberCoroutineScope()

    // Whatever the exit (back, cancel, lock), an unconfirmed kit is dropped.
    val pendingNow = rememberUpdatedFlag { hasPending }
    DisposableEffect(Unit) {
        onDispose {
            password = ""; verified = null
            if (pendingNow()) CoroutineScope(Dispatchers.Main.immediate).launch { withContext(NonCancellable) { model.cancelRecoveryRotation() } }
        }
    }

    fun cancelAndBack() {
        scope.launch(Dispatchers.Main.immediate) {
            if (hasPending) { hasPending = false; model.cancelRecoveryRotation() }
            onBack()
        }
    }
    BackHandler(enabled = stage is KitStage.Committing || stage is KitStage.Working) {}
    BackHandler(enabled = stage !is KitStage.Committing && stage !is KitStage.Working) { cancelAndBack() }

    fun begin() {
        stage = KitStage.Working
        val pw = verified
        scope.launch {
            val kit = model.beginRecoveryRotation(pw)
            verified = null
            if (kit != null) { hasPending = true; stage = KitStage.Kit(kit) }
            else stage = KitStage.Failed(model.errorMessage.value ?: "")
        }
    }

    fun submitPassword() {
        if (password.isEmpty() || working || waiting) return
        val pw = password
        scope.launch {
            if (model.verifyPassword(pw)) {
                verified = pw
                password = ""
                if (replacing) stage = KitStage.Warning else begin()
            } else {
                password = ""
            }
        }
    }

    val title = stringResource(if (replacing) R.string.rot_title_replace else R.string.rot_title_setup)
    SubScreen(title, onBack = { if (!working && stage !is KitStage.Committing) cancelAndBack() }) {
        when (val s = stage) {
            KitStage.Password -> {
                BodyText(stringResource(R.string.rot_password_body))
                PasswordField(
                    value = password, onValueChange = { password = it; model.clearError() },
                    label = stringResource(R.string.rot_password_label),
                    revealed = revealed, onRevealedChange = { revealed = it },
                    enabled = !working,
                    keyboardActions = KeyboardActions(onDone = { submitPassword() }),
                )
                error?.let { ErrorText(it) }
                if (waiting) ErrorText(AppModel.lockoutMessage(seconds), live = false)
                Button(
                    onClick = ::submitPassword,
                    enabled = password.isNotEmpty() && !working && !waiting,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    when {
                        waiting -> Text(pluralStringResource(R.plurals.unlock_try_again, seconds, seconds))
                        working -> Text(stringResource(R.string.rot_checking))
                        else -> Text(stringResource(R.string.continue_label))
                    }
                }
                OutlinedButton(onClick = ::cancelAndBack, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text(stringResource(R.string.cancel))
                }
            }

            KitStage.Warning -> {
                Heading(stringResource(R.string.rot_warning_title))
                BodyText(stringResource(R.string.rot_warning_body))
                Button(onClick = ::begin, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text(stringResource(R.string.rot_make))
                }
                OutlinedButton(onClick = ::cancelAndBack, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text(stringResource(R.string.cancel))
                }
            }

            KitStage.Working, KitStage.Committing -> Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_MD.dp),
            ) {
                CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 3.dp)
                Text(
                    stringResource(if (s == KitStage.Committing) R.string.rot_saving else R.string.rot_making),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }

            is KitStage.Kit -> {
                commitError?.let { ErrorText(it.ifEmpty { stringResource(R.string.rot_commit_failed) }) }
                KitFlow(
                    kit = s.text,
                    replacing = replacing,
                    onFinish = {
                        stage = KitStage.Committing
                        commitError = null
                        scope.launch {
                            if (model.commitRecoveryRotation()) {
                                hasPending = false
                                stage = KitStage.Done
                            } else {
                                commitError = model.errorMessage.value ?: ""
                                stage = s
                            }
                        }
                    },
                    onSkip = ::cancelAndBack,
                )
            }

            KitStage.Done -> {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_SM.dp)) {
                    Icon(Icons.Filled.Check, contentDescription = null, tint = TuckTheme.extra.ok)
                    Text(
                        stringResource(if (replacing) R.string.rot_done_replace else R.string.rot_done_setup),
                        style = MaterialTheme.typography.bodyLarge,
                        color = TuckTheme.extra.ok,
                    )
                }
                Button(onClick = onBack, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text(stringResource(R.string.done)) }
            }

            is KitStage.Failed -> {
                ErrorText(s.message.ifEmpty { stringResource(R.string.rot_failed) })
                OutlinedButton(onClick = ::cancelAndBack, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text(stringResource(R.string.close))
                }
            }
        }
    }
}

@Composable
private fun rememberUpdatedFlag(read: () -> Boolean): () -> Boolean {
    val current = androidx.compose.runtime.rememberUpdatedState(read)
    return { current.value() }
}

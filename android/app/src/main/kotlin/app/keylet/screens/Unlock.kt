package app.keylet.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.foundation.layout.heightIn
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.keylet.BiometricController
import app.keylet.policy.BiometricOffer
import app.keylet.policy.BiometricReason
import kotlinx.coroutines.flow.first
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.AppModel
import app.keylet.R
import app.keylet.ui.PasswordField
import app.keylet.ui.KeyletTokens
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * The master-password prompt with progress and the back-off countdown.
 *
 * [biometric] adds the fingerprint button and prompts once on entry (ADR 0004 section 1).
 */
@Composable
fun UnlockScreen(
    model: AppModel,
    onForgot: () -> Unit,
    biometric: BiometricController? = null,
    showForgot: Boolean = true,
) {
    var password by remember { mutableStateOf("") }
    var revealed by remember { mutableStateOf(false) }
    var showNoKitNote by remember { mutableStateOf(false) }
    val working by model.isWorking.collectAsStateWithLifecycle()
    val error by model.errorMessage.collectAsStateWithLifecycle()
    val lockedUntil by model.lockedOutUntil.collectAsStateWithLifecycle()
    val hasRecovery by model.hasRecovery.collectAsStateWithLifecycle()
    val scope = rememberUiScope()
    val focus = remember { FocusRequester() }

    // Counts down once a second while a back-off is active.
    var remainingMs by remember { mutableLongStateOf(model.remainingLockoutMs()) }
    LaunchedEffect(lockedUntil) {
        while (true) {
            remainingMs = model.remainingLockoutMs()
            if (remainingMs <= 0) break
            delay(250)
        }
    }
    val seconds = ((remainingMs + 999) / 1000).toInt()
    val waiting = seconds > 0

    LaunchedEffect(Unit) { model.refreshRecovery() }

    fun submit() {
        if (password.isEmpty() || working || waiting) return
        val pw = password
        scope.launch { model.unlock(pw) }
    }

    AuthScaffold(centered = true) {
        Icon(
            Icons.Filled.Lock, contentDescription = null,
            modifier = Modifier.size(40.dp).align(Alignment.CenterHorizontally),
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Heading(stringResource(R.string.unlock_title), center = true, modifier = Modifier.fillMaxWidth())
        PasswordField(
            value = password,
            onValueChange = { password = it; model.clearError() },
            label = stringResource(R.string.unlock_password_label),
            revealed = revealed,
            onRevealedChange = { revealed = it },
            enabled = !working,
            modifier = Modifier.focusRequester(focus),
            keyboardActions = KeyboardActions(onDone = { submit() }),
        )
        LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }

        error?.let { ErrorText(it) }
        // Not a live region: it changes every second and would be read out each time.
        if (waiting) ErrorText(AppModel.lockoutMessage(seconds), live = false)

        Button(onClick = ::submit, enabled = password.isNotEmpty() && !working && !waiting, modifier = Modifier.fillMaxWidth()) {
            when {
                waiting -> Text(pluralStringResource(R.plurals.unlock_try_again, seconds, seconds))
                working -> Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp)) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                    Text(stringResource(R.string.unlock_working))
                }
                else -> Text(stringResource(R.string.unlock_button))
            }
        }
        if (biometric != null) BiometricUnlockSection(model, biometric, working || waiting)

        if (showForgot) TextButton(
            onClick = {
                if (hasRecovery) { model.clearError(); password = ""; onForgot() } else showNoKitNote = !showNoKitNote
            },
            enabled = !working,
            modifier = Modifier.align(Alignment.CenterHorizontally),
        ) { Text(stringResource(R.string.unlock_forgot)) }
        if (showForgot && showNoKitNote) BodyText(stringResource(R.string.unlock_no_kit), center = true)
    }
}

/** The fingerprint button, the reason it was turned off, and the single automatic prompt per locked session. */
@Composable
private fun ColumnScope.BiometricUnlockSection(model: AppModel, biometric: BiometricController, busy: Boolean) {
    val scope = rememberUiScope()
    val sessionId by model.sessionId.collectAsStateWithLifecycle()
    val notice by biometric.notice.collectAsStateWithLifecycle()
    val enabled by biometric.enabled.collectAsStateWithLifecycle()
    val offer = remember(enabled, notice) { biometric.offer() }
    val offered = offer is BiometricOffer.Offered
    val lifecycle = LocalLifecycleOwner.current.lifecycle

    fun prompt() { scope.launch { biometric.unlock() } }

    // Prompts once each time the Locked phase is entered, once the screen is in front (a prompt can't show in the
    // background); a cancel is not retried.
    LaunchedEffect(sessionId, offered) {
        if (!offered) return@LaunchedEffect
        lifecycle.currentStateFlow.first { it.isAtLeast(Lifecycle.State.RESUMED) }
        if (biometric.takeAutoPrompt(sessionId)) biometric.unlock()
    }

    val message = when (notice) {
        BiometricController.Notice.PasswordChanged -> R.string.bio_notice_password_changed
        BiometricController.Notice.EnrollmentChanged -> R.string.bio_notice_enrollment
        BiometricController.Notice.Reset -> R.string.bio_notice_reset
        BiometricController.Notice.LockedOut -> R.string.bio_notice_lockout
        null -> if (offer is BiometricOffer.Withheld && offer.reason == BiometricReason.PasswordDue) R.string.bio_notice_due else null
    }
    message?.let { BodyText(stringResource(it), center = true, modifier = Modifier.fillMaxWidth()) }
    if (offered) {
        OutlinedButton(
            onClick = ::prompt, enabled = !busy,
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) { Text(stringResource(R.string.bio_unlock_button)) }
    }
}

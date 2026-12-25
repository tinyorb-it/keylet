package app.keylet.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.AppModel
import app.keylet.R
import app.keylet.core.ffi.PassphraseOptions
import app.keylet.core.ffi.generatePassphrase
import app.keylet.pairing.JoinStep
import app.keylet.policy.MasterPasswordCheck
import app.keylet.ui.PasswordField
import app.keylet.ui.StrengthMeter
import app.keylet.ui.KeyletTokens
import kotlinx.coroutines.launch

/** First run: welcome, then choose a master password or join another device's vault. The kit step is [OnboardingKit]. */
@Composable
fun OnboardingScreen(model: AppModel, strengthScore: (String) -> Int) {
    var creating by remember { mutableStateOf(false) }
    // A pairing outlives the screen (the model keeps it), so a recreated activity goes back to it.
    var joining by remember {
        val step = model.joinModel?.step?.value
        mutableStateOf(step != null && step !is JoinStep.EnterCode && step != JoinStep.Cancelled)
    }
    val setupError by model.setupError.collectAsStateWithLifecycle()
    val join = model.joinModel
    when {
        joining && join != null -> JoinVaultScreen(join, onClose = { joining = false })
        creating -> CreatePassword(model, strengthScore, onBack = { creating = false })
        else -> Welcome(
            setupError = setupError,
            onStart = { creating = true },
            onJoin = { model.joinModel?.let { it.restart(); joining = true } },
        )
    }
}

@Composable
private fun Welcome(setupError: String?, onStart: () -> Unit, onJoin: () -> Unit) {
    AuthScaffold(centered = true) {
        Icon(
            Icons.Filled.Lock, contentDescription = null,
            modifier = Modifier.size(48.dp).align(Alignment.CenterHorizontally),
            tint = MaterialTheme.colorScheme.primary,
        )
        Heading(stringResource(R.string.onboarding_welcome_title), center = true)
        BodyText(stringResource(R.string.onboarding_welcome_body), center = true)
        BodyText(stringResource(R.string.onboarding_welcome_honest), center = true)
        Button(onClick = onStart, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.onboarding_get_started)) }
        OutlinedButton(onClick = onJoin, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.onboarding_join)) }
        setupError?.let { ErrorText(it) }
    }
}

@Composable
private fun CreatePassword(model: AppModel, strengthScore: (String) -> Int, onBack: () -> Unit) {
    // Typed secrets live in plain remember (never saved state) and are cleared once the vault exists.
    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var revealed by remember { mutableStateOf(false) }
    val working by model.isWorking.collectAsStateWithLifecycle()
    val error by model.errorMessage.collectAsStateWithLifecycle()
    val scope = rememberUiScope()
    val check = remember(password, confirmation) { MasterPasswordCheck(password, confirmation, strengthScore) }

    fun create() {
        if (!check.isAcceptable || working) return
        val pw = password
        scope.launch {
            if (model.createVault(pw)) { password = ""; confirmation = "" }
        }
    }

    AuthScaffold {
        Heading(stringResource(R.string.onboarding_choose_title))
        BodyText(stringResource(R.string.onboarding_choose_body))
        PasswordField(
            value = password,
            onValueChange = { password = it; model.clearError() },
            label = stringResource(R.string.onboarding_password_label),
            revealed = revealed,
            onRevealedChange = { revealed = it },
            enabled = !working,
            imeAction = ImeAction.Next,
        )
        if (password.isNotEmpty()) {
            StrengthMeter(check.score)
            check.blockingMessage(confirming = false)?.let { WarnText(it) }
        }
        TextButton(
            onClick = {
                runCatching { generatePassphrase(PassphraseOptions(5u, "-", false, false)) }
                    .onSuccess { password = it.text; revealed = true }
            },
            enabled = !working,
        ) { Text(stringResource(R.string.onboarding_suggest)) }
        PasswordField(
            value = confirmation,
            onValueChange = { confirmation = it; model.clearError() },
            label = stringResource(R.string.onboarding_confirm_label),
            revealed = revealed,
            onRevealedChange = { revealed = it },
            enabled = !working,
            isError = check.showsMismatch,
            keyboardActions = KeyboardActions(onDone = { create() }),
            supportingText = if (check.showsMismatch) stringResource(R.string.password_mismatch) else null,
        )
        error?.let { ErrorText(it) }
        if (working) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp)) {
                CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 3.dp)
                Text(stringResource(R.string.onboarding_creating), style = MaterialTheme.typography.bodyMedium)
            }
        }
        Button(onClick = ::create, enabled = check.isAcceptable && !working, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.onboarding_create))
        }
        OutlinedButton(onClick = onBack, enabled = !working, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.back))
        }
    }
}

/** The one-time Recovery Kit step, shown while the phase is Onboarding. */
@Composable
fun OnboardingKit(model: AppModel, kit: String) {
    val scope = rememberUiScope()
    AuthScaffold {
        KitFlow(
            kit = kit,
            replacing = false,
            onFinish = { scope.launch { model.completeOnboarding() } },
            onSkip = { scope.launch { model.completeOnboarding() } },
        )
    }
}

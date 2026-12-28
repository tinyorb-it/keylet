package app.keylet.screens

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.AppModel
import app.keylet.R
import app.keylet.pairing.SponsorModel
import app.keylet.pairing.SponsorStep
import app.keylet.pairing.needsLocalNetworkPermission
import app.keylet.ui.KeyletTokens
import app.keylet.ui.PasswordField

private tailrec fun Context.activity(): Activity? =
    this as? Activity ?: (this as? ContextWrapper)?.baseContext?.activity()

/** Devices > Add a device (ADR 0004 section 9), driven by [SponsorModel.step]. */
@Composable
fun AddDeviceScreen(model: AppModel, onBack: () -> Unit) {
    val sponsor = remember { model.sponsorModel } ?: return
    val context = LocalContext.current
    val view = LocalView.current
    val step by sponsor.step.collectAsStateWithLifecycle()
    var asked by rememberSaveable { mutableStateOf(false) }  // the tap that opened this screen is used up
    var entered by rememberSaveable { mutableStateOf(false) }
    var networkRefused by remember { mutableStateOf(false) }
    val left = remember { booleanArrayOf(false) }  // cancelled on the way out already

    fun enter() {
        networkRefused = false
        entered = true
        sponsor.enter()
    }

    val askNetwork = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        if (allowed) enter() else networkRefused = true
    }

    fun open() {
        val granted = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_LOCAL_NETWORK) ==
            PackageManager.PERMISSION_GRANTED
        if (needsLocalNetworkPermission(Build.VERSION.SDK_INT, granted)) {
            networkRefused = false
            askNetwork.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
        } else {
            enter()
        }
    }

    fun close() {
        left[0] = true
        sponsor.cancel()
        onBack()
    }

    // A device that is being added must be heard out: stop, but stay until the step settles.
    fun leave() = when (sponsor.step.value) {
        SponsorStep.Adding, SponsorStep.Sending -> sponsor.cancel()
        SponsorStep.Stopping -> {}
        else -> close()
    }

    // A code only ever appears after a tap, never because the screen was restored.
    LaunchedEffect(Unit) {
        when {
            !asked -> { asked = true; open() }
            // Never got the network permission: offer Try Again, even if it was allowed in Settings since.
            !entered -> networkRefused = true
            // Idle again: the app was restarted since. Back to Devices.
            sponsor.step.value == SponsorStep.Idle -> close()
        }
    }
    // Left some other way.
    DisposableEffect(Unit) {
        onDispose { if (!left[0] && context.activity()?.isChangingConfigurations != true) sponsor.cancel() }
    }
    val keepOn = when (step) {
        SponsorStep.Opening, is SponsorStep.Code, is SponsorStep.Confirm, SponsorStep.Adding, SponsorStep.Sending -> true
        else -> false
    }
    DisposableEffect(keepOn) {
        if (keepOn) view.keepScreenOn = true
        onDispose { view.keepScreenOn = false }
    }
    BackHandler { leave() }

    // A new scroll position and focus for every step.
    key(step.javaClass) {
        SubScreen(stringResource(R.string.devices_add), onBack = { leave() }) {
            when (val now = step) {
                SponsorStep.Idle -> if (networkRefused) {
                    ErrorText(stringResource(R.string.add_network_refused))
                    WideButton(stringResource(R.string.join_retry)) { open() }
                    WideOutlinedButton(stringResource(R.string.add_close), ::close)
                }

                SponsorStep.Opening -> Progress(stringResource(R.string.add_opening))

                is SponsorStep.Code -> {
                    StepHeading(stringResource(if (now.qr != null) R.string.add_code_title else R.string.add_code_title_words))
                    val qr = now.qr
                    if (qr != null) {
                        BodyText(stringResource(R.string.add_scan))
                        QrCode(qr)
                    }
                    BodyText(stringResource(if (qr != null) R.string.add_words_intro else R.string.add_words_only))
                    // Plain text: not selectable, and nothing here copies.
                    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                        now.words.split(' ', '-').filter { it.isNotEmpty() }.forEachIndexed { index, word ->
                            Text(
                                stringResource(R.string.add_word, index + 1, word),
                                modifier = Modifier.testTag("add.word"),
                                style = MaterialTheme.typography.headlineSmall,
                            )
                        }
                    }
                    BodyText(stringResource(R.string.add_same_network))
                    BodyText(stringResource(R.string.add_waiting))
                }

                is SponsorStep.Confirm -> Confirm(model, sponsor, now)

                SponsorStep.Adding -> Progress(stringResource(R.string.add_adding))
                SponsorStep.Sending -> Progress(stringResource(R.string.add_sending))
                SponsorStep.Stopping -> Progress(stringResource(R.string.add_stopping))

                SponsorStep.Done -> {
                    StepHeading(stringResource(R.string.add_done_title))
                    BodyText(stringResource(R.string.add_done_body))
                    BodyText(stringResource(R.string.join_no_sync))
                    WideButton(stringResource(R.string.done), ::close)
                }

                is SponsorStep.Failed -> {
                    StepHeading(stringResource(R.string.add_failed_title))
                    ErrorText(now.message)
                    WideButton(stringResource(R.string.join_retry)) { sponsor.start() }
                    WideOutlinedButton(stringResource(R.string.add_close), ::close)
                }

                is SponsorStep.Unfinished -> {
                    StepHeading(stringResource(R.string.add_unfinished_title))
                    ErrorText(now.message)
                    WideButton(stringResource(R.string.devices_title), ::close)
                    WideOutlinedButton(stringResource(R.string.join_retry)) { sponsor.start() }
                }
            }
        }
    }
}

/** The pictures to compare, and the master password that lets the new device in. */
@Composable
private fun Confirm(model: AppModel, sponsor: SponsorModel, step: SponsorStep.Confirm) {
    var password by remember(step.sas) { mutableStateOf("") }  // never saveable
    var revealed by remember(step.sas) { mutableStateOf(false) }
    val focusManager = LocalFocusManager.current
    val seconds = lockoutSeconds(model)
    val waiting = seconds > 0

    StepHeading(
        step.peer?.let { stringResource(R.string.add_confirm_named, it) } ?: stringResource(R.string.add_confirm_title),
    )
    Pictures(step.sas)
    BodyText(stringResource(R.string.add_confirm_intro))
    WarnText(stringResource(R.string.join_confirm_note))
    PasswordField(
        value = password,
        onValueChange = { password = it },
        label = stringResource(R.string.unlock_password_label),
        revealed = revealed,
        onRevealedChange = { revealed = it },
        isError = step.error != null,
        // Done only closes the keyboard: submitting would say that the pictures match.
        keyboardActions = KeyboardActions(onDone = { focusManager.clearFocus() }),
    )
    step.error?.let { ErrorText(it) }
    if (waiting) ErrorText(AppModel.lockoutMessage(seconds), live = false)
    Button(
        onClick = {
            val typed = password
            password = ""
            sponsor.submit(step, typed)
        },
        enabled = password.isNotEmpty() && !waiting,
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Text(
            if (waiting) pluralStringResource(R.plurals.unlock_try_again, seconds, seconds)
            else stringResource(R.string.add_match),
        )
    }
    WideOutlinedButton(stringResource(R.string.join_no_match)) { sponsor.theyDontMatch() }
}

@Composable
private fun Progress(text: String) {
    StepHeading(text)
    CircularProgressIndicator(modifier = Modifier.size(32.dp), strokeWidth = 3.dp)
}

@Composable
private fun WideButton(text: String, onClick: () -> Unit) {
    Button(onClick = onClick, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text(text) }
}

@Composable
private fun WideOutlinedButton(text: String, onClick: () -> Unit) {
    OutlinedButton(onClick = onClick, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text(text) }
}

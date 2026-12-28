package app.keylet.screens

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.foundation.text.input.clearText
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.R
import app.keylet.pairing.JoinModel
import app.keylet.pairing.JoinStep
import app.keylet.pairing.PAIRING_PICTURE_NAMES
import app.keylet.pairing.QrScanner
import app.keylet.pairing.needsLocalNetworkPermission
import app.keylet.ui.KeyletTokens
import app.keylet.ui.PasswordField

/**
 * Joining the vault of another device (ADR 0004 section 9), shown over onboarding. [onClose] goes back to it.
 * The six words and the password live in plain `remember` only: never saved, never put on the clipboard.
 */
@Composable
fun JoinVaultScreen(join: JoinModel, onClose: () -> Unit) {
    val context = LocalContext.current
    val step by join.step.collectAsStateWithLifecycle()
    val words = remember { TextFieldState() }  // not rememberTextFieldState, which saves the text
    val focusManager = LocalFocusManager.current
    var showWords by remember { mutableStateOf(false) }
    var scanning by remember { mutableStateOf(false) }
    var noCamera by remember { mutableStateOf(false) }
    var cameraRefused by remember { mutableStateOf(false) }
    var networkRefused by remember { mutableStateOf(false) }
    var wrongCode by remember { mutableStateOf(false) }
    val pendingCode = remember { arrayOfNulls<String>(1) }  // held only while the network dialog is up

    fun granted(permission: String) =
        ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED

    val askNetwork = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        val code = pendingCode[0]
        pendingCode[0] = null
        if (!allowed) networkRefused = true else if (code != null) join.submit(code)
    }
    val askCamera = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        if (allowed) scanning = true else { cameraRefused = true; showWords = true }
    }

    fun find(code: String) {
        networkRefused = false
        if (needsLocalNetworkPermission(Build.VERSION.SDK_INT, granted(Manifest.permission.ACCESS_LOCAL_NETWORK))) {
            pendingCode[0] = code
            askNetwork.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
        } else {
            join.submit(code)
        }
    }

    fun findWords() {
        val typed = words.text.toString()
        if (typed.isBlank()) return
        val code = JoinModel.pairingCode(typed)
        if (code == null) {
            join.submit(typed)  // says what is missing; the words stay to be fixed
        } else {
            words.clearText()
            find(code)
        }
    }

    fun scan() {
        wrongCode = false
        cameraRefused = false
        if (granted(Manifest.permission.CAMERA)) scanning = true else askCamera.launch(Manifest.permission.CAMERA)
    }

    // Stays when cancelling left a message to read; cancelling again then closes.
    fun close() {
        words.clearText()
        join.cancel()
        if (join.step.value == JoinStep.Cancelled) onClose()
    }

    // The words never stay on screen once the app is no longer in front. A permission dialog doesn't stop it.
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { words.clearText() }

    // While the vault is being written there is no way back.
    BackHandler { if (step != JoinStep.Joining) close() }
    // Lock or background ended the pairing.
    LaunchedEffect(step) { if (step == JoinStep.Cancelled) onClose() }

    // A new scroll position and focus for every step.
    key(step.javaClass) {
        AuthScaffold {
            when (val now = step) {
                is JoinStep.EnterCode -> {
                    StepHeading(stringResource(R.string.join_title))
                    if (scanning) {
                        BodyText(stringResource(R.string.join_scan_intro))
                        val description = stringResource(R.string.join_camera)
                        QrScanner(
                            onText = { text ->
                                if (scanning) {
                                    val code = JoinModel.scannedCode(text)
                                    if (code == null) {
                                        wrongCode = true
                                    } else {
                                        scanning = false
                                        find(code)
                                    }
                                }
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .aspectRatio(1f)
                                .clearAndSetSemantics { contentDescription = description },
                            onUnavailable = { scanning = false; noCamera = true; showWords = true },
                        )
                        if (wrongCode) ErrorText(stringResource(R.string.join_wrong_qr))
                        BodyText(stringResource(R.string.join_same_network))
                        SecondaryButton(stringResource(R.string.join_use_words)) { scanning = false; showWords = true }
                    } else {
                        BodyText(stringResource(R.string.join_intro))
                        now.error?.let { ErrorText(it) }
                        if (networkRefused) ErrorText(stringResource(R.string.join_network_refused))
                        if (cameraRefused) ErrorText(stringResource(R.string.join_camera_refused))
                        if (showWords || noCamera) {
                            // A secure field shown as plain text: paste works, copy and cut don't.
                            OutlinedSecureTextField(
                                state = words,
                                textObfuscationMode = TextObfuscationMode.Visible,
                                modifier = Modifier.fillMaxWidth(),
                                label = { Text(stringResource(R.string.join_words_label)) },
                                // The password keyboard type keeps the keyboard from learning or correcting.
                                keyboardOptions = KeyboardOptions(
                                    capitalization = KeyboardCapitalization.None,
                                    autoCorrectEnabled = false,
                                    keyboardType = KeyboardType.Password,
                                    imeAction = ImeAction.Go,
                                ),
                                onKeyboardAction = { findWords() },
                            )
                            PrimaryButton(stringResource(R.string.continue_label), enabled = words.text.isNotBlank()) { findWords() }
                        }
                        if (!noCamera) {
                            if (showWords) SecondaryButton(stringResource(R.string.join_scan), onClick = ::scan)
                            else PrimaryButton(stringResource(R.string.join_scan), onClick = ::scan)
                        }
                        if (!showWords && !noCamera) {
                            SecondaryButton(stringResource(R.string.join_use_words)) { showWords = true }
                        }
                        BodyText(stringResource(R.string.join_same_network))
                    }
                    CancelButton(::close)
                }

                JoinStep.Searching -> {
                    StepHeading(stringResource(R.string.join_searching))
                    Spinner()
                    CancelButton(::close)
                }

                is JoinStep.Confirm -> {
                    var password by remember { mutableStateOf("") }
                    var revealed by remember { mutableStateOf(false) }
                    fun submit() {
                        if (password.isEmpty()) return
                        val typed = password
                        password = ""
                        join.submitPassword(typed)
                    }
                    StepHeading(
                        now.peer?.takeIf { it.isNotEmpty() }?.let { stringResource(R.string.join_peer_named, it) }
                            ?: stringResource(R.string.join_peer),
                    )
                    BodyText(stringResource(R.string.join_confirm_intro))
                    Pictures(now.sas)
                    WarnText(stringResource(R.string.join_confirm_note))
                    PasswordField(
                        value = password,
                        onValueChange = { password = it },
                        label = stringResource(R.string.unlock_password_label),
                        revealed = revealed,
                        onRevealedChange = { revealed = it },
                        // Done only closes the keyboard: submitting would say that the pictures match.
                        keyboardActions = KeyboardActions(onDone = { focusManager.clearFocus() }),
                    )
                    BodyText(stringResource(R.string.join_no_sync))
                    PrimaryButton(stringResource(R.string.join_match), enabled = password.isNotEmpty()) { submit() }
                    SecondaryButton(stringResource(R.string.join_no_match)) { join.theyDontMatch() }
                    CancelButton(::close)
                }

                JoinStep.Waiting -> {
                    StepHeading(stringResource(R.string.join_waiting))
                    Spinner()
                    BodyText(stringResource(R.string.join_waiting_note))
                    CancelButton(::close)
                }

                is JoinStep.Password -> {
                    var password by remember { mutableStateOf("") }
                    var revealed by remember { mutableStateOf(false) }
                    fun submit() {
                        if (password.isEmpty()) return
                        val typed = password
                        password = ""
                        join.submitPassword(typed)
                    }
                    StepHeading(stringResource(R.string.join_password_title))
                    BodyText(stringResource(R.string.join_password_intro))
                    PasswordField(
                        value = password,
                        onValueChange = { password = it },
                        label = stringResource(R.string.unlock_password_label),
                        revealed = revealed,
                        onRevealedChange = { revealed = it },
                        isError = now.error != null,
                        keyboardActions = KeyboardActions(onDone = { submit() }),
                    )
                    now.error?.let { ErrorText(it) }
                    BodyText(stringResource(R.string.join_no_sync))
                    PrimaryButton(stringResource(R.string.join_submit), enabled = password.isNotEmpty()) { submit() }
                    CancelButton(::close)
                }

                JoinStep.Joining -> {
                    StepHeading(stringResource(R.string.join_joining))
                    Spinner()
                }

                is JoinStep.Failed -> {
                    StepHeading(stringResource(R.string.join_failed_title))
                    ErrorText(now.message)
                    PrimaryButton(stringResource(R.string.join_retry)) {
                        showWords = false
                        cameraRefused = false
                        networkRefused = false
                        wrongCode = false
                        join.restart()
                    }
                    CancelButton(::close)
                }

                JoinStep.Cancelled -> {}
            }
        }
    }
}

/** The heading of a step, which takes focus when the step appears. */
@Composable
internal fun StepHeading(text: String) {
    val focus = remember { FocusRequester() }
    Heading(text, modifier = Modifier.focusRequester(focus).focusable())
    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }
}

@Composable
private fun PrimaryButton(text: String, enabled: Boolean = true, onClick: () -> Unit) {
    Button(onClick = onClick, enabled = enabled, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text(text) }
}

@Composable
private fun SecondaryButton(text: String, onClick: () -> Unit) {
    OutlinedButton(onClick = onClick, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text(text) }
}

@Composable
private fun CancelButton(onClick: () -> Unit) {
    TextButton(onClick = onClick, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        Text(stringResource(R.string.cancel))
    }
}

@Composable
private fun Spinner() {
    CircularProgressIndicator(modifier = Modifier.size(32.dp), strokeWidth = 3.dp)
}

/** The four pictures to compare, two by two and all the same size, each with its name. */
@Composable
internal fun Pictures(pictures: List<String>) {
    Column(verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp)) {
        pictures.withIndex().chunked(2).forEach { pair ->
            Row(
                Modifier.fillMaxWidth().height(IntrinsicSize.Max),
                horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp),
            ) {
                pair.forEach { (index, picture) ->
                    val name = PAIRING_PICTURE_NAMES[picture] ?: picture
                    val spoken = stringResource(R.string.join_picture, index + 1, name)
                    Surface(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .testTag("join.picture")
                            .clearAndSetSemantics { contentDescription = spoken },
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = MaterialTheme.shapes.medium,
                    ) {
                        Column(
                            Modifier.padding(KeyletTokens.SPACE_MD.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Text(picture, fontSize = 40.sp, lineHeight = 48.sp)
                            Text(name, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
                        }
                    }
                }
            }
        }
    }
}

package app.tuck.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.tuck.AppModel
import app.tuck.R
import app.tuck.core.ffi.LoginInput
import app.tuck.core.ffi.PasswordOptions
import app.tuck.core.ffi.estimateStrength
import app.tuck.core.ffi.generatePassword
import app.tuck.core.ffi.parseOtp
import app.tuck.ui.PasswordField
import app.tuck.ui.StrengthMeter
import app.tuck.ui.TuckTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/** Apple's "standard" generator options. */
private val StandardOptions get() = PasswordOptions(20u, true, true, true, true, false)

private class EditorState {
    var title by mutableStateOf("")
    var username by mutableStateOf("")
    var password by mutableStateOf("")
    val urls = mutableStateListOf("")
    var otp by mutableStateOf("")
    var notes by mutableStateOf("")
    var favorite by mutableStateOf(false)

    /** A comparable snapshot, to tell whether there is anything to discard. */
    fun snapshot() = listOf(title, username, password, urls.toList(), otp, notes, favorite)
}

/** Add ([id] null) or edit a login. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemEditorScreen(model: AppModel, id: String?, onCancel: () -> Unit, onSaved: (String) -> Unit) {
    val state = remember(id) { EditorState() }
    var loaded by remember(id) { mutableStateOf(id == null) }
    var initial by remember(id) { mutableStateOf(state.snapshot()) }
    var loadError by remember(id) { mutableStateOf<String?>(null) }
    var revealed by remember(id) { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var confirmDiscard by remember { mutableStateOf(false) }
    val saveError by model.errorMessage.collectAsStateWithLifecycle()
    var saveFailed by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val couldNotOpen = stringResource(R.string.editor_load_error)

    LaunchedEffect(id) {
        if (id == null) return@LaunchedEffect
        val r = model.login(id)
        if (r == null) { loadError = couldNotOpen; return@LaunchedEffect }
        state.title = r.title; state.username = r.username; state.password = r.password
        state.urls.clear(); state.urls.addAll(r.urls.ifEmpty { listOf("") })
        state.otp = r.totp.orEmpty(); state.notes = r.notes; state.favorite = r.favorite
        initial = state.snapshot()
        loaded = true
    }

    val dirty = loaded && state.snapshot() != initial
    fun cancel() { if (dirty) confirmDiscard = true else onCancel() }
    BackHandler(onBack = ::cancel)

    val trimmedOtp = state.otp.trim()
    val otpInfo = remember(trimmedOtp) { if (trimmedOtp.isEmpty()) null else runCatching { parseOtp(trimmedOtp) }.getOrNull() }
    val otpInvalid = trimmedOtp.isNotEmpty() && otpInfo == null
    val canSave = loaded && state.title.isNotBlank() && !otpInvalid && !saving

    fun save() {
        if (!canSave) return
        saving = true
        saveFailed = false
        val input = LoginInput(
            title = state.title.trim(),
            username = state.username,
            password = state.password,
            urls = state.urls.map { it.trim() }.filter { it.isNotEmpty() },
            notes = state.notes,
            totp = trimmedOtp.ifEmpty { null },
            favorite = state.favorite,
        )
        scope.launch(Dispatchers.Main.immediate) {
            val saved = model.save(input, id)
            saving = false
            if (saved != null) onSaved(saved) else saveFailed = true
        }
    }

    if (confirmDiscard) {
        AlertDialog(
            onDismissRequest = { confirmDiscard = false },
            title = { Text(stringResource(R.string.editor_discard_title)) },
            text = { Text(stringResource(R.string.editor_discard_message)) },
            confirmButton = { TextButton(onClick = { confirmDiscard = false; onCancel() }) { Text(stringResource(R.string.editor_discard)) } },
            dismissButton = { TextButton(onClick = { confirmDiscard = false }) { Text(stringResource(R.string.editor_keep_editing)) } },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        stringResource(if (id == null) R.string.editor_title_new else R.string.editor_title_edit),
                        modifier = Modifier.semantics { heading() },
                    )
                },
                navigationIcon = {
                    IconButton(onClick = ::cancel) {
                        Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.cancel))
                    }
                },
                actions = {
                    TextButton(onClick = ::save, enabled = canSave) {
                        Text(stringResource(if (saving) R.string.editor_saving else R.string.editor_save))
                    }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier
                .padding(padding)
                .fillMaxSize()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = TuckTokens.SPACE_LG.dp, vertical = TuckTokens.SPACE_SM.dp),
            verticalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_MD.dp),
        ) {
            loadError?.let { ErrorText(it) }
            OutlinedTextField(
                value = state.title, onValueChange = { state.title = it },
                label = { Text(stringResource(R.string.editor_title_label)) },
                placeholder = { Text(stringResource(R.string.editor_title_hint)) },
                singleLine = true, modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Words, imeAction = ImeAction.Next),
            )
            OutlinedTextField(
                value = state.username, onValueChange = { state.username = it },
                label = { Text(stringResource(R.string.editor_username_label)) },
                placeholder = { Text(stringResource(R.string.editor_username_hint)) },
                singleLine = true, modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Email, imeAction = ImeAction.Next),
            )
            Column(verticalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_SM.dp)) {
                PasswordField(
                    value = state.password, onValueChange = { state.password = it },
                    label = stringResource(R.string.editor_password_label),
                    revealed = revealed, onRevealedChange = { revealed = it },
                    imeAction = ImeAction.Next,
                )
                TextButton(onClick = {
                    runCatching { generatePassword(StandardOptions) }.onSuccess { state.password = it.text; revealed = true }
                }) {
                    Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
                    Text(stringResource(R.string.editor_generate))
                }
                if (state.password.isNotEmpty()) {
                    val score = remember(state.password) { estimateStrength(state.password).score.toInt() }
                    StrengthMeter(score)
                }
            }

            Text(
                stringResource(R.string.editor_websites), style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            state.urls.forEachIndexed { i, url ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = url, onValueChange = { state.urls[i] = it },
                        label = { Text(stringResource(R.string.editor_website_n, i + 1)) },
                        placeholder = { Text(stringResource(R.string.editor_website_hint)) },
                        singleLine = true, modifier = Modifier.weight(1f),
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next),
                    )
                    if (state.urls.size > 1) {
                        IconButton(onClick = { state.urls.removeAt(i) }) {
                            Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.editor_remove_website, i + 1))
                        }
                    }
                }
            }
            TextButton(onClick = { state.urls.add("") }) {
                Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
                Text(stringResource(R.string.editor_add_website))
            }

            OutlinedTextField(
                value = state.otp, onValueChange = { state.otp = it },
                label = { Text(stringResource(R.string.editor_otp_label)) },
                placeholder = { Text(stringResource(R.string.editor_otp_hint)) },
                singleLine = true, modifier = Modifier.fillMaxWidth(),
                isError = otpInvalid,
                textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace),
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password, imeAction = ImeAction.Next),
                supportingText = when {
                    otpInvalid -> {{ Text(stringResource(R.string.editor_otp_invalid)) }}
                    otpInfo != null -> {{
                        val who = listOfNotNull(otpInfo.issuer, otpInfo.account).filter { it.isNotEmpty() }.joinToString(" · ")
                        Text(stringResource(R.string.editor_otp_summary, who.ifEmpty { stringResource(R.string.editor_otp_valid) }, otpInfo.digits.toInt(), otpInfo.period.toInt()))
                    }}
                    else -> null
                },
            )
            OutlinedTextField(
                value = state.notes, onValueChange = { state.notes = it },
                label = { Text(stringResource(R.string.editor_notes_label)) },
                minLines = 3, modifier = Modifier.fillMaxWidth(),
            )
            val favLabel = stringResource(R.string.editor_favourite)
            Row(
                Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .toggleable(value = state.favorite, role = Role.Switch, onValueChange = { state.favorite = it }),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(favLabel, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Switch(checked = state.favorite, onCheckedChange = null)
            }
            if (saveFailed) (saveError)?.let { ErrorText(it) }
        }
    }
}

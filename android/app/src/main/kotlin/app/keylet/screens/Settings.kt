package app.keylet.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.AppModel
import app.keylet.BiometricController
import app.keylet.BuildConfig
import app.keylet.R
import app.keylet.policy.AutoLockChoices
import app.keylet.policy.ClipboardClearChoices
import app.keylet.policy.SyncServerPolicy
import app.keylet.ui.KeyletTokens
import kotlinx.coroutines.delay

/** A pushed screen with a back arrow and a scrolling, padded column. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SubScreen(title: String, onBack: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title, modifier = Modifier.semantics { heading() }) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                },
            )
        },
    ) { padding ->
        Column(
            Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(KeyletTokens.SPACE_LG.dp),
            verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
            content = content,
        )
    }
}

@Composable
internal fun Section(title: String, content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceContainer, MaterialTheme.shapes.large)
            .padding(KeyletTokens.SPACE_LG.dp),
        verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp),
    ) {
        Text(
            title,
            modifier = Modifier.semantics { heading() },
            style = MaterialTheme.typography.titleMedium,
        )
        content()
    }
}

/** A radio group: each choice is one 48 dp selectable row that wraps at large text. */
@Composable
private fun ChoiceGroup(label: String, choices: List<Int>, labelOf: @Composable (Int) -> String, selected: Int, onSelect: (Int) -> Unit) {
    Section(label) {
        Column(Modifier.selectableGroup()) {
            choices.forEach { value ->
                Row(
                    Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .selectable(selected = value == selected, role = Role.RadioButton, onClick = { onSelect(value) }),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp),
                ) {
                    RadioButton(selected = value == selected, onClick = null)
                    Text(labelOf(value), style = MaterialTheme.typography.bodyLarge)
                }
            }
        }
    }
}

@Composable
fun SettingsTab(
    model: AppModel,
    biometric: BiometricController? = null,
    onChangePassword: () -> Unit,
    onRecoveryKit: () -> Unit,
    onTrash: () -> Unit,
    onDevices: () -> Unit,
) {
    val settings = model.settings
    val autoLock by settings.autoLockMinutesFlow.collectAsStateWithLifecycle()
    val clipboard by settings.clipboardClearSecondsFlow.collectAsStateWithLifecycle()
    val hasRecovery by model.hasRecovery.collectAsStateWithLifecycle()
    val trashed by model.trashedItems.collectAsStateWithLifecycle()

    LaunchedEffect(Unit) { model.refreshRecovery() }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(KeyletTokens.SPACE_LG.dp),
        verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
    ) {
        ChoiceGroup(
            stringResource(R.string.settings_autolock), AutoLockChoices.values,
            labelOf = { if (it == 60) stringResource(R.string.settings_hour) else stringResource(R.string.settings_minutes, it) },
            selected = autoLock,
        ) { settings.autoLockMinutes = it; model.noteActivity() }

        ChoiceGroup(
            stringResource(R.string.settings_clipboard), ClipboardClearChoices.values,
            labelOf = { if (it == 0) stringResource(R.string.settings_never) else stringResource(R.string.settings_seconds, it) },
            selected = clipboard,
        ) { settings.clipboardClearSeconds = it; model.noteActivity() }
        BodyText(stringResource(R.string.settings_clipboard_note))

        Section(stringResource(R.string.settings_password_title)) {
            BodyText(stringResource(R.string.settings_password_body))
            OutlinedButton(onClick = onChangePassword, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(stringResource(R.string.settings_change_password))
            }
        }

        if (biometric != null) BiometricSection(model, biometric)

        AutofillSection()

        Section(stringResource(R.string.devices_title)) {
            BodyText(stringResource(R.string.settings_devices_body))
            OutlinedButton(onClick = onDevices, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(stringResource(R.string.devices_title))
            }
        }

        Section(stringResource(R.string.settings_kit_title)) {
            if (hasRecovery) BodyText(stringResource(R.string.settings_kit_have))
            else WarnText(stringResource(R.string.settings_kit_none))
            OutlinedButton(onClick = onRecoveryKit, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(stringResource(if (hasRecovery) R.string.settings_kit_make else R.string.settings_kit_setup))
            }
        }

        SyncSection(model)

        Section(stringResource(R.string.settings_trash)) {
            BodyText(stringResource(R.string.settings_trash_body))
            OutlinedButton(onClick = onTrash, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(stringResource(R.string.settings_trash_count, trashed.size))
            }
        }

        Section(stringResource(R.string.settings_about)) {
            Text(
                stringResource(R.string.settings_version, BuildConfig.VERSION_NAME),
                style = MaterialTheme.typography.bodyLarge,
            )
        }

        FilledTonalButton(onClick = { model.lock() }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(stringResource(R.string.settings_lock_now))
        }
    }
}

/** The sync server field: checked as you type, saved on confirm. No networking yet, so the status is always Off. */
@Composable
private fun SyncSection(model: AppModel) {
    val saved by model.syncServer.collectAsStateWithLifecycle()
    var draft by remember { mutableStateOf(saved.orEmpty()) }
    var justSaved by remember { mutableStateOf(false) }
    val trimmed = draft.trim()
    val allowed = trimmed.isEmpty() || SyncServerPolicy.isAllowed(trimmed)
    val changed = trimmed != saved.orEmpty()

    LaunchedEffect(justSaved) { if (justSaved) { delay(AppModel.COPY_FLASH_MS); justSaved = false } }

    fun save() {
        if (!allowed || !changed) return
        if (model.setSyncServer(trimmed.ifEmpty { null })) justSaved = true
    }

    Section(stringResource(R.string.settings_sync_title)) {
        OutlinedTextField(
            value = draft,
            onValueChange = { draft = it; justSaved = false },
            modifier = Modifier.fillMaxWidth(),
            label = { Text(stringResource(R.string.settings_sync_label)) },
            placeholder = { Text(stringResource(R.string.settings_sync_hint)) },
            isError = !allowed,
            supportingText = if (!allowed) { { Text(SyncServerPolicy.REJECTION_MESSAGE) } } else null,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { save() }),
        )
        Button(onClick = ::save, enabled = allowed && changed, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text(stringResource(R.string.settings_sync_save))
        }
        if (justSaved) Text(
            stringResource(R.string.settings_sync_saved),
            style = MaterialTheme.typography.bodyMedium,
            color = app.keylet.ui.KeyletTheme.extra.ok,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
        Text(stringResource(R.string.settings_sync_status), style = MaterialTheme.typography.bodyLarge)
        BodyText(stringResource(R.string.settings_sync_later))
    }
}

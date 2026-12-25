package app.keylet.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.AppModel
import app.keylet.R
import app.keylet.core.ffi.ItemSummary
import app.keylet.ui.Monogram
import app.keylet.ui.KeyletTokens
import app.keylet.ui.PasswordField
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.graphics.Color
import kotlinx.coroutines.launch

/** Trashed items, each with Restore and Delete forever (the latter behind a confirm). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun TrashScreen(model: AppModel, onBack: () -> Unit) {
    val trashed by model.trashedItems.collectAsStateWithLifecycle()
    val canEdit by model.canEdit.collectAsStateWithLifecycle()
    var pending by remember { mutableStateOf<ItemSummary?>(null) }
    val scope = rememberUiScope()

    pending?.let { item -> DeleteForeverDialog(model, item.id, onDone = { pending = null }) }

    SubScreen(stringResource(R.string.trash_title), onBack) {
        if (trashed.isEmpty()) {
            Heading(stringResource(R.string.trash_empty_title))
            BodyText(stringResource(R.string.trash_empty_body))
        }
        trashed.forEach { item ->
            Column(
                Modifier.fillMaxWidth().padding(vertical = KeyletTokens.SPACE_XS.dp),
                verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_XS.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
                    modifier = Modifier.semantics(mergeDescendants = true) {},
                ) {
                    Monogram(item.title)
                    Column(Modifier.weight(1f)) {
                        Text(item.title, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        val sub = item.subtitle.ifEmpty { item.primaryHost.orEmpty() }
                        if (sub.isNotEmpty()) {
                            Text(sub, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
                val restoreLabel = stringResource(R.string.trash_restore_item, item.title)
                val deleteLabel = stringResource(R.string.trash_delete_item, item.title)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp)) {
                    TextButton(
                        onClick = { scope.launch { model.restore(item.id) } },
                        enabled = canEdit,
                        modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = restoreLabel },
                    ) { Text(stringResource(R.string.trash_restore)) }
                    TextButton(
                        onClick = { model.clearError(); pending = item },
                        enabled = canEdit,
                        modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = deleteLabel },
                    ) { Text(stringResource(R.string.trash_delete), color = MaterialTheme.colorScheme.error) }
                }
            }
        }
    }
}

/** "Delete forever?": asks for the master password and stays open until it is right or cancelled. */
@Composable
private fun DeleteForeverDialog(model: AppModel, id: String, onDone: () -> Unit) {
    // Never saveable: the password must not end up in saved instance state.
    var password by remember { mutableStateOf("") }
    var revealed by remember { mutableStateOf(false) }
    val working by model.isWorking.collectAsStateWithLifecycle()
    val error by model.errorMessage.collectAsStateWithLifecycle()
    val seconds = lockoutSeconds(model)
    val waiting = seconds > 0
    val scope = rememberUiScope()
    DisposableEffect(Unit) { onDispose { password = "" } }

    fun close() { password = ""; model.clearError(); onDone() }
    fun submit() {
        if (password.isEmpty() || working || waiting) return
        val pw = password
        password = ""
        scope.launch { if (model.deleteForever(id, pw)) close() }
    }

    AlertDialog(
        onDismissRequest = { if (!working) close() },
        title = { Text(stringResource(R.string.trash_delete_title)) },
        text = {
            Column(
                Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp),
            ) {
                BodyText(stringResource(R.string.trash_delete_message))
                PasswordField(
                    value = password, onValueChange = { password = it; model.clearError() },
                    label = stringResource(R.string.unlock_password_label),
                    revealed = revealed, onRevealedChange = { revealed = it },
                    enabled = !working,
                    keyboardActions = KeyboardActions(onDone = { submit() }),
                )
                error?.let { ErrorText(it) }
                if (waiting) ErrorText(AppModel.lockoutMessage(seconds), live = false)
            }
        },
        confirmButton = {
            TextButton(onClick = ::submit, enabled = password.isNotEmpty() && !working && !waiting, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.trash_delete), color = if (password.isNotEmpty() && !working && !waiting) MaterialTheme.colorScheme.error else Color.Unspecified)
            }
        },
        dismissButton = {
            TextButton(onClick = ::close, enabled = !working, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

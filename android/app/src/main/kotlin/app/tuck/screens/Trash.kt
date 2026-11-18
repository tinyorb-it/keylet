package app.tuck.screens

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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.tuck.AppModel
import app.tuck.R
import app.tuck.core.ffi.ItemSummary
import app.tuck.ui.Monogram
import app.tuck.ui.TuckTokens
import kotlinx.coroutines.launch

/** Trashed logins, each with Restore and Delete forever (the latter behind a confirm). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun TrashScreen(model: AppModel, onBack: () -> Unit) {
    val trashed by model.trashedItems.collectAsStateWithLifecycle()
    val canEdit by model.canEdit.collectAsStateWithLifecycle()
    var pending by remember { mutableStateOf<ItemSummary?>(null) }
    val scope = rememberCoroutineScope()

    pending?.let { item ->
        AlertDialog(
            onDismissRequest = { pending = null },
            title = { Text(stringResource(R.string.trash_delete_title)) },
            text = { Text(stringResource(R.string.trash_delete_message)) },
            confirmButton = {
                TextButton(onClick = { pending = null; scope.launch { model.deleteForever(item.id) } }) {
                    Text(stringResource(R.string.trash_delete))
                }
            },
            dismissButton = { TextButton(onClick = { pending = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    SubScreen(stringResource(R.string.trash_title), onBack) {
        if (trashed.isEmpty()) {
            Heading(stringResource(R.string.trash_empty_title))
            BodyText(stringResource(R.string.trash_empty_body))
        }
        trashed.forEach { item ->
            Column(
                Modifier.fillMaxWidth().padding(vertical = TuckTokens.SPACE_XS.dp),
                verticalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_XS.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_MD.dp),
                    modifier = Modifier.semantics(mergeDescendants = true) {},
                ) {
                    Monogram(item.title)
                    Column(Modifier.weight(1f)) {
                        Text(item.title, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        val sub = item.username.ifEmpty { item.primaryHost.orEmpty() }
                        if (sub.isNotEmpty()) {
                            Text(sub, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
                val restoreLabel = stringResource(R.string.trash_restore_item, item.title)
                val deleteLabel = stringResource(R.string.trash_delete_item, item.title)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(TuckTokens.SPACE_SM.dp)) {
                    TextButton(
                        onClick = { scope.launch { model.restore(item.id) } },
                        enabled = canEdit,
                        modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = restoreLabel },
                    ) { Text(stringResource(R.string.trash_restore)) }
                    TextButton(
                        onClick = { pending = item },
                        enabled = canEdit,
                        modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = deleteLabel },
                    ) { Text(stringResource(R.string.trash_delete), color = MaterialTheme.colorScheme.error) }
                }
            }
        }
    }
}

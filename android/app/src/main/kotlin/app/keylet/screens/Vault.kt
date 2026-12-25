package app.keylet.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.AppModel
import app.keylet.R
import app.keylet.core.ffi.ItemSummary
import app.keylet.policy.isLogin
import app.keylet.ui.Monogram
import app.keylet.ui.KeyletTokens
import kotlinx.coroutines.delay

/** The Vault tab: search plus the item list, with empty and empty-search states. */
@Composable
/** [onNew] null hides the add-a-login buttons; [loginsOnly] leaves out other kinds (the autofill picker). */
fun VaultTab(
    model: AppModel,
    onOpen: (String) -> Unit,
    onNew: (() -> Unit)?,
    modifier: Modifier = Modifier,
    loginsOnly: Boolean = false,
) {
    val all by model.items.collectAsStateWithLifecycle()
    val items = if (loginsOnly) all.filter { it.isLogin } else all
    val canEdit by model.canEdit.collectAsStateWithLifecycle()
    var query by remember { mutableStateOf("") }
    // Null until the first search result arrives, so the list does not flash "no match" while it is pending.
    var results by remember { mutableStateOf<List<ItemSummary>?>(null) }
    val searching = query.isNotBlank()

    LaunchedEffect(query, items) {
        if (query.isBlank()) { results = null; return@LaunchedEffect }
        delay(120)
        results = model.search(query)
    }
    val found = results?.filter { !loginsOnly || it.isLogin }
    val shown = if (searching) found ?: items else items

    Column(modifier.fillMaxWidth()) {
        if (items.isNotEmpty() || searching) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth().padding(horizontal = KeyletTokens.SPACE_LG.dp, vertical = KeyletTokens.SPACE_SM.dp),
                label = { Text(stringResource(R.string.vault_search)) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                trailingIcon = {
                    if (query.isNotEmpty()) IconButton(onClick = { query = "" }) {
                        Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.vault_clear_search))
                    }
                },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
            )
        }
        when {
            items.isEmpty() && !searching -> EmptyState(
                title = stringResource(R.string.vault_empty_title),
                body = stringResource(R.string.vault_empty_body),
                actionLabel = if (canEdit && onNew != null) stringResource(R.string.vault_add_first) else null,
                onAction = { onNew?.invoke() },
            )
            shown.isEmpty() -> EmptyState(
                title = stringResource(R.string.vault_no_match_title),
                body = stringResource(R.string.vault_no_match_body, query.trim()),
                actionLabel = if (canEdit && onNew != null) stringResource(R.string.vault_new_login) else null,
                onAction = { onNew?.invoke() },
            )
            else -> LazyColumn(
                contentPadding = PaddingValues(bottom = 96.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                items(shown, key = { it.id }) { item -> ItemRow(item, onClick = { onOpen(item.id) }) }
            }
        }
    }
}

@Composable
private fun EmptyState(title: String, body: String, actionLabel: String?, onAction: () -> Unit) {
    Column(
        Modifier.fillMaxWidth().padding(KeyletTokens.SPACE_XL.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
    ) {
        Heading(title, center = true)
        BodyText(body, center = true)
        if (actionLabel != null) Button(onClick = onAction) { Text(actionLabel) }
    }
}

@Composable
private fun ItemRow(item: ItemSummary, onClick: () -> Unit) {
    val subtitle = item.subtitle.ifEmpty { item.primaryHost.orEmpty() }
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clickable(onClick = onClick)
            .padding(horizontal = KeyletTokens.SPACE_LG.dp, vertical = KeyletTokens.SPACE_SM.dp)
            .semantics(mergeDescendants = true) {},
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
    ) {
        Monogram(item.title)
        Column(Modifier.weight(1f)) {
            Text(item.title, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
            if (subtitle.isNotEmpty()) {
                Text(
                    subtitle, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (item.favorite) {
            Icon(
                Icons.Filled.Star, contentDescription = stringResource(R.string.vault_favourite),
                modifier = Modifier.size(20.dp), tint = MaterialTheme.colorScheme.primary,
            )
        }
    }
}

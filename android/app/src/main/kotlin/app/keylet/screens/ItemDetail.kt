package app.keylet.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import app.keylet.AppModel
import app.keylet.CopyKind
import app.keylet.R
import app.keylet.core.ffi.LoginRecord
import app.keylet.core.ffi.TotpCode
import app.keylet.policy.isLogin
import app.keylet.ui.CopyButton
import app.keylet.ui.FieldRow
import app.keylet.ui.Monogram
import app.keylet.ui.SecretText
import app.keylet.ui.KeyletIcons
import app.keylet.ui.KeyletTokens
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private const val MASK = "••••••••••••"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ItemDetailScreen(model: AppModel, id: String, onBack: () -> Unit, onEdit: () -> Unit) {
    val items by model.items.collectAsStateWithLifecycle()
    val canEdit by model.canEdit.collectAsStateWithLifecycle()
    val lastCopy by model.lastCopy.collectAsStateWithLifecycle()
    val item = items.firstOrNull { it.id == id }
    val otherKind = item?.isLogin == false
    var record by remember(id, item?.modifiedMs) { mutableStateOf<LoginRecord?>(null) }
    var revealed by remember(id) { mutableStateOf(false) }
    var confirmTrash by remember { mutableStateOf(false) }
    var code by remember(id) { mutableStateOf<TotpCode?>(null) }
    var urlCopied by remember { mutableStateOf<String?>(null) }
    val scope = rememberUiScope()
    val lifecycleOwner = LocalLifecycleOwner.current

    LaunchedEffect(id, item?.modifiedMs) { if (item?.isLogin == true) record = model.login(id) }
    // The password never stays on screen once the app is no longer in front.
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { revealed = false }
    // Poll the code once a second, and only while this screen is on screen.
    val hasTotp = item?.isLogin == true && item.hasTotp
    LaunchedEffect(id, hasTotp) {
        if (!hasTotp) return@LaunchedEffect
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                code = model.totp(id)
                delay(1_000)
            }
        }
    }
    LaunchedEffect(urlCopied) { if (urlCopied != null) { delay(AppModel.COPY_FLASH_MS); urlCopied = null } }

    if (confirmTrash) {
        AlertDialog(
            onDismissRequest = { confirmTrash = false },
            title = { Text(stringResource(if (otherKind) R.string.detail_trash_title_item else R.string.detail_trash_title)) },
            text = { Text(stringResource(R.string.detail_trash_message)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmTrash = false
                    scope.launch { model.trash(id); onBack() }
                }) { Text(stringResource(R.string.detail_trash_confirm)) }
            },
            dismissButton = { TextButton(onClick = { confirmTrash = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {},
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                },
                actions = {
                    if (!otherKind) {
                        IconButton(onClick = onEdit, enabled = canEdit) {
                            Icon(Icons.Filled.Edit, contentDescription = stringResource(R.string.detail_edit))
                        }
                    }
                    IconButton(onClick = { confirmTrash = true }, enabled = canEdit) {
                        Icon(Icons.Filled.Delete, contentDescription = stringResource(R.string.detail_trash))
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
                .padding(horizontal = KeyletTokens.SPACE_LG.dp, vertical = KeyletTokens.SPACE_SM.dp),
            verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp),
        ) {
            if (item != null) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_LG.dp),
                    modifier = Modifier.padding(bottom = KeyletTokens.SPACE_SM.dp),
                ) {
                    Monogram(item.title, size = 56.dp)
                    Column {
                        Heading(item.title)
                        if (!otherKind) item.primaryHost?.let { BodyText(it) }
                    }
                }
            }
            if (otherKind) BodyText(stringResource(R.string.detail_other_kind))
            val r = record.takeIf { !otherKind }
            if (r != null) {
                if (r.username.isNotEmpty()) {
                    FieldRow(
                        caption = stringResource(R.string.detail_username), value = r.username,
                        actions = {
                            CopyButton(
                                stringResource(R.string.detail_copy_username),
                                copied = lastCopy?.let { it.itemId == id && it.kind == CopyKind.Username } == true,
                                onClick = { scope.launch { model.copy(CopyKind.Username, id) } },
                            )
                        },
                    )
                }
                FieldRow(
                    caption = stringResource(R.string.detail_password),
                    value = if (revealed) r.password else MASK,
                    secret = true,
                    hiddenValue = !revealed,
                    actions = {
                        IconButton(onClick = { revealed = !revealed }) {
                            Icon(
                                if (revealed) KeyletIcons.VisibilityOff else KeyletIcons.Visibility,
                                contentDescription = stringResource(if (revealed) R.string.detail_hide_password else R.string.detail_show_password),
                            )
                        }
                        CopyButton(
                            stringResource(R.string.detail_copy_password),
                            copied = lastCopy?.let { it.itemId == id && it.kind == CopyKind.Password } == true,
                            onClick = { scope.launch { model.copy(CopyKind.Password, id) } },
                        )
                    },
                )
                if (hasTotp) CodeRow(
                    code = code,
                    copied = lastCopy?.let { it.itemId == id && it.kind == CopyKind.Code } == true,
                    onCopy = { scope.launch { model.copy(CopyKind.Code, id) } },
                )
                r.urls.forEach { url ->
                    FieldRow(
                        caption = stringResource(R.string.detail_website), value = url,
                        actions = {
                            CopyButton(
                                stringResource(R.string.detail_copy_website),
                                copied = urlCopied == url,
                                onClick = { model.copyText(url); urlCopied = url },
                            )
                        },
                    )
                }
                if (r.notes.isNotEmpty()) FieldRow(caption = stringResource(R.string.detail_notes), value = r.notes)
            }
        }
    }
}

@Composable
private fun CodeRow(code: TotpCode?, copied: Boolean, onCopy: () -> Unit) {
    val shown = code?.code?.let { c -> if (c.length == 6) "${c.take(3)} ${c.drop(3)}" else c } ?: MASK
    FieldRow(
        caption = stringResource(R.string.detail_code),
        value = shown,
        secret = true,
        actions = {
            CopyButton(stringResource(R.string.detail_copy_code), copied = copied, onClick = onCopy)
        },
    )
    if (code != null) {
        val seconds = code.secondsRemaining.toInt()
        Column(Modifier.fillMaxWidth().padding(horizontal = KeyletTokens.SPACE_MD.dp)) {
            LinearProgressIndicator(
                progress = { (seconds.toFloat() / code.period.toInt().coerceAtLeast(1)).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                pluralStringResource(R.plurals.detail_code_refresh, seconds, seconds),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

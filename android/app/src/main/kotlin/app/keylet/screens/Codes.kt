package app.keylet.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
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
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import app.keylet.AppModel
import app.keylet.CopyKind
import app.keylet.R
import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.TotpCode
import app.keylet.policy.CodeFormat
import app.keylet.policy.isLogin
import app.keylet.ui.Monogram
import app.keylet.ui.SecretText
import app.keylet.ui.KeyletTheme
import app.keylet.ui.KeyletTokens
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Every login with a one-time code, kept fresh once a second while the tab is on screen and the app is started. */
@Composable
fun CodesTab(model: AppModel) {
    val items by model.items.collectAsStateWithLifecycle()
    val lastCopy by model.lastCopy.collectAsStateWithLifecycle()
    val withCodes = remember(items) { items.filter { it.isLogin && it.hasTotp } }
    var codes by remember { mutableStateOf<Map<String, TotpCode>>(emptyMap()) }
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberUiScope()

    // The poll runs only while this tab is composed (hidden tabs leave composition) and the app is STARTED.
    LaunchedEffect(withCodes) {
        if (withCodes.isEmpty()) { codes = emptyMap(); return@LaunchedEffect }
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                val next = HashMap<String, TotpCode>()
                withCodes.forEach { item -> model.totp(item.id)?.let { next[item.id] = it } }
                codes = next
                delay(1_000)
            }
        }
    }

    if (withCodes.isEmpty()) {
        Column(
            Modifier.fillMaxSize().padding(KeyletTokens.SPACE_XL.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Heading(stringResource(R.string.codes_empty_title), center = true)
            BodyText(stringResource(R.string.codes_empty_body), center = true, modifier = Modifier.padding(top = KeyletTokens.SPACE_SM.dp))
        }
        return
    }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(vertical = KeyletTokens.SPACE_SM.dp)) {
        items(withCodes, key = { it.id }) { item ->
            CodeRow(
                item = item,
                code = codes[item.id],
                copied = lastCopy?.let { it.itemId == item.id && it.kind == CopyKind.Code } == true,
                onCopy = { scope.launch { model.copy(CopyKind.Code, item.id) } },
            )
        }
    }
}

@Composable
private fun CodeRow(item: ItemSummary, code: TotpCode?, copied: Boolean, onCopy: () -> Unit) {
    val name = if (item.username.isEmpty()) item.title else "${item.title}, ${item.username}"
    val spoken = code?.let { c ->
        val digits = stringResource(R.string.codes_row_code, CodeFormat.spelled(c.code))
        // While "Copied" shows, the seconds are left out so the live announcement isn't repeated every tick.
        if (copied) "${stringResource(R.string.codes_row_copied)}. $digits"
        else "$digits. ${pluralStringResource(R.plurals.codes_seconds_left, c.secondsRemaining.toInt(), c.secondsRemaining.toInt())}"
    } ?: stringResource(R.string.codes_loading)
    val label = stringResource(R.string.codes_row_label, name, spoken)
    val hint = stringResource(R.string.codes_row_hint)

    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 64.dp)
            .clickable(onClickLabel = hint, role = Role.Button, onClick = onCopy)
            .padding(horizontal = KeyletTokens.SPACE_LG.dp, vertical = KeyletTokens.SPACE_SM.dp)
            .clearAndSetSemantics {
                contentDescription = label
                if (copied) liveRegion = LiveRegionMode.Polite
            },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
    ) {
        Monogram(item.title)
        Column(Modifier.weight(1f)) {
            Text(item.title, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
            if (copied) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.Check, contentDescription = null, tint = KeyletTheme.extra.ok, modifier = Modifier.size(16.dp).padding(end = 4.dp))
                    Text(stringResource(R.string.codes_row_copied), style = MaterialTheme.typography.bodyMedium, color = KeyletTheme.extra.ok)
                }
            } else if (item.username.isNotEmpty()) {
                Text(
                    item.username, style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis,
                )
            }
            SecretText(
                code?.let { CodeFormat.grouped(it.code) } ?: "--- ---",
                style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.SemiBold),
            )
        }
        Box(Modifier.size(28.dp), contentAlignment = Alignment.Center) {
            if (code != null) {
                val period = code.period.toInt().coerceAtLeast(1)
                CircularProgressIndicator(
                    progress = { (code.secondsRemaining.toInt().toFloat() / period).coerceIn(0f, 1f) },
                    modifier = Modifier.size(24.dp),
                    strokeWidth = 3.dp,
                )
            }
        }
    }
}

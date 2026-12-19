package app.keylet.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.background
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.stringArrayResource
import app.keylet.R
import app.keylet.data.RecoveryKitText
import app.keylet.ui.SecretText
import app.keylet.ui.KeyletTheme
import app.keylet.ui.KeyletTokens

/**
 * Shows a fresh Recovery Kit, then asks for one group back (port of Apple's KitFlowView). The kit text is drawn
 * as plain, non-selectable text with no copy button, so it stays off the clipboard; the window is FLAG_SECURE.
 * Nothing here stores the kit.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun KitFlow(
    kit: String,
    replacing: Boolean,
    onFinish: () -> Unit,
    onSkip: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var confirming by remember(kit) { mutableStateOf(false) }
    var confirmSkip by remember(kit) { mutableStateOf(false) }
    val groups = remember(kit) { RecoveryKitText.groups(kit) }
    val groupIndex = remember(kit) { RecoveryKitText.randomConfirmIndex(kit) }
    var entry by remember(kit) { mutableStateOf("") }
    val matches = RecoveryKitText.confirms(entry, groupIndex, kit)

    if (confirmSkip) {
        AlertDialog(
            onDismissRequest = { confirmSkip = false },
            title = { Text(stringResource(R.string.kit_skip_title)) },
            text = { Text(stringResource(R.string.kit_skip_message)) },
            confirmButton = { TextButton(onClick = { confirmSkip = false; onSkip() }) { Text(stringResource(R.string.kit_skip_confirm)) } },
            dismissButton = { TextButton(onClick = { confirmSkip = false }) { Text(stringResource(R.string.kit_skip_cancel)) } },
        )
    }

    Column(modifier, verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp)) {
        if (!confirming) {
            Heading(stringResource(if (replacing) R.string.kit_title_new else R.string.kit_title))
            BodyText(stringResource(if (replacing) R.string.kit_body_new else R.string.kit_body))
            val kitLabel = stringResource(R.string.kit_card_label)
            Column(
                Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surfaceContainer, MaterialTheme.shapes.large)
                    .padding(KeyletTokens.SPACE_LG.dp)
                    .semantics { contentDescription = kitLabel },
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_LG.dp),
                    verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
                ) {
                    groups.forEachIndexed { i, group ->
                        val spoken = stringResource(R.string.kit_group_spoken, i + 1, groups.size, group.toList().joinToString(", "))
                        SecretText(
                            group,
                            modifier = Modifier.semantics { contentDescription = spoken },
                            style = MaterialTheme.typography.titleLarge.copy(fontFamily = FontFamily.Monospace, letterSpacing = 1.sp),
                        )
                    }
                }
            }
            Button(onClick = { confirming = true }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.kit_stored))
            }
            OutlinedButton(
                onClick = { if (replacing) onSkip() else confirmSkip = true },
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(if (replacing) R.string.kit_cancel else R.string.kit_later)) }
            if (!replacing) BodyText(stringResource(R.string.kit_without))
        } else {
            Heading(stringResource(R.string.kit_check_title))
            val words = stringArrayResource(R.array.kit_ordinals)
            val ordinal = words.getOrElse(groupIndex) { (groupIndex + 1).toString() }
            BodyText(
                stringResource(R.string.kit_check_body, groupIndex + 1, groups.size, ordinal) +
                    if (replacing) " " + stringResource(R.string.kit_check_replacing) else "",
            )
            OutlinedTextField(
                value = entry,
                onValueChange = { entry = RecoveryKitText.normalized(it).take(RecoveryKitText.GROUP_SIZE) },
                modifier = Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.kit_group_label, groupIndex + 1)) },
                singleLine = true,
                textStyle = MaterialTheme.typography.titleMedium.copy(fontFamily = FontFamily.Monospace),
                keyboardOptions = KeyboardOptions(
                    capitalization = KeyboardCapitalization.Characters,
                    autoCorrectEnabled = false,
                    keyboardType = KeyboardType.Password,
                ),
            )
            if (entry.length == RecoveryKitText.GROUP_SIZE && !matches) {
                WarnText(stringResource(R.string.kit_check_mismatch, groupIndex + 1))
            } else if (matches) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.Check, contentDescription = null, tint = KeyletTheme.extra.ok, modifier = Modifier.padding(end = 6.dp))
                    Text(stringResource(R.string.kit_check_match), style = MaterialTheme.typography.bodyMedium, color = KeyletTheme.extra.ok)
                }
            }
            Button(onClick = onFinish, enabled = matches, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.kit_done))
            }
            OutlinedButton(onClick = { entry = ""; confirming = false }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.kit_show_again))
            }
        }
    }
}


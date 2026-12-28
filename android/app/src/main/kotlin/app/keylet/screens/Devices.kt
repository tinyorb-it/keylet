package app.keylet.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.keylet.AppModel
import app.keylet.R
import app.keylet.data.DeviceEntry
import app.keylet.data.DeviceState
import app.keylet.pairing.SponsorModel
import app.keylet.ui.KeyletTokens

/** The device's own name, safe to show. */
@Composable
internal fun deviceName(device: DeviceEntry): String =
    SponsorModel.cleanDeviceText(device.name) ?: stringResource(R.string.devices_unnamed)

/** Settings > Devices: this device, the others, and the removed ones. */
@Composable
fun DevicesScreen(model: AppModel, onBack: () -> Unit, onAdd: () -> Unit, onRemove: (String) -> Unit) {
    val devices by model.devices.collectAsStateWithLifecycle()
    val unfinished by model.unfinishedDevices.collectAsStateWithLifecycle()
    val brokenOff by model.unfinishedRemovals.collectAsStateWithLifecycle()
    val canEdit by model.canEdit.collectAsStateWithLifecycle()

    LaunchedEffect(Unit) { model.refreshDevices() }

    SubScreen(stringResource(R.string.devices_title), onBack) {
        val here = devices.filter { it.thisDevice }
        val others = devices.filter { !it.thisDevice && it.state == DeviceState.ACTIVE }
        val removed = devices.filter { !it.thisDevice && it.state != DeviceState.ACTIVE }

        if (here.isNotEmpty()) {
            Section(stringResource(R.string.devices_this)) { here.forEach { DeviceRow(it) } }
        }
        if (devices.isNotEmpty()) {
            Section(stringResource(R.string.devices_others)) {
                if (others.isEmpty()) BodyText(stringResource(R.string.devices_only_this))
                others.forEach { device ->
                    DeviceRow(device)
                    if (device.id in unfinished) WarnText(stringResource(R.string.devices_unfinished))
                    if (device.id in brokenOff) WarnText(stringResource(R.string.devices_removal_unfinished))
                    if (canEdit) {
                        val label = stringResource(R.string.devices_remove_named, deviceName(device))
                        TextButton(
                            onClick = { onRemove(device.id) },
                            modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = label },
                        ) { Text(stringResource(R.string.devices_remove), color = MaterialTheme.colorScheme.error) }
                    }
                }
            }
        }
        if (removed.isNotEmpty()) {
            Section(stringResource(R.string.devices_removed, removed.size)) {
                removed.forEach { device ->
                    DeviceRow(device)
                    if (device.id in brokenOff) WarnText(stringResource(R.string.devices_removed_unfinished))
                }
            }
        }
        if (canEdit) {
            Button(onClick = onAdd, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text(stringResource(R.string.devices_add))
            }
        } else {
            WarnText(stringResource(R.string.devices_read_only))
        }
    }
}

/** A device's name and what it is, read by TalkBack as one. */
@Composable
private fun DeviceRow(device: DeviceEntry) {
    val name = deviceName(device)
    val kind = listOfNotNull(
        SponsorModel.cleanDeviceText(device.platform),
        SponsorModel.cleanDeviceText(device.model),
    ).distinct().filter { it != name }.joinToString(" · ")
    Column(
        Modifier.fillMaxWidth().padding(vertical = KeyletTokens.SPACE_XS.dp).semantics(mergeDescendants = true) {},
        verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_XS.dp),
    ) {
        Text(name, style = MaterialTheme.typography.bodyLarge)
        if (kind.isNotEmpty()) BodyText(kind)
        if (device.state == DeviceState.LOST) WarnText(stringResource(R.string.devices_lost))
    }
}

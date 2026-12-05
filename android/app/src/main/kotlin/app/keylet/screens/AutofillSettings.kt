package app.keylet.screens

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import app.keylet.R

/** Settings: whether Keylet is the autofill service, and the system prompt to make it so. Re-checked on every resume. */
@Composable
internal fun AutofillSection() {
    val context = LocalContext.current
    val manager = remember { context.getSystemService(AutofillManager::class.java) }
    var enabled by remember { mutableStateOf(manager?.hasEnabledAutofillServices() == true) }
    LifecycleResumeEffect(Unit) {
        enabled = manager?.hasEnabledAutofillServices() == true
        onPauseOrDispose {}
    }
    Section(stringResource(R.string.autofill_settings_title)) {
        BodyText(stringResource(R.string.autofill_settings_body))
        Text(
            stringResource(if (enabled) R.string.autofill_status_on else R.string.autofill_status_off),
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
        if (manager != null && !enabled) {
            Button(
                onClick = {
                    val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${context.packageName}"))
                    try { context.startActivity(intent) } catch (e: ActivityNotFoundException) { /* no such screen on this device */ }
                },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) { Text(stringResource(R.string.autofill_use_button)) }
        }
        BodyText(stringResource(R.string.autofill_passkeys_later))
    }
}

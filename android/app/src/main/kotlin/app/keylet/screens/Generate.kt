package app.keylet.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.semantics.setProgress
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import app.keylet.AppModel
import app.keylet.R
import app.keylet.core.ffi.Generated
import app.keylet.core.ffi.PassphraseOptions
import app.keylet.core.ffi.PasswordOptions
import app.keylet.core.ffi.generatePassphrase
import app.keylet.core.ffi.generatePassword
import app.keylet.core.ffi.rateEntropy
import app.keylet.ui.SecretText
import app.keylet.ui.StrengthMeter
import app.keylet.ui.KeyletTokens
import kotlinx.coroutines.delay

private enum class Mode { Password, Passphrase }

private const val LENGTH_MIN = 8
private const val LENGTH_MAX = 64
private const val LENGTH_DEFAULT = 20
private const val WORDS_MIN = 3
private const val WORDS_MAX = 10
private const val WORDS_DEFAULT = 5

/** Password or passphrase generator. The result is regenerated whenever an option changes. */
@Composable
fun GenerateTab(model: AppModel) {
    var mode by remember { mutableStateOf(Mode.Password) }
    var length by remember { mutableIntStateOf(LENGTH_DEFAULT) }
    var lower by remember { mutableStateOf(true) }
    var upper by remember { mutableStateOf(true) }
    var digits by remember { mutableStateOf(true) }
    var symbols by remember { mutableStateOf(true) }
    var ambiguous by remember { mutableStateOf(false) }
    var words by remember { mutableIntStateOf(WORDS_DEFAULT) }
    var separator by remember { mutableStateOf("-") }
    var capitalise by remember { mutableStateOf(false) }
    var withNumber by remember { mutableStateOf(false) }
    var nonce by remember { mutableIntStateOf(0) }
    var copied by remember { mutableStateOf(false) }

    // Held in view state only, never saved; gone when the tab leaves composition or the vault locks.
    val result: Result<Generated> = remember(mode, length, lower, upper, digits, symbols, ambiguous, words, separator, capitalise, withNumber, nonce) {
        runCatching {
            when (mode) {
                Mode.Password -> generatePassword(
                    PasswordOptions(length.toUInt(), lower, upper, digits, symbols, ambiguous),
                )
                Mode.Passphrase -> generatePassphrase(
                    PassphraseOptions(words.toUInt(), separator, capitalise, withNumber),
                )
            }
        }
    }
    val output = result.getOrNull()
    LaunchedEffect(output?.text) { copied = false }
    LaunchedEffect(copied) { if (copied) { delay(AppModel.COPY_FLASH_MS); copied = false } }

    // At least one character class stays on: turning off the last one switches lowercase back on.
    fun setClass(set: (Boolean) -> Unit, on: Boolean) {
        set(on)
        if (!on && !(lower || upper || digits || symbols)) lower = true
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(KeyletTokens.SPACE_LG.dp),
        verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
    ) {
        SegmentedChoice(
            label = stringResource(R.string.gen_type),
            options = Mode.entries.map { stringResource(if (it == Mode.Password) R.string.gen_password else R.string.gen_passphrase) },
            selected = mode.ordinal,
            onSelect = { mode = Mode.entries[it] },
        )

        val resultLabel = stringResource(if (mode == Mode.Password) R.string.gen_result_password else R.string.gen_result_passphrase)
        val spoken = output?.text.orEmpty().let { if (mode == Mode.Password) it.toList().joinToString(", ") else it }
        Column(
            Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surfaceContainer, MaterialTheme.shapes.large)
                .padding(KeyletTokens.SPACE_LG.dp)
                .clearAndSetSemantics { contentDescription = "$resultLabel: $spoken" },
        ) {
            SecretText(
                output?.text ?: " ",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
        if (output != null) {
            StrengthMeter(rateEntropy(output.entropyBits).level.toInt())
            Text(
                stringResource(R.string.gen_entropy, output.entropyBits.toInt()),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else if (result.isFailure) {
            ErrorText(stringResource(R.string.gen_failed))
        }

        Button(
            onClick = { output?.let { model.copyText(it.text); copied = true } },
            enabled = output != null,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .semantics { if (copied) liveRegion = LiveRegionMode.Polite },
        ) {
            if (copied) {
                Icon(Icons.Filled.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                Text(stringResource(app.keylet.ui.R.string.ui_copied), modifier = Modifier.padding(start = 6.dp))
            } else {
                Text(stringResource(R.string.gen_copy))
            }
        }
        OutlinedButton(
            onClick = { nonce++ },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        ) {
            Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
            Text(stringResource(R.string.gen_another), modifier = Modifier.padding(start = 6.dp))
        }

        if (mode == Mode.Password) {
            AdjustableSlider(stringResource(R.string.gen_length), length, LENGTH_MIN..LENGTH_MAX) { length = it }
            ToggleRow(stringResource(R.string.gen_upper), upper) { setClass({ upper = it }, it) }
            ToggleRow(stringResource(R.string.gen_lower), lower) { setClass({ lower = it }, it) }
            ToggleRow(stringResource(R.string.gen_digits), digits) { setClass({ digits = it }, it) }
            ToggleRow(stringResource(R.string.gen_symbols), symbols) { setClass({ symbols = it }, it) }
            ToggleRow(stringResource(R.string.gen_ambiguous), ambiguous) { ambiguous = it }
        } else {
            AdjustableSlider(stringResource(R.string.gen_words), words, WORDS_MIN..WORDS_MAX) { words = it }
            val seps = listOf("-" to R.string.gen_sep_hyphen, " " to R.string.gen_sep_space, "." to R.string.gen_sep_dot)
            SegmentedChoice(
                label = stringResource(R.string.gen_separator),
                options = seps.map { stringResource(it.second) },
                selected = seps.indexOfFirst { it.first == separator }.coerceAtLeast(0),
                onSelect = { separator = seps[it].first },
            )
            ToggleRow(stringResource(R.string.gen_capitalise), capitalise) { capitalise = it }
            ToggleRow(stringResource(R.string.gen_number), withNumber) { withNumber = it }
        }
    }
}

/** A labelled single-choice segmented button; each segment is a 48 dp radio-style target. */
@Composable
internal fun SegmentedChoice(label: String, options: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_XS.dp)) {
        Text(label, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            options.forEachIndexed { i, text ->
                SegmentedButton(
                    selected = selected == i,
                    onClick = { onSelect(i) },
                    shape = SegmentedButtonDefaults.itemShape(i, options.size),
                    modifier = Modifier.heightIn(min = 48.dp),
                ) { Text(text) }
            }
        }
    }
}

/** A switch row: label and switch are one toggleable element, at least 48 dp tall, wrapping at large text. */
@Composable
internal fun ToggleRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .toggleable(value = checked, role = Role.Switch, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
    ) {
        Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        Switch(checked = checked, onCheckedChange = null)
    }
}

/** Label, slider and number as ONE adjustable TalkBack element that reads "Length, 20" and steps by one. */
@Composable
private fun AdjustableSlider(label: String, value: Int, range: IntRange, onChange: (Int) -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .clearAndSetSemantics {
                contentDescription = label
                stateDescription = value.toString()
                progressBarRangeInfo = ProgressBarRangeInfo(value.toFloat(), range.first.toFloat()..range.last.toFloat(), range.last - range.first - 1)
                setProgress { target ->
                    val v = target.toInt().coerceIn(range.first, range.last)
                    if (v != value) onChange(v)
                    true
                }
            },
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(label, style = MaterialTheme.typography.bodyLarge)
            Text(value.toString(), style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Slider(
            value = value.toFloat(),
            // Continuous track (one tick per step was visual noise); the value is rounded to a whole step.
            onValueChange = { onChange(Math.round(it).coerceIn(range.first, range.last)) },
            valueRange = range.first.toFloat()..range.last.toFloat(),
            modifier = Modifier.heightIn(min = 48.dp),
        )
    }
}

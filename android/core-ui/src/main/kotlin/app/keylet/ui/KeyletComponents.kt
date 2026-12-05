package app.keylet.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.password
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** The coloured initial for a site. The hue is picked from the title, so it never changes between runs. */
@Composable
fun Monogram(title: String, modifier: Modifier = Modifier, size: Dp = 40.dp) {
    val hue = Color(KeyletTokens.MONOGRAM_ALL[Math.floorMod(title.trim().lowercase().hashCode(), KeyletTokens.MONOGRAM_ALL.size)])
    val initial = title.trim().firstOrNull { it.isLetterOrDigit() }?.uppercaseChar()?.toString() ?: "?"
    val fontSize = with(LocalDensity.current) { (size * 0.45f).toSp() }
    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(size * KeyletTokens.MONOGRAM_RADIUS_RATIO.toFloat()))
            .background(hue)
            // The title is always next to it, so the initial adds nothing for a screen reader.
            .clearAndSetSemantics {},
        contentAlignment = Alignment.Center,
    ) {
        Text(initial, color = Color(KeyletTokens.MONOGRAM_TEXT), fontSize = fontSize, fontWeight = FontWeight.SemiBold)
    }
}

/** Passwords, codes and kits: always monospace so characters can be told apart. */
@Composable
fun SecretText(
    text: String,
    modifier: Modifier = Modifier,
    color: Color = Color.Unspecified,
    style: TextStyle = KeyletTokens.TYPE_SECRET.toTextStyle(),
    textAlign: TextAlign? = null,
) {
    Text(text, modifier = modifier, color = color, style = style.copy(fontFamily = FontFamily.Monospace), textAlign = textAlign)
}

/**
 * Caption plus value with action slots. Caption and value are one TalkBack element. When [hiddenValue] is set,
 * the value is announced as "Hidden" whatever is drawn, so a masked password is never spelled out.
 */
@Composable
fun FieldRow(
    caption: String,
    value: String,
    modifier: Modifier = Modifier,
    secret: Boolean = false,
    hiddenValue: Boolean = false,
    actions: @Composable RowScope.() -> Unit = {},
) {
    val hidden = stringResource(R.string.ui_hidden)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.small)
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .padding(start = KeyletTokens.SPACE_MD.dp, top = KeyletTokens.SPACE_SM.dp, bottom = KeyletTokens.SPACE_SM.dp, end = KeyletTokens.SPACE_SM.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp),
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .semantics(mergeDescendants = true) {},
        ) {
            Text(caption, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val valueModifier = if (hiddenValue) Modifier.clearAndSetSemantics { contentDescription = hidden } else Modifier
            if (secret) {
                SecretText(value, modifier = valueModifier, color = MaterialTheme.colorScheme.onSurface)
            } else {
                Text(value, modifier = valueModifier, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurface)
            }
        }
        actions()
    }
}

/**
 * The copy action for a [FieldRow]. After a copy it reads "Copied" with a check mark (not colour alone) and
 * is announced politely. [contentLabel] is the spoken name, e.g. "Copy password".
 */
@Composable
fun CopyButton(contentLabel: String, copied: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    TextButton(
        onClick = onClick,
        modifier = modifier.semantics {
            contentDescription = contentLabel
            if (copied) liveRegion = LiveRegionMode.Polite
        },
    ) {
        if (copied) {
            Icon(Icons.Filled.Check, contentDescription = null, modifier = Modifier.size(18.dp))
            Text(stringResource(R.string.ui_copied), modifier = Modifier.padding(start = 4.dp), color = KeyletTheme.extra.ok)
        } else {
            Text(stringResource(R.string.ui_copy))
        }
    }
}

/**
 * A secret text field: masked by default, `password()` semantics, password keyboard, no autocorrect, and a
 * show/hide button. The reveal state is the caller's, so one toggle can govern several fields.
 */
@Composable
fun PasswordField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    revealed: Boolean,
    onRevealedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    isError: Boolean = false,
    imeAction: androidx.compose.ui.text.input.ImeAction = androidx.compose.ui.text.input.ImeAction.Done,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
    supportingText: String? = null,
    extraTrailing: (@Composable () -> Unit)? = null,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier
            .fillMaxWidth()
            .then(if (revealed) Modifier else Modifier.semantics { password() }),
        enabled = enabled,
        isError = isError,
        label = { Text(label) },
        singleLine = true,
        textStyle = LocalTextStyle.current.let { if (revealed) it.copy(fontFamily = FontFamily.Monospace) else it },
        visualTransformation = if (revealed) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Password,
            autoCorrectEnabled = false,
            imeAction = imeAction,
        ),
        keyboardActions = keyboardActions,
        supportingText = supportingText?.let { { Text(it) } },
        trailingIcon = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                extraTrailing?.invoke()
                IconButton(onClick = { onRevealedChange(!revealed) }) {
                    Icon(
                        imageVector = if (revealed) KeyletIcons.VisibilityOff else KeyletIcons.Visibility,
                        contentDescription = stringResource(if (revealed) R.string.ui_hide_password else R.string.ui_show_password),
                    )
                }
            }
        },
    )
}

/** Four segments plus a word, so the level is never conveyed by colour alone. [score] is 0 to 4. */
@Composable
fun StrengthMeter(score: Int, modifier: Modifier = Modifier) {
    val level = score.coerceIn(0, 4)
    val label = stringResource(
        when (level) {
            0, 1 -> R.string.ui_strength_weak
            2 -> R.string.ui_strength_fair
            3 -> R.string.ui_strength_good
            else -> R.string.ui_strength_excellent
        },
    )
    val description = stringResource(R.string.ui_strength_description, label)
    val filled = when (level) {
        0, 1 -> MaterialTheme.colorScheme.error
        2 -> KeyletTheme.extra.warn
        else -> KeyletTheme.extra.ok
    }
    val empty = MaterialTheme.colorScheme.outlineVariant
    Row(
        modifier = modifier.semantics(mergeDescendants = true) { contentDescription = description },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_SM.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(3.dp)) {
            for (i in 1..4) {
                Box(
                    Modifier
                        .width(24.dp)
                        .height(6.dp)
                        .clip(RoundedCornerShape(3.dp))
                        .background(if (i <= maxOf(level, 1)) filled else empty),
                )
            }
        }
        Text(label, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

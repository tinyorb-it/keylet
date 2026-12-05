package app.keylet.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.shape.RoundedCornerShape

/**
 * Colours Material 3 has no slot for: the status colours and the brand ink. Both are the in-glass token
 * values, validated at 4.5:1 on paper by tools/check-contrast.mjs.
 */
@Immutable
class KeyletExtraColors(val ok: Color, val warn: Color, val liningInk: Color)

private val LocalExtraColors = staticCompositionLocalOf {
    KeyletExtraColors(Color(KeyletTokens.OK_LIGHT), Color(KeyletTokens.WARN_LIGHT), Color(KeyletTokens.LINING_INK_LIGHT))
}

object KeyletTheme {
    val extra: KeyletExtraColors
        @Composable @ReadOnlyComposable get() = LocalExtraColors.current
}

private fun tint(token: Long, over: Color) = Color(token).compositeOver(over)

// Tonal surfaces only (PLAN 4.1): the translucent fill tokens are composited onto paper here, so every
// surface is opaque and there is no blur, glass or alpha at draw time.
private fun lightScheme(): ColorScheme {
    val paper = Color(KeyletTokens.PAPER_LIGHT)
    val fill = tint(KeyletTokens.FILL_LIGHT, paper)
    val fill2 = tint(KeyletTokens.FILL_2_LIGHT, paper)
    return lightColorScheme(
        primary = Color(KeyletTokens.LINING_LIGHT),
        onPrimary = Color(KeyletTokens.LINING_ON_LIGHT),
        primaryContainer = Color(KeyletTokens.LINING_LIGHT).copy(alpha = 0.14f).compositeOver(paper),
        onPrimaryContainer = Color(KeyletTokens.LINING_INK_LIGHT),
        secondary = Color(KeyletTokens.INK_2_LIGHT),
        onSecondary = paper,
        secondaryContainer = fill2,
        onSecondaryContainer = Color(KeyletTokens.INK_LIGHT),
        tertiary = Color(KeyletTokens.OK_LIGHT),
        onTertiary = paper,
        background = paper,
        onBackground = Color(KeyletTokens.INK_LIGHT),
        surface = paper,
        onSurface = Color(KeyletTokens.INK_LIGHT),
        surfaceVariant = fill2,
        onSurfaceVariant = Color(KeyletTokens.INK_2_LIGHT),
        surfaceTint = Color(KeyletTokens.LINING_LIGHT),
        inverseSurface = Color(KeyletTokens.INK_LIGHT),
        inverseOnSurface = paper,
        inversePrimary = Color(KeyletTokens.LINING_DARK),
        error = Color(KeyletTokens.DANGER_LIGHT),
        onError = Color(KeyletTokens.DANGER_ON_LIGHT),
        errorContainer = Color(KeyletTokens.DANGER_LIGHT).copy(alpha = 0.12f).compositeOver(paper),
        onErrorContainer = Color(KeyletTokens.DANGER_LIGHT),
        outline = Color(KeyletTokens.INK_2_LIGHT),
        outlineVariant = tint(KeyletTokens.HAIRLINE_LIGHT, paper),
        scrim = Color.Black,
        surfaceContainerLowest = paper,
        surfaceContainerLow = fill,
        surfaceContainer = fill,
        surfaceContainerHigh = fill2,
        surfaceContainerHighest = fill2,
        surfaceDim = fill2,
        surfaceBright = paper,
    )
}

private fun darkScheme(): ColorScheme {
    val paper = Color(KeyletTokens.PAPER_DARK)
    val fill = tint(KeyletTokens.FILL_DARK, paper)
    val fill2 = tint(KeyletTokens.FILL_2_DARK, paper)
    return darkColorScheme(
        primary = Color(KeyletTokens.LINING_DARK),
        onPrimary = Color(KeyletTokens.LINING_ON_DARK),
        primaryContainer = Color(KeyletTokens.LINING_DARK).copy(alpha = 0.22f).compositeOver(paper),
        onPrimaryContainer = Color(KeyletTokens.LINING_INK_DARK),
        secondary = Color(KeyletTokens.INK_2_DARK),
        onSecondary = paper,
        secondaryContainer = fill2,
        onSecondaryContainer = Color(KeyletTokens.INK_DARK),
        tertiary = Color(KeyletTokens.OK_DARK),
        onTertiary = paper,
        background = paper,
        onBackground = Color(KeyletTokens.INK_DARK),
        surface = paper,
        onSurface = Color(KeyletTokens.INK_DARK),
        surfaceVariant = fill2,
        onSurfaceVariant = Color(KeyletTokens.INK_2_DARK),
        surfaceTint = Color(KeyletTokens.LINING_DARK),
        inverseSurface = Color(KeyletTokens.INK_DARK),
        inverseOnSurface = paper,
        inversePrimary = Color(KeyletTokens.LINING_LIGHT),
        error = Color(KeyletTokens.DANGER_DARK),
        onError = Color(KeyletTokens.DANGER_ON_DARK),
        errorContainer = Color(KeyletTokens.DANGER_DARK).copy(alpha = 0.18f).compositeOver(paper),
        onErrorContainer = Color(KeyletTokens.DANGER_DARK),
        outline = Color(KeyletTokens.INK_2_DARK),
        outlineVariant = tint(KeyletTokens.HAIRLINE_DARK, paper),
        scrim = Color.Black,
        surfaceContainerLowest = paper,
        surfaceContainerLow = fill,
        surfaceContainer = fill,
        surfaceContainerHigh = fill2,
        surfaceContainerHighest = fill2,
        surfaceDim = paper,
        surfaceBright = fill2,
    )
}

/** A token style as a Compose [TextStyle]. DISPLAY uses the system sans too; SECRET is monospace. */
fun KeyletTypeStyle.toTextStyle(): TextStyle = TextStyle(
    fontFamily = if (family == KeyletFontFamily.SECRET) FontFamily.Monospace else FontFamily.SansSerif,
    fontSize = size.sp,
    fontWeight = FontWeight(weight),
    lineHeight = (size * lineHeight).sp,
    letterSpacing = trackingEm.em,
)

private fun keyletTypography(): Typography {
    val display = KeyletTokens.TYPE_DISPLAY.toTextStyle()
    val headline = KeyletTokens.TYPE_HEADLINE.toTextStyle()
    val title = KeyletTokens.TYPE_TITLE.toTextStyle()
    val body = KeyletTokens.TYPE_BODY.toTextStyle()
    val input = KeyletTokens.TYPE_INPUT.toTextStyle()
    val label = KeyletTokens.TYPE_LABEL.toTextStyle()
    return Typography(
        displayLarge = display, displayMedium = display, displaySmall = display,
        headlineLarge = display, headlineMedium = headline, headlineSmall = headline,
        titleLarge = headline, titleMedium = title, titleSmall = title,
        bodyLarge = input, bodyMedium = body, bodySmall = body,
        labelLarge = title, labelMedium = label, labelSmall = label,
    )
}

private fun keyletShapes() = Shapes(
    extraSmall = RoundedCornerShape(KeyletTokens.RADIUS_CHIP.dp),
    small = RoundedCornerShape(KeyletTokens.RADIUS_ROW.dp),
    medium = RoundedCornerShape(KeyletTokens.RADIUS_BUTTON.dp),
    large = RoundedCornerShape(KeyletTokens.RADIUS_CARD.dp),
    extraLarge = RoundedCornerShape(KeyletTokens.RADIUS_SHEET.dp),
)

/** Material 3 theme from the Keylet tokens. Dynamic colour is off on purpose so the brand stays consistent. */
@Composable
fun KeyletTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val extra = if (darkTheme) {
        KeyletExtraColors(Color(KeyletTokens.OK_DARK), Color(KeyletTokens.WARN_DARK), Color(KeyletTokens.LINING_INK_DARK))
    } else {
        KeyletExtraColors(Color(KeyletTokens.OK_LIGHT), Color(KeyletTokens.WARN_LIGHT), Color(KeyletTokens.LINING_INK_LIGHT))
    }
    CompositionLocalProvider(LocalExtraColors provides extra) {
        MaterialTheme(
            colorScheme = if (darkTheme) darkScheme() else lightScheme(),
            typography = keyletTypography(),
            shapes = keyletShapes(),
            content = content,
        )
    }
}

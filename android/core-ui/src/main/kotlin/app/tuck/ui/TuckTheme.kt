package app.tuck.ui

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
class TuckExtraColors(val ok: Color, val warn: Color, val liningInk: Color)

private val LocalExtraColors = staticCompositionLocalOf {
    TuckExtraColors(Color(TuckTokens.OK_LIGHT), Color(TuckTokens.WARN_LIGHT), Color(TuckTokens.LINING_INK_LIGHT))
}

object TuckTheme {
    val extra: TuckExtraColors
        @Composable @ReadOnlyComposable get() = LocalExtraColors.current
}

private fun tint(token: Long, over: Color) = Color(token).compositeOver(over)

// Tonal surfaces only (PLAN 4.1): the translucent fill tokens are composited onto paper here, so every
// surface is opaque and there is no blur, glass or alpha at draw time.
private fun lightScheme(): ColorScheme {
    val paper = Color(TuckTokens.PAPER_LIGHT)
    val fill = tint(TuckTokens.FILL_LIGHT, paper)
    val fill2 = tint(TuckTokens.FILL_2_LIGHT, paper)
    return lightColorScheme(
        primary = Color(TuckTokens.LINING_LIGHT),
        onPrimary = Color(TuckTokens.LINING_ON_LIGHT),
        primaryContainer = Color(TuckTokens.LINING_LIGHT).copy(alpha = 0.14f).compositeOver(paper),
        onPrimaryContainer = Color(TuckTokens.LINING_INK_LIGHT),
        secondary = Color(TuckTokens.INK_2_LIGHT),
        onSecondary = paper,
        secondaryContainer = fill2,
        onSecondaryContainer = Color(TuckTokens.INK_LIGHT),
        tertiary = Color(TuckTokens.OK_LIGHT),
        onTertiary = paper,
        background = paper,
        onBackground = Color(TuckTokens.INK_LIGHT),
        surface = paper,
        onSurface = Color(TuckTokens.INK_LIGHT),
        surfaceVariant = fill2,
        onSurfaceVariant = Color(TuckTokens.INK_2_LIGHT),
        surfaceTint = Color(TuckTokens.LINING_LIGHT),
        inverseSurface = Color(TuckTokens.INK_LIGHT),
        inverseOnSurface = paper,
        inversePrimary = Color(TuckTokens.LINING_DARK),
        error = Color(TuckTokens.DANGER_LIGHT),
        onError = Color(TuckTokens.DANGER_ON_LIGHT),
        errorContainer = Color(TuckTokens.DANGER_LIGHT).copy(alpha = 0.12f).compositeOver(paper),
        onErrorContainer = Color(TuckTokens.DANGER_LIGHT),
        outline = Color(TuckTokens.INK_2_LIGHT),
        outlineVariant = tint(TuckTokens.HAIRLINE_LIGHT, paper),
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
    val paper = Color(TuckTokens.PAPER_DARK)
    val fill = tint(TuckTokens.FILL_DARK, paper)
    val fill2 = tint(TuckTokens.FILL_2_DARK, paper)
    return darkColorScheme(
        primary = Color(TuckTokens.LINING_DARK),
        onPrimary = Color(TuckTokens.LINING_ON_DARK),
        primaryContainer = Color(TuckTokens.LINING_DARK).copy(alpha = 0.22f).compositeOver(paper),
        onPrimaryContainer = Color(TuckTokens.LINING_INK_DARK),
        secondary = Color(TuckTokens.INK_2_DARK),
        onSecondary = paper,
        secondaryContainer = fill2,
        onSecondaryContainer = Color(TuckTokens.INK_DARK),
        tertiary = Color(TuckTokens.OK_DARK),
        onTertiary = paper,
        background = paper,
        onBackground = Color(TuckTokens.INK_DARK),
        surface = paper,
        onSurface = Color(TuckTokens.INK_DARK),
        surfaceVariant = fill2,
        onSurfaceVariant = Color(TuckTokens.INK_2_DARK),
        surfaceTint = Color(TuckTokens.LINING_DARK),
        inverseSurface = Color(TuckTokens.INK_DARK),
        inverseOnSurface = paper,
        inversePrimary = Color(TuckTokens.LINING_LIGHT),
        error = Color(TuckTokens.DANGER_DARK),
        onError = Color(TuckTokens.DANGER_ON_DARK),
        errorContainer = Color(TuckTokens.DANGER_DARK).copy(alpha = 0.18f).compositeOver(paper),
        onErrorContainer = Color(TuckTokens.DANGER_DARK),
        outline = Color(TuckTokens.INK_2_DARK),
        outlineVariant = tint(TuckTokens.HAIRLINE_DARK, paper),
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
fun TuckTypeStyle.toTextStyle(): TextStyle = TextStyle(
    fontFamily = if (family == TuckFontFamily.SECRET) FontFamily.Monospace else FontFamily.SansSerif,
    fontSize = size.sp,
    fontWeight = FontWeight(weight),
    lineHeight = (size * lineHeight).sp,
    letterSpacing = trackingEm.em,
)

private fun tuckTypography(): Typography {
    val display = TuckTokens.TYPE_DISPLAY.toTextStyle()
    val headline = TuckTokens.TYPE_HEADLINE.toTextStyle()
    val title = TuckTokens.TYPE_TITLE.toTextStyle()
    val body = TuckTokens.TYPE_BODY.toTextStyle()
    val input = TuckTokens.TYPE_INPUT.toTextStyle()
    val label = TuckTokens.TYPE_LABEL.toTextStyle()
    return Typography(
        displayLarge = display, displayMedium = display, displaySmall = display,
        headlineLarge = display, headlineMedium = headline, headlineSmall = headline,
        titleLarge = headline, titleMedium = title, titleSmall = title,
        bodyLarge = input, bodyMedium = body, bodySmall = body,
        labelLarge = title, labelMedium = label, labelSmall = label,
    )
}

private fun tuckShapes() = Shapes(
    extraSmall = RoundedCornerShape(TuckTokens.RADIUS_CHIP.dp),
    small = RoundedCornerShape(TuckTokens.RADIUS_ROW.dp),
    medium = RoundedCornerShape(TuckTokens.RADIUS_BUTTON.dp),
    large = RoundedCornerShape(TuckTokens.RADIUS_CARD.dp),
    extraLarge = RoundedCornerShape(TuckTokens.RADIUS_SHEET.dp),
)

/** Material 3 theme from the Keylet tokens. Dynamic colour is off on purpose so the brand stays consistent. */
@Composable
fun TuckTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val extra = if (darkTheme) {
        TuckExtraColors(Color(TuckTokens.OK_DARK), Color(TuckTokens.WARN_DARK), Color(TuckTokens.LINING_INK_DARK))
    } else {
        TuckExtraColors(Color(TuckTokens.OK_LIGHT), Color(TuckTokens.WARN_LIGHT), Color(TuckTokens.LINING_INK_LIGHT))
    }
    CompositionLocalProvider(LocalExtraColors provides extra) {
        MaterialTheme(
            colorScheme = if (darkTheme) darkScheme() else lightScheme(),
            typography = tuckTypography(),
            shapes = tuckShapes(),
            content = content,
        )
    }
}

package app.keylet.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.keylet.ui.KeyletTheme
import app.keylet.ui.KeyletTokens
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers

/** A full-screen, scrollable, width-limited column for the screens that have no app bar (onboarding, unlock, recovery). */
@Composable
fun AuthScaffold(
    modifier: Modifier = Modifier,
    centered: Boolean = false,
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(modifier = modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Box(
            Modifier
                .fillMaxSize()
                .safeDrawingPadding()
                .imePadding()
                .verticalScroll(rememberScrollState()),
            contentAlignment = if (centered) Alignment.Center else Alignment.TopCenter,
        ) {
            Column(
                modifier = Modifier
                    .widthIn(max = 440.dp)
                    .fillMaxWidth()
                    .padding(KeyletTokens.SPACE_XL.dp),
                verticalArrangement = Arrangement.spacedBy(KeyletTokens.SPACE_MD.dp),
            ) {
                content()
            }
        }
    }
}

@Composable
fun Heading(text: String, modifier: Modifier = Modifier, center: Boolean = false) {
    Text(
        text,
        modifier = modifier.semantics { heading() },
        style = MaterialTheme.typography.headlineSmall,
        textAlign = if (center) TextAlign.Center else null,
    )
}

@Composable
fun BodyText(text: String, modifier: Modifier = Modifier, center: Boolean = false) {
    Text(
        text,
        modifier = modifier,
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        textAlign = if (center) TextAlign.Center else null,
    )
}

/** An error in the danger colour, announced when it appears. */
@Composable
fun ErrorText(text: String, modifier: Modifier = Modifier, live: Boolean = true) {
    Text(
        text,
        modifier = modifier.then(if (live) Modifier.semantics { liveRegion = LiveRegionMode.Polite } else Modifier),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.error,
    )
}

/** A hint or warning in the warn colour; the words carry the meaning, colour only adds emphasis. */
@Composable
fun WarnText(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier = modifier, style = MaterialTheme.typography.bodyMedium, color = KeyletTheme.extra.warn)
}

@Composable
fun LoadingScreen() {
    AuthScaffold(centered = true) {
        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
    }
}

/**
 * The scope screens launch work from. It always resumes on the main thread: under the Compose test rule a plain
 * `rememberCoroutineScope()` can resume on the test dispatcher's thread, and navigation and lifecycle calls there throw
 * "must be called on the main thread". Plain `Main`, not `Main.immediate`: work is always posted, never run inline
 * inside composition or disposal (inline runs broke node detach in tests). In the app this is the frame dispatcher's thread.
 */
@Composable
fun rememberUiScope(): CoroutineScope = rememberCoroutineScope { Dispatchers.Main }

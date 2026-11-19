package app.tuck

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import app.tuck.screens.TuckRoot
import androidx.lifecycle.lifecycleScope
import app.tuck.platform.DebugOptions
import app.tuck.platform.DebugSeed
import app.tuck.platform.SecureWindow
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private lateinit var model: AppModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val options = DebugOptions.from(intent, cacheDir)
        SecureWindow.apply(this, options.allowScreenshots)
        model = (application as TuckApp).model(options)
        lifecycleScope.launch {
            model.start()
            if (options.seedDemo) DebugSeed.run(model)
        }
        setContent {
            // Test-only text scaling (debug builds); the device's own font scale is never touched.
            val density = LocalDensity.current
            val scaled = if (options.fontScale == 1f) density else Density(density.density, options.fontScale)
            CompositionLocalProvider(LocalDensity provides scaled) {
                TuckRoot(model, (application as TuckApp).strengthScore, (application as TuckApp).biometric)
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        if (::model.isInitialized) model.noteActivity()
    }
}

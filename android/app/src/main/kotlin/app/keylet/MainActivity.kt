package app.keylet

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import app.keylet.screens.KeyletRoot
import androidx.lifecycle.lifecycleScope
import app.keylet.platform.DebugOptions
import app.keylet.platform.DebugSeed
import app.keylet.platform.SecureWindow
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private lateinit var model: AppModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val options = DebugOptions.from(intent, cacheDir)
        SecureWindow.apply(this, options.allowScreenshots)
        model = (application as KeyletApp).model(options)
        lifecycleScope.launch {
            model.start()
            if (options.seedDemo) DebugSeed.run(model)
        }
        setContent {
            // Test-only text scaling (debug builds); the device's own font scale is never touched.
            val density = LocalDensity.current
            val scaled = if (options.fontScale == 1f) density else Density(density.density, options.fontScale)
            CompositionLocalProvider(LocalDensity provides scaled) {
                KeyletRoot(model, (application as KeyletApp).strengthScore, (application as KeyletApp).biometric)
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        if (::model.isInitialized) model.noteActivity()
    }
}

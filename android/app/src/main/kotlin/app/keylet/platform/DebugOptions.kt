package app.keylet.platform

import android.content.Intent
import app.keylet.BuildConfig
import app.keylet.pairing.filterHosts
import java.io.File

/**
 * Debug launch options from intent extras, honoured only in debug builds (ADR 0004 section 4):
 * `vaultPath` (must be inside the cache directory), `settingsName`, `seedDemo`, `allowScreenshots`, `fontScale` (test-only text scaling, 0.5 to 3),
 * `pairHosts` (comma separated addresses to try when joining, for the emulator).
 */
data class DebugOptions(
    val vaultFile: File? = null,
    val settingsName: String? = null,
    val seedDemo: Boolean = false,
    val allowScreenshots: Boolean = false,
    val fontScale: Float = 1f,
    val pairHosts: List<String> = emptyList(),
) {
    companion object {
        val NONE = DebugOptions()

        fun from(intent: Intent?, cacheDir: File): DebugOptions {
            if (!BuildConfig.DEBUG || intent == null) return NONE
            return parse(
                debug = true, cacheDir = cacheDir,
                vaultPath = intent.getStringExtra("vaultPath"),
                settingsName = intent.getStringExtra("settingsName"),
                seedDemo = intent.getBooleanExtra("seedDemo", false),
                allowScreenshots = intent.getBooleanExtra("allowScreenshots", false),
                fontScale = intent.getFloatExtra("fontScale", 1f),
                pairHosts = intent.getStringExtra("pairHosts"),
            )
        }

        /** Pure core of [from]: everything is ignored unless [debug]. */
        fun parse(
            debug: Boolean,
            cacheDir: File,
            vaultPath: String?,
            settingsName: String?,
            seedDemo: Boolean,
            allowScreenshots: Boolean,
            fontScale: Float = 1f,
            pairHosts: String? = null,
        ): DebugOptions {
            if (!debug) return NONE
            return DebugOptions(
                vaultFile = vaultPath?.let { insideCache(it, cacheDir) },
                settingsName = settingsName?.takeIf { SAFE_NAME.matches(it) },
                seedDemo = seedDemo,
                allowScreenshots = allowScreenshots,
                fontScale = if (fontScale.isFinite()) fontScale.coerceIn(0.5f, 3f) else 1f,
                pairHosts = filterHosts(pairHosts?.split(',')?.map { it.trim() }.orEmpty()),
            )
        }

        private val SAFE_NAME = Regex("[A-Za-z0-9._-]{1,64}")

        private fun insideCache(path: String, cacheDir: File): File? = try {
            val root = cacheDir.canonicalFile
            val file = File(path).canonicalFile
            if (file.path.startsWith(root.path + File.separator)) file else null
        } catch (_: java.io.IOException) {
            null
        }
    }
}

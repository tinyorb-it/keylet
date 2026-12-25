package app.keylet.pairing

import android.util.Size
import androidx.camera.compose.CameraXViewfinder
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.SurfaceRequest
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.lifecycle.awaitInstance
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import java.util.concurrent.Executors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.awaitCancellation

/**
 * A camera preview that reports the QR codes it sees to [onText], on the main thread, until it leaves the
 * composition. The same text isn't reported twice in a row. Frames stay in memory. Show it only once `CAMERA`
 * is granted; [onUnavailable] means there is no camera or it couldn't be bound.
 */
@Composable
fun QrScanner(onText: (String) -> Unit, modifier: Modifier = Modifier, onUnavailable: () -> Unit = {}) {
    val context = LocalContext.current.applicationContext
    val owner = LocalLifecycleOwner.current
    val report by rememberUpdatedState(onText)
    val unavailable by rememberUpdatedState(onUnavailable)
    var request by remember { mutableStateOf<SurfaceRequest?>(null) }
    val last = remember { arrayOfNulls<String>(1) }  // not state: saved nowhere, main thread only

    LaunchedEffect(owner) {
        val executor = Executors.newSingleThreadExecutor()
        val main = ContextCompat.getMainExecutor(context)
        try {
            owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
                var bound = true
                val preview = Preview.Builder().build()
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .setResolutionSelector(
                        ResolutionSelector.Builder()
                            .setResolutionStrategy(
                                ResolutionStrategy(
                                    Size(1280, 720), ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                                ),
                            )
                            .build(),
                    )
                    .build()
                var provider: ProcessCameraProvider? = null
                try {
                    try {
                        val cameras = ProcessCameraProvider.awaitInstance(context)
                        provider = cameras
                        val selector = listOf(CameraSelector.DEFAULT_BACK_CAMERA, CameraSelector.DEFAULT_FRONT_CAMERA)
                            .firstOrNull { cameras.hasCamera(it) }
                            ?: CameraSelector.Builder().build()
                        preview.setSurfaceProvider { request = it }
                        val decoder = QrDecoder()
                        analysis.setAnalyzer(executor) { image ->
                            val text = image.use { decoder.decode(it) } ?: return@setAnalyzer
                            main.execute {
                                if (bound && text != last[0]) {
                                    last[0] = text
                                    report(text)
                                }
                            }
                        }
                        cameras.bindToLifecycle(owner, selector, preview, analysis)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        unavailable()
                    }
                    awaitCancellation()
                } finally {
                    bound = false
                    analysis.clearAnalyzer()
                    runCatching { provider?.unbind(preview, analysis) }
                    request = null
                }
            }
        } finally {
            executor.shutdown()
        }
    }

    request?.let { CameraXViewfinder(surfaceRequest = it, modifier = modifier) }
}

/** The Y plane of a YUV frame is its first one, one byte per pixel. */
private fun QrDecoder.decode(image: ImageProxy): String? {
    val plane = image.planes[0]
    val bytes = ByteArray(plane.buffer.remaining())
    plane.buffer.get(bytes)
    return decode(bytes, plane.rowStride, image.width, image.height)
}

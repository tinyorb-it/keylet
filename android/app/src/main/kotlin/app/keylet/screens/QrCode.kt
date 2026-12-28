package app.keylet.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.widthIn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import app.keylet.R
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter

/** [text] as a QR code: black on white in both themes. The text is secret: it is drawn, and nothing else. */
@Composable
internal fun QrCode(text: String) {
    // One matrix cell per module, the quiet zone included.
    val matrix = remember(text) {
        QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, mapOf(EncodeHintType.MARGIN to 4))
    }
    val description = stringResource(R.string.add_qr)
    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        Canvas(
            Modifier
                .widthIn(min = 240.dp, max = 360.dp)
                .fillMaxWidth()
                .aspectRatio(1f)
                .semantics { contentDescription = description },
        ) {
            // Whole pixels per module, so no hairlines show between them.
            val module = (size.minDimension.toInt() / matrix.width).toFloat()
            val side = module * matrix.width
            val left = ((size.width - side) / 2).toInt().toFloat()
            val top = ((size.height - side) / 2).toInt().toFloat()
            drawRect(Color.White, Offset(left, top), Size(side, side))
            for (y in 0 until matrix.height) {
                for (x in 0 until matrix.width) {
                    if (matrix[x, y]) {
                        drawRect(Color.Black, Offset(left + x * module, top + y * module), Size(module, module))
                    }
                }
            }
        }
    }
}

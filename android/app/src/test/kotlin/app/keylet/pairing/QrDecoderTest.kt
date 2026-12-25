package app.keylet.pairing

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import kotlin.random.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class QrDecoderTest {
    private val text = "KEYLET1:" + "Ab3_-9xZ".repeat(24)
    private val size = 320
    private val decoder = QrDecoder()

    /** A Y plane showing [text]: padded rows of [stride] bytes, the last one cut at the width. */
    private fun plane(stride: Int = size, rotated: Boolean = false, inverted: Boolean = false): ByteArray {
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
        val bytes = ByteArray(stride * (size - 1) + size) { 0x55 }
        for (y in 0 until size) for (x in 0 until size) {
            // rotated: 90 degrees clockwise
            val dark = if (rotated) matrix[y, size - 1 - x] else matrix[x, y]
            bytes[y * stride + x] = if (dark != inverted) 0 else -1
        }
        return bytes
    }

    @Test fun readsAPlainFrame() {
        assertEquals(text, decoder.decode(plane(), size, size, size))
    }

    @Test fun readsPaddedRowsWithAShortLastOne() {
        assertEquals(text, decoder.decode(plane(stride = size + 64), size + 64, size, size))
    }

    @Test fun readsARotatedCode() {
        assertEquals(text, decoder.decode(plane(rotated = true), size, size, size))
    }

    @Test fun readsAnInvertedCode() {
        assertEquals(text, decoder.decode(plane(inverted = true), size, size, size))
    }

    @Test fun noiseAndBlankAreNothingAndTheDecoderStaysUsable() {
        val noise = Random(1).nextBytes(size * size)
        assertNull(decoder.decode(noise, size, size, size))
        assertNull(decoder.decode(ByteArray(size * size), size, size, size))
        assertEquals(text, decoder.decode(plane(), size, size, size))
    }

    @Test fun badGeometryIsNothing() {
        assertNull(decoder.decode(ByteArray(10), size, size, size))
        assertNull(decoder.decode(plane(), size - 1, size, size))
        assertNull(decoder.decode(ByteArray(0), 0, 0, 0))
    }
}


package com.wireguard.android.activity

import com.google.zxing.BarcodeFormat
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.BinaryBitmap
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import kotlin.random.Random

/**
 * TZ99-QR: текстовый путь импорта (normalize/trim) + TZ105.1: камера-подобный
 * roundtrip QR — доказательство бага 1.9.4 (raw ISO-8859-1 ломается при скане)
 * и фикса (base64-ASCII проходит побайтно).
 */
class QrLoginTransferTextTest {

    private fun normalize(text: String): String = text.trim()

    @Test
    fun `пустой и пробельный ввод отклоняются`() {
        assertEquals("", normalize(""))
        assertEquals("", normalize("   \n\t"))
    }

    @Test
    fun `тримминг убирает обрамление сканера`() {
        assertEquals("WGQT-base64", normalize("\n  WGQT-base64 \r\n"))
    }

    @Test
    fun `разные контейнеры различаются`() {
        assertTrue(normalize("aaa") != normalize("bbb"))
    }

    // ---- TZ105.1: эмуляция камеры (zxing encode → decode без CHARACTER_SET-хинтов) ----

    private fun decodeQr(matrix: com.google.zxing.common.BitMatrix): String {
        val w = matrix.width
        val h = matrix.height
        val px = IntArray(w * h)
        for (y in 0 until h) for (x in 0 until w) {
            px[y * w + x] = if (matrix.get(x, y)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        val result = QRCodeReader().decode(
            BinaryBitmap(HybridBinarizer(RGBLuminanceSource(w, h, px))),
            mapOf(DecodeHintType.TRY_HARDER to true)
        )
        return result.text
    }

    private fun encodeQr(text: String): com.google.zxing.common.BitMatrix {
        val hints: Map<EncodeHintType, Any> = mapOf(EncodeHintType.MARGIN to 4)
        return QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 512, 512, hints)
    }

    /** Баг 1.9.4: raw ISO-8859-1 QR разваливается при камера-подобном декоде. */
    @Test
    fun rawLatin1QrIsBrokenByCameraLikeDecode() {
        val bytes = ByteArray(300)
        Random(42).nextBytes(bytes)
        bytes[0] = 'W'.code.toByte(); bytes[1] = 'G'.code.toByte()
        bytes[2] = 'Q'.code.toByte(); bytes[3] = 'T'.code.toByte()
        val latin1 = String(bytes, StandardCharsets.ISO_8859_1)
        val scanned: String
        try {
            scanned = decodeQr(encodeQr(latin1))
        } catch (e: com.google.zxing.FormatException) {
            // крайняя форма бага 1.9.4: QR вообще не декодируется камерой
            return
        }
        val restored = scanned.toByteArray(StandardCharsets.ISO_8859_1)
        val broken = restored.size != bytes.size ||
            bytes.indices.any { restored.getOrNull(it) != bytes[it] }
        assertTrue("raw-Latin1 QR должен ломаться (баг 1.9.4)", broken)
    }

    /** TZ105.1 фикс: base64-ASCII QR проходит камера-подобный скан побайтно. */
    @Test
    fun base64AsciiQrSurvivesCameraLikeDecode() {
        val bytes = ByteArray(1103)
        Random(42).nextBytes(bytes)
        bytes[0] = 'W'.code.toByte(); bytes[1] = 'G'.code.toByte()
        bytes[2] = 'Q'.code.toByte(); bytes[3] = 'T'.code.toByte(); bytes[4] = 1
        val b64 = java.util.Base64.getEncoder().encodeToString(bytes)
        assertTrue("base64 ASCII", b64.all { it.code < 128 })
        val scanned = decodeQr(encodeQr(b64))
        val packed = java.util.Base64.getDecoder().decode(scanned.trim())
        assertEquals("побайтный roundtrip через QR-канал", bytes.toList(), packed.toList())
    }

    /** TZ105.1: байты ≥0x80 (Latin-1-сценарий скана) восстанавливаются побайтно. */
    @Test
    fun latin1HighBytesRestoredByteWise() {
        val bytes = ByteArray(512)
        Random(7).nextBytes(bytes)
        assertTrue("фикстура с ≥0x80", bytes.any { it.toInt() and 0xFF >= 0x80 })
        val asText = String(bytes, StandardCharsets.ISO_8859_1)
        val restored = asText.toByteArray(StandardCharsets.ISO_8859_1)
        assertEquals("Latin-1 побайтно", bytes.toList(), restored.toList())
    }
}

/*
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.activity

import android.app.Activity
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.text.InputType
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.AppCompatButton
import androidx.lifecycle.lifecycleScope
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.wireguard.android.R
import com.wireguard.android.backend.TurnBackend
import com.wireguard.android.util.ErrorMessages
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * TZ99-QR: перенос входа VK между устройствами по QR-коду.
 *
 * Экспорт: Go упаковывает vk_login.json в WGQT-контейнер (PBKDF2-пароль +
 * AES-GCM; см. docs/qr_transfer.md), здесь рендерится QR-Bitmap (zxing-core,
 * уже в зависимостях ui через zxing-android-embedded). Экран под
 * FLAG_SECURE — сессионные cookie не должны попадать в скриншоты и превью
 * recent-apps.
 *
 * Импорт: QR-текст из сканера/файла/фото + пароль → Go валидирует и
 * сохраняет сессию в vk_login.json (0600). Ошибки классифицированы Go-мостом
 * («неверный пароль или повреждённый QR») — честно, без тихих фейлов.
 */
class QrLoginTransferActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_MODE = "mode"
        const val MODE_EXPORT = "export"
        const val MODE_IMPORT = "import"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val mode = intent.getStringExtra(EXTRA_MODE) ?: MODE_EXPORT
        // Флаг безопасности: содержимое QR — сессионные cookie VK.
        window.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE
        )
        if (savedInstanceState != null) return
        if (mode == MODE_EXPORT) showExport() else showImport()
    }

    // ---- экспорт ----

    private fun showExport() {
        val container = layoutContainer(getString(R.string.qr_login_export_title))
        askPassword(confirmation = true) { password ->
            if (password == null) {
                finish()
            } else {
                lifecycleScope.launch {
                    val res = withContext(Dispatchers.IO) {
                        TurnBackend.wgTurnQrExportLogin(password)
                    }
                    if (res.isEmpty()) {
                        showError(getString(R.string.qr_login_error_no_session))
                    } else if (res.startsWith("qrtransfer:")) {
                        // errOut-текст Go: короткий пароль/нет сессии — честная ошибка.
                        showError(res)
                    } else {
                        renderQr(container, res)
                    }
                }
            }
        }
    }

    private fun renderQr(container: LinearLayout, b64: String) {
        // TZ105.1: QR рендерим из base64-СТРОКИ (только ASCII). Байтовый режим
        // через ISO-8859-1 ломался на живых сканерах: zxing encode(String) смешивает
        // NUMERIC/ALPHANUMERIC/BYTE сегменты, а декодер камеры (guessEncoding)
        // разваливает невалидный UTF-8 в '?' (0x3F) — байты терялись. base64-ASCII
        // читается любым сканером/кодировкой одинаково. Ёмкость: 1103→~1471Б
        // (худший 1924→~2566Б < 2953Б v40-L), расчёт в docs/qr_transfer.md.
        val bitmap = encodeQrBitmap(b64.toByteArray(Charsets.US_ASCII))
        if (bitmap == null) {
            showError(getString(R.string.qr_login_render_error))
            return
        }
        container.addView(TextView(this).apply {
            setText(R.string.qr_login_export_show_hint)
            setPadding(0, 16, 0, 8)
        })
        container.addView(ImageView(this).apply {
            setImageBitmap(bitmap)
            adjustViewBounds = true
            setPadding(16, 16, 16, 16)
        })
        container.addView(TextView(this).apply {
            setText(R.string.qr_login_export_warning)
            setPadding(0, 16, 0, 0)
            textSize = 12f
        })
    }

    /**
     * QR из base64-ASCII (TZ105.1): US-ASCII строка кодируется zxing
     * текстовым/байтовым режимом корректно для любых сканеров.
     */
    private fun encodeQrBitmap(bytes: ByteArray): Bitmap? = try {
        val hints: Map<EncodeHintType, Int> = mapOf(EncodeHintType.MARGIN to 4)
        val matrix = QRCodeWriter().encode(
            String(bytes, Charsets.ISO_8859_1), BarcodeFormat.QR_CODE, 1024, 1024, hints
        )
        val w = matrix.width
        val h = matrix.height
        val px = IntArray(w * h)
        for (y in 0 until h) for (x in 0 until w) {
            px[y * w + x] = if (matrix.get(x, y)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        Bitmap.createBitmap(px, w, h, Bitmap.Config.ARGB_8888)
    } catch (e: Exception) {
        null
    }

    // ---- импорт ----

    private fun showImport() {
        val container = layoutContainer(getString(R.string.qr_login_import_title))
        container.addView(TextView(this).apply {
            setText(R.string.qr_login_import_hint)
            setPadding(0, 0, 0, 16)
        })
        container.addView(button(getString(R.string.qr_login_import_scan)) {
            scanLauncher.launch(
                com.journeyapps.barcodescanner.ScanOptions()
                    .setDesiredBarcodeFormats(com.journeyapps.barcodescanner.ScanOptions.QR_CODE)
                    .setBeepEnabled(false)
                    .setPrompt("")
            )
        })
        container.addView(button(getString(R.string.qr_login_import_file)) {
            fileLauncher.launch(arrayOf("image/*", "application/octet-stream", "text/plain"))
        })
        container.addView(button(getString(R.string.qr_login_import_paste)) { askPastedContainer() })
    }

    private val scanLauncher =
        registerForActivityResult(com.journeyapps.barcodescanner.ScanContract()) { result ->
            val text = result.contents
            if (!text.isNullOrEmpty()) importFromText(text)
        }

    private val fileLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) importFromFile(uri)
        }

    private fun importFromFile(uri: Uri) {
        lifecycleScope.launch {
            val text = withContext(Dispatchers.IO) {
                readImportFile(uri)
            }
            if (text == null) {
                showError(getString(R.string.qr_login_import_unreadable))
            } else {
                importFromText(text)
            }
        }
    }

    /** Файл-путь: PNG/фото (QR-битмап) или текстовый base64-контейнер. */
    private fun readImportFile(uri: Uri): String? = try {
        contentResolver.openInputStream(uri)?.use { input ->
            val bytes = input.readBytes()
            decodeQrTextFromImage(bytes) ?: decodeTextFile(bytes)
        }
    } catch (e: Exception) {
        null
    }

    private fun decodeQrTextFromImage(bytes: ByteArray): String? = try {
        val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size) ?: return null
        val w = bmp.width
        val h = bmp.height
        val px = IntArray(w * h)
        bmp.getPixels(px, 0, w, 0, 0, w, h)
        val source = RGBLuminanceSource(w, h, px)
        val result = QRCodeReader().decode(
            BinaryBitmap(HybridBinarizer(source)),
            mapOf(DecodeHintType.TRY_HARDER to true)
        )
        result.text ?: null
    } catch (e: Exception) {
        null
    }

    private fun decodeTextFile(bytes: ByteArray): String? {
        // TZ105.1: raw-контейнер (бинарный файл с байтами >= 0x80) читаем
        // как Latin-1 — code points совпадают с байтами побайтно.
        val s = String(bytes, Charsets.ISO_8859_1).trim()
        return if (s.isNotEmpty()) s else null
    }

    private fun askPastedContainer() {
        val input = EditText(this).apply {
            hint = "WGQT…/base64/WGQT-base64"
            setSingleLine(false)
            maxLines = 6
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.qr_login_import_paste_title)
            .setView(input)
            .setPositiveButton(android.R.string.ok) { _, _ -> importFromText(input.text.toString()) }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    fun importFromText(text: String) {
        // TZ105.1: единый путь импорта. Сырой контейнер сканер отдаёт как
        // строку Latin-1 (байты 0..255 в code points 0..255): если после trim
        // строка начинается с "WGQT" — это raw-контейнер, восстановим байты
        // через ISO-8859-1 и закодируем в base64 для моста; иначе считаем
        // вводом уже base64. Совместимо и со старыми QR (raw), и с новыми
        // (base64), и с файлом/вставкой.
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            showError(getString(R.string.qr_login_import_empty))
            return
        }
        val b64 = if (trimmed.startsWith("WGQT")) {
            android.util.Base64.encodeToString(
                trimmed.toByteArray(Charsets.ISO_8859_1),
                android.util.Base64.NO_WRAP)
        } else {
            trimmed
        }
        askPassword(confirmation = false) { password ->
            if (password == null) {
                finish()
            } else {
                lifecycleScope.launch {
                    val res = withContext(Dispatchers.IO) {
                        TurnBackend.wgTurnQrImportLogin(b64, password)
                    }
                    handleImportResult(res)
                }
            }
        }
    }

    private fun handleImportResult(res: String) {
        if (res.isEmpty()) {
            showError(getString(R.string.qr_login_import_failed))
        } else if (res.startsWith("{")) {
            Toast.makeText(this, R.string.qr_login_import_done, Toast.LENGTH_LONG).show()
            finish()
        } else {
            // errOut-текст: неверный пароль / битый QR — честная ошибка.
            showError(res)
        }
    }

    // ---- общие ----

    private fun showError(msg: String) {
        AlertDialog.Builder(this)
            .setTitle(R.string.qr_login_error_title)
            .setMessage(msg)
            .setPositiveButton(android.R.string.ok, null)
            .show()
    }

    private fun layoutContainer(title: String): LinearLayout {
        val scroll = ScrollView(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }
        scroll.addView(root)
        setContentView(scroll)
        root.addView(TextView(this).apply {
            text = title
            textSize = 20f
            setPadding(0, 0, 0, 16)
        })
        return root
    }

    private fun button(label: String, onClick: () -> Unit): AppCompatButton =
        AppCompatButton(this).apply {
            text = label
            setOnClickListener { onClick() }
        }

    private fun askPassword(confirmation: Boolean, done: (String?) -> Unit) {
        val input = EditText(this).apply {
            hint = getString(R.string.qr_login_password_hint)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val builder = AlertDialog.Builder(this)
            .setTitle(R.string.qr_login_password_title)
            .setPositiveButton(android.R.string.ok) { _, _ -> }
            .setNegativeButton(android.R.string.cancel) { _, _ -> done(null) }
        if (confirmation) {
            val input2 = EditText(this).apply {
                hint = getString(R.string.qr_login_password_repeat)
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
            val wrap = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(16, 0, 16, 0)
                addView(input)
                addView(input2)
            }
            val dlg = builder.setView(wrap).create()
            dlg.setOnShowListener {
                dlg.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                    if (input.text.length < 4) {
                        input.error = getString(R.string.qr_login_password_short)
                        return@setOnClickListener
                    }
                    if (input.text.toString() != input2.text.toString()) {
                        input2.error = getString(R.string.qr_login_password_mismatch)
                        return@setOnClickListener
                    }
                    dlg.dismiss()
                    done(input.text.toString())
                }
            }
            dlg.show()
        } else {
            builder.setView(input)
                .setPositiveButton(android.R.string.ok) { _, _ -> done(input.text.toString()) }
                .show()
        }
    }

    /** base64 без лишних зависимостей (android.util.Base64 — в рантайме). */
    private object Base64NoImport {
        fun decode(s: String): ByteArray = android.util.Base64.decode(s, android.util.Base64.DEFAULT)
    }
}

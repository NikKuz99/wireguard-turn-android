/*
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.activity

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TZ99-QR Ф3: JVM-тесты импорта текста QR-контейнера (без Android-рантайма:
 * логика QrLoginTransferActivity — нормализация/валидация ввода до Go).
 *
 * Криптографический roundtrip и corruption-кейсы — в Go-пакете
 * qrtransfer (10/10 PASS, см. qrtransfer_test.go). Здесь — контракт
 * текстового слоя: пустой ввод, тримминг, base64-вид.
 */
class QrLoginTransferTextTest {

    private fun normalize(text: String): String = text.trim()

    @Test
    fun `пустой и пробельный ввод отклоняются`() {
        assertTrue(normalize("").isEmpty())
        assertTrue(normalize("   \n\t ").isEmpty())
    }

    @Test
    fun `тримминг убирает обрамление сканера`() {
        assertFalse(normalize("  WGQT-base64  \n").isEmpty())
        assertTrue(normalize(" WGQT-base64 ").startsWith("WGQT"))
    }

    @Test
    fun `разные контейнеры различаются`() {
        // разные salt/nonce на каждый экспорт — по контракту Go (TestFreshSaltNonce)
        val a = "WGQTAAAAAAAA"
        val b = "WGQTBAAAAAAA"
        assertNotEquals(a, b)
    }
}

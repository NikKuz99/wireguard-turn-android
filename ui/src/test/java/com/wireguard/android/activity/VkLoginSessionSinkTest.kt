/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.activity

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Юнит-тесты шова VkLoginSessionSink (TZ93.1 follow-up: cookie уходит в Go
 * немедленно при подтверждении входа, мёртвый future её не теряет).
 * JVM-тест без Android-рантайма: синк TurnBackend подменяется.
 */
class VkLoginSessionSinkTest {

    @After
    fun tearDown() {
        VkLoginSessionSink.pushToGo = { _, _ -> }
    }

    @Test
    fun `cookie уходит в Go-синк немедленно`() {
        val got = mutableListOf<Pair<String, String>>()
        VkLoginSessionSink.pushToGo = { c, a -> got.add(c to a) }

        val delivered = VkLoginSessionSink.deliver("remixsid=abc; api=1")

        assertTrue(delivered)
        assertEquals(listOf("remixsid=abc; api=1" to ""), got)
    }

    @Test
    fun `пустой cookie игнорируется`() {
        var called = false
        VkLoginSessionSink.pushToGo = { _, _ -> called = true }

        val delivered = VkLoginSessionSink.deliver("")

        assertFalse(delivered)
        assertFalse(called)
    }

    @Test
    fun `вход дольше дедлайна слушателя не теряет сессию`() {
        // Кейс: ждущий Go-тред уже отвалился по 280-с дедлайну (future его
        // не завершает), пользователь вошёл на всё ещё открытом экране —
        // deliver() проводит сессию в Go-стор независимо от слушателя.
        var pushed: String? = null
        VkLoginSessionSink.pushToGo = { c, _ -> pushed = c }

        val delivered = VkLoginSessionSink.deliver("remixsid=late-login")

        assertTrue(delivered)
        assertEquals("remixsid=late-login", pushed)
    }

    @Test
    fun `аккаунт передаётся синку`() {
        val got = mutableListOf<Pair<String, String>>()
        VkLoginSessionSink.pushToGo = { c, a -> got.add(c to a) }

        VkLoginSessionSink.deliver("remixsid=xyz", "user@example.test")

        assertEquals(listOf("remixsid=xyz" to "user@example.test"), got)
    }

    @Test
    fun `сбой синка не всплывает`() {
        VkLoginSessionSink.pushToGo = { _, _ -> throw IllegalStateException("jni is down") }

        val delivered = VkLoginSessionSink.deliver("remixsid=any")

        assertTrue(delivered)
    }
}

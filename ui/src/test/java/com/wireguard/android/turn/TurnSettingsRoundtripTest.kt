package com.wireguard.android.turn

import com.wireguard.config.Config
import com.wireguard.config.Peer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * TZ97: roundtrip сериализации TURN-настроек — wrapKey и endpointIp обязаны
 * переживать inject/extract (раньше терялись при каждом UI-сейве).
 */
class TurnSettingsRoundtripTest {

    private fun basePeer(): Peer {
        val b = Peer.Builder()
        b.parsePublicKey("YDB3Pwe3nQBxEctzUz2niKg++VsTvRRp+BVDFTDSLnI=")
        b.parseAllowedIPs("10.10.0.0/24")
        b.parseEndpoint("127.0.0.1:9000")
        return b.build()
    }

    @Test
    fun testWrapKeyAndEndpointIpSurviveInjectExtract() {
        val settings = TurnSettings(
            enabled = true,
            peer = "msc1.vpn.smd-rnd.ru:56000",
            vkLink = "https://vk.ru/call/join/test",
            mode = "vk_link",
            wrapKey = "9a5e2999fbcf5d615b6c0f274526af845c0625d178cf6e2ab340c7a87d9a1afb",
            endpointIp = "90.130.70.73",
        )
        val cfg = Config.Builder()
            .setInterface(com.wireguard.config.Interface.Builder().setKeyPair(com.wireguard.crypto.KeyPair(com.wireguard.crypto.Key.fromBase64("UGlSF3UTl7SVXYE4G0HN8c00h+NoMVnf/4neW76bams="))).build())
            .addPeer(basePeer())
            .build()
        val injected = TurnConfigProcessor.injectTurnSettings(cfg, settings)
        val extracted = TurnConfigProcessor.extractTurnSettings(injected)
        assertNotNull(extracted)
        assertEquals(settings.wrapKey, extracted!!.wrapKey)
        assertEquals(settings.endpointIp, extracted.endpointIp)
    }

    @Test
    fun testExtractFromConfAnnotations() {
        // конфиг «с стены»: аннотации в extraLines пира, как их пишет injectTurnSettings
        val b = Peer.Builder()
        b.parsePublicKey("YDB3Pwe3nQBxEctzUz2niKg++VsTvRRp+BVDFTDSLnI=")
        b.parseAllowedIPs("10.10.0.0/24")
        b.addExtraLines(
            listOf(
                "",
                "# [Peer] TURN extensions",
                "#@wgt:EnableTurn = true",
                "#@wgt:IpPort = msc1.vpn.smd-rnd.ru:56000",
                "#@wgt:VKLink = https://vk.ru/call/join/test",
                "#@wgt:Mode = vk_link",
                "#@wgt:StreamNum = 4",
                "#@wgt:UseUDP = true",
                "#@wgt:LocalPort = 9000",
                "#@wgt:PeerType = proxy_v1",
                "#@wgt:StreamsPerCred = 4",
                "#@wgt:WrapKey = 9a5e2999fbcf5d615b6c0f274526af845c0625d178cf6e2ab340c7a87d9a1afb",
                "#@wgt:EndpointIP = 90.130.70.73",
            ),
        )
        val cfg = Config.Builder()
            .setInterface(com.wireguard.config.Interface.Builder().setKeyPair(com.wireguard.crypto.KeyPair(com.wireguard.crypto.Key.fromBase64("UGlSF3UTl7SVXYE4G0HN8c00h+NoMVnf/4neW76bams="))).build())
            .addPeer(b.build())
            .build()
        val extracted = TurnConfigProcessor.extractTurnSettings(cfg)
        assertNotNull(extracted)
        assertEquals("9a5e2999fbcf5d615b6c0f274526af845c0625d178cf6e2ab340c7a87d9a1afb", extracted!!.wrapKey)
        assertEquals("90.130.70.73", extracted.endpointIp)
    }

    @Test
    fun testInjectReplacesOldAnnotations() {
        // повторный inject не должен дублировать @wgt-строки (иначе WrapKey строки множатся)
        val settings = TurnSettings(enabled = true, peer = "h:1", vkLink = "https://vk.ru/x", mode = "vk_link", wrapKey = "aa")
        val cfg = Config.Builder()
            .setInterface(com.wireguard.config.Interface.Builder().setKeyPair(com.wireguard.crypto.KeyPair(com.wireguard.crypto.Key.fromBase64("UGlSF3UTl7SVXYE4G0HN8c00h+NoMVnf/4neW76bams="))).build())
            .addPeer(basePeer())
            .build()
        val once = TurnConfigProcessor.injectTurnSettings(cfg, settings)
        val twice = TurnConfigProcessor.injectTurnSettings(once, settings)
        val wgtCount = twice.peers[0].extraLines.count { it.startsWith("#@wgt:") }
        assertEquals(settings.toComments().size - 2, wgtCount) // минус пустая строка и заголовок-комментарий
    }
}

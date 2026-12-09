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
            mode = "wb",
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
        // TZ105: строка #@wgt:VKLink в старых конфигах игнорируется молча (не роняет парсер)
        assertEquals("", extracted.vkLink)
        assertEquals("msc1.vpn.smd-rnd.ru:56000", extracted.peer)
    }

    @Test
    fun testInjectReplacesOldAnnotations() {
        // повторный inject не должен дублировать @wgt-строки (иначе WrapKey строки множатся)
        val settings = TurnSettings(enabled = true, peer = "h:1", mode = "wb", wrapKey = "aa")
        val cfg = Config.Builder()
            .setInterface(com.wireguard.config.Interface.Builder().setKeyPair(com.wireguard.crypto.KeyPair(com.wireguard.crypto.Key.fromBase64("UGlSF3UTl7SVXYE4G0HN8c00h+NoMVnf/4neW76bams="))).build())
            .addPeer(basePeer())
            .build()
        val once = TurnConfigProcessor.injectTurnSettings(cfg, settings)
        val twice = TurnConfigProcessor.injectTurnSettings(once, settings)
        val wgtCount = twice.peers[0].extraLines.count { it.startsWith("#@wgt:") }
        assertEquals(settings.toComments().size - 2, wgtCount) // минус пустая строка и заголовок-комментарий
    }
    /** TZ105: старый конфиг с #@wgt:VKLink импортируется — поле игнорируется, остальные поля живы. */
    @Test
    fun testLegacyVkLinkIgnoredOnImport() {
        val b = Peer.Builder()
        b.parsePublicKey("YDB3Pwe3nQBxEctzUz2niKg++VsTvRRp+BVDFTDSLnI=")
        b.parseAllowedIPs("10.10.0.0/24")
        b.addExtraLines(
            listOf(
                "",
                "# [Peer] TURN extensions",
                "#@wgt:EnableTurn = true",
                "#@wgt:IpPort = msc1.vpn.smd-rnd.ru:56000",
                "#@wgt:VKLink = https://vk.ru/call/join/legacy",
                "#@wgt:Mode = vk_link",
                "#@wgt:StreamNum = 4",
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
        assertEquals("", extracted!!.vkLink)             // VKLink игнорируется
        assertEquals("msc1.vpn.smd-rnd.ru:56000", extracted.peer)
        assertEquals("9a5e2999fbcf5d615b6c0f274526af845c0625d178cf6e2ab340c7a87d9a1afb", extracted.wrapKey)
        assertEquals("90.130.70.73", extracted.endpointIp)
    }

    /** TZ105: новый экспорт (toComments) не содержит строку VKLink. */
    @Test
    fun testNewExportHasNoVkLink() {
        val settings = TurnSettings(enabled = true, peer = "h:1", mode = "wb")
        val comments = settings.toComments()
        assertEquals(0, comments.count { it.contains("VKLink") })
    }

    /** TZ105: roundtrip старого конфига — VKLink выкинут при повторном экспорте, остальные аннотации живы. */
    @Test
    fun testLegacyRoundtripDropsVkLink() {
        val b = Peer.Builder()
        b.parsePublicKey("YDB3Pwe3nQBxEctzUz2niKg++VsTvRRp+BVDFTDSLnI=")
        b.parseAllowedIPs("10.10.0.0/24")
        b.addExtraLines(
            listOf(
                "#@wgt:EnableTurn = true",
                "#@wgt:IpPort = msc1.vpn.smd-rnd.ru:56000",
                "#@wgt:VKLink = https://vk.ru/call/join/legacy",
                "#@wgt:Mode = vk_link",
                "#@wgt:WrapKey = 9a5e2999fbcf5d615b6c0f274526af845c0625d178cf6e2ab340c7a87d9a1afb",
                "#@wgt:EndpointIP = 90.130.70.73",
            ),
        )
        val cfg = Config.Builder()
            .setInterface(com.wireguard.config.Interface.Builder().setKeyPair(com.wireguard.crypto.KeyPair(com.wireguard.crypto.Key.fromBase64("UGlSF3UTl7SVXYE4G0HN8c00h+NoMVnf/4neW76bams="))).build())
            .addPeer(b.build())
            .build()
        val extracted = TurnConfigProcessor.extractTurnSettings(cfg)
        val reinjected = TurnConfigProcessor.injectTurnSettings(cfg, extracted!!)
        val extra = reinjected.peers[0].extraLines
        assertEquals(0, extra.count { it.contains("VKLink") })                       // VKLink выпадает
        assertEquals(1, extra.count { it.startsWith("#@wgt:WrapKey") })               // wrapKey жив
        assertEquals(1, extra.count { it.startsWith("#@wgt:EndpointIP") })            // endpointIp жив
        assertEquals(1, extra.count { it.startsWith("#@wgt:IPPort") })               // peer жив
    }
}

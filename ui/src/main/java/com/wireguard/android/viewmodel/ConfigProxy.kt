/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.viewmodel

import android.os.Build
import android.os.Parcel
import android.os.Parcelable
import androidx.core.os.ParcelCompat
import androidx.databinding.ObservableArrayList
import androidx.databinding.ObservableList
import com.wireguard.android.turn.TurnSettings
import com.wireguard.config.BadConfigException
import com.wireguard.config.Config
import com.wireguard.config.Peer

class ConfigProxy : Parcelable {
    val `interface`: InterfaceProxy
    val peers: ObservableList<PeerProxy> = ObservableArrayList()
    val turn: TurnSettingsProxy

    private constructor(parcel: Parcel) {
        `interface` = ParcelCompat.readParcelable(parcel, InterfaceProxy::class.java.classLoader, InterfaceProxy::class.java) ?: InterfaceProxy()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ParcelCompat.readParcelableList(parcel, peers, PeerProxy::class.java.classLoader, PeerProxy::class.java)
        } else {
            parcel.readTypedList(peers, PeerProxy.CREATOR)
        }
        turn = ParcelCompat.readParcelable(parcel, TurnSettingsProxy::class.java.classLoader, TurnSettingsProxy::class.java) ?: TurnSettingsProxy()
        peers.forEach { it.bind(this) }
    }

    constructor(other: Config, turnSettings: TurnSettings?) {
        `interface` = InterfaceProxy(other.getInterface())
        other.peers.forEach {
            val proxy = PeerProxy(it)
            peers.add(proxy)
            proxy.bind(this)
        }
        // TZ97: при загрузке в редактор терялись поля, которых нет в UI
        // (wrapKey до 1.9.3 вообще не сохранялся в TurnSettingsStore, endpointIp
        // не показывается в редакторе). Сохранённый turnSettings из store/кэша
        // может прийти без них, а extraLines пира (аннотации #@wgt:WrapKey и
        // #@wgt:EndpointIP из .conf на диске) теряются при resolve().
        // Мёрдж: недостающие поля добираем из аннотаций .conf.
        val fromConf = com.wireguard.android.turn.TurnConfigProcessor.extractTurnSettings(other)
        turn = TurnSettingsProxy(turnSettings?.let { ts ->
            if (fromConf != null) {
                com.wireguard.android.turn.TurnSettings(
                    enabled = ts.enabled,
                    peer = ts.peer,
                    vkLink = ts.vkLink,
                    mode = ts.mode,
                    streams = ts.streams,
                    useUdp = ts.useUdp,
                    localPort = ts.localPort,
                    turnIp = ts.turnIp,
                    turnPort = ts.turnPort,
                    peerType = ts.peerType,
                    streamsPerCred = ts.streamsPerCred,
                    watchdogTimeout = ts.watchdogTimeout,
                    wrapKey = ts.wrapKey.ifBlank { fromConf.wrapKey },
                    endpointIp = ts.endpointIp.ifBlank { fromConf.endpointIp },
                )
            } else ts
        } ?: fromConf)
    }

    constructor(other: Config) : this(other, null)

    constructor() {
        `interface` = InterfaceProxy()
        turn = TurnSettingsProxy()
    }

    fun addPeer(): PeerProxy {
        val proxy = PeerProxy()
        peers.add(proxy)
        proxy.bind(this)
        return proxy
    }

    override fun describeContents() = 0

    @Throws(BadConfigException::class)
    fun resolve(): Config {
        val resolvedPeers: MutableCollection<Peer> = ArrayList()
        peers.forEach { resolvedPeers.add(it.resolve()) }
        return Config.Builder()
            .setInterface(`interface`.resolve())
            .addPeers(resolvedPeers)
            .build()
    }

    @Throws(BadConfigException::class)
    fun resolveTurnSettings(): TurnSettings? {
        return turn.resolve()
    }

    override fun writeToParcel(dest: Parcel, flags: Int) {
        dest.writeParcelable(`interface`, flags)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            dest.writeParcelableList(peers, flags)
        } else {
            dest.writeTypedList(peers)
        }
        dest.writeParcelable(turn, flags)
    }

    private class ConfigProxyCreator : Parcelable.Creator<ConfigProxy> {
        override fun createFromParcel(parcel: Parcel): ConfigProxy {
            return ConfigProxy(parcel)
        }

        override fun newArray(size: Int): Array<ConfigProxy?> {
            return arrayOfNulls(size)
        }
    }

    companion object {
        @JvmField
        val CREATOR: Parcelable.Creator<ConfigProxy> = ConfigProxyCreator()
    }
}

/*
 * Copyright (c) 2025 Proton AG
 *
 * This file is part of ProtonVPN.
 *
 * ProtonVPN is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * ProtonVPN is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with ProtonVPN.  If not, see <https://www.gnu.org/licenses/>.
 */

package me.proton.vpn.core.service

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Binder
import android.os.Build
import android.os.Parcel
import android.os.Parcelable
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.parcelize.Parcelize
import me.proton.vpn.core.api.ForegroundServiceNotificationFactory
import me.proton.vpn.core.api.ForkSelectorInfo
import me.proton.vpn.core.api.InitialConfig
import me.proton.vpn.core.api.InterfaceConfig
import me.proton.vpn.core.api.InvalidateRequest
import me.proton.vpn.core.api.LocalAgentSettings
import me.proton.vpn.core.api.LocalServiceKind
import me.proton.vpn.core.api.Logger
import me.proton.vpn.core.api.PacketCaptureInfo
import me.proton.vpn.core.api.Peer
import me.proton.vpn.core.api.SystemEventHandler
import me.proton.vpn.core.api.VpnConnectionState
import me.proton.vpn.core.api.VpnDisconnectError
import me.proton.vpn.core.api.VpnState
import me.proton.vpn.core.internal.DependencyContainer
import uniffi.protun.Event
import uniffi.protun.EventCallback
import uniffi.protun.LogLevel
import uniffi.protun.SocketProtector
import java.lang.ref.WeakReference
import java.net.InetAddress

internal interface ProTunVpnServiceCallback {
    fun onStateChanged(state: VpnState)
    fun onEvent(event: Event)
}

internal class ProTunVpnService : VpnService() {

    // Coroutine scope that will be canceled when the service is destroyed
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var binder: ProTunVpnServiceBinder? = null
    lateinit var socketProtectCallback: ProTunSocketProtectCallback
    lateinit var eventCallback: ProTunEventCallback

    // Dependencies provided via DependencyContainer (initialized via ProtonVpnCore.create())
    private val manager: ConnectionManager by lazy { DependencyContainer.connectionManager }
    private val logger: Logger get() = DependencyContainer.logger
    private val notifications: ForegroundServiceNotificationFactory by lazy { DependencyContainer.notificationFactory }
    private val systemEventHandler: SystemEventHandler by lazy { DependencyContainer.eventHandler }

    override fun onCreate() {
        super.onCreate()

        if (!DependencyContainer.isInitialized) {
            Log.e("ProtonVpnService", "Dependencies are not initialized. " +
                    "Make sure ProtonVpnCore.create() is called in Application.onCreate()")
            stopSelf()
            return
        }

        DependencyContainer.ensureNativeLogInitialized()
        logger.log(LogLevel.INFO, "ProTunVpnService onCreate")
        socketProtectCallback = ProTunSocketProtectCallback(logger, WeakReference(this))
        eventCallback = ProTunEventCallback(WeakReference(this))
        binder = ProTunVpnServiceBinder(logger, WeakReference(this))
        manager.init(serviceScope)
        manager.state.onEach {
            binder?.notifyStateChanged(it)
        }.launchIn(serviceScope)
    }

    override fun onBind(intent: Intent) = binder

    override fun onDestroy() {
        if (DependencyContainer.isInitialized) {
            logger.log(LogLevel.INFO, "ProTunVpnService onDestroy")
            manager.clearConnection()
            stopForeground(STOP_FOREGROUND_REMOVE)
            binder?.weakService?.clear()
            binder = null
            serviceScope.cancel()
        }
        super.onDestroy()
    }

    private fun shouldLogIntent(intent: Intent?): Boolean =
        intent?.action != VPN_ACTION || intent.getParcelableExtra<VpnAction>(VPN_ACTION_EXTRA) !in
                setOf(VpnAction.Update.RequestLocalAgentStats, VpnAction.Update.RequestConnectionStats)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!DependencyContainer.isInitialized)
            return START_NOT_STICKY

        val shouldLogIntent = shouldLogIntent(intent)
        if (shouldLogIntent) {
            logger.log(
                LogLevel.INFO,
                "ProTunVpnService onStartCommand, action: ${intent?.action}, flags: $flags, startId: $startId"
            )
        }
        val startSticky = when {
            intent == null -> {
                handleProcessRestore()
                false
            }
            intent.action == SERVICE_INTERFACE -> {
                handleAlwaysOn()
                false
            }
            intent.action == VPN_ACTION -> {
                // As action is always delivered via startForegroundService we always need to
                // meet the promise of startForeground, even if we're stopping it right away.
                startForeground(notifications.notificationId, notifications.buildNotification(this, manager.state.value))

                val vpnAction = requireNotNull(intent.getParcelableExtra<VpnAction>(VPN_ACTION_EXTRA))
                if (shouldLogIntent)
                    logger.log(LogLevel.INFO, "vpn action: ${vpnAction.logName()}")
                when (vpnAction) {
                    is VpnAction.Connect -> {
                        manager.connect(vpnAction.config, vpnAction.invalidateRequest, Builder(), socketProtectCallback, eventCallback)
                        if (Build.VERSION.SDK_INT >= 29) {
                            manager.updateAlwaysOn(isAlwaysOn, isLockdownEnabled)
                            logger.log(LogLevel.INFO, "ProTunVpnService always-on=${isAlwaysOn} kill-switch=${isLockdownEnabled}")
                        }
                        true
                    }
                    VpnAction.DebugLog -> {
                        if (manager.activeConnection != null) {
                            manager.debugLog()
                            true
                        } else {
                            false
                        }
                    }
                    VpnAction.Disconnect -> {
                        manager.clearConnection()
                        // stopSelf without stopForeground will not destroy the service.
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                        false
                    }
                    is VpnAction.Update -> {
                        if (manager.activeConnection != null) {
                            when (vpnAction) {
                                is VpnAction.Update.Interface ->
                                    manager.updateInterfaceConfig(vpnAction.interfaceConfig, Builder())

                                is VpnAction.Update.Peers ->
                                    manager.updatePeers(vpnAction.peers)

                                is VpnAction.Update.PacketCapture ->
                                    manager.setPacketCaptureEnabled(vpnAction.packetCaptureInfo)

                                VpnAction.Update.RequestConnectionStats ->
                                    manager.requestConnectionStats()

                                VpnAction.Update.RequestLocalAgentStats ->
                                    manager.requestLocalAgentStats()

                                is VpnAction.Update.Settings ->
                                    manager.updateLocalAgentSettings(vpnAction.settings)

                                is VpnAction.Update.ApiSelector ->
                                    manager.provideApiForkSelector(vpnAction.selector)

                                is VpnAction.Update.LocalServiceDecision ->
                                    manager.decideLocalServiceConnection(
                                        vpnAction.service,
                                        vpnAction.peerIp,
                                        vpnAction.peerPort,
                                        vpnAction.accepted,
                                    )

                                is VpnAction.Update.InvalidateCertificate ->
                                    manager.invalidateCertificate(vpnAction.userId)
                            }
                            true
                        } else {
                            logger.log(LogLevel.WARN, "ProTunVpnService received update action without " +
                                    "active connection ${vpnAction.logName()}")
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                            false
                        }
                    }
                }
            }
            else -> {
                logger.log(LogLevel.WARN, "ProTunVpnService received unknown intent action: ${intent.action}")
                false
            }
        }
        return if (startSticky) START_STICKY else START_NOT_STICKY
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        logger.log(LogLevel.WARN, "ProTunVpnService: onTrimMemory level $level")
    }

    private fun handleProcessRestore() =
        systemEventHandler.onProcessRestored().also {
            logger.log(LogLevel.INFO, "ProTunVpnService.handleProcessRestore")
        }

    private fun handleAlwaysOn() =
        systemEventHandler.onAlwaysOnEnabled().also {
            logger.log(LogLevel.INFO, "ProTunVpnService.handleAlwaysOn")
        }

    //TODO(VPNAND-2287): not called for some reason when another VPN takes over
    override fun onRevoke() {
        if (!DependencyContainer.isInitialized)
            return

        logger.log(LogLevel.INFO, "ProTunVpnService onRevoke")
        manager.clearConnection(endState = VpnConnectionState.Disconnected(VpnDisconnectError.ServiceRevoked))
        // stopSelf without stopForeground will not destroy the service.
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    fun onEvent(event: Event) {
        binder?.notifyEvent(event)
    }

    val state get(): VpnState = manager.state.value

    sealed interface VpnAction : Parcelable {

        @Parcelize data class Connect(
            val config: InitialConfig,
            val invalidateRequest: InvalidateRequest?
        ) : VpnAction

        @Parcelize data object Disconnect : VpnAction
        @Parcelize data object DebugLog : VpnAction

        sealed interface Update : VpnAction {
            @Parcelize data class Interface(val interfaceConfig: InterfaceConfig) : Update
            @Parcelize data class Peers(val peers: List<Peer>) : Update
            @Parcelize data class PacketCapture(val packetCaptureInfo: PacketCaptureInfo?) : Update
            @Parcelize data class Settings(val settings: LocalAgentSettings) : Update
            @Parcelize data class ApiSelector(val selector: ForkSelectorInfo) : Update
            @Parcelize data class LocalServiceDecision(
                val service: LocalServiceKind,
                val peerIp: InetAddress,
                val peerPort: UShort,
                val accepted: Boolean,
            ) : Update
            @Parcelize data object RequestConnectionStats : Update
            @Parcelize data object RequestLocalAgentStats : Update
            @Parcelize data class InvalidateCertificate(val userId: String) : Update
        }

        // Class names are obfuscated by R8 in apps, so spell the names out. Intentionally doesn't print contents.
        fun logName(): String = when (this) {
            is Connect -> "Connect"
            Disconnect -> "Disconnect"
            DebugLog -> "DebugLog"
            is Update.Interface -> "Update.Interface"
            is Update.Peers -> "Update.Peers"
            is Update.PacketCapture -> "Update.PacketCapture"
            is Update.Settings -> "Update.Settings"
            is Update.ApiSelector -> "Update.ApiSelector"
            is Update.LocalServiceDecision -> "Update.LocalServiceDecision"
            Update.RequestConnectionStats -> "Update.RequestConnectionStats"
            Update.RequestLocalAgentStats -> "Update.RequestLocalAgentStats"
            is Update.InvalidateCertificate -> "Update.InvalidateCertificate"
        }
    }

    companion object {
        fun actionIntent(context: Context, vpnAction: VpnAction) =
            Intent(context, ProTunVpnService::class.java).apply {
                action = VPN_ACTION
                putExtra(VPN_ACTION_EXTRA, vpnAction)
            }

        const val VPN_ACTION = "VPN_ACTION"
        const val VPN_ACTION_EXTRA = "VPN_ACTION_EXTRA"
    }
}

internal class ProTunVpnServiceBinder(
    val logger: Logger,
    val weakService: WeakReference<ProTunVpnService>
) : Binder() {

    private val callbacks = mutableSetOf<ProTunVpnServiceCallback>()

    fun getState(): VpnState = weakService.get()?.state ?: VpnState.Disconnected

    fun registerCallback(callback: ProTunVpnServiceCallback) {
        callbacks.add(callback)
    }

    fun unregisterCallback(callback: ProTunVpnServiceCallback) {
        callbacks.remove(callback)
    }

    fun notifyStateChanged(state: VpnState) {
        callbacks.forEach { it.onStateChanged(state) }
    }

    fun notifyEvent(event: Event) {
        callbacks.forEach { callback ->
            callback.onEvent(event)
        }
    }

    //TODO(VPNAND-2287): workaround for onRevoke not being called when another VPN takes over, but
    //   might not work on all devices/versions
    override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
        // We'll get this code when VPN connection is replaced by another VPN app
        // or revoked via system settings.
        if (code == LAST_CALL_TRANSACTION) {
            logger.log(LogLevel.INFO, "ProTunVpnService: binder LAST_CALL_TRANSACTION received, revoking VPN")
            weakService.get()?.onRevoke()
            return true
        }
        return super.onTransact(code, data, reply, flags)
    }
}

internal class ProTunSocketProtectCallback(
    val logger: Logger,
    val weakService: WeakReference<ProTunVpnService>
): SocketProtector {

    override fun protectSocket(socketFd: Int): Boolean {
        val success = weakService.get()?.protect(socketFd) == true
        logger.log(LogLevel.INFO, "ProTunVpnService protect socket($socketFd) success: $success")
        return success
    }
}

internal class ProTunEventCallback(val weakService: WeakReference<ProTunVpnService>): EventCallback {
    override fun onEvent(event: Event) {
        weakService.get()?.onEvent(event)
    }
}
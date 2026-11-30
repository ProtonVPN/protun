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

package me.proton.vpn.core.sample_app.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import me.proton.vpn.core.api.ForkSelectorInfo
import me.proton.vpn.core.api.PeerConnection
import me.proton.vpn.core.api.ProtonVpnCore
import me.proton.vpn.core.api.ProtonVpnConnectionManager
import me.proton.vpn.core.api.VpnConnectionEvent
import me.proton.vpn.core.api.VpnConnectionState
import me.proton.vpn.core.api.VpnErrorEvent
import me.proton.vpn.core.internal.toCoreApi
import me.proton.vpn.core.sample_app.data.ConfigStore
import me.proton.vpn.core.sample_app.data.VpnConfig
import me.proton.vpn.core.sample_app.data.sampleUserId
import me.proton.vpn.core.sample_app.ui.Event.ShowMessage
import uniffi.protun.MuonEnv
import uniffi.protun.getSessionForkSelector
import javax.inject.Inject

private const val APP_VERSION = "android-vpn@5.17.62.0"

private data class Credentials(val username: String, val password: String)

@HiltViewModel
class MainViewModel @Inject constructor(
    private val connectionManager: ProtonVpnConnectionManager,
    private val configStore: ConfigStore,
    core: ProtonVpnCore,
) : ViewModel() {

    private val certificates = requireNotNull(core.certificates) { "certificate refreshes are configured in AppModule" }

    val lastConfig = configStore.data
    val events = MutableSharedFlow<Event>(extraBufferCapacity = 1, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    val uiState = connectionManager.state.map { state ->
        val connectionState = state.connectionState
        if (connectionState is VpnConnectionState.Loading) {
            UiState.loading()
        } else {
            val buttonType = when (connectionState) {
                is VpnConnectionState.Disconnected -> ButtonType.Connect
                else -> ButtonType.Disconnect
            }
            val stateLabel = when (connectionState) {
                VpnConnectionState.Loading -> ""
                is VpnConnectionState.Connected -> "Connected: ${connectionState.connection.toDisplay()}"
                is VpnConnectionState.Connecting -> "Connecting... ${connectionState.waitReasons}"
                is VpnConnectionState.ConnectingToLocalAgent ->
                    "Connecting to local agent... ${connectionState.waitReason}"
                is VpnConnectionState.Disconnected -> if (connectionState.error != null) {
                    "Disconnected: ${connectionState.error}"
                } else {
                    "Disconnected"
                }
            }
            UiState(
                stateLabel = stateLabel,
                buttonType = buttonType,
            )
        }
    }.stateIn(
        viewModelScope,
        started = SharingStarted.WhileSubscribed(stopTimeoutMillis = 5_000),
        initialValue = UiState.loading()
    )

    init {
        connectionManager.events.onEach { event ->
            when (event) {
                is VpnConnectionEvent.LocalServiceAuthorizationRequested -> {
                    // The sample app simply accepts every local-service peer. A real app should
                    // verify the peer (e.g. match the socket to a whitelisted process) before
                    // accepting. If no decision is sent quickly the connection is auto-denied.
                    connectionManager.decideLocalServiceConnection(
                        service = event.service,
                        peerIp = event.peerIp,
                        peerPort = event.peerPort,
                        accepted = true,
                    )
                    events.emit(ShowMessage("Local service authorization: accepted connection from ${event.peerIp}:${event.peerPort}"))
                }
                is VpnConnectionEvent.CaptivePortalDetected ->
                    events.emit(ShowMessage("The connection is blocked by a captive portal at address '${event.captivePortalUrl}'"))
                is VpnConnectionEvent.PacketCaptureStarted ->
                    events.emit(ShowMessage("Packet capture started: ${event.info.file}"))
                is VpnConnectionEvent.PacketCaptureStopped ->
                    events.emit(ShowMessage("Packet capture stopped: ${event.reason.javaClass.simpleName}"))
                is VpnConnectionEvent.Error -> when (val error = event.error) {
                    VpnErrorEvent.ForkSelectorNeeded ->
                        updateApiSelector()

                    is VpnErrorEvent.LocalAgentSettingPolicyRefused ->
                        events.emit(ShowMessage("Local agent setting policy refused: ${error.setting.javaClass.simpleName}"))

                    VpnErrorEvent.CertificateRefreshFatalError -> {
                        connectionManager.disconnect()
                        events.emit(ShowMessage("Certificate refresh fatal error - disconnecting"))
                    }

                    is VpnErrorEvent.ApiError -> {
                        if (error.refreshTokenInvalid) {
                            updateApiSelector()
                        }
                        events.emit(ShowMessage("API error with ${error.endpoint}: ${error.httpCode} ${error.protonCode} ${error.message}"))
                    }
                }
            }
        }.launchIn(viewModelScope)

        // Background refreshes found no usable session: answer with a selector for the last user.
        viewModelScope.launch {
            for (request in certificates.forkSelectorRequests) {
                val credentials = lastCredentials()?.takeIf { sampleUserId(it.username) == request.userId }
                if (credentials != null) feedSelector(credentials)
            }
        }

        // Connection stats updates will come every 1s when state is Connected
//        connectionManager.connectionStats.onEach {
//            println("Connection stats: $it")
//        }.launchIn(viewModelScope)
    }

    fun connect(vpnConfig: VpnConfig) {
        viewModelScope.launch {
            configStore.updateData { vpnConfig }
        }
        try {
            connectionManager.connect(vpnConfig.toInitialConfig())
        } catch (e: IllegalArgumentException) {
            viewModelScope.launch {
                events.emit(Event.ShowMessage("Invalid configuration: ${e.message}"))
            }
        }
    }

    fun disconnect() {
        connectionManager.disconnect()
    }

    fun onPermissionError(error: VpnPermissionError) {
        val message = when (error) {
            VpnPermissionError.PermissionDenied -> "VPN permission denied"
            VpnPermissionError.VpnNotSupported-> "VPN not supported on this device"
        }
        viewModelScope.launch { events.emit(Event.ShowMessage(message)) }
    }

    /** Like a login: fetches a certificate before connecting. */
    fun refreshCertificate(username: String, password: String) {
        viewModelScope.launch {
            val result = feedSelector(Credentials(username, password))
            events.emit(ShowMessage("Certificate refresh: $result"))
        }
    }

    fun forceCertificateRefresh(username: String) {
        viewModelScope.launch {
            val result = certificates.forceRefresh(sampleUserId(username))
            events.emit(ShowMessage("Forced certificate refresh: $result"))
        }
    }

    // One way to feed a selector: to the connection of the user if there is one, otherwise it
    // refreshes the certificate outside of the connection.
    private suspend fun updateApiSelector() {
        lastCredentials()?.let { feedSelector(it) }
    }

    private suspend fun lastCredentials() = configStore.data.first()?.let { Credentials(it.username, it.password) }

    private suspend fun feedSelector(credentials: Credentials) =
        certificates.feedSelector(sampleUserId(credentials.username), forkSelector(credentials))

    private suspend fun forkSelector(credentials: Credentials): ForkSelectorInfo =
        viewModelScope.async(Dispatchers.IO) {
            getSessionForkSelector(
                app = APP_VERSION,
                user = credentials.username,
                pass = credentials.password,
                child = APP_VERSION,
                muonEnv = MuonEnv.Prod
            ).toCoreApi()
        }.await()
}

enum class ButtonType {
    Loading,
    Connect,
    Disconnect,
}

data class UiState(
    val stateLabel: String,
    val buttonType: ButtonType,
) {
    companion object {
        fun loading() = UiState(
            stateLabel = "",
            buttonType = ButtonType.Loading,
        )
    }
}

sealed interface Event {
    data class ShowMessage(val message: String) : Event
}

private fun PeerConnection.toDisplay() =
    "${entryAddr.toString().removePrefix("/")} $protocol id=$id"
/*
 * Copyright (c) 2026 Proton AG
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

package me.proton.vpn.core.internal

import me.proton.vpn.core.api.AgentConnectionInfo
import me.proton.vpn.core.api.AgentConnectionWaitReason
import me.proton.vpn.core.api.ApiEndpoint
import me.proton.vpn.core.api.CertificateRefreshConfig
import me.proton.vpn.core.api.CertificateRefreshPolicy
import me.proton.vpn.core.api.CertificateRefreshResult
import me.proton.vpn.core.api.CaptivePortalCanary
import me.proton.vpn.core.api.ConnectionMode
import me.proton.vpn.core.api.ConnectionStats
import me.proton.vpn.core.api.Cookie
import me.proton.vpn.core.api.ForkSelectorInfo
import me.proton.vpn.core.api.InterfaceError
import me.proton.vpn.core.api.InterfaceState
import me.proton.vpn.core.api.LocalAgentSettingType
import me.proton.vpn.core.api.LocalAgentStats
import me.proton.vpn.core.api.LocalServiceKind
import me.proton.vpn.core.api.NetShieldLevel
import me.proton.vpn.core.api.PacketCaptureStopReason
import me.proton.vpn.core.api.PacketCaptureFile
import me.proton.vpn.core.api.PacketCaptureInfo
import me.proton.vpn.core.api.Peer
import me.proton.vpn.core.api.PeerConnection
import me.proton.vpn.core.api.LocalAgentSettings
import me.proton.vpn.core.api.LocationCoordinates
import me.proton.vpn.core.api.Logger
import me.proton.vpn.core.api.PeerConnectionWaitReason
import me.proton.vpn.core.api.Restriction
import me.proton.vpn.core.api.SniStrategy
import me.proton.vpn.core.api.VpnConnectionEvent
import me.proton.vpn.core.api.VpnDisconnectError
import me.proton.vpn.core.api.VpnDisconnectError.*
import me.proton.vpn.core.api.VpnErrorEvent
import me.proton.vpn.core.api.VpnProtocol
import me.proton.vpn.core.api.WaitJail
import me.proton.vpn.core.api.WaitJailReason
import uniffi.protun.CaptureStopReason
import uniffi.protun.DisconnectReason
import uniffi.protun.ErrorEvent
import uniffi.protun.Event
import uniffi.protun.FileWriteMode
import me.proton.vpn.core.api.MuonEnv
import uniffi.protun.CertificateDuration
import uniffi.protun.LogLevel
import uniffi.protun.PcapFile
import uniffi.protun.PcapFileInfo
import uniffi.protun.PeerConnectionInfo
import uniffi.protun.PeerInfo
import uniffi.protun.Protocol
import java.io.File
import java.net.InetSocketAddress
import java.net.InetAddress
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

fun List<Peer>.toUniFFI(): List<PeerInfo> = map { peer ->
    PeerInfo(
        peerId = peer.id,
        serverIp = requireNotNull(peer.address.hostAddress),
        serverPublicKey = peer.publicKeyX25519Base64.decodeBase64(),
        tcpPorts = peer.ports[VpnProtocol.WireGuardTcp]?.map { it.toUShort() } ?: emptyList(),
        udpPorts = peer.ports[VpnProtocol.WireGuardUdp]?.map { it.toUShort() } ?: emptyList(),
        tlsPorts = peer.ports[VpnProtocol.Stealth]?.map { it.toUShort() } ?: emptyList(),
        priority = peer.priority,
        exitLabel = peer.exitLabel,
        serverName = peer.serverName,
    )
}

fun PacketCaptureInfo.toUniFFI(): PcapFileInfo = PcapFileInfo(
    when (file) {
        is PacketCaptureFile.Fd -> PcapFile.Fd(file.fd)
        is PacketCaptureFile.Path -> PcapFile.Path(
            file.path.absolutePath,
            if (file.append) FileWriteMode.APPEND else FileWriteMode.OVERWRITE
        )
    },
    maxBytes
)

fun LocalAgentSettings.toUniFFI() = uniffi.protun.LocalAgentSettings(
    splitTcp = splitTcp,
    netshieldLevel = netshieldLevel?.toUniFFI(),
    softJail = softJail,
    portForwarding = portForwarding,
    randomNat = randomNat,
    circumventionRouting = circumventionRouting,
)

fun NetShieldLevel.toUniFFI(): uniffi.protun.NetshieldLevel = when (this) {
    NetShieldLevel.None -> uniffi.protun.NetshieldLevel.NONE
    NetShieldLevel.MalwareFilter -> uniffi.protun.NetshieldLevel.MALWARE_FILTER
    NetShieldLevel.AdsAndMalwareFilter -> uniffi.protun.NetshieldLevel.ADS_AND_MALWARE_FILTER
    NetShieldLevel.AdultAndAdsAndMalwareFilter -> uniffi.protun.NetshieldLevel.ADULT_AND_ADS_AND_MALWARE_FILTER
}

fun ForkSelectorInfo.toUniFFI() = uniffi.protun.ForkSelectorInfo(
    selector = selector,
    cookies = uniffi.protun.Cookies(cookies.map { uniffi.protun.Cookie(it.name, it.value) }),
)

fun PeerConnectionInfo.toCoreApi(): PeerConnection =
    PeerConnection(
        protocol = protocol.toCoreApi(),
        id = peerId,
        entryAddr = InetSocketAddress(entryIp, port.toInt())
    )

fun DisconnectReason.toCoreApi(): VpnDisconnectError = when (this) {
    is DisconnectReason.TunEstablishError -> TunInterfaceError(message)
}

fun Protocol.toCoreApi(): VpnProtocol = when (this) {
    Protocol.WIREGUARD_UDP -> VpnProtocol.WireGuardUdp
    Protocol.WIREGUARD_TCP -> VpnProtocol.WireGuardTcp
    Protocol.STEALTH -> VpnProtocol.Stealth
}

fun CaptureStopReason.toCoreApi(): PacketCaptureStopReason = when (this) {
    CaptureStopReason.AlreadyStopped -> PacketCaptureStopReason.AlreadyStopped
    is CaptureStopReason.Disconnected -> PacketCaptureStopReason.Disconnected(file.toCoreApi().file)
    is CaptureStopReason.MaxSizeReached -> PacketCaptureStopReason.MaxSizeReached(file.toCoreApi().file)
    is CaptureStopReason.Request -> PacketCaptureStopReason.Request(file.toCoreApi().file)
}

fun PcapFileInfo.toCoreApi() = PacketCaptureInfo(
    when (val f = file) {
        is PcapFile.Fd -> PacketCaptureFile.Fd(f.v1)
        is PcapFile.Path -> PacketCaptureFile.Path(
            path = File(f.path),
            append = f.mode == FileWriteMode.APPEND
        )
    },
    maxBytes = maxBytes
)

fun uniffi.protun.WaitJail.toCoreApi(): WaitJail =
    WaitJail(reason.toCoreApi(), code, message)

fun uniffi.protun.WaitJailReason.toCoreApi(): WaitJailReason = when (this) {
    uniffi.protun.WaitJailReason.BAD_USER_BEHAVIOR -> WaitJailReason.BadUserBehavior
    uniffi.protun.WaitJailReason.DISABLED_USER -> WaitJailReason.DisabledUser
    uniffi.protun.WaitJailReason.LOW_PLAN -> WaitJailReason.LowPlan
    uniffi.protun.WaitJailReason.PENDING_INVOICE -> WaitJailReason.PendingInvoice
    uniffi.protun.WaitJailReason.SESSION_OVER_LIMIT -> WaitJailReason.SessionOverLimit
    uniffi.protun.WaitJailReason.WAITING_CLIENT_CHALLENGE_REPLY -> WaitJailReason.WaitingClientChallengeReply
    uniffi.protun.WaitJailReason.NEED2_FA -> WaitJailReason.Need2FA
    uniffi.protun.WaitJailReason.INTERNAL -> WaitJailReason.Internal
    uniffi.protun.WaitJailReason.OTHER -> WaitJailReason.Other
}

fun uniffi.protun.AgentConnectionInfo.toCoreApi() = AgentConnectionInfo(
    serverExitV4 = serverExitV4,
    serverExitV6 = serverExitV6,
    serverMTU = serverMtu?.toInt(),
    userIspIP = userIspIp,
    userIspIpPort = userIspIpPort?.toInt(),
    userIspCountryCode = userIspCountryCode,
    userIspName = userIspName,
    userIspCoordinates = userIspCoordinates?.let {
        LocationCoordinates(latitude = it.latitude, longitude = it.longitude)
    },
    settings = settings.toCoreApi(),
    restrictions = restrictions.map { restriction ->
        when (restriction) {
            is uniffi.protun.Restriction.Streaming -> Restriction.Streaming(restriction.reason)
            is uniffi.protun.Restriction.Torrent -> Restriction.Torrent(restriction.reason)
            is uniffi.protun.Restriction.Other -> Restriction.Other(restriction.reason)
        }
    },
)

fun uniffi.protun.InterfaceState.toCoreApi(ipV6Enabled: Boolean) = when (this) {
    is uniffi.protun.InterfaceState.Up -> InterfaceState.Up(error?.toCoreApi(), ipV6Enabled)
    is uniffi.protun.InterfaceState.Down -> InterfaceState.Down(lastError?.toCoreApi())
}

fun uniffi.protun.InterfaceError.toCoreApi() = when (this) {
    is uniffi.protun.InterfaceError.IoError -> InterfaceError.IoError(error)
}

fun uniffi.protun.PeerConnectionWaitReason.toCoreApi() = when (this) {
    uniffi.protun.PeerConnectionWaitReason.WAITING_FOR_NETWORK ->
        PeerConnectionWaitReason.WaitingForNetwork
}

fun uniffi.protun.LocalAgentSettings.toCoreApi() = LocalAgentSettings(
    splitTcp = splitTcp,
    netshieldLevel = netshieldLevel?.toCoreApi(),
    softJail = softJail,
    portForwarding = portForwarding,
    randomNat = randomNat,
    circumventionRouting = circumventionRouting,
)

fun Event.ConnectionStats.toCoreApi() = ConnectionStats(
    timestampMs = monoTimestampMs,
    receivedBytes = receivedBytes,
    sentBytes = sentBytes,
    timeSinceLastHandshake = timeSinceLastHandshake,
    estimatedLoss = estimatedLoss,
    estimatedRoundTripTime = estimatedRoundTripTime,
)

fun ConnectionMode.toUniFFI(): uniffi.protun.ConnectionMode = when (this) {
    is ConnectionMode.NoLocalAgent ->
        uniffi.protun.ConnectionMode.NoLocalAgent(clientX25519PrivateKeyBase64?.decodeBase64())
    is ConnectionMode.LocalAgent ->
        uniffi.protun.ConnectionMode.LocalAgent(
            userAgent,
            appVersion,
            settings.toUniFFI(),
            muonEnv.toUniFFI(),
            certificateDurationMinutes?.let { CertificateDuration.Minutes(it) }
        )
}

fun MuonEnv.toUniFFI(): uniffi.protun.MuonEnv = when (this) {
    MuonEnv.Prod -> uniffi.protun.MuonEnv.Prod
    is MuonEnv.Atlas -> uniffi.protun.MuonEnv.Atlas(scientist)
    is MuonEnv.CustomServers -> uniffi.protun.MuonEnv.CustomServers(servers, apiPins, arPins)
}

fun SniStrategy.toUniFFI(): uniffi.protun.SniStrategy = when (this) {
    SniStrategy.Random -> uniffi.protun.SniStrategy.RANDOM
    SniStrategy.Top -> uniffi.protun.SniStrategy.TOP
}

fun Event.LocalAgentStats.toCoreApi() = LocalAgentStats(
    bytesReceived = bytesReceived,
    bytesSent = bytesSent,
    maliciousBlocked = maliciousBlocked,
    adsBlocked = adsBlocked,
    trackersBlocked = trackersBlocked,
    adultContentBlocked = adultContentBlocked,
    dataSaved = dataSaved,
)

fun uniffi.protun.NetshieldLevel.toCoreApi(): NetShieldLevel = when (this) {
    uniffi.protun.NetshieldLevel.NONE -> NetShieldLevel.None
    uniffi.protun.NetshieldLevel.MALWARE_FILTER -> NetShieldLevel.MalwareFilter
    uniffi.protun.NetshieldLevel.ADS_AND_MALWARE_FILTER -> NetShieldLevel.AdsAndMalwareFilter
    uniffi.protun.NetshieldLevel.ADULT_AND_ADS_AND_MALWARE_FILTER -> NetShieldLevel.AdultAndAdsAndMalwareFilter
}

fun uniffi.protun.LocalAgentSettingType.toCoreApi(): LocalAgentSettingType = when (this) {
    uniffi.protun.LocalAgentSettingType.NETSHIELD_LEVEL -> LocalAgentSettingType.NetshieldLevel
    uniffi.protun.LocalAgentSettingType.BOUNCING -> LocalAgentSettingType.Bouncing
    uniffi.protun.LocalAgentSettingType.PORT_FORWARDING -> LocalAgentSettingType.PortForwarding
    uniffi.protun.LocalAgentSettingType.SPLIT_TCP -> LocalAgentSettingType.SplitTcp
    uniffi.protun.LocalAgentSettingType.SAFE_MODE -> LocalAgentSettingType.SafeMode
    uniffi.protun.LocalAgentSettingType.RANDOM_NAT -> LocalAgentSettingType.RandomNat
}

fun uniffi.protun.PvpnClientLocalServiceKind.toCoreApi(): LocalServiceKind = when (this) {
    uniffi.protun.PvpnClientLocalServiceKind.OUT_OF_TUNNEL_PROXY -> LocalServiceKind.OutOfTunnelProxy
}

fun LocalServiceKind.toUniFFI(): uniffi.protun.PvpnClientLocalServiceKind = when (this) {
    LocalServiceKind.OutOfTunnelProxy -> uniffi.protun.PvpnClientLocalServiceKind.OUT_OF_TUNNEL_PROXY
}

fun CaptivePortalCanary.toUniFFI(): uniffi.protun.CaptivePortalCanary = when (this) {
    CaptivePortalCanary.Apple -> uniffi.protun.CaptivePortalCanary.APPLE
    CaptivePortalCanary.Google -> uniffi.protun.CaptivePortalCanary.GOOGLE
    CaptivePortalCanary.Firefox -> uniffi.protun.CaptivePortalCanary.FIREFOX
    CaptivePortalCanary.Microsoft -> uniffi.protun.CaptivePortalCanary.MICROSOFT
}

fun Event.toCoreApi(): VpnConnectionEvent? = when (this) {
    is Event.ConnectionStats -> null // ConnectionStats are exposed in a dedicated flow, not as events
    is Event.LocalAgentStats -> null // LocalAgentStats are exposed in localAgentStats flow, not as events
    is Event.LocalServiceAuthorizationRequested -> VpnConnectionEvent.LocalServiceAuthorizationRequested(
        service = service.toCoreApi(),
        // The IP comes as a literal address string from the native side (no DNS lookup is performed).
        peerIp = InetAddress.getByName(peerIp),
        peerPort = peerPort,
    )
    is Event.CaptivePortalDetected -> VpnConnectionEvent.CaptivePortalDetected(
        captivePortalUrl = captivePortalUrl,
    )
    is Event.PacketCaptureStarted -> VpnConnectionEvent.PacketCaptureStarted(info.toCoreApi())
    is Event.PacketCaptureStopped -> VpnConnectionEvent.PacketCaptureStopped(reason.toCoreApi())
    is Event.LocalAgentError -> VpnConnectionEvent.Error(error.toCoreApi())
}

internal fun ErrorEvent.toCoreApi(): VpnErrorEvent = when (this) {
    ErrorEvent.ForkSelectorNeeded -> VpnErrorEvent.ForkSelectorNeeded
    is ErrorEvent.ApiError -> VpnErrorEvent.ApiError(endpoint.toCoreApi(), httpCode, protonCode, message, refreshTokenInvalid)
    is ErrorEvent.LocalAgentSettingPolicyRefused -> VpnErrorEvent.LocalAgentSettingPolicyRefused(setting.toCoreApi())
    ErrorEvent.CertificateRefreshFatalError -> VpnErrorEvent.CertificateRefreshFatalError
}

private fun uniffi.protun.ApiEndpoint.toCoreApi(): ApiEndpoint = when (this) {
    uniffi.protun.ApiEndpoint.AUTH -> ApiEndpoint.Auth
    uniffi.protun.ApiEndpoint.CERTIFICATE_REFRESH -> ApiEndpoint.CertificateRefresh
}

fun uniffi.protun.AgentConnectionWaitReason.toCoreApi(): AgentConnectionWaitReason =
    when (this) {
        is uniffi.protun.AgentConnectionWaitReason.HardJailed ->
            AgentConnectionWaitReason.HardJailed(jails.map { it.toCoreApi() })

        uniffi.protun.AgentConnectionWaitReason.SoftJailed ->
            AgentConnectionWaitReason.SoftJailed
    }

fun uniffi.protun.ForkSelectorInfo.toCoreApi() = ForkSelectorInfo(
    selector = selector,
    cookies = cookies.items.map { Cookie(it.name, it.value) },
)

@OptIn(ExperimentalEncodingApi::class)
fun String.decodeBase64(): ByteArray = Base64.decode(this)
fun CertificateRefreshConfig.toUniFFI() = uniffi.protun.CertificateRefreshConfig(
    userAgent = userAgent,
    appVersion = appVersion,
    muonEnv = muonEnv.toUniFFI(),
    certificateDuration = certificateDurationMinutes?.let { CertificateDuration.Minutes(it) },
)

/** protun asks it on its threads; an app policy that fails doesn't stop refreshes. */
fun CertificateRefreshPolicy.toUniFFI(logger: Logger) = object : uniffi.protun.RefreshPolicy {
    override fun shouldScheduleRefresh(userId: String): Boolean =
        runCatching { this@toUniFFI.shouldScheduleRefresh(userId) }
            .onFailure { logger.log(LogLevel.ERROR, "certificate refresh policy failed, scheduling: $it") }
            .getOrDefault(true)
}

fun uniffi.protun.CertificateRefreshResult.toCoreApi(): CertificateRefreshResult = when (this) {
    is uniffi.protun.CertificateRefreshResult.Success ->
        CertificateRefreshResult.Success(refreshAt.epochSecondsToDate(), expiresAt.epochSecondsToDate())
    is uniffi.protun.CertificateRefreshResult.NotDue -> CertificateRefreshResult.NotDue
    uniffi.protun.CertificateRefreshResult.Disabled -> CertificateRefreshResult.Disabled
    uniffi.protun.CertificateRefreshResult.Cancelled -> CertificateRefreshResult.Cancelled
    uniffi.protun.CertificateRefreshResult.SkippedConnectionActive -> CertificateRefreshResult.SkippedConnectionActive
    uniffi.protun.CertificateRefreshResult.SessionNeeded -> CertificateRefreshResult.SessionNeeded
    is uniffi.protun.CertificateRefreshResult.Failed -> CertificateRefreshResult.Failed(error.toCoreApi(), retryable)
}

/** Seconds since the Unix epoch, as protun gives times. */
internal fun ULong.epochSecondsToDate() = java.util.Date(toLong().coerceIn(0, Long.MAX_VALUE / 1000) * 1000)

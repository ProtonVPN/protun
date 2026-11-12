/*
 * Copyright (c) 2026. Proton AG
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

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.withContext
import me.proton.vpn.core.api.CertificateManager
import me.proton.vpn.core.api.CertificateRefreshResult
import me.proton.vpn.core.api.ConnectionMode
import me.proton.vpn.core.api.ForkSelectorInfo
import me.proton.vpn.core.api.ForkSelectorRequest
import me.proton.vpn.core.api.Logger
import me.proton.vpn.core.service.ConnectionManager
import uniffi.protun.Connection
import uniffi.protun.LogLevel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import uniffi.protun.CertificateRefreshResult as ProtunResult

/** Certificate refreshes of protun for a user, with the user's cache. Calls block. */
internal interface ProtunCertificates {
    fun feedSelector(userId: String, selector: ForkSelectorInfo): ProtunResult
    fun forceRefresh(userId: String, invalidate: Boolean): ProtunResult
    fun nextRefreshAt(userId: String): ULong?
}

internal class ProtunCertificatesImpl(
    private val manager: uniffi.protun.CertificateManager,
    private val cache: PersistentCacheStorage,
) : ProtunCertificates {
    override fun feedSelector(userId: String, selector: ForkSelectorInfo) =
        manager.feedSelector(userId, cache.cacheFor(userId), selector.toUniFFI())

    override fun forceRefresh(userId: String, invalidate: Boolean) =
        manager.forceRefresh(userId, cache.cacheFor(userId), invalidate)

    override fun nextRefreshAt(userId: String) = manager.nextRefreshAt(userId, cache.cacheFor(userId))
}

/**
 * For logs. The generated `toString()` of the variants without fields prints the class name, which R8 obfuscates
 * in release builds.
 */
internal fun ProtunResult.toLogString(): String = when (this) {
    is ProtunResult.Success ->
        "Success(refreshAt=${refreshAt.toLogDate()}, expiresAt=${expiresAt.toLogDate()}, " +
            "nextAttemptAt=${nextAttemptAt.toLogDate()})"
    is ProtunResult.NotDue -> "NotDue(nextAttemptAt=${nextAttemptAt.toLogDate()})"
    ProtunResult.Disabled -> "Disabled"
    ProtunResult.Cancelled -> "Cancelled"
    ProtunResult.SkippedConnectionActive -> "SkippedConnectionActive"
    ProtunResult.SessionNeeded -> "SessionNeeded"
    is ProtunResult.Failed ->
        "Failed(error=${error.toCoreApi()}, retryable=$retryable, nextAttemptAt=${nextAttemptAt.toLogDate()})"
}

private const val LOG_DATE_PATTERN = "yyyy-MM-dd HH:mm:ss 'UTC'"

/** Seconds since the Unix epoch as a UTC date for logs, e.g. `2026-11-13 23:43:54 UTC`. */
private fun ULong?.toLogDate(): String {
    if (this == null) return "null"
    // SimpleDateFormat because java.time needs API 26 (minSdk is 25). It isn't thread-safe, so it isn't shared:
    // results are logged on different threads, a few times a day.
    val format = SimpleDateFormat(LOG_DATE_PATTERN, Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
    return format.format(epochSecondsToDate())
}

/** The active [ConnectionMode.LocalAgent] connection of a user, if there is one. */
internal interface LocalAgentConnections {
    /** Hands the selector to the active local agent connection of [userId]. False if there is none. */
    fun tryProvideApiForkSelector(userId: String, selector: ForkSelectorInfo): Boolean

    /** Makes the active local agent connection of [userId] replace its certificate. False if there is none. */
    fun tryForceRefreshCertificate(userId: String): Boolean
}

internal class ServiceLocalAgentConnections(
    /** The connection manager of the service, null while there is none. */
    private val connectionManager: () -> ConnectionManager?,
) : LocalAgentConnections {

    override fun tryProvideApiForkSelector(userId: String, selector: ForkSelectorInfo): Boolean =
        withActiveConnectionOf(userId) { it.provideApiForkSelector(selector.toUniFFI()) }

    override fun tryForceRefreshCertificate(userId: String): Boolean =
        withActiveConnectionOf(userId) { it.invalidateCertificate() }

    private fun withActiveConnectionOf(userId: String, call: (Connection) -> Unit): Boolean {
        val connection = activeConnectionOf(userId) ?: return false
        return try {
            call(connection)
            true
        } catch (_: IllegalStateException) {
            // Destroyed after it was read: it has ended, so there is none. The UniFFI-generated wrapper throws a plain
            // IllegalStateException for a destroyed object; nothing more specific is available.
            false
        }
    }

    private fun activeConnectionOf(userId: String) =
        connectionManager()?.activeConnection
            ?.takeIf { (it.currentConfig.mode as? ConnectionMode.LocalAgent)?.userId == userId }
            ?.connection
}

/**
 * The [CertificateManager] of the core: sends what concerns the user's active local agent
 * connection to it, and runs the rest with protun outside of the connection.
 */
internal class CertificateManagerImpl(
    private val protunCertificates: ProtunCertificates,
    private val connections: LocalAgentConnections,
    private val logger: Logger,
) : CertificateManager {

    // A few requests at most (one per refresh without a session); bounded so that it can't grow while nobody receives.
    private val requests = Channel<ForkSelectorRequest>(capacity = 16, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    override val forkSelectorRequests: ReceiveChannel<ForkSelectorRequest> = requests

    override suspend fun feedSelector(userId: String, selector: ForkSelectorInfo): CertificateRefreshResult {
        if (connections.tryProvideApiForkSelector(userId, selector))
            return CertificateRefreshResult.SkippedConnectionActive
        val result = withContext(Dispatchers.IO) { protunCertificates.feedSelector(userId, selector) }
        log("certificate refresh with a fed fork selector: ${result.toLogString()}")
        // No request on failure: a failing selector would loop.
        return result.toCoreApi()
    }

    override suspend fun forceRefresh(userId: String, invalidate: Boolean): CertificateRefreshResult {
        // The connection replaces the certificate whatever [invalidate] says.
        if (connections.tryForceRefreshCertificate(userId))
            return CertificateRefreshResult.SkippedConnectionActive
        val result = withContext(Dispatchers.IO) { protunCertificates.forceRefresh(userId, invalidate) }
        log("forced certificate refresh: ${result.toLogString()}")
        requestSelectorIfNeeded(userId, result)
        return result.toCoreApi()
    }

    override suspend fun nextRefreshAt(userId: String): Date? =
        withContext(Dispatchers.IO) { protunCertificates.nextRefreshAt(userId)?.epochSecondsToDate() }

    private fun requestSelectorIfNeeded(userId: String, result: ProtunResult) {
        if (result is ProtunResult.SessionNeeded)
            requests.trySend(ForkSelectorRequest(userId))
    }

    private fun log(message: String) = logger.log(LogLevel.INFO, message)
}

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

package me.proton.vpn.core.api

import androidx.work.WorkManager
import kotlinx.coroutines.channels.ReceiveChannel
import java.util.Date

/**
 * Parameters for certificate refreshes outside of the VPN connection, given to
 * [ProtonVpnCore.create]. Use the same values as in [ConnectionMode.LocalAgent].
 *
 * @param refreshPolicy Whether background refreshes are to be scheduled, see
 *   [CertificateRefreshPolicy]. Always, by default.
 * @param workManager The [WorkManager] background refreshes are scheduled with, for apps that initialize
 *   or replace it themselves (e.g. a fake in tests). [WorkManager.getInstance] by default.
 */
data class CertificateRefreshConfig(
    val userAgent: String,
    val appVersion: String,
    val muonEnv: MuonEnv = MuonEnv.Prod,
    /** How long the certificate should stay valid, null means "use default". */
    val certificateDurationMinutes: UInt? = null,
    val refreshPolicy: CertificateRefreshPolicy = CertificateRefreshPolicy { true },
    val workManager: (() -> WorkManager)? = null,
)

/**
 * Policy allowing client app to control if scheduled refreshes should continue (app might decide not to continue if
 * the app hasn't been actively used or given user is logged-out).
 */
fun interface CertificateRefreshPolicy {
    fun shouldScheduleRefresh(userId: String): Boolean
}

/**
 * Manages refreshing users' certificates outside of the connection, see [ProtonVpnCore.certificates].
 * Refreshes are coordinated with [ConnectionMode.LocalAgent]: when a connection with local agent starts,
 * the refresh (if any) is interrupted, and the connection will take over remaining work for the refresh.
 */
interface CertificateManager {

    /**
     * Fork selector requests from refreshes outside of the connection that
     * found no usable API session. Client app should fetch the selector and pass it with [feedSelector].
     * A connection asks with [VpnErrorEvent.ForkSelectorNeeded] instead. Never sent because feeding a
     * selector failed, to avoid busy loop.
     */
    val forkSelectorRequests: ReceiveChannel<ForkSelectorRequest>

    /**
     * Gives a fork selector for [userId], e.g. after login or as an answer to a request. It goes
     * to the user's active [ConnectionMode.LocalAgent] connection if there is one (returning
     * [CertificateRefreshResult.SkippedConnectionActive]). Otherwise a new API session is opened
     * with it (replacing the stored one) and a certificate is fetched, which the next connection
     * picks up.
     */
    suspend fun feedSelector(userId: String, selector: ForkSelectorInfo): CertificateRefreshResult

    /**
     * Debug: refreshes the certificate of [userId] now with the stored session. With [invalidate]
     * the stored certificate is removed first, otherwise it stays until a new one is stored. With
     * an active [ConnectionMode.LocalAgent] connection of the user, the connection replaces its
     * certificate instead.
     */
    suspend fun forceRefresh(userId: String, invalidate: Boolean = false): CertificateRefreshResult

    /**
     * When the next background refresh for [userId] is due: now if there is no certificate yet
     * (it gets one with the stored session, or asks for a selector). Null if the
     * [CertificateRefreshPolicy] says not to schedule.
     */
    suspend fun nextRefreshAt(userId: String): Date?

    /**
     * Queues the background refresh of [userId] that might have been previously disabled by a
     * policy or after too many retries.
     */
    fun rescheduleRefreshes(userId: String)
}

/** The core needs a fork selector for [userId], see [CertificateManager.forkSelectorRequests]. */
data class ForkSelectorRequest(val userId: String)

/** Outcome of a certificate refresh. */
sealed interface CertificateRefreshResult {

    /** The certificate is stored: when the API wants it refreshed, and when it expires. */
    data class Success(val refreshAt: Date, val expiresAt: Date) : CertificateRefreshResult

    /** A background refresh that wasn't due yet: nothing was done. */
    data object NotDue : CertificateRefreshResult

    /** A background refresh while scheduling is off: nothing was done. */
    data object Disabled : CertificateRefreshResult

    /** A [ConnectionMode.LocalAgent] connection started and took over. What was stored stays. */
    data object Cancelled : CertificateRefreshResult

    /** A [ConnectionMode.LocalAgent] connection of the user is active and takes care of it. */
    data object SkippedConnectionActive : CertificateRefreshResult

    /** There is no usable API session: a fork selector is needed. */
    data object SessionNeeded : CertificateRefreshResult

    /** The refresh failed; [retryable] tells whether trying again later may help. */
    data class Failed(val error: VpnErrorEvent, val retryable: Boolean) : CertificateRefreshResult
}

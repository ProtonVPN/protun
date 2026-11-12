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

import kotlinx.coroutines.channels.ReceiveChannel
import java.util.Date

/**
 * Parameters for certificate refreshes outside of the VPN connection, given to
 * [ProtonVpnCore.create]. Use the same values as in [ConnectionMode.LocalAgent].
 *
 * @param refreshPolicy Whether background refreshes are to be scheduled, see
 *   [CertificateRefreshPolicy]. Always, by default.
 */
data class CertificateRefreshConfig(
    val userAgent: String,
    val appVersion: String,
    val muonEnv: MuonEnv = MuonEnv.Prod,
    /** How long the certificate should stay valid, null means "use default". */
    val certificateDurationMinutes: UInt? = null,
    val refreshPolicy: CertificateRefreshPolicy = CertificateRefreshPolicy { true },
)

/**
 * Answers, each time it matters, whether background refreshes of a user are to be scheduled, e.g.
 * not when the app hasn't been used for a while: asked when a refresh is done and before a
 * scheduled one runs. Asking at the time means the answer follows the wall clock, also after the
 * device slept.
 *
 * Called on background threads; must be quick and only answer (no side effects).
 * [CertificateManager.feedSelector] and [CertificateManager.forceRefresh] refresh either way.
 */
fun interface CertificateRefreshPolicy {
    fun shouldScheduleRefresh(userId: String): Boolean
}

/**
 * Manages refreshing users' certificates outside of the connection, see [ProtonVpnCore.certificates].
 * Refreshes are coordinated with [ConnectionMode.LocalAgent] - when it starts refresh is interrupted
 * and connection will take over remaining work for the refresh.
 */
interface CertificateManager {

    /**
     * Requests for a fork selector: a background or forced refresh found no usable API session
     * for the user. For each request, get a fork selector for its user and call [feedSelector]
     * with it. Never sent because feeding a selector failed, so answering can't loop. Each request
     * is received once; a few wait in a buffer while nobody receives (beyond that the oldest are
     * dropped).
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
     * When the next background refresh for [userId] is due. Null if there is no certificate yet or
     * the [CertificateRefreshPolicy] says not to schedule.
     */
    suspend fun nextRefreshAt(userId: String): Date?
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

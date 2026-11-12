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

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import me.proton.vpn.core.api.CertificateRefreshResult
import me.proton.vpn.core.api.ForkSelectorInfo
import me.proton.vpn.core.api.ForkSelectorRequest
import me.proton.vpn.core.api.Logger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.protun.ApiEndpoint
import uniffi.protun.ErrorEvent
import uniffi.protun.LogLevel
import uniffi.protun.CertificateRefreshResult as ProtunResult

private const val USER = "user"
private const val NOW_MS = 1_000_000_000L
private const val NOW = NOW_MS / 1000

private class FakeProtun : ProtunCertificates {
    var result: ProtunResult = ProtunResult.Success(NOW.toULong() + 100u, NOW.toULong() + 200u, NOW.toULong() + 100u)
    var nextRefreshAt: ULong? = null
    val calls = mutableListOf<String>()

    override fun feedSelector(userId: String, selector: ForkSelectorInfo) = result.also { calls += "feed" }
    override fun forceRefresh(userId: String, invalidate: Boolean) = result.also { calls += "force" }
    override fun runScheduled(userId: String) = result.also { calls += "scheduled" }
    override fun nextRefreshAt(userId: String) = nextRefreshAt
    override fun clearCache(userId: String) { calls += "clear" }
}

private class FakeConnections(var activeUser: String? = null) : LocalAgentConnections {
    val provided = mutableListOf<ForkSelectorInfo>()
    var invalidated = 0

    override fun tryProvideApiForkSelector(userId: String, selector: ForkSelectorInfo) =
        (userId == activeUser).also { if (it) provided += selector }

    override fun tryForceRefreshCertificate(userId: String) = (userId == activeUser).also { if (it) invalidated++ }
}

/** What is queued per user: the delay in ms from [NOW_MS], absent when cancelled. */
private class FakeScheduler : CertificateRefreshScheduler {
    val queued = mutableMapOf<String, Long>()
    val running = mutableSetOf<String>()
    /** The users whose job was queued from their running job, to run after it. */
    val afterRunning = mutableSetOf<String>()
    override fun schedule(userId: String, at: ULong?, fromRunningJob: Boolean) {
        if (at == null) {
            if (!fromRunningJob) queued.remove(userId)
            return
        }
        queued[userId] = delayUntilMs(at, NOW_MS)
        if (fromRunningJob) afterRunning += userId else afterRunning -= userId
    }
    override fun scheduleIfNone(userId: String, at: ULong) {
        if (userId !in queued && userId !in running) queued[userId] = delayUntilMs(at, NOW_MS)
    }
}

private object NoLogger : Logger {
    override fun log(level: LogLevel, message: String) {}
}

class CertificateManagerImplTest {

    private val protun = FakeProtun()
    private val connections = FakeConnections()
    private val queue = FakeScheduler()
    private val manager = CertificateManagerImpl(
        protunCertificates = protun,
        connections = connections,
        scheduler = queue,
        logger = NoLogger,
        // Runs background work right away.
        backgroundScope = CoroutineScope(Dispatchers.Unconfined),
    )
    private val selector = ForkSelectorInfo("selector", emptyList())

    @Test
    fun `a selector goes to the active connection of the user`() = runBlocking {
        connections.activeUser = USER

        val result = manager.feedSelector(USER, selector)

        assertEquals(CertificateRefreshResult.SkippedConnectionActive, result)
        assertEquals(listOf(selector), connections.provided)
        assertTrue(protun.calls.isEmpty())
    }

    @Test
    fun `without a connection of the user a selector refreshes and schedules the next refresh`() = runBlocking {
        connections.activeUser = "someone else"

        val result = manager.feedSelector(USER, selector)

        assertTrue(result is CertificateRefreshResult.Success)
        assertEquals(listOf("feed"), protun.calls)
        assertEquals(100_000L, queue.queued[USER])
    }

    @Test
    fun `a selector the API rejects asks for no new one and keeps the queued job`() = runBlocking {
        queue.queued[USER] = 1
        protun.result = ProtunResult.SessionNeeded

        manager.feedSelector(USER, selector)

        assertNull(manager.forkSelectorRequests.tryReceive().getOrNull())
        assertEquals("the stored session may still work", 1L, queue.queued[USER])
    }

    @Test
    fun `a forced refresh goes to the active connection of the user`() = runBlocking {
        connections.activeUser = USER

        assertEquals(CertificateRefreshResult.SkippedConnectionActive, manager.forceRefresh(USER))
        assertEquals(1, connections.invalidated)
        assertTrue(protun.calls.isEmpty())
    }

    @Test
    fun `a forced refresh without a session asks for a selector`() = runBlocking {
        protun.result = ProtunResult.SessionNeeded

        assertEquals(CertificateRefreshResult.SessionNeeded, manager.forceRefresh(USER))
        assertEquals(ForkSelectorRequest(USER), manager.forkSelectorRequests.tryReceive().getOrNull())
        assertNull(queue.queued[USER])
    }

    @Test
    fun `a scheduled refresh that is not due is queued again for its time`() = runBlocking {
        protun.result = ProtunResult.NotDue(NOW.toULong() + 60u)

        manager.runScheduled(USER)

        assertEquals(60_000L, queue.queued[USER])
        assertTrue("queued after the running job, not in its place", USER in queue.afterRunning)
    }

    @Test
    fun `refreshes outside of the job replace the queued job`() = runBlocking {
        manager.feedSelector(USER, selector)

        assertEquals(100_000L, queue.queued[USER])
        assertTrue(queue.afterRunning.isEmpty())
    }

    @Test
    fun `a time too far to count in milliseconds is not taken for now`() {
        assertTrue(delayUntilMs(ULong.MAX_VALUE, NOW_MS) > 0)
    }

    @Test
    fun `a failed scheduled refresh is queued for the retry protun gives`() = runBlocking {
        val error = ErrorEvent.ApiError(ApiEndpoint.CERTIFICATE_REFRESH, null, null, "busy", false)
        protun.result = ProtunResult.Failed(error, true, NOW.toULong() - 5u)

        manager.runScheduled(USER)

        assertEquals("a time that has passed runs at once", 0L, queue.queued[USER])
    }

    @Test
    fun `a failed selector with no retry keeps the queued job`() = runBlocking {
        queue.queued[USER] = 1
        val error = ErrorEvent.ApiError(ApiEndpoint.CERTIFICATE_REFRESH, null, null, "rejected", false)
        protun.result = ProtunResult.Failed(error, false, null)

        manager.feedSelector(USER, selector)

        assertEquals("the stored session and certificate may still work", 1L, queue.queued[USER])
    }

    @Test
    fun `a scheduled refresh without a session asks for a selector and queues nothing`() = runBlocking {
        protun.result = ProtunResult.SessionNeeded

        manager.runScheduled(USER)

        assertEquals(ForkSelectorRequest(USER), manager.forkSelectorRequests.tryReceive().getOrNull())
        assertNull(queue.queued[USER])
    }

    @Test
    fun `a refresh a connection took over leaves the job to the end of the connection`() = runBlocking {
        queue.queued[USER] = 1
        protun.result = ProtunResult.Cancelled

        manager.runScheduled(USER)

        assertEquals(1L, queue.queued[USER])
    }

    @Test
    fun `the end of a connection reschedules`() {
        protun.nextRefreshAt = NOW.toULong() + 30u

        manager.connectionEnded(USER)

        assertEquals(30_000L, queue.queued[USER])
    }

    @Test
    fun `the end of a connection cancels the job when the policy says no, e g after a logout`() {
        queue.queued[USER] = 1
        protun.nextRefreshAt = null

        manager.connectionEnded(USER)

        assertNull(queue.queued[USER])
    }

    @Test
    fun `rescheduling (as at app start) queues a job unless one runs`() {
        queue.running += "running"
        protun.nextRefreshAt = NOW.toULong() + 30u

        manager.rescheduleRefreshes(USER)
        manager.rescheduleRefreshes("running")

        assertEquals(30_000L, queue.queued[USER])
        assertNull("a running job is kept", queue.queued["running"])
    }

    @Test
    fun `rescheduling when the policy says no queues nothing`() {
        protun.nextRefreshAt = null

        manager.rescheduleRefreshes(USER)

        assertNull(queue.queued[USER])
    }

    @Test
    fun `rescheduling keeps a retry that waits`() {
        queue.queued[USER] = 3_600_000L // A retry after a failure, e.g. Retry-After.
        protun.nextRefreshAt = NOW.toULong() - 10u // The refresh time passed: the failure was after it.

        manager.rescheduleRefreshes(USER)

        assertEquals(3_600_000L, queue.queued[USER])
    }

    @Test
    fun `a job the policy stops queues nothing`() = runBlocking {
        protun.result = ProtunResult.Disabled

        manager.runScheduled(USER)

        assertNull(queue.queued[USER])
    }

    @Test
    fun `a forgotten user has no job, and their cache is cleared through protun`() = runBlocking {
        manager.feedSelector(USER, selector)

        manager.forget(USER)

        assertNull(queue.queued[USER])
        assertEquals("clear", protun.calls.last())
    }

    @Test
    fun `results are logged with their names, which survive obfuscation`() {
        assertEquals("SessionNeeded", ProtunResult.SessionNeeded.toLogString())
        assertEquals("NotDue(nextAttemptAt=1970-01-01 00:00:05 UTC)", ProtunResult.NotDue(5u).toLogString())
        assertEquals(
            "Success(refreshAt=2026-11-13 23:43:54 UTC, expiresAt=2026-11-13 23:48:54 UTC, nextAttemptAt=null)",
            ProtunResult.Success(1794613434u, 1794613734u, null).toLogString(),
        )
    }
}

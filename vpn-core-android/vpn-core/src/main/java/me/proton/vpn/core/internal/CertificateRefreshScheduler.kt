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

import android.content.Context
import android.util.Log
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import java.util.concurrent.TimeUnit

/**
 * Runs [CertificateRefreshWorker] for a user at the times protun gives: protun decides when, this
 * only runs a job then. One job per user.
 */
internal interface CertificateRefreshScheduler {
    /**
     * Runs the job of [userId] at [at] (seconds since the Unix epoch; a time that has passed means
     * now), in place of the one queued before; null cancels the queued job. [fromRunningJob]:
     * called from the job of [userId] as it ends, which is the only one queued then: the next one
     * runs after it, and null leaves it to end.
     */
    fun schedule(userId: String, at: ULong?, fromRunningJob: Boolean = false)

    /**
     * Runs the job of [userId] at [at] unless one is queued or running already, which is kept: it
     * may be a retry that waits (half way to the expiry, Retry-After), or the job the process was
     * started for.
     */
    fun scheduleIfNone(userId: String, at: ULong)
}

internal class WorkManagerCertificateRefreshScheduler(
    private val context: Context,
    private val wallClockMs: WallClockMs,
) : CertificateRefreshScheduler {

    override fun schedule(userId: String, at: ULong?, fromRunningJob: Boolean) {
        if (at == null) {
            // The running job is about to end; cancelling it would only record it as cancelled.
            if (!fromRunningJob) WorkManager.getInstance(context).cancelUniqueWork(uniqueWorkName(userId))
            return
        }
        // Replacing a running job cancels it: from the job itself, the next one is queued after it.
        enqueue(userId, at, if (fromRunningJob) ExistingWorkPolicy.APPEND_OR_REPLACE else ExistingWorkPolicy.REPLACE)
    }

    override fun scheduleIfNone(userId: String, at: ULong) = enqueue(userId, at, ExistingWorkPolicy.KEEP)

    private fun enqueue(userId: String, at: ULong, policy: ExistingWorkPolicy) {
        val request = OneTimeWorkRequestBuilder<CertificateRefreshWorker>()
            .setInitialDelay(delayUntilMs(at, wallClockMs()), TimeUnit.MILLISECONDS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setInputData(workDataOf(CertificateRefreshWorker.USER_ID_KEY to userId))
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(uniqueWorkName(userId), policy, request)
    }

    private fun uniqueWorkName(userId: String) = "cert-refresh-$userId"
}

/** Seconds whose milliseconds fit in a Long. */
private val MAX_SECONDS = (Long.MAX_VALUE / 1000).toULong()

/** The delay until [at] (seconds since the Unix epoch) from [nowMs]; 0 for a time that has passed. */
internal fun delayUntilMs(at: ULong, nowMs: Long): Long =
    (at.coerceAtMost(MAX_SECONDS).toLong() * 1000 - nowMs).coerceAtLeast(0)

/** The background job: a refresh when protun says it is due. */
internal class CertificateRefreshWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        if (!DependencyContainer.isInitialized) {
            Log.e(
                "ProtonVpnService", "Dependencies are not initialized. " +
                        "Make sure ProtonVpnCore.create() is called in Application.onCreate()"
            )
            return Result.failure()
        }

        val userId = inputData.getString(USER_ID_KEY)
        if (userId != null) {
            // Protun decides when to try again, so WorkManager's own retries aren't used.
            DependencyContainer.certificates?.runScheduled(userId)
        }
        return Result.success()
    }

    companion object {
        const val USER_ID_KEY = "userId"
    }
}

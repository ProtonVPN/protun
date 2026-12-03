/*
 * Copyright (c) 2025. Proton AG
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

import android.annotation.SuppressLint
import android.content.Context
import androidx.annotation.VisibleForTesting
import androidx.work.WorkManager
import me.proton.vpn.core.api.CertificateRefreshConfig
import me.proton.vpn.core.api.ForegroundServiceNotificationFactory
import me.proton.vpn.core.api.Logger
import me.proton.vpn.core.api.SystemEventHandler
import me.proton.vpn.core.service.ConnectionManager
import me.proton.vpn.core.service.usecases.EstablishTun
import me.proton.vpn.core.service.usecases.EstablishTunImpl
import me.proton.vpn.core.service.usecases.NetworkObserver
import uniffi.protun.ClientLogger
import uniffi.protun.Coordinator
import uniffi.protun.LogLevel
import uniffi.protun.initLogger
import java.io.File

fun interface WallClockMs {
    operator fun invoke(): Long
}

/**
 * Simple internal dependency container for core to avoid introducing dependency on DI frameworks.
 * Needed to provide dependencies to system-instantiated components like ProTunVpnService.
 */
internal object DependencyContainer {

    private var _logger: Logger? = null
    private var _notificationFactory: ForegroundServiceNotificationFactory? = null
    private var _systemEventHandler: SystemEventHandler? = null
    @SuppressLint("StaticFieldLeak")
    private var _appContext: Context? = null
    private var _wallClockMs: WallClockMs? = null
    private var _nativeLogLevel: LogLevel? = null
    private var _cache: PersistentCacheStorage? = null
    private var _certificateRefreshConfig: CertificateRefreshConfig? = null

    // Use lazy field to get synchronized initialization of native logger.
    private val nativeLogger by lazy {
        _nativeLogLevel?.let { nativeLogLevel ->
            initLogger(nativeLogLevel, object : ClientLogger {
                override fun log(level: LogLevel, message: String) {
                    logger.log(level, message)
                }
            })
        }
    }

    fun initialize(
        context: Context,
        logger: Logger,
        notificationFactory: ForegroundServiceNotificationFactory,
        systemEventHandler: SystemEventHandler,
        wallClockMs: WallClockMs = WallClockMs { System.currentTimeMillis() },
        nativeLogLevel: LogLevel?,
        cache: PersistentCacheStorage? = null,
        certificateRefreshConfig: CertificateRefreshConfig? = null,
    ) {
        _appContext = context.applicationContext
        _logger = logger
        _notificationFactory = notificationFactory
        _systemEventHandler = systemEventHandler
        _wallClockMs = wallClockMs
        _nativeLogLevel = nativeLogLevel
        _cache = cache
        _certificateRefreshConfig = certificateRefreshConfig
    }

    fun ensureNativeLogInitialized() {
        // Access lazy field to make sure it's initialized.
        nativeLogger
    }

    val isInitialized get() = _appContext != null

    // Method to clear the dependencies to be used for test cleanup.
    @VisibleForTesting
    fun clear() {
        _appContext = null
        _logger = null
        _notificationFactory = null
        _systemEventHandler = null
        _wallClockMs = null
    }

    // Lazy-initialized internal dependencies
    private val networkObserver: NetworkObserver by lazy {
        NetworkObserver(appContext, logger)
    }

    private val establishTun: EstablishTun by lazy {
        EstablishTunImpl()
    }

    private val connectionManagerLazy = lazy {
        ConnectionManager(
            networkObserver = networkObserver,
            establishTun = establishTun,
            wallClockMs = wallClockMs,
            logger = logger,
            cache = cache,
            coordinator = coordinator,
            onLocalAgentConnectionEnded = { userId -> certificates?.connectionEnded(userId) },
        )
    }

    val connectionManager: ConnectionManager by connectionManagerLazy

    /**
     * Keeps local agent connections and certificate refreshes of a user apart. File based, so that
     * it would keep working with the VPN service in another process.
     */
    val coordinator: Coordinator by lazy {
        Coordinator.fileBased(File(appContext.noBackupFilesDir, "vpn-core-coordination").path)
    }

    /** Null if the app didn't configure certificate refreshes. */
    val certificates: CertificateManagerImpl? by lazy {
        _certificateRefreshConfig?.let { config ->
            // Refreshes run outside of the VPN service (e.g. in a background job), log them too.
            ensureNativeLogInitialized()
            CertificateManagerImpl(
                protunCertificates = ProtunCertificatesImpl(
                    uniffi.protun.CertificateManager(config.toUniFFI(), coordinator, config.refreshPolicy.toUniFFI(logger)),
                    cache,
                ),
                // Only a connection manager that exists can have an active connection.
                connections = ServiceLocalAgentConnections {
                    // Checked before reading it: reading creates it, e.g. in a background job.
                    if (connectionManagerLazy.isInitialized()) connectionManager else null
                },
                scheduler = WorkManagerCertificateRefreshScheduler(
                    config.workManager ?: { WorkManager.getInstance(appContext) },
                    wallClockMs,
                ),
                logger = logger,
            )
        }
    }

    val appContext: Context get() =
        _appContext ?: error("DependencyContainer not initialized. Call ProtonVpnCore.create() first.")

    val logger: Logger get() =
        _logger ?: error("DependencyContainer not initialized. Call ProtonVpnCore.create() first.")

    val notificationFactory: ForegroundServiceNotificationFactory get() =
        _notificationFactory ?: error("DependencyContainer not initialized. Call ProtonVpnCore.create() first.")

    val eventHandler: SystemEventHandler get() =
        _systemEventHandler ?: error("DependencyContainer not initialized. Call ProtonVpnCore.create() first.")

    val wallClockMs: WallClockMs get() =
        _wallClockMs ?: error("DependencyContainer not initialized. Call ProtonVpnCore.create() first.")

    val cache: PersistentCacheStorage get() =
        _cache ?: error("DependencyContainer not initialized. Call ProtonVpnCore.create() first.")
}


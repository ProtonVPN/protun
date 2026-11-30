// Copyright (c) 2026 Proton AG
//
// This file is part of ProtonVPN.
//
// ProtonVPN is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// ProtonVPN is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with ProtonVPN.  If not, see <https://www.gnu.org/licenses/>.

//! Public API for certificate refreshes outside of the connection, see [CertificateManager].
//! The implementation is in [crate::cert_refresh].

use std::sync::Arc;

use crate::api::connection::{CertificateDuration, ForkSelectorInfo, MuonEnv, PersistentCache};
use crate::api::coordination::{Coordination, Coordinator};
use crate::api::events::ErrorEvent;
use crate::cert_refresh::{schedule, ProtonApi, Trigger, refresh_with};
use crate::utils::time::RealtimeClock;

/// What a refresh needs to ask the API for a certificate. Separate from the connection: a
/// `LocalAgent` connection brings its own (see `ConnectionMode::LocalAgent`), so the app should
/// give both the same values.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Debug, Clone)]
pub struct CertificateRefreshConfig {
    pub user_agent: String,
    pub app_version: String,
    pub muon_env: MuonEnv,
    /// How long the certificate should stay valid. [None] leaves the choice to the API.
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    pub certificate_duration: Option<CertificateDuration>,
}

/// Decides, each time it matters, whether background refreshes of a user are to be scheduled, e.g.
/// not when the app hasn't been used for a while. Asked when a result's `next_attempt_at` is
/// worked out, by [CertificateManager::next_refresh_at] and by [CertificateManager::run_scheduled].
/// Return `true` to always schedule.
///
/// Called on the thread of the [CertificateManager] call, so it must be quick and must not call
/// back into the manager. Asking at the time (rather than keeping a flag up to date) means the
/// answer follows the wall clock, also after the device slept.
#[cfg_attr(feature = "uniffi", uniffi::export(callback_interface))]
pub trait RefreshPolicy: Send + Sync {
    fn should_schedule_refresh(&self, user_id: String) -> bool;
}

/// The outcome of a refresh. Times are seconds since the Unix epoch. `next_attempt_at` is when to
/// run [CertificateManager::run_scheduled] next, [None] for nothing to schedule (also whenever
/// the [RefreshPolicy] says not to). A time that has passed means "now".
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Debug)]
pub enum CertificateRefreshResult {
    /// The certificate is stored: when the API wants it refreshed, and when it expires (on the
    /// API's clock).
    Success { refresh_at: u64, expires_at: u64, next_attempt_at: Option<u64> },

    /// A scheduled refresh that isn't due yet: nothing was done.
    NotDue { next_attempt_at: u64 },

    /// A scheduled refresh while scheduling is off: nothing was done.
    Disabled,

    /// A `LocalAgent` connection of the user started and took over. Whatever was stored before
    /// that stays. Reschedule when the connection ends.
    Cancelled,

    /// A `LocalAgent` connection of the user is active and takes care of the certificate itself.
    /// Reschedule when the connection ends.
    SkippedConnectionActive,

    /// There is no usable API session, or the one stored was rejected (and removed): the app has
    /// to provide a fork selector.
    SessionNeeded,

    /// The refresh failed. `retryable` tells whether trying again may help: half way to the
    /// expiry of the stored certificate, not before the API's `Retry-After`, and not when that is
    /// within 30 minutes of the expiry, or a fifth of a shorter certificate's lifetime (the next app
    /// start tries again).
    Failed { error: ErrorEvent, retryable: bool, next_attempt_at: Option<u64> },
}

impl CertificateRefreshResult {
    pub(crate) fn unscheduled(self) -> Self {
        match self {
            Self::Success { refresh_at, expires_at, .. } => Self::Success { refresh_at, expires_at, next_attempt_at: None },
            Self::NotDue { .. } => Self::Disabled,
            Self::Failed { error, retryable, .. } => Self::Failed { error, retryable, next_attempt_at: None },
            other => other,
        }
    }
}

/// Certificate refreshes outside of a connection, for example right after login, so that the first
/// connection finds a certificate in the cache and doesn't have to fork a session and talk to the
/// API before it can use the local agent.
///
/// Functions that take a `cache` work on the data of `user_id` in it, and block until the work is
/// done or cancelled, so call them from a background thread. That can take minutes: a refresh is
/// bounded to 150 s, and one waits up to 160 s for another refresh of the user to end. A
/// `LocalAgent` connection of the user that starts while a refresh runs cancels it (see
/// [CertificateRefreshResult::Cancelled]), and while one is active refreshes do nothing (see
/// [CertificateRefreshResult::SkippedConnectionActive]). For that, the connection has to be given
/// a [Coordination] with the same user and a [Coordinator] backed by the same shared state. Connections without local
/// agent, and those of other users, don't affect a refresh.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct CertificateManager {
    config: CertificateRefreshConfig,
    coordinator: Arc<Coordinator>,
    refresh_policy: Box<dyn RefreshPolicy>,
    realtime: RealtimeClock,
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl CertificateManager {

    /// `coordinator` is shared with connections, see [Coordination]. `refresh_policy` tells whether
    /// background refreshes of a user are to be scheduled: when it says no, results carry no
    /// `next_attempt_at`, [CertificateManager::run_scheduled] does nothing and
    /// [CertificateManager::next_refresh_at] is [None]. Fed selectors and forced refreshes still
    /// refresh.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(
        config: CertificateRefreshConfig,
        coordinator: Arc<Coordinator>,
        refresh_policy: Box<dyn RefreshPolicy>,
    ) -> Arc<Self> {
        Self::with_clock(config, coordinator, refresh_policy, RealtimeClock::system())
    }

    /// When to run [CertificateManager::run_scheduled] for the user. [None] when the [RefreshPolicy]
    /// says not to schedule.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn next_refresh_at(&self, user_id: String, cache: Box<dyn PersistentCache>) -> Option<u64> {
        if !self.refresh_policy.should_schedule_refresh(user_id.clone()) {
            return None;
        }
        Some(schedule::CertificateTimes::from_cache(cache.as_ref()).map_or_else(|| self.realtime.now_secs(), |times| times.refresh_at))
    }

    /// The scheduled job: refreshes with the stored session once the stored certificate's refresh
    /// time has passed (or when there is no certificate), otherwise does nothing
    /// ([CertificateRefreshResult::NotDue]). A job that waited for another refresh of the user
    /// checks again afterwards, so it doesn't refresh right after that one.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn run_scheduled(&self, user_id: String, cache: Box<dyn PersistentCache>) -> CertificateRefreshResult {
        if !self.refresh_policy.should_schedule_refresh(user_id.to_owned()) {
            return CertificateRefreshResult::Disabled;
        }
        match schedule::not_due(cache.as_ref(), self.realtime.now_secs()) {
            Some(next_attempt_at) => CertificateRefreshResult::NotDue { next_attempt_at },
            // Checked again once no other refresh of the user runs.
            None => self.run_with_proton_api(user_id, cache, Trigger::Scheduled),
        }
    }

    /// Clears what is stored for the user (key, API session, certificate) and attempts to stop any
    /// running refresh first. Blocks.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn clear_cache(&self, user_id: String, cache: Box<dyn PersistentCache>) {
        let coordination = Coordination { coordinator: self.coordinator.clone(), user_id };
        let _refreshes_stopped = crate::coordination::wait_until_refresh_stops(&coordination);
        cache.clear_all();
    }

    /// Debug: refreshes the certificate now with the stored session. With `invalidate` the stored
    /// certificate is removed first, otherwise it stays until a new one is stored. With no usable
    /// session (a rejected one is removed) returns [CertificateRefreshResult::SessionNeeded].
    /// With `invalidate`, a refresh that starts but doesn't succeed (e.g. `SessionNeeded`, `Failed`,
    /// `Cancelled`) leaves no certificate stored; one that doesn't start
    /// ([CertificateRefreshResult::SkippedConnectionActive]) keeps it.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn force_refresh(
        &self,
        user_id: String,
        cache: Box<dyn PersistentCache>,
        invalidate: bool,
    ) -> CertificateRefreshResult {
        self.run_with_proton_api(user_id, cache, Trigger::ForceRefresh { invalidate })
    }

    /// Opens a new API session from `selector`, always, replacing a stored one, then fetches a
    /// certificate and stores it, along with the key and the session, in `cache`. A key that is
    /// missing from the cache is generated.
    ///
    /// A failure is returned and not retried, and no new selector is requested by this: a failing
    /// selector would otherwise loop. To give a selector to a connection, use
    /// `Connection::provide_api_fork_selector`.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn feed_selector(
        &self,
        user_id: String,
        cache: Box<dyn PersistentCache>,
        selector: ForkSelectorInfo,
    ) -> CertificateRefreshResult {
        let result = self.run_with_proton_api(user_id, cache, Trigger::Selector(selector));
        if !matches!(result, CertificateRefreshResult::Success { .. }) {
            log::warn!("certificate refresh with a fed fork selector did not succeed: {result:?}");
        }
        result
    }
}

impl CertificateManager {
    /// [CertificateManager::new] with the given clock, e.g. the one a test runs its connection on.
    pub(crate) fn with_clock(
        config: CertificateRefreshConfig,
        coordinator: Arc<Coordinator>,
        refresh_policy: Box<dyn RefreshPolicy>,
        realtime: RealtimeClock,
    ) -> Arc<Self> {
        Arc::new(Self { config, coordinator, refresh_policy, realtime })
    }

    fn run_with_proton_api(&self, user_id: String, cache: Box<dyn PersistentCache>, trigger: Trigger) -> CertificateRefreshResult {
        let coordination = Coordination { coordinator: self.coordinator.clone(), user_id };
        let cache: Arc<dyn PersistentCache> = cache.into();
        let api = ProtonApi::new(&self.config, cache.clone());
        let result = refresh_with(&coordination, api, cache.as_ref(), trigger, || self.realtime.now_secs());
        // Asked after the refresh: it may have taken a while.
        if self.refresh_policy.should_schedule_refresh(coordination.user_id) { result } else { result.unscheduled() }
    }
}

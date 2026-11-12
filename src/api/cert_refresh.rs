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
use crate::cert_refresh::{ProtonApi, Trigger, refresh_with};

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

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Debug)]
pub enum CertificateRefreshResult {
    /// The certificate is stored. Times are seconds since the Unix epoch on the API's clock: when
    /// the API wants the certificate refreshed, and when it expires.
    Success { refresh_at: u64, expires_at: u64 },

    /// A `LocalAgent` connection of the user started and took over. Whatever was stored before
    /// that stays.
    Cancelled,

    /// A `LocalAgent` connection of the user is active and takes care of the certificate itself.
    SkippedConnectionActive,

    /// There is no usable API session, or the one stored was rejected (and removed): the app has
    /// to provide a fork selector.
    SessionNeeded,

    /// The refresh failed. `retryable` tells whether trying again may help.
    Failed { error: ErrorEvent, retryable: bool },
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
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl CertificateManager {

    /// `coordinator` is shared with connections, see [Coordination].
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(config: CertificateRefreshConfig, coordinator: Arc<Coordinator>) -> Arc<Self> {
        Arc::new(Self { config, coordinator })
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
        self.run_with_proton_api(user_id, cache, Trigger::Forced { invalidate })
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
    fn run_with_proton_api(&self, user_id: String, cache: Box<dyn PersistentCache>, trigger: Trigger) -> CertificateRefreshResult {
        let coordination = Coordination { coordinator: self.coordinator.clone(), user_id };
        let cache: Arc<dyn PersistentCache> = cache.into();
        let api = ProtonApi::new(&self.config, cache.clone());
        refresh_with(&coordination, api, cache.as_ref(), trigger)
    }
}

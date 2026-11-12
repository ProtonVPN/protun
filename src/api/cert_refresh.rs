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

use crate::api::connection::{CertificateDuration, MuonEnv};
use crate::api::events::ErrorEvent;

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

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

//! Fetching a client certificate outside of a VPN connection, for example right after login, so
//! that the first connection finds a certificate in the [`PersistentCache`](crate::api::connection::PersistentCache) and does not have to
//! fork a session and talk to the API before it can use the local agent. The public API is
//! [crate::api::cert_refresh].
//!
//! Everything is stored in the same keys and formats a connection uses, so that the connection
//! (pvpnclient) picks up whatever was stored. Each step is stored as soon as it is done, so that
//! cancelling the refresh (a local agent connection starts) keeps the work already done.
//!
//! Only connections in [ConnectionMode::LocalAgent](crate::api::connection::ConnectionMode) cancel
//! a refresh, since only they fork sessions and refresh certificates themselves. A refresh runs
//! alongside a connection without local agent, which also lets it reach the API through the tunnel
//! when the API can't be reached directly.

// The entry points are used once the manager is added.
#![allow(dead_code, unused_imports)]

mod proton_api;
mod refresh;

pub(crate) use proton_api::ProtonApi;
pub(crate) use refresh::{refresh_with, Trigger};
// For proton_api.rs.
use refresh::{internal_error, CertificateApi, FetchFailure, SessionFailure, REQUEST_BUDGET};

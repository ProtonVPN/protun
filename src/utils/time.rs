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

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Wall-clock time since the Unix epoch. The one source of real time for a connection (and
/// libpvpnclient through `ClientRealtimeFactory`) and for certificate refreshes, so that tests can
/// run both on the same clock.
#[derive(Clone)]
pub(crate) struct RealtimeClock(Arc<dyn Fn() -> Duration + Send + Sync>);

impl RealtimeClock {
    pub(crate) fn new(now: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        Self(Arc::new(now))
    }

    pub(crate) fn system() -> Self {
        Self::new(|| SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO))
    }

    pub(crate) fn now(&self) -> Duration {
        (self.0)()
    }

    /// Whole seconds since the Unix epoch.
    pub(crate) fn now_secs(&self) -> u64 {
        self.now().as_secs()
    }
}

// Copyright (c) 2025 Proton AG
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

#[cfg(feature = "mio")]
mod dummy_protocol;

#[cfg(feature = "mio")]
mod test_helpers;

mod test_clocks;

#[cfg(feature = "mio")]
mod dummy_connection_tests;

#[cfg(feature = "mio")]
#[cfg(feature = "local-agent")]
mod dummy_local_agent_tests;

#[cfg(feature = "local-agent")]
mod certificate_duration_tests;

#[cfg(feature = "local-agent")]
mod coordinated_connection_tests;

#[cfg(feature = "mio")]
#[cfg(feature = "local-agent")]
#[cfg(feature = "real-connection-tests")]
mod real_connection_tests;

#[cfg(feature = "unix")]
#[cfg(feature = "local-agent")]
mod unix_connection_tests;

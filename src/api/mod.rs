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

#[cfg(test)]
mod tests;

#[cfg(feature = "windows")]
pub mod windows;

#[cfg(feature = "unix")]
pub mod connection_unix;

#[cfg(feature = "local-agent")]
pub mod cert_refresh;

#[cfg(feature = "local-agent")]
pub mod local_agent;

#[cfg(feature = "test_utils")]
pub mod test_utils;

pub mod connection;
pub mod coordination;
pub mod events;
pub mod logger;
pub mod state;
pub mod type_conversions;
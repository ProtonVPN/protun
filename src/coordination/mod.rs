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

//! Coordination of connections and certificate refreshes, see [crate::api::coordination] for the
//! rules: the waiting and polling around a backend, and the file-based backend.

// The refresh side is used once certificate refreshes outside of the connection are added.
#![allow(dead_code, unused_imports)]

mod file;
mod guard;

pub(crate) use file::FileBackend;
pub(crate) use guard::{begin_refresh, connection_starting, Begin, LONGEST_REFRESH, POLL_INTERVAL};
#[cfg(test)]
pub(crate) use guard::{ActiveConnection, RefreshSlot};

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

mod local_agent_handler_tests;
mod network_recovery_handler_tests;
#[cfg(feature = "unix")]
mod pcap_stream_tests;
#[cfg(feature = "mio")]
mod poll_timer_tests;
#[cfg(feature = "unix")]
mod socket_protector_tests;
#[cfg(feature = "unix")]
mod tcp_stream_tests;
mod time_tests;
#[cfg(feature = "apple")]
mod tun_apple_tests;
#[cfg(feature = "unix")]
mod tun_stream_tests;
#[cfg(feature = "mio")]
mod unsent_datagrams_tests;
mod util_tests;

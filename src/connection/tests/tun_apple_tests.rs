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

use std::os::fd::IntoRawFd;
use std::os::unix::net::UnixDatagram;
use crate::connection::mio::tun_apple::TunStreamApple;
use crate::connection::streams::{Stream, StreamResult};

const IPV4_PACKET: [u8; 20] = [0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 2, 0, 2, 10, 2, 0, 1];
const IPV6_PACKET: [u8; 8] = [0x60, 0, 0, 0, 0, 0, 17, 64];

/// A datagram socket pair is used in place of a utun device. Both pass one
/// packet per read. Returns the tun stream and the device end of the pair.
fn tun_with_device() -> (TunStreamApple, UnixDatagram) {
    let (tun, device) = UnixDatagram::pair().expect("a socket pair");
    tun.set_nonblocking(true).unwrap();
    (TunStreamApple::new(tun.into_raw_fd()), device)
}

fn with_protocol_family(family: libc::c_int, packet: &[u8]) -> Vec<u8> {
    [&[0, 0, 0, family as u8], packet].concat()
}

/// Only the IP packet may reach libpvpnclient, without the protocol family
#[test]
fn a_packet_read_from_the_tun_comes_without_its_protocol_family() {
    let (mut tun, device) = tun_with_device();
    let mut buf = [0u8; 64];
    device.send(&with_protocol_family(libc::AF_INET, &IPV4_PACKET)).unwrap();

    let StreamResult::Ok { bytes_count, start_offset, .. } = tun.read(&mut buf) else {
        panic!("failed to read from the tun")
    };

    assert_eq!(buf[start_offset..start_offset + bytes_count], IPV4_PACKET);
    // The device has no other packet.
    assert!(matches!(tun.read(&mut buf), StreamResult::Ok { bytes_count: 0, .. }));
}

/// The device drops a packet that does not start with the family of its IP
/// version.
#[test]
fn a_packet_written_to_the_tun_starts_with_the_family_of_its_ip_version() {
    let (mut tun, device) = tun_with_device();
    let mut buf = [0u8; 64];

    assert!(matches!(tun.write(IPV4_PACKET.to_vec()), StreamResult::Ok { .. }));
    let len = device.recv(&mut buf).unwrap();
    assert_eq!(buf[..len], with_protocol_family(libc::AF_INET, &IPV4_PACKET));

    assert!(matches!(tun.write(IPV6_PACKET.to_vec()), StreamResult::Ok { .. }));
    let len = device.recv(&mut buf).unwrap();
    assert_eq!(buf[..len], with_protocol_family(libc::AF_INET6, &IPV6_PACKET));
}

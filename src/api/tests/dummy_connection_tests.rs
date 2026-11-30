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

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::{fs, thread, time::Duration};
use std::io::Read;
use std::os::fd::{IntoRawFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, Ordering};
use pvpnclient::{CaptivePortalCanaryKind, LocalServiceFromNativeSide, LocalServiceKind, LocalServiceToNativeSide};

use crate::api::state::{ConnectionState, InterfaceState, PeerConnectionWaitReason};
use crate::api::tests::dummy_protocol::DummyLocalServicesScript;
use crate::api::tests::test_helpers::prepare_connection_test_with_local_services_script;
use crate::api::{
    connection::ConnectivityEvent,
    state::{PeerConnectionInfo, Protocol},
    tests::{
        dummy_protocol::DummyProtocolPacket,
        test_helpers::{
            create_tcp_peer, create_udp_peer, create_udp_peer_on, prepare_connection_test, prepare_connection_test_with
        },
    },
};
use crate::api::connection::{CaptivePortalCanary, ConfigUpdate, FileWriteMode, IpAddress, PcapFile, PcapFileInfo, TunStreamInfo};
use crate::api::events::{CaptureStopReason, Event, PvpnClientLocalServiceKind};

const DNS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from_octets([8, 8, 8, 8])), 53);

/// Set of integration tests using:
/// - Real [Streams], [Connection] and [PvpnConnection] under test
/// - [DummyPvpnClient] to fake pvpnclient
/// - localhost sockets to fake VPN server (using dummy protocol - see [dummy_protocol.rs])

#[test_log::test]
fn happy_path_udp_connection() {
    // create client
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let server_addr = udp_server_socket.local_addr().unwrap();
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);

    let expected_peer = PeerConnectionInfo {
        peer_id: "peer_1".to_string(),
        entry_ip: IpAddress(server_addr.ip()),
        protocol: Protocol::WireguardUdp,
        port: server_addr.port()
    };

    // expect handshake from client and "connecting" state
    let (handshake, client_addr) = helper.recv_udp(&udp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, key) if key == client_private_key.to_vec()));
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connecting { peers, wait_reasons } if peers == &vec![expected_peer.clone()] && wait_reasons.is_empty()
    ));

    // send handshake response to client and expect "connected" state
    helper.send_udp_to(&udp_server_socket, &client_addr, &DummyProtocolPacket::HandshakeResponse).unwrap();
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connected { peer, .. } if peer == &expected_peer)
    );

    // send data to TUN and receive it on server socket
    let data = DummyProtocolPacket::Data(vec![1u8]);
    helper.send_to_tun(&data).unwrap();
    let (received_packet, _) = helper.recv_udp(&udp_server_socket).unwrap();
    assert_eq!(received_packet, data);

    // send data from server and receive it on TUN
    let data = DummyProtocolPacket::Data(vec![2u8]);
    helper.send_udp_to(&udp_server_socket, &client_addr, &data).unwrap();
    let received_packet = helper.recv_from_tun().unwrap();
    assert_eq!(received_packet, data);

    // disconnect and make sure connection thread ends
    helper.connection.disconnect_and_wait();
    helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Disconnected { error: None }));
}

#[test_log::test]
fn happy_path_tcp_connection() {
    let client_private_key = [1; 32];
    let (tcp_server_socket_listener, tcp_server_peer) = create_tcp_peer("127.0.0.1", 1);
    let server_addr = tcp_server_socket_listener.local_addr().unwrap();
    let mut helper = prepare_connection_test(vec![tcp_server_peer], client_private_key, true, true);

    // expect handshake from client and connecting state
    let (mut tcp_server_socket, _) = tcp_server_socket_listener.accept().unwrap();
    let handshake = helper.recv_tcp(&mut tcp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, key) if key == client_private_key.to_vec()));
    let expected_peer = PeerConnectionInfo {
        peer_id: "peer_1".to_string(),
        entry_ip: IpAddress(server_addr.ip()),
        protocol: Protocol::WireguardTcp,
        port: server_addr.port()
    };
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connecting { peers, wait_reasons } if peers == &vec![expected_peer.clone()] && wait_reasons.is_empty()
    ));

    // send handshake response to client and expect connected state
    helper.send_tcp(&mut tcp_server_socket, &DummyProtocolPacket::HandshakeResponse).unwrap();
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connected { peer, .. } if peer == &expected_peer
    ));

    // send tun data and receive it on server socket
    let data = DummyProtocolPacket::Data(vec![1u8]);
    helper.send_to_tun(&data).unwrap();
    let received_packet = helper.recv_tcp(&mut tcp_server_socket).unwrap();
    assert_eq!(received_packet, data);

    // send data from server socket and recive it on tun
    let data = DummyProtocolPacket::Data(vec![2u8]);
    helper.send_tcp(&mut tcp_server_socket, &data).unwrap();
    let received_packet = helper.recv_from_tun().unwrap();
    assert_eq!(received_packet, data);

    // disconnect and join
    helper.connection.disconnect_and_wait();
    helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Disconnected { .. }));
}

#[cfg_attr(target_os = "macos", ignore = "requires multiple loopback addresses")]
#[test_log::test]
fn fallback_to_another_peer() {
    // create client with 2 peers
    let client_private_key = [1; 32];
    let (tcp_server_socket1_listener, tcp_server_peer1) = create_tcp_peer("127.0.0.1", 1);
    let (tcp_server_socket2_listener, tcp_server_peer2) = create_tcp_peer("127.0.0.2", 2);

    let mut helper = prepare_connection_test(vec![tcp_server_peer1, tcp_server_peer2], client_private_key, true, true);

    // close connection to peer 1 after receiving hanshake
    let (mut tcp_server_socket1, _) = tcp_server_socket1_listener.accept().unwrap();
    let handshake = helper.recv_tcp(&mut tcp_server_socket1).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    helper.send_tcp_rst(&mut tcp_server_socket1);
    drop(tcp_server_socket1);

    // expect successful fallback to peer 2
    let (mut tcp_server_socket2, _) = tcp_server_socket2_listener.accept().unwrap();
    let handshake = helper.recv_tcp(&mut tcp_server_socket2).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    helper.send_tcp(&mut tcp_server_socket2, &DummyProtocolPacket::HandshakeResponse).unwrap();
    helper.expect_state(|state| state.connection_state.is_connected());

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn connect_waiting_for_network() {
    // Create client without network connectivity
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, false, true);

    thread::sleep(Duration::from_millis(5));
    helper.expect_state(|state| state.connection_state.is_waiting_for_network());

    // Make network available and expect handshake from client that was initiated after network became available
    let before_network_available_ts = helper.realtime_clock.now_nanos();
    helper.connection.on_connectivity_change(ConnectivityEvent::Up);
    let (handshake, client_addr) = helper.recv_udp(&udp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(timestamp, _) if timestamp >= before_network_available_ts));
    helper.send_udp_to(&udp_server_socket, &client_addr, &DummyProtocolPacket::HandshakeResponse).unwrap();
    helper.expect_state(|state| state.connection_state.is_connected());

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn pause_and_resume_network_while_connected() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);

    let client_addr1 = helper.accept_and_verify_udp_connection(&udp_server_socket);

    helper.connection.on_connectivity_change(ConnectivityEvent::Down);
    helper.expect_state(|state| state.connection_state.is_waiting_for_network());

    helper.connection.on_connectivity_change(ConnectivityEvent::Up);
    let client_addr2 = helper.accept_and_verify_udp_connection(&udp_server_socket);
    assert_ne!(client_addr1, client_addr2);

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn update_peer_while_connected() {
    let client_private_key = [1; 32];
    let (udp_server_socket1, udp_server_peer1) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer1], client_private_key, true, true);

    let client_addr1 = helper.accept_and_verify_udp_connection(&udp_server_socket1);

    // Change peer and expect new connection
    let (udp_server_socket2, udp_server_peer2) = create_udp_peer(2);
    helper.connection.update_peers(vec![udp_server_peer2]);

    let client_addr2 = helper.accept_and_verify_udp_connection(&udp_server_socket2);
    assert_ne!(client_addr1, client_addr2);

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn connect_without_tun() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, false);

    let (handshake, client_addr) = helper.recv_udp(&udp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    helper.send_udp_to(&udp_server_socket, &client_addr, &DummyProtocolPacket::HandshakeResponse).unwrap();
    helper.expect_state(|state|
        matches!(state.interface_state, InterfaceState::Down { last_error : None }) && state.connection_state.is_connected()
    );

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn disconnect_while_connecting() {
    let client_private_key = [1; 32];
    let (tcp_server_socket_listener, tcp_server_peer) = create_tcp_peer("127.0.0.1", 1);
    let mut helper = prepare_connection_test(vec![tcp_server_peer], client_private_key, true, true);

    // server accepts the connection, but never answers the handshake
    let (mut tcp_server_socket, _) = tcp_server_socket_listener.accept().unwrap();
    let handshake = helper.recv_tcp(&mut tcp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));

    helper.connection.disconnect_and_wait();
    helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Disconnected { error: None }));

    // expect the end of the stream on server socket, as client closed its
    // socket
    tcp_server_socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(tcp_server_socket.read(&mut helper.buf[..]).unwrap(), 0);
}

#[test_log::test]
fn use_connection_after_disconnect() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer.clone()], client_private_key, true, true);
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    helper.connection.disconnect_and_wait();
    helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Disconnected { error: None }));

    // Late callers, e.g. a network observer that the app has not stopped yet,
    // must not block or crash
    helper.connection.on_connectivity_change(ConnectivityEvent::NetworkSwitch);
    helper.connection.update_peers(vec![udp_server_peer]);
    helper.connection.request_stats();
    helper.connection.disconnect();
    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn update_peers_keeping_connected_peer() {
    let client_private_key = [1; 32];
    let (udp_server_socket1, udp_server_peer1) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer1.clone()], client_private_key, true, true);

    let client_addr = helper.accept_and_verify_udp_connection(&udp_server_socket1);

    // App sends the same peer again (user picked the same server), then adds
    // another peer on a different IP
    let (_tcp_server_socket2_listener, tcp_server_peer2) = create_tcp_peer("127.0.0.1", 2);
    helper.connection.update_peers(vec![udp_server_peer1.clone()]);
    helper.connection.update_peers(vec![udp_server_peer1, tcp_server_peer2]);

    // Expect data, and no new handshake, on the socket of peer 1 from the same
    // client socket. The connection loop handles both updates before it reads
    // the second packet from TUN.
    for payload in [1u8, 2u8] {
        let data = DummyProtocolPacket::Data(vec![payload]);
        helper.send_to_tun(&data).unwrap();
        let (received_packet, src_addr) = helper.recv_udp(&udp_server_socket1).unwrap();
        assert_eq!(received_packet, data);
        assert_eq!(src_addr, client_addr);
    }

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn update_peer_while_waiting_for_network() {
    let client_private_key = [1; 32];
    let (_udp_server_socket1, udp_server_peer1) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer1], client_private_key, false, true);
    helper.expect_state(|state| state.connection_state.is_waiting_for_network());

    // User picks another server while the device is offline
    let (udp_server_socket2, udp_server_peer2) = create_udp_peer(2);
    let server_addr2 = udp_server_socket2.local_addr().unwrap();
    helper.connection.update_peers(vec![udp_server_peer2]);

    let expected_peer = PeerConnectionInfo {
        peer_id: "peer_2".to_string(),
        entry_ip: IpAddress(server_addr2.ip()),
        protocol: Protocol::WireguardUdp,
        port: server_addr2.port()
    };

    // Make network available and expect connection to the new peer
    helper.connection.on_connectivity_change(ConnectivityEvent::Up);
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connecting { peers, wait_reasons } if peers == &vec![expected_peer.clone()] && wait_reasons.is_empty()
    ));
    helper.accept_and_verify_udp_connection(&udp_server_socket2);

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn pause_and_resume_network_while_connecting() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let server_addr = udp_server_socket.local_addr().unwrap();
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);

    let expected_peer = PeerConnectionInfo {
        peer_id: "peer_1".to_string(),
        entry_ip: IpAddress(server_addr.ip()),
        protocol: Protocol::WireguardUdp,
        port: server_addr.port()
    };

    // Network goes down before server answers the handshake, expect waiting for
    // network with the peer that was tried
    let (handshake, _) = helper.recv_udp(&udp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    helper.connection.on_connectivity_change(ConnectivityEvent::Down);
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connecting { peers, wait_reasons }
            if peers == &vec![expected_peer.clone()] && wait_reasons == &vec![PeerConnectionWaitReason::WaitingForNetwork]
    ));

    // Network is back, expect new handshake and connection
    helper.connection.on_connectivity_change(ConnectivityEvent::Up);
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn switch_network_while_connected() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);

    helper.accept_and_verify_udp_connection(&udp_server_socket);

    // Device moves e.g. from wifi to mobile data. There was a network all
    // along, so the next state is "connecting" without waiting for network
    helper.connection.on_connectivity_change(ConnectivityEvent::NetworkSwitch);
    let state = helper.state_updated_receiver.recv_timeout(Duration::from_millis(100)).unwrap();
    assert!(matches!(state.connection_state, ConnectionState::Connecting { wait_reasons, .. } if wait_reasons.is_empty()));

    // expect new handshake and connection
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn reconnect_after_server_closes_tcp_connection() {
    let client_private_key = [1; 32];
    let (tcp_server_socket_listener, tcp_server_peer) = create_tcp_peer("127.0.0.1", 1);
    let mut helper = prepare_connection_test(vec![tcp_server_peer], client_private_key, true, true);

    let (mut tcp_server_socket1, _) = tcp_server_socket_listener.accept().unwrap();
    let handshake = helper.recv_tcp(&mut tcp_server_socket1).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    helper.send_tcp(&mut tcp_server_socket1, &DummyProtocolPacket::HandshakeResponse).unwrap();
    helper.expect_state(|state| state.connection_state.is_connected());

    // server closes the connection, expect "connecting" state and a new
    // connection from client
    drop(tcp_server_socket1);
    helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Connecting { .. }));
    let (mut tcp_server_socket2, _) = tcp_server_socket_listener.accept().unwrap();
    let handshake = helper.recv_tcp(&mut tcp_server_socket2).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    helper.send_tcp(&mut tcp_server_socket2, &DummyProtocolPacket::HandshakeResponse).unwrap();
    helper.expect_state(|state| state.connection_state.is_connected());

    // send tun data and receive it on the new server socket
    let data = DummyProtocolPacket::Data(vec![1u8]);
    helper.send_to_tun(&data).unwrap();
    let received_packet = helper.recv_tcp(&mut tcp_server_socket2).unwrap();
    assert_eq!(received_packet, data);

    helper.connection.disconnect_and_wait();
}

#[cfg_attr(target_os = "linux", ignore = "not verified on linux, where epoll may not report the ICMP error as readable")]
#[test_log::test]
fn fallback_to_tcp_when_udp_port_is_unreachable() {
    let client_private_key = [1; 32];

    // Accepts no packets from client so we always get "port unreachable"
    let unreachable_udp_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    unreachable_udp_socket.connect(unreachable_udp_socket.local_addr().unwrap()).unwrap();
    let (tcp_server_socket_listener, mut server_peer) = create_tcp_peer("127.0.0.1", 1);
    server_peer.udp_ports = vec![unreachable_udp_socket.local_addr().unwrap().port()];

    let mut helper = prepare_connection_test(vec![server_peer], client_private_key, true, true);

    // expect connection attempt over UDP first
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connecting { peers, .. } if peers.iter().any(|peer| peer.protocol == Protocol::WireguardUdp)
    ));

    // expect successful fallback to TCP
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connecting { peers, .. } if peers.iter().any(|peer| peer.protocol == Protocol::WireguardTcp)
    ));
    let (mut tcp_server_socket, _) = tcp_server_socket_listener.accept().unwrap();
    let handshake = helper.recv_tcp(&mut tcp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    helper.send_tcp(&mut tcp_server_socket, &DummyProtocolPacket::HandshakeResponse).unwrap();
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connected { peer, .. } if peer.protocol == Protocol::WireguardTcp
    ));

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn connect_to_ipv6_peer() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer_on("::1", 1);
    let server_addr = udp_server_socket.local_addr().unwrap();
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);

    let expected_peer = PeerConnectionInfo {
        peer_id: "peer_1".to_string(),
        entry_ip: IpAddress(server_addr.ip()),
        protocol: Protocol::WireguardUdp,
        port: server_addr.port()
    };

    // expect "connecting" state with IPv6 entry IP and handshake from client
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connecting { peers, .. } if peers == &vec![expected_peer.clone()]
    ));
    let (handshake, client_addr) = helper.recv_udp(&udp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));

    // send handshake response to client and expect "connected" state
    helper.send_udp_to(&udp_server_socket, &client_addr, &DummyProtocolPacket::HandshakeResponse).unwrap();
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connected { peer, .. } if peer == &expected_peer)
    );

    helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn connect_after_host_fails_to_protect_socket() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);

    // The host cannot protect the first socket, e.g. because it has no network
    // to bind it to yet
    let failed_once = AtomicBool::new(false);
    let mut helper = prepare_connection_test_with(
        vec![udp_server_peer], client_private_key, true, true, None,
        Some(Box::new(move |_| failed_once.swap(true, Ordering::Relaxed))),
        None,
        Default::default()
    );

    // expect "connecting" state without any peer, as the socket was not opened
    helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connecting { peers, wait_reasons } if peers.is_empty() && wait_reasons.is_empty()
    ));

    // Network changes and the host can protect sockets now, expect connection
    helper.connection.on_connectivity_change(ConnectivityEvent::NetworkSwitch);
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    helper.connection.disconnect_and_wait();
}

/// Create a mock tunnel using a datagram socket pair.
fn create_tun_fd() -> (UnixDatagram, RawFd) {
    let (tun_socket, tun_fd) = UnixDatagram::pair().unwrap();
    tun_fd.set_nonblocking(true).unwrap();
    (tun_socket, tun_fd.into_raw_fd())
}

#[cfg_attr(feature = "apple", ignore = "requires a TUN without the utun packet header")]
#[test_log::test]
fn update_tun_while_connected() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);

    let client_addr = helper.accept_and_verify_udp_connection(&udp_server_socket);

    // App replaces the TUN twice
    let mut tun_sockets = vec![];
    for id in [1u8, 2u8] {
        let (tun_socket, tun_fd) = create_tun_fd();
        helper.connection.update_unix_tun(TunStreamInfo::TunFd(tun_fd));

        // send data to the new TUN and receive it on server socket
        let data = DummyProtocolPacket::Data(vec![id]);
        tun_socket.send(&data.serialize()).unwrap();
        let (received_packet, _) = helper.recv_udp(&udp_server_socket).unwrap();
        assert_eq!(received_packet, data);

        // send data from server and receive it on the new TUN
        helper.send_udp_to(&udp_server_socket, &client_addr, &data).unwrap();
        tun_socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let bytes_read = tun_socket.recv(&mut helper.buf[..]).unwrap();
        assert_eq!(DummyProtocolPacket::deserialize(&helper.buf[..bytes_read]), data);

        tun_sockets.push(tun_socket);
    }

    // expect the file descriptor of the replaced TUN to be closed
    assert!(tun_sockets[0].send(&[0u8]).is_err());

    helper.connection.disconnect_and_wait();
}

#[cfg_attr(feature = "apple", ignore = "requires a TUN without the utun packet header")]
#[test_log::test]
fn update_peer_and_tun_while_connected() {
    let client_private_key = [1; 32];
    let (udp_server_socket1, udp_server_peer1) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer1], client_private_key, true, true);

    helper.accept_and_verify_udp_connection(&udp_server_socket1);

    // User picks a server that needs another interface config. App sends the
    // new peer and the new TUN in one update
    let (udp_server_socket2, udp_server_peer2) = create_udp_peer(2);
    let (tun_socket, tun_fd) = create_tun_fd();
    helper.connection.update(ConfigUpdate {
        peers: Some(vec![udp_server_peer2]),
        #[cfg(feature = "local-agent")]
        settings: None,
        tun: Some(TunStreamInfo::TunFd(tun_fd)),
    });
    let client_addr = helper.accept_and_verify_udp_connection(&udp_server_socket2);

    // send data to the new TUN and receive it on the socket of the new server
    let data = DummyProtocolPacket::Data(vec![1u8]);
    tun_socket.send(&data.serialize()).unwrap();
    let (received_packet, _) = helper.recv_udp(&udp_server_socket2).unwrap();
    assert_eq!(received_packet, data);

    // send data from the new server and receive it on the new TUN
    let data = DummyProtocolPacket::Data(vec![2u8]);
    helper.send_udp_to(&udp_server_socket2, &client_addr, &data).unwrap();
    tun_socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let bytes_read = tun_socket.recv(&mut helper.buf[..]).unwrap();
    assert_eq!(DummyProtocolPacket::deserialize(&helper.buf[..bytes_read]), data);

    helper.connection.disconnect_and_wait();
}

/// Upper bound on the wait for an event responding to an app request.
const EVENT_TIMEOUT: Duration = Duration::from_secs(5);

/// A capture file path that belongs to one test, uniqued to each test case/pid
fn pcap_path(test_name: &str) -> String {
    let path = std::env::temp_dir().join(format!("protun-{}-{test_name}.pcap", std::process::id()));
    let _ = fs::remove_file(&path);
    path.to_str().unwrap().to_string()
}

fn pcap_file_info(path: &str, max_bytes: Option<u64>) -> PcapFileInfo {
    PcapFileInfo { file: PcapFile::Path { path: path.to_string(), mode: FileWriteMode::Overwrite }, max_bytes }
}

fn is_file(info: &PcapFileInfo, expected_path: &str) -> bool {
    matches!(&info.file, PcapFile::Path { path, .. } if path == expected_path)
}

fn is_capture_started(event: &Event, expected_path: &str) -> bool {
    matches!(event, Event::PacketCaptureStarted { info } if is_file(info, expected_path))
}

#[test_log::test]
fn start_and_stop_packet_capture_while_connected() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);
    let client_addr = helper.accept_and_verify_udp_connection(&udp_server_socket);

    let path = pcap_path("start_and_stop");
    helper.connection.start_packet_capture(pcap_file_info(&path, None));
    helper.expect_event_within(EVENT_TIMEOUT, |event| is_capture_started(event, &path));

    // pass one packet in each direction
    let sent_data = DummyProtocolPacket::Data(vec![1u8]);
    helper.send_to_tun(&sent_data).unwrap();
    helper.recv_udp(&udp_server_socket).unwrap();
    let received_data = DummyProtocolPacket::Data(vec![2u8]);
    helper.send_udp_to(&udp_server_socket, &client_addr, &received_data).unwrap();
    helper.recv_from_tun().unwrap();

    // stop the capture and expect both packets in the file
    helper.connection.stop_packet_capture();
    helper.expect_event_within(EVENT_TIMEOUT, |event| matches!(
        event,
        Event::PacketCaptureStopped { reason: CaptureStopReason::Request { file } } if is_file(file, &path)
    ));
    assert_eq!(fs::read(&path).unwrap(), [sent_data.serialize(), received_data.serialize()].concat());

    // stop again and expect to be told that there was nothing to stop
    helper.connection.stop_packet_capture();
    helper.expect_event_within(EVENT_TIMEOUT, |event| matches!(
        event,
        Event::PacketCaptureStopped { reason: CaptureStopReason::AlreadyStopped }
    ));

    helper.connection.disconnect_and_wait();
    fs::remove_file(&path).unwrap();
}

#[test_log::test]
fn connect_with_packet_capture() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let path = pcap_path("connect_with_capture");
    let mut helper = prepare_connection_test_with(
        vec![udp_server_peer], client_private_key, true, true, Some(pcap_file_info(&path, None)), None, None, Default::default()
    );

    helper.expect_event_within(EVENT_TIMEOUT, |event| is_capture_started(event, &path));
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    let data = DummyProtocolPacket::Data(vec![1u8]);
    helper.send_to_tun(&data).unwrap();
    helper.recv_udp(&udp_server_socket).unwrap();

    // disconnect and expect the end of the capture with the same file
    helper.connection.disconnect_and_wait();
    helper.expect_event_within(EVENT_TIMEOUT, |event| matches!(
        event,
        Event::PacketCaptureStopped { reason: CaptureStopReason::Disconnected { file } } if is_file(file, &path)
    ));
    assert_eq!(fs::read(&path).unwrap(), data.serialize());

    fs::remove_file(&path).unwrap();
}

#[test_log::test]
fn packet_capture_stops_at_max_size() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    // start a capture with room for exactly one packet
    let data = DummyProtocolPacket::Data(vec![1u8]);
    let path = pcap_path("max_size");
    helper.connection.start_packet_capture(pcap_file_info(&path, Some(data.serialize().len() as u64)));
    helper.expect_event_within(EVENT_TIMEOUT, |event| is_capture_started(event, &path));

    // second packet does not fit. It still reaches the server, but the capture
    // ends without it
    for _ in 0..2 {
        helper.send_to_tun(&data).unwrap();
        let (received_packet, _) = helper.recv_udp(&udp_server_socket).unwrap();
        assert_eq!(received_packet, data);
    }
    helper.expect_event_within(EVENT_TIMEOUT, |event| matches!(
        event,
        Event::PacketCaptureStopped { reason: CaptureStopReason::MaxSizeReached { file } } if is_file(file, &path)
    ));
    assert_eq!(fs::read(&path).unwrap(), data.serialize());

    helper.connection.disconnect_and_wait();
    fs::remove_file(&path).unwrap();
}

#[test_log::test]
fn switch_packet_capture_file_while_capturing() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    let path1 = pcap_path("switch_file_1");
    helper.connection.start_packet_capture(pcap_file_info(&path1, None));
    helper.expect_event_within(EVENT_TIMEOUT, |event| is_capture_started(event, &path1));
    let data1 = DummyProtocolPacket::Data(vec![1u8]);
    helper.send_to_tun(&data1).unwrap();
    helper.recv_udp(&udp_server_socket).unwrap();

    // app asks for another file without stopping the capture first
    let path2 = pcap_path("switch_file_2");
    helper.connection.start_packet_capture(pcap_file_info(&path2, None));
    helper.expect_event_within(EVENT_TIMEOUT, |event| is_capture_started(event, &path2));
    let data2 = DummyProtocolPacket::Data(vec![2u8]);
    helper.send_to_tun(&data2).unwrap();
    helper.recv_udp(&udp_server_socket).unwrap();

    // expect in each file the packets that passed while it was the capture file
    helper.connection.stop_packet_capture();
    helper.expect_event_within(EVENT_TIMEOUT, |event| matches!(
        event,
        Event::PacketCaptureStopped { reason: CaptureStopReason::Request { file } } if is_file(file, &path2)
    ));
    assert_eq!(fs::read(&path1).unwrap(), data1.serialize());
    assert_eq!(fs::read(&path2).unwrap(), data2.serialize());

    helper.connection.disconnect_and_wait();
    fs::remove_file(&path1).unwrap();
    fs::remove_file(&path2).unwrap();
}

#[test_log::test]
fn request_stats_while_connected() {
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test(vec![udp_server_peer], client_private_key, true, true);
    let client_addr = helper.accept_and_verify_udp_connection(&udp_server_socket);

    // pass a small packet to the server and a bigger one to TUN
    let sent_data = DummyProtocolPacket::Data(vec![1u8]);
    helper.send_to_tun(&sent_data).unwrap();
    helper.recv_udp(&udp_server_socket).unwrap();
    let received_data = DummyProtocolPacket::Data(vec![2u8; 100]);
    helper.send_udp_to(&udp_server_socket, &client_addr, &received_data).unwrap();
    helper.recv_from_tun().unwrap();

    // request stats and expect both byte counts and the time since the
    // connection was started
    helper.monotonic_clock.set(Duration::from_millis(1500));
    helper.connection.request_stats();
    let expected_sent_bytes = sent_data.serialize().len() as u64;
    let expected_received_bytes = received_data.serialize().len() as u64;
    helper.expect_event_within(EVENT_TIMEOUT, |event| matches!(
        event,
        Event::ConnectionStats { mono_timestamp_ms: 1500, sent_bytes, received_bytes, .. }
            if *sent_bytes == expected_sent_bytes && *received_bytes == expected_received_bytes
    ));

    helper.connection.disconnect_and_wait();
}


#[test_log::test]
fn local_services_dns_server_setting_correctly_forwarded_to_libpvpnclient() {
    let local_services_script = DummyLocalServicesScript::default();
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test_with_local_services_script(vec![udp_server_peer], client_private_key, true, true, local_services_script.clone());
        
    helper.connection.local_service_set_out_of_tunnel_dns_server(DNS.ip().into(), DNS.port());
    // needed so that ProTUN re-polls the local service data channel.
    helper.accept_and_verify_udp_connection(&udp_server_socket);
    
    assert!(matches!(
        local_services_script.next_from_native_side().unwrap(),
        LocalServiceFromNativeSide::SetSocksDnsServer(dns) if dns == DNS));
}

#[test_log::test]
fn local_services_connection_request_correctly_forwarded_to_protun() {
    let local_services_script = DummyLocalServicesScript::default();
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test_with_local_services_script(vec![udp_server_peer], client_private_key, true, true, local_services_script.clone());

    local_services_script.enqueue_to_native_side(LocalServiceToNativeSide::ClientAuthorizationRequest { service: LocalServiceKind::SSOProxy, client: DNS });
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    helper.expect_event(|e| match e {
        Event::LocalServiceAuthorizationRequested { service, peer_ip, peer_port } => {
            *service == PvpnClientLocalServiceKind::OutOfTunnelProxy && peer_ip.0 == DNS.ip() && *peer_port == DNS.port()
        },
        _ => false
    });
}

#[test_log::test]
fn local_services_connection_request_allowed_correctly_forwarded_to_libpvpnclient() {
    let local_services_script = DummyLocalServicesScript::default();
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test_with_local_services_script(vec![udp_server_peer], client_private_key, true, true, local_services_script.clone());

    helper.connection.local_service_decide_connection_accepted(PvpnClientLocalServiceKind::OutOfTunnelProxy, DNS.ip().into(), DNS.port(), true);
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    assert!(matches!(
        local_services_script.next_from_native_side().unwrap(),
        LocalServiceFromNativeSide::ClientAuthorizationReply { service, client, allowed } if matches!(service, LocalServiceKind::SSOProxy) && client == DNS && allowed
        )
    );
}

#[test_log::test]
fn local_services_connection_request_denied_correctly_forwarded_to_libpvpnclient() {
    let local_services_script = DummyLocalServicesScript::default();
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test_with_local_services_script(vec![udp_server_peer], client_private_key, true, true, local_services_script.clone());

    helper.connection.local_service_decide_connection_accepted(PvpnClientLocalServiceKind::OutOfTunnelProxy, DNS.ip().into(), DNS.port(), false);
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    assert!(matches!(
        local_services_script.next_from_native_side().unwrap(),
        LocalServiceFromNativeSide::ClientAuthorizationReply { service, client, allowed } if matches!(service, LocalServiceKind::SSOProxy) && client == DNS && !allowed
        )
    );
}

#[test_log::test]
fn local_services_captive_portal_detected_portal_forwarded_to_protun() {
    let local_services_script = DummyLocalServicesScript::default();
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test_with_local_services_script(vec![udp_server_peer], client_private_key, true, true, local_services_script.clone());

    local_services_script.enqueue_to_native_side(LocalServiceToNativeSide::CaptivePortalDetected("login.freehotspot.example".into()));
    helper.accept_and_verify_udp_connection(&udp_server_socket);

    helper.expect_event(|e| match e {
        Event::CaptivePortalDetected { captive_portal_url } => captive_portal_url == "login.freehotspot.example",
        _ => false
    });
}

#[test_log::test]
fn local_services_captive_portal_configuration_correctly_forwarded_to_libpvpnclient() {
    let local_services_script = DummyLocalServicesScript::default();
    let client_private_key = [1; 32];
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut helper = prepare_connection_test_with(
        vec![udp_server_peer], client_private_key, true, true, None, None,
        Some(CaptivePortalCanary::Apple), local_services_script.clone()
    );

    helper.accept_and_verify_udp_connection(&udp_server_socket);

    assert!(matches!(
        local_services_script.next_from_native_side().unwrap(),
        LocalServiceFromNativeSide::SetCaptivePortalCanary(CaptivePortalCanaryKind::Apple)
        )
    );
}

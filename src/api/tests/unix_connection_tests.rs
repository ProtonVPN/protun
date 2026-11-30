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

//! Set of integration tests using:
//! - [Connection::unix_connect], the constructor that apps call on Unix
//! - real libpvpnclient in place of [DummyPvpnClient](super::dummy_protocol::DummyPvpnClient)
//! - localhost sockets to fake VPN server. Nothing answers the WireGuard handshake, so these
//!   connections do not get past the "connecting" state.

use std::io::Read;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};
use pvpnclient::TlsSniStrategy;
use crate::api::connection::{
    CacheKey, Connection, ConnectionMode, ConnectivityEvent, FileWriteMode, InitialConnectionConfig, IpAddress, MuonEnv,
    PcapFile, PcapFileInfo, PeerInfo, PersistentCache, SniStrategy, WgClientPrivateKey,
};
use crate::api::state::{ConnectionState, PeerConnectionInfo, Protocol, VpnState};
use crate::api::tests::test_helpers::{create_tcp_peer, create_udp_peer, InMemoryCache};

/// Size of a WireGuard handshake initiation. Its first byte is the message
/// type, which is 1.
const HANDSHAKE_INITIATION_SIZE: usize = 148;

/// How long libpvpnclient waits for an answer before it sends a handshake
/// again.
const HANDSHAKE_RETRY_INTERVAL: Duration = Duration::from_millis(500);

/// Upper bound on every wait for something that is expected to happen.
const MAX_WAIT: Duration = Duration::from_secs(2);

struct UnixConnectionTestHelper {
    connection: Connection,
    state_updated_receiver: Receiver<VpnState>,
    /// File descriptors of the sockets that the app was asked to protect.
    protected_socket_receiver: Receiver<i32>,
}
impl UnixConnectionTestHelper {
    fn expect_state(&self, predicate: impl Fn(&VpnState) -> bool) {
        let now = Instant::now();
        while let Ok(state) = self.state_updated_receiver.recv_timeout(MAX_WAIT.saturating_sub(now.elapsed())) {
            if predicate(&state) {
                return
            }
        }
        panic!("timed out waiting for expected state");
    }

    fn expect_protected_socket(&self) {
        self.protected_socket_receiver.recv_timeout(MAX_WAIT).expect("timed out waiting for a socket to protect");
    }
}

fn unix_connect(
    peers: Vec<PeerInfo>,
    connection_mode: ConnectionMode,
    sni_strategy: SniStrategy,
    cache: InMemoryCache,
) -> UnixConnectionTestHelper {
    let (state_updated_sender, state_updated_receiver) = mpsc::channel::<VpnState>();
    let (protected_socket_sender, protected_socket_receiver) = mpsc::channel::<i32>();
    let config = InitialConnectionConfig {
        peers,
        network_available: true,
        pcap_file: None,
        connection_mode,
        sni_strategy,
        captive_portal_canary: None,
        coordination: None,
    };
    let connection = Connection::unix_connect(
        config,
        None, // no TUN
        Box::new(move |state| { let _ = state_updated_sender.send(state); }),
        Box::new(|_| {}),
        Some(Box::new(move |socket_fd| { let _ = protected_socket_sender.send(socket_fd); true })),
        Box::new(cache),
    );
    UnixConnectionTestHelper { connection, state_updated_receiver, protected_socket_receiver }
}

/// Waits for a WireGuard handshake initiation on the server socket and returns
/// the client address.
fn recv_handshake(socket: &UdpSocket) -> SocketAddr {
    let mut buf = [0u8; 2048];
    socket.set_read_timeout(Some(MAX_WAIT)).unwrap();
    let (bytes_read, client_addr) = socket.recv_from(&mut buf).expect("a datagram from the client");
    assert_eq!((bytes_read, buf[0]), (HANDSHAKE_INITIATION_SIZE, 1));
    client_addr
}

fn with_key_from_app() -> ConnectionMode {
    ConnectionMode::NoLocalAgent { wg_private_key: Some(WgClientPrivateKey([1; 32])) }
}

fn without_key() -> ConnectionMode {
    ConnectionMode::NoLocalAgent { wg_private_key: None }
}

fn with_local_agent() -> ConnectionMode {
    ConnectionMode::LocalAgent {
        user_agent: "protun-test".to_string(),
        app_version: "android-vpn@0.0.0".to_string(),
        settings: Default::default(),
        muon_env: MuonEnv::Prod,
        certificate_duration: None,
    }
}

fn connecting_to(peer_id: &str, server_addr: SocketAddr, protocol: Protocol) -> ConnectionState {
    ConnectionState::Connecting {
        peers: vec![PeerConnectionInfo {
            peer_id: peer_id.to_string(),
            entry_ip: IpAddress(server_addr.ip()),
            protocol,
            port: server_addr.port(),
        }],
        wait_reasons: vec![],
    }
}

#[test_log::test]
fn a_new_connection_sends_a_wireguard_handshake_and_reports_connecting() {
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let server_addr = udp_server_socket.local_addr().unwrap();
    let helper = unix_connect(vec![udp_server_peer], with_key_from_app(), SniStrategy::Random, InMemoryCache::new());

    recv_handshake(&udp_server_socket);
    let expected_state = connecting_to("peer_1", server_addr, Protocol::WireguardUdp);
    helper.expect_state(|state| state.connection_state == expected_state);

    helper.connection.disconnect_and_wait();
    helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Disconnected { error: None }));
}

/// Make sure we ask the host OS to protect the socket before attempting to
/// connect.
#[test_log::test]
fn the_host_protects_the_server_socket_before_the_handshake_is_sent() {
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let helper = unix_connect(vec![udp_server_peer], with_key_from_app(), SniStrategy::Random, InMemoryCache::new());

    recv_handshake(&udp_server_socket);
    assert_eq!(helper.protected_socket_receiver.try_iter().count(), 1);

    helper.connection.disconnect_and_wait();
}

/// Make sure libpvpnclient retries the handshake if it goes unanswered.
#[test_log::test]
fn a_handshake_the_server_does_not_answer_is_sent_again() {
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let helper = unix_connect(vec![udp_server_peer], with_key_from_app(), SniStrategy::Random, InMemoryCache::new());

    let first_client_addr = recv_handshake(&udp_server_socket);
    let second_client_addr = recv_handshake(&udp_server_socket);
    assert_eq!(first_client_addr, second_client_addr);

    helper.connection.disconnect_and_wait();
}

/// Connecting without a key results in a new one being created, and subsequent
/// connections should use the same key.
#[test_log::test]
fn a_generated_key_is_stored_and_kept_by_the_next_connection() {
    for connection_mode in [without_key, with_local_agent] {
        let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
        let cache = InMemoryCache::new();

        let first = unix_connect(vec![udp_server_peer.clone()], connection_mode(), SniStrategy::Random, cache.clone());
        recv_handshake(&udp_server_socket);
        first.connection.disconnect_and_wait();
        let generated_key = cache.get(CacheKey::PrivateKey).expect("the generated key is stored");

        let second = unix_connect(vec![udp_server_peer], connection_mode(), SniStrategy::Random, cache.clone());
        recv_handshake(&udp_server_socket);
        second.connection.disconnect_and_wait();
        assert_eq!(cache.get(CacheKey::PrivateKey), Some(generated_key));
    }
}

/// If we already have a key for connecting, we should not create a new one.
#[test_log::test]
fn a_connection_with_a_key_from_the_app_does_not_generate_another_key() {
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let cache = InMemoryCache::new();
    let helper = unix_connect(vec![udp_server_peer], with_key_from_app(), SniStrategy::Random, cache.clone());

    recv_handshake(&udp_server_socket);
    helper.connection.disconnect_and_wait();

    assert_eq!(cache.get(CacheKey::PrivateKey), None);
}

/// If we list multiple peers, make sure they're tried in priority order.
#[test_log::test]
fn the_peer_with_the_lowest_priority_number_is_tried_first() {
    let (_udp_server_socket, fallback_peer) = create_udp_peer(1);
    let (tcp_server_socket_listener, preferred_peer) = create_tcp_peer("127.0.0.1", 2);
    let preferred_addr = tcp_server_socket_listener.local_addr().unwrap();
    let peers = vec![PeerInfo { priority: 5, ..fallback_peer }, PeerInfo { priority: 1, ..preferred_peer }];
    let helper = unix_connect(peers, with_key_from_app(), SniStrategy::Random, InMemoryCache::new());

    let first_state = helper.state_updated_receiver.recv_timeout(MAX_WAIT).expect("a first state");
    assert_eq!(first_state.connection_state, connecting_to("peer_2", preferred_addr, Protocol::WireguardTcp));

    helper.connection.disconnect_and_wait();
}

/// Switching networks while connecting should result in a fresh handshake being
/// sent on the newest socket.
#[test_log::test]
fn a_network_switch_while_connecting_restarts_the_handshake_from_a_new_socket() {
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let helper = unix_connect(vec![udp_server_peer], with_key_from_app(), SniStrategy::Random, InMemoryCache::new());
    helper.expect_protected_socket();
    recv_handshake(&udp_server_socket);

    helper.connection.on_connectivity_change(ConnectivityEvent::NetworkSwitch);
    helper.expect_protected_socket();
    recv_handshake(&udp_server_socket);

    helper.connection.disconnect_and_wait();
}

/// A socket error is the only signal libpvpnclient gets when the network is
/// gone. It has to stop trying the server then, and start over once the network
/// is back.
#[test_log::test]
fn losing_the_network_while_connecting_stops_the_attempt_until_the_network_is_back() {
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let helper = unix_connect(vec![udp_server_peer], with_key_from_app(), SniStrategy::Random, InMemoryCache::new());
    recv_handshake(&udp_server_socket);

    helper.connection.on_connectivity_change(ConnectivityEvent::Down);
    helper.expect_state(|state| state.connection_state.is_waiting_for_network());
    // No retry of the handshake arrives while the network is down
    udp_server_socket.set_read_timeout(Some(HANDSHAKE_RETRY_INTERVAL * 2)).unwrap();
    assert!(udp_server_socket.recv_from(&mut [0u8; HANDSHAKE_INITIATION_SIZE]).is_err());

    helper.connection.on_connectivity_change(ConnectivityEvent::Up);
    recv_handshake(&udp_server_socket);

    helper.connection.disconnect_and_wait();
}

fn create_tls_peer(id: u8) -> (TcpListener, PeerInfo) {
    let (listener, peer) = create_tcp_peer("127.0.0.1", id);
    (listener, PeerInfo { tls_ports: peer.tcp_ports.clone(), tcp_ports: vec![], ..peer })
}

/// Reads the first TLS record that the client sends, which contains its
/// ClientHello.
fn recv_client_hello(listener: &TcpListener) -> Vec<u8> {
    let (mut stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(MAX_WAIT)).unwrap();
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).expect("a TLS record header");
    let mut client_hello = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
    stream.read_exact(&mut client_hello).expect("a ClientHello");
    client_hello
}

/// Whether the ClientHello shows one of the hostnames of [SniStrategy::Top] to
/// an observer.
fn names_a_well_known_host(client_hello: &[u8]) -> bool {
    let TlsSniStrategy::List(well_known_hosts) = TlsSniStrategy::from(&SniStrategy::Top) else {
        panic!("expected a list of hostnames");
    };
    well_known_hosts.iter().any(|host| client_hello.windows(host.len()).any(|window| window == host.as_bytes()))
}

#[test_log::test]
fn the_sni_strategy_decides_whether_a_stealth_connection_names_a_well_known_host() {
    for (sni_strategy, well_known_host_expected) in [(SniStrategy::Top, true), (SniStrategy::Random, false)] {
        let (tls_server_socket_listener, tls_server_peer) = create_tls_peer(1);
        let server_addr = tls_server_socket_listener.local_addr().unwrap();
        let helper = unix_connect(vec![tls_server_peer], with_local_agent(), sni_strategy, InMemoryCache::new());

        let client_hello = recv_client_hello(&tls_server_socket_listener);
        assert_eq!(names_a_well_known_host(&client_hello), well_known_host_expected);
        let expected_state = connecting_to("peer_1", server_addr, Protocol::Stealth);
        helper.expect_state(|state| state.connection_state == expected_state);

        helper.connection.disconnect_and_wait();
    }
}

/// If a pcap is started at or before connection, it should include the
/// connection's initial handshake.
#[test_log::test]
fn a_packet_capture_started_while_connecting_records_the_next_handshake() {
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let helper = unix_connect(vec![udp_server_peer], with_key_from_app(), SniStrategy::Random, InMemoryCache::new());
    recv_handshake(&udp_server_socket);

    let capture_path = std::env::temp_dir().join(format!("protun-{}-while_connecting.pcap", std::process::id()));
    helper.connection.start_packet_capture(PcapFileInfo {
        file: PcapFile::Path { path: capture_path.to_str().unwrap().to_string(), mode: FileWriteMode::Overwrite },
        max_bytes: None,
    });
    let mut next_handshake = [0u8; HANDSHAKE_INITIATION_SIZE];
    udp_server_socket.recv(&mut next_handshake).expect("a second handshake");
    helper.connection.disconnect_and_wait();

    let capture = std::fs::read(&capture_path).unwrap();
    std::fs::remove_file(&capture_path).unwrap();
    assert!(capture.windows(HANDSHAKE_INITIATION_SIZE).any(|packet| packet == next_handshake));
}

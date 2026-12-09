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

use crate::api::local_agent::WaitJail;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;
use pvpnclient::{HandledJail, ToHandleJail, LocalAgentAction, LocalAgentMessage, LocalAgentSelector, LocalAgentValue};
use pvpnclient::{LocalAgentError, LocalAgentServerError};
use crate::api::connection::{CacheKey, ConfigUpdate, ConnectivityEvent, Cookie, Cookies, ForkSelectorInfo, IpAddress, PersistentCache};
use crate::api::events::{ErrorEvent, Event, LocalAgentSettingType};
use crate::api::local_agent::{AgentConnectionInfo, LocalAgentSettings, NetshieldLevel, WaitJailReason};
use crate::api::state::{AgentConnectionWaitReason, ConnectionState, PeerConnectionInfo, Protocol};
use crate::api::tests::dummy_protocol::{DummyProtocolPacket, FORKED_API_SESSION, GENERATED_PRIVATE_KEY, REFRESHED_CERTIFICATE};
use crate::api::tests::test_helpers::{create_udp_peer, prepare_local_agent_connection_test, LocalAgentTestHandles};

fn connect_with_udp_for_local_agent(messages: HashMap<String, LocalAgentMessage>) -> (LocalAgentTestHandles, UdpSocket, SocketAddr) {
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let server_addr = udp_server_socket.local_addr().unwrap();
    let mut handles = prepare_local_agent_connection_test(
        vec![udp_server_peer],
        true,
        true,
        LocalAgentSettings::default(),
        messages,
        None,
    );

    // WG handshake to bring the tunnel up.
    let (handshake, client_addr) = handles.helper.recv_udp(&udp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    handles.helper.send_udp_to(
        &udp_server_socket,
        &client_addr,
        &DummyProtocolPacket::HandshakeResponse,
    ).unwrap();

    // Local agent has not confirmed Established yet → ConnectingToLocalAgent.
    let expected_peer = PeerConnectionInfo {
        peer_id: "peer_1".to_string(),
        entry_ip: IpAddress(server_addr.ip()),
        protocol: Protocol::WireguardUdp,
        port: server_addr.port(),
    };
    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::ConnectingToLocalAgent { peer, .. } if peer == &expected_peer
    ));
    (handles, udp_server_socket, client_addr)
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn local_agent_happy_path() {
    let connected_id = "connected";
    let messages = HashMap::from(
        [(connected_id.to_string(), LocalAgentMessage::LocalAgentConnected)]
    );

    // Establish WG connection.
    let (mut handles, mut server_sock, client_addr) = connect_with_udp_for_local_agent(messages);

    let data = DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() };
    handles.helper.send_udp_to(&mut server_sock, &client_addr, &data).unwrap();

    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connected { agent_info: Some(_), .. }
    ));

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn local_agent_values_cache_invalidated_when_connecting_to_another_peer() {
    let connected_id = "connected";
    let messages = HashMap::from([
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected)
    ]);

    // Connect to peer 1 and fully establish local agent.
    let (mut handles, peer_1_socket, peer_1_client_addr) = connect_with_udp_for_local_agent(messages);
    handles.helper.send_udp_to(&peer_1_socket, &peer_1_client_addr, &DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Connected { .. }));

    // Switch to peer 2 only — this forces peer 1 to be removed and a fresh connection to peer 2.
    let (peer_2_socket, peer_2_info) = create_udp_peer(2);
    let peer_2_addr = peer_2_socket.local_addr().unwrap();
    handles.helper.connection.update_peers(vec![peer_2_info]);

    // Complete WG handshake with peer 2.
    let (handshake, peer_2_client_addr) = handles.helper.recv_udp(&peer_2_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    handles.helper.send_udp_to(&peer_2_socket, &peer_2_client_addr, &DummyProtocolPacket::HandshakeResponse).unwrap();

    // established_ts was reset by on_connected_to_peer when the peer changed, so state must be
    // ConnectingToLocalAgent rather than Connected.
    let expected_peer = PeerConnectionInfo {
        peer_id: "peer_2".to_string(),
        entry_ip: IpAddress(peer_2_addr.ip()),
        protocol: Protocol::WireguardUdp,
        port: peer_2_addr.port(),
    };
    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::ConnectingToLocalAgent { peer, .. } if peer == &expected_peer
    ));

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn set_netshield_level() {
    let connected_id = "connected";
    let netshield_id = "netshield";
    let messages = HashMap::from([
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected),
        (netshield_id.to_string(), LocalAgentMessage::Value(LocalAgentValue::SettingsNetshieldLevel(
            Some(pvpnclient::NetshieldLevel::AdsAndMalwareFilter)
        ))),
    ]);

    let (mut handles, server_sock, client_addr) = connect_with_udp_for_local_agent(messages);

    // Request new netshield setting.
    handles.helper.connection.update_local_agent_settings(LocalAgentSettings {
        netshield_level: Some(NetshieldLevel::AdsAndMalwareFilter),
        ..Default::default()
    });
    thread::sleep(Duration::from_millis(5));

    // Verify the setting was forwarded to pvpnclient.
    let settings = handles.script.get_settings().unwrap();
    assert_eq!(settings.session_settings.netshield_level, Some(pvpnclient::NetshieldLevel::AdsAndMalwareFilter));

    // Server responds with Established and new netshield value
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() }).unwrap();
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: netshield_id.to_string() }).unwrap();

    // Verify Connected state reflects the netshield level in agent_info.
    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connected { agent_info: Some(info), .. }
            if info.settings.netshield_level == Some(NetshieldLevel::AdsAndMalwareFilter)
    ));

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn pause_and_resume_network_while_connected() {
    let connected_id = "connected";
    let messages = HashMap::from([
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected)
    ]);

    // Establish full local agent connection.
    let (mut handles, server_sock, client_addr1) = connect_with_udp_for_local_agent(messages);
    handles.helper.send_udp_to(&server_sock, &client_addr1, &DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Connected { .. }));

    // Pause network.
    handles.helper.connection.on_connectivity_change(ConnectivityEvent::Down);
    handles.helper.expect_state(|state| state.connection_state.is_waiting_for_network());

    // Resume network — client reconnects to the same peer. Since the peer didn't change,
    // on_connected_to_peer preserves established_ts and state returns directly to Connected.
    handles.helper.connection.on_connectivity_change(ConnectivityEvent::Up);
    let client_addr2 = handles.helper.accept_and_verify_udp_connection(&server_sock);
    assert_ne!(client_addr1, client_addr2);

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn jail_after_connecting_to_local_agent() {
    let connected_id = "connected";
    let jails_set_id = "jails_set";
    let clear_policy_violation_id = "clear_policy_violation";
    let jails_cleared_id = "jails_cleared";
    let messages = HashMap::from([
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected),
        (jails_set_id.to_string(), LocalAgentMessage::Value(LocalAgentValue::Jails(Some(
            pvpnclient::Jails(HashSet::from([
                pvpnclient::Jail::ToHandle(ToHandleJail::PolicyViolation1("low plan".to_string())),
                pvpnclient::Jail::InternallyHandled(HandledJail::ExpiredCertificate("cert expired".to_string())),
            ]))
        )))),
        (clear_policy_violation_id.to_string(), LocalAgentMessage::Value(LocalAgentValue::Jails(Some(
            pvpnclient::Jails(HashSet::from([
                pvpnclient::Jail::InternallyHandled(HandledJail::ExpiredCertificate("cert expired".to_string())),
            ]))
        )))),
        (jails_cleared_id.to_string(), LocalAgentMessage::Value(LocalAgentValue::Jails(None))),
    ]);

    // Establish full connection.
    let (mut handles, server_sock, client_addr) = connect_with_udp_for_local_agent(messages);
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Connected { .. }));

    // Server jails the client.
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: jails_set_id.to_string() }).unwrap();

    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::ConnectingToLocalAgent { wait_reason: Some(AgentConnectionWaitReason::HardJailed { jails }), .. } if jails.len() == 2
    ));

    // Clear policy violation first.
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: clear_policy_violation_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::ConnectingToLocalAgent { wait_reason: Some(AgentConnectionWaitReason::HardJailed { jails }), .. }
            if jails.len() == 1 && matches!(&jails[0], WaitJail { reason: WaitJailReason::Internal, .. })
    ));

    // Clear cert expired
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: jails_cleared_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Connected { .. }));

    handles.helper.connection.disconnect_and_wait();
}

#[test_log::test]
fn local_agent_get_stats() {
    let connected_id = "connected";
    let stats_id_1 = "stats1";
    let stats_id_2 = "stats2";
    let stats_id_3 = "stats3";
    let stats_id_4 = "stats4";
    let stats_id_5 = "stats5";
    let stats_id_6 = "stats6";

    let messages = HashMap::from([
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected),
        (stats_id_1.to_string(), LocalAgentMessage::Value(LocalAgentValue::StatsBytesReceived(Some(1234)))),
        (stats_id_2.to_string(), LocalAgentMessage::Value(LocalAgentValue::StatsBytesSent(Some(5678)))),
        (stats_id_3.to_string(), LocalAgentMessage::Value(LocalAgentValue::StatsNetshieldBlockCountMalicious(Some(1)))),
        (stats_id_4.to_string(), LocalAgentMessage::Value(LocalAgentValue::StatsNetshieldBlockCountAds(None))),
        (stats_id_5.to_string(), LocalAgentMessage::Value(LocalAgentValue::StatsNetshieldBlockCountTracking(None))),
        (stats_id_6.to_string(), LocalAgentMessage::Value(LocalAgentValue::StatsNetshieldBlockCountAdult(Some(2)))),
    ]);

    // Establish WG connection.
    let (mut handles, server_sock, client_addr) = connect_with_udp_for_local_agent(messages);

    let establish_data = DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() };
    handles.helper.send_udp_to(&server_sock, &client_addr, &establish_data).unwrap();

    handles.helper.connection.request_local_agent_stats();
    thread::sleep(Duration::from_millis(5));

    let mut expected_selectors = HashSet::from([
        LocalAgentSelector::StatsBytesSent,
        LocalAgentSelector::StatsBytesReceived,
        LocalAgentSelector::StatsNetshieldBlockCountAds,
        LocalAgentSelector::StatsNetshieldBlockCountMalicious,
        LocalAgentSelector::StatsNetshieldBlockCountTracking,
        LocalAgentSelector::StatsNetshieldBlockCountAdult,
    ]);
    while !expected_selectors.is_empty() {
        let action = handles.script.get_last_action().unwrap();
        let LocalAgentAction::Get(selector) = action else {
            panic!("expect Get");
        };
        assert!(expected_selectors.contains(&selector));
        expected_selectors.remove(&selector);
    }

    // Send stats reply
    for id in [stats_id_1, stats_id_2, stats_id_3, stats_id_4, stats_id_5, stats_id_6 ] {
        let stats_data = DummyProtocolPacket::LocalAgentMessage { id: id.to_string() };
        handles.helper.send_udp_to(&server_sock, &client_addr, &stats_data).unwrap();
    }

    handles.helper.expect_event(|event| matches!(event,
        Event::LocalAgentStats {
            bytes_received: Some(1234),
            bytes_sent: Some(5678),
            malicious_blocked: Some(1),
            ads_blocked: None,
            trackers_blocked: None,
            adult_content_blocked: Some(2),
            data_saved: Some(_),
        }
    ));

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn local_agent_settings_requested_on_connect() {
    // The user chose these settings before connecting.
    let (udp_server_socket, udp_server_peer) = create_udp_peer(1);
    let mut handles = prepare_local_agent_connection_test(
        vec![udp_server_peer],
        true,
        true,
        LocalAgentSettings {
            split_tcp: Some(true),
            netshield_level: Some(NetshieldLevel::AdultAndAdsAndMalwareFilter),
            soft_jail: Some(false),
            port_forwarding: Some(true),
            random_nat: Some(false),
            circumvention_routing: None,
        },
        HashMap::new(),
        None,
    );

    // pvpnclient has the settings by the time the first handshake goes out.
    let (handshake, _) = handles.helper.recv_udp(&udp_server_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    let requested = handles.script.get_settings().unwrap().session_settings;
    assert_eq!(requested.split_tcp, Some(true));
    assert_eq!(requested.netshield_level, Some(pvpnclient::NetshieldLevel::AdultAndAdsAndMalwareFilter));
    assert_eq!(requested.softjail, Some(false));
    assert_eq!(requested.port_forwarding, Some(true));
    assert_eq!(requested.random_nat, Some(false));
    assert_eq!(requested.circumvention_routing, None);

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn connection_details_reported_by_local_agent() {
    let connected_id = "connected";
    let exit_v4 = Ipv4Addr::new(198, 51, 100, 13);
    let exit_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x13);
    let first_report = [
        ("exit_v4", LocalAgentValue::InfoExitIpv4(Some(exit_v4))),
        ("exit_v6", LocalAgentValue::InfoExitIpv6(Some(exit_v6))),
        ("mtu", LocalAgentValue::InfoTunnelMtu(Some(1380))),
        ("isp_ip", LocalAgentValue::InfoRemoteReal(Some("203.0.113.7:51820".to_string()))),
        ("isp_country", LocalAgentValue::InfoRemoteRealLocationCode(Some("CH".to_string()))),
        ("netshield", LocalAgentValue::SettingsNetshieldLevel(Some(pvpnclient::NetshieldLevel::MalwareFilter))),
        ("split_tcp", LocalAgentValue::SettingsSplitTcp(Some(true))),
        ("port_forwarding", LocalAgentValue::SettingsPortForwarding(Some(true))),
        ("random_nat", LocalAgentValue::SettingsRandomNat(Some(false))),
        ("circumvention_routing", LocalAgentValue::SettingsCircumventionRouting(Some(false))),
    ];
    let later_changes = [
        ("mtu_lowered", LocalAgentValue::InfoTunnelMtu(Some(1280))),
        ("exit_v6_withdrawn", LocalAgentValue::InfoExitIpv6(None)),
        ("port_forwarding_off", LocalAgentValue::SettingsPortForwarding(Some(false))),
        ("random_nat_on", LocalAgentValue::SettingsRandomNat(Some(true))),
    ];
    let first_report_ids = first_report.each_ref().map(|(id, _)| *id);
    let later_change_ids = later_changes.each_ref().map(|(id, _)| *id);
    let mut messages = HashMap::from([
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected)
    ]);
    for (id, value) in first_report.into_iter().chain(later_changes) {
        messages.insert(id.to_string(), LocalAgentMessage::Value(value));
    }

    let (mut handles, server_sock, client_addr) = connect_with_udp_for_local_agent(messages);
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() }).unwrap();

    // The server describes the connection after the local agent connects.
    for id in first_report_ids {
        handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: id.to_string() }).unwrap();
    }
    let mut expected = AgentConnectionInfo {
        server_exit_v4: Some(IpAddress(exit_v4.into())),
        server_exit_v6: Some(IpAddress(exit_v6.into())),
        server_mtu: Some(1380),
        user_isp_ip: Some(IpAddress(Ipv4Addr::new(203, 0, 113, 7).into())),
        user_isp_ip_port: Some(51820),
        user_isp_country_code: Some("CH".to_string()),
        settings: LocalAgentSettings {
            split_tcp: Some(true),
            netshield_level: Some(NetshieldLevel::MalwareFilter),
            soft_jail: None,
            port_forwarding: Some(true),
            random_nat: Some(false),
            circumvention_routing: Some(false),
        },
        ..Default::default()
    };
    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connected { agent_info: Some(info), .. } if info == &expected
    ));

    // Some values change while the connection stays up.
    for id in later_change_ids {
        handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: id.to_string() }).unwrap();
    }
    expected.server_mtu = Some(1280);
    expected.server_exit_v6 = None;
    expected.settings.port_forwarding = Some(false);
    expected.settings.random_nat = Some(true);
    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connected { agent_info: Some(info), .. } if info == &expected
    ));

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn settings_refused_by_server_policy() {
    let connected_id = "connected";
    let port_forwarding_off_id = "port_forwarding_off";
    let refusals = [
        ("netshield", LocalAgentServerError::NetshieldLevelPolicyRefused),
        ("bouncing", LocalAgentServerError::BouncingPolicyRefused),
        ("port_forwarding", LocalAgentServerError::PortFwPolicyRefused),
        ("split_tcp", LocalAgentServerError::SplitTcpPolicyRefused),
        ("random_nat", LocalAgentServerError::RandomNatPolicyRefused),
    ];
    let refusal_ids = refusals.each_ref().map(|(id, _)| *id);
    let mut messages = HashMap::from([
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected),
        (port_forwarding_off_id.to_string(), LocalAgentMessage::Value(LocalAgentValue::SettingsPortForwarding(Some(false)))),
    ]);
    for (id, error) in refusals {
        messages.insert(id.to_string(), LocalAgentMessage::Error(LocalAgentError::ServerError(error)));
    }

    let (mut handles, server_sock, client_addr) = connect_with_udp_for_local_agent(messages);
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Connected { .. }));

    // The user turns on features that the plan does not include.
    handles.helper.connection.update_local_agent_settings(LocalAgentSettings {
        split_tcp: Some(true),
        netshield_level: Some(NetshieldLevel::AdsAndMalwareFilter),
        port_forwarding: Some(true),
        random_nat: Some(true),
        ..Default::default()
    });

    // The server refuses every feature outside the plan and reports that port
    // forwarding stays off.
    for id in refusal_ids {
        handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: id.to_string() }).unwrap();
    }
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: port_forwarding_off_id.to_string() }).unwrap();

    // The connection stays up. The library asked pvpnclient for port
    // forwarding, but the server said no.
    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::Connected { agent_info: Some(info), .. } if info.settings.port_forwarding == Some(false)
    ));
    assert_eq!(handles.script.get_settings().unwrap().session_settings.port_forwarding, Some(true));

    // The app was told which settings to turn back off.
    let refused_settings: Vec<LocalAgentSettingType> = handles.helper.event_receiver.try_iter().filter_map(|event| match event {
        Event::LocalAgentError { error: ErrorEvent::LocalAgentSettingPolicyRefused { setting } } => Some(setting),
        _ => None,
    }).collect();
    assert!(matches!(refused_settings.as_slice(), [
        LocalAgentSettingType::NetshieldLevel,
        LocalAgentSettingType::Bouncing,
        LocalAgentSettingType::PortForwarding,
        LocalAgentSettingType::SplitTcp,
        LocalAgentSettingType::RandomNat,
    ]), "unexpected refusals: {refused_settings:?}");

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn connect_without_cached_secrets() {
    let fork_selector_needed_id = "fork_selector_needed";
    let connected_id = "connected";
    let messages = HashMap::from([
        (fork_selector_needed_id.to_string(), LocalAgentMessage::MuonForkSelectorNeeded),
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected),
    ]);

    // ProTUN generates a new private key when connecting for the first time.
    let (mut handles, server_sock, client_addr) = connect_with_udp_for_local_agent(messages);
    assert_eq!(handles.cache.get(CacheKey::PrivateKey), Some(GENERATED_PRIVATE_KEY.to_vec()));

    // ProTUN should ask for a fork selector to refresh the certificate.
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: fork_selector_needed_id.to_string() }).unwrap();
    handles.helper.connection.provide_api_fork_selector(ForkSelectorInfo {
        selector: "fork-selector".to_string(),
        cookies: Cookies { items: vec![
            Cookie { name: "Session-Id".to_string(), value: "session-id-value".to_string() },
            Cookie { name: "Tag".to_string(), value: "default".to_string() },
        ]},
    });

    // The local agent connects once we fetch the certificate.
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Connected { .. }));

    // ProTUN asks the app for the fork selector, we should receive one, fork
    // the session, and store it to the keychain.
    handles.helper.expect_event(|event| matches!(event, Event::LocalAgentError { error: ErrorEvent::ForkSelectorNeeded }));
    let Some(LocalAgentAction::ProvideAuthForkSelector(selector, cookies)) = handles.script.get_last_action() else {
        panic!("expect ProvideAuthForkSelector");
    };
    assert_eq!(selector, "fork-selector");
    assert_eq!(
        cookies.iter().map(|cookie| (cookie.name(), cookie.value())).collect::<Vec<_>>(),
        vec![("Session-Id", "session-id-value"), ("Tag", "default")]
    );
    assert_eq!(handles.cache.get(CacheKey::ApiSession), Some(FORKED_API_SESSION.to_vec()));

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn leave_low_plan_jail_after_certificate_refresh() {
    let connected_id = "connected";
    let low_plan_id = "low_plan";
    let jails_cleared_id = "jails_cleared";
    let messages = HashMap::from([
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected),
        (low_plan_id.to_string(), LocalAgentMessage::Value(LocalAgentValue::Jails(Some(
            pvpnclient::Jails(HashSet::from([
                pvpnclient::Jail::ToHandle(ToHandleJail::PolicyViolation1("low plan".to_string())),
            ]))
        )))),
        (jails_cleared_id.to_string(), LocalAgentMessage::Value(LocalAgentValue::Jails(None))),
    ]);

    // The server jails the user because the plan does not cover this server.
    let (mut handles, server_sock, client_addr) = connect_with_udp_for_local_agent(messages);
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() }).unwrap();
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: low_plan_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(
        &state.connection_state,
        ConnectionState::ConnectingToLocalAgent { wait_reason: Some(AgentConnectionWaitReason::HardJailed { jails }), .. }
            if matches!(jails.as_slice(), [WaitJail { reason: WaitJailReason::LowPlan, .. }])
    ));

    // User upgrades, app asks for a new certificate for the plan.
    handles.helper.connection.invalidate_certificate();

    // The server allows the user to connect.
    handles.helper.send_udp_to(&server_sock, &client_addr, &DummyProtocolPacket::LocalAgentMessage { id: jails_cleared_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Connected { .. }));

    // pvpnclient was told to refresh, and the app got the new certificate.
    assert!(matches!(handles.script.get_last_action(), Some(LocalAgentAction::TriggerCertificateRefresh)));
    assert_eq!(handles.cache.get(CacheKey::Certificate), Some(REFRESHED_CERTIFICATE.to_vec()));

    handles.helper.connection.disconnect_and_wait();
}

#[cfg(feature = "local-agent")]
#[test_log::test]
fn update_peer_and_settings_while_connected() {
    let connected_id = "connected";
    let messages = HashMap::from([
        (connected_id.to_string(), LocalAgentMessage::LocalAgentConnected)
    ]);

    let (mut handles, peer_1_socket, peer_1_client_addr) = connect_with_udp_for_local_agent(messages);
    handles.helper.send_udp_to(&peer_1_socket, &peer_1_client_addr, &DummyProtocolPacket::LocalAgentMessage { id: connected_id.to_string() }).unwrap();
    handles.helper.expect_state(|state| matches!(&state.connection_state, ConnectionState::Connected { .. }));

    // The user picks a profile with another server and another NetShield level.
    // The app sends both in one update.
    let (peer_2_socket, peer_2_info) = create_udp_peer(2);
    handles.helper.connection.update(ConfigUpdate {
        peers: Some(vec![peer_2_info]),
        settings: Some(LocalAgentSettings {
            netshield_level: Some(NetshieldLevel::MalwareFilter),
            ..Default::default()
        }),
        tun: None,
    });

    // Client connects to the new server, and pvpnclient reports the new level.
    let (handshake, _) = handles.helper.recv_udp(&peer_2_socket).unwrap();
    assert!(matches!(handshake, DummyProtocolPacket::Handshake(_, _)));
    let requested = handles.script.get_settings().unwrap().session_settings;
    assert_eq!(requested.netshield_level, Some(pvpnclient::NetshieldLevel::MalwareFilter));

    handles.helper.connection.disconnect_and_wait();
}

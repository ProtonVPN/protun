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
use crate::api::local_agent::NetshieldLevel;
use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;
use pvpnclient::{HandledJail, ToHandleJail, Jail, Jails, LocalAgentMessage, LocalAgentValue};
use crate::api::connection::IpAddress;
use crate::api::events::{ErrorEvent, Event};
use crate::api::local_agent::WaitJailReason;
use crate::api::state::{AgentConnectionWaitReason, ConnectionState, PeerConnectionInfo, Protocol};
use crate::connection::local_agent_handler::LocalAgentHandler;

#[test]
fn established_transitions_to_connected() {
    let mut handler = LocalAgentHandler::new();

    assert!(matches!(
        handler.get_state(peer("1.2.3.4")),
        ConnectionState::ConnectingToLocalAgent { wait_reason: None, .. }
    ));

    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    assert!(matches!(
        handler.get_state(peer("1.2.3.4")),
        ConnectionState::Connected { agent_info: Some(_), .. }
    ));
}

#[test]
fn connecting_when_soft_jailed() {
    let mut handler = LocalAgentHandler::new();
    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    handler.handle_message(LocalAgentMessage::Value(LocalAgentValue::SettingsSoftjail(Some(true))));
    assert!(matches!(
        handler.get_state(peer("1.2.3.4")),
        ConnectionState::ConnectingToLocalAgent {
            wait_reason: Some(AgentConnectionWaitReason::SoftJailed), ..
        }
    ));
}

#[test]
fn connecting_when_hard_jailed() {
    let mut handler = LocalAgentHandler::new();
    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    handler.handle_message(LocalAgentMessage::Value(LocalAgentValue::Jails(Some(
        Jails(HashSet::from([Jail::ToHandle(ToHandleJail::PolicyViolation1("low plan".to_string()))]))
    ))));
    assert!(matches!(
        handler.get_state(peer("1.2.3.4")),
        ConnectionState::ConnectingToLocalAgent {
            wait_reason: Some(AgentConnectionWaitReason::HardJailed { ref jails }), ..
        } if jails.len() == 1 && matches!(&jails[0], WaitJail { reason: WaitJailReason::LowPlan, .. })
    ));

    // Clearing jail -> connected
    handler.handle_message(LocalAgentMessage::Value(LocalAgentValue::Jails(None)));
    assert!(matches!(handler.get_state(peer("1.2.3.4")), ConnectionState::Connected { .. }));
}

#[test]
fn internal_jails_are_mapped_to_internal_variant() {
    let mut handler = LocalAgentHandler::new();
    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    handler.handle_message(LocalAgentMessage::Value(LocalAgentValue::Jails(Some(
        Jails(HashSet::from([Jail::InternallyHandled(HandledJail::ExpiredCertificate("cert expired".to_string()))]))
    ))));
    assert!(matches!(
        handler.get_state(peer("1.2.3.4")),
        ConnectionState::ConnectingToLocalAgent {
            wait_reason: Some(AgentConnectionWaitReason::HardJailed { ref jails }), ..
        } if jails.len() == 1 && matches!(&jails[0], WaitJail { reason: WaitJailReason::Internal, .. })
    ));
}

#[test]
fn peer_change_resets_established_and_settings() {
    let mut handler = LocalAgentHandler::new();
    let peer1 = peer("1.1.1.1");
    handler.on_connected_to_peer(&peer1);
    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    handler.handle_message(LocalAgentMessage::Value(
        LocalAgentValue::SettingsNetshieldLevel(Some(pvpnclient::NetshieldLevel::AdsAndMalwareFilter)))
    );
    assert!(matches!(
        handler.get_state(peer1),
        ConnectionState::Connected { agent_info: Some(agent_info), .. }
            if agent_info.settings.netshield_level == Some(NetshieldLevel::AdsAndMalwareFilter)
    ));

    let peer2 = peer("2.2.2.2");
    handler.on_connected_to_peer(&peer2);
    assert!(matches!(
        handler.get_state(peer2.clone()),
        ConnectionState::ConnectingToLocalAgent { wait_reason: None, .. }
    ));

    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    assert!(matches!(
        handler.get_state(peer2),
        ConnectionState::Connected { agent_info: Some(agent_info), .. } if agent_info.settings.netshield_level == None
    ));
}

#[test]
fn same_peer_reconnect_preserves_established() {
    let mut handler = LocalAgentHandler::new();
    let p = peer("1.1.1.1");
    handler.on_connected_to_peer(&p);
    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    handler.on_connected_to_peer(&p);
    assert!(matches!(handler.get_state(p), ConnectionState::Connected { .. }));
}

#[test]
fn muon_fork_selector_needed_emits_api_session_expired() {
    let mut handler = LocalAgentHandler::new();
    let event = handler.handle_message(LocalAgentMessage::MuonForkSelectorNeeded);
    assert!(matches!(event, Some(Event::LocalAgentError { error: ErrorEvent::ForkSelectorNeeded })));
}

#[test]
fn user_jails_are_mapped_to_actionable_reasons() {
    let message = || "server message".to_string();
    let cases = [
        // The user has to pass 2FA again.
        (ToHandleJail::Require2FA(message()), WaitJailReason::Need2FA),
        (ToHandleJail::RequireRecent2FA(message()), WaitJailReason::Need2FA),
        (ToHandleJail::Expired2FA(message()), WaitJailReason::Need2FA),
        (ToHandleJail::WaitingClientChallengeReply(message()), WaitJailReason::WaitingClientChallengeReply),

        // The account does not allow this connection.
        (ToHandleJail::PolicyViolation2(message()), WaitJailReason::PendingInvoice),
        (ToHandleJail::BadUserBehavior(message()), WaitJailReason::BadUserBehavior),
        (ToHandleJail::DisabledUser(message()), WaitJailReason::DisabledUser),

        // Too many devices are connected, whatever the plan.
        (ToHandleJail::SessionOverLimit(message()), WaitJailReason::SessionOverLimit),
        (ToHandleJail::FreeSessionOverLimit(message()), WaitJailReason::SessionOverLimit),
        (ToHandleJail::BasicSessionOverLimit(message()), WaitJailReason::SessionOverLimit),
        (ToHandleJail::PlusSessionOverLimit(message()), WaitJailReason::SessionOverLimit),
        (ToHandleJail::VisionarySessionOverLimit(message()), WaitJailReason::SessionOverLimit),
        (ToHandleJail::ProSessionOverLimit(message()), WaitJailReason::SessionOverLimit),

        // A newer server may send a code this version does not know.
        (ToHandleJail::Unknown(86999, message()), WaitJailReason::Other),
    ];
    for (jail, reason) in cases {
        let jail = Jail::ToHandle(jail);
        let code = jail.code();
        let mut handler = LocalAgentHandler::new();
        handler.handle_message(LocalAgentMessage::LocalAgentConnected);
        handler.handle_message(LocalAgentMessage::Value(LocalAgentValue::Jails(Some(Jails(HashSet::from([jail]))))));

        let ConnectionState::ConnectingToLocalAgent {
            wait_reason: Some(AgentConnectionWaitReason::HardJailed { jails }), ..
        } = handler.get_state(peer("1.2.3.4")) else {
            panic!("the jail with code {code} must keep the app waiting");
        };
        assert_eq!(jails, vec![WaitJail { reason, code, message: message() }]);
    }
}

#[test]
fn peer_change_clears_jails_of_the_previous_peer() {
    let mut handler = LocalAgentHandler::new();
    let peer1 = peer("1.1.1.1");
    handler.on_connected_to_peer(&peer1);
    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    handler.handle_message(LocalAgentMessage::Value(LocalAgentValue::Jails(Some(
        Jails(HashSet::from([Jail::ToHandle(ToHandleJail::PolicyViolation1("low plan".to_string()))]))
    ))));
    assert!(matches!(
        handler.get_state(peer1),
        ConnectionState::ConnectingToLocalAgent {
            wait_reason: Some(AgentConnectionWaitReason::HardJailed { .. }), ..
        }
    ));

    // The user moves to a server that the plan covers.
    let peer2 = peer("2.2.2.2");
    handler.on_connected_to_peer(&peer2);
    assert!(matches!(
        handler.get_state(peer2.clone()),
        ConnectionState::ConnectingToLocalAgent { wait_reason: None, .. }
    ));

    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    assert!(matches!(handler.get_state(peer2), ConnectionState::Connected { .. }));
}

#[test]
fn peer_change_discards_stats_replies_of_the_previous_peer() {
    let mut handler = LocalAgentHandler::new();
    handler.on_connected_to_peer(&peer("1.1.1.1"));
    handler.handle_message(LocalAgentMessage::LocalAgentConnected);

    // We shouldn't receive a local agent message if we're just connecting.
    for value in [
        LocalAgentValue::StatsBytesSent(Some(1000)),
        LocalAgentValue::StatsBytesReceived(Some(2000)),
        LocalAgentValue::StatsNetshieldBlockCountMalicious(Some(10)),
        LocalAgentValue::StatsNetshieldBlockCountTracking(Some(10)),
        LocalAgentValue::StatsNetshieldBlockCountAdult(Some(10)),
    ] {
        assert!(handler.handle_message(LocalAgentMessage::Value(value)).is_none());
    }

    // Make sure we get all of Local Agent's messages when reconnecting.
    handler.on_connected_to_peer(&peer("2.2.2.2"));
    handler.handle_message(LocalAgentMessage::LocalAgentConnected);
    let events: Vec<Event> = [
        LocalAgentValue::StatsBytesSent(Some(1)),
        LocalAgentValue::StatsBytesReceived(Some(2)),
        LocalAgentValue::StatsNetshieldBlockCountAds(Some(0)),
        LocalAgentValue::StatsNetshieldBlockCountMalicious(Some(0)),
        LocalAgentValue::StatsNetshieldBlockCountTracking(Some(0)),
        LocalAgentValue::StatsNetshieldBlockCountAdult(Some(0)),
    ].into_iter().filter_map(|value| handler.handle_message(LocalAgentMessage::Value(value))).collect();

    // Every counter in the local agent stats should come from the new server.
    assert!(matches!(events.as_slice(), [Event::LocalAgentStats {
        bytes_sent: Some(1),
        bytes_received: Some(2),
        ads_blocked: Some(0),
        malicious_blocked: Some(0),
        trackers_blocked: Some(0),
        adult_content_blocked: Some(0),
        ..
    }]), "stats event mixes two servers: {events:?}");
}

#[test]
fn remote_real_is_split_into_ip_and_port() {
    let cases = [
        ("1.1.1.1:333", Some("1.1.1.1"), Some(333)),
        ("[2001:db8::1]:51820", Some("2001:db8::1"), Some(51820)),
        ("1.1.1.1", Some("1.1.1.1"), None),
        ("2001:db8::1", Some("2001:db8::1"), None),
        ("garbage", None, None),
    ];
    for (address, expected_ip, expected_port) in cases {
        let mut handler = LocalAgentHandler::new();
        handler.handle_message(LocalAgentMessage::LocalAgentConnected);
        handler.handle_message(LocalAgentMessage::Value(LocalAgentValue::InfoRemoteReal(Some(address.to_string()))));
        let ConnectionState::Connected { agent_info: Some(info), .. } = handler.get_state(peer("1.2.3.4")) else {
            panic!("not connected");
        };
        assert_eq!(info.user_isp_ip, expected_ip.map(|ip| IpAddress(IpAddr::from_str(ip).unwrap())), "{address}");
        assert_eq!(info.user_isp_ip_port, expected_port, "{address}");
    }
}

fn peer(ip: &str) -> PeerConnectionInfo {
    PeerConnectionInfo {
        peer_id: "p".to_string(),
        entry_ip: IpAddress(IpAddr::from_str(ip).unwrap()),
        protocol: Protocol::WireguardUdp,
        port: 1234,
    }
}

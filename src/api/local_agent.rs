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

use crate::api::connection::IpAddress;

/// Struct to enable/disable local agent features. When [None] is passed, the feature will use the
/// default value.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LocalAgentSettings {
    pub split_tcp: Option<bool>,
    pub netshield_level: Option<NetshieldLevel>,
    pub soft_jail: Option<bool>,
    pub port_forwarding: Option<bool>,
    pub random_nat: Option<bool>,
    pub circumvention_routing: Option<bool>,
}

/// Netshield level
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum NetshieldLevel {
    /// Netshield is disabled
    None,
    /// Netshield filters Malware
    MalwareFilter,
    /// Netshield filters Malware, Ads and Trackers
    AdsAndMalwareFilter,
    /// Netshield filters Malware, Ads, Trackers and Adult
    AdultAndAdsAndMalwareFilter
}

/// Information available after successful connection to the local agent. None field values
/// indicate that the server didn't provide the value at the moment.
///
/// [Debug] redacts the user's ISP address, name and coordinates, since the connection state is
/// logged. It still shows whether they are set.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Clone, derive_more::Debug, PartialEq, Default)]
pub struct AgentConnectionInfo {
    pub server_exit_v4: Option<IpAddress>,
    pub server_exit_v6: Option<IpAddress>,
    pub server_mtu: Option<u16>, // MTU as probed by the server
    #[debug("{:?}", user_isp_ip.map(|_| "<redacted>"))]
    pub user_isp_ip: Option<IpAddress>,
    #[debug("{:?}", user_isp_ip_port.map(|_| "<redacted>"))]
    pub user_isp_ip_port: Option<u16>,
    pub user_isp_country_code: Option<String>,
    #[debug("{:?}", user_isp_name.as_ref().map(|_| "<redacted>"))]
    pub user_isp_name: Option<String>,
    #[debug("{:?}", user_isp_coordinates.as_ref().map(|_| "<redacted>"))]
    pub user_isp_coordinates: Option<Coordinates>,
    pub restrictions: Vec<Restriction>,
    pub groups: Vec<String>,

    /// Settings as applied by the server - may differ from the requested settings.
    pub settings: LocalAgentSettings,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Clone, Debug, PartialEq)]
pub struct Coordinates {
    pub latitude: f64,
    pub longitude: f64,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Clone, Debug, PartialEq)]
pub struct WaitJail {
    pub reason: WaitJailReason,
    pub code: u64,
    pub message: String,
}

/// Local agent jails. Most require app/user action to be unjailed ([WaitJailReason::Internal] will
/// be handled internally by the library). Messages are not localized and suitable only for
/// logging/debugging.
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Clone, Debug, PartialEq)]
pub enum WaitJailReason {
    BadUserBehavior,
    DisabledUser,
    LowPlan,
    Need2FA,
    PendingInvoice,
    SessionOverLimit,
    WaitingClientChallengeReply,
    
    /// Will be handled internally by the library - no action required by the app.
    Internal,

    /// Unknown error codes, not supported in this version.
    Other,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Clone, Debug, PartialEq)]
pub enum Restriction {
    Streaming { reason: String },
    Torrent { reason: String },
    Other { name: String, reason: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn debug_redacts_user_isp_details() {
        let info = AgentConnectionInfo {
            user_isp_ip: Some(IpAddress(Ipv4Addr::new(203, 0, 113, 7).into())),
            user_isp_ip_port: Some(51820),
            user_isp_country_code: Some("CH".to_string()),
            user_isp_name: Some("Example ISP".to_string()),
            user_isp_coordinates: Some(Coordinates {
                latitude: 46.2044,
                longitude: 6.1432,
            }),
            ..Default::default()
        };

        let output = format!("{info:?}");

        for secret in ["203.0.113.7", "51820", "Example ISP", "46.2044", "6.1432"] {
            assert!(!output.contains(secret), "{secret:?} leaked in {output}");
        }
        for field in [
            "user_isp_ip",
            "user_isp_ip_port",
            "user_isp_name",
            "user_isp_coordinates",
        ] {
            let redacted = format!("{field}: Some(\"<redacted>\")");
            assert!(output.contains(&redacted), "{redacted:?} not in {output}");
        }
        assert!(output.contains("\"CH\""), "{output}");
    }

    #[test]
    fn debug_shows_unset_user_isp_details() {
        let output = format!("{:?}", AgentConnectionInfo::default());

        for field in [
            "user_isp_ip",
            "user_isp_ip_port",
            "user_isp_name",
            "user_isp_coordinates",
        ] {
            let unset = format!("{field}: None");
            assert!(output.contains(&unset), "{unset:?} not in {output}");
        }
    }
}

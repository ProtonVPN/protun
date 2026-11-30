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

use derive_more::Debug;
use std::{io, net::IpAddr, thread::JoinHandle};

use std::sync::Mutex;
use crate::api::coordination::Coordination;
use crate::api::events::{Event, PvpnClientLocalServiceKind};
use crate::connection::pvpn_connection::{start_pvpn_connection, PvpnDependencies, PvpnMessage, SendPvpnMessage};
use crate::connection::streams::PollWaker;
use crate::api::state::VpnState;

#[cfg(feature = "local-agent")]
use crate::api::local_agent::LocalAgentSettings;

pub const CLIENT_PRIV_KEY_SIZE_BYTES: usize = 32;
pub const PEER_PUB_KEY_SIZE_BYTES: usize = 32;

/// [CLIENT_PRIV_KEY_SIZE_BYTES] bytes long client private key.
#[derive(Clone, Debug)]
#[debug("<wireguard private key>")]
pub struct WgClientPrivateKey(pub [u8; CLIENT_PRIV_KEY_SIZE_BYTES]);

/// Wrapper around IpAddr to be used in uniffi.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub struct IpAddress(pub IpAddr);

/// [PEER_PUB_KEY_SIZE_BYTES] bytes long peer public key.
#[derive(Clone, Debug, PartialEq)]
pub struct WgPeerPublicKey(pub [u8; PEER_PUB_KEY_SIZE_BYTES]);

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Debug, Copy, Clone)]
pub enum CaptivePortalCanary {
    Apple,
    Google,
    Firefox,
    Microsoft
}

/// Represents an active VPN connection.
/// Platform-specific constructor (::*_connect) is defined in dedicated module
/// (see e.g. [crate::api::connection_unix]). Helper constructor capturing common logic
/// ([Connection::connect_internal]) is added for convenience.
///
/// Connection will make a best effort to maintain VPN connection cycling through a set of candidate peers
/// (along with ports and protocols) based on their priority and availability in current network conditions.
/// 
/// For initializing logging, see [crate::api::logger::init_logger].
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Connection {
    pub(crate) send_pvpn_message: SendPvpnMessage,
    join_handle: Mutex<Option<JoinHandle<()>>>,
}

impl Connection {

    /// Connection without coordination, for tests.
    #[cfg(test)]
    pub(crate) fn connect_internal(
        poll_waker: Box<dyn PollWaker + Send + Sync>,
        create_pvpn_dependencies: impl FnOnce(SendPvpnMessage) -> Result<PvpnDependencies, io::Error> + Sync + Send + 'static,
    ) -> Self {
        Self::connect_coordinated(None, false, poll_waker, create_pvpn_dependencies)
    }

    /// Like [Connection::connect_internal], with the [Coordination] of the connection. It is used
    /// only by a [ConnectionMode::LocalAgent] connection, the only one that forks API sessions
    /// and refreshes certificates itself (`local_agent` tells which one this is). The connection
    /// thread tells a running certificate refresh of the user about the connection, and waits for
    /// it to stop before it reads the cache. The caller is not held up.
    pub(crate) fn connect_coordinated(
        coordination: Option<&Coordination>,
        local_agent: bool,
        poll_waker: Box<dyn PollWaker + Send + Sync>,
        create_pvpn_dependencies: impl FnOnce(SendPvpnMessage) -> Result<PvpnDependencies, io::Error> + Sync + Send + 'static,
    ) -> Self {
        let coordination = coordination.filter(|_| local_agent).cloned();
        let (send_pvpn_message, join_handle) = start_pvpn_connection(
            poll_waker,
            coordination,
            create_pvpn_dependencies,
        );
        Self { send_pvpn_message, join_handle: Mutex::new(Some(join_handle)) }
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Connection {

    /// Updates candidate peers for connection.
    /// Method call might not necessarily result in new connection if suitable peer is already connected.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn update_peers(&self, peers: Vec<PeerInfo>) {
        self.update(ConfigUpdate {
            peers: Some(peers),
            #[cfg(feature = "local-agent")]
            settings: None,
            #[cfg(feature = "mio")]
            tun: None,
        })
    }

    /// Atomic update for peers, local agent settings and TUN. Use None to skip given update.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn update(&self, update: ConfigUpdate) {
        (self.send_pvpn_message)(PvpnMessage::Update(update));
    }

    /// Call it when connectivity or underlying network adapter(s) change
    /// (e.g. network switched from wifi to mobile). Library will use that information
    /// to reset VPN connection sockets.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn on_connectivity_change(&self, event: ConnectivityEvent) {
        (self.send_pvpn_message)(PvpnMessage::ConnectivityChange(event));
    }

    /// Disconnects. Connection should not be used after this.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn disconnect(&self) {
        (self.send_pvpn_message)(PvpnMessage::Disconnect);
    }

    /// Disconnects and waits for the connection to be fully closed.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn disconnect_and_wait(&self) {
        self.disconnect();
        if let Some(join_handle) = self.join_handle.lock().unwrap().take() {
            match join_handle.join() {
                Ok(_) => log::info!("disconnect_and_wait: success"),
                Err(e) => log::error!("disconnect_and_wait: failed: {:?}", e),
            }
        }
    }
    
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn start_packet_capture(&self, pcap_file: PcapFileInfo) {
        (self.send_pvpn_message)(PvpnMessage::StartPacketCapture(pcap_file));
    }

    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn stop_packet_capture(&self) {
        (self.send_pvpn_message)(PvpnMessage::StopPacketCapture);
    }

    /// One-off call to get connection stats - they will be delivered via [Event::ConnectionStats].
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn request_stats(&self) {
        (self.send_pvpn_message)(PvpnMessage::RequestStats);
    }

    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn debug_log(&self) {
        (self.send_pvpn_message)(PvpnMessage::DebugLog)
    }

    /// Decide whether [`peer`] is allowed to connect to *local service* [`service`].
    /// `true` means yes (allow the connection), `false` means kill the connection.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn local_service_decide_connection_accepted(
        &self,
        service: PvpnClientLocalServiceKind,
        peer_ip: IpAddress,
        peer_port: u16,
        decision: bool,
    ) {
        (self.send_pvpn_message)(PvpnMessage::DecideIngressAllowed {
            service: service.into(),
            peer_ip,
            peer_port,
            allowed: decision,
        });
    }

    /// Set the out of tunnel DNS server for local services.
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn local_service_set_out_of_tunnel_dns_server(
        &self,
        dns_server_ip: IpAddress,
        dns_server_port: u16
    ) {
        (self.send_pvpn_message)(PvpnMessage::SetSocksDnsServer(dns_server_ip, dns_server_port));
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
#[cfg(feature = "local-agent")]
impl Connection {

    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn update_local_agent_settings(&self, settings: LocalAgentSettings) {
        self.update(ConfigUpdate {
            peers: None,
            settings: Some(settings),
            #[cfg(feature = "mio")]
            tun: None
        })
    }

    /// One-off call to get local agent stats - they will be delivered via [Event::LocalAgentStats].
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn request_local_agent_stats(&self) {
        (self.send_pvpn_message)(PvpnMessage::RequestLocalAgentStats);
    }

    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn provide_api_fork_selector(&self, fork_selector_info: ForkSelectorInfo) {
        (self.send_pvpn_message)(PvpnMessage::ProvideApiForkSelector(fork_selector_info))
    }
    
    #[cfg_attr(feature = "uniffi", uniffi::method)]
    pub fn invalidate_certificate(&self) {
        (self.send_pvpn_message)(PvpnMessage::InvalidateCertificate)
    }
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg(feature = "local-agent")]
#[derive(Debug, Clone)]
pub struct ForkSelectorInfo {
    pub selector: String,
    pub cookies: Cookies,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg(feature = "local-agent")]
#[derive(Debug, Clone)]
// FIXME: we should provide more cookie info in the future
// if we want a full cookie support between native and local-agent
pub struct Cookies {
    pub items: Vec<Cookie>,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg(feature = "local-agent")]
#[derive(Debug, Clone)]
pub struct Cookie {
    pub name: String,
    pub value: String,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Debug)]
pub struct InitialConnectionConfig {
    pub peers: Vec<PeerInfo>,
    pub network_available: bool,
    pub pcap_file: Option<PcapFileInfo>,
    pub connection_mode: ConnectionMode,
    pub sni_strategy: SniStrategy,
    /// Canary host used to probe for captive portals. [None] keeps the libpvpnclient default.
    pub captive_portal_canary: Option<CaptivePortalCanary>,
    /// Keeps a [ConnectionMode::LocalAgent] connection and certificate refreshes of the same user,
    /// possibly in another process, from using the API session together. Without it the
    /// connection doesn't take part in the coordination.
    pub coordination: Option<Coordination>,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Debug)]
pub enum SniStrategy {
    Random,
    Top,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Debug)]
pub enum ConnectionMode {

    /// Local agent connection will not be established, and [ConnectionState::Connected] state
    /// will be emitted as soon as WG connection is ready. If no [wg_private_key] is provided
    /// one from [PersistentCache] will be used (and generated beforehand if missing).
    NoLocalAgent {
        #[cfg(feature = "local-agent")]
        wg_private_key: Option<WgClientPrivateKey>,
        #[cfg(not(feature = "local-agent"))]
        wg_private_key: WgClientPrivateKey
    },

    #[cfg(feature = "local-agent")]
    LocalAgent {
        user_agent: String,
        app_version: String,
        settings: LocalAgentSettings,
        muon_env: MuonEnv,
        /// How long the client certificates asked from the API should stay valid. [None] leaves the
        /// choice to the API. This is fixed for the lifetime of the connection.
        #[cfg_attr(feature = "uniffi", uniffi(default = None))]
        certificate_duration: Option<CertificateDuration>,
    },
}

impl ConnectionMode {
    /// Only a local agent connection forks API sessions and refreshes certificates, so only it
    /// has to be coordinated with certificate refreshes outside of the connection.
    pub(crate) fn is_local_agent(&self) -> bool {
        match self {
            ConnectionMode::NoLocalAgent { .. } => false,
            #[cfg(feature = "local-agent")]
            ConnectionMode::LocalAgent { .. } => true,
        }
    }
}

/// A lifetime to ask the API for when requesting a client certificate.
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "local-agent")]
pub enum CertificateDuration {
    Seconds { count: u32 },
    Minutes { count: u32 },
    Hours { count: u32 },
    Days { count: u32 },
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Debug, Clone)]
#[cfg(feature = "local-agent")]
pub enum MuonEnv {
    /// Standard production environment.
    Prod,
    /// Atlas test environment.
    Atlas { scientist: Option<String> },
    /// Custom server URLs.
    CustomServers {
        servers: Vec<String>,

        // base64-encoded SHA-256 hashes of a certificate's Subject Public Key Info (SPKI).
        #[cfg_attr(feature = "uniffi", uniffi(default = None))]
        api_pins: Option<Vec<String>>, // main route
        #[cfg_attr(feature = "uniffi", uniffi(default = None))]
        ar_pins: Option<Vec<String>>, // alternative routing
    },
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(PartialEq)]
pub enum ConnectivityEvent {
    Up,
    Down,

    /// Network switch occurred (wifi -> mobile, between different wifi etc.).
    /// This informs the library that it should reset VPN sockets.
    NetworkSwitch,
}

/// Callback interface for receiving connection state changes. Avoid doing heavy work in the
/// callback to avoid blocking the connection thread.
#[cfg_attr(feature = "uniffi", uniffi::export(callback_interface))]
pub trait StateChangedCallback: Send + Sync {
    fn on_state_changed(&self, state: VpnState);
}

/// Blanket implementation to allow using closures as state change callbacks.
impl<F> StateChangedCallback for F
where
    F: Send + Sync + Fn(VpnState) + 'static
{
    fn on_state_changed(&self, state: VpnState) {
        self(state);
    }
}

/// Persistent cache. Libpvpnclient will use it to store secrets (certificates, private keys, etc.).
/// Data is sensitive and implementation should make sure it's stored securely. Note that all
/// functions in this trait will be blocking the connection thread.
#[cfg_attr(feature = "uniffi", uniffi::export(callback_interface))]
pub trait PersistentCache: Send + Sync {
    fn put(&self, key: CacheKey, bytes: Vec<u8>);
    fn get(&self, key: CacheKey) -> Option<Vec<u8>>;
    fn remove(&self, key: CacheKey);
    fn clear_all(&self);
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Debug, Hash, PartialEq, Eq)]
pub enum CacheKey {
    Certificate,
    PrivateKey,
    ApiSession,
}

/// Callback interface for receiving events. Avoid doing heavy work in the callback to avoid
/// blocking the connection thread (delegate to another thread if needed).
#[cfg_attr(feature = "uniffi", uniffi::export(callback_interface))]
pub trait EventCallback: Send + Sync {
    fn on_event(&self, event: Event);
}

/// Blanket implementation to allow using closures as event callback.
impl<F> EventCallback for F
where
    F: Send + Sync + Fn(Event) + 'static
{
    fn on_event(&self, event: Event) {
        self(event);
    }
}

/// Represents a candidate peer for connection.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Clone, Debug, PartialEq)]
pub struct PeerInfo {
    /// Unique identifier of connected peer (as defined by client). This id will be available in
    /// connection states when given peer is connecting/connected (see peer_id in [VpnState]).
    pub peer_id: String,
    pub server_ip: IpAddress,
    pub server_public_key: WgPeerPublicKey,
    pub udp_ports: Vec<u16>,
    pub tcp_ports: Vec<u16>,
    pub tls_ports: Vec<u16>,
    pub priority: i32,

    #[cfg(feature = "local-agent")]
    pub exit_label: Option<String>,

    /// Optional DNS/host name of the server.
    #[cfg(feature = "local-agent")]
    pub server_name: Option<String>,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Clone, Debug)]
pub struct PcapFileInfo {
    pub file: PcapFile,

    /// File size limit in bytes. When the limit is reached, the library will stop writing.
    pub max_bytes: Option<u64>
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Clone, Debug)]
pub enum PcapFile {
    Path { path: String, mode: FileWriteMode },
    #[cfg(feature = "unix")]
    Fd(i32),
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[derive(Clone, Debug)]
pub enum FileWriteMode {
    Append,
    Overwrite,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg(feature = "mio")]
pub enum TunStreamInfo {
    NoTun,
    TunFd(i32),
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ConfigUpdate {
    pub peers: Option<Vec<PeerInfo>>,
    #[cfg(feature = "local-agent")]
    pub settings: Option<LocalAgentSettings>,
    #[cfg(feature = "mio")]
    pub tun: Option<TunStreamInfo>,
}
impl ConfigUpdate {
    pub(crate) fn is_empty(&self) -> bool {
        if self.peers.is_some() {
            return false;
        }
        #[cfg(feature = "local-agent")]
        if self.settings.is_some() {
            return false;
        }
        #[cfg(feature = "mio")]
        if self.tun.is_some() {
            return false;
        };
        true
    }
}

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

use crate::binary_blob_file::BinaryBlobFile;
use log::info;
use protun::api::cert_refresh::{CertificateManager, CertificateRefreshConfig, RefreshPolicy};
use protun::api::coordination::{Coordination, Coordinator};
use protun::api::connection::{CacheKey, CaptivePortalCanary, Connection, ConnectionMode, IpAddress, PersistentCache};
use protun::api::events::{ErrorEvent, Event};
use protun::api::logger::{init_logger, ClientLogger, LogLevel};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::RwLock;
use std::thread;

#[cfg(target_os = "linux")]
use libc::{ioctl, open, O_NONBLOCK, O_RDWR};
#[cfg(target_os = "linux")]
use std::{ffi::c_void, io};
use protun::api::test_utils::muon_test_auth::get_session_fork_selector;
use protun::api::test_utils::test_config_parser::{parse_ini_config, ParsedConfig};

mod binary_blob_file;

/// Get the file descriptor of the TUN interface
#[cfg(target_os = "linux")]
fn get_tun_fd(name: &str) -> io::Result<i32> {
    let tun_fd = unsafe {
        open(
            b"/dev/net/tun\0".as_ptr() as *const i8,
            O_RDWR | O_NONBLOCK,
            0,
        )
    };

    if tun_fd == -1 {
        return Err(io::Error::last_os_error());
    }

    let mut ifr = [0u8; 18];
    let name_bytes = name.as_bytes();
    let copy_len = std::cmp::min(name_bytes.len(), 16);
    ifr[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
    const IFF_TUN: u16 = 0x0001;
    const IFF_NO_PI: u16 = 0x1000;
    const TUNSETIFF: u64 = 0x400454ca;
    let flags = IFF_TUN | IFF_NO_PI;
    ifr[16] = (flags & 0xff) as u8;
    ifr[17] = ((flags >> 8) & 0xff) as u8;
    let result = unsafe {
        ioctl(
            tun_fd,
            TUNSETIFF,
            ifr.as_ptr() as *const c_void,
        )
    };

    if result == -1 {
        unsafe { libc::close(tun_fd); }
        return Err(io::Error::last_os_error());
    }

    Ok(tun_fd)
}

struct NoScheduling;

impl RefreshPolicy for NoScheduling {
    fn should_schedule_refresh(&self, _: String) -> bool {
        false
    }
}

struct Logger;
impl ClientLogger for Logger {
    fn log(&self, level: LogLevel, message: String) {
        println!("[{level:?}] {message}");
    }
}

struct Cache {
    cert_stream: RwLock<BinaryBlobFile>,
    private_key_stream: RwLock<BinaryBlobFile>,
    api_session_stream: RwLock<BinaryBlobFile>,
}
impl Cache {
    pub fn new(
        cert_file_path: &str,
        private_key_file_path: &str,
        api_session_file_path: &str,
    ) -> Self {
        Self {
            cert_stream: RwLock::new(BinaryBlobFile::new(Path::new(cert_file_path))),
            private_key_stream: RwLock::new(BinaryBlobFile::new(Path::new(private_key_file_path))),
            api_session_stream: RwLock::new(BinaryBlobFile::new(Path::new(api_session_file_path))),
        }
    }

    fn get_bytes(&self, stream: &RwLock<BinaryBlobFile>) -> Option<Vec<u8>> {
        stream.write().unwrap().get().unwrap()
    }
}
impl PersistentCache for Cache {
    fn put(&self, key: CacheKey, data: Vec<u8>) {
        let _ = match key {
            CacheKey::Certificate => self.cert_stream.write().unwrap().put(&data),
            CacheKey::PrivateKey => self.private_key_stream.write().unwrap().put(&data),
            CacheKey::ApiSession => self.api_session_stream.write().unwrap().put(&data),
        };
    }

    fn get(&self, key: CacheKey) -> Option<Vec<u8>> {
        match key {
            CacheKey::Certificate => self.get_bytes(&self.cert_stream),
            CacheKey::PrivateKey => self.get_bytes(&self.private_key_stream),
            CacheKey::ApiSession => self.get_bytes(&self.api_session_stream),
        }
    }
    fn clear_all(&self) {
        self.remove(CacheKey::ApiSession);
        self.remove(CacheKey::Certificate);
        self.remove(CacheKey::PrivateKey);
    }

    fn remove(&self, key: CacheKey) {
        let _ = match key {
            CacheKey::Certificate => self.cert_stream.write().unwrap().clear(),
            CacheKey::PrivateKey => self.private_key_stream.write().unwrap().clear(),
            CacheKey::ApiSession => self.api_session_stream.write().unwrap().clear(),
        };
    }
}

/// Where the sample keeps the lock files that keep a refresh and a connection apart.
const COORDINATION_DIR: &str = "./protun_coordination";
const USER_ID: &str = "sample";

/// Fetches a certificate without connecting, as an app would after login, and stores it in the
/// cache, so that a connection started afterwards finds it. Needs `[fork]` in the config.
fn refresh_certificate(config: &ParsedConfig, fork_config: Option<&protun::api::test_utils::test_config_parser::ParsedForkConfig>, cache: Box<Cache>) {
    let ConnectionMode::LocalAgent { user_agent, app_version, muon_env, certificate_duration, .. } =
        &config.initial_connection_config.connection_mode
    else {
        println!("--refresh-cert needs a local agent configuration");
        return;
    };
    let Some(fork_config) = fork_config else {
        println!("--refresh-cert needs a [fork] section in the config");
        return;
    };
    let selector = get_session_fork_selector(
        &fork_config.app_version,
        &fork_config.username,
        &fork_config.password,
        &fork_config.child,
        fork_config.muon_env.clone(),
    );
    let manager = CertificateManager::new(
        CertificateRefreshConfig {
            user_agent: user_agent.clone(),
            app_version: app_version.clone(),
            muon_env: muon_env.clone(),
            certificate_duration: *certificate_duration,
        },
        Coordinator::file_based(COORDINATION_DIR.to_string()),
        // The sample refreshes once and schedules nothing.
        Box::new(NoScheduling),
    );
    println!("{:?}", manager.feed_selector(USER_ID.to_string(), cache, selector));
}

fn main()  {
    let args: Vec<String> = std::env::args().collect();
    let refresh_cert = args.iter().any(|arg| arg == "--refresh-cert");
    let config_path = args.iter().skip(1).find(|arg| !arg.starts_with("--")).cloned().unwrap_or("./config.ini".to_string());
    if !Path::new(&config_path).exists() {
        println!("Config file not found: {}", config_path);
        return;
    }

    init_logger(
        LogLevel::Info,
        Box::new(Logger),
    );

    let cache = Box::new(Cache::new(
        "./protun_cert",
        "./protun_privatekey",
        "./protun_muon"
    ));

    let (mut config, fork_config) = parse_ini_config(config_path).unwrap();
    if refresh_cert {
        refresh_certificate(&config, fork_config.as_ref(), cache);
        return;
    }
    config.initial_connection_config.coordination =
        Some(Coordination { coordinator: Coordinator::file_based(COORDINATION_DIR.to_string()), user_id: USER_ID.to_string() });
    // An Android phone should probably use Google's canary, but this example runs on desktops
    // where Firefox is a good default.
    config.initial_connection_config.captive_portal_canary = Some(CaptivePortalCanary::Firefox);
    let (state_channel_sender, state_channel_receiver) = std::sync::mpsc::channel();
    let (event_channel_sender, event_channel_receiver) = std::sync::mpsc::channel();

    let tun_fd = tun_fd(&config);
    let connection = Connection::unix_connect(
        config.initial_connection_config,
        tun_fd,
        Box::new(move |s| { let _ = state_channel_sender.send(s); }),
        Box::new(move |e| { let _ = event_channel_sender.send(e); }),
        None,
        cache,
    );

    thread::spawn(move || {
        eprintln!("Setting DNS server for SOCKS...");
        connection.local_service_set_out_of_tunnel_dns_server(IpAddress("8.8.8.8".parse().unwrap()), 53);

        while let Ok(event) = event_channel_receiver.recv() {
            match event {
                Event::LocalAgentError { error: ErrorEvent::ForkSelectorNeeded } => {
                    if let Some(fork_config) = &fork_config {
                        let user = fork_config.username.clone();
                        let pass = fork_config.password.clone();
                        eprintln!("using login app version {}", fork_config.app_version);
                        eprintln!("using fork child client id {}", fork_config.child);
                        let fork_selector = get_session_fork_selector(
                            &fork_config.app_version,
                            &user,
                            &pass,
                            &fork_config.child,
                            fork_config.muon_env.clone(),
                        )
                        .into();
                        connection.provide_api_fork_selector(fork_selector);
                    } else {
                        info!("Received a `Event::LocalAgentError` with `ErrorEvent::ForkSelectorNeeded` but no fork config is set!");
                    }
                }
                Event::LocalServiceAuthorizationRequested { service , peer_ip, peer_port } => {
                    eprintln!("Accepting connection from {} to {service:?}.", SocketAddr::new(peer_ip.into(), peer_port));
                    connection.local_service_decide_connection_accepted(service, peer_ip, peer_port, true);
                },
                Event::CaptivePortalDetected { captive_portal_url } => {
                    eprintln!("The connection is blocked by a captive portal at address '{captive_portal_url}'");
                }
                _ => {}
            }
        }
    });

    while let Ok(state) = state_channel_receiver.recv() {
        println!("{:?}", state);
    };
}

fn tun_fd(config: &ParsedConfig) -> Option<i32> {
    #[cfg(target_os = "linux")]
    let fd = config.tun_interface_name.clone().map(|tun_name| get_tun_fd(&tun_name).ok()).flatten();
    #[cfg(not(target_os = "linux"))]
    let fd = None;
    fd
}

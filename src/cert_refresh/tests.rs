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

use super::*;
use crate::api::connection::ConnectionMode;
use crate::api::coordination::Coordinator;
use crate::coordination::ActiveConnection;
use crate::connection::pvpn_client::PvpnClientMode;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

// nosemgrep
pub(super) const CERT: &[u8] = b"-----BEGIN CERTIFICATE-----
MIICkjCCAkSgAwIBAgIFA3JN1icwBQYDK2VwMDExLzAtBgNVBAMMJlByb3RvblZQ
TiBDbGllbnQgQ2VydGlmaWNhdGUgQXV0aG9yaXR5MB4XDTI2MDcwNjExMDEyNVoX
DTI2MDcwNzExMDEyNlowFjEUMBIGA1UEAwwLMTQ4MDI2MDU2MDcwKjAFBgMrZXAD
IQC0LSPJkEzfwGkVVscksD5YsfwJff+hUCFstuLYOQyU/qOCAZYwggGSMB0GA1Ud
DgQWBBQ5PuolkCKPNXyeQZVtapQzbxfE5zATBgwrBgEEAYO7aQEAAAAEAwIBATAc
BgwrBgEEAYO7aQEAAAIEDDAKBAh2cG4tcGFpZDATBgwrBgEEAYO7aQEAAQkEAwIB
ADATBgwrBgEEAYO7aQEAAQAEAwIBAjATBgwrBgEEAYO7aQEAAQcEAwIBATAXBgwr
BgEEAYO7aQEAAQgEBwQFZmFsc2UwEwYMKwYBBAGDu2kBAAEGBAMCAQAwEwYMKwYB
BAGDu2kBAAEDBAMCAQAwGQYMKwYBBAGDu2kBAAADBAkEB0FuZHJvaWQwEwYMKwYB
BAGDu2kBAAIABAMCAQEwDgYDVR0PAQH/BAQDAgeAMAwGA1UdEwEB/wQCMAAwEwYD
VR0lBAwwCgYIKwYBBQUHAwIwWQYDVR0jBFIwUIAUs+HMEJai+CKly9zPRAZGLOuS
zgWhNaQzMDExLzAtBgNVBAMMJlByb3RvblZQTiBDbGllbnQgQ2VydGlmaWNhdGUg
QXV0aG9yaXR5ggEBMAUGAytlcANBAMeic5dDhBt2fEZoUKiTGq3OHakj+G50rzqz
9ocn/K0BSZ9FKuPvyWk5C5J9PYInwCabBLKUE+j35yxqJdXWDQ0=
-----END CERTIFICATE-----";
// nosemgrep
const KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIEkRwjgTHTdc4IZ2Nr3wsQfVyHRx1kYGuke6kZmYPzUg
-----END PRIVATE KEY-----";
/// Credentials of an API session, as muon stores them.
const SESSION: &[u8] = br#"{"External":{"user_id":"id", "uid":"uid"}}"#;
pub(super) const REFRESH_AT: u64 = 1_783_375_285;
pub(super) const EXPIRES_AT: u64 = 1_783_422_086;

#[derive(Default)]
pub(super) struct MemoryCache(Mutex<HashMap<CacheKey, Vec<u8>>>);

impl PersistentCache for MemoryCache {
    fn put(&self, key: CacheKey, bytes: Vec<u8>) {
        self.0.lock().unwrap().insert(key, bytes);
    }
    fn get(&self, key: CacheKey) -> Option<Vec<u8>> {
        self.0.lock().unwrap().get(&key).cloned()
    }
    fn remove(&self, key: CacheKey) {
        self.0.lock().unwrap().remove(&key);
    }
    fn clear_all(&self) {
        self.0.lock().unwrap().clear();
    }
}


/// What the API does with a certificate request.
enum Fetch {
    Issue,
    KeyRejected,
    SessionRejected,
    /// Fails with an error that may pass.
    Fail,
    /// Never answers.
    Hang,
    /// Stuck in blocking work on the runtime's thread pool, like a slow DNS lookup.
    HangInBlockingWork,
}

#[derive(Default)]
struct Log {
    /// The fork selector of each attempt to open a session.
    opened_with: Vec<Option<String>>,
    /// The key of each request.
    keys: Vec<Ed25519PublicKey>,
}

/// A fake Proton API: opens a session by storing credentials, and answers requests as scripted.
struct FakeApi {
    cache: Arc<MemoryCache>,
    session_available: bool,
    fetches: VecDeque<Fetch>,
    log: Arc<Mutex<Log>>,
    /// Told when a request is about to hang.
    hanging: Option<mpsc::Sender<()>>,
    /// Opening the session fails with an error that may pass.
    session_fails: bool,
}

impl FakeApi {
    fn new(cache: &Arc<MemoryCache>, fetches: impl IntoIterator<Item = Fetch>) -> (Self, Arc<Mutex<Log>>) {
        let log = Arc::new(Mutex::new(Log::default()));
        let api = Self {
            cache: cache.clone(),
            session_available: true,
            fetches: fetches.into_iter().collect(),
            log: log.clone(),
            hanging: None,
            session_fails: false,
        };
        (api, log)
    }
}

fn issued() -> Certificate {
    let mut certificate = Certificate::new(String::from_utf8(CERT.to_vec()).unwrap(), EXPIRES_AT);
    certificate.refresh_time = Some(REFRESH_AT);
    certificate
}

impl CertificateApi for FakeApi {
    async fn open_session(&mut self, fork_selector: Option<ForkSelectorInfo>) -> Result<(), SessionFailure> {
        // nosemgrep: panic-in-function-returning-result
        self.log.lock().unwrap().opened_with.push(fork_selector.map(|f| f.selector));
        if !self.session_available {
            return Err(SessionFailure::Needed);
        }
        if self.session_fails {
            return Err(SessionFailure::failed("no network".into(), true));
        }
        self.cache.put(CacheKey::ApiSession, SESSION.to_vec());
        Ok(())
    }

    async fn fetch(&mut self, key: &Ed25519PublicKey) -> Result<Certificate, FetchFailure> {
        // nosemgrep: panic-in-function-returning-result
        self.log.lock().unwrap().keys.push(key.clone());
        // nosemgrep: panic-in-function-returning-result
        match self.fetches.pop_front().expect("the test scripted too few requests") {
            Fetch::Issue => Ok(issued()),
            Fetch::KeyRejected => Err(FetchFailure::KeyRejected),
            Fetch::SessionRejected => Err(FetchFailure::SessionRejected),
            Fetch::Fail => Err(FetchFailure::Failed { error: internal_error("busy".into()), retryable: true }),
            Fetch::Hang => {
                if let Some(hanging) = &self.hanging {
                    // nosemgrep: panic-in-function-returning-result
                    hanging.send(()).unwrap();
                }
                std::future::pending().await
            }
            Fetch::HangInBlockingWork => {
                let blocking = tokio::task::spawn_blocking(|| thread::sleep(Duration::from_secs(30)));
                if let Some(hanging) = &self.hanging {
                    // nosemgrep: panic-in-function-returning-result
                    hanging.send(()).unwrap();
                }
                let _ = blocking.await;
                unreachable!("the test cancels the refresh before the blocking work ends")
            }
        }
    }
}

fn selector(selector: &str) -> ForkSelectorInfo {
    ForkSelectorInfo {
        selector: selector.to_string(),
        cookies: crate::api::connection::Cookies { items: vec![] },
    }
}

/// A coordination with a directory of its own, removed when dropped.
struct TestCoordination(Coordination, PathBuf);

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

impl TestCoordination {
    fn new() -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("protun-cert-refresh-{}-{n}", std::process::id()));
        let coordinator = Coordinator::file_based(dir.to_string_lossy().into_owned());
        Self(Coordination { coordinator, user_id: "user".to_owned() }, dir)
    }

    /// A connection of the user, as another process would start it.
    fn connect(&self) -> ActiveConnection {
        let coordination = Coordination {
            coordinator: Coordinator::file_based(self.1.to_string_lossy().into_owned()),
            user_id: self.0.user_id.clone(),
        };
        crate::coordination::connection_starting(&coordination).unwrap()
    }
}

impl Drop for TestCoordination {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn run(api: FakeApi, cache: &Arc<MemoryCache>) -> CertificateRefreshResult {
    refresh_with(&TestCoordination::new().0, api, cache.as_ref(), Trigger::Selector(selector("fork")))
}

fn force(api: FakeApi, cache: &Arc<MemoryCache>, invalidate: bool) -> CertificateRefreshResult {
    refresh_with(&TestCoordination::new().0, api, cache.as_ref(), Trigger::Forced { invalidate })
}

fn with_certificate(cache: &MemoryCache) {
    cache.put(CacheKey::PrivateKey, KEY.to_vec());
    cache.put(CacheKey::Certificate, LocalAgentCertificate::issued(&issued()).unwrap().to_pem());
}

fn stored_key(cache: &MemoryCache) -> Ed25519PrivateKey {
    Ed25519PrivateKey::from_pem(&cache.get(CacheKey::PrivateKey).expect("a key is stored")).unwrap()
}

#[test]
fn a_missing_key_is_created_and_stored_in_the_format_the_connection_reads() {
    let cache = Arc::new(MemoryCache::default());
    let (api, log) = FakeApi::new(&cache, [Fetch::Issue]);

    run(api, &cache);

    let key = stored_key(&cache);
    assert_eq!(log.lock().unwrap().keys, [public_key(&key)]);
}

#[test]
fn a_stored_key_is_reused() {
    let cache = Arc::new(MemoryCache::default());
    cache.put(CacheKey::PrivateKey, KEY.to_vec());
    let (api, log) = FakeApi::new(&cache, [Fetch::Issue]);

    run(api, &cache);

    assert_eq!(cache.get(CacheKey::PrivateKey).unwrap(), KEY);
    let expected = public_key(&Ed25519PrivateKey::from_pem(KEY).unwrap());
    assert_eq!(log.lock().unwrap().keys, [expected]);
}

#[test]
fn an_unreadable_key_is_replaced() {
    let cache = Arc::new(MemoryCache::default());
    cache.put(CacheKey::PrivateKey, b"garbage".to_vec());
    let (api, _) = FakeApi::new(&cache, [Fetch::Issue]);

    run(api, &cache);

    stored_key(&cache);
}

#[test]
fn a_certificate_is_stored_and_the_times_of_the_api_are_returned() {
    let cache = Arc::new(MemoryCache::default());
    let (api, log) = FakeApi::new(&cache, [Fetch::Issue]);

    let result = run(api, &cache);

    assert!(matches!(
        result,
        CertificateRefreshResult::Success { refresh_at: REFRESH_AT, expires_at: EXPIRES_AT }
    ), "{result:?}");
    assert_eq!(log.lock().unwrap().opened_with, [Some("fork".to_string())]);
    let stored = cache.get(CacheKey::Certificate).unwrap();
    LocalAgentCertificate::from_pem(&stored).expect("the connection reads it back");
    assert!(String::from_utf8(stored).unwrap().contains("Refresh-Date"), "the API's refresh time is kept");
}

#[test]
fn a_rejected_key_is_replaced_and_the_request_is_repeated_once() {
    let cache = Arc::new(MemoryCache::default());
    cache.put(CacheKey::PrivateKey, KEY.to_vec());
    cache.put(CacheKey::Certificate, CERT.to_vec());
    let (api, log) = FakeApi::new(&cache, [Fetch::KeyRejected, Fetch::Issue]);

    let result = run(api, &cache);

    assert!(matches!(result, CertificateRefreshResult::Success { .. }), "{result:?}");
    let log = log.lock().unwrap();
    assert_eq!(log.keys.len(), 2);
    assert_ne!(log.keys[0], log.keys[1]);
    assert_eq!(log.opened_with.len(), 1, "the session is not opened again");
    assert_eq!(public_key(&stored_key(&cache)), log.keys[1]);
    assert_ne!(cache.get(CacheKey::PrivateKey).unwrap(), KEY);
}

#[test]
fn a_second_rejected_key_fails_the_refresh() {
    let cache = Arc::new(MemoryCache::default());
    let (api, log) = FakeApi::new(&cache, [Fetch::KeyRejected, Fetch::KeyRejected]);

    let result = run(api, &cache);

    assert!(matches!(result, CertificateRefreshResult::Failed { .. }), "{result:?}");
    assert_eq!(log.lock().unwrap().keys.len(), 2);
    assert!(cache.get(CacheKey::Certificate).is_none());
}

#[test]
fn a_fork_selector_the_api_does_not_accept_needs_a_new_one() {
    let cache = Arc::new(MemoryCache::default());
    let (mut api, log) = FakeApi::new(&cache, []);
    api.session_available = false;

    let result = run(api, &cache);

    assert!(matches!(result, CertificateRefreshResult::SessionNeeded), "{result:?}");
    assert!(log.lock().unwrap().keys.is_empty());
}

#[test]
fn a_session_rejected_while_fetching_is_removed() {
    let cache = Arc::new(MemoryCache::default());
    let (api, _) = FakeApi::new(&cache, [Fetch::SessionRejected]);

    let result = run(api, &cache);

    assert!(matches!(result, CertificateRefreshResult::SessionNeeded), "{result:?}");
    assert!(cache.get(CacheKey::ApiSession).is_none());
    assert!(cache.get(CacheKey::Certificate).is_none());
}

#[test]
fn a_failure_to_open_the_session_is_reported_as_retryable() {
    let cache = Arc::new(MemoryCache::default());
    let (mut api, _) = FakeApi::new(&cache, []);
    api.session_fails = true;

    let result = run(api, &cache);

    assert!(matches!(result, CertificateRefreshResult::Failed { retryable: true, .. }), "{result:?}");
}

#[test]
fn a_failed_request_is_reported_as_retryable_and_stores_no_certificate() {
    let cache = Arc::new(MemoryCache::default());
    let (api, _) = FakeApi::new(&cache, [Fetch::Fail]);

    let result = run(api, &cache);

    assert!(matches!(result, CertificateRefreshResult::Failed { retryable: true, .. }), "{result:?}");
    assert!(cache.get(CacheKey::Certificate).is_none());
}

#[test]
fn a_refresh_does_nothing_while_a_connection_is_active() {
    let cache = Arc::new(MemoryCache::default());
    let (api, log) = FakeApi::new(&cache, []);
    let coordination = TestCoordination::new();
    let _connection = coordination.connect();

    let result = refresh_with(&coordination.0, api, cache.as_ref(), Trigger::Selector(selector("fork")));

    assert!(matches!(result, CertificateRefreshResult::SkippedConnectionActive), "{result:?}");
    assert!(log.lock().unwrap().opened_with.is_empty());
    assert!(cache.get(CacheKey::PrivateKey).is_none());
}

#[test]
fn a_connection_starting_cancels_the_refresh_and_what_was_stored_stays() {
    let cache = Arc::new(MemoryCache::default());
    let (mut api, _) = FakeApi::new(&cache, [Fetch::Hang]);
    let (hanging, request_sent) = mpsc::channel();
    api.hanging = Some(hanging);
    let coordination = Arc::new(TestCoordination::new());

    let refresh = {
        let (coordination, cache) = (coordination.clone(), cache.clone());
        thread::spawn(move || {
            refresh_with(&coordination.0, api, cache.as_ref(), Trigger::Selector(selector("fork")))
        })
    };
    request_sent.recv().expect("the session was opened and the request sent");
    let connection = coordination.connect();
    assert!(connection.wait_until_idle(|| false));

    assert!(matches!(refresh.join().unwrap(), CertificateRefreshResult::Cancelled));
    assert_eq!(cache.get(CacheKey::ApiSession).unwrap(), SESSION, "the forked session stays");
    stored_key(&cache);
    assert!(cache.get(CacheKey::Certificate).is_none());
}

/// Blocking work in flight (a DNS lookup) does not hold up the connection waiting for the refresh.
#[test]
fn a_cancelled_refresh_stops_without_waiting_for_blocking_work() {
    let cache = Arc::new(MemoryCache::default());
    let (mut api, _) = FakeApi::new(&cache, [Fetch::HangInBlockingWork]);
    let (hanging, request_sent) = mpsc::channel();
    api.hanging = Some(hanging);
    let coordination = Arc::new(TestCoordination::new());

    let refresh = {
        let (coordination, cache) = (coordination.clone(), cache.clone());
        thread::spawn(move || {
            refresh_with(&coordination.0, api, cache.as_ref(), Trigger::Selector(selector("fork")))
        })
    };
    request_sent.recv().expect("the blocking work started");
    let (idle, stopped) = mpsc::channel();
    let connection = coordination.connect();
    thread::spawn(move || {
        assert!(connection.wait_until_idle(|| false));
        idle.send(()).unwrap();
    });

    stopped.recv_timeout(Duration::from_secs(5)).expect("the refresh stopped promptly");
    assert!(matches!(refresh.join().unwrap(), CertificateRefreshResult::Cancelled));
}

/// What the refresh stores is what a connection started afterwards reads.
#[test]
fn the_connection_accepts_what_the_refresh_stored() {
    let cache = Arc::new(MemoryCache::default());
    let (api, _) = FakeApi::new(&cache, [Fetch::Issue]);
    run(api, &cache);

    let mode = ConnectionMode::LocalAgent {
        user_agent: "agent".into(),
        app_version: "android-vpn@1.0.0".into(),
        settings: Default::default(),
        muon_env: crate::api::connection::MuonEnv::Prod,
        certificate_duration: None,
    };
    let copy = MemoryCache::default();
    // CacheKey is not Clone
    let keys: [fn() -> CacheKey; 3] = [|| CacheKey::PrivateKey, || CacheKey::Certificate, || CacheKey::ApiSession];
    for key in keys {
        copy.put(key(), cache.get(key()).expect("stored"));
    }
    let boxed: Box<dyn PersistentCache> = Box::new(copy);
    match mode.to_pvpn_client_mode(&boxed).expect("the stored data converts") {
        PvpnClientMode::LocalAgent { private_key, certificate, muon_auth, .. } => {
            assert!(private_key.is_some());
            assert!(certificate.is_some());
            assert!(muon_auth.is_some());
        }
        PvpnClientMode::NoLocalAgent { .. } => panic!("expected the local agent mode"),
    }
}

fn manager(app_version: &str, dir: &TestCoordination) -> Arc<crate::api::cert_refresh::CertificateManager> {
    crate::api::cert_refresh::CertificateManager::new(
        crate::api::cert_refresh::CertificateRefreshConfig {
            user_agent: "agent".into(),
            app_version: app_version.into(),
            muon_env: crate::api::connection::MuonEnv::Prod,
            certificate_duration: None,
        },
        dir.0.coordinator.clone(),
    )
}

#[test]
fn the_manager_reports_a_config_the_api_can_not_be_reached_with() {
    let dir = TestCoordination::new();
    let boxed: Box<dyn PersistentCache> = Box::new(MemoryCache::default());

    let result = manager("not an app version", &dir).feed_selector("user".into(), boxed, selector("fork"));

    assert!(matches!(result, CertificateRefreshResult::Failed { retryable: false, .. }), "{result:?}");
}

#[test]
fn the_manager_skips_the_refresh_while_a_connection_of_the_user_is_active() {
    let dir = TestCoordination::new();
    let _connection = dir.connect();
    let boxed: Box<dyn PersistentCache> = Box::new(MemoryCache::default());

    let result = manager("android-vpn@1.0.0", &dir).feed_selector("user".into(), boxed, selector("fork"));

    assert!(matches!(result, CertificateRefreshResult::SkippedConnectionActive), "{result:?}");
}

#[test]
fn a_forced_refresh_opens_the_session_from_what_is_stored() {
    let cache = Arc::new(MemoryCache::default());
    with_certificate(&cache);
    let (api, log) = FakeApi::new(&cache, [Fetch::Issue]);

    let result = force(api, &cache, false);

    assert!(matches!(result, CertificateRefreshResult::Success { .. }), "{result:?}");
    assert_eq!(log.lock().unwrap().opened_with, [None]);
}

#[test]
fn a_forced_refresh_without_a_usable_session_removes_it_and_needs_a_new_one() {
    let cache = Arc::new(MemoryCache::default());
    cache.put(CacheKey::ApiSession, SESSION.to_vec());
    let (mut api, _) = FakeApi::new(&cache, []);
    api.session_available = false;

    let result = force(api, &cache, false);

    assert!(matches!(result, CertificateRefreshResult::SessionNeeded), "{result:?}");
    assert!(cache.get(CacheKey::ApiSession).is_none());
}

#[test]
fn a_forced_refresh_that_invalidates_removes_the_certificate_first() {
    let cache = Arc::new(MemoryCache::default());
    with_certificate(&cache);
    let (api, _) = FakeApi::new(&cache, [Fetch::Fail]);

    let result = force(api, &cache, true);

    assert!(matches!(result, CertificateRefreshResult::Failed { .. }), "{result:?}");
    assert!(cache.get(CacheKey::Certificate).is_none());
}

#[test]
fn a_forced_refresh_keeps_the_certificate_until_a_new_one_is_stored() {
    let cache = Arc::new(MemoryCache::default());
    with_certificate(&cache);
    let stored = cache.get(CacheKey::Certificate).unwrap();
    let (api, _) = FakeApi::new(&cache, [Fetch::Fail]);

    let result = force(api, &cache, false);

    assert!(matches!(result, CertificateRefreshResult::Failed { .. }), "{result:?}");
    assert_eq!(cache.get(CacheKey::Certificate).unwrap(), stored);
}

#[test]
fn a_selector_does_not_remove_a_stored_session_that_is_not_the_one_in_use() {
    // A fork that is refused leaves the stored session alone: only the stored one is removed
    // when it is the one that was rejected.
    let cache = Arc::new(MemoryCache::default());
    cache.put(CacheKey::ApiSession, SESSION.to_vec());
    let (mut api, _) = FakeApi::new(&cache, []);
    api.session_available = false;

    let result = run(api, &cache);

    assert!(matches!(result, CertificateRefreshResult::SessionNeeded), "{result:?}");
    assert_eq!(cache.get(CacheKey::ApiSession).unwrap(), SESSION);
}

/// Takes the refresh lock, but fails to look for a connection once `checks_ok` checks have passed.
struct ConnectionCheckFails {
    checks_ok: AtomicUsize,
}

struct NoLock;

impl crate::api::coordination::LockGuard for NoLock {}

impl crate::api::coordination::CoordinationBackend for ConnectionCheckFails {
    fn try_lock(&self, name: &str) -> std::io::Result<Option<Box<dyn crate::api::coordination::LockGuard>>> {
        if name.ends_with(".run") || self.checks_ok.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_ok() {
            Ok(Some(Box::new(NoLock)))
        } else {
            Err(std::io::Error::other("broken"))
        }
    }
}

fn coordination_failing_after(checks_ok: usize) -> Coordination {
    Coordination {
        coordinator: Coordinator::with_backend(Arc::new(ConnectionCheckFails { checks_ok: AtomicUsize::new(checks_ok) })),
        user_id: "user".to_owned(),
    }
}

/// Not reported as skipped for a connection that may not exist: nothing would reschedule it.
#[test]
fn a_refresh_that_can_not_look_for_connections_fails_to_be_retried() {
    let cache = Arc::new(MemoryCache::default());
    let (api, _) = FakeApi::new(&cache, [Fetch::Issue]);

    let result = refresh_with(&coordination_failing_after(0), api, cache.as_ref(), Trigger::Selector(selector("fork")));

    assert!(matches!(result, CertificateRefreshResult::Failed { retryable: true, .. }), "{result:?}");
}

/// Not reported as cancelled by a connection that may not exist: nothing would reschedule it.
#[test]
fn a_running_refresh_that_can_no_longer_look_for_connections_stops_and_fails_to_be_retried() {
    let cache = Arc::new(MemoryCache::default());
    let (api, _) = FakeApi::new(&cache, [Fetch::Hang]);

    let result = refresh_with(&coordination_failing_after(1), api, cache.as_ref(), Trigger::Selector(selector("fork")));

    assert!(matches!(result, CertificateRefreshResult::Failed { retryable: true, .. }), "{result:?}");
}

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

//! The refresh flow: key, session and certificate, each stored as soon as it is done, run as the
//! coordination with connections allows.

use futures::future::{select, Either};
use futures::FutureExt as _;
use proton_vpn_rcrl::types::Ed25519PublicKey;
use proton_vpn_rcrl::Certificate;
use pvpnclient::util::{derive_keys_from_ed25519_private_key, generate_ed25519_private_key};
use pvpnclient::{Ed25519PrivateKey, LocalAgentCertificate};
use std::time::Duration;

use crate::api::cert_refresh::CertificateRefreshResult;
use crate::api::connection::{CacheKey, ForkSelectorInfo, PersistentCache};
use crate::api::coordination::Coordination;
use crate::api::events::{ApiEndpoint, ErrorEvent};
use crate::coordination::{begin_refresh, Begin, LONGEST_REFRESH, POLL_INTERVAL};
use super::schedule;

/// Cert refresh trigger
pub(crate) enum Trigger {
    /// The app fed a selector: a new session is always forked from it, replacing the stored one.
    Selector(ForkSelectorInfo),
    /// Forced refresh with the stored session. The certificate is removed first if
    /// `invalidate`, otherwise it stays until a new one is stored.
    ForceRefresh { invalidate: bool },
    /// Scheduled refresh with the stored session.
    Scheduled,
}

/// The Proton API part of a refresh, replaced by a fake in tests.
#[allow(async_fn_in_trait)]
pub(crate) trait CertificateApi {
    /// Opens the session to fetch with, from `fork_selector` or from what is stored. It stores new
    /// credentials as it gets them.
    async fn open_session(&mut self, fork_selector: Option<ForkSelectorInfo>) -> Result<(), SessionFailure>;

    /// Fetches a certificate for `key` with the session that was opened.
    async fn fetch(&mut self, key: &Ed25519PublicKey) -> Result<Certificate, FetchFailure>;
}

pub(crate) enum SessionFailure {
    /// There is no session and the API accepts none, a new fork selector is needed.
    Needed,
    Failed { error: ErrorEvent, retryable: bool },
}

impl SessionFailure {
    pub(super) fn failed(message: String, retryable: bool) -> Self {
        Self::Failed { error: internal_error(message), retryable }
    }
}

pub(crate) enum FetchFailure {
    /// The API refuses the key, another certificate already uses it.
    KeyRejected,
    /// The API no longer accepts the session.
    SessionRejected,
    /// `http_retry_after` is how long the API asked to wait before trying again, if it did.
    Failed { error: ErrorEvent, retryable: bool, http_retry_after: Option<Duration> },
}

pub(super) fn internal_error(message: String) -> ErrorEvent {
    ErrorEvent::ApiError {
        endpoint: ApiEndpoint::CertificateRefresh,
        http_code: None,
        proton_code: None,
        message: Some(message),
        refresh_token_invalid: false,
    }
}

fn failed(message: String, retryable: bool) -> CertificateRefreshResult {
    CertificateRefreshResult::Failed { error: internal_error(message), retryable, next_attempt_at: None }
}

/// A failure at `now`, with the time to try again if `retryable`. `stored` are the times of the
/// certificate that was stored before the refresh, [None] if there was none or the refresh removed it
/// (then the certificate can't be kept alive, and the retry is just after the refresh gap).
fn failure(
    error: ErrorEvent,
    retryable: bool,
    retry_after: Option<Duration>,
    now: u64,
    stored: Option<schedule::CertificateTimes>,
) -> CertificateRefreshResult {
    let next_attempt_at = match (retryable, stored) {
        (false, _) => None,
        (true, Some(times)) => times.next_refresh_after_failure(now, retry_after),
        (true, None) => Some(schedule::next_refresh_without_certificate_after_failure(now, retry_after)),
    };
    CertificateRefreshResult::Failed { error, retryable, next_attempt_at }
}

/// An internal failure at `now` that is worth retrying, see [failure].
fn internal_failure(message: String, now: u64, stored: Option<schedule::CertificateTimes>) -> CertificateRefreshResult {
    failure(internal_error(message), true, None, now, stored)
}

/// Runs the refresh of the user in `coordination` as the coordination allows: not at all while a
/// `LocalAgent` connection of the user is active, and until one starts, which cancels it. A
/// coordination that can't be used fails the refresh, since it may not run safely then, and so does
/// another refresh of the user that doesn't end in time.
///
/// Waits for a refresh of the same user that is running to end first. The slot is released only
/// after the runtime and every task muon spawned on it are gone.
///
/// Blocking work still running on the runtime's thread pool, such as a DNS lookup
/// (`getaddrinfo` can block for many seconds on a bad network), is left to finish in the
/// background rather than waited for, so that a connection waiting for the refresh to stop is not
/// held up by it. Such work cannot touch the cache: its result was going to a task that is gone.
///
/// `now` gives the time (seconds since the Unix epoch), read once no other refresh of the user
/// runs: waiting for one can take a while.
pub(crate) fn refresh_with(
    coordination: &Coordination,
    api: impl CertificateApi,
    cache: &dyn PersistentCache,
    trigger: Trigger,
    now: impl Fn() -> u64,
) -> CertificateRefreshResult {
    let slot = match begin_refresh(coordination) {
        Ok(Begin::Started(slot)) => slot,
        Ok(Begin::ConnectionActive) => return CertificateRefreshResult::SkippedConnectionActive,
        Err(e) => {
            return internal_failure(format!("failed to coordinate with connections: {e}"), now(), schedule::CertificateTimes::from_cache(cache));
        }
    };
    let now = now();
    if matches!(trigger, Trigger::Scheduled) {
        if let Some(next_attempt_at) = schedule::not_due(cache, now) {
            return CertificateRefreshResult::NotDue { next_attempt_at };
        }
    }

    // For the retry after a timeout: the certificate there is before the refresh, unless the refresh
    // removes it (`invalidate`).
    let stored = stored_certificate_times_if_kept(&trigger, cache);
    let result = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => {
            let result = runtime.block_on(async {
                // A bounded refresh, so that one waiting behind it doesn't give up while it still runs.
                let work = async {
                    tokio::time::timeout(LONGEST_REFRESH, refresh(api, cache, trigger, now))
                        .await
                        .unwrap_or_else(|_| {
                            internal_failure("the certificate refresh took too long".to_string(), now, stored)
                        })
                }
                .boxed_local();
                // Ends with the error if the backend can't tell whether a connection started.
                let connection_started = async {
                    loop {
                        tokio::time::sleep(POLL_INTERVAL).await;
                        match slot.connection_started() {
                            Ok(false) => {}
                            Ok(true) => break None,
                            Err(error) => break Some(error),
                        }
                    }
                };
                match select(work, Box::pin(connection_started)).await {
                    Either::Left((result, _)) => result,
                    Either::Right((None, _)) => {
                        log::info!("certificate refresh cancelled by a starting connection");
                        CertificateRefreshResult::Cancelled
                    }
                    // When there was a failure querying for connection, stop refresh to avoid
                    // interference with (potential) ongoing connection.
                    Either::Right((Some(error), _)) => {
                        log::warn!("failed to look for a connection, stopping the certificate refresh: {error}");
                        internal_failure(format!("failed to look for a connection: {error}"), now, stored)
                    }
                }
            });
            // Drops the tasks still on the runtime, without waiting for blocking work.
            runtime.shutdown_background();
            result
        }
        Err(e) => failed(format!("failed to start the runtime: {e}"), false),
    };
    drop(slot);
    result
}

/// The times of the certificate stored before the refresh, unless the refresh removes it.
fn stored_certificate_times_if_kept(trigger: &Trigger, cache: &dyn PersistentCache) -> Option<schedule::CertificateTimes> {
    match trigger {
        Trigger::ForceRefresh { invalidate: true } => None,
        _ => schedule::CertificateTimes::from_cache(cache),
    }
}

async fn refresh(
    mut api: impl CertificateApi,
    cache: &dyn PersistentCache,
    trigger: Trigger,
    now: u64,
) -> CertificateRefreshResult {
    // Retries are scheduled against the certificate there was before, unless this refresh removes it.
    let stored = stored_certificate_times_if_kept(&trigger, cache);
    // 1. The key: the stored one, or a new one, stored at once.
    let mut key = load_or_create_key(cache);

    // 2. The API session: forked from the selector, or the stored one.
    let fork_selector = match trigger {
        Trigger::Selector(selector) => Some(selector),
        Trigger::Scheduled => None,
        Trigger::ForceRefresh { invalidate } => {
            if invalidate {
                cache.remove(CacheKey::Certificate);
            }
            None
        }
    };
    let forked = fork_selector.is_some();
    match api.open_session(fork_selector).await {
        Ok(()) => {}
        Err(SessionFailure::Needed) => {
            // Stored session was rejected. Remove it from cache.
            if !forked {
                cache.remove(CacheKey::ApiSession);
            }
            return CertificateRefreshResult::SessionNeeded;
        }
        Err(SessionFailure::Failed { error, retryable }) => {
            return failure(error, retryable, None, now, stored);
        }
    }

    // 3. The certificate, stored once fetched.
    let mut rekeyed = false;
    let certificate = loop {
        match api.fetch(&public_key(&key)).await {
            Ok(certificate) => break certificate,
            Err(FetchFailure::KeyRejected) if !rekeyed => {
                log::info!("the API refused the key, generating a new one");
                rekeyed = true;
                key = new_key(cache);
            }
            Err(FetchFailure::KeyRejected) => {
                return internal_failure("the API refused a newly generated key".to_string(), now, stored);
            }
            Err(FetchFailure::SessionRejected) => {
                cache.remove(CacheKey::ApiSession);
                return CertificateRefreshResult::SessionNeeded;
            }
            Err(FetchFailure::Failed { error, retryable, http_retry_after: retry_after }) => {
                return failure(error, retryable, retry_after, now, stored);
            }
        }
    };

    match LocalAgentCertificate::issued(&certificate) {
        Ok(stored) => cache.put(CacheKey::Certificate, stored.to_pem()),
        Err(e) => {
            return failed(format!("the API sent an unreadable certificate: {e:?}"), false);
        }
    }

    let times = schedule::CertificateTimes::from_certificate(&certificate);
    CertificateRefreshResult::Success {
        refresh_at: times.refresh_at,
        expires_at: times.expires_at,
        next_attempt_at: Some(times.next_refresh_after_success(now)),
    }
}

fn public_key(key: &Ed25519PrivateKey) -> Ed25519PublicKey {
    derive_keys_from_ed25519_private_key(key).0
}

/// The key a connection would use: the stored one, or a new one that is stored right away.
fn load_or_create_key(cache: &dyn PersistentCache) -> Ed25519PrivateKey {
    let stored = cache.get(CacheKey::PrivateKey);
    match stored.as_deref().map(Ed25519PrivateKey::from_pem) {
        Some(Ok(key)) => key,
        Some(Err(e)) => {
            log::warn!("stored private key is unreadable, generating a new one: {e:?}");
            new_key(cache)
        }
        None => new_key(cache),
    }
}

/// Generates a key and stores it, in the format pvpnclient does. A certificate that was stored for
/// an earlier key is of no use with the new one, so it goes.
fn new_key(cache: &dyn PersistentCache) -> Ed25519PrivateKey {
    let key = generate_ed25519_private_key(rand::rng());
    cache.put(CacheKey::PrivateKey, key.as_pem().to_vec());
    cache.remove(CacheKey::Certificate);
    key
}

/// How long a request may take at most. See [Urgency::capped](proton_vpn_rcrl::Urgency::capped).
pub(super) const REQUEST_BUDGET: Duration = Duration::from_secs(60);

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

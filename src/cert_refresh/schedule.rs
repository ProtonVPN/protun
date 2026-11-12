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

//! When to refresh outside of the connection. Simple and opportunistic, unlike the refresher of a
//! connection: refreshing outside of it only makes connecting faster and more reliable. Nothing is
//! stored for it, everything follows from the stored certificate.
//!
//! - Refresh at the certificate's refresh time (and at app start, if that has passed). After a
//!   successful refresh, wait at least the *refresh gap*.
//! - After a failure, try again half way to the expiry, but not before `Retry-After`. Give up when
//!   that try would be closer to the expiry than the refresh gap; the next app start or connection
//!   tries again.
//!
//! The refresh gap is 30 minutes, or a fifth of the certificate's lifetime (issue to expiry, both on
//! the API's clock) if that is shorter, so that short-lived certificates (e.g. the 10 minutes used
//! for testing) work too. Without a known issue time, it's 30 minutes.
//!
//! Times are seconds since the Unix epoch. The certificate's are on the API's clock and compared
//! with the device's as they are: a skewed device clock only shifts when refreshes happen.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proton_vpn_rcrl::Certificate;
use pvpnclient::LocalAgentCertificate;

use crate::api::connection::{CacheKey, PersistentCache};

/// Values used to control refresh frequency:
/// - what should be the delay until next refresh after successful one (avoid looping e.g. on
///   skewed clock)
/// - how close to expiry we should we give up retrying after failure
///
/// [REFRESH_GAP] is the minumum gap tuned for regular certificates (24h lifetime)
/// [REFRESH_GAP_LIFETIME_DIVISOR] allows tuning it for short lived certificates (like 10min one,
/// used for testing). Calculated gap is min(REFRESH_GAP, lifetime / REFRESH_GAP_LIFETIME_DIVISOR).
pub(crate) const REFRESH_GAP: Duration = Duration::from_mins(30);
const REFRESH_GAP_LIFETIME_DIVISOR: u64 = 5;

/// The times of a certificate, from which everything about scheduling follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CertificateTimes {
    pub(crate) refresh_at: u64,
    pub(crate) expires_at: u64,
    /// From issue to expiry, both on the API's clock, if the issue time is known (certificates stored
    /// by older versions lack it).
    pub(crate) lifetime: Option<u64>,
}

impl CertificateTimes {
    pub(crate) fn from_certificate(certificate: &Certificate) -> Self {
        let expires_at = certificate.valid_until;
        Self {
            refresh_at: certificate.refresh_time.unwrap_or(expires_at),
            expires_at,
            lifetime: certificate
                .issue_time
                .map(|issued_at| expires_at.saturating_sub(issued_at))
                .filter(|lifetime| *lifetime > 0),
        }
    }

    /// The times of the certificate in `cache`, [None] if there is none (or it can't be read).
    pub(crate) fn from_cache(cache: &dyn PersistentCache) -> Option<Self> {
        let stored = cache.get(CacheKey::Certificate)?;
        let certificate = LocalAgentCertificate::from_pem(&stored)
            .map_err(|e| log::warn!("ignoring an unreadable stored certificate: {e:?}"))
            .ok()?
            .for_refresher();
        Some(Self::from_certificate(&certificate))
    }

    /// The refresh gap for this certificate, in seconds (see [REFRESH_GAP]). At least a second, so
    /// that even an absurdly short lifetime can't make it 0.
    fn refresh_gap(&self) -> u64 {
        let gap = REFRESH_GAP.as_secs();
        self.lifetime.map_or(gap, |lifetime| (lifetime / REFRESH_GAP_LIFETIME_DIVISOR).clamp(1, gap))
    }

    /// When to refresh next after a certificate was succesfully fetched at `now`
    pub(crate) fn next_refresh_after_success(&self, now: u64) -> u64 {
        self.refresh_at.max(now + self.refresh_gap())
    }

    /// When to try again after a refresh failed at `now`, this being the certificate stored before:
    /// half way to its expiry, but not before `retry_after`. [None] when that would be closer to the
    /// expiry than the refresh gap.
    pub(crate) fn next_refresh_after_failure(&self, now: u64, retry_after: Option<Duration>) -> Option<u64> {
        let margin = self.refresh_gap();
        let left = self.expires_at.saturating_sub(now);
        // Saturating: `Retry-After` comes from the server.
        let next = (now + left / 2).max(now.saturating_add(retry_after.map_or(0, |d| d.as_secs())));
        (next.saturating_add(margin) <= self.expires_at).then_some(next)
    }
}

/// When to try again after a refresh failed at `now` without a certificate (none was stored, or
/// the refresh removed it): after the refresh gap, not before `retry_after`. Not at once, which would
/// loop on a failure that persists (e.g. a server error).
pub(crate) fn next_refresh_without_certificate_after_failure(now: u64, retry_after: Option<Duration>) -> u64 {
    (now + REFRESH_GAP.as_secs()).max(now.saturating_add(retry_after.map_or(0, |d| d.as_secs())))
}

pub(crate) fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Some(refresh_at) when certificate in [cache] is not due yet, otherwise [None].
pub(crate) fn not_due(cache: &dyn PersistentCache, now: u64) -> Option<u64> {
    CertificateTimes::from_cache(cache).map(|times| times.refresh_at).filter(|refresh_at| now < *refresh_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;
    const MINUTE: u64 = 60;
    const HOUR: u64 = 3600;
    const DAY: u64 = 24 * HOUR;

    /// A certificate expiring at `expires_at`, with the given lifetime.
    fn stored(expires_at: u64, lifetime: Option<u64>) -> CertificateTimes {
        CertificateTimes { refresh_at: expires_at, expires_at, lifetime }
    }

    fn after_failure(now: u64, stored: CertificateTimes, retry_after: Option<Duration>) -> Option<u64> {
        stored.next_refresh_after_failure(now, retry_after)
    }

    /// After a success at `now`, with a certificate due at `refresh_at`.
    fn after_success(now: u64, refresh_at: u64, lifetime: Option<u64>) -> u64 {
        CertificateTimes { refresh_at, expires_at: refresh_at + DAY, lifetime }.next_refresh_after_success(now)
    }

    #[test]
    fn a_failure_is_retried_half_way_to_the_expiry() {
        assert_eq!(after_failure(NOW, stored(NOW + 10 * HOUR, Some(DAY)), None), Some(NOW + 5 * HOUR));
    }

    #[test]
    fn a_failure_is_not_retried_before_retry_after() {
        let retry_after = Some(Duration::from_secs(7 * HOUR));
        assert_eq!(after_failure(NOW, stored(NOW + 10 * HOUR, Some(DAY)), retry_after), Some(NOW + 7 * HOUR));
    }

    #[test]
    fn a_retry_after_that_reaches_too_close_to_the_expiry_ends_the_retries() {
        let retry_after = Some(Duration::from_secs(10 * HOUR));
        assert_eq!(after_failure(NOW, stored(NOW + 10 * HOUR, Some(DAY)), retry_after), None);
    }

    #[test]
    fn a_huge_retry_after_ends_the_retries() {
        let retry_after = Some(Duration::from_secs(u64::MAX));
        assert_eq!(after_failure(NOW, stored(NOW + 10 * HOUR, Some(DAY)), retry_after), None);
    }

    #[test]
    fn retries_of_a_day_long_certificate_end_30_minutes_before_the_expiry() {
        for lifetime in [Some(DAY), None] {
            assert_eq!(after_failure(NOW, stored(NOW + HOUR, lifetime), None), Some(NOW + 30 * MINUTE));
            assert_eq!(after_failure(NOW, stored(NOW + 59 * MINUTE, lifetime), None), None);
            assert_eq!(after_failure(NOW, stored(NOW - 1, lifetime), None), None);
        }
    }

    #[test]
    fn a_ten_minute_certificate_is_retried_until_shortly_before_its_expiry() {
        let lifetime = Some(10 * MINUTE);
        assert_eq!(after_failure(NOW, stored(NOW + 8 * MINUTE, lifetime), None), Some(NOW + 4 * MINUTE));
        // Retries end a fifth of the lifetime (2 minutes) before the expiry.
        assert_eq!(after_failure(NOW, stored(NOW + 4 * MINUTE, lifetime), None), Some(NOW + 2 * MINUTE));
        assert_eq!(after_failure(NOW, stored(NOW + 3 * MINUTE, lifetime), None), None);
        assert_eq!(after_failure(NOW, stored(NOW + 2 * MINUTE, lifetime), None), None);
    }

    #[test]
    fn after_a_success_the_next_refresh_is_at_the_refresh_time() {
        assert_eq!(after_success(NOW, NOW + 5 * HOUR, Some(DAY)), NOW + 5 * HOUR);
        // A ten-minute certificate refreshed after seven minutes, as the API asks.
        assert_eq!(after_success(NOW, NOW + 7 * MINUTE, Some(10 * MINUTE)), NOW + 7 * MINUTE);
    }

    #[test]
    fn after_a_success_a_refresh_time_that_has_passed_does_not_refresh_again_at_once() {
        // 30 minutes, or a fifth of the lifetime if that's shorter; 30 minutes when it's unknown.
        assert_eq!(after_success(NOW, NOW - HOUR, Some(DAY)), NOW + 30 * MINUTE);
        assert_eq!(after_success(NOW, NOW, Some(2 * HOUR)), NOW + 24 * MINUTE);
        assert_eq!(after_success(NOW, NOW, Some(10 * MINUTE)), NOW + 2 * MINUTE);
        assert_eq!(after_success(NOW, NOW, Some(MINUTE)), NOW + 12);
        assert_eq!(after_success(NOW, NOW, Some(3)), NOW + 1, "never 0");
        assert_eq!(after_success(NOW, NOW + 10, None), NOW + 30 * MINUTE);
    }

    #[test]
    fn the_lifetime_runs_from_issue_to_expiry() {
        let certificate = |issued_at: Option<u64>, expires_at: u64| {
            let mut certificate = Certificate::new(String::new(), expires_at);
            certificate.issue_time = issued_at;
            CertificateTimes::from_certificate(&certificate).lifetime
        };
        assert_eq!(certificate(Some(NOW), NOW + 10 * MINUTE), Some(10 * MINUTE));
        assert_eq!(certificate(None, NOW), None);
        assert_eq!(certificate(Some(NOW), NOW - 1), None);
    }
}

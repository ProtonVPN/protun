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

//! The coordination rules on top of a [CoordinationBackend]'s locks, with the waiting and polling.
//!
//! Per user, two locks:
//! - the connection lock: held by the active `LocalAgent` connection (one at a time);
//! - the refresh lock: held by the running refresh (one at a time).
//!
//! "Is a connection active" and "is a refresh running" try the lock and release it at once. Such a
//! check holds the lock for an instant, so a starting connection retries briefly.

use std::io;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::api::coordination::{Coordination, CoordinationBackend, LockGuard};
use crate::utils::hash::stable_hash;

/// How often a refresh looks for a connection, and a connection for the end of a refresh.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(20);
/// How long a starting connection waits for a refresh to stop before going ahead without. A
/// refresh that is alive stops within a [POLL_INTERVAL]; this is for one that is frozen or stuck.
pub(crate) const CONNECTION_WAIT_LIMIT: Duration = Duration::from_millis(500);
/// The longest a refresh may hold its slot: a certificate refresh is cut off after this (opening the
/// session, and up to two certificate requests of at most 60 s each).
pub(crate) const LONGEST_REFRESH: Duration = Duration::from_secs(150);
/// How long a refresh waits for another refresh of the user to end: a bit more than
/// [LONGEST_REFRESH].
pub(crate) const REFRESH_WAIT_LIMIT: Duration = Duration::from_secs(160);
/// How long a starting connection tries to take its lock, and how long it sleeps between tries. The
/// lock may be held for an instant by a refresh's check, or by a previous connection of the user
/// that is ending (e.g. a reconnect). Still held after that, another connection of the user runs:
/// this one goes ahead uncoordinated. The connection's own thread waits, not its caller. A time
/// limit rather than a count of tries: on Windows a 1 ms sleep usually lasts ~15 ms.
const CONNECTION_LOCK_LIMIT: Duration = Duration::from_secs(1);
const CONNECTION_LOCK_RETRY: Duration = Duration::from_millis(1);

/// The names of a user's locks. They're made from a hash of the user ID so that the ID doesn't show
/// up in them (e.g. as file names). Anyone who knows an ID can compute its hash: this keeps the ID
/// out of plain sight, it doesn't protect it.
#[derive(Clone)]
struct LockNames {
    connection: String,
    refresh: String,
}

impl LockNames {
    fn of(user_id: &str) -> Self {
        let hash = format!("{:016x}", stable_hash(user_id));
        Self { connection: format!("{hash}.conn"), refresh: format!("{hash}.run") }
    }
}

/// Outcome of [begin_refresh].
pub(crate) enum Begin {
    /// A connection of the user is active, it refreshes the certificate itself.
    ConnectionActive,
    /// No connection, no other refresh: go ahead until the slot is dropped.
    Started(RefreshSlot),
}

/// A refresh that is allowed to run: holds the user's refresh lock until dropped.
pub(crate) struct RefreshSlot {
    backend: Arc<dyn CoordinationBackend>,
    names: LockNames,
    _refresh_lock: Box<dyn LockGuard>,
}

/// A connection that counts as active: holds the user's connection lock until dropped.
pub(crate) struct ActiveConnection {
    backend: Arc<dyn CoordinationBackend>,
    names: LockNames,
    _connection_lock: Box<dyn LockGuard>,
}

/// Counts a connection as active, which makes a running refresh of the user stop. Called on the
/// connection thread; doesn't wait for the refresh, but may wait for the connection lock (see
/// [CONNECTION_LOCK_LIMIT]). A failure is logged and the connection goes ahead uncoordinated:
/// coordination must not keep the VPN from connecting.
pub(crate) fn connection_starting(coordination: &Coordination) -> Option<ActiveConnection> {
    connection_starting_within(coordination, CONNECTION_LOCK_LIMIT)
}

fn connection_starting_within(coordination: &Coordination, limit: Duration) -> Option<ActiveConnection> {
    let backend = coordination.coordinator.backend.clone();
    let names = LockNames::of(&coordination.user_id);
    match lock_within(backend.as_ref(), &names.connection, limit) {
        Ok(Some(lock)) => Some(ActiveConnection { backend, names, _connection_lock: lock }),
        Ok(None) => {
            log::error!(
                "another LocalAgent connection of the user is active, which shares its API session: \
                 this one is not coordinated with certificate refreshes"
            );
            None
        }
        Err(e) => {
            log::warn!("connection is not coordinated with certificate refreshes: {e}");
            None
        }
    }
}

/// Stops a running refresh of the user, as a starting connection does, and keeps new ones from
/// starting while held.
pub(crate) fn wait_until_refresh_stops(coordination: &Coordination) -> Option<ActiveConnection> {
    let held = connection_starting(coordination)?;
    held.wait_until_idle(|| false);
    Some(held)
}

/// Takes the lock, retrying until `limit` while someone else holds it.
fn lock_within(backend: &dyn CoordinationBackend, name: &str, limit: Duration) -> io::Result<Option<Box<dyn LockGuard>>> {
    let started = Instant::now();
    loop {
        if let Some(lock) = backend.try_lock(name)? {
            return Ok(Some(lock));
        }
        if started.elapsed() >= limit {
            return Ok(None);
        }
        thread::sleep(CONNECTION_LOCK_RETRY);
    }
}

/// Whether someone else holds the lock. Doesn't keep it.
fn is_held(backend: &dyn CoordinationBackend, name: &str) -> io::Result<bool> {
    Ok(backend.try_lock(name)?.is_none())
}

/// Waits for another refresh of the user to end (at most `REFRESH_WAIT_LIMIT`), then starts unless
/// a connection of the user is active.
///
/// Only the refresh that runs looks for connections: looking takes the connection lock for an
/// instant, so two refreshes looking at once would each take the other for a connection.
pub(crate) fn begin_refresh(coordination: &Coordination) -> io::Result<Begin> {
    begin_refresh_within(coordination, REFRESH_WAIT_LIMIT)
}

fn begin_refresh_within(coordination: &Coordination, limit: Duration) -> io::Result<Begin> {
    let backend = &coordination.coordinator.backend;
    let names = LockNames::of(&coordination.user_id);
    let deadline = Instant::now() + limit;
    loop {
        if let Some(lock) = backend.try_lock(&names.refresh)? {
            let slot = RefreshSlot { backend: backend.clone(), names, _refresh_lock: lock };
            // A backend error is returned: the refresh fails (retryable) rather than being reported
            // as skipped for a connection that may not exist.
            if slot.connection_started()? {
                // slot.drop() is called implicitly, which in turn calls `refresh_ended`
                return Ok(Begin::ConnectionActive);
            }
            return Ok(Begin::Started(slot));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "another certificate refresh is still running"));
        }
        thread::sleep(POLL_INTERVAL);
    }
}

impl RefreshSlot {
    pub(crate) fn connection_started(&self) -> io::Result<bool> {
        is_held(self.backend.as_ref(), &self.names.connection)
    }
}

impl ActiveConnection {
    /// Waits until no refresh of the user runs, which is as soon as a running one has noticed the
    /// connection (see [RefreshSlot::connection_started]), but at most [CONNECTION_WAIT_LIMIT], and
    /// no longer once `stop` returns true (e.g. the connection is told to disconnect). Returns
    /// whether the refresh is known to have stopped.
    pub(crate) fn wait_until_idle(&self, stop: impl Fn() -> bool) -> bool {
        self.wait_until_idle_within(CONNECTION_WAIT_LIMIT, stop)
    }

    fn wait_until_idle_within(&self, limit: Duration, stop: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            match is_held(self.backend.as_ref(), &self.names.refresh) {
                Ok(false) => return true,
                Ok(true) if stop() => return false,
                Ok(true) if Instant::now() < deadline => thread::sleep(POLL_INTERVAL),
                Ok(true) => {
                    log::warn!("a certificate refresh did not stop in time, connecting anyway");
                    return false;
                }
                Err(e) => {
                    log::warn!("failed to look for a certificate refresh, connecting anyway: {e}");
                    return false;
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

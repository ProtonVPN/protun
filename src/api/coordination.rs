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

//! Coordination of `LocalAgent` connections and certificate refreshes outside of the connection.
//!
//! Both use the stored API session, and the session can't be used by two of them at once (refresh
//! tokens rotate). The rule: **the refresh always yields, the connection never waits long.** A
//! refresh doesn't start while a connection of the user is active, and stops (keeping what it
//! stored) as soon as one starts. The connection waits briefly for it to stop before it reads the
//! cache, and goes ahead anyway if that takes too long.
//!
//! One `LocalAgent` connection per user at a time: two would use the stored session independently
//! (token and certificate refreshes of their own), which the platform must avoid. A starting
//! connection waits briefly for the previous one of the user to end (e.g. a reconnect), and if it
//! doesn't, goes ahead uncoordinated and logs an error.
//!
//! How the state is shared between processes is up to a [CoordinationBackend]. [Coordinator::file_based]
//! is the built-in one; a platform can provide its own (see [Coordinator::with_backend]).

use std::fmt;
use std::io;
use std::sync::Arc;

/// A lock that is held. Dropping it releases the lock.
pub trait LockGuard: Send {}

/// Named exclusive locks shared between every process that may run a connection or a refresh.
/// protun builds the coordination on top and does all waiting and polling itself:
/// - an active `LocalAgent` connection holds the user's connection lock, a running refresh holds
///   the user's refresh lock;
/// - "is a connection active" and "is a refresh running" try the lock and release it at once.
///
/// Requirements:
/// - A lock taken in one process is seen by the others, and two holders in one process conflict as
///   they would in two processes.
/// - A lock is released when its process dies, so that a crash can't keep refreshes from running
///   (or connections waiting) for good.
/// - Taking a lock is atomic and doesn't wait.
///
/// Errors are treated cautiously by protun: a refresh yields, a connection goes ahead uncoordinated.
pub trait CoordinationBackend: Send + Sync {
    /// Takes the lock `name`, or returns [None] if someone else holds it. Names are short and safe
    /// as file names.
    fn try_lock(&self, name: &str) -> io::Result<Option<Box<dyn LockGuard>>>;
}

/// Shared by connections (`InitialConnectionConfig::coordination`) and certificate refreshes
/// (`CertificateManager`). Every process involved needs
/// one backed by the same shared state, e.g. [Coordinator::file_based] with the same directory.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Coordinator {
    pub(crate) backend: Arc<dyn CoordinationBackend>,
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl Coordinator {
    /// Lock files in `dir` (std's file locks: `flock` on Unix, `LockFileEx` on Windows), which work
    /// across processes of the same app. The directory has to be writable by every process
    /// involved (any of them may create a lock file), which is up to the platform; a lock file
    /// created by another process, e.g. one running as another user, only needs to be readable. It
    /// is created if missing, and only holds small lock files named after a hash of the user ID.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn file_based(dir: String) -> Arc<Self> {
        Self::with_backend(Arc::new(crate::coordination::FileBackend::new(dir.into())))
    }
}

impl Coordinator {
    /// A coordinator with a backend of the platform's own.
    pub fn with_backend(backend: Arc<dyn CoordinationBackend>) -> Arc<Self> {
        Arc::new(Self { backend })
    }
}

impl fmt::Debug for Coordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Coordinator")
    }
}

/// The coordination of a connection: the [Coordinator] and the user whose session is protected.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Debug, Clone)]
pub struct Coordination {
    pub coordinator: Arc<Coordinator>,
    pub user_id: String,
}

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

//! [FileBackend]: each lock is a file in a directory, locked with `flock` on Unix (Android included) and
//! `LockFileEx` on Windows. Locks belong to the open file, so they go away with the process, and two
//! opens of the same file in one process conflict as two processes would.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::PathBuf;

use crate::api::coordination::{CoordinationBackend, LockGuard};

pub(crate) struct FileBackend {
    dir: PathBuf,
}

impl FileBackend {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn open(&self, name: &str) -> io::Result<File> {
        let path = self.dir.join(name);
        let create = || OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path);
        let open = || match create() {
            // A lock file created by a process of another user (e.g. a root or SYSTEM service) may be
            // read-only for this one. Locking needs no write access.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => OpenOptions::new().read(true).open(&path),
            result => result,
        };
        match open() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir_all(&self.dir)?;
                open()
            }
            result => result,
        }
    }
}

impl CoordinationBackend for FileBackend {
    fn try_lock(&self, name: &str) -> io::Result<Option<Box<dyn LockGuard>>> {
        let file = self.open(name)?;
        Ok(lock::try_lock(&file)?.then(|| Box::new(FileLock(file)) as Box<dyn LockGuard>))
    }
}

/// `flock` directly on Unix: std's `File::try_lock` returns `Unsupported` on Android.
#[cfg(feature = "unix")]
mod lock {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    /// Whether the lock was taken; false if someone else holds it.
    pub(super) fn try_lock(file: &File) -> io::Result<bool> {
        // SAFETY: the descriptor belongs to `file`, which is open for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock { Ok(false) } else { Err(error) }
    }

    pub(super) fn unlock(file: &File) -> io::Result<()> {
        // SAFETY: as above.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }
}

#[cfg(not(feature = "unix"))]
mod lock {
    use std::fs::{File, TryLockError};
    use std::io;

    /// Whether the lock was taken; false if someone else holds it.
    pub(super) fn try_lock(file: &File) -> io::Result<bool> {
        match file.try_lock() {
            Ok(()) => Ok(true),
            Err(TryLockError::WouldBlock) => Ok(false),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    pub(super) fn unlock(file: &File) -> io::Result<()> {
        file.unlock()
    }
}

/// A locked file. Unlocks before closing: closing releases the lock too, but Windows may do that
/// only later.
struct FileLock(File);

impl LockGuard for FileLock {}

impl Drop for FileLock {
    fn drop(&mut self) {
        if let Err(e) = lock::unlock(&self.0) {
            log::warn!("failed to unlock a coordination file, closing it: {e}");
        }
    }
}

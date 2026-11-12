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

//! A coordinated connection counts as active until its thread exits, and its thread waits for a
//! running refresh before it creates the dependencies (and so reads the cache). These tests use
//! the connection thread only up to the failing creation of dependencies, which needs no sockets.

use crate::api::connection::Connection;
use crate::api::coordination::{Coordination, Coordinator};
use crate::connection::streams::PollWaker;
use crate::coordination::{begin_refresh, Begin, RefreshSlot};
use std::io;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

struct NoWaker;

impl PollWaker for NoWaker {
    fn wake(&self) {}
}

/// A coordination directory of its own, removed when dropped.
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        Self(std::env::temp_dir().join(format!("protun-coordinated-connection-{}-{name}", std::process::id())))
    }

    fn coordination(&self) -> Coordination {
        Coordination {
            coordinator: Coordinator::file_based(self.0.to_string_lossy().into_owned()),
            user_id: "user".to_owned(),
        }
    }

    fn refresh(&self) -> RefreshSlot {
        match begin_refresh(&self.coordination()).unwrap() {
            Begin::Started(slot) => slot,
            Begin::ConnectionActive => panic!("expected the refresh to start"),
        }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn failing_connection(
    coordination: Option<&Coordination>,
    local_agent: bool,
    created: mpsc::Sender<()>,
) -> Connection {
    Connection::connect_coordinated(coordination, local_agent, Box::new(NoWaker), move |_| {
        created.send(()).unwrap();
        Err(io::Error::other("no dependencies in this test"))
    })
}

#[test]
fn a_local_agent_connection_waits_for_the_refresh_before_reading_the_cache() {
    let dir = TestDir::new("waits");
    let slot = dir.refresh();

    let (created, created_receiver) = mpsc::channel();
    let _connection = failing_connection(Some(&dir.coordination()), true, created);

    // The refresh is told about the connection, which doesn't get going before the refresh is gone.
    let told_by = Instant::now() + Duration::from_secs(5);
    while !slot.connection_started().unwrap() {
        assert!(Instant::now() < told_by, "the refresh was not told about the connection");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(created_receiver.recv_timeout(Duration::from_millis(200)).is_err());
    drop(slot);
    created_receiver.recv_timeout(Duration::from_secs(5)).expect("the connection did not go on");
}

#[test]
fn a_local_agent_connection_goes_ahead_when_the_refresh_does_not_stop() {
    let dir = TestDir::new("stuck");
    let _stuck = dir.refresh();

    let (created, created_receiver) = mpsc::channel();
    let _connection = failing_connection(Some(&dir.coordination()), true, created);

    created_receiver.recv_timeout(Duration::from_secs(3)).expect("the connection waited too long");
}

#[test]
fn disconnecting_does_not_wait_for_a_refresh_that_does_not_stop() {
    let dir = TestDir::new("disconnect");
    let slot = dir.refresh();
    let (created, created_receiver) = mpsc::channel();
    let connection = failing_connection(Some(&dir.coordination()), true, created);
    // The connection is waiting for the refresh.
    let told_by = Instant::now() + Duration::from_secs(5);
    while !slot.connection_started().unwrap() {
        assert!(Instant::now() < told_by, "the refresh was not told about the connection");
        thread::sleep(Duration::from_millis(5));
    }

    let begun = Instant::now();
    connection.disconnect_and_wait();
    assert!(begun.elapsed() < Duration::from_millis(300), "waited {:?}", begun.elapsed());
    created_receiver.try_recv().expect("the thread went on after the disconnect");
}

#[test]
fn a_local_agent_connection_is_active_until_its_thread_exits() {
    let dir = TestDir::new("active");
    let (created, created_receiver) = mpsc::channel();
    let connection = failing_connection(Some(&dir.coordination()), true, created);
    created_receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    // The thread exits right after the dependencies failed, and ends its part.
    connection.disconnect_and_wait();

    dir.refresh();
}

#[test]
fn a_connection_that_is_not_local_agent_does_not_take_part() {
    let dir = TestDir::new("no-local-agent");
    let slot = dir.refresh();

    let (created, created_receiver) = mpsc::channel();
    let _connection = failing_connection(Some(&dir.coordination()), false, created);

    // Neither cancels the refresh nor waits for it.
    created_receiver.recv_timeout(Duration::from_millis(300)).expect("the connection waited for the refresh");
    assert!(!slot.connection_started().unwrap());
}

#[test]
fn a_connection_without_coordination_does_not_wait() {
    let dir = TestDir::new("none");
    let _slot = dir.refresh();

    let (created, created_receiver) = mpsc::channel();
    let _connection = failing_connection(None, true, created);
    created_receiver.recv_timeout(Duration::from_millis(300)).expect("the connection waited for the refresh");
}

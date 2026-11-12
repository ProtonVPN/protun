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

//! The rules, tested with the [FileBackend]. Separate [Coordinator]s open their own files, so they
//! conflict the way processes do; one test runs a second process for real.

use super::*;
use crate::api::coordination::Coordinator;
use crate::coordination::FileBackend;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// A fresh directory, removed when dropped.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!("protun-coordination-{}-{n}", std::process::id())))
    }

    /// The coordination of `user_id` as a separate process would have it.
    fn of(&self, user_id: &str) -> Coordination {
        Coordination {
            coordinator: Coordinator::file_based(self.0.to_string_lossy().into_owned()),
            user_id: user_id.to_owned(),
        }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn started(begin: Begin) -> RefreshSlot {
    match begin {
        Begin::Started(slot) => slot,
        Begin::ConnectionActive => panic!("expected the refresh to start"),
    }
}

fn is_skipped(begin: Begin) -> bool {
    matches!(begin, Begin::ConnectionActive)
}

fn connect(coordination: &Coordination) -> ActiveConnection {
    connection_starting(coordination).expect("the connection is coordinated")
}

#[test]
fn a_lock_file_that_is_read_only_for_this_process_still_locks() {
    // As one created by a process of another user (e.g. a root or SYSTEM service) would be.
    let dir = TestDir::new();
    let backend = FileBackend::new(dir.0.clone());
    drop(backend.try_lock("lock").unwrap().unwrap());
    let path = dir.0.join("lock");
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions.clone()).unwrap();

    let held = backend.try_lock("lock").unwrap();
    assert!(held.is_some(), "locked through a read-only open");
    assert!(FileBackend::new(dir.0.clone()).try_lock("lock").unwrap().is_none(), "and excludes others");

    // Windows can't remove a read-only file with the directory.
    permissions.set_readonly(false);
    std::fs::set_permissions(&path, permissions).unwrap();
}

#[test]
fn a_refresh_starts_when_nothing_else_runs() {
    let dir = TestDir::new();
    let slot = started(begin_refresh(&dir.of("a")).unwrap());
    assert!(!slot.connection_started().unwrap());
}

#[test]
fn a_refresh_is_skipped_while_a_connection_is_active() {
    let dir = TestDir::new();
    let _connection = connect(&dir.of("a"));
    assert!(is_skipped(begin_refresh(&dir.of("a")).unwrap()));
}

#[test]
fn a_refresh_can_start_again_once_the_connection_is_gone() {
    let dir = TestDir::new();
    drop(connect(&dir.of("a")));
    started(begin_refresh(&dir.of("a")).unwrap());
}

#[test]
fn a_running_refresh_sees_a_connection_that_starts() {
    let dir = TestDir::new();
    let slot = started(begin_refresh(&dir.of("a")).unwrap());
    assert!(!slot.connection_started().unwrap());

    let connection = connect(&dir.of("a"));
    assert!(slot.connection_started().unwrap());

    drop(connection);
    assert!(!slot.connection_started().unwrap());
}

#[test]
fn starting_a_connection_does_not_wait_for_the_refresh() {
    let dir = TestDir::new();
    let _slot = started(begin_refresh(&dir.of("a")).unwrap());
    let begun = Instant::now();
    let _connection = connect(&dir.of("a"));
    assert!(begun.elapsed() < Duration::from_millis(200));
}

#[test]
fn a_connection_starts_once_the_previous_one_of_the_user_ends() {
    let dir = TestDir::new();
    let first = connect(&dir.of("a"));
    let ending = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        drop(first);
    });

    let second = connection_starting_within(&dir.of("a"), Duration::from_secs(5));
    ending.join().unwrap();

    assert!(second.is_some(), "a reconnect is coordinated");
}

#[test]
fn a_second_connection_of_the_user_goes_ahead_uncoordinated() {
    let dir = TestDir::new();
    let _first = connect(&dir.of("a"));

    let begun = Instant::now();
    let second = connection_starting_within(&dir.of("a"), Duration::from_millis(100));

    assert!(second.is_none());
    assert!(begun.elapsed() >= Duration::from_millis(100), "waited for the first to end");
    assert!(is_skipped(begin_refresh(&dir.of("a")).unwrap()), "the first still counts");
}

#[test]
fn waiting_for_idle_returns_at_once_without_a_refresh() {
    let dir = TestDir::new();
    let connection = connect(&dir.of("a"));
    let begun = Instant::now();
    assert!(connection.wait_until_idle(|| false));
    assert!(begun.elapsed() < Duration::from_millis(200));
}

#[test]
fn waiting_for_idle_returns_once_the_refresh_is_dropped() {
    let dir = TestDir::new();
    let slot = started(begin_refresh(&dir.of("a")).unwrap());
    let connection = connect(&dir.of("a"));

    let waiting = thread::spawn(move || connection.wait_until_idle_within(Duration::from_secs(5), || false));
    thread::sleep(Duration::from_millis(100));
    drop(slot);
    assert!(waiting.join().unwrap(), "gave up instead of seeing the refresh end");
}

#[test]
fn a_connection_stops_waiting_for_a_refresh_that_does_not_stop() {
    let dir = TestDir::new();
    let _stuck = started(begin_refresh(&dir.of("a")).unwrap());
    let connection = connect(&dir.of("a"));

    let begun = Instant::now();
    assert!(!connection.wait_until_idle_within(Duration::from_millis(100), || false));
    assert!(begun.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_connection_stops_waiting_when_told_to() {
    let dir = TestDir::new();
    let _stuck = started(begin_refresh(&dir.of("a")).unwrap());
    let connection = connect(&dir.of("a"));
    let stop = Arc::new(AtomicBool::new(false));

    let waiting = {
        let stop = stop.clone();
        thread::spawn(move || connection.wait_until_idle_within(Duration::from_secs(5), || stop.load(Ordering::Relaxed)))
    };
    thread::sleep(Duration::from_millis(50));
    let told = Instant::now();
    stop.store(true, Ordering::Relaxed);
    assert!(!waiting.join().unwrap());
    assert!(told.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_refresh_waits_for_the_one_before_it() {
    let dir = TestDir::new();
    let first = started(begin_refresh(&dir.of("a")).unwrap());

    let second_coordination = dir.of("a");
    let (begun, begun_receiver) = mpsc::channel();
    let second = thread::spawn(move || {
        let slot = started(begin_refresh(&second_coordination).unwrap());
        begun.send(()).unwrap();
        slot
    });

    assert!(begun_receiver.recv_timeout(Duration::from_millis(200)).is_err(), "started while the first ran");
    drop(first);
    begun_receiver.recv_timeout(Duration::from_secs(5)).expect("did not start after the first ended");
    second.join().unwrap();
}

#[test]
fn a_refresh_gives_up_waiting_for_one_that_does_not_end() {
    let dir = TestDir::new();
    let _first = started(begin_refresh(&dir.of("a")).unwrap());
    let error = begin_refresh_within(&dir.of("a"), Duration::from_millis(100)).err().expect("gave up");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn a_waiting_refresh_is_skipped_when_a_connection_starts() {
    let dir = TestDir::new();
    let first = started(begin_refresh(&dir.of("a")).unwrap());

    let second_coordination = dir.of("a");
    let second = thread::spawn(move || is_skipped(begin_refresh(&second_coordination).unwrap()));

    thread::sleep(Duration::from_millis(100));
    let _connection = connect(&dir.of("a"));
    // The running refresh notices the connection and stops.
    drop(first);
    assert!(second.join().unwrap());
}

/// A lock that holds nothing: for slots and connections built by hand.
struct NoLock;

impl LockGuard for NoLock {}

/// A backend where another refresh holds the refresh lock for good, and the connection lock is
/// held too: that's what a refresh checking for connections would see while the running refresh
/// does its own check (which holds the connection lock for an instant). A waiting refresh must not
/// check, or it would take that for a connection.
struct RefreshRunning;

impl CoordinationBackend for RefreshRunning {
    fn try_lock(&self, _: &str) -> io::Result<Option<Box<dyn LockGuard>>> {
        Ok(None)
    }
}

#[test]
fn a_waiting_refresh_does_not_look_for_connections() {
    let coordination =
        Coordination { coordinator: Coordinator::with_backend(Arc::new(RefreshRunning)), user_id: "a".into() };
    let error = begin_refresh_within(&coordination, Duration::from_millis(50)).err().expect("gave up");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn users_do_not_affect_each_other() {
    let dir = TestDir::new();
    let _connection_of_a = connect(&dir.of("a"));
    let slot_of_b = started(begin_refresh(&dir.of("b")).unwrap());
    assert!(!slot_of_b.connection_started().unwrap());
    assert!(connect(&dir.of("c")).wait_until_idle(|| false));
}

#[test]
fn the_files_do_not_reveal_the_user() {
    let dir = TestDir::new();
    let _connection = connect(&dir.of("user-id-12345"));
    let names: Vec<_> = std::fs::read_dir(&dir.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(!names.is_empty());
    assert!(names.iter().all(|name| !name.contains("12345")), "{names:?}");
}

#[test]
fn lock_names_are_stable() {
    // Processes that aren't built together must agree on the names.
    let names = LockNames::of("a");
    assert_eq!(names.connection, "af63dc4c8601ec8c.conn");
    assert_eq!(names.refresh, "af63dc4c8601ec8c.run");
}

#[test]
fn a_connection_without_a_usable_directory_is_not_coordinated() {
    let dir = TestDir::new();
    std::fs::write(&dir.0, b"a file where the directory should be").unwrap();
    assert!(connection_starting(&dir.of("a")).is_none());
    let _ = std::fs::remove_file(&dir.0);
}

/// A backend that fails to take any lock.
struct Broken;

impl CoordinationBackend for Broken {
    fn try_lock(&self, _: &str) -> io::Result<Option<Box<dyn LockGuard>>> {
        Err(io::Error::other("broken"))
    }
}

#[test]
fn a_backend_failure_when_looking_for_a_connection_is_reported() {
    let backend: Arc<dyn CoordinationBackend> = Arc::new(Broken);
    let slot = RefreshSlot { backend, names: LockNames::of("a"), _refresh_lock: Box::new(NoLock) };
    assert!(slot.connection_started().is_err());
}

#[test]
fn a_connection_does_not_wait_when_the_backend_fails() {
    let coordination = Coordination { coordinator: Coordinator::with_backend(Arc::new(Broken)), user_id: "a".into() };
    assert!(connection_starting(&coordination).is_none());
    let connection = ActiveConnection {
        backend: coordination.coordinator.backend.clone(),
        names: LockNames::of("a"),
        _connection_lock: Box::new(NoLock),
    };
    let begun = Instant::now();
    assert!(!connection.wait_until_idle(|| false));
    assert!(begun.elapsed() < Duration::from_millis(200));
}

const CHILD_DIR: &str = "PROTUN_COORDINATION_TEST_CHILD_DIR";

/// The test's name as the test harness knows it: its module path without the crate's name.
fn child_test_name() -> String {
    let module = module_path!().split_once("::").map_or(module_path!(), |(_, rest)| rest);
    format!("{module}::child_process_holding_a_connection")
}

/// Run by [a_connection_in_another_process_is_seen_and_released_when_it_dies] in a child process:
/// holds a connection until killed. Does nothing when run as a test of its own.
#[test]
fn child_process_holding_a_connection() {
    let Ok(dir) = std::env::var(CHILD_DIR) else { return };
    let coordination = Coordination { coordinator: Coordinator::file_based(dir), user_id: "a".into() };
    let _connection = connect(&coordination);
    // The harness may print the name of the test on the same line.
    println!("child-connection-ready");
    thread::sleep(Duration::from_secs(60));
}

#[test]
fn a_connection_in_another_process_is_seen_and_released_when_it_dies() {
    let dir = TestDir::new();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &child_test_name(), "--nocapture", "--test-threads=1"])
        .env(CHILD_DIR, &dir.0)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let ready = stdout.lines().map_while(Result::ok).any(|line| line.contains("child-connection-ready"));
    assert!(ready, "the child did not start its connection");

    let result = begin_refresh(&dir.of("a"));
    child.kill().unwrap();
    child.wait().unwrap();

    assert!(is_skipped(result.unwrap()), "the connection of the other process was not seen");
    started(begin_refresh(&dir.of("a")).unwrap());
}

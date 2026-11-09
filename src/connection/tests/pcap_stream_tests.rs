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

use std::fs::{self, File};
use std::os::fd::IntoRawFd;
use std::path::{Path, PathBuf};
use crate::api::connection::{FileWriteMode, PcapFile, PcapFileInfo};
use crate::connection::pcap_stream::PcapStream;

/// A directory that belongs to one test. Tests run in parallel, so they must
/// not share files.
struct CaptureDir(PathBuf);
impl CaptureDir {
    fn new(test_name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("protun-pcap-{}-{test_name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("a directory for the capture");
        Self(dir)
    }

    fn path(&self, file_name: &str) -> PathBuf {
        self.0.join(file_name)
    }
}
impl Drop for CaptureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn capture_at(path: &Path, mode: FileWriteMode, max_bytes: Option<u64>) -> PcapFileInfo {
    PcapFileInfo {
        file: PcapFile::Path { path: path.to_str().unwrap().to_string(), mode },
        max_bytes,
    }
}

fn start_capture(file_info: PcapFileInfo) -> PcapStream {
    PcapStream::new(file_info).expect("a capture")
}

#[test]
fn the_directories_leading_to_the_capture_file_are_created() {
    let dir = CaptureDir::new("nested");
    let path = dir.path("logs/today/capture.pcap");

    let mut stream = start_capture(capture_at(&path, FileWriteMode::Overwrite, None));
    stream.write(b"packet");
    drop(stream);

    assert_eq!(fs::read(&path).unwrap(), b"packet");
}

#[test]
fn appending_continues_after_the_previous_capture() {
    let dir = CaptureDir::new("append");
    let path = dir.path("capture.pcap");
    fs::write(&path, b"previous").unwrap();

    let mut stream = start_capture(capture_at(&path, FileWriteMode::Append, None));
    stream.write(b"packet");
    drop(stream);

    assert_eq!(fs::read(&path).unwrap(), b"previouspacket");
}

/// A packet that does not fit is left out as a whole, because half a packet
/// would make the file unreadable. Nothing is written after that, so the file
/// cannot grow past the limit.
#[test]
fn a_capture_stops_growing_at_its_size_limit() {
    let dir = CaptureDir::new("limit");
    let path = dir.path("capture.pcap");

    let mut stream = start_capture(capture_at(&path, FileWriteMode::Overwrite, Some(10)));
    stream.write(b"123456");
    stream.write(b"789012");
    stream.write(b"78");
    drop(stream);

    assert_eq!(fs::read(&path).unwrap(), b"123456");
}

/// Android apps cannot always hand over a path, so they open the file
/// themselves and pass the descriptor.
#[test]
fn captures_into_a_file_descriptor_opened_by_the_app() {
    let dir = CaptureDir::new("fd");
    let path = dir.path("capture.pcap");
    let fd = File::create(&path).unwrap().into_raw_fd();

    let mut stream = start_capture(PcapFileInfo { file: PcapFile::Fd(fd), max_bytes: None });
    stream.write(b"packet");
    drop(stream);

    assert_eq!(fs::read(&path).unwrap(), b"packet");
}

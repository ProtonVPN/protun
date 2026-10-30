// Copyright (c) 2025 Proton AG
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

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::Shutdown;
use mio::event;
use mio::net::TcpStream;
use pvpnclient::action::SocketOption;
use pvpnclient::vpn::VpnStreamKind;

use crate::connection::mio::streams::{FailedIo, MioStream};
use crate::connection::streams::{PendingWrite, Stream, StreamResult, WouldBlock};

pub(crate) struct TcpSocketStream {
    sock: TcpStream,
    write_buffer: VecDeque<Vec<u8>>
}
impl TcpSocketStream {
    pub fn new(tcp: TcpStream, first_write: Option<Vec<u8>>) -> TcpSocketStream {
        log::info!("TCP local_addr: {:?}", tcp.local_addr());
        TcpSocketStream { sock: tcp, write_buffer: first_write.into_iter().collect() }
    }
}
impl MioStream for TcpSocketStream {
    fn source(&mut self) -> &mut dyn event::Source {
        &mut self.sock
    }
}
impl Stream for TcpSocketStream {

    fn read(&mut self, buf: &mut [u8]) -> StreamResult {
        let ret = self.sock.read(buf);
        let pending_write = if self.write_buffer.is_empty() { PendingWrite::No } else { PendingWrite::Yes };
        match ret.map_err(|e| FailedIo::on_socket(e, VpnStreamKind::Tcp)) {
            Ok(bytes_count) => {
                if bytes_count == 0 {
                    StreamResult::StreamClosed
                } else {
                    StreamResult::ok(bytes_count, WouldBlock::No, pending_write)
                }
            },
            Err(FailedIo::WouldBlock(_) | FailedIo::NoBufferSpace(_)) => {
                StreamResult::ok(0, WouldBlock::Yes, pending_write)
            }
            Err(FailedIo::Fatal(e)) => StreamResult::Err(e),
        }
    }

    fn write(&mut self, data: Vec<u8>) -> StreamResult {
        self.write_buffer.push_back(data);
        self.write_from_buffer()
    }

    fn write_from_buffer(&mut self) -> StreamResult {
        let mut bytes_written = 0;
        loop {
            let data = self.write_buffer.pop_front();
            let Some(data) = data else {
                return StreamResult::ok(bytes_written, WouldBlock::No, PendingWrite::No);
            };
            let result = self.sock.write(&data);
            match result {
                Ok(count) => {
                    bytes_written += count;
                    if count < data.len() {
                        self.write_buffer.push_front(data[count..].to_vec());
                    }
                }
                Err(e) => {
                    self.write_buffer.push_front(data);
                    return match FailedIo::on_socket(e, VpnStreamKind::Tcp) {
                        // A byte stream cannot drop data, so TCP also waits
                        // when the kernel had no buffer space.
                        FailedIo::WouldBlock(_) | FailedIo::NoBufferSpace(_) => {
                            StreamResult::ok(bytes_written, WouldBlock::Yes, PendingWrite::Yes)
                        }
                        FailedIo::Fatal(e) => StreamResult::Err(e),
                    }
                }
            }
        }
    }

    fn shutdown_write(&mut self) {
        let _ = self.sock.shutdown(Shutdown::Write);
    }

    fn set_option(&mut self, _: &SocketOption) {
        // TODO: implement
    }
}

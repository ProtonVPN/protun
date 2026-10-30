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

use std::{io, str::FromStr};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use libc::EINPROGRESS;
use mio::net::{TcpStream, UdpSocket};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::connection::mio::streams::MioStream;
use crate::connection::mio::tcp::TcpSocketStream;
use crate::connection::mio::udp::UdpSocketStream;
use crate::connection::time::ClientMonotonicFactory;
use crate::{api::connection_unix::SocketProtector, connection::mio::streams::MioSocketFactory};

pub(crate) struct SocketFactoryUnix {
    socket_protector: Option<Box<dyn SocketProtector>>,
    monotonic_factory: ClientMonotonicFactory,
}
impl SocketFactoryUnix {
    pub(crate) fn new(
        socket_protector: Option<Box<dyn SocketProtector>>,
        monotonic_factory: ClientMonotonicFactory,
    ) -> Self {
        Self { socket_protector, monotonic_factory }
    }

    /// Asks the host to protect `sock`, which must not be connected yet. A
    /// socket the host could not protect fails with
    /// [io::ErrorKind::NetworkUnreachable]. The connection treats that as a
    /// missing network and will try the connection again after a delay or when
    /// the network changes.
    fn protect(&self, sock: &Socket) -> io::Result<()> {
        match &self.socket_protector {
            Some(protector) if !protector.protect_socket(sock.as_raw_fd()) =>
                Err(io::Error::new(io::ErrorKind::NetworkUnreachable, "the host could not protect the socket")),
            _ => Ok(()),
        }
    }
}

const UDP_SEND_BUFFER_SIZE: usize = 3 * 1024 * 1024;
const UDP_RECV_BUFFER_SIZE: usize = 512 * 1024;

const TCP_SEND_BUFFER_SIZE: usize = 512 * 1024;
const TCP_RECV_BUFFER_SIZE: usize = 512 * 1024;

impl MioSocketFactory for SocketFactoryUnix {

    fn new_tcp_socket(&self, addr: SocketAddr, first_write: Option<Vec<u8>>) -> io::Result<Box<dyn MioStream>> {
        // Create raw socket2 TCP socket to be able to get the file descriptor before connecting
        // (needed by android to protect the socket from being routed via tun)
        let sock = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
        sock.set_nonblocking(true)?;
        sock.set_tcp_nodelay(true)?;
        sock.set_send_buffer_size(TCP_SEND_BUFFER_SIZE)?;
        sock.set_recv_buffer_size(TCP_RECV_BUFFER_SIZE)?;
        self.protect(&sock)?;
        let connect_res = sock.connect(&SockAddr::from(addr));
        if let Err(e) = connect_res
            && !matches!(e.raw_os_error(), Some(code) if code == EINPROGRESS)
        {
            log::error!("TCP connect failed: {:?}", e);
            return Err(e);
        }
        let std_tcp = std::net::TcpStream::from(sock);
        let mio_tcp = TcpStream::from_std(std_tcp);
        Ok(Box::new(TcpSocketStream::new(mio_tcp, first_write)))
    }

    fn new_udp_socket(&self, addr: SocketAddr) -> io::Result<Box<dyn MioStream>> {
        let bind_addr = match addr {
            SocketAddr::V4(_) => SocketAddr::from_str("0.0.0.0:0"),
            SocketAddr::V6(_) => SocketAddr::from_str("[::]:0"),
        }.unwrap();
        let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;

        // Increased buffer size to help with speed
        sock.set_send_buffer_size(UDP_SEND_BUFFER_SIZE)?;
        sock.set_recv_buffer_size(UDP_RECV_BUFFER_SIZE)?;

        self.protect(&sock)?;
        sock.bind(&SockAddr::from(bind_addr))?;
        sock.set_nonblocking(true)?;
        sock.connect(&SockAddr::from(addr))?;
        let mio_udp = UdpSocket::from_std(std::net::UdpSocket::from(sock));
        Ok(Box::new(UdpSocketStream::new(mio_udp, self.monotonic_factory.clone())?))
    }
}

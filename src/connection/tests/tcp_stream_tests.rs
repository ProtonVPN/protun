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

use std::io::Read;
use std::net::{Ipv4Addr, TcpListener};
use std::thread;
use std::time::Duration;
use pvpnclient::StreamId;
use crate::connection::mio::socket_factory_unix::SocketFactoryUnix;
use crate::connection::mio::streams::MioStreams;
use crate::connection::streams::{PendingWrite, StreamResult, Streams};
use crate::connection::time::ClientMonotonicFactory;

const PACKET_SIZE: usize = 16 * 1024;
/// Upper bound on every poll below. Each poll is expected to return earlier,
/// when the socket is ready.
const POLL_FALLBACK_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether the stream still has data that the socket did not accept.
fn pending_write(result: StreamResult) -> PendingWrite {
    match result {
        StreamResult::Ok { pending_write, .. } => pending_write,
        result => panic!("write failed: {result:?}"),
    }
}

/// An upload over TCP can be faster than the server reads. Data that the socket
/// did not accept is sent once the server reads again, complete and in order.
#[test]
fn a_slow_server_receives_everything_in_order_once_it_reads_again() {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (poll, _waker) = MioStreams::create_mio_poll_with_waker().expect("a poll");
    let socket_factory = SocketFactoryUnix::new(None, ClientMonotonicFactory::new());
    let mut streams = MioStreams::new(None, Box::new(socket_factory), poll).expect("streams without a tun");
    let stream_id = StreamId::from(1);
    streams.open_new_tcp_stream(stream_id, server.local_addr().unwrap(), None).expect("a TCP socket");
    let (mut server_connection, _) = server.accept().unwrap();
    streams.poll(Some(POLL_FALLBACK_TIMEOUT)).expect("poll failed");
    streams.set_poll_enable_wait_for_write(stream_id, false);

    // Server doesn't read, so socket should stop accepting data
    let mut sent = Vec::new();
    let mut write_packet = |streams: &mut MioStreams| {
        let packet = vec![(sent.len() / PACKET_SIZE) as u8; PACKET_SIZE];
        sent.extend_from_slice(&packet);
        pending_write(streams.get_stream(stream_id).unwrap().write(packet))
    };
    while write_packet(&mut streams) == PendingWrite::No {}
    // More data arrives before the server reads again.
    for _ in 0..3 {
        write_packet(&mut streams);
    }

    // The server reads again. The rest is sent each time the socket is
    // writable.
    let server_thread = thread::spawn(move || {
        let mut received = Vec::new();
        server_connection.read_to_end(&mut received).unwrap();
        received
    });
    streams.set_poll_enable_wait_for_write(stream_id, true);
    while pending_write(streams.get_stream(stream_id).unwrap().write_from_buffer()) == PendingWrite::Yes {
        let results = streams.poll(Some(POLL_FALLBACK_TIMEOUT)).expect("poll failed");
        assert!(results.iter().any(|result| result.is_writable), "the poll did not wait for the socket");
    }
    streams.close_stream(stream_id);

    let received = server_thread.join().unwrap();
    assert_eq!(received.len(), sent.len());
    assert!(received == sent, "the server received different data than was written");
}

/// The first packet of a TCP stream can come with the request to open it. The
/// socket sends it once it connects, before anything written later.
#[test]
fn the_first_write_is_sent_once_the_socket_connects_and_before_later_writes() {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (poll, _waker) = MioStreams::create_mio_poll_with_waker().expect("a poll");
    let socket_factory = SocketFactoryUnix::new(None, ClientMonotonicFactory::new());
    let mut streams = MioStreams::new(None, Box::new(socket_factory), poll).expect("streams without a tun");
    let stream_id = StreamId::from(1);
    streams.open_new_tcp_stream(stream_id, server.local_addr().unwrap(), Some(b"first".to_vec())).expect("a TCP socket");
    let (mut server_connection, _) = server.accept().unwrap();

    let results = streams.poll(Some(POLL_FALLBACK_TIMEOUT)).expect("poll failed");
    assert!(results.iter().any(|result| result.stream_id == stream_id && result.is_writable), "the socket did not connect");
    let stream = streams.get_stream(stream_id).unwrap();
    assert_eq!(pending_write(stream.write_from_buffer()), PendingWrite::No);
    assert_eq!(pending_write(stream.write(b" second".to_vec())), PendingWrite::No);
    streams.close_stream(stream_id);

    let mut received = Vec::new();
    server_connection.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"first second");
}

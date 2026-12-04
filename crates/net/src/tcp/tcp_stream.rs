// Copyright 2015-2016 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! This module contains all the TCP structures for demuxing TCP into streams of DNS packets.

use core::mem;
use core::net::SocketAddr;
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::io;

use futures_util::stream::Stream;
use futures_util::{self, Sink, SinkExt, future::Future, ready};
use tracing::debug;

use crate::proto::op::SerialMessage;
use crate::runtime::{DnsTcpStream, Time};
use crate::xfer::{BufDnsStreamHandle, StreamReceiver};

/// The most bytes of a message body read at once, so the buffer grows as bytes arrive.
const READ_CHUNK: usize = 4096;

/// A Stream used for sending data to and from a remote DNS endpoint (client or server).
#[must_use = "futures do nothing unless polled"]
pub struct TcpStream<S: DnsTcpStream> {
    socket: S,
    outbound_messages: StreamReceiver,
    /// Length prefix of the message being read.
    len_buf: [u8; 2],
    /// Number of bytes of `len_buf` read so far.
    len_read: usize,
    /// Body of the message being read, once its length prefix is complete.
    body: Vec<u8>,
    /// Messages to write, each with its length prefix.
    write_buf: Vec<u8>,
    /// Number of bytes of `write_buf` written so far.
    written: usize,
    /// Whether the peer closed the connection while messages were still being written.
    read_closed: bool,
    peer_addr: SocketAddr,
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Returns the address of the peer connection.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Initializes a TcpStream with an established connection.
    ///
    /// Uses the default buffer size (32) for the outbound message queue.
    ///
    /// # Arguments
    ///
    /// * `stream` - the established IO stream for communication
    /// * `peer_addr` - address of the remote peer
    pub fn from_stream(stream: S, peer_addr: SocketAddr) -> (Self, BufDnsStreamHandle) {
        let (message_sender, outbound_messages) = BufDnsStreamHandle::new(peer_addr);
        let stream = Self::from_stream_with_receiver(stream, peer_addr, outbound_messages);
        (stream, message_sender)
    }

    /// Wraps a stream where a sender and receiver have already been established
    pub fn from_stream_with_receiver(
        socket: S,
        peer_addr: SocketAddr,
        outbound_messages: StreamReceiver,
    ) -> Self {
        Self {
            socket,
            outbound_messages,
            len_buf: [0; 2],
            len_read: 0,
            body: Vec::new(),
            write_buf: Vec::new(),
            written: 0,
            read_closed: false,
            peer_addr,
        }
    }

    /// Creates a new future of the eventually establish a IO stream connection or fail trying
    ///
    /// # Arguments
    ///
    /// * `future` - underlying stream future which this tcp stream relies on
    /// * `name_server` - the IP and Port of the DNS server to connect to
    /// * `timeout` - connection timeout
    pub fn with_future<F: Future<Output = Result<S, io::Error>> + Send + 'static>(
        future: F,
        name_server: SocketAddr,
        timeout: Duration,
    ) -> (
        impl Future<Output = Result<Self, io::Error>> + Send,
        BufDnsStreamHandle,
    ) {
        let (message_sender, outbound_messages) = BufDnsStreamHandle::new(name_server);
        let stream_fut = Self::connect_with_future(future, name_server, timeout, outbound_messages);

        (stream_fut, message_sender)
    }

    async fn connect_with_future<F: Future<Output = Result<S, io::Error>> + Send + 'static>(
        future: F,
        name_server: SocketAddr,
        timeout: Duration,
        outbound_messages: StreamReceiver,
    ) -> Result<Self, io::Error> {
        let socket = S::Time::timeout(timeout, future).await??;
        debug!("TCP connection established to: {}", name_server);
        Ok(Self::from_stream_with_receiver(
            socket,
            name_server,
            outbound_messages,
        ))
    }
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Writes queued messages until all are written and flushed, or the socket is not ready.
    fn poll_write_queued(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            ready!(self.poll_ready_unpin(cx))?;
            let Poll::Ready(Some(message)) = Pin::new(&mut self.outbound_messages).poll_next(cx)
            else {
                break;
            };

            let (buffer, dst) = message.into();
            // This is TCP, so a message for any other destination is an error.
            if self.peer_addr != dst {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("mismatched peer: {} and dst: {dst}", self.peer_addr),
                )));
            }

            debug!("sending message len: {} to: {}", buffer.len(), dst);
            self.start_send_unpin(buffer)?;
        }

        self.poll_flush_unpin(cx)
    }

    /// Writes the buffered messages to the socket, without flushing it.
    fn poll_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.write_buf.len() {
            let socket = Pin::new(&mut self.socket);
            let wrote = ready!(socket.poll_write(cx, &self.write_buf[self.written..]))?;
            if wrote == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += wrote;
        }

        self.write_buf.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }

    /// Reads the next message, or returns `None` if the peer closed the connection between
    /// messages.
    fn poll_read_message(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Vec<u8>>>> {
        loop {
            if self.len_read < self.len_buf.len() {
                let socket = Pin::new(&mut self.socket);
                let read = ready!(socket.poll_read(cx, &mut self.len_buf[self.len_read..]))?;
                if read == 0 {
                    return Poll::Ready(match self.len_read {
                        0 => None,
                        _ => Some(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "closed while reading length",
                        ))),
                    });
                }
                self.len_read += read;
                continue;
            }

            let len = usize::from(u16::from_be_bytes(self.len_buf));
            let start = self.body.len();
            if start == len {
                self.len_read = 0;
                return Poll::Ready(Some(Ok(mem::take(&mut self.body))));
            }

            self.body.resize(len.min(start + READ_CHUNK), 0);
            let result = Pin::new(&mut self.socket).poll_read(cx, &mut self.body[start..]);
            let read = match &result {
                Poll::Ready(Ok(read)) => *read,
                _ => 0,
            };
            self.body.truncate(start + read);
            if ready!(result)? == 0 {
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "closed while reading message",
                ))));
            }
        }
    }
}

impl<S: DnsTcpStream> Stream for TcpStream<S> {
    type Item = io::Result<SerialMessage>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;

        // Keep reading while a write is blocked, so that both peers filling their send buffers
        // at the same time cannot stall the connection.
        let write = this.poll_write_queued(cx);
        if let Poll::Ready(Err(error)) = write {
            return Poll::Ready(Some(Err(error)));
        }

        // The peer closed the connection; finish writing before ending the stream.
        if this.read_closed {
            return write.map(|_| None);
        }

        match ready!(this.poll_read_message(cx)) {
            Some(result) => Poll::Ready(Some(
                result.map(|body| SerialMessage::new(body, this.peer_addr)),
            )),
            None if write.is_pending() => {
                // `poll_write_queued` returned `Pending`, so the socket will wake us up.
                this.read_closed = true;
                Poll::Pending
            }
            None => Poll::Ready(None),
        }
    }
}

impl<S: DnsTcpStream> Sink<Vec<u8>> for TcpStream<S> {
    type Error = io::Error;

    /// Ready once the previous messages have been written to the socket.
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_buf(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, message: Vec<u8>) -> io::Result<()> {
        let Ok(len) = u16::try_from(message.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "message of {} bytes does not fit the 16-bit TCP length prefix",
                    message.len()
                ),
            ));
        };

        self.write_buf.reserve(2 + message.len());
        self.write_buf.extend_from_slice(&len.to_be_bytes());
        self.write_buf.extend_from_slice(&message);
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_write_buf(cx))?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.socket).poll_close(cx)
    }
}

#[cfg(test)]
#[cfg(feature = "tokio")]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use core::time::Duration;
    use std::io;

    use futures_util::StreamExt;
    use test_support::subscribe;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::TcpStream;
    use crate::proto::op::SerialMessage;
    use crate::runtime::{RuntimeProvider, TokioRuntimeProvider};
    use crate::tcp::tests::tcp_stream_test;
    use crate::xfer::{BufDnsStreamHandle, dns_handle::DnsStreamHandle};

    #[tokio::test]
    async fn test_tcp_stream_ipv4() {
        subscribe();
        tcp_stream_test(IpAddr::V4(Ipv4Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_stream_ipv6() {
        subscribe();
        tcp_stream_test(IpAddr::V6(Ipv6Addr::LOCALHOST), TokioRuntimeProvider::new()).await;
    }

    #[tokio::test]
    async fn test_tcp_stream_rejects_oversized_message() {
        subscribe();
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let server_addr = listener.local_addr().unwrap();

        let tcp = TokioRuntimeProvider::new()
            .connect_tcp(server_addr, None, None)
            .await
            .unwrap();
        let (_server, _) = listener.accept().unwrap();
        let (mut stream, mut sender) = TcpStream::from_stream(tcp, server_addr);

        // 65536 bytes would wrap to a length prefix of 0
        let oversized = vec![0; usize::from(u16::MAX) + 1];
        sender
            .send(SerialMessage::new(oversized, server_addr))
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("oversized message was written instead of rejected");
        let Some(Err(error)) = result else {
            panic!("expected an error for the oversized message");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn test_tcp_stream_reads_empty_message() {
        subscribe();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();

        let tcp = TokioRuntimeProvider::new()
            .connect_tcp(server_addr, None, None)
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let (mut stream, _sender) = TcpStream::from_stream(tcp, server_addr);

        peer.write_all(&[0, 0, 0, 1, 7]).await.unwrap();
        let empty = stream.next().await.unwrap().unwrap();
        assert!(empty.bytes().is_empty());
        let message = stream.next().await.unwrap().unwrap();
        assert_eq!(message.bytes(), [7]);
    }

    #[tokio::test]
    async fn test_tcp_stream_reads_while_write_is_blocked() {
        subscribe();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();

        let tcp = TokioRuntimeProvider::new()
            .connect_tcp(server_addr, None, None)
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let (mut sender, outbound_messages) =
            BufDnsStreamHandle::with_buffer_size(server_addr, 512);
        let mut stream = TcpStream::from_stream_with_receiver(tcp, server_addr, outbound_messages);

        // The peer never reads, so these fill the socket buffers and block the write.
        for _ in 0..512 {
            sender
                .send(SerialMessage::new(vec![0; 60_000], server_addr))
                .unwrap();
        }
        peer.write_all(&[0, 3, 1, 2, 3]).await.unwrap();

        let message = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("reading stalled behind a blocked write")
            .unwrap()
            .unwrap();
        assert_eq!(message.bytes(), [1, 2, 3]);
    }

    #[tokio::test]
    async fn test_tcp_stream_finishes_writing_after_peer_closes() {
        subscribe();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();

        let tcp = TokioRuntimeProvider::new()
            .connect_tcp(server_addr, None, None)
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let (mut stream, mut sender) = TcpStream::from_stream(tcp, server_addr);

        let (mut peer_read, mut peer_write) = peer.into_split();
        peer_write.shutdown().await.unwrap();
        let message = vec![7; 60_000];
        sender
            .send(SerialMessage::new(message.clone(), server_addr))
            .unwrap();

        let reader = tokio::spawn(async move {
            let mut buf = Vec::new();
            peer_read.read_to_end(&mut buf).await.unwrap();
            buf
        });

        let end = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("stream did not end");
        assert!(end.is_none());
        drop(stream);

        let received = reader.await.unwrap();
        assert_eq!(received[..2], (message.len() as u16).to_be_bytes());
        assert_eq!(received[2..], message[..]);
    }
}

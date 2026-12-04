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
use std::io;

use futures_util::{Sink, Stream, future::poll_fn, ready};

use crate::runtime::DnsTcpStream;

/// The most bytes of a message body read at once, so the buffer grows as bytes arrive.
const READ_CHUNK: usize = 4096;

/// A connection that sends and receives length-prefixed DNS messages (client or server).
///
/// Messages are read through [`Stream`] and written through [`Sink`]. All state lives in the
/// struct, so a cancelled read or write resumes where it left off.
#[must_use = "futures do nothing unless polled"]
pub struct TcpStream<S: DnsTcpStream> {
    socket: S,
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
    peer_addr: SocketAddr,
}

impl<S: DnsTcpStream> TcpStream<S> {
    /// Wraps an established connection.
    ///
    /// # Arguments
    ///
    /// * `stream` - the established IO stream for communication
    /// * `peer_addr` - address of the remote peer
    pub fn from_stream(stream: S, peer_addr: SocketAddr) -> Self {
        Self {
            socket: stream,
            len_buf: [0; 2],
            len_read: 0,
            body: Vec::new(),
            write_buf: Vec::new(),
            written: 0,
            peer_addr,
        }
    }

    /// Returns the address of the peer connection.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Waits until the next message has started to arrive.
    ///
    /// Returns `false` if the peer closed the connection before it did. This tells how long the
    /// connection has been idle apart from how long a message takes to arrive.
    pub fn poll_wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.len_read == 0 {
            let socket = Pin::new(&mut self.socket);
            self.len_read = ready!(socket.poll_read(cx, &mut self.len_buf))?;
        }

        Poll::Ready(Ok(self.len_read > 0))
    }

    /// Waits until the next message has started to arrive; see [`Self::poll_wait()`].
    pub async fn wait(&mut self) -> io::Result<bool> {
        poll_fn(|cx| self.poll_wait(cx)).await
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
}

impl<S: DnsTcpStream> Stream for TcpStream<S> {
    type Item = io::Result<Vec<u8>>;

    /// Reads the next message, or returns `None` if the peer closed the connection between
    /// messages.
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            if this.len_read < this.len_buf.len() {
                let socket = Pin::new(&mut this.socket);
                let read = ready!(socket.poll_read(cx, &mut this.len_buf[this.len_read..]))?;
                if read == 0 {
                    return Poll::Ready(match this.len_read {
                        0 => None,
                        _ => Some(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "closed while reading length",
                        ))),
                    });
                }
                this.len_read += read;
                continue;
            }

            let len = usize::from(u16::from_be_bytes(this.len_buf));
            let start = this.body.len();
            if start == len {
                this.len_read = 0;
                return Poll::Ready(Some(Ok(mem::take(&mut this.body))));
            }

            this.body.resize(len.min(start + READ_CHUNK), 0);
            let result = Pin::new(&mut this.socket).poll_read(cx, &mut this.body[start..]);
            let read = match &result {
                Poll::Ready(Ok(read)) => *read,
                _ => 0,
            };
            this.body.truncate(start + read);
            if ready!(result)? == 0 {
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "closed while reading message",
                ))));
            }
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
    use std::io;

    use futures_util::{SinkExt, StreamExt};
    use test_support::subscribe;
    use tokio::io::AsyncWriteExt;

    use super::TcpStream;
    use crate::runtime::{RuntimeProvider, TokioRuntimeProvider};
    use crate::tcp::tests::tcp_stream_test;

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
        let mut stream = TcpStream::from_stream(tcp, server_addr);

        // 65536 bytes would wrap to a length prefix of 0
        let oversized = vec![0; usize::from(u16::MAX) + 1];
        let error = stream.send(oversized).await.unwrap_err();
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
        let mut stream = TcpStream::from_stream(tcp, server_addr);

        peer.write_all(&[0, 0, 0, 1, 7]).await.unwrap();
        let empty = stream.next().await.unwrap().unwrap();
        assert!(empty.is_empty());
        let message = stream.next().await.unwrap().unwrap();
        assert_eq!(message, [7]);
    }
}

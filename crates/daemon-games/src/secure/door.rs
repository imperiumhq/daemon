use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::connect_info::Connected;
use axum::serve::{IncomingStream, Listener};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::warn;

use super::queue::{Queue, Seat};

const HANDSHAKE: u8 = 0x16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub address: SocketAddr,
    pub tls: bool,
}

impl Peer {
    pub fn private(&self) -> bool {
        self.tls || self.address.ip().to_canonical().is_loopback()
    }
}

enum Wire {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

#[derive(Default)]
struct Head {
    text: bool,
    line: bool,
}

impl Head {
    fn ends_in(&mut self, bytes: &[u8]) -> bool {
        for byte in bytes {
            match byte {
                b'\n' if self.text && !self.line => return true,
                b'\n' => self.line = false,
                b'\r' => {}
                _ => (self.text, self.line) = (true, true),
            }
        }
        false
    }
}

pub struct Line {
    wire: Wire,
    waiting: Option<(Seat, Head)>,
}

impl AsyncRead for Line {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if let Some((seat, _)) = &mut me.waiting
            && seat.poll_over(cx).is_ready()
        {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let before = buf.filled().len();
        let read = match &mut me.wire {
            Wire::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Wire::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        };
        if let Some((_, head)) = &mut me.waiting
            && head.ends_in(&buf.filled()[before..])
        {
            me.waiting = None;
        }
        read
    }
}

impl AsyncWrite for Line {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().wire {
            Wire::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Wire::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().wire {
            Wire::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Wire::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().wire {
            Wire::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Wire::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().wire {
            Wire::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Wire::Tls(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.wire {
            Wire::Plain(stream) => stream.is_write_vectored(),
            Wire::Tls(stream) => stream.is_write_vectored(),
        }
    }
}

pub struct Door {
    here: SocketAddr,
    guests: mpsc::Receiver<(Line, Peer)>,
    work: JoinHandle<()>,
}

impl Drop for Door {
    fn drop(&mut self) {
        self.work.abort();
    }
}

async fn greet(
    stream: TcpStream,
    address: SocketAddr,
    acceptor: Option<TlsAcceptor>,
) -> Option<(Wire, Peer)> {
    let mut first = [0u8; 1];
    if stream.peek(&mut first).await.ok()? == 0 {
        return None;
    }
    let peer = |tls| Peer { address, tls };
    match acceptor.filter(|_| first[0] == HANDSHAKE) {
        Some(acceptor) => {
            let stream = acceptor.accept(stream).await.ok()?;
            Some((Wire::Tls(Box::new(stream)), peer(true)))
        }
        None => Some((Wire::Plain(stream), peer(false))),
    }
}

async fn run(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    guests: mpsc::Sender<(Line, Peer)>,
    queue: Queue,
) {
    loop {
        let (stream, address) = match listener.accept().await {
            Ok(found) => found,
            Err(e) => {
                use io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
                if !matches!(
                    e.kind(),
                    ConnectionAborted | ConnectionRefused | ConnectionReset
                ) {
                    warn!(error = %e, "couldn't take a connection");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                continue;
            }
        };
        let mut seat = queue.sit(address.ip());
        let (acceptor, guests) = (acceptor.clone(), guests.clone());
        tokio::spawn(async move {
            let greeted = tokio::select! {
                () = seat.over() => return,
                greeted = greet(stream, address, acceptor) => greeted,
            };
            if let Some((wire, peer)) = greeted {
                let waiting = Some((seat, Head::default()));
                let _ = guests.send((Line { wire, waiting }, peer)).await;
            }
        });
    }
}

impl Door {
    pub fn new(listener: TcpListener, tls: Option<Arc<ServerConfig>>) -> io::Result<Self> {
        Door::with(listener, tls, Queue::default())
    }

    pub(super) fn with(
        listener: TcpListener,
        tls: Option<Arc<ServerConfig>>,
        queue: Queue,
    ) -> io::Result<Self> {
        let here = listener.local_addr()?;
        let (send, guests) = mpsc::channel(64);
        let work = tokio::spawn(run(listener, tls.map(TlsAcceptor::from), send, queue));
        Ok(Door { here, guests, work })
    }
}

impl Listener for Door {
    type Io = Line;
    type Addr = Peer;

    async fn accept(&mut self) -> (Line, Peer) {
        match self.guests.recv().await {
            Some(guest) => guest,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Peer> {
        Ok(Peer {
            address: self.here,
            tls: false,
        })
    }
}

impl Connected<IncomingStream<'_, Door>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Door>) -> Self {
        *stream.remote_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_head_ends_at_the_first_empty_line_after_some_text() {
        let ends = |parts: &[&str]| {
            let mut head = Head::default();
            parts.iter().any(|part| head.ends_in(part.as_bytes()))
        };
        assert!(ends(&["GET / HTTP/1.1\r\nHost: a\r\n\r\n"]));
        assert!(ends(&["GET / HTTP/1.1\nHost: a\n\n"]));
        assert!(ends(&["GET / HTTP/1.1\r", "\n", "\r", "\nrest"]));
        assert!(ends(&["\r\nGET / HTTP/1.1\r\n\r\n"]));
        for open in ["", "\r\n\r\n\n\n", "G", "GET / HTTP/1.1\r\nHost: a\r\n"] {
            assert!(!ends(&[open]), "{open:?}");
        }
    }

    #[test]
    fn only_tls_and_this_machine_are_private() {
        let peer = |address: &str, tls| Peer {
            address: address.parse().unwrap(),
            tls,
        };
        assert!(peer("127.0.0.1:1", false).private());
        assert!(peer("[::1]:1", false).private());
        assert!(peer("[::ffff:127.0.0.1]:1", false).private());
        assert!(peer("203.0.113.9:1", true).private());
        for address in ["203.0.113.9:1", "10.0.0.2:1", "172.17.0.2:1", "[fd00::1]:1"] {
            assert!(!peer(address, false).private());
        }
    }
}

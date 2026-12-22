//! Safe RAII wrappers around [`polling::Poller`] (`epoll` on Linux, `kqueue`
//! on macOS, `wepoll`/AFD IOCP on Windows).
//!
//! `polling` requires every registered socket to be deleted from the poller
//! before its underlying OS descriptor is closed. [`PolledStream`] and
//! [`PolledUdpPath`] own the socket (or `Arc<UdpPath>`) and delete it in
//! `Drop` before the owned descriptor is dropped.

use std::cell::Cell;
use std::io;
use std::net::TcpStream;
use std::sync::Arc;

use polling::{Event, PollMode, Poller};

use crate::net::UdpPath;

pub(crate) struct PolledStream {
    poller: Arc<Poller>,
    stream: Option<TcpStream>,
    key: usize,
    idle: Cell<bool>,
}

impl PolledStream {
    pub(crate) fn new(
        poller: Arc<Poller>,
        stream: TcpStream,
        key: usize,
        readable: bool,
        writable: bool,
    ) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        // SAFETY: `Self` owns `stream` and deletes it from `poller` in `Drop`
        // (or `into_inner`) before `stream` is dropped and its OS handle is closed.
        unsafe {
            poller.add(&stream, Event::new(key, readable, writable))?;
        }
        Ok(Self {
            poller,
            stream: Some(stream),
            key,
            idle: Cell::new(!readable && !writable),
        })
    }

    pub(crate) fn get(&self) -> &TcpStream {
        self.stream
            .as_ref()
            .expect("PolledStream always holds a stream until consumed")
    }

    pub(crate) fn rearm(&self, readable: bool, writable: bool) -> io::Result<()> {
        // epoll reports errors and hangups even with no interest, so arming an
        // idle socket again after each event would spin the reactor.
        let idle = !readable && !writable;
        if self.idle.replace(idle) && idle {
            return Ok(());
        }
        self.poller
            .modify(self.get(), Event::new(self.key, readable, writable))
    }

    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "used by Linux active-open TCP connector")
    )]
    pub(crate) fn into_inner(mut self) -> TcpStream {
        let stream = self
            .stream
            .take()
            .expect("PolledStream always holds a stream until consumed");
        let _ = self.poller.delete(&stream);
        stream
    }
}

impl Drop for PolledStream {
    fn drop(&mut self) {
        if let Some(stream) = &self.stream {
            let _ = self.poller.delete(stream);
        }
    }
}

/// Reports a socket for as long as it has datagrams, so a reader that stops at
/// its budget needs no further call to be told again.
pub(crate) struct PolledUdpPath {
    poller: Arc<Poller>,
    path: Arc<UdpPath>,
}

impl PolledUdpPath {
    pub(crate) fn new(
        poller: Arc<Poller>,
        path: Arc<UdpPath>,
        key_v4: usize,
        key_v6: usize,
    ) -> io::Result<Option<Self>> {
        path.set_nonblocking(true)?;
        let (v4, v6) = path.recv_sockets();
        if v4.is_none() && v6.is_none() {
            return Ok(None);
        }
        if let Some(sock) = v4 {
            // SAFETY: `path` keeps `sock` alive until after `Self::drop`
            // removes every registered socket from `poller`.
            unsafe {
                poller.add_with_mode(sock, Event::readable(key_v4), PollMode::Level)?;
            }
        }
        if let Some(sock) = v6 {
            // SAFETY: Same ownership guarantee; if adding `v6` fails, clean up
            // `v4` immediately before returning.
            let added =
                unsafe { poller.add_with_mode(sock, Event::readable(key_v6), PollMode::Level) };
            if let Err(err) = added {
                if let Some(sock_v4) = v4 {
                    let _ = poller.delete(sock_v4);
                }
                return Err(err);
            }
        }
        Ok(Some(Self { poller, path }))
    }

    pub(crate) fn path(&self) -> &Arc<UdpPath> {
        &self.path
    }
}

impl Drop for PolledUdpPath {
    fn drop(&mut self) {
        let (v4, v6) = self.path.recv_sockets();
        for sock in v4.into_iter().chain(v6) {
            let _ = self.poller.delete(sock);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::time::Duration;

    use polling::Events;

    use super::*;
    use crate::net::{Dialer, DirectDialer, Target};

    #[test]
    fn a_udp_path_is_reported_until_it_is_drained() {
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sender_address = sender.local_addr().unwrap();
        let path = DirectDialer::default()
            .udp_for(&Target::socket(sender_address), Duration::from_secs(1))
            .unwrap();
        let path = Arc::new(path);
        let port = path.recv_sockets().0.unwrap().local_addr().unwrap().port();
        let poller = Arc::new(Poller::new().unwrap());
        let polled = PolledUdpPath::new(Arc::clone(&poller), path, 2, 3)
            .unwrap()
            .unwrap();
        let mut events = Events::new();
        let mut ready = |timeout| {
            events.clear();
            poller
                .wait(&mut events, Some(Duration::from_millis(timeout)))
                .unwrap();
            events.iter().map(|event| event.key).collect::<Vec<_>>()
        };
        let mut buffer = [0; 8];
        for round in 0..3 {
            for _ in 0..2 {
                sender
                    .send_to(b"data", SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
                    .unwrap();
            }
            for left in (0..2).rev() {
                assert_eq!(ready(2000), [2], "round {round}, {left} left");
                polled.path().recv_ready(false, &mut buffer).unwrap();
            }
            assert!(ready(20).is_empty(), "round {round}");
        }
        drop(polled);
    }
}

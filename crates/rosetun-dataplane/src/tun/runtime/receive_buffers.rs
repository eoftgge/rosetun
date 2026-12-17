use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};

use socket2::SockRef;

const RECEIVE_BYTES: usize = 256 * 1024;
// Two local sockets per relay, at most 32 MiB of requested receive capacity.
const MAX_RELAYS: usize = 64;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

pub(super) struct Reservation(&'static AtomicUsize);

impl Reservation {
    fn acquire(active: &'static AtomicUsize) -> Option<Self> {
        active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < MAX_RELAYS).then_some(count + 1)
            })
            .ok()
            .map(|_| Self(active))
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn grow(stream: &TcpStream) -> bool {
    let socket = SockRef::from(stream);
    socket
        .recv_buffer_size()
        .is_ok_and(|size| size < RECEIVE_BYTES)
        && socket.set_recv_buffer_size(RECEIVE_BYTES).is_ok()
}

pub(super) fn tune(client: &TcpStream, upstream: &TcpStream) -> Option<Reservation> {
    let reservation = Reservation::acquire(&ACTIVE)?;
    let client_grew = grow(client);
    // Leave receive window tuning to Windows on remote connections.
    let upstream_grew = upstream
        .peer_addr()
        .is_ok_and(|peer| peer.ip().is_loopback())
        && grow(upstream);
    (client_grew || upstream_grew).then_some(reservation)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;

    #[test]
    fn capacity_returns_when_the_relay_guard_drops() {
        static TEST_ACTIVE: AtomicUsize = AtomicUsize::new(0);
        let mut guards: Vec<_> = (0..MAX_RELAYS)
            .map(|_| Reservation::acquire(&TEST_ACTIVE).unwrap())
            .collect();
        assert!(Reservation::acquire(&TEST_ACTIVE).is_none());
        drop(guards.pop());
        assert!(Reservation::acquire(&TEST_ACTIVE).is_some());
        drop(guards);
        assert_eq!(TEST_ACTIVE.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn grows_both_local_sockets_without_shrinking_larger_buffers() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let upstream = listener.accept().unwrap().0;
        for stream in [&client, &upstream] {
            SockRef::from(stream)
                .set_recv_buffer_size(64 * 1024)
                .unwrap();
        }
        let _guard = tune(&client, &upstream).unwrap();
        for stream in [&client, &upstream] {
            let socket = SockRef::from(stream);
            assert!(socket.recv_buffer_size().unwrap() >= RECEIVE_BYTES);
            socket.set_recv_buffer_size(RECEIVE_BYTES * 2).unwrap();
            assert!(!grow(stream));
            assert!(socket.recv_buffer_size().unwrap() >= RECEIVE_BYTES * 2);
        }
        assert!(tune(&client, &upstream).is_none());
    }
}

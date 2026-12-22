//! Larger kernel buffers for outbound UDP sockets. One thread reads every
//! tunnel socket, so a burst has to fit in the kernel until its turn comes.

use std::net::UdpSocket;
use std::sync::atomic::{AtomicUsize, Ordering};

use socket2::SockRef;

const RECEIVE_BYTES: usize = 1024 * 1024;
const SEND_BYTES: usize = 256 * 1024;
/// Bounds the kernel memory the enlarged sockets can pin; later paths keep
/// the system defaults.
const MAX_PATHS: usize = 128;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

pub(crate) struct Reservation(&'static AtomicUsize);

impl Reservation {
    fn acquire(active: &'static AtomicUsize) -> Option<Self> {
        active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < MAX_PATHS).then_some(count + 1)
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

/// Best effort: the system may cap or refuse the requested sizes.
fn grow(socket: &UdpSocket) {
    let socket = SockRef::from(socket);
    if socket
        .recv_buffer_size()
        .is_ok_and(|size| size < RECEIVE_BYTES)
    {
        let _ = socket.set_recv_buffer_size(RECEIVE_BYTES);
    }
    if socket
        .send_buffer_size()
        .is_ok_and(|size| size < SEND_BYTES)
    {
        let _ = socket.set_send_buffer_size(SEND_BYTES);
    }
}

/// Enlarges the sockets of one path. The path keeps the reservation for as
/// long as its sockets are open.
pub(crate) fn tune<'a>(sockets: impl IntoIterator<Item = &'a UdpSocket>) -> Option<Reservation> {
    let reservation = Reservation::acquire(&ACTIVE)?;
    sockets.into_iter().for_each(grow);
    Some(reservation)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn a_reservation_returns_when_it_drops() {
        static TEST_ACTIVE: AtomicUsize = AtomicUsize::new(0);
        let mut held: Vec<_> = (0..MAX_PATHS)
            .map(|_| Reservation::acquire(&TEST_ACTIVE).unwrap())
            .collect();
        assert!(Reservation::acquire(&TEST_ACTIVE).is_none());
        drop(held.pop());
        assert!(Reservation::acquire(&TEST_ACTIVE).is_some());
        drop(held);
        assert_eq!(TEST_ACTIVE.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn growing_never_shrinks_a_buffer() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sizes = || {
            let socket = SockRef::from(&socket);
            (
                socket.recv_buffer_size().unwrap(),
                socket.send_buffer_size().unwrap(),
            )
        };
        let before = sizes();
        grow(&socket);
        let grown = sizes();
        assert!(grown.0 >= before.0 && grown.1 >= before.1);
        // Other systems may cap the request.
        #[cfg(windows)]
        assert!(grown.0 >= RECEIVE_BYTES && grown.1 >= SEND_BYTES);
        grow(&socket);
        assert_eq!(sizes(), grown);
    }
}

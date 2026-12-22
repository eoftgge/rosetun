use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use polling::{Events, Poller};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::{MAX_TCP_HANDSHAKES, PACKET_BUDGET};
use crate::poller::PolledStream;

const ACTIVE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PENDING_ACTIVE_TCP: usize = MAX_TCP_HANDSHAKES * 2;

struct PendingActiveTcp {
    polled: PolledStream,
    peer: SocketAddr,
    opened: Instant,
}

/// Manages per-flow non-blocking outbound `connect()` handshakes on Linux so
/// redirected client SYNs complete RFC 793 simultaneous open against an
/// existing `nf_conntrack` `SYN_SENT` entry and pass `INPUT DROP` host
/// firewalls (`ufw`, `firewalld`, etc.) without manual firewall rules.
pub(super) struct ActiveTcpConnector {
    poller: Arc<Poller>,
    events: Events,
    pending: HashMap<usize, PendingActiveTcp>,
    next_key: usize,
    last_sweep: Instant,
}

impl ActiveTcpConnector {
    pub(super) fn new() -> io::Result<Self> {
        let capacity = NonZeroUsize::new(PACKET_BUDGET).expect("PACKET_BUDGET is non-zero");
        Ok(Self {
            poller: Arc::new(Poller::new()?),
            events: Events::with_capacity(capacity),
            pending: HashMap::new(),
            next_key: 1,
            last_sweep: Instant::now(),
        })
    }

    pub(super) fn connect(
        &mut self,
        local_ip: IpAddr,
        peer: SocketAddr,
        now: Instant,
    ) -> Option<SocketAddr> {
        if self.pending.len() >= MAX_PENDING_ACTIVE_TCP {
            return None;
        }
        let domain = if peer.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).ok()?;
        socket.set_nonblocking(true).ok()?;
        socket
            .bind(&SockAddr::from(SocketAddr::new(local_ip, 0)))
            .ok()?;
        let local = socket.local_addr().ok()?.as_socket()?;
        match socket.connect(&SockAddr::from(peer)) {
            Ok(()) => {}
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(error) => {
                tracing::debug!(kind = ?error.kind(), "native active TCP connect failed");
                return None;
            }
        }
        let mut key = self.next_key;
        while self.pending.contains_key(&key) {
            key = key.wrapping_add(1).max(1);
        }
        self.next_key = key.wrapping_add(1).max(1);
        let stream: TcpStream = socket.into();
        stream.set_nodelay(true).ok();
        let polled = PolledStream::new(Arc::clone(&self.poller), stream, key, false, true).ok()?;
        self.pending.insert(
            key,
            PendingActiveTcp {
                polled,
                peer,
                opened: now,
            },
        );
        Some(local)
    }

    pub(super) fn drain_ready(
        &mut self,
        now: Instant,
        ready: &mut Vec<(TcpStream, SocketAddr)>,
        failed: &mut Vec<SocketAddr>,
    ) {
        if now.saturating_duration_since(self.last_sweep) >= Duration::from_secs(1) {
            self.last_sweep = now;
            let expired: Vec<usize> = self
                .pending
                .iter()
                .filter(|(_, entry)| {
                    now.saturating_duration_since(entry.opened) >= ACTIVE_CONNECT_TIMEOUT
                })
                .map(|(&key, _)| key)
                .collect();
            for key in expired {
                if let Some(entry) = self.pending.remove(&key) {
                    failed.push(entry.peer);
                }
            }
        }
        if self.pending.is_empty() {
            return;
        }
        self.events.clear();
        if self
            .poller
            .wait(&mut self.events, Some(Duration::ZERO))
            .is_err()
        {
            return;
        }
        let keys: Vec<usize> = self
            .events
            .iter()
            .take(PACKET_BUDGET)
            .map(|event| event.key)
            .collect();
        for key in keys {
            let Some(entry) = self.pending.remove(&key) else {
                continue;
            };
            let stream = entry.polled.into_inner();
            match stream.take_error() {
                Ok(None) => ready.push((stream, entry.peer)),
                Ok(Some(_)) | Err(_) => failed.push(entry.peer),
            }
        }
    }
}

//! SOCKS5 UDP ASSOCIATE relay: per-destination routing, QUIC sniffing of the
//! first datagrams, byte counting and connection-table close support.

use std::collections::HashMap;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rosetun_config::ConnectionNetwork;

use super::router::Router;
use super::server::report_unstarted_client;
use super::socks;
use crate::conntable::{Counters, Registration};
use crate::net::{Host, Target, UdpPath, write_address};
use crate::sniff::{Offer, QuicHolds};

const MAX_UDP_PACKET: usize = 65_507;
const MAX_FLOWS_PER_ASSOCIATION: usize = 64;
const POLL_INTERVAL: Duration = Duration::from_millis(100);

enum FlowEntry {
    Active(ActiveFlow),
    Blocked(Instant),
}

impl FlowEntry {
    fn live(&self, now: Instant, started: Instant, idle: Duration) -> bool {
        match self {
            Self::Active(flow) => {
                let last = Duration::from_millis(flow.last_active_ms.load(Ordering::Relaxed));
                now.saturating_duration_since(started).saturating_sub(last) <= idle
                    && !flow.registration.is_closed()
                    && !flow.stop.load(Ordering::Acquire)
            }
            Self::Blocked(since) => now.saturating_duration_since(*since) < idle,
        }
    }

    fn send(&mut self, payload: &[u8], target: &Target, started: Instant, frame: &mut Vec<u8>) {
        match self {
            Self::Active(flow) => {
                flow.last_active_ms
                    .store(elapsed_ms(started), Ordering::Relaxed);
                if flow
                    .path
                    .send_to_with_buffer(payload, target, frame)
                    .is_ok()
                {
                    flow.counters.add_up(payload.len() as u64);
                }
            }
            // A refused flow stays refused while it keeps sending.
            Self::Blocked(since) => *since = Instant::now(),
        }
    }
}

struct ActiveFlow {
    path: UdpPath,
    registration: Registration,
    counters: Counters,
    last_active_ms: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl Drop for ActiveFlow {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// Runs one SOCKS5 UDP association until the TCP control connection closes
/// or `shutdown` is set.
pub(crate) fn associate(
    router: &Router,
    mut control: TcpStream,
    bind_ip: IpAddr,
    peer_ip: IpAddr,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let client_socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))?;
    let local_addr = client_socket.local_addr()?;
    socks::write_reply(&mut control, 0x00, local_addr)?;

    // The watcher must poll: on Windows a shutdown from this side does not
    // wake a pending read.
    control.set_read_timeout(Some(POLL_INTERVAL))?;
    control.set_write_timeout(None).ok();
    client_socket.set_read_timeout(Some(POLL_INTERVAL))?;

    let started = Instant::now();
    let idle = router.config().udp_idle;
    let idle_ms = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX);
    let assoc_closed = Arc::new(AtomicBool::new(false));
    let client_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    let watcher_control = control.try_clone()?;
    let watcher_closed = Arc::clone(&assoc_closed);

    thread::scope(|scope| {
        let watcher = thread::Builder::new()
            .name("dataplane-udp-ctrl".to_owned())
            .spawn_scoped(scope, move || {
                let mut control = watcher_control;
                let mut byte = [0u8; 16];
                while !watcher_closed.load(Ordering::Acquire) && !shutdown.load(Ordering::Acquire) {
                    match control.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => break,
                    }
                }
                watcher_closed.store(true, Ordering::Release);
            });
        // Without the watcher nothing would notice that the client left.
        if let Err(error) = watcher {
            report_unstarted_client(&error);
            control.shutdown(Shutdown::Both).ok();
            return Err(error);
        }

        let mut flows: HashMap<Target, FlowEntry> = HashMap::new();
        let mut holds: QuicHolds<Target> = QuicHolds::default();
        let mut buffer = vec![0u8; MAX_UDP_PACKET];
        let mut generation = router.generation();
        let mut frame = Vec::new();
        let mut last_prune = started;

        while !assoc_closed.load(Ordering::Acquire) && !shutdown.load(Ordering::Acquire) {
            if last_prune.elapsed() >= POLL_INTERVAL {
                last_prune = Instant::now();
                flows.retain(|_, entry| entry.live(last_prune, started, idle));
            }

            for (target, datagrams) in holds.take_expired(Instant::now()) {
                if flows.len() >= MAX_FLOWS_PER_ASSOCIATION {
                    continue;
                }
                let Some(mut entry) = open_flow(
                    scope,
                    router,
                    &target,
                    None,
                    &client_socket,
                    &client_peer,
                    &assoc_closed,
                    shutdown,
                    started,
                    idle_ms,
                ) else {
                    continue;
                };
                for datagram in &datagrams {
                    entry.send(datagram, &target, started, &mut frame);
                }
                flows.insert(target, entry);
            }

            let (length, from) = match client_socket.recv_from(&mut buffer) {
                Ok(pair) => pair,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                            // Windows reports here that an earlier reply hit a
                            // closed port. The socket is still good.
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            };

            // Only accept datagrams from the peer that opened the control socket.
            if from.ip().to_canonical() != peer_ip.to_canonical() {
                continue;
            }
            *client_peer.lock().unwrap_or_else(PoisonError::into_inner) = Some(from);

            let Some((target, header_len)) = parse_client_datagram(&buffer[..length]) else {
                continue;
            };
            let payload = &buffer[header_len..length];

            // Apply invalidates both cached denials and the old outbound sockets.
            let current = router.generation();
            if current != generation {
                flows.clear();
                generation = current;
            }
            if let Some(entry) = flows.get_mut(&target) {
                if entry.live(Instant::now(), started, idle) {
                    if generation == router.generation() {
                        entry.send(payload, &target, started, &mut frame);
                    }
                    continue;
                }
                flows.remove(&target);
            }
            if flows.len() >= MAX_FLOWS_PER_ASSOCIATION {
                continue;
            }
            let (sniffed, earlier) =
                if router.sniffing().is_some() && matches!(target.host, Host::Ip(_)) {
                    match holds.offer(&target, payload, Instant::now()) {
                        Offer::Held => continue,
                        Offer::Release { domain, earlier } => (domain, earlier),
                    }
                } else {
                    (None, Vec::new())
                };
            let Some(mut entry) = open_flow(
                scope,
                router,
                &target,
                sniffed.as_deref(),
                &client_socket,
                &client_peer,
                &assoc_closed,
                shutdown,
                started,
                idle_ms,
            ) else {
                continue;
            };
            if generation == router.generation() {
                for datagram in earlier.iter().map(Vec::as_slice).chain([payload]) {
                    entry.send(datagram, &target, started, &mut frame);
                }
            }
            flows.insert(target, entry);
        }

        assoc_closed.store(true, Ordering::Release);
        control.shutdown(Shutdown::Both).ok();
        Ok(())
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "scoped worker borrows the association's shared state without boxing"
)]
fn open_flow<'scope, 'env>(
    scope: &'scope thread::Scope<'scope, 'env>,
    router: &'env Router,
    target: &Target,
    sniffed: Option<&str>,
    client_socket: &UdpSocket,
    client_peer: &Arc<Mutex<Option<SocketAddr>>>,
    assoc_closed: &Arc<AtomicBool>,
    shutdown: &'env AtomicBool,
    started: Instant,
    idle_ms: u64,
) -> Option<FlowEntry> {
    let generation = router.generation();
    let (verdict, domain, outbounds) = router.decide(target, sniffed, ConnectionNetwork::Udp);
    let Some((dialer, route)) = outbounds.select(&verdict) else {
        return Some(FlowEntry::Blocked(Instant::now()));
    };
    let path = dialer
        .udp_for(target, router.config().connect_timeout)
        .ok()?;
    path.set_read_timeout(Some(POLL_INTERVAL)).ok()?;
    let reply_path = path.try_clone().ok()?;
    let reply_client = client_socket.try_clone().ok()?;

    let registration = router
        .table()
        .register(Router::meta(
            target,
            domain.as_deref(),
            route,
            ConnectionNetwork::Udp,
        ))
        .ok()?;
    let counters = registration.counters();
    let reply_counters = counters.clone();
    let last_active_ms = Arc::new(AtomicU64::new(elapsed_ms(started)));
    let reply_active = Arc::clone(&last_active_ms);
    let stop = Arc::new(AtomicBool::new(false));
    let reply_stop = Arc::clone(&stop);
    let reply_assoc_closed = Arc::clone(assoc_closed);
    let reply_peer = Arc::clone(client_peer);
    let fallback_target = target.clone();

    thread::Builder::new()
        .name("dataplane-udp-flow".to_owned())
        .spawn_scoped(scope, move || {
            let mut buffer = vec![0u8; MAX_UDP_PACKET];
            let mut scratch = Vec::new();
            let mut frame = Vec::new();
            while !reply_stop.load(Ordering::Acquire)
                && !reply_assoc_closed.load(Ordering::Acquire)
                && !shutdown.load(Ordering::Acquire)
                && !reply_counters.is_closed()
                && generation == router.generation()
            {
                let now_ms = elapsed_ms(started);
                let last = reply_active.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last) > idle_ms {
                    break;
                }
                match reply_path.recv_from_into(&mut buffer, &mut scratch) {
                    Ok((length, origin)) => {
                        if generation != router.generation() || reply_stop.load(Ordering::Acquire) {
                            break;
                        }
                        reply_active.store(elapsed_ms(started), Ordering::Relaxed);
                        let peer = *reply_peer.lock().unwrap_or_else(PoisonError::into_inner);
                        let Some(peer) = peer else {
                            continue;
                        };
                        let source = origin.map_or_else(|| fallback_target.clone(), Target::socket);
                        frame.clear();
                        frame.reserve(length + 24);
                        frame.extend_from_slice(&[0, 0, 0]);
                        if write_address(&mut frame, &source).is_err() {
                            continue;
                        }
                        frame.extend_from_slice(&buffer[..length]);
                        if reply_client.send_to(&frame, peer).is_ok() {
                            reply_counters.add_down(length as u64);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) => {}
                    // From a remote peer this is one unreachable port. From a
                    // worker's relay it means the association is gone.
                    Err(error)
                        if error.kind() == io::ErrorKind::ConnectionReset
                            && !reply_path.is_relayed() => {}
                    Err(_) => break,
                }
            }
            reply_stop.store(true, Ordering::Release);
        })
        .ok()?;

    Some(FlowEntry::Active(ActiveFlow {
        path,
        registration,
        counters,
        last_active_ms,
        stop,
    }))
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Parses a SOCKS5 UDP request header into `(Target, header_len)`.
/// Fragmented frames (`FRAG != 0`) are dropped.
pub(crate) fn parse_client_datagram(frame: &[u8]) -> Option<(Target, usize)> {
    if frame.len() < 4 || frame[0] != 0 || frame[1] != 0 || frame[2] != 0 {
        return None;
    }
    match frame[3] {
        0x01 => {
            let octets: [u8; 4] = frame.get(4..8)?.try_into().ok()?;
            let port = u16::from_be_bytes(frame.get(8..10)?.try_into().ok()?);
            Some((Target::ip(IpAddr::V4(Ipv4Addr::from(octets)), port), 10))
        }
        0x04 => {
            let octets: [u8; 16] = frame.get(4..20)?.try_into().ok()?;
            let port = u16::from_be_bytes(frame.get(20..22)?.try_into().ok()?);
            Some((Target::ip(IpAddr::V6(Ipv6Addr::from(octets)), port), 22))
        }
        0x03 => {
            let length = usize::from(*frame.get(4)?);
            if length == 0 {
                return None;
            }
            let name_bytes = frame.get(5..5 + length)?;
            let name = std::str::from_utf8(name_bytes).ok()?;
            let host = crate::net::normalize_host(name)?;
            let port = u16::from_be_bytes(frame.get(5 + length..7 + length)?.try_into().ok()?);
            Some((Target { host, port }, 7 + length))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_datagram_header_parses_v4_v6_and_domain() {
        let mut frame = vec![0, 0, 0];
        write_address(&mut frame, &Target::domain("Example.COM", 443)).unwrap();
        frame.extend_from_slice(b"hello");
        let (target, offset) = parse_client_datagram(&frame).unwrap();
        assert_eq!(target, Target::domain("example.com", 443));
        assert_eq!(&frame[offset..], b"hello");

        let mut v4 = vec![0, 0, 0];
        write_address(&mut v4, &Target::ip("192.0.2.5".parse().unwrap(), 53)).unwrap();
        let (target, offset) = parse_client_datagram(&v4).unwrap();
        assert_eq!(target, Target::ip("192.0.2.5".parse().unwrap(), 53));
        assert_eq!(offset, 10);

        assert!(parse_client_datagram(&[0, 0, 1, 1, 192, 0, 2, 1, 0, 53]).is_none());
        assert!(parse_client_datagram(&[0, 0, 0, 3, 0, 0, 53]).is_none());

        // Trailing dots and IP literals inside ATYP=0x03 are normalized.
        let mut trailing = vec![0, 0, 0];
        write_address(&mut trailing, &Target::domain("Blocked.Example.COM.", 443)).unwrap();
        let (target, _) = parse_client_datagram(&trailing).unwrap();
        assert_eq!(target, Target::domain("blocked.example.com", 443));

        let mut ip_in_domain = vec![0, 0, 0];
        write_address(&mut ip_in_domain, &Target::domain("192.0.2.9", 53)).unwrap();
        let (target, _) = parse_client_datagram(&ip_in_domain).unwrap();
        assert_eq!(target, Target::ip("192.0.2.9".parse().unwrap(), 53));
    }
}

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use polling::{Events, Poller};
use rosetun_config::ConnectionNetwork;
use rosetun_engine::EngineRoute;

use super::super::{FullConeNat, MappingKey, PacketDevice, TcpFlow};
use super::policy::{Selected, TunnelPolicy};
use super::{FLOW_TIMEOUT, PACKET_BUDGET, WORKER_STACK_BYTES, target, write_reply_into};
use crate::conntable::{ConnectionMeta, ConnectionTable, Registration};
use crate::net::UdpPath;
use crate::poller::PolledUdpPath;
use crate::sniff::sniff_quic_datagram;

const UDP_IDLE: Duration = Duration::from_secs(60);
const UDP_REACTOR_TIMEOUT: Duration = Duration::from_millis(250);
const UDP_SWEEP_INTERVAL: Duration = Duration::from_millis(100);
pub(super) const UDP_MAPPINGS: usize = 512;
const UDP_PEERS: usize = 32;
const UDP_RECV_BUDGET: usize = 32;
const UDP_FLOW_CACHE_LIMIT: usize = 4096;
const UDP_RECLASSIFY_PACKETS: u8 = 8;
const UDP_BUFFER_POOL: usize = 64;
const UDP_POOL_MAX_CAPACITY: usize = 2048;

#[derive(Clone, PartialEq, Eq, Hash)]
struct UdpEgress {
    generation: u64,
    route: EngineRoute,
}

struct UdpMapping {
    id: u64,
    path: Arc<UdpPath>,
    peers: Arc<Mutex<HashMap<SocketAddr, Registration>>>,
    received: Arc<AtomicBool>,
    sent: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    reactor: UdpReactorHandle,
}

impl UdpMapping {
    fn take_activity(&mut self) -> bool {
        self.received.swap(false, Ordering::AcqRel) | self.sent.swap(false, Ordering::AcqRel)
    }
}

impl Drop for UdpMapping {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.reactor.remove(self.id);
    }
}

struct UdpSlot {
    id: u64,
    key: MappingKey<UdpEgress>,
    path: Arc<UdpPath>,
    peers: Arc<Mutex<HashMap<SocketAddr, Registration>>>,
    received: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
}

enum ReactorCommand {
    Add(UdpSlot),
    Remove(u64),
    Shutdown,
}

#[derive(Clone)]
struct UdpReactorHandle {
    commands: Arc<Mutex<VecDeque<ReactorCommand>>>,
    poller: Arc<Poller>,
}

impl UdpReactorHandle {
    fn push(&self, command: ReactorCommand) {
        self.commands
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(command);
        let _ = self.poller.notify();
    }

    fn add(&self, slot: UdpSlot) {
        self.push(ReactorCommand::Add(slot));
    }

    fn remove(&self, id: u64) {
        self.push(ReactorCommand::Remove(id));
    }

    fn shutdown(&self) {
        self.push(ReactorCommand::Shutdown);
    }
}

struct UdpReactor {
    handle: UdpReactorHandle,
    thread: Option<JoinHandle<()>>,
}

impl UdpReactor {
    fn start(
        device: Arc<dyn PacketDevice>,
        policy: Arc<TunnelPolicy>,
        table: ConnectionTable,
        stopped: Arc<AtomicBool>,
        mtu: usize,
    ) -> io::Result<Self> {
        let poller = Arc::new(Poller::new()?);
        let commands = Arc::new(Mutex::new(VecDeque::new()));
        let handle = UdpReactorHandle {
            commands: Arc::clone(&commands),
            poller: Arc::clone(&poller),
        };
        let thread = thread::Builder::new()
            .name("rosetun-tun-udp-in".into())
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || {
                run_udp_reactor(poller, commands, device, policy, table, stopped, mtu);
            })?;
        Ok(Self {
            handle,
            thread: Some(thread),
        })
    }

    fn shutdown(&mut self) {
        self.handle.shutdown();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) struct Datagram {
    pub(super) flow: TcpFlow,
    pub(super) payload: Vec<u8>,
}

/// Non-blocking pool of reusable UDP payload buffers between the TUN reader
/// and the UDP sender worker so steady-state gaming/QUIC traffic avoids
/// per-packet heap allocations.
#[derive(Default)]
pub(super) struct BufferPool(Mutex<Vec<Vec<u8>>>);

impl BufferPool {
    pub(super) fn take(&self, payload: &[u8]) -> Vec<u8> {
        if let Ok(mut pool) = self.0.try_lock()
            && let Some(mut buffer) = pool.pop()
        {
            buffer.clear();
            buffer.extend_from_slice(payload);
            return buffer;
        }
        payload.to_vec()
    }

    pub(super) fn put(&self, mut buffer: Vec<u8>) {
        if buffer.capacity() > UDP_POOL_MAX_CAPACITY {
            return;
        }
        if let Ok(mut pool) = self.0.try_lock()
            && pool.len() < UDP_BUFFER_POOL
        {
            buffer.clear();
            pool.push(buffer);
        }
    }
}

struct FastUdpEntry {
    generation: u64,
    path: Arc<UdpPath>,
    counters: crate::conntable::Counters,
    closed: Arc<AtomicBool>,
    sent: Arc<AtomicBool>,
}

/// Lock-free-on-hit table shared between `Pump` (single reader via `try_read`)
/// and `UdpPump` (writer on cold-path flow setup / sweeps). Lets steady-state
/// UDP flows (games, QUIC, voice) send directly from `Pump` without copying
/// into the `BufferPool`, queuing on `mpsc`, or waking a second thread.
#[derive(Default)]
pub(super) struct UdpFastPath(RwLock<HashMap<TcpFlow, FastUdpEntry>>);

impl UdpFastPath {
    pub(super) fn try_send(
        &self,
        flow: TcpFlow,
        payload: &[u8],
        generation: u64,
        frame: &mut Vec<u8>,
    ) -> bool {
        let Ok(guard) = self.0.try_read() else {
            return false;
        };
        let Some(entry) = guard.get(&flow) else {
            return false;
        };
        if entry.generation != generation
            || entry.closed.load(Ordering::Acquire)
            || entry.counters.is_closed()
        {
            return false;
        }
        let remote = target(flow.destination);
        if entry
            .path
            .send_to_with_buffer(payload, &remote, frame)
            .is_ok()
        {
            entry.counters.add_up(payload.len() as u64);
            entry.sent.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }

    fn insert(&self, flow: TcpFlow, entry: FastUdpEntry) {
        let mut guard = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= UDP_FLOW_CACHE_LIMIT {
            guard.retain(|_, cached| {
                cached.generation == entry.generation
                    && !cached.closed.load(Ordering::Acquire)
                    && !cached.counters.is_closed()
            });
        }
        if guard.len() < UDP_FLOW_CACHE_LIMIT {
            guard.insert(flow, entry);
        }
    }

    fn remove(&self, flow: &TcpFlow) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(flow);
    }

    fn clear(&self) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn retain_generation(&self, generation: u64) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, cached| {
                cached.generation == generation
                    && !cached.closed.load(Ordering::Acquire)
                    && !cached.counters.is_closed()
            });
    }
}

struct CachedUdpFlow {
    generation: u64,
    path: Arc<UdpPath>,
    peers: Arc<Mutex<HashMap<SocketAddr, Registration>>>,
    counters: crate::conntable::Counters,
    sent: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    mapping_key: MappingKey<UdpEgress>,
    last_touch: Instant,
    domain_known: bool,
    reclassify_budget: u8,
    published: bool,
    route: EngineRoute,
    process: Option<String>,
    conn_id: String,
}

pub(super) struct UdpPump {
    policy: Arc<TunnelPolicy>,
    pub(super) table: ConnectionTable,
    udp: FullConeNat<UdpEgress, UdpMapping>,
    flow_cache: HashMap<TcpFlow, CachedUdpFlow>,
    fast: Arc<UdpFastPath>,
    pool: Arc<BufferPool>,
    stopped: Arc<AtomicBool>,
    reactor: UdpReactor,
    next_mapping_id: u64,
    last_generation: u64,
    frame: Vec<u8>,
    last_sweep: Instant,
}

impl UdpPump {
    #[expect(
        clippy::too_many_arguments,
        reason = "internal constructor wiring shared runtime handles"
    )]
    pub(super) fn new(
        device: Arc<dyn PacketDevice>,
        policy: Arc<TunnelPolicy>,
        table: ConnectionTable,
        capacity: usize,
        fast: Arc<UdpFastPath>,
        pool: Arc<BufferPool>,
        stopped: Arc<AtomicBool>,
        mtu: usize,
    ) -> io::Result<Self> {
        let generation = policy.generation();
        let reactor = UdpReactor::start(
            device,
            Arc::clone(&policy),
            table.clone(),
            Arc::clone(&stopped),
            mtu,
        )?;
        Ok(Self {
            policy,
            table,
            udp: FullConeNat::new(capacity, UDP_IDLE),
            flow_cache: HashMap::new(),
            fast,
            pool,
            stopped,
            reactor,
            next_mapping_id: 1,
            last_generation: generation,
            frame: Vec::new(),
            last_sweep: Instant::now(),
        })
    }
}

impl UdpPump {
    pub(super) fn run(&mut self, receiver: &Receiver<Datagram>) {
        crate::thread_priority::boost_dataplane_thread();
        while !self.stopped.load(Ordering::Acquire) {
            match receiver.recv_timeout(UDP_SWEEP_INTERVAL) {
                Ok(datagram) if !self.stopped.load(Ordering::Acquire) => {
                    let now = Instant::now();
                    self.sweep(now);
                    self.send(&datagram, now);
                    self.pool.put(datagram.payload);
                    for _ in 1..PACKET_BUDGET {
                        match receiver.try_recv() {
                            Ok(datagram) if !self.stopped.load(Ordering::Acquire) => {
                                self.send(&datagram, Instant::now());
                                self.pool.put(datagram.payload);
                            }
                            Ok(datagram) => {
                                self.pool.put(datagram.payload);
                                self.shutdown_readers();
                                return;
                            }
                            Err(mpsc::TryRecvError::Disconnected) => {
                                self.shutdown_readers();
                                return;
                            }
                            Err(mpsc::TryRecvError::Empty) => break,
                        }
                    }
                }
                Ok(datagram) => {
                    self.pool.put(datagram.payload);
                    break;
                }
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    self.sweep(Instant::now());
                }
            }
        }
        self.shutdown_readers();
    }

    fn sweep(&mut self, now: Instant) {
        let generation = self.policy.generation();
        if generation != self.last_generation {
            self.last_generation = generation;
            self.flow_cache.clear();
            self.fast.clear();
            self.udp
                .retain(|key, _| key.egress.generation == generation);
        }
        if now.saturating_duration_since(self.last_sweep) >= Duration::from_secs(1) {
            self.last_sweep = now;
            self.udp.receive(now, |_, mapping| mapping.take_activity());
            self.flow_cache.retain(|_, cached| {
                cached.generation == generation
                    && !cached.closed.load(Ordering::Acquire)
                    && !cached.counters.is_closed()
            });
            self.fast.retain_generation(generation);
        }
    }

    pub(super) fn shutdown_readers(&mut self) {
        self.flow_cache.clear();
        self.fast.clear();
        for mapping in self.udp.drain() {
            drop(mapping);
        }
        self.reactor.shutdown();
    }

    pub(super) fn send(&mut self, datagram: &Datagram, now: Instant) {
        let flow = datagram.flow;
        let payload = &datagram.payload;
        let remote = target(flow.destination);
        let generation = self.policy.generation();
        let mut preselected: Option<Selected> = None;
        if let Some(cached) = self.flow_cache.get_mut(&flow) {
            let valid = cached.generation == generation
                && !cached.closed.load(Ordering::Acquire)
                && !cached.counters.is_closed()
                && (now.saturating_duration_since(cached.last_touch) < Duration::from_secs(1) || {
                    cached.last_touch = now;
                    self.udp.touch(&cached.mapping_key, now)
                });
            if valid {
                let mut switch_route = false;
                if !cached.domain_known && cached.reclassify_budget > 0 {
                    cached.reclassify_budget -= 1;
                    let discovered = sniff_quic_datagram(payload)
                        .and_then(|s| s.domain)
                        .or_else(|| self.policy.dns.domain_for(flow.destination.ip()));
                    if let Some(domain) = discovered {
                        match self
                            .policy
                            .reclassify_udp(&flow, domain, cached.process.clone())
                        {
                            None => {
                                let conn_id = cached.conn_id.clone();
                                let peers = Arc::clone(&cached.peers);
                                self.flow_cache.remove(&flow);
                                self.table.close_connection(&conn_id);
                                peers
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .remove(&flow.destination);
                                return;
                            }
                            Some(selected) if selected.meta.route == cached.route => {
                                cached.domain_known = true;
                                cached.reclassify_budget = 0;
                                self.table.set_host(&cached.conn_id, selected.meta.host);
                            }
                            Some(selected) => {
                                cached
                                    .peers
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .remove(&flow.destination);
                                preselected = Some(selected);
                                switch_route = true;
                            }
                        }
                    }
                }
                if !switch_route {
                    if !cached.published && cached.reclassify_budget == 0 {
                        cached.published = true;
                        self.fast.insert(
                            flow,
                            FastUdpEntry {
                                generation: cached.generation,
                                path: Arc::clone(&cached.path),
                                counters: cached.counters.clone(),
                                closed: Arc::clone(&cached.closed),
                                sent: Arc::clone(&cached.sent),
                            },
                        );
                    }
                    if cached
                        .path
                        .send_to_with_buffer(payload, &remote, &mut self.frame)
                        .is_ok()
                    {
                        cached.counters.add_up(payload.len() as u64);
                    }
                    return;
                }
            }
            self.flow_cache.remove(&flow);
            self.fast.remove(&flow);
        }
        let selected = match preselected {
            Some(selected) => selected,
            None => {
                let domain = sniff_quic_datagram(payload).and_then(|sniffed| sniffed.domain);
                let Some(selected) = self.policy.select(&flow, ConnectionNetwork::Udp, domain)
                else {
                    return;
                };
                selected
            }
        };
        let key = MappingKey {
            source: flow.source,
            egress: UdpEgress {
                generation: selected.generation,
                route: selected.meta.route.clone(),
            },
        };
        let cache_key = key.clone();
        let reader_key = key.clone();
        let (reactor_handle, next_id) = {
            let id = self.next_mapping_id;
            self.next_mapping_id = self.next_mapping_id.wrapping_add(1);
            (self.reactor.handle.clone(), id)
        };
        let Ok(mapping) = self.udp.path_with_activity(
            key,
            now,
            UdpMapping::take_activity,
            || -> io::Result<UdpMapping> {
                let path = selected.dialer.udp_for(&remote, FLOW_TIMEOUT)?;
                path.set_nonblocking(true)?;
                let path = Arc::new(path);
                let peers = Arc::new(Mutex::new(HashMap::new()));
                let received = Arc::new(AtomicBool::new(false));
                let sent = Arc::new(AtomicBool::new(false));
                let closed = Arc::new(AtomicBool::new(false));
                reactor_handle.add(UdpSlot {
                    id: next_id,
                    key: reader_key,
                    path: Arc::clone(&path),
                    peers: Arc::clone(&peers),
                    received: Arc::clone(&received),
                    closed: Arc::clone(&closed),
                });
                Ok(UdpMapping {
                    id: next_id,
                    path,
                    peers,
                    received,
                    sent,
                    closed,
                    reactor: reactor_handle,
                })
            },
        ) else {
            return;
        };
        let domain_known = selected.domain_known;
        let route = selected.meta.route.clone();
        let process = selected.meta.process.clone();
        let registration = {
            let mut peers = mapping.peers.lock().unwrap_or_else(PoisonError::into_inner);
            if peers
                .get(&flow.destination)
                .is_some_and(Registration::is_closed)
            {
                peers.remove(&flow.destination);
            }
            udp_registration_with_id(&mut peers, flow.destination, &self.table, selected.meta)
        };
        let Some((registration, conn_id)) = registration else {
            return;
        };
        let path = Arc::clone(&mapping.path);
        let peers = Arc::clone(&mapping.peers);
        let sent = Arc::clone(&mapping.sent);
        let closed = Arc::clone(&mapping.closed);
        if path
            .send_to_with_buffer(payload, &remote, &mut self.frame)
            .is_ok()
        {
            registration.add_up(payload.len() as u64);
        }
        let reclassify_budget = if domain_known {
            0
        } else {
            UDP_RECLASSIFY_PACKETS
        };
        let published = if reclassify_budget == 0 {
            self.fast.insert(
                flow,
                FastUdpEntry {
                    generation: selected.generation,
                    path: Arc::clone(&path),
                    counters: registration.clone(),
                    closed: Arc::clone(&closed),
                    sent: Arc::clone(&sent),
                },
            );
            true
        } else {
            false
        };
        if self.flow_cache.len() >= UDP_FLOW_CACHE_LIMIT {
            self.flow_cache.retain(|_, cached| {
                cached.generation == selected.generation
                    && !cached.closed.load(Ordering::Acquire)
                    && !cached.counters.is_closed()
            });
        }
        if self.flow_cache.len() < UDP_FLOW_CACHE_LIMIT {
            self.flow_cache.insert(
                flow,
                CachedUdpFlow {
                    generation: selected.generation,
                    path,
                    peers,
                    counters: registration,
                    sent,
                    closed,
                    mapping_key: cache_key,
                    last_touch: now,
                    domain_known,
                    reclassify_budget,
                    published,
                    route,
                    process,
                    conn_id,
                },
            );
        }
    }
}

struct UdpDelivery {
    device: Arc<dyn PacketDevice>,
    policy: Arc<TunnelPolicy>,
    table: ConnectionTable,
    mtu: usize,
}

struct ActiveUdpSlot {
    polled: PolledUdpPath,
    slot: UdpSlot,
    last_peer: Option<(SocketAddr, crate::conntable::Counters)>,
}

fn run_udp_reactor(
    poller: Arc<Poller>,
    commands: Arc<Mutex<VecDeque<ReactorCommand>>>,
    device: Arc<dyn PacketDevice>,
    policy: Arc<TunnelPolicy>,
    table: ConnectionTable,
    stopped: Arc<AtomicBool>,
    mtu: usize,
) {
    crate::thread_priority::boost_dataplane_thread();
    let delivery = UdpDelivery {
        device,
        policy,
        table,
        mtu,
    };
    let mut slots: HashMap<usize, ActiveUdpSlot> = HashMap::new();
    let mut events =
        Events::with_capacity(const { NonZeroUsize::new(128).expect("non-zero capacity") });
    let mut dead: Vec<usize> = Vec::new();
    let mut response = vec![0; mtu + 1];
    let mut scratch = Vec::new();
    let mut reply_packet = Vec::with_capacity(mtu);

    while !stopped.load(Ordering::Acquire) {
        if apply_reactor_commands(&poller, &commands, &mut slots) {
            break;
        }
        let timeout = (!slots.is_empty()).then_some(UDP_REACTOR_TIMEOUT);
        events.clear();
        if poller.wait(&mut events, timeout).is_err() {
            thread::sleep(Duration::from_millis(1));
            continue;
        }
        dead.clear();
        for ev in events.iter() {
            let slot_id = ev.key / 2;
            let is_v6 = ev.key % 2 == 1;
            let Some(active) = slots.get_mut(&slot_id) else {
                continue;
            };
            if active.slot.closed.load(Ordering::Acquire) {
                dead.push(slot_id);
                continue;
            }
            let mut failed = false;
            for _ in 0..UDP_RECV_BUDGET {
                match active
                    .polled
                    .path()
                    .recv_from_into(&mut response, &mut scratch)
                {
                    Ok((length, Some(remote))) => {
                        deliver_udp_datagram(
                            &active.slot,
                            &mut active.last_peer,
                            remote,
                            &response[..length],
                            &delivery,
                            &mut reply_packet,
                        );
                    }
                    Ok((_, None)) => continue,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        break;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::ConnectionReset
                        ) || error.raw_os_error() == Some(10040) =>
                    {
                        continue;
                    }
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if failed || active.polled.rearm(is_v6).is_err() {
                dead.push(slot_id);
            }
        }
        for slot_id in dead.drain(..) {
            slots.remove(&slot_id);
        }
    }
}

fn apply_reactor_commands(
    poller: &Arc<Poller>,
    commands: &Mutex<VecDeque<ReactorCommand>>,
    slots: &mut HashMap<usize, ActiveUdpSlot>,
) -> bool {
    let mut queue = commands.lock().unwrap_or_else(PoisonError::into_inner);
    while let Some(command) = queue.pop_front() {
        match command {
            ReactorCommand::Add(slot) => {
                if slot.closed.load(Ordering::Acquire) {
                    continue;
                }
                let Ok(slot_id) = usize::try_from(slot.id) else {
                    continue;
                };
                let Some(key_v4) = slot_id.checked_mul(2) else {
                    continue;
                };
                let Some(key_v6) = key_v4.checked_add(1) else {
                    continue;
                };
                if let Ok(Some(polled)) =
                    PolledUdpPath::new(Arc::clone(poller), Arc::clone(&slot.path), key_v4, key_v6)
                {
                    slots.insert(
                        slot_id,
                        ActiveUdpSlot {
                            polled,
                            slot,
                            last_peer: None,
                        },
                    );
                }
            }
            ReactorCommand::Remove(id) => {
                if let Ok(slot_id) = usize::try_from(id) {
                    slots.remove(&slot_id);
                }
            }
            ReactorCommand::Shutdown => return true,
        }
    }
    false
}

fn deliver_udp_datagram(
    slot: &UdpSlot,
    last_peer: &mut Option<(SocketAddr, crate::conntable::Counters)>,
    remote: SocketAddr,
    payload: &[u8],
    delivery: &UdpDelivery,
    reply_packet: &mut Vec<u8>,
) {
    if payload.len() > delivery.mtu
        || remote.port() == 53
        || remote.is_ipv4() != slot.key.source.is_ipv4()
    {
        return;
    }
    let registration = if let Some((peer, counters)) = last_peer.as_ref()
        && *peer == remote
        && !counters.is_closed()
    {
        counters
    } else {
        let registration = {
            let mut peers = slot.peers.lock().unwrap_or_else(PoisonError::into_inner);
            match peers.get(&remote) {
                Some(registration) if registration.is_closed() => {
                    peers.remove(&remote);
                    return;
                }
                Some(registration) => Some(registration.counters()),
                None => None,
            }
        };
        let counters = match registration {
            Some(counters) => counters,
            None => {
                let flow = TcpFlow {
                    source: slot.key.source,
                    destination: remote,
                };
                let Some(selected) = delivery.policy.select(&flow, ConnectionNetwork::Udp, None)
                else {
                    return;
                };
                if selected.generation != slot.key.egress.generation
                    || selected.meta.route != slot.key.egress.route
                {
                    return;
                }
                let mut peers = slot.peers.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(counters) =
                    udp_registration(&mut peers, remote, &delivery.table, selected.meta)
                else {
                    return;
                };
                counters
            }
        };
        &last_peer.insert((remote, counters)).1
    };
    if write_reply_into(
        delivery.device.as_ref(),
        remote,
        slot.key.source,
        payload,
        delivery.mtu,
        reply_packet,
    ) {
        registration.add_down(payload.len() as u64);
        slot.received.store(true, Ordering::Release);
    }
}

fn udp_registration(
    peers: &mut HashMap<SocketAddr, Registration>,
    peer: SocketAddr,
    table: &ConnectionTable,
    meta: ConnectionMeta,
) -> Option<crate::conntable::Counters> {
    udp_registration_with_id(peers, peer, table, meta).map(|(counters, _)| counters)
}

fn udp_registration_with_id(
    peers: &mut HashMap<SocketAddr, Registration>,
    peer: SocketAddr,
    table: &ConnectionTable,
    meta: ConnectionMeta,
) -> Option<(crate::conntable::Counters, String)> {
    let at_capacity = peers.len() >= UDP_PEERS;
    let registration = match peers.entry(peer) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(entry) if !at_capacity => entry.insert(table.register(meta).ok()?),
        Entry::Vacant(_) => return None,
    };
    Some((registration.counters(), registration.id().to_owned()))
}

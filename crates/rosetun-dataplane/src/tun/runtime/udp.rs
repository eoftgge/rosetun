use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::FlowRoute;
use polling::{Events, Poller};
use rosetun_config::{ConnectionNetwork, FlowPriority};

use super::super::nat::MappingError;
use super::super::packet::{UDP_HEADROOM, udp_reply_in_place};
use super::super::{FullConeNat, MappingKey, PacketDevice, TcpFlow};
use super::backlog::Backlog;
use super::flow_names::FlowNames;
use super::policy::{Selected, TunnelPolicy};
use super::udp_open::{Answer, Opener, OpeningFlows, Request};
use super::{PACKET_BUDGET, WORKER_STACK_BYTES, target};
use crate::conntable::{ConnectionMeta, ConnectionTable, Registration};
use crate::net::UdpPath;
use crate::poller::PolledUdpPath;
use crate::priority::{
    LowPacer, PriorityQueue, PushError, RecvError, is_high_active, record_high_activity,
};
use crate::sniff::{Offer, QuicHolds, sniff_quic_datagram};

const UDP_IDLE: Duration = Duration::from_secs(60);
/// How long a socket must be silent before a full table may give it up.
const UDP_RECYCLE_SILENCE: Duration = Duration::from_secs(10);
const UDP_REACTOR_TIMEOUT: Duration = Duration::from_millis(250);
const UDP_SWEEP_INTERVAL: Duration = Duration::from_millis(100);
pub(super) const UDP_MAPPINGS: usize = 512;
/// Destinations every mapping may list, however full the connection table is.
const UDP_PEERS: usize = 32;
/// Destinations one mapping may list while the table has ample room. A
/// peer-to-peer socket with more live peers than its limit would route almost
/// every datagram anew.
const UDP_PEERS_AMPLE: usize = 256;
const UDP_RECV_BUDGET_HIGH: usize = 64;
const UDP_RECV_BUDGET_NORMAL: usize = 32;
const UDP_RECV_BUDGET_LOW_CONTENDED: usize = 8;
pub(super) const UDP_FLOW_CACHE_LIMIT: usize = 4096;
pub(super) const UDP_RECLASSIFY_PACKETS: u8 = 8;
const UDP_BUFFER_POOL: usize = 64;
const UDP_POOL_MAX_CAPACITY: usize = 2048;

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct UdpEgress {
    pub(super) generation: u64,
    pub(super) route: FlowRoute,
}

/// A destination of one mapping, listed as its own connection.
struct Peer {
    registration: Registration,
    seen_bytes: u64,
    active_at: Instant,
}

impl Peer {
    fn refresh(&mut self, now: Instant) {
        let (up, down) = self.registration.bytes();
        let bytes = up.saturating_add(down);
        if bytes != self.seen_bytes {
            self.seen_bytes = bytes;
            self.active_at = now;
        }
    }
}

type Peers = Arc<Mutex<HashMap<SocketAddr, Peer>>>;

struct UdpMapping {
    id: u64,
    path: Arc<UdpPath>,
    peers: Peers,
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
    peers: Peers,
    received: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    priority: FlowPriority,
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
        names: Arc<FlowNames>,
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
                let delivery = UdpDelivery {
                    device,
                    policy,
                    names,
                    table,
                    mtu,
                };
                run_udp_reactor(poller, commands, &delivery, stopped);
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
    priority: FlowPriority,
}

pub(super) enum FastSend {
    Sent,
    Enqueue(FlowPriority),
}

/// Lock-free-on-hit table shared between `Pump` (single reader via `try_read`)
/// and `UdpPump` (writer on cold-path flow setup / sweeps). Lets steady-state
/// UDP flows (games, QUIC, voice) send directly from `Pump` without copying
/// into the `BufferPool`, queuing on `PriorityQueue`, or waking a second thread.
#[derive(Default)]
pub(super) struct UdpFastPath {
    flows: RwLock<HashMap<TcpFlow, FastUdpEntry>>,
    pub(super) backlog: Backlog,
}

impl UdpFastPath {
    pub(super) fn try_send(
        &self,
        flow: TcpFlow,
        payload: &[u8],
        generation: u64,
        frame: &mut Vec<u8>,
    ) -> FastSend {
        // Sending now would overtake the datagrams still in the queue.
        if !self.backlog.is_empty(&flow) {
            return FastSend::Enqueue(FlowPriority::Normal);
        }
        let Ok(guard) = self.flows.try_read() else {
            return FastSend::Enqueue(FlowPriority::Normal);
        };
        let Some(entry) = guard.get(&flow) else {
            return FastSend::Enqueue(FlowPriority::Normal);
        };
        if entry.generation != generation
            || entry.closed.load(Ordering::Acquire)
            || entry.counters.is_closed()
        {
            return FastSend::Enqueue(FlowPriority::Normal);
        }
        if entry.priority == FlowPriority::Low && is_high_active() {
            return FastSend::Enqueue(FlowPriority::Low);
        }
        let remote = target(flow.destination);
        if entry
            .path
            .send_to_with_buffer(payload, &remote, frame)
            .is_ok()
        {
            entry.counters.add_up(payload.len() as u64);
            entry.sent.store(true, Ordering::Release);
            if entry.priority == FlowPriority::High {
                record_high_activity();
            }
            FastSend::Sent
        } else {
            FastSend::Enqueue(entry.priority)
        }
    }

    /// Queues a datagram for the pump behind the earlier ones of its flow. The
    /// pump calls [`Backlog::leave`] when it is done with it.
    pub(super) fn enqueue(
        &self,
        queue: &PriorityQueue<Datagram>,
        priority: FlowPriority,
        datagram: Datagram,
    ) -> Result<(), PushError<Datagram>> {
        let flow = datagram.flow;
        let class = self.backlog.enter(&flow, priority);
        let queued = queue.try_push(class, datagram);
        if queued.is_err() {
            self.backlog.leave(&flow);
        }
        queued
    }

    fn insert(&self, flow: TcpFlow, entry: FastUdpEntry) -> bool {
        let mut guard = self.flows.write().unwrap_or_else(PoisonError::into_inner);
        if guard.len() < UDP_FLOW_CACHE_LIMIT || guard.contains_key(&flow) {
            guard.insert(flow, entry);
            return true;
        }
        false
    }

    fn remove(&self, flow: &TcpFlow) {
        self.flows
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(flow);
    }

    fn clear(&self) {
        self.flows
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn retain_generation(&self, generation: u64) {
        let live = |cached: &FastUdpEntry| {
            cached.generation == generation
                && !cached.closed.load(Ordering::Acquire)
                && !cached.counters.is_closed()
        };
        // Usually nothing expired, and readers can share this scan.
        if self
            .flows
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .all(live)
        {
            return;
        }
        self.flows
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, cached| live(cached));
    }
}

struct CachedUdpFlow {
    generation: u64,
    path: Arc<UdpPath>,
    peers: Peers,
    counters: crate::conntable::Counters,
    sent: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    mapping_key: MappingKey<UdpEgress>,
    last_touch: Instant,
    domain_known: bool,
    reclassify_budget: u8,
    published: bool,
    route: FlowRoute,
    priority: FlowPriority,
    process: Option<String>,
    conn_id: String,
}

/// A flow the rules refused. Its later datagrams no longer carry the name
/// that decided it, so the decision is remembered for as long as it sends.
struct BlockedFlow {
    generation: u64,
    last_seen: Instant,
}

pub(super) struct UdpPump {
    policy: Arc<TunnelPolicy>,
    pub(super) table: ConnectionTable,
    udp: FullConeNat<UdpEgress, UdpMapping>,
    flow_cache: HashMap<TcpFlow, CachedUdpFlow>,
    blocked: HashMap<TcpFlow, BlockedFlow>,
    holds: QuicHolds<TcpFlow>,
    opening: OpeningFlows,
    /// Routed flows waiting for the socket of their mapping.
    connecting: HashMap<MappingKey<UdpEgress>, Vec<(TcpFlow, Selected)>>,
    opener: Opener,
    names: Arc<FlowNames>,
    pacer: LowPacer,
    /// The queue `Low` datagrams wait in, known once the pump runs.
    queue: Option<Arc<PriorityQueue<Datagram>>>,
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
        let opener = Opener::start(Arc::clone(&policy))?;
        let names = Arc::new(FlowNames::default());
        let reactor = UdpReactor::start(
            device,
            Arc::clone(&policy),
            Arc::clone(&names),
            table.clone(),
            Arc::clone(&stopped),
            mtu,
        )?;
        Ok(Self {
            policy,
            table,
            udp: FullConeNat::new(capacity, UDP_IDLE).recycling_after(UDP_RECYCLE_SILENCE),
            flow_cache: HashMap::new(),
            blocked: HashMap::new(),
            holds: QuicHolds::default(),
            opening: OpeningFlows::default(),
            connecting: HashMap::new(),
            opener,
            names,
            pacer: LowPacer::default(),
            queue: None,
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

impl Drop for UdpPump {
    fn drop(&mut self) {
        let (recycled, refused) = self.udp.pressure();
        tracing::debug!(
            recycled,
            refused,
            opening_dropped = self.opening.dropped(),
            "native UDP mapping table counters"
        );
    }
}

impl UdpPump {
    pub(super) fn run(&mut self, queue: &Arc<PriorityQueue<Datagram>>) {
        crate::thread_priority::boost_dataplane_thread();
        self.opener.wake_through(queue);
        self.queue = Some(Arc::clone(queue));
        while !self.stopped.load(Ordering::Acquire) {
            self.finish_openings(Instant::now());
            match queue.recv_timeout(UDP_SWEEP_INTERVAL) {
                Ok(datagram) if !self.stopped.load(Ordering::Acquire) => {
                    let now = Instant::now();
                    self.sweep(now);
                    self.send(&datagram, now);
                    self.fast.backlog.leave(&datagram.flow);
                    self.pool.put(datagram.payload);
                    for _ in 1..PACKET_BUDGET {
                        match queue.try_recv() {
                            Some(datagram) if !self.stopped.load(Ordering::Acquire) => {
                                self.send(&datagram, Instant::now());
                                self.fast.backlog.leave(&datagram.flow);
                                self.pool.put(datagram.payload);
                            }
                            Some(datagram) => {
                                self.pool.put(datagram.payload);
                                self.shutdown_readers();
                                return;
                            }
                            None => break,
                        }
                    }
                }
                Ok(datagram) => {
                    self.pool.put(datagram.payload);
                    break;
                }
                Err(RecvError::Disconnected) => break,
                Err(RecvError::Timeout | RecvError::Woken) => {
                    self.sweep(Instant::now());
                }
            }
        }
        self.shutdown_readers();
    }

    pub(super) fn sweep(&mut self, now: Instant) {
        let generation = self.policy.generation();
        if generation != self.last_generation {
            self.last_generation = generation;
            self.flow_cache.clear();
            self.blocked.clear();
            self.fast.clear();
            self.udp
                .retain(|key, _| key.egress.generation == generation);
        }
        for (flow, datagrams) in self.holds.take_expired(now) {
            let datagrams: Vec<&[u8]> = datagrams.iter().map(Vec::as_slice).collect();
            self.open(flow, None, &datagrams, now);
        }
        if now.saturating_duration_since(self.last_sweep) >= Duration::from_secs(1) {
            self.last_sweep = now;
            self.udp.receive(now, |_, mapping| mapping.take_activity());
            self.udp.retain(|_, mapping| {
                if mapping.closed.load(Ordering::Acquire) {
                    return false;
                }
                let mut peers = mapping.peers.lock().unwrap_or_else(PoisonError::into_inner);
                for peer in peers.values_mut() {
                    peer.refresh(now);
                }
                true
            });
            self.flow_cache.retain(|_, cached| {
                cached.generation == generation
                    && !cached.closed.load(Ordering::Acquire)
                    && !cached.counters.is_closed()
            });
            self.names
                .expire(now, |flow| self.flow_cache.contains_key(flow));
            self.fast.retain_generation(generation);
            self.blocked
                .retain(|_, entry| now.saturating_duration_since(entry.last_seen) < UDP_IDLE);
        }
    }

    /// Sends a datagram and waits until every flow being opened is decided.
    #[cfg(test)]
    pub(super) fn send_settled(&mut self, datagram: &Datagram, now: Instant) {
        self.send(datagram, now);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.opening.is_empty() {
            assert!(Instant::now() < deadline, "a UDP flow was never opened");
            self.finish_openings(now);
            thread::yield_now();
        }
    }

    /// Marks every socket failed, as the reactor does after a read error.
    #[cfg(test)]
    pub(super) fn fail_mappings(&mut self) {
        self.udp.retain(|_, mapping| {
            mapping.closed.store(true, Ordering::Release);
            true
        });
    }

    /// The ids of the open mappings. Unlike a local port, an id is never handed out again.
    #[cfg(test)]
    pub(super) fn mapping_ids(&mut self) -> Vec<u64> {
        let mut ids = Vec::new();
        self.udp.retain(|_, mapping| {
            ids.push(mapping.id);
            true
        });
        ids
    }

    pub(super) fn shutdown_readers(&mut self) {
        self.flow_cache.clear();
        self.blocked.clear();
        self.holds.clear();
        self.opening.clear();
        self.connecting.clear();
        self.names.clear();
        self.fast.clear();
        for mapping in self.udp.drain() {
            drop(mapping);
        }
        self.reactor.shutdown();
        self.opener.shutdown();
    }

    pub(super) fn send(&mut self, datagram: &Datagram, now: Instant) {
        self.send_payload(datagram.flow, &datagram.payload, now);
    }

    fn send_payload(&mut self, flow: TcpFlow, payload: &[u8], now: Instant) {
        let remote = target(flow.destination);
        let generation = self.policy.generation();
        let mut preselected: Option<Selected> = None;
        if let Some(entry) = self.blocked.get_mut(&flow)
            && entry.generation == generation
        {
            entry.last_seen = now;
            return;
        }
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
                        self.names.remember(flow, domain.clone(), now);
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
                                self.block(flow, generation, now);
                                return;
                            }
                            Some(selected) if selected.meta.route == cached.route => {
                                cached.domain_known = true;
                                cached.reclassify_budget = 0;
                                cached.priority = selected.priority;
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
                        cached.published = self.fast.insert(
                            flow,
                            FastUdpEntry {
                                generation: cached.generation,
                                path: Arc::clone(&cached.path),
                                counters: cached.counters.clone(),
                                closed: Arc::clone(&cached.closed),
                                sent: Arc::clone(&cached.sent),
                                priority: cached.priority,
                            },
                        );
                    }
                    if cached
                        .path
                        .send_to_with_buffer(payload, &remote, &mut self.frame)
                        .is_ok()
                    {
                        cached.counters.add_up(payload.len() as u64);
                        let priority = cached.priority;
                        self.account(priority, payload.len());
                    }
                    return;
                }
            }
            self.flow_cache.remove(&flow);
            self.fast.remove(&flow);
        }
        if let Some(selected) = preselected {
            let domain = Some(selected.meta.host.clone());
            if self.opening.begin(flow, domain, &[payload]) {
                self.route(flow, selected, now);
            }
            return;
        }
        if self.opening.append(&flow, payload) {
            return;
        }
        let (domain, earlier) = match self.holds.offer(&flow, payload, now) {
            Offer::Held => return,
            Offer::Release { domain, earlier } => (domain, earlier),
        };
        let datagrams: Vec<&[u8]> = earlier.iter().map(Vec::as_slice).chain([payload]).collect();
        self.open(flow, domain, &datagrams, now);
    }

    /// Lets the priority of a sent datagram take effect on the other flows.
    fn account(&mut self, priority: FlowPriority, bytes: usize) {
        match priority {
            FlowPriority::High => record_high_activity(),
            FlowPriority::Low if is_high_active() => {
                let next = self.pacer.sent(bytes, Instant::now());
                if let Some(queue) = &self.queue {
                    queue.hold_low_until(next);
                }
            }
            FlowPriority::Normal | FlowPriority::Low => {}
        }
    }

    /// Starts opening a flow that is not cached. Its datagrams wait meanwhile.
    fn open(&mut self, flow: TcpFlow, domain: Option<String>, datagrams: &[&[u8]], now: Instant) {
        let domain = domain.or_else(|| self.names.get(&flow, now));
        if self.opening.begin(flow, domain, datagrams) {
            self.request_route(flow);
        }
    }

    /// Asks for the route of a waiting flow under the current policy.
    fn request_route(&mut self, flow: TcpFlow) {
        if let Some(domain) = self.opening.domain(&flow)
            && !self.opener.request(Request::Route { flow, domain })
        {
            self.opening.finish(&flow);
        }
    }

    fn finish_openings(&mut self, now: Instant) {
        if self.opening.is_empty() {
            return;
        }
        for answer in self.opener.answers() {
            match answer {
                Answer::Route {
                    flow,
                    selected: Some(selected),
                    ..
                } => self.route(flow, selected, now),
                Answer::Route {
                    flow, generation, ..
                } => {
                    if generation == self.policy.generation() {
                        if let Some(domain) =
                            self.opening.finish(&flow).and_then(|flow| flow.domain)
                        {
                            self.names.remember(flow, domain, now);
                        }
                        self.block(flow, generation, now);
                    } else {
                        self.request_route(flow);
                    }
                }
                Answer::Socket { key, path } => self.connect(key, path, now),
            }
        }
    }

    /// Gives a routed flow the socket of its source and egress, opening one if
    /// there is none. Flows of the same source share a single request.
    fn route(&mut self, flow: TcpFlow, selected: Selected, now: Instant) {
        if selected.generation != self.policy.generation() {
            self.request_route(flow);
            return;
        }
        let key = mapping_key(&flow, &selected);
        if let Some(flows) = self.connecting.get_mut(&key) {
            flows.push((flow, selected));
            return;
        }
        // A mapping whose socket failed gets no more replies; open a new one.
        self.udp
            .retain(|_, mapping| !mapping.closed.load(Ordering::Acquire));
        match self
            .udp
            .path_with_activity(key.clone(), now, UdpMapping::take_activity, || Err(()))
        {
            Ok(_) => self.establish(flow, selected, now),
            Err(MappingError::Capacity) => {
                self.opening.finish(&flow);
            }
            Err(MappingError::Open(())) => {
                let requested = self.opener.request(Request::Socket {
                    key: key.clone(),
                    dialer: Arc::clone(&selected.dialer),
                    remote: target(flow.destination),
                    priority: selected.priority,
                });
                if requested {
                    self.connecting.insert(key, vec![(flow, selected)]);
                } else {
                    self.opening.finish(&flow);
                }
            }
        }
    }

    fn connect(&mut self, key: MappingKey<UdpEgress>, path: io::Result<UdpPath>, now: Instant) {
        let flows = self.connecting.remove(&key).unwrap_or_default();
        if key.egress.generation != self.policy.generation() {
            for (flow, _) in flows {
                self.request_route(flow);
            }
            return;
        }
        let Some((_, first)) = flows.first() else {
            return;
        };
        let priority = first.priority;
        let id = self.next_mapping_id;
        self.next_mapping_id = self.next_mapping_id.wrapping_add(1);
        let reactor = self.reactor.handle.clone();
        let slot_key = key.clone();
        let added = self
            .udp
            .path_with_activity(key, now, UdpMapping::take_activity, || {
                let path = Arc::new(path?);
                let peers = Arc::new(Mutex::new(HashMap::new()));
                let received = Arc::new(AtomicBool::new(false));
                let closed = Arc::new(AtomicBool::new(false));
                reactor.add(UdpSlot {
                    id,
                    key: slot_key,
                    path: Arc::clone(&path),
                    peers: Arc::clone(&peers),
                    received: Arc::clone(&received),
                    closed: Arc::clone(&closed),
                    priority,
                });
                Ok::<_, io::Error>(UdpMapping {
                    id,
                    path,
                    peers,
                    received,
                    sent: Arc::new(AtomicBool::new(false)),
                    closed,
                    reactor,
                })
            })
            .is_ok();
        for (flow, selected) in flows {
            if added {
                self.establish(flow, selected, now);
            } else {
                self.opening.finish(&flow);
            }
        }
    }

    fn block(&mut self, flow: TcpFlow, generation: u64, now: Instant) {
        if self.blocked.len() >= UDP_FLOW_CACHE_LIMIT
            && !self.blocked.contains_key(&flow)
            && let Some(oldest) = self
                .blocked
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(flow, _)| *flow)
        {
            self.blocked.remove(&oldest);
        }
        self.blocked.insert(
            flow,
            BlockedFlow {
                generation,
                last_seen: now,
            },
        );
    }

    /// Sends the waiting datagrams of a flow whose mapping exists.
    fn establish(&mut self, flow: TcpFlow, selected: Selected, now: Instant) {
        let Some(waiting) = self.opening.finish(&flow) else {
            return;
        };
        let remote = target(flow.destination);
        let key = mapping_key(&flow, &selected);
        let cache_key = key.clone();
        let Ok(mapping) = self
            .udp
            .path_with_activity(key, now, UdpMapping::take_activity, || Err(()))
        else {
            return;
        };
        let domain_known = selected.domain_known;
        if domain_known {
            self.names.remember(flow, selected.meta.host.clone(), now);
        }
        let priority = selected.priority;
        let route = selected.meta.route.clone();
        let process = selected.meta.process.clone();
        let registration = {
            let mut peers = mapping.peers.lock().unwrap_or_else(PoisonError::into_inner);
            if peers
                .get(&flow.destination)
                .is_some_and(|peer| peer.registration.is_closed())
            {
                peers.remove(&flow.destination);
            }
            udp_registration_with_id(
                &mut peers,
                flow.destination,
                &self.table,
                selected.meta,
                now,
            )
        };
        let Some((registration, conn_id)) = registration else {
            return;
        };
        // Datagrams that came later may still carry the name of the flow.
        let (ready, unsniffed) = waiting.datagrams.split_at(if domain_known {
            waiting.datagrams.len()
        } else {
            waiting.sniffed
        });
        let path = Arc::clone(&mapping.path);
        let peers = Arc::clone(&mapping.peers);
        let sent = Arc::clone(&mapping.sent);
        let closed = Arc::clone(&mapping.closed);
        for payload in ready {
            if path
                .send_to_with_buffer(payload, &remote, &mut self.frame)
                .is_ok()
            {
                registration.add_up(payload.len() as u64);
                self.account(priority, payload.len());
            }
        }
        let reclassify_budget = if domain_known {
            0
        } else {
            UDP_RECLASSIFY_PACKETS
        };
        // The periodic sweep reclaims stale entries in both caches. A miss at
        // capacity must not scan thousands of unrelated flows on every send.
        if self.flow_cache.len() >= UDP_FLOW_CACHE_LIMIT {
            for payload in unsniffed {
                self.send_payload(flow, payload, now);
            }
            return;
        }
        let published = reclassify_budget == 0
            && self.fast.insert(
                flow,
                FastUdpEntry {
                    generation: selected.generation,
                    path: Arc::clone(&path),
                    counters: registration.clone(),
                    closed: Arc::clone(&closed),
                    sent: Arc::clone(&sent),
                    priority,
                },
            );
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
                priority,
                process,
                conn_id,
            },
        );
        // One of these may publish the flow while the rest still wait.
        self.fast.backlog.enter(&flow, priority);
        for payload in unsniffed {
            self.send_payload(flow, payload, now);
        }
        self.fast.backlog.leave(&flow);
    }
}

fn mapping_key(flow: &TcpFlow, selected: &Selected) -> MappingKey<UdpEgress> {
    MappingKey {
        source: flow.source,
        egress: UdpEgress {
            generation: selected.generation,
            route: selected.meta.route.clone(),
        },
    }
}

struct UdpDelivery {
    device: Arc<dyn PacketDevice>,
    policy: Arc<TunnelPolicy>,
    names: Arc<FlowNames>,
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
    delivery: &UdpDelivery,
    stopped: Arc<AtomicBool>,
) {
    crate::thread_priority::boost_dataplane_thread();
    let mut slots: HashMap<usize, ActiveUdpSlot> = HashMap::new();
    let mut events =
        Events::with_capacity(const { NonZeroUsize::new(128).expect("non-zero capacity") });
    let mut dead: Vec<usize> = Vec::new();
    let mut ready_buckets: [Vec<(usize, bool)>; 3] = [
        Vec::with_capacity(32),
        Vec::with_capacity(64),
        Vec::with_capacity(32),
    ];
    // An IP-based SOCKS5 envelope (10 or 22 bytes) is shorter than the
    // replacement IP/UDP headers. A truncated full read always exceeds MTU.
    let mut response = vec![0; UDP_HEADROOM + delivery.mtu + 1];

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
        for bucket in &mut ready_buckets {
            bucket.clear();
        }
        for ev in events.iter() {
            let slot_id = ev.key / 2;
            let is_v6 = ev.key % 2 == 1;
            let Some(active) = slots.get(&slot_id) else {
                continue;
            };
            ready_buckets[active.slot.priority.index()].push((slot_id, is_v6));
        }
        let high_active = is_high_active();
        for (class, bucket) in ready_buckets.iter().enumerate() {
            let budget = match class {
                0 => UDP_RECV_BUDGET_HIGH,
                1 => UDP_RECV_BUDGET_NORMAL,
                _ if high_active => UDP_RECV_BUDGET_LOW_CONTENDED,
                _ => UDP_RECV_BUDGET_NORMAL,
            };
            for &(slot_id, is_v6) in bucket {
                let Some(active) = slots.get_mut(&slot_id) else {
                    continue;
                };
                if active.slot.closed.load(Ordering::Acquire) {
                    dead.push(slot_id);
                    continue;
                }
                let mut failed = false;
                for _ in 0..budget {
                    match active
                        .polled
                        .path()
                        .recv_ready(is_v6, &mut response[UDP_HEADROOM..])
                    {
                        Ok(Some((remote, payload))) => {
                            if active.slot.priority == FlowPriority::High {
                                record_high_activity();
                            }
                            deliver_udp_datagram(
                                &active.slot,
                                &mut active.last_peer,
                                remote,
                                &mut response[..UDP_HEADROOM + payload.end],
                                payload.len(),
                                delivery,
                            );
                        }
                        Ok(None) => continue,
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
                if failed {
                    // Tells the pump that nothing reads this socket any more.
                    active.slot.closed.store(true, Ordering::Release);
                    dead.push(slot_id);
                }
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
                match PolledUdpPath::new(Arc::clone(poller), Arc::clone(&slot.path), key_v4, key_v6)
                {
                    Ok(Some(polled)) => {
                        slots.insert(
                            slot_id,
                            ActiveUdpSlot {
                                polled,
                                slot,
                                last_peer: None,
                            },
                        );
                    }
                    Ok(None) => {}
                    Err(_) => slot.closed.store(true, Ordering::Release),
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
    frame: &mut [u8],
    payload_len: usize,
    delivery: &UdpDelivery,
) {
    if payload_len > delivery.mtu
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
                Some(peer) if peer.registration.is_closed() => {
                    peers.remove(&remote);
                    return;
                }
                Some(peer) => Some(peer.registration.counters()),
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
                // The peer may have been listed before, under a name its reply
                // does not carry.
                let name = delivery.names.get(&flow, Instant::now());
                let Some(selected) = delivery.policy.select(&flow, ConnectionNetwork::Udp, name)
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
    if let Ok(packet) =
        udp_reply_in_place(remote, slot.key.source, frame, payload_len, delivery.mtu)
        && delivery.device.send(packet).is_ok()
    {
        registration.add_down(payload_len as u64);
        slot.received.store(true, Ordering::Release);
    }
}

fn udp_registration(
    peers: &mut HashMap<SocketAddr, Peer>,
    peer: SocketAddr,
    table: &ConnectionTable,
    meta: ConnectionMeta,
) -> Option<crate::conntable::Counters> {
    udp_registration_with_id(peers, peer, table, meta, Instant::now()).map(|(counters, _)| counters)
}

fn udp_registration_with_id(
    peers: &mut HashMap<SocketAddr, Peer>,
    peer: SocketAddr,
    table: &ConnectionTable,
    meta: ConnectionMeta,
    now: Instant,
) -> Option<(crate::conntable::Counters, String)> {
    if !peers.contains_key(&peer) {
        let limit = if table.has_ample_room() {
            UDP_PEERS_AMPLE
        } else {
            UDP_PEERS
        };
        let registration = table.register(meta).ok()?;
        if peers.len() >= limit {
            evict_peer(peers, now);
        }
        peers.insert(
            peer,
            Peer {
                registration,
                seen_bytes: 0,
                active_at: now,
            },
        );
    }
    let registration = &peers.get(&peer)?.registration;
    Some((registration.counters(), registration.id().to_owned()))
}

/// Makes room by dropping a finished destination, or the longest silent one.
fn evict_peer(peers: &mut HashMap<SocketAddr, Peer>, now: Instant) {
    for peer in peers.values_mut() {
        peer.refresh(now);
    }
    let Some(oldest) = peers
        .iter()
        .min_by_key(|(_, peer)| (!peer.registration.is_closed(), peer.active_at))
        .map(|(address, _)| *address)
    else {
        return;
    };
    if let Some(peer) = peers.remove(&oldest) {
        // Its cached flow must register again before it sends more.
        peer.registration.retire();
    }
}

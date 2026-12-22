#[cfg(target_os = "linux")]
mod active_tcp;
mod backlog;
mod dns_queue;
mod flow_names;
mod policy;
#[cfg(windows)]
mod receive_buffers;
#[cfg(test)]
mod tests;
mod udp;
mod udp_open;

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::{FlowRoute, TrafficProbe};
use rosetun_config::ConnectionNetwork;

#[cfg(target_os = "linux")]
use active_tcp::ActiveTcpConnector;
use dns_queue::DnsQueue;
pub use policy::{ProcessLookup, TunnelPolicy};
use udp::{BufferPool, Datagram, FastSend, UDP_MAPPINGS, UdpFastPath, UdpPump};

use super::mixed::TcpAction;
use super::packet::{MAX_TCP_RST_PACKET, tcp_rst_reply, udp_reply_into};
use super::{
    DeviceSettings, MixedTcp, Packet, PacketDevice, PacketError, TcpFlow, TcpRedirect, TcpStack,
    Transport,
};
use crate::conntable::{ConnectionTable, MAX_ACTIVE_CONNECTIONS};
use crate::dns::DnsService;
use crate::net::{Host, Target};
use crate::priority::{PriorityQueue, PushError};
use crate::proxy::relay::{relay as native_relay, with_handoff_guard};
use crate::proxy::server::Clients;
use crate::sniff::SniffLimits;
#[cfg(not(windows))]
use crate::sniff::sniff_stream as native_sniff;
#[cfg(windows)]
use crate::sniff::sniff_stream_ready as native_sniff;

const PUMP_INTERVAL: Duration = Duration::from_millis(5);
const FLOW_TIMEOUT: Duration = Duration::from_secs(5);
const WORKER_STACK_BYTES: usize = 256 * 1024;
const MAX_TCP_CONNECTIONS: usize = MAX_ACTIVE_CONNECTIONS;
/// Each handshake (sniffing and dialing) holds a thread of its own, unlike an
/// established connection, so it is bounded separately and much lower.
const MAX_TCP_HANDSHAKES: usize = 512;
const HANDSHAKE_SLOT_POLL: Duration = Duration::from_millis(100);
const DNS_WORKERS: usize = 4;
const DNS_QUEUE_CAPACITY: usize = 128;
const PACKET_BUDGET: usize = 64;
const MAX_PUMP_QUEUES: usize = 4;

fn target_queue_count() -> usize {
    thread::available_parallelism()
        .map_or(1, usize::from)
        .clamp(1, MAX_PUMP_QUEUES)
}

fn open_queues(device: &Arc<dyn PacketDevice>, desired: usize) -> Vec<Arc<dyn PacketDevice>> {
    let mut queues = vec![Arc::clone(device)];
    while queues.len() < desired {
        match device.try_clone_queue() {
            Ok(Some(extra)) => queues.push(extra),
            Ok(None) => break,
            Err(error) => {
                tracing::debug!(
                    %error,
                    queues = queues.len(),
                    "stopped adding TUN queues; continuing with opened queues"
                );
                break;
            }
        }
    }
    queues
}

struct PendingTcpWorker {
    stream: TcpStream,
    flow: TcpFlow,
    client: crate::proxy::server::Client,
    peer: SocketAddr,
    tcp: Arc<Mutex<MixedTcp>>,
}

struct HandshakeSlots {
    used: Mutex<usize>,
    released: Condvar,
    limit: usize,
}

impl HandshakeSlots {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            used: Mutex::new(0),
            released: Condvar::new(),
            limit,
        })
    }

    /// Waits for a free slot; `None` once the runtime is stopping.
    fn acquire(self: &Arc<Self>, stopped: &AtomicBool) -> Option<HandshakeSlot> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if stopped.load(Ordering::Acquire) {
                return None;
            }
            if *used < self.limit {
                *used += 1;
                return Some(HandshakeSlot(Arc::clone(self)));
            }
            used = self
                .released
                .wait_timeout(used, HANDSHAKE_SLOT_POLL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

struct HandshakeSlot(Arc<HandshakeSlots>);

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        *self.0.used.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
        self.0.released.notify_one();
    }
}

struct Pump {
    device: Arc<dyn PacketDevice>,
    policy: Arc<TunnelPolicy>,
    listeners: Vec<TcpListener>,
    #[cfg(target_os = "linux")]
    active_tcp: Option<ActiveTcpConnector>,
    local_ips: Vec<IpAddr>,
    ipv4_broadcast: Option<Ipv4Addr>,
    tcp: Arc<Mutex<MixedTcp>>,
    tcp_spawner: SyncSender<PendingTcpWorker>,
    udp: Arc<PriorityQueue<Datagram>>,
    udp_fast: Arc<UdpFastPath>,
    udp_frame: Vec<u8>,
    udp_pool: Arc<BufferPool>,
    dns: Arc<DnsQueue>,
    clients: Arc<Clients>,
    stopped: Arc<AtomicBool>,
    table: ConnectionTable,
    mtu: usize,
    counters: PumpCounters,
}

#[derive(Default)]
struct PumpCounters {
    frames: u64,
    bad_checksum: u64,
    tcp: u64,
    written: u64,
    write_errors: u64,
    accepted: u64,
    tcp_refused: u64,
    foreign_tcp_dropped: u64,
    foreign_udp_dropped: u64,
    udp_queue_full: u64,
    udp_queue_disconnected: u64,
    dns_queue_full: u64,
}

impl Drop for Pump {
    fn drop(&mut self) {
        let totals = self.table.totals();
        tracing::debug!(
            frames = self.counters.frames,
            bad_checksum = self.counters.bad_checksum,
            tcp = self.counters.tcp,
            written = self.counters.written,
            write_errors = self.counters.write_errors,
            accepted = self.counters.accepted,
            tcp_refused = self.counters.tcp_refused,
            foreign_tcp_dropped = self.counters.foreign_tcp_dropped,
            foreign_udp_dropped = self.counters.foreign_udp_dropped,
            udp_queue_full = self.counters.udp_queue_full,
            udp_queue_disconnected = self.counters.udp_queue_disconnected,
            dns_queue_full = self.counters.dns_queue_full,
            relay_up = totals.up,
            relay_down = totals.down,
            "native packet pump counters"
        );
    }
}

/// Mixed TCP and UDP packet pump. Its owner retains the adapter, routes and
/// platform firewall and stops this pump before reverting them.
pub struct TunnelRuntime {
    device: Arc<dyn PacketDevice>,
    queues: Vec<Arc<dyn PacketDevice>>,
    table: ConnectionTable,
    stopped: Arc<AtomicBool>,
    threads: Vec<JoinHandle<io::Result<()>>>,
    tcp_spawn_thread: Option<JoinHandle<()>>,
    dns_queue: Arc<DnsQueue>,
    dns_threads: Vec<JoinHandle<()>>,
    udp_queue: Arc<PriorityQueue<Datagram>>,
    udp_thread: Option<JoinHandle<()>>,
    clients: Arc<Clients>,
    redirects: Vec<TcpRedirect>,
}

impl fmt::Debug for TunnelRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelRuntime")
            .field("running", &self.running())
            .finish_non_exhaustive()
    }
}

impl TunnelRuntime {
    pub fn start(
        device: Arc<dyn PacketDevice>,
        settings: &DeviceSettings,
        policy: Arc<TunnelPolicy>,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let (listeners, redirects, tcp) = {
            let tcp = MixedTcp::new_active(
                [Some(settings.ipv4), settings.ipv6]
                    .into_iter()
                    .flatten()
                    .map(|address| (address.local, address.peer)),
            )
            .map_err(io::Error::other)?;
            (Vec::new(), Vec::new(), tcp)
        };
        #[cfg(not(target_os = "linux"))]
        let (listeners, redirects, tcp) = {
            let mut listeners = Vec::new();
            let mut redirects = Vec::new();
            for address in [Some(settings.ipv4), settings.ipv6].into_iter().flatten() {
                let listener = TcpListener::bind(SocketAddr::new(address.local, 0))?;
                listener.set_nonblocking(true)?;
                redirects.push(TcpRedirect {
                    listener: listener.local_addr()?,
                    peer: address.peer,
                });
                listeners.push(listener);
            }
            let tcp = MixedTcp::new(redirects.iter().copied()).map_err(io::Error::other)?;
            (listeners, redirects, tcp)
        };
        let queues = open_queues(&device, target_queue_count());
        if queues.len() > 1 {
            tracing::info!(queues = queues.len(), "native multi-queue TUN active");
        }
        let mut runtime = Self {
            device,
            queues: queues.clone(),
            table: ConnectionTable::new(),
            stopped: Arc::new(AtomicBool::new(false)),
            threads: Vec::with_capacity(queues.len()),
            tcp_spawn_thread: None,
            dns_queue: Arc::new(DnsQueue::new(DNS_QUEUE_CAPACITY)),
            dns_threads: Vec::new(),
            udp_queue: Arc::new(PriorityQueue::new_udp()),
            udp_thread: None,
            clients: Arc::new(Clients::default()),
            redirects,
        };
        let mtu = usize::from(settings.mtu);
        runtime.start_dns_workers(&policy.dns, mtu)?;
        let udp_pool = Arc::new(BufferPool::default());
        let udp_fast = Arc::new(UdpFastPath::default());
        let udp_reply_device = Arc::clone(&queues[queues.len() - 1]);
        let udp = runtime.start_udp_worker(
            udp_reply_device,
            &policy,
            Arc::clone(&udp_fast),
            Arc::clone(&udp_pool),
            mtu,
        )?;
        let (tcp_spawn_tx, tcp_spawn_rx) = mpsc::sync_channel(MAX_TCP_HANDSHAKES);
        let spawn_policy = Arc::clone(&policy);
        let spawn_table = runtime.table.clone();
        let spawn_stopped = Arc::clone(&runtime.stopped);
        runtime.tcp_spawn_thread = Some(
            thread::Builder::new()
                .name("rosetun-tun-tcp-spawn".into())
                .stack_size(WORKER_STACK_BYTES)
                .spawn(move || {
                    run_tcp_spawner(tcp_spawn_rx, spawn_policy, spawn_table, spawn_stopped);
                })?,
        );
        let shared_tcp = Arc::new(Mutex::new(tcp));
        let local_ips: Vec<IpAddr> = [
            Some(settings.ipv4.local),
            settings.ipv6.map(|address| address.local),
        ]
        .into_iter()
        .flatten()
        .collect();
        let ipv4_broadcast = ipv4_subnet_broadcast(settings.ipv4.local, settings.ipv4.prefix);
        let queue_count = queues.len();
        let mut listeners = Some(listeners);
        for (index, queue_device) in queues.into_iter().enumerate() {
            #[cfg(target_os = "linux")]
            let active_tcp = Some(ActiveTcpConnector::new()?);
            let mut pump = Pump {
                device: queue_device,
                policy: Arc::clone(&policy),
                table: runtime.table.clone(),
                listeners: listeners.take().unwrap_or_default(),
                #[cfg(target_os = "linux")]
                active_tcp,
                local_ips: local_ips.clone(),
                ipv4_broadcast,
                tcp: Arc::clone(&shared_tcp),
                tcp_spawner: tcp_spawn_tx.clone(),
                udp: udp.clone(),
                udp_fast: Arc::clone(&udp_fast),
                udp_frame: Vec::new(),
                udp_pool: Arc::clone(&udp_pool),
                dns: Arc::clone(&runtime.dns_queue),
                clients: Arc::clone(&runtime.clients),
                stopped: Arc::clone(&runtime.stopped),
                mtu,
                counters: PumpCounters::default(),
            };
            let name = if queue_count == 1 {
                "rosetun-tun".to_owned()
            } else {
                format!("rosetun-tun-{index}")
            };
            runtime.threads.push(
                thread::Builder::new()
                    .name(name)
                    .spawn(move || pump.run())?,
            );
        }
        Ok(runtime)
    }

    fn start_udp_worker(
        &mut self,
        device: Arc<dyn PacketDevice>,
        policy: &Arc<TunnelPolicy>,
        fast: Arc<UdpFastPath>,
        pool: Arc<BufferPool>,
        mtu: usize,
    ) -> io::Result<Arc<PriorityQueue<Datagram>>> {
        let udp = Arc::new(PriorityQueue::new_udp());
        let mut pump = UdpPump::new(
            device,
            Arc::clone(policy),
            self.table.clone(),
            UDP_MAPPINGS,
            fast,
            pool,
            Arc::clone(&self.stopped),
            mtu,
        )?;
        let worker_queue = Arc::clone(&udp);
        self.udp_thread = Some(
            thread::Builder::new()
                .name("rosetun-tun-udp".into())
                .stack_size(WORKER_STACK_BYTES)
                .spawn(move || pump.run(&worker_queue))?,
        );
        self.udp_queue = Arc::clone(&udp);
        Ok(udp)
    }

    fn start_dns_workers(&mut self, dns: &Arc<DnsService>, mtu: usize) -> io::Result<()> {
        for _ in 0..DNS_WORKERS {
            let queue = Arc::clone(&self.dns_queue);
            let device = Arc::clone(&self.device);
            let dns = Arc::clone(dns);
            let stopped = Arc::clone(&self.stopped);
            self.dns_threads.push(
                thread::Builder::new()
                    .name("rosetun-tun-dns".into())
                    .stack_size(WORKER_STACK_BYTES)
                    .spawn(move || {
                        let mut reply_packet = Vec::with_capacity(mtu);
                        while let Some(query) = queue.pop(&stopped) {
                            if let Ok(reply) = dns.exchange(&query.payload) {
                                let header_overhead =
                                    if query.flow.source.is_ipv4() { 28 } else { 48 };
                                let max_payload = mtu.saturating_sub(header_overhead);
                                let reply = crate::dns::truncate_udp_reply(
                                    &query.payload,
                                    reply,
                                    max_payload,
                                );
                                write_reply_into(
                                    device.as_ref(),
                                    query.flow.destination,
                                    query.flow.source,
                                    &reply,
                                    mtu,
                                    &mut reply_packet,
                                );
                            }
                        }
                    })?,
            );
        }
        Ok(())
    }

    pub fn running(&self) -> bool {
        !self.threads.is_empty()
            && self.threads.iter().all(|worker| !worker.is_finished())
            && self
                .udp_thread
                .as_ref()
                .is_some_and(|worker| !worker.is_finished())
    }

    pub fn redirects(&self) -> &[TcpRedirect] {
        &self.redirects
    }

    pub fn traffic_probe(&self) -> Box<dyn TrafficProbe> {
        Box::new(self.table.probe())
    }

    pub(crate) fn table(&self) -> &ConnectionTable {
        &self.table
    }

    pub fn close_connection(&self, id: &str) -> bool {
        self.table.close_connection(id)
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        // Close active relayed connections before stopping the TUN queues so
        // local TCP teardowns can flush FIN/RST back to client sockets.
        self.table.shutdown();
        self.stopped.store(true, Ordering::Release);
        self.dns_queue.shutdown();
        self.udp_queue.close();
        let mut interrupted = Ok(());
        for queue in &self.queues {
            if let Err(error) = queue.interrupt()
                && interrupted.is_ok()
            {
                interrupted = Err(error);
            }
        }
        let mut result = Ok(());
        for worker in self.threads.drain(..) {
            let joined = worker
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("tunnel packet worker panicked")));
            if joined.is_err() && result.is_ok() {
                result = joined;
            }
        }
        if let Some(worker) = self.tcp_spawn_thread.take() {
            let _ = worker.join();
        }
        if let Some(worker) = self.udp_thread.take() {
            let _ = worker.join();
        }
        self.clients.close_and_wait();
        for worker in self.dns_threads.drain(..) {
            let _ = worker.join();
        }
        result.and(interrupted)
    }
}

impl Drop for TunnelRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl Pump {
    fn run(&mut self) -> io::Result<()> {
        crate::thread_priority::boost_dataplane_thread();
        let mut frame = vec![0; self.mtu + 1];
        while !self.stopped.load(Ordering::Acquire) {
            let now = Instant::now();
            self.accept(now);
            for index in 0..PACKET_BUDGET {
                let wait = if index == 0 {
                    PUMP_INTERVAL
                } else {
                    Duration::ZERO
                };
                match self.device.receive(&mut frame, wait) {
                    Ok(size) => {
                        self.counters.frames += 1;
                        if size <= self.mtu
                            && let Some(contents) = frame.get_mut(..size)
                        {
                            self.dispatch(contents, now);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    fn accept(&mut self, now: Instant) {
        #[cfg(target_os = "linux")]
        if let Some(active) = self.active_tcp.as_mut() {
            let mut ready = Vec::new();
            let mut failed = Vec::new();
            active.drain_ready(now, &mut ready, &mut failed);
            if !failed.is_empty() {
                let mut tcp = self.tcp.lock().unwrap_or_else(PoisonError::into_inner);
                for peer in failed {
                    tcp.close(peer, now);
                }
            }
            for (stream, peer) in ready {
                self.spawn_tcp_worker(stream, peer, now);
            }
        }
        let mut accepted = Vec::new();
        for listener in &self.listeners {
            for _ in 0..PACKET_BUDGET {
                let Ok(pair) = listener.accept() else {
                    break;
                };
                accepted.push(pair);
            }
        }
        for (stream, peer) in accepted {
            self.spawn_tcp_worker(stream, peer, now);
        }
    }

    fn spawn_tcp_worker(&mut self, stream: TcpStream, peer: SocketAddr, now: Instant) {
        let Some(flow) = self
            .tcp
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .accept(peer)
        else {
            return;
        };
        self.counters.accepted += 1;
        let Some(client) = self.clients.track(&stream, MAX_TCP_CONNECTIONS) else {
            self.refuse_tcp(peer, now, "connection limit or no free socket");
            return;
        };
        if self
            .tcp_spawner
            .try_send(PendingTcpWorker {
                stream,
                flow,
                client,
                peer,
                tcp: Arc::clone(&self.tcp),
            })
            .is_err()
        {
            self.refuse_tcp(peer, now, "too many pending handshakes");
        }
    }

    fn refuse_tcp(&mut self, peer: SocketAddr, now: Instant, reason: &'static str) {
        self.tcp
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .close(peer, now);
        self.counters.tcp_refused += 1;
        let count = self.counters.tcp_refused;
        if count.is_power_of_two() {
            tracing::warn!(reason, count, "refused a tunnel TCP connection");
        }
    }

    fn dispatch(&mut self, frame: &mut [u8], now: Instant) {
        let parsed = match Packet::parse(frame) {
            Ok(packet) => packet,
            Err(PacketError::Checksum) => {
                self.counters.bad_checksum += 1;
                return;
            }
            Err(_) => return,
        };
        if parsed.transport() == Transport::Tcp {
            self.counters.tcp += 1;
            let offset = parsed.header_offset();
            let length = parsed.len();
            let flow = TcpFlow {
                source: parsed.source(),
                destination: parsed.destination(),
            };
            let starts_connection = parsed.tcp_starts_connection();
            let is_rst = parsed.tcp_is_rst();
            #[cfg(target_os = "linux")]
            let redirected = {
                let mut tcp = self.tcp.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(active) = self.active_tcp.as_mut() {
                    tcp.redirect_in_place_with(
                        &mut frame[..length],
                        offset,
                        flow,
                        starts_connection,
                        is_rst,
                        now,
                        |local_ip, peer| active.connect(local_ip, peer, now),
                    )
                } else {
                    tcp.redirect_in_place(
                        &mut frame[..length],
                        offset,
                        flow,
                        starts_connection,
                        is_rst,
                        now,
                    )
                }
            };
            #[cfg(not(target_os = "linux"))]
            let redirected = self
                .tcp
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .redirect_in_place(
                    &mut frame[..length],
                    offset,
                    flow,
                    starts_connection,
                    is_rst,
                    now,
                );
            match redirected {
                Ok(TcpAction::Forward) => {
                    if self.device.send(&frame[..length]).is_ok() {
                        self.counters.written += 1;
                    } else {
                        self.counters.write_errors += 1;
                    }
                }
                Ok(TcpAction::Reset) => {
                    let mut rst = [0u8; MAX_TCP_RST_PACKET];
                    if let Ok(rst_len) = tcp_rst_reply(
                        &frame[..length],
                        offset,
                        flow.source,
                        flow.destination,
                        &mut rst,
                    ) {
                        if self.device.send(&rst[..rst_len]).is_ok() {
                            self.counters.written += 1;
                        } else {
                            self.counters.write_errors += 1;
                        }
                    }
                }
                Ok(TcpAction::Drop) => {
                    if !is_rst && !self.local_ips.contains(&flow.source.ip()) {
                        self.counters.foreign_tcp_dropped += 1;
                        #[cfg(windows)]
                        if !cfg!(test) {
                            reset_foreign_tcp_flow(flow);
                        }
                    }
                }
                Err(_) => {}
            }
            return;
        }
        if !self.local_ips.contains(&parsed.source().ip()) {
            self.counters.foreign_udp_dropped += 1;
            let count = self.counters.foreign_udp_dropped;
            if count <= 16 || count.is_power_of_two() {
                tracing::debug!(
                    dst_port = parsed.destination().port(),
                    count,
                    "dropped non-TUN UDP datagram"
                );
            }
            return;
        }
        let Some(payload) = parsed.udp_payload() else {
            return;
        };
        let flow = TcpFlow {
            source: parsed.source(),
            destination: parsed.destination(),
        };
        if is_non_routable_udp_destination(flow.destination.ip(), self.ipv4_broadcast) {
            return;
        }
        if flow.destination.port() == 53 {
            if !self.dns.try_push(Datagram {
                flow,
                payload: payload.to_vec(),
            }) {
                self.counters.dns_queue_full += 1;
            }
            return;
        }
        // Steady-state UDP flows send directly from `Pump` without copying or
        // waking `UdpPump`; cold-path or contended Low flows go to the priority queue.
        let priority = match self.udp_fast.try_send(
            flow,
            payload,
            self.policy.generation(),
            &mut self.udp_frame,
        ) {
            FastSend::Sent => return,
            FastSend::Enqueue(priority) => priority,
        };
        // Opening a SOCKS association, looking up processes, and resolving
        // rule addresses can block. The device reader only queues a datagram.
        let buffered = self.udp_pool.take(payload);
        let dropped = match self.udp_fast.enqueue(
            &self.udp,
            priority,
            Datagram {
                flow,
                payload: buffered,
            },
        ) {
            Ok(()) => return,
            Err(PushError::Full(datagram)) => {
                self.counters.udp_queue_full += 1;
                datagram
            }
            Err(PushError::Disconnected(datagram)) => {
                self.counters.udp_queue_disconnected += 1;
                datagram
            }
        };
        self.udp_pool.put(dropped.payload);
    }
}

fn ipv4_subnet_broadcast(local: IpAddr, prefix: u8) -> Option<Ipv4Addr> {
    let IpAddr::V4(addr) = local else {
        return None;
    };
    if prefix >= 31 {
        return None;
    }
    let host_mask = u32::MAX >> prefix;
    Some(Ipv4Addr::from(u32::from(addr) | host_mask))
}

fn is_non_routable_udp_destination(ip: IpAddr, tun_broadcast: Option<Ipv4Addr>) -> bool {
    ip.is_multicast()
        || ip.is_unspecified()
        || matches!(
            ip,
            IpAddr::V4(addr) if addr.is_broadcast() || tun_broadcast == Some(addr)
        )
}

fn run_tcp_spawner(
    receiver: mpsc::Receiver<PendingTcpWorker>,
    policy: Arc<TunnelPolicy>,
    table: ConnectionTable,
    stopped: Arc<AtomicBool>,
) {
    let slots = HandshakeSlots::new(MAX_TCP_HANDSHAKES);
    while let Ok(job) = receiver.recv() {
        let Some(slot) = slots.acquire(&stopped) else {
            job.tcp
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .close(job.peer, Instant::now());
            continue;
        };
        let policy = Arc::clone(&policy);
        let table = table.clone();
        let stopped = Arc::clone(&stopped);
        let tcp_fallback = Arc::clone(&job.tcp);
        let peer = job.peer;
        let spawned = thread::Builder::new()
            .name("rosetun-tun-tcp".into())
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || {
                struct PeerCloseGuard {
                    _client: crate::proxy::server::Client,
                    tcp: Arc<Mutex<MixedTcp>>,
                    peer: SocketAddr,
                }
                impl Drop for PeerCloseGuard {
                    fn drop(&mut self) {
                        self.tcp
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .close(self.peer, Instant::now());
                    }
                }
                let guard = PeerCloseGuard {
                    _client: job.client,
                    tcp: job.tcp,
                    peer,
                };
                // Freed when this thread ends, which is when the relay pool
                // takes the connection over.
                let _slot = slot;
                if let Err(error) =
                    tunnel_tcp(job.stream, job.flow, &policy, &table, &stopped, guard)
                {
                    tracing::debug!(kind = ?error.kind(), "native TCP worker ended with an error");
                }
            });
        if spawned.is_err() {
            tcp_fallback
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .close(peer, Instant::now());
        }
    }
}

fn tunnel_tcp(
    mut stream: TcpStream,
    flow: TcpFlow,
    policy: &TunnelPolicy,
    table: &ConnectionTable,
    stopped: &AtomicBool,
    guard: impl Send + 'static,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(FLOW_TIMEOUT))?;
    stream.set_write_timeout(Some(FLOW_TIMEOUT))?;
    if flow.destination.port() == 53 {
        return tcp_dns(&mut stream, policy.dns.as_ref(), stopped);
    }
    let sniffed = native_sniff(&mut stream, &SniffLimits::default()).inspect_err(|error| {
        tracing::debug!(
            stage = "sniff",
            dst_port = flow.destination.port(),
            kind = ?error.kind(),
            os_error = error.raw_os_error(),
            "native TCP sniff failed"
        );
    })?;
    let domain = sniffed.sniffed.and_then(|sniffed| sniffed.domain);
    let Some(selected) = policy.select(&flow, ConnectionNetwork::Tcp, domain) else {
        return Ok(());
    };
    let route = selected.meta.route.clone();
    let dial_target = outbound_target(flow.destination, &selected);
    let Ok(registration) = table.register(selected.meta) else {
        tracing::debug!(stage = "register", "connection table is full");
        return Ok(());
    };
    registration.attach(&stream);
    let upstream = selected
        .dialer
        .connect(&dial_target, FLOW_TIMEOUT)
        .inspect_err(|error| {
            tracing::debug!(
                stage = "connect",
                ?route,
                dst_port = flow.destination.port(),
                kind = ?error.kind(),
                os_error = error.raw_os_error(),
                "native TCP upstream connect failed"
            );
        })?;
    if route == FlowRoute::Direct {
        tracing::debug!(
            dst_port = flow.destination.port(),
            "native direct TCP connected"
        );
    }
    let priority = selected.priority;
    #[cfg(windows)]
    let guard = (guard, receive_buffers::tune(&stream, &upstream));
    with_handoff_guard(guard, || {
        native_relay(stream, upstream, registration, sniffed.buffered, priority);
    });
    Ok(())
}

/// Sends the known domain name to proxy/exit outbounds so the remote server
/// resolves CDN records near the exit; direct flows keep the original IP.
fn outbound_target(destination: SocketAddr, selected: &policy::Selected) -> Target {
    if selected.domain_known && selected.meta.route != FlowRoute::Direct {
        Target {
            host: Host::Domain(selected.meta.host.clone()),
            port: destination.port(),
        }
    } else {
        target(destination)
    }
}

fn tcp_dns(client: &mut TcpStream, dns: &DnsService, stopped: &AtomicBool) -> io::Result<()> {
    while !stopped.load(Ordering::Acquire) {
        let mut size = [0; 2];
        client.read_exact(&mut size)?;
        let mut request = vec![0; usize::from(u16::from_be_bytes(size))];
        client.read_exact(&mut request)?;
        let reply = dns.exchange(&request).map_err(io::Error::other)?;
        let length = u16::try_from(reply.len()).map_err(io::Error::other)?;
        client.write_all(&length.to_be_bytes())?;
        client.write_all(&reply)?;
    }
    Ok(())
}

fn target(address: SocketAddr) -> Target {
    Target {
        host: Host::Ip(address.ip()),
        port: address.port(),
    }
}

fn write_reply_into(
    device: &dyn PacketDevice,
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
    out: &mut Vec<u8>,
) -> bool {
    udp_reply_into(source, destination, payload, mtu, out).is_ok() && device.send(out).is_ok()
}

/// Aborts an orphaned IPv4 TCP socket bound to a non-TUN local IP (for example,
/// a physical adapter address from before the tunnel came up or during a
/// reconnect without Kill Switch) so the owning application immediately sees a
/// reset and opens a fresh connection through the TUN interface.
#[cfg(windows)]
#[expect(unsafe_code, reason = "SetTcpEntry Win32 IP Helper call")]
fn reset_foreign_tcp_flow(flow: TcpFlow) {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP_STATE_DELETE_TCB, MIB_TCPROW_LH, MIB_TCPROW_LH_0, SetTcpEntry,
    };

    let (SocketAddr::V4(source), SocketAddr::V4(destination)) = (flow.source, flow.destination)
    else {
        tracing::debug!(
            dst_port = flow.destination.port(),
            "dropped non-TUN IPv6 TCP packet without SetTcpEntry"
        );
        return;
    };
    let src_ip = *source.ip();
    let dst_ip = *destination.ip();
    if src_ip.is_loopback()
        || src_ip.is_unspecified()
        || src_ip.is_multicast()
        || src_ip.is_broadcast()
        || dst_ip.is_loopback()
        || dst_ip.is_unspecified()
        || dst_ip.is_multicast()
        || dst_ip.is_broadcast()
    {
        return;
    }
    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 {
            dwState: MIB_TCP_STATE_DELETE_TCB as u32,
        },
        dwLocalAddr: u32::from_ne_bytes(src_ip.octets()),
        dwLocalPort: u32::from(source.port().to_be()),
        dwRemoteAddr: u32::from_ne_bytes(dst_ip.octets()),
        dwRemotePort: u32::from(destination.port().to_be()),
    };
    // SAFETY: `row` is a valid initialized `MIB_TCPROW_LH` passed synchronously.
    let status = unsafe { SetTcpEntry(&row) };
    if status == NO_ERROR {
        tracing::debug!(
            dst_port = destination.port(),
            "reset orphaned non-TUN TCP socket via SetTcpEntry"
        );
    } else {
        tracing::debug!(
            status,
            dst_port = destination.port(),
            "SetTcpEntry did not reset non-TUN TCP socket"
        );
    }
}

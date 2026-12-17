use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::packet::{Packet, PacketError, Transport, rewrite_endpoints_in_place};

const FIRST_PORT: u16 = 1024;
const FLOW_LIMIT: usize = 16_384;
const HANDSHAKE_UNANSWERED: Duration = Duration::from_secs(15);
const HANDSHAKE_IDLE: Duration = Duration::from_secs(60);
const RST_COOLDOWN: Duration = Duration::from_secs(5);
const PORT_REUSE_DELAY: Duration = Duration::from_secs(60);

/// A listener on the local TUN address and the peer whose route leads back to TUN.
#[derive(Clone, Copy)]
pub struct TcpRedirect {
    pub listener: SocketAddr,
    pub peer: IpAddr,
}

impl fmt::Debug for TcpRedirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpRedirect")
            .field("ipv4", &self.listener.is_ipv4())
            .finish_non_exhaustive()
    }
}

/// The endpoints before redirection, used for policy, DNS and process lookup.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFlow {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

impl fmt::Debug for TcpFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpFlow").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RedirectError {
    #[error("invalid tunnel TCP redirection addresses")]
    Address,
    #[error("no tunnel TCP redirection for this address family")]
    Family,
    #[error("tunnel TCP redirection table is full")]
    Capacity,
    #[error("invalid tunnel TCP packet: {0}")]
    Packet(#[from] PacketError),
}

#[derive(Clone, Copy)]
struct FamilyConfig {
    local: IpAddr,
    listener_port: Option<u16>,
    peer: IpAddr,
}

struct Mapping {
    peer: SocketAddr,
    local: SocketAddr,
    opened: Instant,
    saw_reply: bool,
    state: State,
}

enum State {
    Pending,
    Accepted,
    Closed { until: Instant },
}

impl Mapping {
    fn close(&mut self, until: Instant, closed: &mut HashSet<SocketAddr>) {
        self.state = match self.state {
            State::Closed { until: existing } => State::Closed {
                until: existing.min(until),
            },
            State::Pending | State::Accepted => {
                closed.insert(self.peer);
                State::Closed { until }
            }
        };
    }
}

pub trait TcpStack {
    fn redirect(
        &mut self,
        packet: &Packet<'_>,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, RedirectError>;

    fn accept(&mut self, peer: SocketAddr) -> Option<TcpFlow>;

    fn close(&mut self, peer: SocketAddr, now: Instant);
}

/// TCP address translation into the host stack with a distinct peer port per flow.
pub struct MixedTcp {
    v4: Option<FamilyConfig>,
    v6: Option<FamilyConfig>,
    flows: HashMap<TcpFlow, Mapping>,
    by_peer: HashMap<SocketAddr, TcpFlow>,
    cooldown: HashMap<SocketAddr, Instant>,
    closed: HashSet<SocketAddr>,
    next_port: u16,
    reap_at: Option<Instant>,
}

impl fmt::Debug for MixedTcp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MixedTcp")
            .field("ipv4", &self.v4.is_some())
            .field("ipv6", &self.v6.is_some())
            .field("flows", &self.flows.len())
            .finish_non_exhaustive()
    }
}

/// Outcome of in-place TCP NAT translation for a packet read from TUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpAction {
    /// The packet was rewritten in place and should be injected back into TUN.
    Forward,
    /// The packet should be silently dropped.
    Drop,
    /// The packet is an orphaned non-SYN client segment; inject a synthetic RST.
    Reset,
}

enum RedirectPlan {
    Forward(SocketAddr, SocketAddr),
    Drop,
    Reset,
}

impl MixedTcp {
    pub fn new(redirects: impl IntoIterator<Item = TcpRedirect>) -> Result<Self, RedirectError> {
        Self::from_configs(redirects.into_iter().map(|redirect| {
            if redirect.listener.port() == 0 {
                return Err(RedirectError::Address);
            }
            Ok(FamilyConfig {
                local: redirect.listener.ip(),
                listener_port: Some(redirect.listener.port()),
                peer: redirect.peer,
            })
        }))
    }

    /// Creates a redirector where each new TCP flow uses a per-flow local socket
    /// opened via an active `connect()` (RFC 793 simultaneous open on Linux) so
    /// inbound redirected SYNs match an existing `nf_conntrack` `SYN_SENT` entry
    /// and pass host firewalls with default `INPUT DROP` policies (`ufw`,
    /// `firewalld`, etc.).
    #[cfg_attr(
        not(any(target_os = "linux", test)),
        expect(dead_code, reason = "used by Linux active-open TCP runtime")
    )]
    pub(crate) fn new_active(
        families: impl IntoIterator<Item = (IpAddr, IpAddr)>,
    ) -> Result<Self, RedirectError> {
        Self::from_configs(families.into_iter().map(|(local, peer)| {
            Ok(FamilyConfig {
                local,
                listener_port: None,
                peer,
            })
        }))
    }

    fn from_configs(
        configs: impl IntoIterator<Item = Result<FamilyConfig, RedirectError>>,
    ) -> Result<Self, RedirectError> {
        let mut table = Self {
            v4: None,
            v6: None,
            flows: HashMap::new(),
            by_peer: HashMap::new(),
            cooldown: HashMap::new(),
            closed: HashSet::new(),
            next_port: FIRST_PORT,
            reap_at: None,
        };
        for config in configs {
            let config = config?;
            if config.local.is_ipv4() != config.peer.is_ipv4()
                || config.local == config.peer
                || !unicast(config.local)
                || !unicast(config.peer)
            {
                return Err(RedirectError::Address);
            }
            let family = if config.peer.is_ipv4() {
                &mut table.v4
            } else {
                &mut table.v6
            };
            if family.replace(config).is_some() {
                return Err(RedirectError::Address);
            }
        }
        Ok(table)
    }

    fn reap(&mut self, now: Instant) {
        if self.reap_at.is_some_and(|next| now < next) {
            return;
        }
        self.reap_at = now.checked_add(Duration::from_secs(1));
        self.flows.retain(|_, mapping| {
            let live = match mapping.state {
                State::Pending => {
                    let limit = if mapping.saw_reply {
                        HANDSHAKE_IDLE
                    } else {
                        HANDSHAKE_UNANSWERED
                    };
                    now.saturating_duration_since(mapping.opened) < limit
                }
                State::Accepted => true,
                State::Closed { until } => now < until,
            };
            if !live {
                self.by_peer.remove(&mapping.peer);
                self.closed.remove(&mapping.peer);
            }
            live
        });
        self.cooldown.retain(|_, until| now < *until);
    }

    fn evict_closed_flows(&mut self) {
        if self.closed.is_empty() {
            return;
        }
        for peer in self.closed.drain() {
            if let Some(&flow) = self.by_peer.get(&peer)
                && let Some(Mapping {
                    state: State::Closed { until },
                    ..
                }) = self.flows.get(&flow)
            {
                self.cooldown.insert(peer, *until);
                self.by_peer.remove(&peer);
                self.flows.remove(&flow);
            }
        }
    }

    fn allocate_peer(&mut self, ip: IpAddr, now: Instant) -> Result<SocketAddr, RedirectError> {
        if self.flows.len() >= FLOW_LIMIT {
            self.evict_closed_flows();
            if self.flows.len() >= FLOW_LIMIT {
                return Err(RedirectError::Capacity);
            }
        }
        for _ in FIRST_PORT..=u16::MAX {
            let port = self.next_port;
            self.next_port = port.checked_add(1).unwrap_or(FIRST_PORT);
            let candidate = SocketAddr::new(ip, port);
            if self.by_peer.contains_key(&candidate) {
                continue;
            }
            if let Some(&until) = self.cooldown.get(&candidate) {
                if now < until {
                    continue;
                }
                self.cooldown.remove(&candidate);
            }
            return Ok(candidate);
        }
        // Under heavy port churn, reclaim the oldest cooled-down peer port
        // instead of failing new connections while inactive ports sit in TIME_WAIT.
        if let Some((&oldest_peer, _)) = self
            .cooldown
            .iter()
            .filter(|(peer, _)| peer.ip() == ip && !self.by_peer.contains_key(peer))
            .min_by_key(|(_, until)| *until)
        {
            self.cooldown.remove(&oldest_peer);
            return Ok(oldest_peer);
        }
        Err(RedirectError::Capacity)
    }

    fn plan_redirect_with<F>(
        &mut self,
        flow: TcpFlow,
        starts_connection: bool,
        is_rst: bool,
        now: Instant,
        open_local: F,
    ) -> Result<RedirectPlan, RedirectError>
    where
        F: FnOnce(IpAddr, SocketAddr) -> Option<SocketAddr>,
    {
        self.reap(now);
        let config = if flow.source.is_ipv4() {
            self.v4
        } else {
            self.v6
        }
        .ok_or(RedirectError::Family)?;
        if flow.source.ip() == config.local {
            if let Some(&original) = self.by_peer.get(&flow.destination) {
                if let Some(mapping) = self.flows.get_mut(&original)
                    && mapping.local == flow.source
                {
                    // In active-open mode, the helper socket's own outbound
                    // bare SYN (SYN without ACK) only exists to prime
                    // nf_conntrack and must never be forwarded to the client.
                    if config.listener_port.is_none() && starts_connection {
                        return Ok(RedirectPlan::Drop);
                    }
                    mapping.saw_reply = true;
                    if is_rst {
                        mapping.close(now + RST_COOLDOWN, &mut self.closed);
                    }
                    return Ok(RedirectPlan::Forward(original.destination, original.source));
                }
                return Ok(RedirectPlan::Drop);
            }
            if config
                .listener_port
                .is_some_and(|port| flow.source.port() == port)
            {
                // Only this listener can send a segment on the reverse mapping.
                return Ok(RedirectPlan::Drop);
            }
        }
        if flow.source.ip() != config.local
            || (flow.destination.ip() == config.peer && flow.destination.port() != 53)
            || flow.destination.ip() == config.local
            || !unicast(flow.destination.ip())
        {
            return Ok(RedirectPlan::Drop);
        }
        if let Some(mapped) = self.flows.get_mut(&flow) {
            let peer = mapped.peer;
            let local = mapped.local;
            if let State::Closed { until } = mapped.state {
                if starts_connection {
                    self.flows.remove(&flow);
                    self.by_peer.remove(&peer);
                    self.closed.remove(&peer);
                    self.cooldown.insert(peer, until);
                } else {
                    if is_rst {
                        mapped.close(now + RST_COOLDOWN, &mut self.closed);
                    }
                    return Ok(RedirectPlan::Forward(peer, local));
                }
            } else {
                if is_rst {
                    mapped.close(now + RST_COOLDOWN, &mut self.closed);
                }
                return Ok(RedirectPlan::Forward(peer, local));
            }
        }
        if !starts_connection {
            // Never reply with RST to an incoming RST (avoids RST loops).
            return Ok(if is_rst {
                RedirectPlan::Drop
            } else {
                RedirectPlan::Reset
            });
        }
        let peer = self.allocate_peer(config.peer, now)?;
        let local = match config.listener_port {
            Some(port) => SocketAddr::new(config.local, port),
            None => {
                let Some(local) = open_local(config.local, peer) else {
                    return Ok(RedirectPlan::Drop);
                };
                if local.ip() != config.local || local.port() == 0 {
                    return Err(RedirectError::Address);
                }
                local
            }
        };
        self.by_peer.insert(peer, flow);
        self.flows.insert(
            flow,
            Mapping {
                peer,
                local,
                opened: now,
                saw_reply: false,
                state: State::Pending,
            },
        );
        Ok(RedirectPlan::Forward(peer, local))
    }

    /// Translates a parsed TCP packet in place without allocating a new buffer.
    pub(crate) fn redirect_in_place(
        &mut self,
        frame: &mut [u8],
        offset: usize,
        flow: TcpFlow,
        starts_connection: bool,
        is_rst: bool,
        now: Instant,
    ) -> Result<TcpAction, RedirectError> {
        self.redirect_in_place_with(
            frame,
            offset,
            flow,
            starts_connection,
            is_rst,
            now,
            |_, _| None,
        )
    }

    /// Translates a parsed TCP packet in place, invoking `open_local` when a new
    /// active-open flow needs a local socket bound and connected before the
    /// client SYN is injected back into the TUN device.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors parsed packet metadata plus active-open callback without extra allocation"
    )]
    pub(crate) fn redirect_in_place_with<F>(
        &mut self,
        frame: &mut [u8],
        offset: usize,
        flow: TcpFlow,
        starts_connection: bool,
        is_rst: bool,
        now: Instant,
        open_local: F,
    ) -> Result<TcpAction, RedirectError>
    where
        F: FnOnce(IpAddr, SocketAddr) -> Option<SocketAddr>,
    {
        let (new_source, new_destination) =
            match self.plan_redirect_with(flow, starts_connection, is_rst, now, open_local)? {
                RedirectPlan::Forward(src, dst) => (src, dst),
                RedirectPlan::Drop => return Ok(TcpAction::Drop),
                RedirectPlan::Reset => return Ok(TcpAction::Reset),
            };
        rewrite_endpoints_in_place(
            frame,
            offset,
            Transport::Tcp,
            flow.source,
            flow.destination,
            new_source,
            new_destination,
        )?;
        Ok(TcpAction::Forward)
    }
}

impl TcpStack for MixedTcp {
    fn redirect(
        &mut self,
        packet: &Packet<'_>,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, RedirectError> {
        if packet.transport() != Transport::Tcp {
            return Ok(None);
        }
        let flow = TcpFlow {
            source: packet.source(),
            destination: packet.destination(),
        };
        let RedirectPlan::Forward(new_source, new_destination) = self.plan_redirect_with(
            flow,
            packet.tcp_starts_connection(),
            packet.tcp_is_rst(),
            now,
            |_, _| None,
        )?
        else {
            return Ok(None);
        };
        Ok(Some(packet.rewrite(new_source, new_destination)?))
    }

    fn accept(&mut self, peer: SocketAddr) -> Option<TcpFlow> {
        let flow = *self.by_peer.get(&peer)?;
        let mapping = self.flows.get_mut(&flow)?;
        if matches!(mapping.state, State::Pending) {
            mapping.state = State::Accepted;
            Some(flow)
        } else {
            None
        }
    }

    fn close(&mut self, peer: SocketAddr, now: Instant) {
        if let Some(flow) = self.by_peer.get(&peer)
            && let Some(mapping) = self.flows.get_mut(flow)
        {
            mapping.close(now + PORT_REUSE_DELAY, &mut self.closed);
        }
    }
}

fn unicast(ip: IpAddr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || matches!(ip, IpAddr::V4(addr) if addr.is_broadcast()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun::packet::tcp_test_packet;

    #[test]
    fn mixed_redirection_rewrites_both_directions_and_recovers_original_flow() {
        for (client, destination, listener, peer) in [
            (
                "192.0.2.1:25000",
                "198.51.100.1:443",
                "192.0.2.1:45000",
                "192.0.2.2",
            ),
            (
                "[2001:db8::1]:25000",
                "[2001:db8:1::1]:443",
                "[2001:db8::1]:45000",
                "2001:db8::2",
            ),
        ] {
            let client = client.parse().unwrap();
            let destination = destination.parse().unwrap();
            let listener = listener.parse().unwrap();
            let peer = peer.parse().unwrap();
            let now = Instant::now();
            let mut nat = MixedTcp::new([TcpRedirect { listener, peer }]).unwrap();
            let syn = tcp_test_packet(client, destination, 0x02);
            let injection = nat
                .redirect(&Packet::parse(&syn).unwrap(), now)
                .unwrap()
                .unwrap();
            let injection = Packet::parse(&injection).unwrap();
            assert_eq!(injection.destination(), listener);
            assert_eq!(injection.source().ip(), peer);
            assert!(injection.tcp_starts_connection());

            let reply = tcp_test_packet(listener, injection.source(), 0x12);
            let original = nat
                .redirect(&Packet::parse(&reply).unwrap(), now)
                .unwrap()
                .unwrap();
            let original = Packet::parse(&original).unwrap();
            assert_eq!(original.source(), destination);
            assert_eq!(original.destination(), client);
            assert!(!original.tcp_starts_connection());
            assert_eq!(
                nat.accept(injection.source()),
                Some(TcpFlow {
                    source: client,
                    destination
                })
            );
            assert!(nat.accept(injection.source()).is_none());
        }
    }

    #[test]
    fn mixed_redirection_keeps_flows_with_the_same_source_port_separate() {
        let client = "192.0.2.1:25000".parse().unwrap();
        let listener = "192.0.2.1:45000".parse().unwrap();
        let mut nat = MixedTcp::new([TcpRedirect {
            listener,
            peer: "192.0.2.2".parse().unwrap(),
        }])
        .unwrap();
        let now = Instant::now();
        let mut redirect_to = |destination: &str| {
            let syn = tcp_test_packet(client, destination.parse().unwrap(), 0x02);
            let injection = nat
                .redirect(&Packet::parse(&syn).unwrap(), now)
                .unwrap()
                .unwrap();
            Packet::parse(&injection).unwrap().source()
        };
        let first = redirect_to("198.51.100.1:443");
        assert_eq!(redirect_to("198.51.100.1:443"), first);
        assert_ne!(redirect_to("198.51.100.2:443"), first);
    }

    #[test]
    fn a_new_syn_after_close_allocates_a_fresh_peer_port_without_reusing_the_closed_one() {
        let client = "192.0.2.1:25000".parse().unwrap();
        let destination = "198.51.100.1:443".parse().unwrap();
        let listener = "192.0.2.1:45000".parse().unwrap();
        let mut nat = MixedTcp::new([TcpRedirect {
            listener,
            peer: "192.0.2.2".parse().unwrap(),
        }])
        .unwrap();
        let now = Instant::now();
        let syn = tcp_test_packet(client, destination, 0x02);
        let first_peer = Packet::parse(
            &nat.redirect(&Packet::parse(&syn).unwrap(), now)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
        .source();
        assert_eq!(
            nat.accept(first_peer),
            Some(TcpFlow {
                source: client,
                destination
            })
        );
        nat.close(first_peer, now);
        let second_peer = Packet::parse(
            &nat.redirect(&Packet::parse(&syn).unwrap(), now)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
        .source();
        assert_ne!(second_peer, first_peer);
        assert!(nat.closed.is_empty());
        assert_eq!(nat.cooldown[&first_peer], now + PORT_REUSE_DELAY);
        assert_eq!(
            nat.accept(second_peer),
            Some(TcpFlow {
                source: client,
                destination
            })
        );
    }

    #[test]
    fn rst_segment_shortens_cooldown_and_unanswered_syn_expires_promptly() {
        let client = "192.0.2.1:25000".parse().unwrap();
        let destination = "198.51.100.1:443".parse().unwrap();
        let listener = "192.0.2.1:45000".parse().unwrap();
        let mut nat = MixedTcp::new([TcpRedirect {
            listener,
            peer: "192.0.2.2".parse().unwrap(),
        }])
        .unwrap();
        let start = Instant::now();

        let syn = tcp_test_packet(client, destination, 0x02);
        let peer = Packet::parse(
            &nat.redirect(&Packet::parse(&syn).unwrap(), start)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
        .source();

        // Unanswered SYN expires after HANDSHAKE_UNANSWERED (15s), well before 60s.
        let after_unanswered = start + Duration::from_secs(16);
        let probe_syn = tcp_test_packet("192.0.2.1:25001".parse().unwrap(), destination, 0x02);
        let _ = nat
            .redirect(&Packet::parse(&probe_syn).unwrap(), after_unanswered)
            .unwrap();
        assert!(nat.accept(peer).is_none());

        // RST from client transitions flow to short cooldown (5s instead of 60s).
        let peer2 = Packet::parse(
            &nat.redirect(&Packet::parse(&syn).unwrap(), after_unanswered)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
        .source();
        let rst = tcp_test_packet(client, destination, 0x04);
        let _ = nat
            .redirect(&Packet::parse(&rst).unwrap(), after_unanswered)
            .unwrap();
        let after_rst = after_unanswered + Duration::from_secs(6);
        let _ = nat
            .redirect(&Packet::parse(&probe_syn).unwrap(), after_rst)
            .unwrap();
        assert!(!nat.by_peer.contains_key(&peer2));
        assert!(nat.closed.is_empty());
    }

    #[test]
    fn full_table_only_evicts_closed_peers_and_preserves_reset_deadlines() {
        let listener = "192.0.2.1:45000".parse().unwrap();
        let destination = "198.51.100.1:443".parse().unwrap();
        let mut nat = MixedTcp::new([TcpRedirect {
            listener,
            peer: "192.0.2.2".parse().unwrap(),
        }])
        .unwrap();
        let now = Instant::now();
        let open = |nat: &mut MixedTcp, index: usize| {
            let source = SocketAddr::from(([192, 0, 2, 1], 10000 + index as u16));
            let syn = tcp_test_packet(source, destination, 2);
            nat.redirect(&Packet::parse(&syn).unwrap(), now)
                .map(|frame| Packet::parse(&frame.unwrap()).unwrap().source())
        };
        let peer = open(&mut nat, 0).unwrap();
        let live = open(&mut nat, 1).unwrap();
        for i in 2..FLOW_LIMIT {
            open(&mut nat, i).unwrap();
        }
        assert_eq!(open(&mut nat, FLOW_LIMIT), Err(RedirectError::Capacity));
        let rst = tcp_test_packet(listener, peer, 4);
        nat.redirect(&Packet::parse(&rst).unwrap(), now).unwrap();
        nat.close(peer, now);
        assert_eq!(nat.closed.len(), 1);
        assert_ne!(open(&mut nat, FLOW_LIMIT).unwrap(), peer);
        assert!(nat.closed.is_empty());
        assert_eq!(nat.cooldown[&peer], now + RST_COOLDOWN);
        assert!(nat.accept(peer).is_none());
        assert!(nat.accept(live).is_some());
        assert_eq!(nat.flows.len(), FLOW_LIMIT);
    }

    #[test]
    fn active_open_drops_helper_bare_syn_and_completes_simultaneous_open() {
        for (client, destination, local_ip, peer_ip, helper_port) in [
            (
                "172.19.0.1:25000",
                "198.51.100.1:443",
                "172.19.0.1",
                "172.19.0.2",
                51_000u16,
            ),
            (
                "[2001:db8::1]:25000",
                "[2001:db8:1::1]:443",
                "2001:db8::1",
                "2001:db8::2",
                51_001u16,
            ),
        ] {
            let client: SocketAddr = client.parse().unwrap();
            let destination: SocketAddr = destination.parse().unwrap();
            let local_ip: IpAddr = local_ip.parse().unwrap();
            let peer_ip: IpAddr = peer_ip.parse().unwrap();
            let helper_local = SocketAddr::new(local_ip, helper_port);
            let now = Instant::now();
            let mut nat = MixedTcp::new_active([(local_ip, peer_ip)]).unwrap();

            // 1. User SYN triggers active open once and rewrites to peer -> helper_local.
            let mut opens = 0usize;
            let mut syn = tcp_test_packet(client, destination, 0x02);
            let parsed = Packet::parse(&syn).unwrap();
            let offset = parsed.header_offset();
            let flow = TcpFlow {
                source: parsed.source(),
                destination: parsed.destination(),
            };
            assert_eq!(
                nat.redirect_in_place_with(&mut syn, offset, flow, true, false, now, |ip, peer| {
                    opens += 1;
                    assert_eq!(ip, local_ip);
                    assert_eq!(peer.ip(), peer_ip);
                    Some(helper_local)
                })
                .unwrap(),
                TcpAction::Forward
            );
            assert_eq!(opens, 1);
            let injected = Packet::parse(&syn).unwrap();
            let synthetic_peer = injected.source();
            assert_eq!(synthetic_peer.ip(), peer_ip);
            assert_eq!(injected.destination(), helper_local);

            // 2. Retransmitted user SYN reuses the same mapping without opening a second socket.
            let mut syn_retransmit = tcp_test_packet(client, destination, 0x02);
            let offset = Packet::parse(&syn_retransmit).unwrap().header_offset();
            assert_eq!(
                nat.redirect_in_place_with(
                    &mut syn_retransmit,
                    offset,
                    flow,
                    true,
                    false,
                    now,
                    |_, _| {
                        opens += 1;
                        Some(SocketAddr::new(local_ip, helper_port + 1))
                    }
                )
                .unwrap(),
                TcpAction::Forward
            );
            assert_eq!(opens, 1);
            let injected_retransmit = Packet::parse(&syn_retransmit).unwrap();
            assert_eq!(injected_retransmit.source(), synthetic_peer);
            assert_eq!(injected_retransmit.destination(), helper_local);

            // 3. Helper's own outbound bare SYN (SYN without ACK) MUST be dropped.
            let mut helper_syn = tcp_test_packet(helper_local, synthetic_peer, 0x02);
            let offset = Packet::parse(&helper_syn).unwrap().header_offset();
            let rev_flow = TcpFlow {
                source: helper_local,
                destination: synthetic_peer,
            };
            assert_eq!(
                nat.redirect_in_place(&mut helper_syn, offset, rev_flow, true, false, now)
                    .unwrap(),
                TcpAction::Drop
            );

            // 4. Helper's SYN+ACK is rewritten back to destination -> client.
            let mut helper_syn_ack = tcp_test_packet(helper_local, synthetic_peer, 0x12);
            let offset = Packet::parse(&helper_syn_ack).unwrap().header_offset();
            assert_eq!(
                nat.redirect_in_place(&mut helper_syn_ack, offset, rev_flow, false, false, now)
                    .unwrap(),
                TcpAction::Forward
            );
            let to_client = Packet::parse(&helper_syn_ack).unwrap();
            assert_eq!(to_client.source(), destination);
            assert_eq!(to_client.destination(), client);

            // 5. Client ACK is rewritten to synthetic_peer -> helper_local.
            let mut client_ack = tcp_test_packet(client, destination, 0x10);
            let offset = Packet::parse(&client_ack).unwrap().header_offset();
            assert_eq!(
                nat.redirect_in_place(&mut client_ack, offset, flow, false, false, now)
                    .unwrap(),
                TcpAction::Forward
            );
            let to_helper = Packet::parse(&client_ack).unwrap();
            assert_eq!(to_helper.source(), synthetic_peer);
            assert_eq!(to_helper.destination(), helper_local);

            // 6. Accept recovers the original flow once.
            assert_eq!(nat.accept(synthetic_peer), Some(flow));
            assert!(nat.accept(synthetic_peer).is_none());
        }
    }

    #[test]
    fn active_open_allows_tcp_dns_to_peer_and_cleans_up_failed_connects() {
        let local_ip: IpAddr = "172.19.0.1".parse().unwrap();
        let peer_ip: IpAddr = "172.19.0.2".parse().unwrap();
        let now = Instant::now();
        let mut nat = MixedTcp::new_active([(local_ip, peer_ip)]).unwrap();

        // Failed active connect leaves no orphan mapping.
        let client: SocketAddr = "172.19.0.1:30000".parse().unwrap();
        let dns_dest: SocketAddr = "172.19.0.2:53".parse().unwrap();
        let flow = TcpFlow {
            source: client,
            destination: dns_dest,
        };
        let mut syn = tcp_test_packet(client, dns_dest, 0x02);
        let offset = Packet::parse(&syn).unwrap().header_offset();
        assert_eq!(
            nat.redirect_in_place_with(&mut syn, offset, flow, true, false, now, |_, _| None)
                .unwrap(),
            TcpAction::Drop
        );
        assert!(nat.flows.is_empty());
        assert!(nat.by_peer.is_empty());

        // Successful active connect to 172.19.0.2:53 redirects cleanly.
        let helper_local = SocketAddr::new(local_ip, 52_000);
        assert_eq!(
            nat.redirect_in_place_with(&mut syn, offset, flow, true, false, now, |_, _| {
                Some(helper_local)
            })
            .unwrap(),
            TcpAction::Forward
        );
        let injected = Packet::parse(&syn).unwrap();
        assert_eq!(injected.destination(), helper_local);
        assert_eq!(nat.accept(injected.source()), Some(flow));
    }

    #[test]
    fn orphaned_non_syn_client_segment_triggers_reset_while_rst_is_dropped() {
        let now = Instant::now();
        let mut nat = MixedTcp::new([
            TcpRedirect {
                listener: "172.19.0.1:45000".parse().unwrap(),
                peer: "172.19.0.2".parse().unwrap(),
            },
            TcpRedirect {
                listener: "[fd00:1::1]:45000".parse().unwrap(),
                peer: "fd00:1::2".parse().unwrap(),
            },
        ])
        .unwrap();

        for (client, destination) in [
            ("172.19.0.1:50000", "198.51.100.7:443"),
            ("[fd00:1::1]:50000", "[2001:db8::7]:443"),
        ] {
            let client: SocketAddr = client.parse().unwrap();
            let destination: SocketAddr = destination.parse().unwrap();
            let flow = TcpFlow {
                source: client,
                destination,
            };

            // Orphaned ACK from an established socket after tunnel restart -> Reset.
            let mut ack = tcp_test_packet(client, destination, 0x10);
            let offset = Packet::parse(&ack).unwrap().header_offset();
            assert_eq!(
                nat.redirect_in_place(&mut ack, offset, flow, false, false, now)
                    .unwrap(),
                TcpAction::Reset
            );

            // Incoming RST for an unknown flow MUST be dropped to avoid RST loops.
            let mut rst = tcp_test_packet(client, destination, 0x04);
            let offset = Packet::parse(&rst).unwrap().header_offset();
            assert_eq!(
                nat.redirect_in_place(&mut rst, offset, flow, false, true, now)
                    .unwrap(),
                TcpAction::Drop
            );
        }

        // Reverse segment from the local listener with no mapping is dropped, never reset.
        let listener: SocketAddr = "172.19.0.1:45000".parse().unwrap();
        let unknown_peer: SocketAddr = "172.19.0.2:49152".parse().unwrap();
        let rev_flow = TcpFlow {
            source: listener,
            destination: unknown_peer,
        };
        let mut rev_ack = tcp_test_packet(listener, unknown_peer, 0x10);
        let offset = Packet::parse(&rev_ack).unwrap().header_offset();
        assert_eq!(
            nat.redirect_in_place(&mut rev_ack, offset, rev_flow, false, false, now)
                .unwrap(),
            TcpAction::Drop
        );
    }
}

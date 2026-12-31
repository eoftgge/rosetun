use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use rosetun_config::{Node, Outbound, StreamSettings, TlsMode, Transport, XrayObservatory};
use rosetun_ipc::{ErrorCode, HelperError};

use super::dns;

/// Matches the server check's wait for the system resolver.
const DIRECT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a connect asks the network's DNS servers whether the network is
/// up after the system resolver failed.
#[cfg(not(test))]
const NETWORK_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub(super) struct SuccessfulEndpoint {
    pub(super) server: String,
    pub(super) address: IpAddr,
    /// Normalized host -> IP for all resolved hosts of this node (used by Xray balancers).
    pub(super) members: HashMap<String, IpAddr>,
}

impl SuccessfulEndpoint {
    pub(super) fn lookup(&self, server: &str) -> Option<IpAddr> {
        let key = normalize_server(server);
        self.members
            .get(&key)
            .copied()
            .or_else(|| (self.server == key).then_some(self.address))
    }

    pub(super) fn contains_address(&self, address: IpAddr) -> bool {
        self.address == address || self.members.values().any(|&ip| ip == address)
    }
}

/// Resolved IP addresses for one node (single server or all resolved members of
/// an [`rosetun_config::Outbound::XrayBalancer`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedNodeEndpoints {
    pub(super) primary: IpAddr,
    pub(super) members: HashMap<String, IpAddr>,
}

impl ResolvedNodeEndpoints {
    pub(super) fn single(server: &str, address: IpAddr) -> Self {
        let mut members = HashMap::new();
        members.insert(normalize_server(server), address);
        Self {
            primary: address,
            members,
        }
    }

    pub(super) fn from_members(primary: IpAddr, members: HashMap<String, IpAddr>) -> Self {
        Self { primary, members }
    }

    pub(super) fn ip_for(&self, server: &str) -> Option<IpAddr> {
        server
            .parse::<IpAddr>()
            .ok()
            .or_else(|| self.members.get(&normalize_server(server)).copied())
    }

    pub(super) fn push_unique_ips(&self, out: &mut Vec<IpAddr>) {
        if !out.contains(&self.primary) {
            out.push(self.primary);
        }
        for &ip in self.members.values() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }

    pub(super) fn into_successful(self, server: &str) -> SuccessfulEndpoint {
        SuccessfulEndpoint {
            server: normalize_server(server),
            address: self.primary,
            members: self.members,
        }
    }
}

pub(super) fn normalize_server(server: &str) -> String {
    server.trim_end_matches('.').to_ascii_lowercase()
}

pub(super) fn protected_endpoints(
    node: &Node,
    cached: Option<&SuccessfulEndpoint>,
) -> Result<ResolvedNodeEndpoints, HelperError> {
    let err = || {
        HelperError::new(
            ErrorCode::RoutingFailed,
            "cannot resolve a new server name while protection is active; use an IP address or the last connected server",
        )
    };
    let Outbound::XrayBalancer(balancer) = &node.outbound else {
        if let Ok(address) = node.server.parse::<IpAddr>() {
            return Ok(ResolvedNodeEndpoints::single(&node.server, address));
        }
        let address = cached
            .and_then(|endpoint| endpoint.lookup(&node.server))
            .ok_or_else(err)?;
        return Ok(ResolvedNodeEndpoints::single(&node.server, address));
    };
    let mut members = HashMap::new();
    let mut primary = None;
    for member in &balancer.members {
        let key = normalize_server(&member.server);
        if let Some(&existing) = members.get(&key) {
            primary.get_or_insert(existing);
            continue;
        }
        let ip = member
            .server
            .parse::<IpAddr>()
            .ok()
            .or_else(|| cached.and_then(|endpoint| endpoint.lookup(&member.server)));
        if let Some(ip) = ip {
            members.insert(key, ip);
            primary.get_or_insert(ip);
        }
    }
    primary
        .map(|primary| ResolvedNodeEndpoints::from_members(primary, members))
        .ok_or_else(err)
}

#[cfg(test)]
pub(super) fn protected_endpoint(
    node: &Node,
    cached: Option<&SuccessfulEndpoint>,
) -> Result<IpAddr, HelperError> {
    protected_endpoints(node, cached).map(|resolved| resolved.primary)
}

/// Who looks a server name up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NameLookup {
    System,
    /// The service's own queries to the network's DNS servers. Under Lockdown
    /// without a tunnel the system resolver cannot get out: on Windows its
    /// queries leave from Dnscache, which Lockdown must never permit, since
    /// every program's lookups go through it.
    Direct,
    /// The dataplane's own loopback DNS, used while a session is up (in both
    /// TUN and local proxy modes) so server lookups stay inside the tunnel and
    /// work under a kill switch.
    Engine(SocketAddr),
}

impl NameLookup {
    /// Direct only while Lockdown is on and no tunnel carries the system
    /// resolver's queries; through the tunnel they do not leak.
    pub(super) fn new(lockdown: bool, tunnel_up: bool) -> Self {
        if lockdown && !tunnel_up {
            Self::Direct
        } else {
            Self::System
        }
    }
}

/// A server name that was not looked up.
#[derive(Debug)]
pub(super) struct Unresolved {
    pub(super) error: HelperError,
    /// The network is not up yet, so a later try may succeed.
    pub(super) offline: bool,
}

pub(super) fn resolve_quiet(
    server: &str,
    port: u16,
    lookup: NameLookup,
) -> Result<Vec<IpAddr>, HelperError> {
    lookup_name(server, port, lookup).map_err(|failure| failure.error)
}

pub(super) fn lookup_name(
    server: &str,
    port: u16,
    lookup: NameLookup,
) -> Result<Vec<IpAddr>, Unresolved> {
    // The status carries this message to the GUI and to reports; the
    // server's name stays in the log line of `Session::resolve_server`.
    let failed = |error: &dyn std::fmt::Display, offline| Unresolved {
        error: HelperError::new(
            ErrorCode::ServerNameUnresolved,
            format!("failed to resolve the VPN server name: {error}"),
        ),
        offline,
    };
    let addresses = match lookup {
        NameLookup::System => (server, port)
            .to_socket_addrs()
            .map_err(|error| failed(&error, false))?
            .map(|address| address.ip())
            .collect::<Vec<_>>(),
        NameLookup::Direct => {
            rosetun_dns::resolve(server, DIRECT_RESOLVE_TIMEOUT).map_err(|error| {
                let offline = matches!(
                    error,
                    rosetun_dns::ResolveError::NoServers | rosetun_dns::ResolveError::Unreachable
                );
                failed(&error, offline)
            })?
        }
        NameLookup::Engine(address) => dns::resolve_name(address, server, DIRECT_RESOLVE_TIMEOUT)
            .into_iter()
            .map(IpAddr::V4)
            .collect(),
    };

    if addresses.is_empty() {
        return Err(Unresolved {
            error: HelperError::new(
                ErrorCode::ServerNameUnresolved,
                "the VPN server name resolved to no addresses",
            ),
            offline: false,
        });
    }

    Ok(addresses)
}

/// Asks the network's DNS servers directly: no server, or sockets that fail
/// before any reply, mean the network is not up yet.
#[cfg(not(test))]
pub(super) fn network_down(server: &str) -> bool {
    rosetun_dns::wire::labels(server).is_some()
        && matches!(
            rosetun_dns::resolve(server, NETWORK_PROBE_TIMEOUT),
            Err(rosetun_dns::ResolveError::NoServers | rosetun_dns::ResolveError::Unreachable)
        )
}

pub(super) fn select_endpoint(addresses: &[IpAddr]) -> Result<IpAddr, HelperError> {
    addresses
        .iter()
        .copied()
        .find(IpAddr::is_ipv4)
        .or_else(|| addresses.first().copied())
        .ok_or_else(|| {
            HelperError::new(
                ErrorCode::RoutingFailed,
                "VPN endpoint resolved to no addresses",
            )
        })
}

fn preserve_stream_host(original_server: &str, stream: &mut StreamSettings) {
    if original_server.parse::<IpAddr>().is_err() {
        match &mut stream.tls {
            TlsMode::Tls(params) => {
                params.sni.get_or_insert_with(|| original_server.to_owned());
            }
            TlsMode::Reality(params) => {
                params.sni.get_or_insert_with(|| original_server.to_owned());
            }
            TlsMode::Plain => {}
        }

        match &mut stream.transport {
            Transport::Ws { host, .. }
            | Transport::HttpUpgrade { host, .. }
            | Transport::Xhttp { host, .. } => {
                host.get_or_insert_with(|| original_server.to_owned());
            }
            Transport::Tcp | Transport::Grpc { .. } => {}
        }
    }
}

pub(super) fn node_with_endpoint(node: &Node, endpoint: IpAddr) -> Node {
    let mut prepared = node.clone();
    preserve_stream_host(&node.server, &mut prepared.stream);
    prepared.server = endpoint.to_string();
    prepared
}

pub(super) fn node_with_endpoints(node: &Node, endpoints: &ResolvedNodeEndpoints) -> Node {
    let mut prepared = node.clone();
    let Outbound::XrayBalancer(balancer) = &mut prepared.outbound else {
        preserve_stream_host(&node.server, &mut prepared.stream);
        prepared.server = endpoints.primary.to_string();
        return prepared;
    };

    let mut kept = Vec::with_capacity(balancer.members.len());
    for mut member in std::mem::take(&mut balancer.members) {
        if let Some(ip) = endpoints.ip_for(&member.server) {
            preserve_stream_host(&member.server, &mut member.stream);
            member.server = ip.to_string();
            kept.push(member);
        }
    }
    if kept.is_empty() {
        // Unreachable when `endpoints` came from resolving `node`, but never emit
        // an empty balancer.
        prepared.server = endpoints.primary.to_string();
        return prepared;
    }

    prepared.server = kept[0].server.clone();
    prepared.port = kept[0].port;
    balancer.members = kept;

    if let Some(fallback) = balancer.fallback_tag.as_deref()
        && !balancer.members.iter().any(|m| m.tag == fallback)
    {
        balancer.fallback_tag = None;
    }

    let members = &balancer.members;
    let has_member = |prefix: &String| members.iter().any(|m| m.tag.starts_with(prefix.as_str()));
    balancer.selector.retain(has_member);
    for reserve in &mut balancer.reserves {
        reserve.selector.retain(has_member);
    }
    balancer
        .reserves
        .retain(|reserve| !reserve.selector.is_empty());
    if balancer.selector.is_empty() && !balancer.reserves.is_empty() {
        let next = balancer.reserves.remove(0);
        balancer.selector = next.selector;
        balancer.strategy = next.strategy;
    }
    if balancer.selector.is_empty() {
        let first_tag = balancer.members[0].tag.clone();
        if balancer.fallback_tag.as_deref() == Some(first_tag.as_str()) {
            balancer.fallback_tag = None;
        }
        balancer.selector.push(first_tag);
    }

    if let Some(observatory) = &mut balancer.observatory {
        let subject_selector = match observatory {
            XrayObservatory::Standard(obs) => &mut obs.subject_selector,
            XrayObservatory::Burst(obs) => &mut obs.subject_selector,
        };
        subject_selector.retain(|prefix| {
            balancer
                .members
                .iter()
                .any(|m| m.tag.starts_with(prefix.as_str()))
        });
        if subject_selector.is_empty() {
            *subject_selector = balancer.selector.clone();
        }
    }

    prepared
}

#[cfg(test)]
mod tests {
    use rosetun_config::{
        Hysteria2Params, Node, NodeId, Outbound, StreamSettings, TlsMode, TlsParams,
    };

    use super::node_with_endpoint;

    #[test]
    fn resolved_hysteria2_endpoint_keeps_the_server_name_for_tls() {
        let node = Node {
            id: NodeId::new("test"),
            name: "Test".into(),
            server: "example.com".into(),
            port: 443,
            outbound: Outbound::Hysteria2(Hysteria2Params {
                password: "test-secret".into(),
                obfs_password: None,
                port_ranges: Vec::new(),
                up_mbps: None,
                down_mbps: None,
            }),
            stream: StreamSettings {
                tls: TlsMode::Tls(TlsParams::default()),
                ..Default::default()
            },
            raw: None,
        };
        let prepared = node_with_endpoint(&node, "192.0.2.1".parse().unwrap());
        assert_eq!(prepared.server, "192.0.2.1");
        let TlsMode::Tls(tls) = prepared.stream.tls else {
            panic!("expected TLS");
        };
        assert_eq!(tls.sni.as_deref(), Some("example.com"));
    }
}

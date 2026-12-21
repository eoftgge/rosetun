//! Top-level facade tying the rule engine, sniffer, DNS service, connection
//! table and local mixed proxy into one lifecycle for `rosetun-helper-privileged`.
//!
//! All state stays in memory on blocking worker threads. `Debug` never prints
//! credentials, destinations or addresses.

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;

use crate::{DelayInbound, TrafficProbe};
use rosetun_config::{ConnectionNetwork, DnsSettings, ExitId, ListRef, UploadedListFormat};
use rustls::pki_types::CertificateDer;

use crate::conntable::ConnectionTable;
use crate::dns::{DnsError, DnsOptions, DnsServer, DnsService};
use crate::net::{Credentials, Dialer, DirectDialer, Resolve, Socks5Dialer, SystemResolver};
use crate::proxy::{
    EntryAccount, EntryServer, NameLookup, Outbounds, Policy, ProxyServer, Query, Router,
    RouterConfig, ServerError, Sniffing, TcpSniff, Verdict,
};
use crate::rules::{Flow, ListContent, ListInput, Route, RuleEngine, RulePlan, RulesError};
#[cfg(not(windows))]
use crate::sniff::sniff_stream as tcp_sniff_stream;
#[cfg(windows)]
use crate::sniff::sniff_stream_ready as tcp_sniff_stream;
use crate::sniff::{SniffLimits, sniff_quic_datagram};

use crate::tun::{
    DeviceSettings, PacketDevice, PhysicalEgress, ProcessLookup, TunnelPolicy, TunnelRuntime,
};

/// Upper bound on reading one staged list file from disk.
const MAX_LIST_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Authenticated loopback SOCKS5 upstream (an Xray or sing-box outbound worker).
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamProxy {
    pub address: SocketAddr,
    pub username: String,
    pub password: String,
}

impl fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxy")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl UpstreamProxy {
    fn to_dialer(&self) -> Arc<dyn Dialer> {
        let credentials =
            (!self.username.is_empty() || !self.password.is_empty()).then(|| Credentials {
                username: self.username.clone(),
                password: self.password.clone(),
            });
        Arc::new(Socks5Dialer::new(self.address, credentials))
    }
}

/// One extra exit's outbound tag and upstream SOCKS5 worker.
#[derive(Clone, PartialEq, Eq)]
pub struct ExitUpstream {
    pub exit: ExitId,
    pub tag: String,
    pub upstream: UpstreamProxy,
}

impl fmt::Debug for ExitUpstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExitUpstream")
            .field("exit", &self.exit)
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}

/// Outbound SOCKS5 endpoints the data plane routes to (beside `direct` and `block`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct OutboundEndpoints {
    /// Main proxy worker; `None` makes `Proxy` decisions fail closed.
    pub proxy: Option<UpstreamProxy>,
    /// Extra exit workers keyed by [`ExitId`].
    pub exits: Vec<ExitUpstream>,
}

impl fmt::Debug for OutboundEndpoints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundEndpoints")
            .field("proxy", &self.proxy.is_some())
            .field("exits", &self.exits.len())
            .finish()
    }
}

/// The inbounds of the proxy mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProxyListen {
    /// HTTP and SOCKS5 on one port, on each of these. Anything but loopback only
    /// with sharing on.
    pub addresses: Vec<SocketAddr>,
    /// Loopback DNS answered by the data plane: with no adapter, it is how the
    /// service checks a session, and how it looks names up behind a kill switch.
    pub dns: SocketAddr,
}

/// Complete configuration to start one [`Dataplane`] session.
pub struct DataplaneConfig {
    pub listen: LocalProxyListen,
    pub dns: DnsSettings,
    pub dns_options: DnsOptions,
    pub rules: RulePlan,
    pub outbounds: OutboundEndpoints,
    pub delay: Option<DelayInbound>,
    pub router: RouterConfig,
    pub sniff: SniffLimits,
    /// Optional resolver for `direct` flows; defaults to the built-in [`DnsService`].
    pub direct_resolver: Option<Arc<dyn Resolve>>,
}

impl fmt::Debug for DataplaneConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataplaneConfig")
            .field("listeners", &self.listen.addresses.len())
            .field("has_delay_entry", &self.delay.is_some())
            .field("outbounds", &self.outbounds)
            .finish_non_exhaustive()
    }
}

/// Why starting or updating a [`Dataplane`] failed.
#[derive(Debug, thiserror::Error)]
pub enum DataplaneError {
    #[error("rule compilation failed: {0}")]
    Rules(#[from] RulesError),
    #[error("DNS service initialization failed: {0}")]
    Dns(#[from] DnsError),
    #[error("local proxy server failed: {0}")]
    Proxy(#[from] ServerError),
    #[error("DNS listener failed: {0}")]
    DnsListener(#[source] io::Error),
    #[error("native tunnel startup failed: {0}")]
    Tunnel(#[source] io::Error),
    #[error("internal entry listener failed: {0}")]
    EntryListener(#[source] io::Error),
    #[error("list file could not be read: {0}")]
    ListIo(#[source] io::Error),
    #[error("list file exceeds size limit")]
    ListTooLarge,
}

/// Loads staged `.srs` / `.json` list files (as stored by the helper's list
/// store) into [`ListInput`]s ready for [`RulePlan::lists`].
pub fn load_list_files(entries: &[(ListRef, &Path)]) -> Result<Vec<ListInput>, DataplaneError> {
    let mut loaded = Vec::with_capacity(entries.len());
    for (reference, path) in entries {
        let bytes = read_bounded_file(path, MAX_LIST_FILE_BYTES)?;
        let content = match reference.format {
            UploadedListFormat::Binary => ListContent::Srs(bytes),
            UploadedListFormat::Source => ListContent::Source(bytes),
        };
        loaded.push(ListInput {
            tag: reference.tag.clone(),
            content,
        });
    }
    Ok(loaded)
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, DataplaneError> {
    let file = File::open(path).map_err(DataplaneError::ListIo)?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(DataplaneError::ListIo)?;
    if bytes.len() as u64 > max_bytes {
        return Err(DataplaneError::ListTooLarge);
    }
    Ok(bytes)
}

struct RulePolicy {
    engine: Arc<RuleEngine>,
    resolver: Arc<dyn Resolve>,
}

impl Policy for RulePolicy {
    fn decide(&self, query: &Query<'_>) -> Verdict {
        self.decide_with_priority(query).0
    }

    fn decide_with_priority(&self, query: &Query<'_>) -> (Verdict, rosetun_config::FlowPriority) {
        let flow = Flow {
            domain: query.domain,
            dst_port: Some(query.dst_port),
            network: Some(query.network),
            ip: query.ip,
            process: None,
        };
        let decision = self.engine.decide(&flow, self.resolver.as_ref());
        let verdict = match decision.route {
            Route::Direct => Verdict::Direct,
            Route::Block => Verdict::Block,
            Route::Proxy => Verdict::Proxy,
            Route::Exit(exit) => Verdict::Exit(exit),
        };
        (verdict, decision.priority)
    }
}

struct DnsNameLookup(Arc<DnsService>);

impl NameLookup for DnsNameLookup {
    fn domain_for(&self, ip: IpAddr) -> Option<String> {
        self.0.domain_for(ip)
    }
}

struct DefaultSniffer {
    limits: SniffLimits,
}

impl Sniffing for DefaultSniffer {
    fn sniff_tcp(&self, stream: &mut TcpStream) -> io::Result<TcpSniff> {
        let result = tcp_sniff_stream(stream, &self.limits)?;
        Ok(TcpSniff {
            domain: result.sniffed.and_then(|sniffed| sniffed.domain),
            buffered: result.buffered,
        })
    }

    fn sniff_udp(&self, datagram: &[u8]) -> Option<String> {
        sniff_quic_datagram(datagram).and_then(|sniffed| sniffed.domain)
    }
}

/// Running local-proxy data plane (Stage 1: mixed HTTP/SOCKS5 proxy, built-in
/// DoH DNS server, rule engine, sniffer, connection table, and optional
/// authenticated delay/subscription entry).
pub struct Dataplane {
    router: Arc<Router>,
    dns: Arc<DnsService>,
    direct_resolver: Arc<dyn Resolve>,
    dns_options: DnsOptions,
    dns_server: DnsServer,
    proxy_server: Option<ProxyServer>,
    native: Option<NativePlane>,
    entry_server: Option<EntryServer>,
    dns_addr: SocketAddr,
}

pub struct NativeTunnel {
    pub device: Arc<dyn PacketDevice>,
    pub settings: DeviceSettings,
    pub egress: PhysicalEgress,
    pub process: Arc<dyn ProcessLookup>,
}

impl fmt::Debug for NativeTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeTunnel").finish_non_exhaustive()
    }
}

struct NativePlane {
    runtime: TunnelRuntime,
    policy: Arc<TunnelPolicy>,
    egress: PhysicalEgress,
}

impl fmt::Debug for Dataplane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dataplane")
            .field("proxy_listeners", &self.proxy_addrs().len())
            .field("has_delay_entry", &self.entry_server.is_some())
            .field("active_connections", &self.router.table().active_count())
            .finish_non_exhaustive()
    }
}

impl Dataplane {
    /// Starts the data plane with the system trust store for DoH TLS verification.
    pub fn start(config: DataplaneConfig) -> Result<Self, DataplaneError> {
        Self::start_inner(config, None, None, None)
    }

    /// Starts the data plane using custom root certificates for DoH TLS
    /// verification (primarily for loopback end-to-end tests).
    pub fn start_with_roots(
        config: DataplaneConfig,
        roots: Vec<CertificateDer<'static>>,
    ) -> Result<Self, DataplaneError> {
        Self::start_inner(config, Some(roots), None, None)
    }

    /// Only authenticated entry traffic and diagnostics listen on local sockets.
    pub fn start_native(
        config: DataplaneConfig,
        tunnel: NativeTunnel,
    ) -> Result<Self, DataplaneError> {
        Self::start_inner(config, None, Some(tunnel), None)
    }

    /// Starts with the rule table the session validated before bringing up its outbounds.
    pub fn start_prepared(
        config: DataplaneConfig,
        tunnel: Option<NativeTunnel>,
        engine: RuleEngine,
    ) -> Result<Self, DataplaneError> {
        Self::start_inner(config, None, tunnel, Some(engine))
    }

    fn start_inner(
        config: DataplaneConfig,
        roots: Option<Vec<CertificateDer<'static>>>,
        tunnel: Option<NativeTunnel>,
        engine: Option<RuleEngine>,
    ) -> Result<Self, DataplaneError> {
        let engine = match engine {
            Some(engine) => engine,
            None => RuleEngine::compile(&config.rules)?,
        };

        // Route DoH through the main proxy when available; otherwise direct via
        // literal IP (the system resolver is never invoked for literal IPs).
        let doh_dialer: Arc<dyn Dialer> = config.outbounds.proxy.as_ref().map_or_else(
            || Arc::new(DirectDialer::new(Arc::new(SystemResolver))) as Arc<dyn Dialer>,
            UpstreamProxy::to_dialer,
        );

        let dns = Arc::new(match roots {
            Some(roots) => {
                DnsService::with_roots(&config.dns, doh_dialer, config.dns_options, roots)?
            }
            None => DnsService::new(&config.dns, doh_dialer, config.dns_options)?,
        });

        let direct_resolver: Arc<dyn Resolve> = config
            .direct_resolver
            .unwrap_or_else(|| Arc::clone(&dns) as Arc<dyn Resolve>);

        let binding = tunnel.as_ref().map(|tunnel| tunnel.egress);
        let outbounds = build_outbounds(&config.outbounds, Arc::clone(&direct_resolver), binding);
        let (policy, native): (Arc<dyn Policy>, Option<NativePlane>) = match tunnel {
            Some(tunnel) => {
                let policy = Arc::new(TunnelPolicy::new(
                    engine,
                    outbounds.clone(),
                    Arc::clone(&dns),
                    tunnel.process,
                ));
                let runtime =
                    TunnelRuntime::start(tunnel.device, &tunnel.settings, Arc::clone(&policy))
                        .map_err(DataplaneError::Tunnel)?;
                (
                    Arc::new(|_: &Query<'_>| Verdict::Block),
                    Some(NativePlane {
                        runtime,
                        policy,
                        egress: tunnel.egress,
                    }),
                )
            }
            None => (
                Arc::new(RulePolicy {
                    engine: Arc::new(engine),
                    resolver: Arc::clone(&dns) as Arc<dyn Resolve>,
                }),
                None,
            ),
        };
        let outbounds = Arc::new(outbounds);
        let exit_tags: Vec<(String, ExitId)> = config
            .outbounds
            .exits
            .iter()
            .map(|exit| (exit.tag.clone(), exit.exit.clone()))
            .collect();

        let table = ConnectionTable::new();
        let router = Arc::new(
            Router::new(policy, outbounds, table, config.router)
                .with_names(Arc::new(DnsNameLookup(Arc::clone(&dns))))
                .with_sniffing(Arc::new(DefaultSniffer {
                    limits: config.sniff,
                })),
        );

        let dns_server = DnsServer::bind(Arc::clone(&dns), &[config.listen.dns])
            .map_err(DataplaneError::DnsListener)?;
        let dns_addr = dns_server
            .local_addrs()
            .into_iter()
            .next()
            .unwrap_or(config.listen.dns);

        let proxy_server = if native.is_none() {
            Some(ProxyServer::bind(
                Arc::clone(&router),
                &config.listen.addresses,
            )?)
        } else {
            None
        };

        let entry_server = match config.delay {
            Some(delay) => {
                let accounts = EntryAccount::from_delay_inbound(&delay, &exit_tags);
                Some(
                    EntryServer::bind(Arc::clone(&router), delay.address, accounts)
                        .map_err(DataplaneError::EntryListener)?,
                )
            }
            None => None,
        };

        Ok(Self {
            router,
            dns,
            direct_resolver,
            dns_options: config.dns_options,
            dns_server,
            proxy_server,
            native,
            entry_server,
            dns_addr,
        })
    }

    /// Actual bound addresses of the local mixed proxy.
    pub fn proxy_addrs(&self) -> &[SocketAddr] {
        self.proxy_server
            .as_ref()
            .map_or(&[], ProxyServer::local_addrs)
    }

    /// Actual bound loopback address of the built-in UDP/TCP DNS listener.
    pub fn dns_addr(&self) -> SocketAddr {
        self.dns_addr
    }

    /// Actual bound address of the authenticated delay/subscription SOCKS5 entry.
    pub fn delay_addr(&self) -> Option<SocketAddr> {
        self.entry_server.as_ref().map(EntryServer::local_addr)
    }

    pub fn connections(&self) -> &ConnectionTable {
        self.router.table()
    }

    /// Returns a [`TrafficProbe`] compatible with the helper's traffic monitor.
    pub fn traffic_probe(&self) -> Box<dyn TrafficProbe> {
        if let Some(native) = &self.native {
            return native.runtime.traffic_probe();
        }
        Box::new(self.router.table().probe())
    }

    /// Actively shuts down an active connection by id.
    pub fn close_connection(&self, id: &str) -> bool {
        if let Some(native) = &self.native {
            return native.runtime.close_connection(id);
        }
        self.router.table().close_connection(id)
    }

    pub fn dns(&self) -> &Arc<DnsService> {
        &self.dns
    }

    /// Compiles and swaps the rule engine in place without restarting listeners.
    pub fn update_rules(&self, plan: &RulePlan) -> Result<(), DataplaneError> {
        let engine = RuleEngine::compile(plan)?;
        if let Some(native) = &self.native {
            native.policy.replace_rules(engine);
        } else {
            self.router.set_policy(Arc::new(RulePolicy {
                engine: Arc::new(engine),
                resolver: Arc::clone(&self.dns) as Arc<dyn Resolve>,
            }));
        }
        Ok(())
    }

    /// Swaps the outbound SOCKS5 workers and DoH upstream dialer in place.
    pub fn update_outbounds(&self, endpoints: OutboundEndpoints) {
        let doh_dialer: Arc<dyn Dialer> = endpoints.proxy.as_ref().map_or_else(
            || Arc::new(DirectDialer::new(Arc::new(SystemResolver))) as Arc<dyn Dialer>,
            UpstreamProxy::to_dialer,
        );
        self.dns.set_dialer(doh_dialer);
        let binding = self.native.as_ref().map(|native| native.egress);
        let outbounds = build_outbounds(&endpoints, Arc::clone(&self.direct_resolver), binding);
        if let Some(native) = &self.native {
            native.policy.replace_outbounds(outbounds.clone());
        }
        self.router.set_outbounds(Arc::new(outbounds));
    }

    /// Updates a running session while preserving the bound sockets and connection table.
    pub fn update_session(
        &self,
        engine: RuleEngine,
        endpoints: OutboundEndpoints,
        dns: Option<&DnsSettings>,
        delay: &DelayInbound,
    ) -> Result<(), DataplaneError> {
        let doh_dialer: Arc<dyn Dialer> = endpoints.proxy.as_ref().map_or_else(
            || Arc::new(DirectDialer::new(Arc::new(SystemResolver))) as Arc<dyn Dialer>,
            UpstreamProxy::to_dialer,
        );
        if let Some(settings) = dns {
            self.dns
                .replace(DnsService::new(settings, doh_dialer, self.dns_options)?);
        } else {
            self.dns.set_dialer(doh_dialer);
        }
        let exit_tags = endpoints
            .exits
            .iter()
            .map(|exit| (exit.tag.clone(), exit.exit.clone()))
            .collect::<Vec<_>>();
        let binding = self.native.as_ref().map(|native| native.egress);
        let engine = Arc::new(engine);
        let outbounds = Arc::new(build_outbounds(
            &endpoints,
            Arc::clone(&self.direct_resolver),
            binding,
        ));
        let active_table = if let Some(native) = &self.native {
            native
                .policy
                .replace_shared(Arc::clone(&engine), Arc::clone(&outbounds));
            self.router.set_outbounds(Arc::clone(&outbounds));
            native.runtime.table()
        } else {
            let policy = Arc::new(RulePolicy {
                engine: Arc::clone(&engine),
                resolver: Arc::clone(&self.dns) as Arc<dyn Resolve>,
            });
            self.router.set_routing(policy, Arc::clone(&outbounds));
            self.router.table()
        };
        let closed =
            close_changed_tcp_connections(active_table, &engine, &outbounds, self.dns.as_ref());
        if closed > 0 {
            tracing::debug!(
                closed,
                "live apply closed active TCP connections with changed routes"
            );
        }
        if let Some(entry) = &self.entry_server {
            entry.update_accounts(EntryAccount::from_delay_inbound(delay, &exit_tags));
        }
        Ok(())
    }

    /// Closes active non-direct connections (proxy and exit flows) while keeping
    /// direct connections intact. Used by soft reconnect when only the proxy
    /// workers restart without tearing down the native TUN adapter.
    pub fn close_proxied_connections(&self) -> usize {
        let active_table = self
            .native
            .as_ref()
            .map_or_else(|| self.router.table(), |native| native.runtime.table());
        active_table.close_matching(|meta| meta.route != crate::FlowRoute::Direct)
    }

    pub fn running(&self) -> bool {
        self.native
            .as_ref()
            .is_none_or(|native| native.runtime.running())
    }

    pub fn native_redirects(&self) -> &[crate::tun::TcpRedirect] {
        self.native
            .as_ref()
            .map_or(&[], |native| native.runtime.redirects())
    }

    /// Stops all listeners and closes active connections. Idempotent.
    pub fn shutdown(&mut self) {
        if let Some(entry) = &mut self.entry_server {
            entry.shutdown();
        }
        if let Some(mut native) = self.native.take()
            && let Err(error) = native.runtime.shutdown()
        {
            tracing::warn!(kind = ?error.kind(), "native packet pump stopped with an error");
        }
        if let Some(proxy) = &mut self.proxy_server {
            proxy.shutdown();
        }
        self.dns_server.shutdown();
    }
}

impl Drop for Dataplane {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn build_outbounds(
    endpoints: &OutboundEndpoints,
    direct_resolver: Arc<dyn Resolve>,
    binding: Option<PhysicalEgress>,
) -> Outbounds {
    let mut exits = HashMap::with_capacity(endpoints.exits.len());
    for exit in &endpoints.exits {
        exits.insert(
            exit.exit.clone(),
            (exit.tag.clone(), exit.upstream.to_dialer()),
        );
    }
    Outbounds {
        direct: Arc::new(match binding {
            Some(binding) => DirectDialer::on_physical_network(direct_resolver, binding),
            None => DirectDialer::new(direct_resolver),
        }),
        proxy: endpoints.proxy.as_ref().map(UpstreamProxy::to_dialer),
        exits,
    }
}

/// Re-evaluates active TCP connections against the newly published rule engine
/// and closes only those whose route changed (`Proxy <-> Direct <-> Block <-> Exit`).
fn close_changed_tcp_connections(
    table: &ConnectionTable,
    engine: &RuleEngine,
    outbounds: &Outbounds,
    resolver: &dyn Resolve,
) -> usize {
    table.close_matching(|meta| {
        if meta.network != ConnectionNetwork::Tcp {
            return false;
        }
        let (domain, ip) = match meta.host.parse::<IpAddr>() {
            Ok(parsed_ip) => (None, meta.ip.or(Some(parsed_ip))),
            Err(_) => (Some(meta.host.as_str()), meta.ip),
        };
        let decision = engine.decide(
            &Flow {
                domain,
                ip,
                process: meta.process.as_deref(),
                dst_port: Some(meta.port),
                network: Some(meta.network),
            },
            resolver,
        );
        let verdict = match decision.route {
            Route::Direct => Verdict::Direct,
            Route::Proxy => Verdict::Proxy,
            Route::Exit(exit) => Verdict::Exit(exit),
            Route::Block => return true,
        };
        let Some((_, next_route)) = outbounds.select(&verdict) else {
            return true;
        };
        next_route != meta.route
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::FlowRoute;
    use rosetun_config::{DomainMatch, Rule, RuleId, RuleMatcher, RuleSet, RuleSetId, RuleTarget};

    use super::*;
    use crate::conntable::ConnectionMeta;

    struct NoResolve;

    impl Resolve for NoResolve {
        fn resolve(&self, _name: &str) -> io::Result<Vec<IpAddr>> {
            Ok(Vec::new())
        }
    }

    fn domain_rule(id: &str, domain: &str, target: RuleTarget, exit: Option<&str>) -> Rule {
        Rule {
            id: RuleId::new(id),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Suffix(domain.to_owned())),
            target,
            exit: exit.map(ExitId::new),
            priority: rosetun_config::FlowPriority::Normal,
        }
    }

    #[test]
    fn live_apply_closes_only_tcp_connections_whose_route_changed() {
        let table = ConnectionTable::new();
        let meta = |host: &str, network, route| ConnectionMeta {
            process: None,
            host: host.to_owned(),
            ip: None,
            port: 443,
            network,
            route,
        };

        let stayed_proxy = table
            .register(meta(
                "keep.example.com",
                ConnectionNetwork::Tcp,
                FlowRoute::Proxy,
            ))
            .unwrap();
        let proxy_to_direct = table
            .register(meta(
                "direct.example.com",
                ConnectionNetwork::Tcp,
                FlowRoute::Proxy,
            ))
            .unwrap();
        let direct_to_block = table
            .register(meta(
                "blocked.example.com",
                ConnectionNetwork::Tcp,
                FlowRoute::Direct,
            ))
            .unwrap();
        let proxy_to_exit = table
            .register(meta(
                "exit.example.com",
                ConnectionNetwork::Tcp,
                FlowRoute::Proxy,
            ))
            .unwrap();
        let stayed_exit = table
            .register(meta(
                "same-exit.example.com",
                ConnectionNetwork::Tcp,
                FlowRoute::Exit("exit-a".to_owned()),
            ))
            .unwrap();
        let udp_ignored = table
            .register(meta(
                "blocked.example.com",
                ConnectionNetwork::Udp,
                FlowRoute::Direct,
            ))
            .unwrap();

        let engine = RuleEngine::compile(&RulePlan {
            rules: RuleSet {
                id: RuleSetId::new("set-1"),
                name: "test".to_owned(),
                default_target: RuleTarget::Proxy,
                rules: vec![
                    domain_rule("1", "direct.example.com", RuleTarget::Direct, None),
                    domain_rule("2", "blocked.example.com", RuleTarget::Block, None),
                    domain_rule("3", "exit.example.com", RuleTarget::Exit, Some("exit-a")),
                    domain_rule(
                        "4",
                        "same-exit.example.com",
                        RuleTarget::Exit,
                        Some("exit-a"),
                    ),
                ],
            },
            temporary_count: 0,
            allow_lan: false,
            lan_segment: Vec::new(),
            lan_servers: Vec::new(),
            private_networks: false,
            exits: vec![ExitId::new("exit-a")],
            lists: Vec::new(),
        })
        .unwrap();

        let direct: Arc<dyn Dialer> = Arc::new(DirectDialer::new(Arc::new(NoResolve)));
        let mut exits = HashMap::new();
        exits.insert(
            ExitId::new("exit-a"),
            ("exit-a".to_owned(), Arc::clone(&direct)),
        );
        let outbounds = Outbounds {
            direct: Arc::clone(&direct),
            proxy: Some(Arc::clone(&direct)),
            exits,
        };

        let closed = close_changed_tcp_connections(&table, &engine, &outbounds, &NoResolve);
        assert_eq!(closed, 3);
        assert!(!stayed_proxy.is_closed());
        assert!(proxy_to_direct.is_closed());
        assert!(direct_to_block.is_closed());
        assert!(proxy_to_exit.is_closed());
        assert!(!stayed_exit.is_closed());
        assert!(!udp_ignored.is_closed());
    }

    #[test]
    fn read_bounded_file_reads_within_limit_and_rejects_oversized_files() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rosetun-dataplane-bound-{unique}.bin"));
        {
            let mut file = File::create(&path).unwrap();
            file.write_all(b"0123456789").unwrap();
        }
        assert_eq!(read_bounded_file(&path, 10).unwrap(), b"0123456789");
        assert!(matches!(
            read_bounded_file(&path, 9),
            Err(DataplaneError::ListTooLarge)
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn close_proxied_connections_keeps_direct_flows_alive() {
        let table = ConnectionTable::new();
        let register = |host: &str, route: FlowRoute| {
            table
                .register(ConnectionMeta {
                    process: None,
                    host: host.to_owned(),
                    ip: None,
                    port: 443,
                    network: ConnectionNetwork::Tcp,
                    route,
                })
                .unwrap()
        };
        let direct = register("game.example.com", FlowRoute::Direct);
        let proxied = register("blocked.example.com", FlowRoute::Proxy);
        let exited = register("exit.example.com", FlowRoute::Exit("exit-a".to_owned()));

        let closed = table.close_matching(|meta| meta.route != FlowRoute::Direct);
        assert_eq!(closed, 2);
        assert!(!direct.is_closed());
        assert!(proxied.is_closed());
        assert!(exited.is_closed());
    }
}

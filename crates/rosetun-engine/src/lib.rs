//! Engine contract: what Rosetun requires from sing-box, xray, and everything that comes after.
//!
//! The crate lives on the helper side—the engine doesn't launch the application. So the tunnel
//! survives a GUI crash, and the privilege escalation remains at one point.
//!
//! Traits are synchronous. Monitoring a child process is blocking by its nature,
//! and the helper allocates a thread for it. If xray needs
//! gRPC statistics, the runtime is started within that backend and doesn't leak out.

#![deny(unsafe_code)]

pub mod errors;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod installed;
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "Linux process groups and parent-death signals; every unsafe block carries a SAFETY comment"
)]
pub mod process;
#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "macOS process groups and graceful SIGTERM signaling; every unsafe block carries a SAFETY comment"
)]
#[path = "process_macos.rs"]
pub mod process;

/// Tracing target for lines an engine writes to its own output. The helper's
/// default filter passes it at every level, because `Settings::log_level`
/// already decides how much the engine writes.
pub const ENGINE_OUTPUT_TARGET: &str = "engine_output";

use errors::EngineError;
use rosetun_config::{ConnectionNetwork, EngineKind, ExitId, Node, RuleId, RuleSet, Settings};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, atomic::AtomicU64, mpsc};
use std::thread;
use std::time::Duration;

/// sing-box 1.14.3 discards HTTP URLs in its Clash delay API and substitutes
/// its Google default instead, so both test URLs use HTTPS.
pub const PROBE_URLS: [&str; 2] = [
    "https://cp.cloudflare.com/generate_204",
    "https://www.gstatic.com/generate_204",
];
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Outbound tag of the session's main node.
pub const PROXY_TAG: &str = "proxy";
/// A separate credential for client subscription requests through the main node.
pub const SUBSCRIPTION_PROXY_USER: &str = "subscription";

/// A local-only control API that the engine serves for one session.
#[derive(Clone, PartialEq, Eq)]
pub struct ControlEndpoint {
    pub address: SocketAddr,
    pub secret: String,
    /// The entry that times a repeated request; see [`DelayInbound`].
    pub delay: Option<DelayInbound>,
}

impl ControlEndpoint {
    /// A free port on 127.0.0.1 and a random 256-bit secret.
    pub fn local() -> std::io::Result<Self> {
        Ok(Self {
            address: free_loopback_address()?,
            secret: random_secret()?,
            delay: None,
        })
    }

    /// Adds [`DelayInbound`] accounts for the main node and for the outbounds
    /// `tags` name.
    pub fn with_delay_inbound(
        mut self,
        tags: impl IntoIterator<Item = String>,
    ) -> std::io::Result<Self> {
        self.delay = Some(DelayInbound::local(tags)?);
        Ok(self)
    }
}

impl std::fmt::Debug for ControlEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlEndpoint")
            .field("address", &self.address)
            .field("secret", &"<redacted>")
            .field("delay", &self.delay)
            .finish()
    }
}

/// A free port on 127.0.0.1. Another process may claim it before the engine
/// starts listening.
fn free_loopback_address() -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    drop(listener);
    Ok(address)
}

/// 256 random bits as 64 hexadecimal digits.
fn random_secret() -> std::io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| std::io::Error::other(error.to_string()))?;
    let hex = b"0123456789abcdef";
    let mut secret = String::with_capacity(64);
    for byte in bytes {
        secret.push(char::from(hex[usize::from(byte >> 4)]));
        secret.push(char::from(hex[usize::from(byte & 0x0f)]));
    }
    Ok(secret)
}

/// A loopback SOCKS5 entry the engine offers for timing a request through one
/// outbound on a connection that stays open. Each outbound has an account of
/// its own, so a client that holds one account reaches that outbound only.
#[derive(Clone, PartialEq, Eq)]
pub struct DelayInbound {
    pub address: SocketAddr,
    pub accounts: Vec<DelayAccount>,
}

/// The account for one outbound: the user name is its tag.
#[derive(Clone, PartialEq, Eq)]
pub struct DelayAccount {
    pub tag: String,
    pub password: String,
}

impl DelayInbound {
    /// A free loopback port and a random password per tag.
    pub fn local(tags: impl IntoIterator<Item = String>) -> std::io::Result<Self> {
        let address = free_loopback_address()?;
        let accounts = tags
            .into_iter()
            .map(|tag| {
                Ok(DelayAccount {
                    tag,
                    password: random_secret()?,
                })
            })
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok(Self { address, accounts })
    }

    /// The account that reaches `target`'s outbound.
    pub fn account(&self, target: UrlTestTarget<'_>) -> Option<&DelayAccount> {
        let tag = match target {
            UrlTestTarget::Session => PROXY_TAG,
            UrlTestTarget::SessionExit(tag) | UrlTestTarget::Probe(tag) => tag,
        };
        self.accounts.iter().find(|account| account.tag == tag)
    }
}

impl std::fmt::Debug for DelayInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DelayInbound")
            .field("address", &self.address)
            .field("accounts", &self.accounts.len())
            .finish()
    }
}

impl std::fmt::Debug for DelayAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DelayAccount")
            .field("tag", &self.tag)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Bytes the engine has carried since it started, split between VPN
/// (`Proxy` / `Exit`) and `Direct` routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficTotals {
    pub up: u64,
    pub down: u64,
    pub direct_up: u64,
    pub direct_down: u64,
}

/// Where the engine routed a connection, by the outbound tag it reports.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EngineRoute {
    Proxy,
    Direct,
    /// An extra node's outbound, by [`exit_tag`].
    Exit(String),
    Other,
}

/// Longest connection id the helper passes on or the engine closes.
pub const MAX_CONNECTION_ID_CHARS: usize = 64;

/// Whether `id` may be sent to the engine to close a connection.
pub fn valid_connection_id(id: &str) -> bool {
    !id.is_empty() && id.chars().count() <= MAX_CONNECTION_ID_CHARS
}

/// One connection the engine carries now. Its `Debug` shows no destination or
/// program: the list is the user's browsing history.
#[derive(Clone, PartialEq, Eq)]
pub struct EngineConnection {
    /// The engine's own identifier, stable for the connection's lifetime.
    pub id: String,
    pub start_unix_ms: u64,
    pub process: Option<String>,
    pub host: String,
    /// The destination address when `host` is a name.
    pub ip: Option<String>,
    pub port: u16,
    pub network: ConnectionNetwork,
    pub route: EngineRoute,
    pub upload: u64,
    pub download: u64,
}

impl std::fmt::Debug for EngineConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineConnection")
            .field("network", &self.network)
            .field("upload", &self.upload)
            .field("download", &self.download)
            .finish_non_exhaustive()
    }
}

/// One poll of the engine's statistics.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct TrafficSample {
    pub totals: TrafficTotals,
    /// Present only when the poll asked for connections.
    pub connections: Option<Vec<EngineConnection>>,
}

impl std::fmt::Debug for TrafficSample {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficSample")
            .field("totals", &self.totals)
            .field("connections", &self.connections.as_ref().map(Vec::len))
            .finish()
    }
}

pub trait TrafficProbe: Send + std::fmt::Debug {
    /// Reads the totals and, with `connections`, the connections the engine
    /// carries now; without it the connection list is not parsed at all.
    fn sample(&mut self, connections: bool) -> Result<TrafficSample, EngineError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineIntegration {
    OutboundOnly,
    /// The backend is a placeholder and cannot provide network integration.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleCapabilities {
    pub domain_exact: bool,
    pub domain_suffix: bool,
    pub domain_keyword: bool,
    pub process_name: bool,
    pub process_path: bool,
    pub ip_cidr: bool,
    pub lists: bool,
    /// Rules with [`rosetun_config::RuleTarget::Exit`] routed through extra nodes.
    pub exits: bool,
}

impl RuleCapabilities {
    pub const NONE: Self = Self {
        domain_exact: false,
        domain_suffix: false,
        domain_keyword: false,
        process_name: false,
        process_path: false,
        ip_cidr: false,
        lists: false,
        exits: false,
    };

    pub const ALL: Self = Self {
        domain_exact: true,
        domain_suffix: true,
        domain_keyword: true,
        process_name: true,
        process_path: true,
        ip_cidr: true,
        lists: true,
        exits: true,
    };

    pub fn supports_target(self, target: rosetun_config::RuleTarget) -> bool {
        target != rosetun_config::RuleTarget::Exit || self.exits
    }

    pub fn supports(self, matcher: &rosetun_config::RuleMatcher) -> bool {
        match matcher {
            rosetun_config::RuleMatcher::Domain(rosetun_config::DomainMatch::Exact(_)) => {
                self.domain_exact
            }
            rosetun_config::RuleMatcher::Domain(rosetun_config::DomainMatch::Suffix(_)) => {
                self.domain_suffix
            }
            rosetun_config::RuleMatcher::Domain(rosetun_config::DomainMatch::Keyword(_)) => {
                self.domain_keyword
            }
            rosetun_config::RuleMatcher::Process(rosetun_config::ProcessMatch::Name(_)) => {
                self.process_name
            }
            rosetun_config::RuleMatcher::Process(rosetun_config::ProcessMatch::Path(_)) => {
                self.process_path
            }
            rosetun_config::RuleMatcher::IpCidr(_) => self.ip_cidr,
            rosetun_config::RuleMatcher::List { .. } => self.lists,
            rosetun_config::RuleMatcher::Domain(rosetun_config::DomainMatch::Regex(_))
            | rosetun_config::RuleMatcher::Process(
                rosetun_config::ProcessMatch::Dir(_) | rosetun_config::ProcessMatch::PathRegex(_),
            )
            | rosetun_config::RuleMatcher::Port { .. }
            | rosetun_config::RuleMatcher::Group { .. } => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineCapabilities {
    pub rules: RuleCapabilities,
}

pub trait EngineBackend: Send + Sync + std::fmt::Debug {
    fn kind(&self) -> EngineKind;
    fn integration(&self) -> EngineIntegration;
    fn capabilities(&self) -> EngineCapabilities;
    fn tunnel_dns_server(&self, _tun: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        None
    }
    fn locate_binary(&self) -> Result<PathBuf, EngineError>;
    fn locate_outbound_worker(&self) -> Result<PathBuf, EngineError> {
        self.locate_binary()
    }
    fn render(&self, request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError>;

    fn render_probe(
        &self,
        _request: &ProbeRenderRequest<'_>,
    ) -> Result<RenderedConfig, EngineError> {
        Err(EngineError::Unsupported("server checks".to_owned()))
    }

    /// Where `spawn` writes a probe config, so the helper can remove its secrets.
    fn probe_config_path(&self, _config: &RenderedConfig) -> Option<PathBuf> {
        None
    }

    fn url_test(
        &self,
        _control: &ControlEndpoint,
        _target: UrlTestTarget<'_>,
        _url: &str,
        _timeout: Duration,
    ) -> Result<Duration, EngineError> {
        Err(EngineError::Unsupported("URL tests".to_owned()))
    }

    /// Reads traffic from the control API that `render` enabled for `control`.
    fn traffic_probe(&self, _control: &ControlEndpoint) -> Option<Box<dyn TrafficProbe>> {
        None
    }

    /// Closes one connection by its [`EngineConnection::id`]. An id the engine
    /// does not know is not an error: the connection may have closed itself.
    fn close_connection(&self, _control: &ControlEndpoint, _id: &str) -> Result<(), EngineError> {
        Err(EngineError::Unsupported("closing connections".to_owned()))
    }

    fn spawn(
        &self,
        binary: &Path,
        config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError>;

    /// Shared deadline for logging destinations; the helper can close the gate
    /// while the process is still draining its output during shutdown. `rights`
    /// are what the session's rules need the process to hold.
    fn spawn_with_log_gate(
        &self,
        binary: &Path,
        config: &RenderedConfig,
        verbose_until_unix: Arc<AtomicU64>,
        rights: EngineRights,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        let _ = (verbose_until_unix, rights);
        self.spawn(binary, config)
    }
}

/// What a session's engine may do besides the network. Only Linux acts on it,
/// where the engine runs under an account of its own: on Windows it holds what
/// the service holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineRights {
    OutboundWorker,
    Network,
    /// Also finds which program owns a connection, whichever account it runs as.
    NetworkAndProcesses,
}

impl EngineRights {
    /// A rule set whose enabled rules look at programs needs them read. Whatever
    /// such a rule does with the connection, an exit included, it asks the same.
    pub fn for_rules(rules: &RuleSet) -> Self {
        if rules
            .enabled()
            .any(|rule| matches!(rule.matcher, rosetun_config::RuleMatcher::Process(_)))
        {
            Self::NetworkAndProcesses
        } else {
            Self::Network
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SocksProxy<'a> {
    pub address: SocketAddr,
    pub username: &'a str,
    pub password: &'a str,
}

impl std::fmt::Debug for SocksProxy<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocksProxy")
            .field("address", &self.address)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Outbound tag of the extra node at `index` in the request.
pub fn exit_tag(index: usize) -> String {
    format!("exit-{index}")
}

/// A node that `Exit` rules naming `exit` are routed through. Its outbound tag is
/// [`exit_tag`] of its position in [`RenderRequest::extra`].
#[derive(Clone, Copy)]
pub struct ExtraOutbound<'a> {
    /// Original request position, retained when unavailable nodes are omitted.
    pub index: usize,
    /// First hop; never a local SOCKS adapter for another engine.
    pub via: Option<&'a ExitId>,
    pub exit: &'a ExitId,
    pub node: &'a Node,
    pub socks: Option<SocksProxy<'a>>,
}

impl std::fmt::Debug for ExtraOutbound<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtraOutbound")
            .field("exit", &self.exit)
            .field("node_id", &self.node.id)
            .field("xray", &self.socks.is_some())
            .finish()
    }
}

/// The inbounds of the proxy mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProxyListen {
    /// HTTP and SOCKS5 on one port, on each of these. Anything but loopback only
    /// with sharing on.
    pub addresses: Vec<SocketAddr>,
    /// Loopback DNS answered by the engine: with no adapter, it is how the
    /// service checks a session, and how it looks names up behind a kill switch.
    pub dns: SocketAddr,
}

#[derive(Clone, Copy)]
pub struct RenderRequest<'a> {
    /// In the proxy mode, what the engine listens on instead of its adapter.
    pub local_proxy: Option<&'a LocalProxyListen>,
    pub node: &'a Node,
    pub socks: Option<SocksProxy<'a>>,
    pub extra: &'a [ExtraOutbound<'a>],
    pub rules: &'a RuleSet,
    pub lists: &'a [rosetun_config::ListRef],
    pub settings: &'a Settings,
    /// The connected networks of the physical adapters, which "Local network"
    /// sends around the tunnel. Empty when it is off or none qualifies.
    pub lan_segment: &'a [rosetun_config::IpPrefix],
    /// VPN servers that "Private networks behind the router" does not send
    /// direct: traffic of other programs to them follows the rules, as to any
    /// address outside.
    pub lan_servers: &'a [std::net::IpAddr],
    pub control: Option<&'a ControlEndpoint>,
    pub verbose_log: bool,
}

impl std::fmt::Debug for RenderRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderRequest")
            .field("node_id", &self.node.id)
            .field("socks", &self.socks)
            .field("extra", &self.extra)
            .field("engine", &self.settings.engine)
            .field("kill_switch", &self.settings.kill_switch)
            .field("rule_set_id", &self.rules.id)
            .field("rule_count", &self.rules.rules.len())
            .field("list_count", &self.lists.len())
            .field("lan_prefixes", &self.lan_segment.len())
            .field("control", &self.control)
            .field("verbose_log", &self.verbose_log)
            .field("local_proxy", &self.local_proxy)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub struct ProbeRenderRequest<'a> {
    /// Nodes with their outbound tags. Server addresses are IP literals.
    pub nodes: &'a [(String, Node)],
    /// SOCKS endpoints for the tagged nodes handled by Xray.
    pub socks: &'a [(String, SocksProxy<'a>)],
    /// Optional `(node_tag, detour_tag)` pairs for two-hop proxy probes.
    pub detours: &'a [(String, String)],
    pub control: &'a ControlEndpoint,
    /// The physical interface to dial through; `None` lets the engine pick.
    pub interface: Option<&'a str>,
}

impl std::fmt::Debug for ProbeRenderRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeRenderRequest")
            .field("node_count", &self.nodes.len())
            .field("socks_count", &self.socks.len())
            .field("control", &self.control)
            .field("interface", &self.interface)
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
pub enum UrlTestTarget<'a> {
    /// The proxy outbound of a running session.
    Session,
    /// An extra node's outbound of a running session, by [`exit_tag`].
    SessionExit(&'a str),
    /// An outbound of a probe config, by tag.
    Probe(&'a str),
}

/// Tests independent providers without waiting for a slower request after success.
/// The backend's URL test timeout bounds any worker left after the result returns.
/// Tests `target` against every default URL in [`PROBE_URLS`] at once and
/// returns the first delay that comes back.
pub fn url_test_any(
    backend: Arc<dyn EngineBackend>,
    control: &ControlEndpoint,
    target: UrlTestTarget<'_>,
    timeout: Duration,
) -> Result<Duration, EngineError> {
    url_test_any_of(backend, control, target, &PROBE_URLS, timeout)
}

/// Tests `target` against every URL in `urls` at once and returns the first
/// delay that comes back.
pub fn url_test_any_of(
    backend: Arc<dyn EngineBackend>,
    control: &ControlEndpoint,
    target: UrlTestTarget<'_>,
    urls: &[&str],
    timeout: Duration,
) -> Result<Duration, EngineError> {
    let (tx, rx) = mpsc::channel();
    for &url in urls {
        let backend = Arc::clone(&backend);
        let control = control.clone();
        let url = url.to_owned();
        let target = match target {
            UrlTestTarget::Session => None,
            UrlTestTarget::SessionExit(tag) => Some((true, tag.to_owned())),
            UrlTestTarget::Probe(tag) => Some((false, tag.to_owned())),
        };
        let tx = tx.clone();
        thread::Builder::new()
            .name("rosetun-url-test".to_owned())
            .spawn(move || {
                let target = match &target {
                    Some((true, tag)) => UrlTestTarget::SessionExit(tag),
                    Some((false, tag)) => UrlTestTarget::Probe(tag),
                    None => UrlTestTarget::Session,
                };
                let _ = tx.send(backend.url_test(&control, target, &url, timeout));
            })?;
    }
    drop(tx);

    let mut last_error = None;
    for result in rx.into_iter().take(urls.len()) {
        match result {
            Ok(delay) => return Ok(delay),
            Err(error @ EngineError::Unsupported(_)) => return Err(error),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| EngineError::Stats("URL test worker failed".to_owned())))
}

#[derive(Clone, PartialEq, Eq)]
pub struct RenderedConfig {
    pub file_name: String,
    pub body: Vec<u8>,
    /// Enabled rules that the backend cannot represent in its configuration.
    pub unsupported: Vec<RuleId>,
    /// Probe outbound tags whose nodes the backend cannot represent.
    pub unsupported_probes: Vec<String>,
}

impl std::fmt::Debug for RenderedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderedConfig")
            .field("file_name", &self.file_name)
            .field("body_len", &self.body.len())
            .field("unsupported", &self.unsupported)
            .field("unsupported_probes", &self.unsupported_probes)
            .finish()
    }
}

impl RenderedConfig {
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.body).ok()
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StartupHints {
    pub slow_tunnel_creation: bool,
    /// The TUN was created; its stack and interface still need post-start work.
    pub tunnel_created: bool,
    /// The engine failed because the previous tunnel adapter was still being
    /// removed by the system; a later start is expected to succeed.
    pub adapter_still_removing: bool,
    /// The engine failed because the tunnel address is still configured by a
    /// previous session; waiting and retrying does not clear it.
    pub tunnel_address_in_use: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundFailure {
    Unreachable,
    Rejected,
    Closed,
}

/// Saturating monotonic diagnostic counters, scoped to one engine process.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OutboundFailures {
    pub unreachable: u64,
    pub rejected: u64,
    pub closed: u64,
}

impl OutboundFailures {
    pub fn delta(self, previous: Self) -> Self {
        Self {
            unreachable: self.unreachable.saturating_sub(previous.unreachable),
            rejected: self.rejected.saturating_sub(previous.rejected),
            closed: self.closed.saturating_sub(previous.closed),
        }
    }

    pub fn threshold(self, events: u64) -> Option<OutboundFailure> {
        if self.rejected >= events {
            Some(OutboundFailure::Rejected)
        } else if self.unreachable >= events {
            Some(OutboundFailure::Unreachable)
        } else if self.closed >= events {
            Some(OutboundFailure::Closed)
        } else {
            None
        }
    }
}

pub trait EngineProcess: Send + std::fmt::Debug {
    fn is_running(&mut self) -> Result<bool, EngineError>;

    /// Non-blocking startup readiness check.
    ///
    /// Backends without a separate startup handshake retain their existing
    /// behavior. The caller must check process liveness separately.
    fn is_ready(&mut self) -> Result<bool, EngineError> {
        Ok(true)
    }

    fn stop(&mut self) -> Result<(), EngineError>;

    /// Non-blocking, latched hints from startup diagnostics.
    fn startup_hints(&self) -> StartupHints {
        StartupHints::default()
    }

    fn outbound_failures(&self) -> OutboundFailures {
        OutboundFailures::default()
    }

    /// Actual kernel tunnel interface name when the engine assigns one
    /// dynamically (for example `utun6` on macOS).
    fn tunnel_interface(&self) -> Option<String> {
        None
    }
}

#[derive(Debug, Default)]
pub struct EngineRegistry {
    backends: Vec<Arc<dyn EngineBackend>>,
}

impl EngineRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, backend: Box<dyn EngineBackend>) -> &mut Self {
        self.backends.push(Arc::from(backend));
        self
    }

    pub fn get(&self, kind: EngineKind) -> Option<&dyn EngineBackend> {
        self.backends
            .iter()
            .find(|backend| backend.kind() == kind)
            .map(AsRef::as_ref)
    }

    pub fn get_shared(&self, kind: EngineKind) -> Option<Arc<dyn EngineBackend>> {
        self.backends
            .iter()
            .find(|backend| backend.kind() == kind)
            .map(Arc::clone)
    }

    pub fn kinds(&self) -> impl Iterator<Item = EngineKind> + '_ {
        self.backends.iter().map(|backend| backend.kind())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rosetun_config::{
        DomainMatch, ExitId, ListId, ProcessMatch, Rule, RuleId, RuleMatcher, RuleSet, RuleSetId,
        RuleTarget,
    };
    use std::time::Instant;

    fn rule(id: &str, enabled: bool, matcher: RuleMatcher) -> Rule {
        Rule {
            id: RuleId::new(id),
            enabled,
            matcher,
            target: RuleTarget::Direct,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        }
    }

    fn rights(rules: Vec<Rule>) -> EngineRights {
        let mut set = RuleSet::new(RuleSetId::new("rules"), "rules", RuleTarget::Proxy);
        set.rules = rules;
        EngineRights::for_rules(&set)
    }

    fn program(name: &str) -> RuleMatcher {
        RuleMatcher::Process(ProcessMatch::Name(name.to_owned()))
    }

    #[test]
    fn each_delay_account_has_a_password_of_its_own() {
        let inbound =
            DelayInbound::local([PROXY_TAG.to_owned(), exit_tag(0), exit_tag(1)]).unwrap();
        assert!(inbound.address.ip().is_loopback());
        let mut passwords: Vec<_> = inbound
            .accounts
            .iter()
            .map(|account| account.password.as_str())
            .collect();
        assert!(passwords.iter().all(|password| password.len() == 64));
        passwords.sort_unstable();
        passwords.dedup();
        assert_eq!(passwords.len(), 3);
    }

    #[test]
    fn a_target_reaches_the_account_of_its_own_outbound() {
        let inbound = DelayInbound::local([PROXY_TAG.to_owned(), exit_tag(1)]).unwrap();
        let main = inbound.account(UrlTestTarget::Session).unwrap();
        assert_eq!(main.tag, PROXY_TAG);
        let exit = inbound
            .account(UrlTestTarget::SessionExit("exit-1"))
            .unwrap();
        assert_eq!(exit.tag, "exit-1");
        assert_ne!(main.password, exit.password);
        assert!(
            inbound
                .account(UrlTestTarget::SessionExit("exit-0"))
                .is_none()
        );
    }

    #[test]
    fn the_delay_passwords_stay_out_of_debug_output() {
        let control = ControlEndpoint::local()
            .unwrap()
            .with_delay_inbound([PROXY_TAG.to_owned()])
            .unwrap();
        let password = control.delay.as_ref().unwrap().accounts[0].password.clone();
        let shown = format!("{control:?} {:?}", control.delay);
        assert!(!shown.contains(&password));
        assert!(!shown.contains(&control.secret));
        assert!(shown.contains("<redacted>"));
    }

    #[test]
    fn without_rules_by_program_an_engine_keeps_to_the_network() {
        assert_eq!(rights(Vec::new()), EngineRights::Network);
        let site = RuleMatcher::Domain(DomainMatch::Exact("example.com".to_owned()));
        assert_eq!(rights(vec![rule("a", true, site)]), EngineRights::Network);
    }

    #[test]
    fn a_rule_by_program_by_name_or_path_needs_programs_read() {
        let path = RuleMatcher::Process(ProcessMatch::Path("/opt/example/app".into()));
        for matcher in [program("app"), path] {
            assert_eq!(
                rights(vec![rule("a", true, matcher)]),
                EngineRights::NetworkAndProcesses
            );
        }
    }

    #[test]
    fn a_disabled_rule_by_program_needs_nothing() {
        assert_eq!(
            rights(vec![rule("a", false, program("app"))]),
            EngineRights::Network
        );
    }

    #[test]
    fn a_rule_by_program_that_sends_to_an_exit_needs_programs_read() {
        let mut exit = rule("a", true, program("app"));
        exit.target = RuleTarget::Exit;
        exit.exit = Some(ExitId::new("exit"));
        assert_eq!(rights(vec![exit]), EngineRights::NetworkAndProcesses);
    }

    #[test]
    fn list_rules_require_an_explicit_backend_capability() {
        let matcher = RuleMatcher::List {
            list: ListId::new("1"),
            category: None,
        };
        assert!(!RuleCapabilities::NONE.supports(&matcher));
        assert!(RuleCapabilities::ALL.supports(&matcher));
    }

    #[test]
    fn local_control_endpoint_uses_loopback_and_a_redacted_hex_secret() {
        let endpoint = ControlEndpoint::local().expect("local endpoint");
        assert!(endpoint.address.ip().is_loopback());
        assert_ne!(endpoint.address.port(), 0);
        assert_eq!(endpoint.secret.len(), 64);
        assert!(
            endpoint
                .secret
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
        let debug = format!("{endpoint:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&endpoint.secret));
    }

    #[derive(Debug, Clone, Copy)]
    enum Reply {
        Delay(u64),
        Failure,
        Unsupported,
    }

    #[derive(Debug)]
    struct TestBackend {
        cloudflare: (Duration, Reply),
        google: (Duration, Reply),
    }

    impl EngineBackend for TestBackend {
        fn kind(&self) -> EngineKind {
            EngineKind::SingBox
        }

        fn integration(&self) -> EngineIntegration {
            EngineIntegration::Unavailable
        }

        fn capabilities(&self) -> EngineCapabilities {
            EngineCapabilities {
                rules: RuleCapabilities::NONE,
            }
        }

        fn tunnel_dns_server(&self, _: &rosetun_config::TunSettings) -> Option<SocketAddr> {
            None
        }

        fn locate_binary(&self) -> Result<PathBuf, EngineError> {
            Err(EngineError::Unsupported("test".to_owned()))
        }

        fn render(&self, _: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
            Err(EngineError::Unsupported("test".to_owned()))
        }

        fn url_test(
            &self,
            _: &ControlEndpoint,
            _: UrlTestTarget<'_>,
            url: &str,
            _: Duration,
        ) -> Result<Duration, EngineError> {
            let (wait, reply) = if url == PROBE_URLS[0] {
                self.cloudflare
            } else {
                assert_eq!(url, PROBE_URLS[1]);
                self.google
            };
            thread::sleep(wait);
            match reply {
                Reply::Delay(millis) => Ok(Duration::from_millis(millis)),
                Reply::Failure => Err(EngineError::Stats("test failure".to_owned())),
                Reply::Unsupported => Err(EngineError::Unsupported("test URL".to_owned())),
            }
        }

        fn spawn(
            &self,
            _: &Path,
            _: &RenderedConfig,
        ) -> Result<Box<dyn EngineProcess>, EngineError> {
            Err(EngineError::Unsupported("test".to_owned()))
        }
    }

    fn test_any(
        cloudflare: (Duration, Reply),
        google: (Duration, Reply),
    ) -> Result<Duration, EngineError> {
        let backend = Arc::new(TestBackend { cloudflare, google });
        let control = ControlEndpoint {
            address: "127.0.0.1:12345".parse().unwrap(),
            secret: "test-secret".to_owned(),
            delay: None,
        };
        url_test_any(
            backend,
            &control,
            UrlTestTarget::Probe("probe-0"),
            PROBE_TIMEOUT,
        )
    }

    #[test]
    fn url_test_any_uses_the_second_provider_after_the_first_fails() {
        assert_eq!(
            test_any(
                (Duration::ZERO, Reply::Failure),
                (Duration::from_millis(20), Reply::Delay(73)),
            )
            .unwrap(),
            Duration::from_millis(73)
        );
    }

    #[test]
    fn url_test_any_fails_only_after_both_providers_fail() {
        assert!(matches!(
            test_any(
                (Duration::ZERO, Reply::Failure),
                (Duration::ZERO, Reply::Failure)
            ),
            Err(EngineError::Stats(_))
        ));
    }

    #[test]
    fn url_test_any_returns_without_waiting_for_a_slow_provider() {
        let started = Instant::now();
        assert_eq!(
            test_any(
                (Duration::from_millis(600), Reply::Failure),
                (Duration::from_millis(20), Reply::Delay(42)),
            )
            .unwrap(),
            Duration::from_millis(42)
        );
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[test]
    fn url_test_any_preserves_unsupported() {
        assert!(matches!(
            test_any(
                (Duration::ZERO, Reply::Unsupported),
                (Duration::from_millis(600), Reply::Delay(42)),
            ),
            Err(EngineError::Unsupported(_))
        ));
    }
}

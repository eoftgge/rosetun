use rosetun_config::{
    AppConfig, DelayMode, ExitId, LiveConnection, LogLevel, Node, NodeId, Outbound,
    ProtectionCapabilities, Rule, RuleId, RuleSet, RuleSetId, RuleTarget, Selection, Settings,
    Status, StreamSettings, SubscriptionId, Traffic, resolve_exits,
};
use serde::{Deserialize, Serialize};
use std::fmt::Formatter;
use std::time::Duration;

pub const PROTOCOL_VERSION: u32 = 34;
const LOCAL_PROXY_PORT_BUSY: &str = "another program holds the local proxy port ";
const TUNNEL_ADDRESS_IN_USE: &str = "the tunnel address is still held by the previous session";

/// Whether a failure reason, as the status carries it, is the one
/// `HelperError::tunnel_address_in_use` sends.
pub fn is_tunnel_address_in_use_reason(reason: &str) -> bool {
    reason == TUNNEL_ADDRESS_IN_USE
}
pub const MAX_PROBE_NODES: usize = 256;
pub const MAX_TEMPORARY_RULES: usize = 256;
pub const MAX_EXTRA_NODES: usize = 16;
pub const MAX_LIST_CHUNK_BYTES: usize = 1024 * 1024;
pub const MAX_LIST_PAYLOAD_BYTES: u64 = 16 * 1024 * 1024;
/// Live connections in one answer: the newest active ones, and the most
/// recently closed ones the helper kept while the list was being read.
pub const MAX_ACTIVE_CONNECTIONS: usize = 500;
pub const MAX_CLOSED_CONNECTIONS: usize = 300;
/// Longer hosts and program paths are cut to this many characters.
pub const MAX_CONNECTION_HOST_CHARS: usize = 253;
pub const MAX_CONNECTION_PROCESS_CHARS: usize = 260;

pub use rosetun_config::{ListRef, UploadedListFormat as ListFormat};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Hello {
        client: String,
        protocol_version: u32,
    },
    Status,
    TemporaryRules,
    SessionExits,
    SessionInputs,
    /// Credentials for the main outbound, for the connected session's owner only.
    SubscriptionProxy,
    DiagnosticLog,
    /// The firewall tables other programs have put redirects in (protocol 21, Linux).
    ForeignRules,
    /// The running session's connections, for its owner only (protocol 12).
    Connections,
    /// Closes one of them by [`LiveConnection::id`], for the same owner
    /// (protocol 12). An id that is no longer active still answers `Ok`.
    CloseConnection {
        id: String,
    },
    ListStatus {
        hashes: Vec<String>,
    },
    PutListChunk {
        sha256: String,
        format: ListFormat,
        total_size: u64,
        offset: u64,
        data: String,
    },
    Connect(Box<ConnectRequest>),
    ProbeNodes(Box<ProbeRequest>),
    /// Times the tunnel and each exit of the running session (protocol 23: the
    /// request names how).
    TunnelDelay {
        mode: DelayMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
    },
    Disconnect,
    /// Restarts the running session as it is, under its protection (protocol 18).
    Reconnect,
    /// Restarts the running session with updated settings and rules, keeping the
    /// native TUN adapter and direct flows alive when possible (protocol 29).
    ReconnectWith(Box<ConnectRequest>),
    Apply(Box<ConnectRequest>),
    /// Temporary inbound TCP permits for the current Windows Lockdown session.
    SetServerPorts(Vec<u16>),
    SetVirtualNetworks(bool),
    /// Turns Lockdown on (or updates its LAN permits) or off (protocol 12).
    SetLockdown {
        enabled: bool,
        allow_lan: bool,
        /// Private networks behind the router too (protocol 17).
        #[serde(default)]
        private_networks: bool,
    },
    /// Lifts the hold an upgrade left, opening the network (protocol 16).
    OpenNetwork,
    Subscribe,
    Shutdown,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hello {
                protocol_version, ..
            } => f
                .debug_struct("Hello")
                .field("protocol_version", protocol_version)
                .finish_non_exhaustive(),
            Self::ListStatus { hashes } => f
                .debug_struct("ListStatus")
                .field("hash_count", &hashes.len())
                .finish(),
            Self::PutListChunk {
                sha256,
                format,
                total_size,
                offset,
                data,
            } => f
                .debug_struct("PutListChunk")
                .field("sha256_prefix", &sha256.get(..12).unwrap_or("<invalid>"))
                .field("format", format)
                .field("total_size", total_size)
                .field("offset", offset)
                .field("encoded_len", &data.len())
                .finish(),
            Self::Connect(request) => f.debug_tuple("Connect").field(request).finish(),
            Self::Apply(request) => f.debug_tuple("Apply").field(request).finish(),
            Self::ProbeNodes(request) => f.debug_tuple("ProbeNodes").field(request).finish(),
            Self::Status => f.write_str("Status"),
            Self::TemporaryRules => f.write_str("TemporaryRules"),
            Self::SessionExits => f.write_str("SessionExits"),
            Self::SessionInputs => f.write_str("SessionInputs"),
            Self::SubscriptionProxy => f.write_str("SubscriptionProxy"),
            Self::DiagnosticLog => f.write_str("DiagnosticLog"),
            Self::ForeignRules => f.write_str("ForeignRules"),
            Self::Connections => f.write_str("Connections"),
            Self::CloseConnection { .. } => f.write_str("CloseConnection"),
            Self::TunnelDelay { mode, .. } => {
                f.debug_struct("TunnelDelay").field("mode", mode).finish()
            }
            Self::Disconnect => f.write_str("Disconnect"),
            Self::Reconnect => f.write_str("Reconnect"),
            Self::ReconnectWith(request) => f
                .debug_tuple("ReconnectWith")
                .field(&request.node.id)
                .finish(),
            Self::SetVirtualNetworks(_) => f.write_str("SetVirtualNetworks(..)"),
            Self::SetServerPorts(_) => f.write_str("SetServerPorts(..)"),
            Self::SetLockdown {
                enabled,
                allow_lan,
                private_networks,
            } => f
                .debug_struct("SetLockdown")
                .field("enabled", enabled)
                .field("allow_lan", allow_lan)
                .field("private_networks", private_networks)
                .finish(),
            Self::OpenNetwork => f.write_str("OpenNetwork"),
            Self::Subscribe => f.write_str("Subscribe"),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConnectRequestError {
    #[error("the selected node does not exist")]
    NodeNotFound,
    #[error("no node is selected")]
    SelectionMissing,
    #[error("too many extra nodes")]
    TooManyExtraNodes,
    #[error("the selected rule set does not exist")]
    RuleSetNotFound,
    #[error("unsupported exit chain")]
    UnsupportedExitChain,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraNode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<ExitId>,
    pub exit: ExitId,
    pub selection: Selection,
    pub node: Node,
}

impl std::fmt::Debug for ExtraNode {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtraNode")
            .field("exit", &self.exit)
            .field("selection", &self.selection)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ExitContext<'a> {
    pub delays: &'a [(Selection, Duration)],
    pub selected: &'a [(ExitId, Selection)],
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectRequest {
    pub selection: Selection,
    pub node: Node,
    /// Optional first-hop node when the main server is a local proxy routed through another node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_via: Option<Node>,
    pub rule_set: RuleSet,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_nodes: Vec<ExtraNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub temporary_rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<ListRef>,
    pub settings: Settings,
    /// The group each expanded rule id came from. The client's own record
    /// for explaining routes; the service never receives it.
    #[serde(skip)]
    pub rule_groups: Vec<(RuleId, String)>,
}

impl std::fmt::Debug for ConnectRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectRequest")
            .field("selection", &self.selection)
            .field("node_id", &self.node.id)
            .field("engine", &self.settings.engine)
            .field("connection_mode", &self.settings.connection_mode)
            .field("kill_switch", &self.settings.kill_switch)
            .field("tun_alias", &self.settings.tun.name)
            .field("auto_route", &self.settings.tun.auto_route)
            .field("rule_set_id", &self.rule_set.id)
            .field("rule_count", &self.rule_set.rules.len())
            .field("extra_node_count", &self.extra_nodes.len())
            .field("temporary_rule_count", &self.temporary_rules.len())
            .field("list_count", &self.lists.len())
            .finish_non_exhaustive()
    }
}

impl ConnectRequest {
    pub fn from_config(config: &AppConfig) -> Result<Self, ConnectRequestError> {
        Self::from_config_with_exits(config, ExitContext::default())
    }

    pub fn from_config_with_exits(
        config: &AppConfig,
        exits: ExitContext<'_>,
    ) -> Result<Self, ConnectRequestError> {
        let (request, blocked) = Self::build(config, Vec::new(), exits, false)?;
        request.validate_exit_chains()?;
        warn_blocked_exits(blocked);
        Ok(request)
    }

    /// The request a connection would be routed by, for asking where an
    /// address would go. It needs no selected server: without one a stand-in
    /// takes its place, which no rule can name. Never send it to the service.
    pub fn for_routing_check(
        config: &AppConfig,
        temporary_rules: Vec<Rule>,
        exits: ExitContext<'_>,
    ) -> Result<Self, ConnectRequestError> {
        let (request, _) = Self::build(config, temporary_rules, exits, true)?;
        Ok(request)
    }

    fn build(
        config: &AppConfig,
        temporary_rules: Vec<Rule>,
        exits: ExitContext<'_>,
        stand_in: bool,
    ) -> Result<(Self, usize), ConnectRequestError> {
        let chosen = match (config.active.as_ref(), config.active_node()) {
            (Some(selection), Some((_, node))) => (selection.clone(), node.clone()),
            (None, _) if !stand_in => return Err(ConnectRequestError::SelectionMissing),
            (Some(_), None) if !stand_in => return Err(ConnectRequestError::NodeNotFound),
            _ => stand_in_server(),
        };
        let (selection, node) = &chosen;

        let (rule_set, rule_groups) = match &config.active_rule_set {
            Some(_) => config
                .active_rules()
                .map(RuleSet::expand_groups)
                .ok_or(ConnectRequestError::RuleSetNotFound)?,
            None => (
                RuleSet::new(RuleSetId::new("default"), "Default", RuleTarget::Proxy),
                Vec::new(),
            ),
        };
        let primary_via = match config
            .subscriptions
            .iter()
            .find(|sub| sub.id == selection.subscription)
            .and_then(|sub| sub.via.as_ref())
        {
            Some(via_sel) => {
                let Some((parent_sub, parent_node)) = config.node_at(via_sel) else {
                    return Err(ConnectRequestError::UnsupportedExitChain);
                };
                if parent_sub.id == selection.subscription || parent_sub.via.is_some() {
                    return Err(ConnectRequestError::UnsupportedExitChain);
                }
                Some(parent_node.clone())
            }
            None => None,
        };
        let mut request = Self {
            selection: selection.clone(),
            node: node.clone(),
            primary_via,
            rule_set,
            extra_nodes: Vec::new(),
            temporary_rules,
            lists: Vec::new(),
            settings: config.settings.clone(),
            rule_groups,
        };
        let resolved = resolve_exits(
            &config.exits,
            &config.subscriptions,
            exits.delays,
            exits.selected,
        );
        let mut blocked = 0;
        for rule in request
            .rule_set
            .rules
            .iter_mut()
            .chain(&mut request.temporary_rules)
            .filter(|rule| rule.enabled && rule.target == RuleTarget::Exit)
        {
            let Some((id, Some(selected))) = rule
                .exit
                .as_ref()
                .and_then(|id| resolved.iter().find(|(exit, _)| exit == id))
            else {
                rule.target = RuleTarget::Block;
                rule.exit = None;
                blocked += 1;
                continue;
            };
            let via = config
                .exits
                .iter()
                .find(|exit| exit.id == *id)
                .and_then(|exit| exit.via.clone());
            if selected == selection && via.is_none() {
                rule.target = RuleTarget::Proxy;
                rule.exit = None;
            } else if !request.extra_nodes.iter().any(|extra| extra.exit == *id) {
                if let Some(node) = config
                    .subscriptions
                    .iter()
                    .find(|sub| sub.id == selected.subscription)
                    .and_then(|sub| sub.node(&selected.node))
                {
                    request.extra_nodes.push(ExtraNode {
                        via: via.clone(),
                        exit: id.clone(),
                        selection: selected.clone(),
                        node: node.clone(),
                    });
                } else {
                    rule.target = RuleTarget::Block;
                    rule.exit = None;
                    blocked += 1;
                }
            }
        }
        let dependencies: Vec<_> = request
            .extra_nodes
            .iter()
            .filter_map(|extra| extra.via.clone())
            .collect();
        for id in dependencies {
            if request.extra_nodes.iter().any(|extra| extra.exit == id) {
                continue;
            }
            if let Some((_, Some(selected))) = resolved.iter().find(|(exit, _)| *exit == id)
                && let Some((_, node)) = config.node_at(selected)
            {
                request.extra_nodes.push(ExtraNode {
                    via: None,
                    exit: id,
                    selection: selected.clone(),
                    node: node.clone(),
                });
            }
        }
        if request.extra_nodes.len() > MAX_EXTRA_NODES {
            return Err(ConnectRequestError::TooManyExtraNodes);
        }
        request.validate_exit_chains()?;
        Ok((request, blocked))
    }

    /// Validates the actual endpoints and settings, never a client capability flag.
    /// Domain B is refused: remote resolution would leave no address for LAN exclusions.
    pub fn validate_exit_chains(&self) -> Result<(), ConnectRequestError> {
        if let Some(parent) = &self.primary_via
            && (self.settings.engine != rosetun_config::EngineKind::SingBox
                || self.settings.tls_fragment.enabled
                || rosetun_config::uses_xray(&self.node, &self.settings)
                || !matches!(self.node.outbound, Outbound::Http(_) | Outbound::Socks5(_))
                || matches!(parent.outbound, Outbound::Unknown { .. })
                || self.node.server.parse::<std::net::IpAddr>().is_err())
        {
            return Err(ConnectRequestError::UnsupportedExitChain);
        }
        for extra in &self.extra_nodes {
            if let Some(via) = &extra.via {
                let parent = self
                    .extra_nodes
                    .iter()
                    .find(|entry| &entry.exit == via)
                    .ok_or(ConnectRequestError::UnsupportedExitChain)?;
                if parent.exit == extra.exit
                    || parent.via.is_some()
                    || self.settings.engine != rosetun_config::EngineKind::SingBox
                    || self.settings.tls_fragment.enabled
                    || rosetun_config::uses_xray(&extra.node, &self.settings)
                    || !matches!(extra.node.outbound, Outbound::Http(_) | Outbound::Socks5(_))
                    || matches!(parent.node.outbound, Outbound::Unknown { .. })
                    || extra.node.server.parse::<std::net::IpAddr>().is_err()
                {
                    return Err(ConnectRequestError::UnsupportedExitChain);
                }
            }
        }
        Ok(())
    }

    pub fn for_apply(
        config: &AppConfig,
        running: Option<&Settings>,
        temporary_rules: Vec<Rule>,
    ) -> Result<Self, ConnectRequestError> {
        Self::for_apply_with_exits(config, running, temporary_rules, ExitContext::default())
    }

    /// Ordinary Apply keeps the session mode. Reconnect takes the saved mode.
    pub fn for_session_update(
        config: &AppConfig,
        running: Option<&Settings>,
        temporary_rules: Vec<Rule>,
        exits: ExitContext<'_>,
    ) -> Result<Self, ConnectRequestError> {
        let mut request = Self::for_apply_with_exits(config, running, temporary_rules, exits)?;
        if let Some(running) = running {
            request.settings.connection_mode = running.connection_mode;
        }
        Ok(request)
    }

    pub fn for_apply_with_exits(
        config: &AppConfig,
        running: Option<&Settings>,
        temporary_rules: Vec<Rule>,
        exits: ExitContext<'_>,
    ) -> Result<Self, ConnectRequestError> {
        let (mut request, blocked) = Self::build(config, temporary_rules, exits, false)?;
        if let Some(running) = running {
            request.settings.engine = running.engine;
            request.settings.xray = running.xray;
            request.settings.tun = running.tun.clone();
            request.settings.kill_switch = running.kill_switch;
            request.settings.allow_lan = running.allow_lan;
            request.settings.private_networks = running.private_networks;
            // The mode, the port and sharing stay the config's: the service
            // changes them under the standing protection.
        }
        request.validate_exit_chains()?;
        warn_blocked_exits(blocked);
        Ok(request)
    }

    /// The request as the helper can serve it: a kill switch the helper
    /// cannot give is not asked for. The saved setting stays the user's
    /// choice, so it works again where the helper can give it. The client
    /// and the CLI both build their connect requests through this, so the
    /// two agree.
    #[must_use]
    pub fn limited_to(mut self, protection: ProtectionCapabilities) -> Self {
        self.settings.kill_switch = protection.effective_kill_switch(self.settings.kill_switch);
        self
    }

    pub fn effective_rule_set(&self) -> RuleSet {
        let mut rules = self.rule_set.clone();
        rules
            .rules
            .splice(0..0, self.temporary_rules.iter().cloned());
        rules
    }
}

/// A server that exists nowhere: it keeps a routing check from needing a
/// selection, and no exit rule can resolve to it.
fn stand_in_server() -> (Selection, Node) {
    let selection = Selection {
        subscription: SubscriptionId::new(""),
        node: NodeId::new(""),
    };
    let node = Node {
        id: NodeId::new(""),
        name: String::new(),
        server: String::new(),
        port: 0,
        outbound: Outbound::Unknown {
            scheme: String::new(),
            params: std::collections::BTreeMap::new(),
        },
        stream: StreamSettings::default(),
        raw: None,
    };
    (selection, node)
}

fn warn_blocked_exits(count: usize) {
    if count > 0 {
        tracing::warn!(
            count,
            "exit rules blocked because their exits could not be resolved"
        );
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRequest {
    pub nodes: Vec<Node>,
    /// Optional first-hop node when probing a local proxy routed through another server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<Node>,
    pub settings: Settings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl std::fmt::Debug for ProbeRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeRequest")
            .field("node_count", &self.nodes.len())
            .field("engine", &self.settings.engine)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub node: NodeId,
    pub outcome: ProbeOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    /// The request through the node answered after this many milliseconds.
    Works { millis: u32 },
    /// The request through the node failed or timed out.
    Fails,
    /// The node's name could not be resolved.
    Unresolved,
    /// The engine cannot express this node.
    Unsupported,
}

/// How an exit of the running session answered a delay check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitOutcome {
    Probed(ProbeOutcome),
    /// The exit's server had no address, so its rules block instead.
    NoAddress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitDelay {
    pub exit: ExitId,
    pub outcome: ExitOutcome,
}

/// Delay through the main node and through each exit of the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelDelays {
    pub proxy: ProbeOutcome,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exits: Vec<ExitDelay>,
}

/// A single session read for Apply and Reconnect, without node credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInputs {
    pub settings: Settings,
    pub temporary_rules: Vec<Rule>,
    pub exits: Vec<SessionExit>,
}

/// The node an exit of the running session goes through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionExit {
    pub exit: ExitId,
    pub selection: Selection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Hello {
        helper_version: String,
        protocol_version: u32,
        #[serde(default)]
        sing_box_version: Option<String>,
        #[serde(default)]
        xray_version: Option<String>,
        /// What the helper's routing can give (protocol 14). A helper that
        /// does not say gives nothing.
        #[serde(default)]
        protection: ProtectionCapabilities,
    },
    Status(Status),
    TemporaryRules(Vec<Rule>),
    SessionExits(Vec<SessionExit>),
    SessionInputs(Box<SessionInputs>),
    SubscriptionProxy(Option<SubscriptionProxy>),
    DiagnosticLog {
        text: String,
    },
    /// Table names such as `ip nat`, never addresses. Empty where there is nothing to say.
    ForeignRules {
        tables: Vec<String>,
    },
    /// Newest first.
    Connections {
        active: Vec<LiveConnection>,
        closed: Vec<LiveConnection>,
    },
    ListStatus {
        missing: Vec<String>,
    },
    Probe(Vec<ProbeResult>),
    Delay(TunnelDelays),
    Ok,
    Error(HelperError),
}

/// A session-only SOCKS credential. It carries no node or subscription secrets.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionProxy {
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for SubscriptionProxy {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscriptionProxy").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    State(rosetun_config::ConnectionState),
    Traffic(Traffic),
    Log {
        level: LogLevel,
        target: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Frame {
    Request { id: u64, body: Request },
    Response { id: u64, body: Response },
    Event(Event),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperError {
    pub code: ErrorCode,
    pub message: String,
}

impl HelperError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Another program holds the local proxy's port.
    pub fn local_proxy_port_busy(port: u16) -> Self {
        Self::new(
            ErrorCode::LocalProxyPortBusy,
            format!("{LOCAL_PROXY_PORT_BUSY}{port}"),
        )
    }

    /// The engine could not start because Windows still holds the tunnel
    /// adapter or address of the previous session. The detail is the marker
    /// clients read with `is_tunnel_address_in_use`; the code is unchanged,
    /// so the protocol number is too.
    pub fn tunnel_address_in_use() -> Self {
        Self::new(ErrorCode::EngineFailed, TUNNEL_ADDRESS_IN_USE)
    }

    /// Whether this is the `tunnel_address_in_use` failure.
    pub fn is_tunnel_address_in_use(&self) -> bool {
        self.code == ErrorCode::EngineFailed && is_tunnel_address_in_use_reason(&self.message)
    }

    /// The port a `local_proxy_port_busy` error names.
    pub fn local_proxy_port(&self) -> Option<u16> {
        self.message
            .strip_prefix(LOCAL_PROXY_PORT_BUSY)
            .and_then(|port| port.parse().ok())
    }
}

impl std::fmt::Display for HelperError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for HelperError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    ProtocolMismatch,
    HandshakeRequired,
    NotPrivileged,
    AccessDenied,
    EngineFailed,
    XrayStartFailed,
    XrayStopped,
    NoNetwork,
    ServerUnreachable,
    ServerRejected,
    ServerClosed,
    DnsTimeout,
    /// Another program holds the local proxy's port (protocol 19).
    LocalProxyPortBusy,
    /// The server's name could not be resolved before connecting (protocol 12).
    ServerNameUnresolved,
    Cancelled,
    EngineNotReady,
    RoutingFailed,
    /// The request asks for protection this helper cannot give, such as a
    /// kill switch on a system without one (protocol 14).
    ProtectionUnavailable,
    Busy,
    InvalidState,
    InvalidRequest,
    UnsupportedRules,
    ListMissing,
    NotImplemented,
    Internal,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    #[test]
    fn chain_support_is_checked_from_endpoints_and_settings() {
        let mut config = selected_config();
        config.subscriptions[0].nodes[0].outbound = Outbound::Http(Default::default());
        config.subscriptions[0].nodes[0].server = "192.0.2.1".into();
        let mut request = ConnectRequest::from_config(&config).unwrap();
        let node = request.node.clone();
        request.extra_nodes = vec![
            super::ExtraNode {
                exit: ExitId::new("a"),
                via: None,
                node: node.clone(),
                selection: request.selection.clone(),
            },
            super::ExtraNode {
                exit: ExitId::new("b"),
                via: Some(ExitId::new("a")),
                node,
                selection: request.selection.clone(),
            },
        ];
        assert!(request.validate_exit_chains().is_ok());
        request.extra_nodes[1].node.server = "b.invalid".into();
        assert_eq!(
            request.validate_exit_chains(),
            Err(ConnectRequestError::UnsupportedExitChain)
        );
        request.extra_nodes[1].node.server = "2001:db8::2".into();
        assert!(request.validate_exit_chains().is_ok());
        request.settings.tls_fragment.enabled = true;
        assert_eq!(
            request.validate_exit_chains(),
            Err(ConnectRequestError::UnsupportedExitChain)
        );
    }

    #[test]
    fn a_first_hop_through_xray_is_accepted_only_where_sing_box_reaches_it() {
        let mut config = selected_config();
        config.subscriptions[0].nodes[0].outbound = Outbound::Http(Default::default());
        config.subscriptions[0].nodes[0].server = "198.51.100.2".into();
        let mut request = ConnectRequest::from_config(&config).unwrap();
        let mut first = request.node.clone();
        first.server = "192.0.2.1".into();
        first.outbound = Outbound::Vless(rosetun_config::VlessParams {
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
        });
        first.stream.tls = rosetun_config::TlsMode::Reality(rosetun_config::RealityParams {
            sni: Some("example.com".into()),
            public_key: "test-public-key".into(),
            short_id: None,
            fingerprint: None,
        });
        assert_eq!(request.settings.xray, rosetun_config::XrayUse::Auto);
        assert!(rosetun_config::uses_xray(&first, &request.settings));
        request.extra_nodes = vec![
            super::ExtraNode {
                exit: ExitId::new("a"),
                via: None,
                node: first,
                selection: request.selection.clone(),
            },
            super::ExtraNode {
                exit: ExitId::new("b"),
                via: Some(ExitId::new("a")),
                node: request.node.clone(),
                selection: request.selection.clone(),
            },
        ];
        assert!(request.validate_exit_chains().is_ok());

        let mut xray_engine = request.clone();
        xray_engine.settings.engine = EngineKind::Xray;
        let mut fragmented = request.clone();
        fragmented.settings.tls_fragment.enabled = true;
        let mut domain_b = request.clone();
        domain_b.extra_nodes[1].node.server = "b.example.com".into();
        for rejected in [xray_engine, fragmented, domain_b] {
            assert_eq!(
                rejected.validate_exit_chains(),
                Err(ConnectRequestError::UnsupportedExitChain)
            );
        }
    }

    #[test]
    fn primary_via_is_built_from_subscription_and_validated() {
        let mut config = selected_config();
        let first_sub_id = config.subscriptions[0].id.clone();
        let first_node_id = config.subscriptions[0].nodes[0].id.clone();
        let mut proxy_node = config.subscriptions[0].nodes[0].clone();
        proxy_node.id = NodeId::new("proxy-1");
        proxy_node.name = "Singapore".into();
        proxy_node.server = "198.51.100.2".into();
        proxy_node.port = 1080;
        proxy_node.outbound = Outbound::Socks5(Default::default());
        proxy_node.stream = StreamSettings::default();
        let proxy_sub_id = SubscriptionId::new("sub-proxy");
        let mut proxy_sub = config.subscriptions[0].clone();
        proxy_sub.id = proxy_sub_id.clone();
        proxy_sub.name = "Singapore".into();
        proxy_sub.nodes = vec![proxy_node];
        proxy_sub.via = Some(Selection {
            subscription: first_sub_id,
            node: first_node_id,
        });
        config.subscriptions.push(proxy_sub);
        config.active = Some(Selection {
            subscription: proxy_sub_id,
            node: NodeId::new("proxy-1"),
        });

        let request = ConnectRequest::from_config(&config).unwrap();
        assert!(request.primary_via.is_some());
        assert!(request.validate_exit_chains().is_ok());

        let mut domain_proxy = request.clone();
        domain_proxy.node.server = "proxy.example.com".into();
        assert_eq!(
            domain_proxy.validate_exit_chains(),
            Err(ConnectRequestError::UnsupportedExitChain)
        );

        let mut fragmented = request.clone();
        fragmented.settings.tls_fragment.enabled = true;
        assert_eq!(
            fragmented.validate_exit_chains(),
            Err(ConnectRequestError::UnsupportedExitChain)
        );

        let mut non_proxy = request.clone();
        non_proxy.node.outbound = Outbound::Vless(rosetun_config::VlessParams {
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
        });
        assert_eq!(
            non_proxy.validate_exit_chains(),
            Err(ConnectRequestError::UnsupportedExitChain)
        );
    }

    #[test]
    fn a_busy_port_error_names_its_port() {
        let error = super::HelperError::local_proxy_port_busy(10808);
        assert_eq!(error.code, super::ErrorCode::LocalProxyPortBusy);
        assert!(error.message.contains("10808"));
        assert_eq!(error.local_proxy_port(), Some(10808));
        let other = super::HelperError::new(super::ErrorCode::Busy, "10808");
        assert_eq!(other.local_proxy_port(), None);
    }

    #[test]
    fn a_held_tunnel_address_is_an_engine_failure_with_a_marker() {
        let error = super::HelperError::tunnel_address_in_use();
        assert_eq!(error.code, super::ErrorCode::EngineFailed);
        assert!(error.is_tunnel_address_in_use());
        assert!(super::is_tunnel_address_in_use_reason(&error.message));
        let other = super::HelperError::new(super::ErrorCode::EngineFailed, "engine exited");
        assert!(!other.is_tunnel_address_in_use());
        let wrong_code = super::HelperError::new(super::ErrorCode::Internal, error.message.clone());
        assert!(!wrong_code.is_tunnel_address_in_use());
    }

    #[test]
    fn classified_errors_round_trip() {
        for code in [
            super::ErrorCode::AccessDenied,
            super::ErrorCode::XrayStartFailed,
            super::ErrorCode::XrayStopped,
            super::ErrorCode::NoNetwork,
            super::ErrorCode::ServerUnreachable,
            super::ErrorCode::ServerRejected,
            super::ErrorCode::ServerClosed,
            super::ErrorCode::DnsTimeout,
            super::ErrorCode::LocalProxyPortBusy,
            super::ErrorCode::ServerNameUnresolved,
            super::ErrorCode::ProtectionUnavailable,
        ] {
            let value = serde_json::to_string(&code).unwrap();
            assert_eq!(
                serde_json::from_str::<super::ErrorCode>(&value).unwrap(),
                code
            );
        }
        assert_eq!(
            serde_json::to_string(&super::ErrorCode::AccessDenied).unwrap(),
            "\"access_denied\""
        );
        assert_eq!(super::PROTOCOL_VERSION, 34);
        assert_eq!(
            serde_json::to_string(&Request::OpenNetwork).unwrap(),
            "\"open_network\""
        );
        assert_eq!(
            serde_json::to_string(&super::ErrorCode::ProtectionUnavailable).unwrap(),
            "\"protection_unavailable\""
        );
        let lockdown = Request::SetLockdown {
            enabled: true,
            allow_lan: false,
            private_networks: false,
        };
        let encoded = serde_json::to_string(&lockdown).unwrap();
        assert_eq!(
            encoded,
            r#"{"set_lockdown":{"enabled":true,"allow_lan":false,"private_networks":false}}"#
        );
        // An older client's request still reads.
        assert_eq!(
            serde_json::from_str::<Request>(
                r#"{"set_lockdown":{"enabled":true,"allow_lan":false}}"#
            )
            .unwrap(),
            lockdown
        );
        assert_eq!(serde_json::from_str::<Request>(&encoded).unwrap(), lockdown);
    }

    #[test]
    fn hello_carries_the_protection_the_helper_can_give() {
        let hello = super::Response::Hello {
            helper_version: "test".to_owned(),
            protocol_version: super::PROTOCOL_VERSION,
            sing_box_version: None,
            xray_version: None,
            protection: super::ProtectionCapabilities {
                kill_switch: true,
                lockdown: false,
            },
        };
        let encoded = serde_json::to_value(&hello).unwrap();
        assert_eq!(
            encoded["hello"]["protection"],
            serde_json::json!({"kill_switch": true, "lockdown": false})
        );
        assert_eq!(
            serde_json::from_value::<super::Response>(encoded).unwrap(),
            hello
        );
    }

    #[test]
    fn a_hello_without_the_protection_field_gives_nothing() {
        let hello: super::Response =
            serde_json::from_str(r#"{"hello":{"helper_version":"test","protocol_version":14}}"#)
                .unwrap();
        let super::Response::Hello { protection, .. } = hello else {
            panic!("expected a hello");
        };
        assert_eq!(protection, super::ProtectionCapabilities::default());
        assert!(!protection.kill_switch && !protection.lockdown);
    }

    use rosetun_config::{
        AppConfig, CountryCode, EngineKind, Exit, ExitId, ExitTarget, Node, NodeId, Outbound, Rule,
        RuleId, RuleMatcher, RuleSet, RuleSetId, RuleTarget, RuleTemplate, Selection,
        StreamSettings, Subscription, SubscriptionId, TrojanParams,
    };

    use super::{
        ConnectRequest, ConnectRequestError, ExitContext, ListFormat, ListRef, ProbeRequest,
        Request,
    };

    #[test]
    fn list_requests_round_trip_without_exposing_chunks_in_debug() {
        let hash = "a".repeat(64);
        let status = Request::ListStatus {
            hashes: vec![hash.clone()],
        };
        let chunk = Request::PutListChunk {
            sha256: hash.clone(),
            format: ListFormat::Source,
            total_size: 6,
            offset: 0,
            data: "c2VjcmV0".into(),
        };
        for request in [status, chunk] {
            let encoded = serde_json::to_string(&request).unwrap();
            assert_eq!(serde_json::from_str::<Request>(&encoded).unwrap(), request);
            let debug = format!("{request:?}");
            assert!(!debug.contains("c2VjcmV0"));
            assert!(!debug.contains(&hash) || matches!(request, Request::PutListChunk { .. }));
        }
        assert_eq!(
            serde_json::to_string(&super::ErrorCode::ListMissing).unwrap(),
            "\"list_missing\""
        );
    }

    #[test]
    fn list_references_are_optional_and_debug_is_redacted() {
        let mut request = ConnectRequest::from_config(&selected_config()).unwrap();
        let old = serde_json::to_value(&request).unwrap();
        assert!(old.get("lists").is_none());
        assert!(old.get("extra_nodes").is_none());
        let decoded: ConnectRequest = serde_json::from_value(old).unwrap();
        assert!(decoded.lists.is_empty());
        assert!(decoded.extra_nodes.is_empty());

        request.lists.push(ListRef {
            tag: "list-test".into(),
            sha256: "b".repeat(64),
            format: ListFormat::Binary,
        });
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["lists"][0]["format"], "binary");
        assert_eq!(
            serde_json::from_value::<ConnectRequest>(json).unwrap(),
            request
        );
        assert!(!format!("{request:?}").contains("list-test"));
        assert!(!format!("{:?}", request.lists[0]).contains("list-test"));
    }

    fn selected_config() -> AppConfig {
        let subscription_id = SubscriptionId::new("subscription");
        let node_id = NodeId::new("node");
        let rule_set_id = RuleSetId::new("rules");
        let node = Node {
            id: node_id.clone(),
            name: "Test node".to_owned(),
            server: "example.com".to_owned(),
            port: 443,
            outbound: Outbound::Trojan(TrojanParams {
                password: "test-secret".to_owned(),
            }),
            stream: StreamSettings::default(),
            raw: None,
        };

        let mut rule_set = RuleSet::new(rule_set_id.clone(), "Test rules", RuleTarget::Proxy);
        rule_set.rules.push(Rule {
            id: RuleId::new("block"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("192.0.2.0/24".to_owned()),
            target: RuleTarget::Block,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        });

        AppConfig {
            subscriptions: vec![Subscription {
                id: subscription_id.clone(),
                name: "Test subscription".to_owned(),
                url: "https://example.com/subscription".to_owned(),
                nodes: vec![node],
                auto_update: false,
                updated_at_unix: None,
                user_agent: None,
                send_hwid: true,
                hwid_scope: rosetun_config::HwidScope::Machine,
                info: None,
                update_interval_hours: None,
                support_url: None,
                web_page_url: None,
                announce: None,
                notices: Vec::new(),
                via: None,
            }],
            rule_sets: vec![rule_set],
            active: Some(Selection {
                subscription: subscription_id,
                node: node_id,
            }),
            active_rule_set: Some(rule_set_id),
            ..AppConfig::default()
        }
    }

    #[test]
    fn dependencies_count_towards_the_extra_node_limit() {
        let mut config = selected_config();
        let selection = config.active.clone().unwrap();
        let parent = ExitId::new("parent");
        config.exits.push(Exit {
            id: parent.clone(),
            name: "Parent".into(),
            via: None,
            target: ExitTarget::Node {
                selection: selection.clone(),
                fallback: None,
            },
        });
        let mut rules = Vec::new();
        for index in 0..super::MAX_EXTRA_NODES {
            let id = ExitId::new(format!("child-{index}"));
            config.exits.push(Exit {
                id: id.clone(),
                name: "Child".into(),
                via: Some(parent.clone()),
                target: ExitTarget::Node {
                    selection: selection.clone(),
                    fallback: None,
                },
            });
            rules.push(Rule {
                id: RuleId::new(format!("rule-{index}")),
                enabled: true,
                matcher: RuleTemplate::Youtube.to_group("YouTube"),
                target: RuleTarget::Exit,
                exit: Some(id),
                priority: rosetun_config::FlowPriority::Normal,
            });
        }
        assert!(matches!(
            ConnectRequest::for_apply(&config, None, rules),
            Err(ConnectRequestError::TooManyExtraNodes)
        ));
    }

    #[test]
    fn chained_exit_collects_its_parent_even_on_the_primary_node() {
        let mut config = selected_config();
        config.subscriptions[0].nodes[0].outbound = Outbound::Socks5(Default::default());
        config.subscriptions[0].nodes[0].server = "192.0.2.1".into();
        let selection = config.active.clone().unwrap();
        let parent = ExitId::new("parent");
        let child = ExitId::new("child");
        for (id, via) in [
            (parent.clone(), None),
            (child.clone(), Some(parent.clone())),
        ] {
            config.exits.push(Exit {
                id,
                name: "Example".into(),
                via,
                target: ExitTarget::Node {
                    selection: selection.clone(),
                    fallback: None,
                },
            });
        }
        let rule = Rule {
            id: RuleId::new("chain"),
            enabled: true,
            matcher: RuleTemplate::Youtube.to_group("YouTube"),
            target: RuleTarget::Exit,
            exit: Some(child.clone()),
            priority: rosetun_config::FlowPriority::Normal,
        };
        let request = ConnectRequest::for_apply(&config, None, vec![rule.clone()]).unwrap();
        assert_eq!(request.extra_nodes.len(), 2);
        assert_eq!(request.temporary_rules[0].target, RuleTarget::Exit);
        assert_eq!(request.extra_nodes[0].via, Some(parent));
        config.exits.remove(0);
        let request = ConnectRequest::for_apply(&config, None, vec![rule]).unwrap();
        assert_eq!(request.temporary_rules[0].target, RuleTarget::Block);
        assert!(request.extra_nodes.is_empty());
    }

    fn dangling_node_config() -> AppConfig {
        AppConfig {
            active: Some(Selection {
                subscription: SubscriptionId::new("missing"),
                node: NodeId::new("missing"),
            }),
            ..AppConfig::default()
        }
    }

    #[test]
    fn unresolved_exit_rules_are_blocked_in_requests() {
        let mut config = selected_config();
        let exit_id = ExitId::new("1");
        config.exits.push(Exit {
            via: None,
            id: exit_id.clone(),
            name: "Example exit".into(),
            target: ExitTarget::Country(CountryCode::parse("GB").unwrap()),
        });
        config.rule_sets[0].rules.push(Rule {
            id: RuleId::new("exit"),
            enabled: true,
            matcher: RuleTemplate::Youtube.to_group("YouTube"),
            target: RuleTarget::Exit,
            exit: Some(exit_id.clone()),
            priority: rosetun_config::FlowPriority::Normal,
        });
        assert!(config.validate().is_ok());

        let request = ConnectRequest::from_config(&config).unwrap();
        let exit_rules: Vec<_> = request
            .rule_set
            .rules
            .iter()
            .filter(|rule| rule.id.as_str() == "exit")
            .collect();
        assert_eq!(exit_rules.len(), RuleTemplate::Youtube.matchers().len());
        assert!(
            exit_rules
                .iter()
                .all(|rule| rule.target == RuleTarget::Block && rule.exit.is_none())
        );
        assert_eq!(request.rule_set.rules[0].target, RuleTarget::Block);
        assert_eq!(config.rule_sets[0].rules[1].target, RuleTarget::Exit);

        let temporary = Rule {
            id: RuleId::new("temporary"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("198.51.100.0/24".into()),
            target: RuleTarget::Exit,
            exit: Some(exit_id),
            priority: rosetun_config::FlowPriority::Normal,
        };
        let applied = ConnectRequest::for_apply(&config, None, vec![temporary]).unwrap();
        assert_eq!(applied.temporary_rules[0].target, RuleTarget::Block);
        assert!(applied.temporary_rules[0].exit.is_none());
        assert!(applied.extra_nodes.is_empty());
    }

    #[test]
    fn exit_rules_share_one_extra_node_and_disabled_rules_add_none() {
        let mut config = selected_config();
        let exit = ExitId::new("gb");
        let mut other = config.subscriptions[0].nodes[0].clone();
        other.id = NodeId::new("gb-node");
        other.name = "GB example node".into();
        other.server = "192.0.2.10".into();
        config.subscriptions[0].nodes.push(other.clone());
        config.exits.push(Exit {
            via: None,
            id: exit.clone(),
            name: "GB exit".into(),
            target: ExitTarget::Country(CountryCode::parse("GB").unwrap()),
        });
        let rule = Rule {
            id: RuleId::new("exit"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("198.51.100.0/24".into()),
            target: RuleTarget::Exit,
            exit: Some(exit.clone()),
            priority: rosetun_config::FlowPriority::Normal,
        };
        config.rule_sets[0].rules.push(rule.clone());
        config.rule_sets[0].rules.push(Rule {
            id: RuleId::new("disabled"),
            enabled: false,
            ..rule.clone()
        });
        let request = ConnectRequest::for_apply(&config, None, vec![rule.clone()]).unwrap();
        assert_eq!(request.rule_set.rules[1].target, RuleTarget::Exit);
        assert_eq!(request.temporary_rules[0].target, RuleTarget::Exit);
        assert_eq!(request.extra_nodes.len(), 1);
        assert_eq!(request.extra_nodes[0].exit, exit);
        assert_eq!(request.extra_nodes[0].node, other);
        assert_eq!(
            serde_json::from_str::<ConnectRequest>(&serde_json::to_string(&request).unwrap())
                .unwrap(),
            request
        );
        let debug = format!("{request:?}");
        assert!(debug.contains("extra_node_count: 1"));
        assert!(!debug.contains("192.0.2.10"));
        assert!(!debug.contains("test-secret"));

        config.rule_sets[0].rules[1].enabled = false;
        let request = ConnectRequest::from_config(&config).unwrap();
        assert!(request.extra_nodes.is_empty());
        assert_eq!(request.rule_set.rules[1].target, RuleTarget::Exit);
    }

    #[test]
    fn selected_country_node_stays_fixed_when_another_node_gets_faster() {
        let mut config = selected_config();
        let exit = ExitId::new("gb");
        config.exits.push(Exit {
            via: None,
            id: exit.clone(),
            name: "GB exit".into(),
            target: ExitTarget::Country(CountryCode::parse("GB").unwrap()),
        });
        config.rule_sets[0].rules.push(Rule {
            id: RuleId::new("country"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("203.0.113.0/24".into()),
            target: RuleTarget::Exit,
            exit: Some(exit.clone()),
            priority: rosetun_config::FlowPriority::Normal,
        });
        let mut first = config.subscriptions[0].nodes[0].clone();
        first.id = NodeId::new("gb-first");
        first.name = "GB first".into();
        let mut second = first.clone();
        second.id = NodeId::new("gb-second");
        second.name = "GB second".into();
        config.subscriptions[0].nodes.extend([first, second]);
        let first = Selection {
            subscription: config.subscriptions[0].id.clone(),
            node: NodeId::new("gb-first"),
        };
        let second = Selection {
            subscription: config.subscriptions[0].id.clone(),
            node: NodeId::new("gb-second"),
        };
        let delays = [
            (first.clone(), Duration::from_millis(80)),
            (second.clone(), Duration::from_millis(10)),
        ];
        let request = ConnectRequest::from_config_with_exits(
            &config,
            ExitContext {
                delays: &delays,
                selected: &[],
            },
        )
        .unwrap();
        assert_eq!(request.extra_nodes[0].selection, second);
        let pinned = [(exit, first.clone())];
        let request = ConnectRequest::from_config_with_exits(
            &config,
            ExitContext {
                delays: &delays,
                selected: &pinned,
            },
        )
        .unwrap();
        assert_eq!(request.extra_nodes[0].selection, first);
    }

    #[test]
    fn exit_on_main_node_becomes_proxy_in_base_and_temporary_rules() {
        let mut config = selected_config();
        let exit = ExitId::new("main");
        config.exits.push(Exit {
            via: None,
            id: exit.clone(),
            name: "Main exit".into(),
            target: ExitTarget::Node {
                selection: config.active.clone().unwrap(),
                fallback: None,
            },
        });
        let rule = Rule {
            id: RuleId::new("exit"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("203.0.113.0/24".into()),
            target: RuleTarget::Exit,
            exit: Some(exit),
            priority: rosetun_config::FlowPriority::Normal,
        };
        config.rule_sets[0].rules.push(rule.clone());
        let request = ConnectRequest::for_apply(&config, None, vec![rule]).unwrap();
        assert!(request.extra_nodes.is_empty());
        for rule in [&request.rule_set.rules[1], &request.temporary_rules[0]] {
            assert_eq!(rule.target, RuleTarget::Proxy);
            assert!(rule.exit.is_none());
        }
    }

    #[test]
    fn request_contains_selected_node_rules_and_settings() {
        let config = selected_config();

        let request = ConnectRequest::from_config(&config).unwrap();

        assert_eq!(Some(&request.selection), config.active.as_ref());
        assert_eq!(&request.node, config.active_node().unwrap().1);
        assert_eq!(&request.rule_set, config.active_rules().unwrap());
        assert_eq!(request.settings, config.settings);
        assert!(request.temporary_rules.is_empty());
    }

    #[test]
    fn a_request_asks_for_the_kill_switch_only_where_the_helper_can_give_it() {
        use rosetun_config::ProtectionCapabilities;

        let mut config = selected_config();
        config.settings.kill_switch = true;
        let request = ConnectRequest::from_config(&config).unwrap();

        let full = request.clone().limited_to(ProtectionCapabilities {
            kill_switch: true,
            lockdown: true,
        });
        assert!(full.settings.kill_switch);
        assert_eq!(full, request);

        let mut none = request
            .clone()
            .limited_to(ProtectionCapabilities::default());
        assert!(!none.settings.kill_switch);
        none.settings.kill_switch = true;
        assert_eq!(none, request, "nothing else changes");
        assert!(config.settings.kill_switch, "the saved setting is kept");

        config.settings.kill_switch = false;
        let off =
            ConnectRequest::from_config(&config)
                .unwrap()
                .limited_to(ProtectionCapabilities {
                    kill_switch: true,
                    lockdown: true,
                });
        assert!(!off.settings.kill_switch);
    }

    #[test]
    fn apply_request_uses_config_settings_without_running_session() {
        let mut config = selected_config();
        config.settings.kill_switch = true;
        config.settings.dns.server_name = "dns.example.com".to_owned();
        let temporary = Rule {
            id: RuleId::new("temporary"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("198.51.100.0/24".to_owned()),
            target: RuleTarget::Direct,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        };

        let request = ConnectRequest::for_apply(&config, None, vec![temporary.clone()]).unwrap();

        assert_eq!(request.settings, config.settings);
        assert_eq!(request.temporary_rules, vec![temporary]);
        assert!(request.lists.is_empty());
    }

    #[test]
    fn an_apply_request_takes_the_mode_from_the_config_not_the_session() {
        let mut config = selected_config();
        let running = config.settings.clone();
        config.settings.connection_mode = rosetun_config::ConnectionMode::SystemProxy;
        config.settings.local_proxy.port = 20808;
        config.settings.local_proxy.share_on_lan = true;
        let request = ConnectRequest::for_apply(&config, Some(&running), Vec::new()).unwrap();
        assert_eq!(
            request.settings.connection_mode,
            rosetun_config::ConnectionMode::SystemProxy
        );
        assert_eq!(request.settings.local_proxy, config.settings.local_proxy);
    }

    #[test]
    fn apply_request_keeps_running_protection_but_new_other_settings() {
        let mut config = selected_config();
        config.settings.dns.server_name = "dns.example.com".to_owned();
        config.settings.auto_reconnect = false;
        let mut running = config.settings.clone();
        running.engine = EngineKind::Xray;
        running.xray = rosetun_config::XrayUse::Off;
        running.tun.name = "old-tun".to_owned();
        running.kill_switch = true;
        running.allow_lan = true;
        running.dns.server_name = "old.example.com".to_owned();
        running.auto_reconnect = true;

        let request = ConnectRequest::for_apply(&config, Some(&running), Vec::new()).unwrap();

        assert_eq!(request.settings.engine, running.engine);
        assert_eq!(request.settings.xray, running.xray);
        assert_eq!(request.settings.tun, running.tun);
        assert_eq!(request.settings.kill_switch, running.kill_switch);
        assert_eq!(request.settings.allow_lan, running.allow_lan);
        assert_eq!(request.settings.dns, config.settings.dns);
        assert_eq!(
            request.settings.auto_reconnect,
            config.settings.auto_reconnect
        );
    }

    #[test]
    fn request_requires_an_existing_selected_node() {
        let cases = [
            (
                AppConfig::default(),
                ConnectRequestError::SelectionMissing,
                "no node is selected",
            ),
            (
                dangling_node_config(),
                ConnectRequestError::NodeNotFound,
                "the selected node does not exist",
            ),
        ];

        for (config, expected, message) in cases {
            let error = ConnectRequest::from_config(&config).unwrap_err();

            assert_eq!(error, expected);
            assert_eq!(error.to_string(), message);
        }
    }

    #[test]
    fn a_routing_check_needs_no_selected_node_and_keeps_the_rules() {
        let mut config = selected_config();
        config.active = None;

        let request =
            ConnectRequest::for_routing_check(&config, Vec::new(), ExitContext::default()).unwrap();

        assert_eq!(request.rule_set.rules, selected_config().rule_sets[0].rules);
        assert_eq!(
            ConnectRequest::for_routing_check(
                &dangling_node_config(),
                Vec::new(),
                ExitContext::default()
            )
            .unwrap()
            .selection
            .node,
            NodeId::new("")
        );
        assert_eq!(
            ConnectRequest::from_config(&config).unwrap_err(),
            ConnectRequestError::SelectionMissing
        );
    }

    #[test]
    fn request_expands_groups_in_place_before_sending_to_helper() {
        let mut config = selected_config();
        let group = Rule {
            id: RuleId::new("group"),
            enabled: false,
            matcher: RuleTemplate::Torrents.to_group("Torrents"),
            target: RuleTarget::Block,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        };
        config.rule_sets[0].rules.insert(0, group.clone());
        let request = ConnectRequest::from_config(&config).unwrap();
        let conditions = RuleTemplate::Torrents.matchers().len();
        assert_eq!(request.rule_set.rules.len(), conditions + 1);
        for (rule, matcher) in request.rule_set.rules[..conditions]
            .iter()
            .zip(RuleTemplate::Torrents.matchers())
        {
            assert_eq!(rule.id, group.id);
            assert!(!rule.enabled);
            assert_eq!(rule.target, group.target);
            assert_eq!(rule.matcher, matcher);
        }
        assert_eq!(
            request.rule_set.rules[conditions],
            config.rule_sets[0].rules[1]
        );
        assert!(
            request
                .rule_set
                .rules
                .iter()
                .all(|rule| !matches!(rule.matcher, RuleMatcher::Group { .. }))
        );
        assert_eq!(
            request.rule_groups,
            vec![(group.id.clone(), "Torrents".into())]
        );
        assert_eq!(config.rule_sets[0].rules[0], group);
    }

    #[test]
    fn request_expands_enabled_groups_for_routing() {
        let mut config = selected_config();
        config.rule_sets[0].rules[0].matcher = RuleTemplate::Youtube.to_group("YouTube");
        config.rule_sets[0].rules[0].target = RuleTarget::Proxy;
        let request = ConnectRequest::from_config(&config).unwrap();
        assert_eq!(request.rule_set.rules.len(), 7);
        assert_eq!(
            request.rule_set.rules[0].matcher,
            RuleTemplate::Youtube.matchers()[0]
        );
        assert!(request.rule_set.rules.iter().all(|rule| rule.enabled));
    }

    #[test]
    fn request_uses_default_proxy_rules_when_no_rule_set_is_selected() {
        let config = AppConfig {
            active_rule_set: None,
            ..selected_config()
        };

        let request = ConnectRequest::from_config(&config).unwrap();

        assert_eq!(
            request.rule_set,
            RuleSet::new(RuleSetId::new("default"), "Default", RuleTarget::Proxy)
        );
    }

    #[test]
    fn request_does_not_replace_a_dangling_rule_set_with_defaults() {
        let config = AppConfig {
            active_rule_set: Some(RuleSetId::new("missing")),
            ..selected_config()
        };

        assert_eq!(
            ConnectRequest::from_config(&config),
            Err(ConnectRequestError::RuleSetNotFound)
        );
    }

    #[test]
    fn temporary_rules_precede_base_rules_without_changing_them() {
        let mut request = ConnectRequest::from_config(&selected_config()).unwrap();
        request.temporary_rules = vec![
            Rule {
                id: RuleId::new("first"),
                enabled: true,
                matcher: RuleMatcher::IpCidr("198.51.100.0/24".into()),
                target: RuleTarget::Direct,
                exit: None,
                priority: rosetun_config::FlowPriority::Normal,
            },
            Rule {
                id: RuleId::new("second"),
                enabled: false,
                matcher: RuleMatcher::IpCidr("203.0.113.0/24".into()),
                target: RuleTarget::Block,
                exit: None,
                priority: rosetun_config::FlowPriority::Normal,
            },
        ];
        let base = request.rule_set.clone();

        let effective = request.effective_rule_set();
        assert_eq!(effective.rules[..2], request.temporary_rules);
        assert_eq!(effective.rules[2..], base.rules);
        assert_eq!(effective.id, base.id);
        assert_eq!(effective.default_target, base.default_target);
        assert_eq!(request.rule_set, base);
    }

    #[test]
    fn request_debug_does_not_expose_credentials_or_rule_values() {
        let config = selected_config();
        let mut request = ConnectRequest::from_config(&config).unwrap();
        request.temporary_rules.push(Rule {
            id: RuleId::new("temporary"),
            enabled: true,
            matcher: RuleMatcher::Domain(rosetun_config::DomainMatch::Exact(
                "private.example.com".into(),
            )),
            target: RuleTarget::Direct,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        });
        for debug in [
            format!("{request:?}"),
            format!("{:?}", Request::Apply(Box::new(request))),
        ] {
            assert!(debug.contains("temporary_rule_count: 1"));
            assert!(!debug.contains("private.example.com"));
            assert!(!debug.contains("test-secret"));
            assert!(!debug.contains(&config.subscriptions[0].url));
        }
    }

    #[test]
    fn probe_debug_only_contains_count_and_engine() {
        let config = selected_config();
        let mut node = config.subscriptions[0].nodes[0].clone();
        node.id = NodeId::new("secret-node-uuid");
        let request = ProbeRequest {
            nodes: vec![node.clone()],
            via: None,
            settings: config.settings,
            url: None,
        };
        let debug = format!("{:?}", Request::ProbeNodes(Box::new(request)));

        assert!(debug.contains("node_count: 1"));
        assert!(debug.contains("engine:"));
        assert!(!debug.contains("test-secret"));
        assert!(!debug.contains("example.com"));
        assert!(!debug.contains(node.id.as_str()));
    }

    #[test]
    fn exit_responses_debug_has_no_node_addresses() {
        use super::{ExitDelay, ExitOutcome, ProbeOutcome, Response, SessionExit, TunnelDelays};
        use rosetun_config::ExitId;

        let config = selected_config();
        let node = &config.subscriptions[0].nodes[0];
        let responses = [
            Response::SessionExits(vec![SessionExit {
                exit: ExitId::new("exit"),
                selection: config.active.clone().unwrap(),
            }]),
            Response::Delay(TunnelDelays {
                proxy: ProbeOutcome::Works { millis: 12 },
                exits: vec![ExitDelay {
                    exit: ExitId::new("exit"),
                    outcome: ExitOutcome::NoAddress,
                }],
            }),
        ];
        for response in responses {
            let debug = format!("{response:?}");
            assert!(debug.contains("exit"));
            assert!(!debug.contains(&node.server));
            assert!(!debug.contains("test-secret"));
        }
    }
    #[test]
    fn close_connection_debug_has_no_id() {
        let request = Request::CloseConnection {
            id: "0d5c1f2e-7a3b-4c9d-8e1f-2a3b4c5d6e7f".to_owned(),
        };
        assert_eq!(format!("{request:?}"), "CloseConnection");
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            r#"{"close_connection":{"id":"0d5c1f2e-7a3b-4c9d-8e1f-2a3b4c5d6e7f"}}"#
        );
    }

    #[test]
    fn connections_debug_has_no_destinations_or_programs() {
        use super::Response;
        use rosetun_config::{ConnectionNetwork, ConnectionRoute, ExitId, LiveConnection};

        let connection = LiveConnection {
            id: "0d5c1f2e-7a3b-4c9d-8e1f-2a3b4c5d6e7f".to_owned(),
            start_unix_ms: 1,
            end_unix_ms: Some(2),
            process: Some(r"C:\Program Files\Example\app.exe".to_owned()),
            host: "example.com".to_owned(),
            ip: Some("192.0.2.10".to_owned()),
            port: 443,
            network: ConnectionNetwork::Tcp,
            route: ConnectionRoute::Exit(ExitId::new("work-exit")),
            download: 7,
            upload: 5,
        };
        let debug = format!(
            "{:?}",
            Response::Connections {
                active: vec![connection.clone()],
                closed: vec![connection],
            }
        );

        assert!(debug.contains("download: 7"));
        for secret in [
            "example.com",
            "192.0.2",
            "Example",
            "443",
            "work-exit",
            "0d5c1f2e",
        ] {
            assert!(!debug.contains(secret), "{secret} in {debug}");
        }
    }

    #[test]
    fn tuic_anytls_and_wireguard_are_allowed_as_two_hop_parent_and_refused_as_exit_b() {
        use super::{ConnectRequestError, ExtraNode};
        use rosetun_config::{
            AnyTlsParams, ExitId, ProxyCredentials, TlsMode, TlsParams, Transport, TuicParams,
            WireGuardParams,
        };

        let config = selected_config();
        let base_request = ConnectRequest::from_config(&config).unwrap();
        let selection = config.active.clone().unwrap();

        let make_node = |id: &str, outbound: Outbound, tls: TlsMode| Node {
            id: NodeId::new(id),
            name: id.to_owned(),
            server: "192.0.2.50".into(),
            port: 443,
            outbound,
            stream: StreamSettings {
                transport: Transport::Tcp,
                tls,
                finalmask: None,
            },
            raw: None,
        };

        let socks = make_node(
            "socks",
            Outbound::Socks5(ProxyCredentials::default()),
            TlsMode::Plain,
        );
        let tuic = make_node(
            "tuic",
            Outbound::Tuic(TuicParams {
                uuid: "00000000-0000-4000-8000-000000000001".into(),
                password: "test-password".into(),
                congestion_control: None,
                udp_relay_mode: None,
                zero_rtt_handshake: false,
                heartbeat: None,
                disable_sni: false,
            }),
            TlsMode::Tls(TlsParams::default()),
        );
        let anytls = make_node(
            "anytls",
            Outbound::AnyTls(AnyTlsParams {
                password: "test-password".into(),
                idle_session_check_interval: None,
                idle_session_timeout: None,
                min_idle_session: None,
            }),
            TlsMode::Tls(TlsParams::default()),
        );
        let wireguard = make_node(
            "wireguard",
            Outbound::WireGuard(WireGuardParams {
                private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
                public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
                pre_shared_key: None,
                address: vec!["10.0.0.2/32".into()],
                reserved: None,
                mtu: None,
                persistent_keepalive: None,
            }),
            TlsMode::Plain,
        );

        for parent in [&tuic, &anytls, &wireguard] {
            let mut request = base_request.clone();
            request.extra_nodes = vec![
                ExtraNode {
                    via: None,
                    exit: ExitId::new("a"),
                    selection: selection.clone(),
                    node: parent.clone(),
                },
                ExtraNode {
                    via: Some(ExitId::new("a")),
                    exit: ExitId::new("b"),
                    selection: selection.clone(),
                    node: socks.clone(),
                },
            ];
            assert!(request.validate_exit_chains().is_ok());

            let mut reversed = base_request.clone();
            reversed.extra_nodes = vec![
                ExtraNode {
                    via: None,
                    exit: ExitId::new("a"),
                    selection: selection.clone(),
                    node: socks.clone(),
                },
                ExtraNode {
                    via: Some(ExitId::new("a")),
                    exit: ExitId::new("b"),
                    selection: selection.clone(),
                    node: parent.clone(),
                },
            ];
            assert!(matches!(
                reversed.validate_exit_chains(),
                Err(ConnectRequestError::UnsupportedExitChain)
            ));
        }
    }
}

use rosetun_config::{
    AppConfig, DelayMode, ExitId, LiveConnection, LogLevel, Node, NodeId, Outbound,
    ProtectionCapabilities, Rule, RuleId, RuleSet, RuleSetId, RuleTarget, Selection, Settings,
    Status, StreamSettings, SubscriptionId, Traffic, resolve_exits,
};
use serde::{Deserialize, Serialize};
use std::fmt::Formatter;
use std::time::Duration;

pub const PROTOCOL_VERSION: u32 = 36;
const LOCAL_PROXY_PORT_BUSY: &str = "another program holds the local proxy port ";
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
    /// Changes the temporary rules of the running session (protocol 35).
    SetTemporaryRules(Box<TemporaryUpdate>),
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
            Self::SetTemporaryRules(update) => {
                f.debug_tuple("SetTemporaryRules").field(update).finish()
            }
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

    /// New temporary rules with their exits settled as the running session would, for
    /// preparing a [`TemporaryUpdate`]. The rest is a stand-in: never send it to the service.
    pub fn for_temporary_rules(
        config: &AppConfig,
        running: &SessionInputs,
        added: Vec<Rule>,
    ) -> Result<Self, ConnectRequestError> {
        let mut config = config.clone();
        config.settings = running.settings.clone();
        config.active = Some(running.selection.clone());
        config.active_rule_set = None;
        let primary_via = config
            .subscriptions
            .iter_mut()
            .find(|subscription| subscription.id == running.selection.subscription)
            .and_then(|subscription| subscription.via.take());
        let selected: Vec<_> = running
            .exits
            .iter()
            .map(|entry| (entry.exit.clone(), entry.selection.clone()))
            .collect();
        let exits = ExitContext {
            delays: &[],
            selected: &selected,
        };
        let (mut request, blocked) = Self::build(&config, added.clone(), exits, true)?;
        // An exit the session has keeps its node there, even one gone from the subscriptions.
        let runs = |id: &ExitId| running.exits.iter().any(|entry| &entry.exit == id);
        for (rule, original) in request.temporary_rules.iter_mut().zip(added) {
            if original.exit.as_ref().is_some_and(runs) {
                *rule = original;
            }
        }
        request.extra_nodes.retain(|extra| !runs(&extra.exit));
        // Ignoring the primary's pending edits must not turn a chained proxy into a direct first hop.
        if primary_via.is_some()
            && request
                .extra_nodes
                .iter()
                .any(|extra| extra.selection == running.selection && extra.via.is_none())
        {
            return Err(ConnectRequestError::UnsupportedExitChain);
        }
        warn_blocked_exits(blocked);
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
        request.inherit_proxy_paths(config)?;
        Ok((request, blocked))
    }

    /// Materialize server defaults as ordinary two-hop paths, without creating saved exits.
    pub fn inherit_proxy_paths(&mut self, config: &AppConfig) -> Result<(), ConnectRequestError> {
        let mut parents = Vec::<ExtraNode>::new();
        for extra in &mut self.extra_nodes {
            if extra.via.is_some() {
                continue;
            }
            let Some(parent) = config
                .node_at(&extra.selection)
                .and_then(|(sub, _)| sub.via.as_ref())
            else {
                continue;
            };
            let (sub, node) = config
                .node_at(parent)
                .ok_or(ConnectRequestError::UnsupportedExitChain)?;
            if sub.via.is_some() || sub.id == extra.selection.subscription {
                return Err(ConnectRequestError::UnsupportedExitChain);
            }
            // The helper pins dependencies by ID across temporary rule updates.
            let id = ExitId::new(format!("proxy-via-{}", extra.selection.subscription));
            if config.exits.iter().any(|exit| exit.id == id) {
                return Err(ConnectRequestError::UnsupportedExitChain);
            }
            if !parents.iter().any(|entry| entry.exit == id) {
                parents.push(ExtraNode {
                    exit: id.clone(),
                    via: None,
                    selection: parent.clone(),
                    node: node.clone(),
                });
            }
            extra.via = Some(id);
        }
        self.extra_nodes.extend(parents);
        if self.extra_nodes.len() > MAX_EXTRA_NODES {
            return Err(ConnectRequestError::TooManyExtraNodes);
        }
        self.validate_exit_chains()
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
    pub selection: Selection,
    /// The rule set the session runs, which need not be the active one (protocol 35).
    pub rule_set: RuleSetId,
    pub settings: Settings,
    pub temporary_rules: Vec<Rule>,
    pub exits: Vec<SessionExit>,
}

/// A change of the session's temporary rules alone. The service puts it into the request it
/// runs, so no other saved change comes along and no node credentials leave the service.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporaryUpdate {
    /// All temporary rules from now on, in their order.
    pub rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<KeptRule>,
    /// Nodes of the exits the session does not have yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_nodes: Vec<ExtraNode>,
    /// Lists of the new rules. A list the session has stays as it is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<ListRef>,
}

/// A temporary rule that was saved: it goes on as the first rule of the running set.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptRule {
    pub rule_set: RuleSetId,
    pub rule: Rule,
}

impl std::fmt::Debug for KeptRule {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeptRule")
            .field("rule_set", &self.rule_set)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for TemporaryUpdate {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TemporaryUpdate")
            .field("rule_count", &self.rules.len())
            .field("kept", &self.kept.is_some())
            .field("extra_node_count", &self.extra_nodes.len())
            .field("list_count", &self.lists.len())
            .finish()
    }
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
mod tests;

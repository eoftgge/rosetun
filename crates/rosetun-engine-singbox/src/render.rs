use rosetun_config::{
    DnsSettings, DomainMatch, EXIT_TRACE_IP, EXIT_TRACE_PORT, ExitId, IpPrefix, LINK_LOCAL_V4,
    LINK_LOCAL_V6, ListRef, LogLevel, Node, Outbound, ProcessMatch, Rule, RuleId, RuleMatcher,
    RuleSet, RuleTarget, TlsMode, Transport, UploadedListFormat, list_tag,
};
use rosetun_engine::errors::EngineError;
use rosetun_engine::{
    DelayInbound, EngineRights, EngineRoute, ExtraOutbound, LocalProxyListen, PROXY_TAG,
    ProbeRenderRequest, RenderRequest, RenderedConfig, RuleCapabilities, SocksProxy, exit_tag,
};
use serde_json::{Map, Value, json};

pub(crate) const TAG_PROXY: &str = PROXY_TAG;
const TAG_DIRECT: &str = "direct";
const TAG_DNS_PROXY: &str = "dns-proxy";
const TAG_LOCAL_DNS: &str = "dns-in";
/// The inbound that times a repeated request; see [`delay_entry`].
pub(crate) const TAG_DELAY_INBOUND: &str = "delay-in";
const DEFAULT_FINGERPRINT: &str = "chrome";
/// The GUI's exit-country lookup is pinned to the main node by this program name.
#[cfg(windows)]
pub(crate) const GUI_PROCESS: &str = "rosetun-gui.exe";
#[cfg(not(windows))]
pub(crate) const GUI_PROCESS: &str = "rosetun-gui";

/// The route of a connection whose outbound chain ends with `tag`.
pub(crate) fn route_of(tag: &str) -> EngineRoute {
    match tag {
        TAG_PROXY => EngineRoute::Proxy,
        TAG_DIRECT => EngineRoute::Direct,
        _ => match tag.strip_prefix("exit-").map(str::parse::<usize>) {
            Some(Ok(index)) if exit_tag(index) == tag => EngineRoute::Exit(tag.to_owned()),
            _ => EngineRoute::Other,
        },
    }
}

/// The GUI's exit-country lookup, matched exactly as its route rule matches it.
pub(crate) fn is_exit_trace(process: Option<&str>, ip: &str, port: u16) -> bool {
    port == EXIT_TRACE_PORT
        && ip == EXIT_TRACE_IP
        && process
            .and_then(|path| path.rsplit(['\\', '/']).next())
            .is_some_and(|name| {
                if cfg!(windows) {
                    name.eq_ignore_ascii_case(GUI_PROCESS)
                } else {
                    name == GUI_PROCESS
                }
            })
}

/// Rules by program too: the helper refuses them where it cannot give the engine
/// the rights to read programs (`rosetun_engine::process::rights_unavailable`).
pub(crate) const RULE_CAPABILITIES: RuleCapabilities = RuleCapabilities {
    domain_exact: true,
    domain_suffix: true,
    domain_keyword: true,
    process_name: true,
    process_path: true,
    ip_cidr: true,
    lists: true,
    exits: true,
};

fn validate_exit_chains(request: &RenderRequest<'_>) -> Result<(), EngineError> {
    let mut indices = std::collections::HashSet::new();
    for extra in request.extra {
        if !indices.insert(extra.index) {
            return Err(EngineError::Unsupported("duplicate outbound index".into()));
        }
        if let Some(via) = extra.via {
            let parent = request
                .extra
                .iter()
                .find(|entry| entry.exit == via)
                .ok_or_else(|| EngineError::Unsupported("missing first hop".into()))?;
            if request.settings.engine != rosetun_config::EngineKind::SingBox
                || parent.exit == extra.exit
                || parent.via.is_some()
                || extra.socks.is_some()
                || request.settings.tls_fragment.enabled
                || rosetun_config::uses_xray(extra.node, request.settings)
                || extra.node.server.parse::<std::net::IpAddr>().is_err()
                || !matches!(extra.node.outbound, Outbound::Http(_) | Outbound::Socks5(_))
                || matches!(parent.node.outbound, Outbound::Unknown { .. })
            {
                return Err(EngineError::Unsupported("unsupported exit chain".into()));
            }
        }
    }
    Ok(())
}

pub fn render(request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
    validate_exit_chains(request)?;
    let lan = request.settings.allow_lan.then_some(request.lan_segment);
    let (mut route, unsupported) = route_section_with_lists(
        request.rules,
        RULE_CAPABILITIES,
        lan,
        PrivateNetworks {
            on: request.settings.private_networks,
            servers: request.lan_servers,
        },
        request.lists,
        request.extra,
        request.local_proxy.is_some(),
    );
    let mut outbounds = Vec::with_capacity(request.extra.len() + 2);
    let mut endpoints = Vec::new();
    match request.socks {
        Some(socks) => outbounds.push(socks_outbound(socks, TAG_PROXY)),
        None if matches!(request.node.outbound, Outbound::WireGuard(_)) => {
            endpoints.push(wireguard_endpoint(request.node, TAG_PROXY)?);
        }
        None => outbounds.push(proxy_outbound(request.node, TAG_PROXY)?),
    }
    for extra in request.extra {
        let tag = exit_tag(extra.index);
        if extra.socks.is_none() && matches!(extra.node.outbound, Outbound::WireGuard(_)) {
            // WireGuard endpoints are not cloned into a second `hop-{tag}` endpoint:
            // a WireGuard server peer only permits one active session per client
            // public key, so two endpoints sharing the same private_key would
            // continuously steal each other's session. Second hops detour directly
            // to `tag`.
            endpoints.push(wireguard_endpoint(extra.node, &tag)?);
            continue;
        }
        let mut outbound = match extra.socks {
            Some(socks) => socks_outbound(socks, &tag),
            None => proxy_outbound(extra.node, &tag)?,
        };
        if let Some(via) = extra.via {
            let parent = request
                .extra
                .iter()
                .find(|entry| entry.exit == via)
                .ok_or_else(|| EngineError::Unsupported("missing first hop".into()))?;
            let first = exit_tag(parent.index);
            let detour = if parent.socks.is_none()
                && matches!(parent.node.outbound, Outbound::WireGuard(_))
            {
                first
            } else {
                format!("hop-{first}")
            };
            outbound["detour"] = detour.into();
            if matches!(extra.node.outbound, Outbound::Socks5(_)) {
                outbound["network"] = "tcp".into();
            }
        }
        if request
            .extra
            .iter()
            .any(|entry| entry.via == Some(extra.exit))
        {
            let mut hop = outbound.clone();
            hop["tag"] = format!("hop-{tag}").into();
            outbounds.push(hop);
        }
        outbounds.push(outbound);
    }
    outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT }));
    let mut inbounds = request
        .local_proxy
        .map(local_proxy_inbounds)
        .unwrap_or_default();
    if let Some((inbound, rules)) = request
        .control
        .and_then(|control| control.delay.as_ref())
        .and_then(|delay| delay_entry(delay, request.extra))
    {
        inbounds.push(inbound);
        // First of all: nothing else may route what comes in here, and the
        // user's rules and the sniffer never see it.
        if let Some(route_rules) = route["rules"].as_array_mut() {
            route_rules.splice(0..0, rules);
        }
    }
    let mut config = json!({
        "log": log_section(request),
        "dns": dns_section(&request.settings.dns)?,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
    });
    if !endpoints.is_empty() {
        config["endpoints"] = Value::Array(endpoints);
    }
    if let Some(control) = request.control {
        config["experimental"] = json!({
            "clash_api": {
                "external_controller": control.address.to_string(),
                "secret": control.secret,
            },
        });
    }

    let body = serde_json::to_vec_pretty(&config)
        .map_err(|error| EngineError::Render(error.to_string()))?;
    Ok(RenderedConfig {
        file_name: "config.json".to_owned(),
        body,
        unsupported,
        unsupported_probes: Vec::new(),
    })
}

/// The loopback SOCKS entry that times a repeated request, and its route
/// rules. Each account reaches its own outbound over TCP; anything else that
/// comes in (UDP, an account of no outbound) is refused. An account whose
/// outbound this config does not define is left out.
fn delay_entry(delay: &DelayInbound, extra: &[ExtraOutbound<'_>]) -> Option<(Value, Vec<Value>)> {
    let defined = |tag: &str| {
        tag == TAG_PROXY
            || tag == rosetun_engine::SUBSCRIPTION_PROXY_USER
            || extra.iter().any(|node| exit_tag(node.index) == tag)
    };
    let accounts: Vec<_> = delay
        .accounts
        .iter()
        .filter(|account| defined(&account.tag))
        .collect();
    if accounts.is_empty() {
        return None;
    }
    let inbound = json!({
        "type": "socks",
        "tag": TAG_DELAY_INBOUND,
        "listen": delay.address.ip().to_string(),
        "listen_port": delay.address.port(),
        "users": accounts
            .iter()
            .map(|account| json!({ "username": account.tag, "password": account.password }))
            .collect::<Vec<_>>(),
    });
    let mut rules: Vec<Value> = accounts
        .iter()
        .map(|account| {
            json!({
                "inbound": [TAG_DELAY_INBOUND],
                "auth_user": [account.tag],
                "network": "tcp",
                "action": "route",
                "outbound": if account.tag == rosetun_engine::SUBSCRIPTION_PROXY_USER {
                    TAG_PROXY
                } else {
                    &account.tag
                },
            })
        })
        .collect();
    rules.push(json!({
        "inbound": [TAG_DELAY_INBOUND],
        "action": "reject",
    }));
    Some((inbound, rules))
}

/// First-hop outbound for a primary local proxy routed through another node.
#[derive(Clone, Copy)]
pub struct PrimaryViaOutbound<'a> {
    pub node: &'a Node,
    /// When the first hop runs through Xray, the loopback SOCKS5 endpoint Xray serves for it.
    pub socks: Option<SocksProxy<'a>>,
}

impl std::fmt::Debug for PrimaryViaOutbound<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrimaryViaOutbound")
            .field("node_id", &self.node.id)
            .field("via_xray", &self.socks.is_some())
            .finish()
    }
}

const TAG_PRIMARY_HOP: &str = "hop-proxy";

pub fn render_outbound_worker(
    main: Option<&Node>,
    primary_via: Option<PrimaryViaOutbound<'_>>,
    extra: &[ExtraOutbound<'_>],
    listeners: &[(&str, SocksProxy<'_>)],
    verbose: bool,
    log_level: LogLevel,
) -> Result<RenderedConfig, EngineError> {
    let mut inbounds = Vec::new();
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut rules = Vec::new();
    for (tag, socks) in listeners {
        let inbound = format!("{tag}-in");
        inbounds.push(json!({
            "type": "socks",
            "tag": inbound,
            "listen": socks.address.ip().to_string(),
            "listen_port": socks.address.port(),
            "users": [{ "username": socks.username, "password": socks.password }],
        }));
        rules.push(json!({
            "inbound": [inbound],
            "auth_user": [socks.username],
            "action": "route",
            "outbound": tag,
        }));
    }
    if let Some(node) = main {
        if let Some(via) = primary_via {
            if via.socks.is_none() && matches!(via.node.outbound, Outbound::WireGuard(_)) {
                endpoints.push(wireguard_endpoint(via.node, TAG_PRIMARY_HOP)?);
            } else {
                let hop = match via.socks {
                    Some(socks) => socks_outbound(socks, TAG_PRIMARY_HOP),
                    None => proxy_outbound(via.node, TAG_PRIMARY_HOP)?,
                };
                outbounds.push(hop);
            }
            let mut outbound = proxy_outbound(node, TAG_PROXY)?;
            outbound["detour"] = TAG_PRIMARY_HOP.into();
            if matches!(node.outbound, Outbound::Socks5(_)) {
                outbound["network"] = "tcp".into();
            }
            outbounds.push(outbound);
        } else if matches!(node.outbound, Outbound::WireGuard(_)) {
            endpoints.push(wireguard_endpoint(node, TAG_PROXY)?);
        } else {
            outbounds.push(proxy_outbound(node, TAG_PROXY)?);
        }
    }
    for entry in extra {
        let tag = exit_tag(entry.index);
        if entry.socks.is_none() && matches!(entry.node.outbound, Outbound::WireGuard(_)) {
            endpoints.push(wireguard_endpoint(entry.node, &tag)?);
            continue;
        }
        let mut outbound = match entry.socks {
            Some(socks) => socks_outbound(socks, &tag),
            None => proxy_outbound(entry.node, &tag)?,
        };
        if let Some(via) = entry.via {
            let parent = extra
                .iter()
                .find(|entry| entry.exit == via)
                .ok_or_else(|| EngineError::Unsupported("missing first hop".into()))?;
            let tag = exit_tag(parent.index);
            let detour = if parent.socks.is_none()
                && matches!(parent.node.outbound, Outbound::WireGuard(_))
            {
                tag
            } else {
                format!("hop-{tag}")
            };
            outbound["detour"] = detour.into();
            if matches!(entry.node.outbound, Outbound::Socks5(_)) {
                outbound["network"] = "tcp".into();
            }
        }
        if extra.iter().any(|child| child.via == Some(entry.exit)) {
            let mut hop = outbound.clone();
            hop["tag"] = format!("hop-{tag}").into();
            outbounds.push(hop);
        }
        outbounds.push(outbound);
    }
    rules.push(json!({ "action": "reject" }));
    let config = json!({
        "log": engine_log(verbose, log_level),
        "inbounds": inbounds,
        "outbounds": outbounds,
        "endpoints": endpoints,
        "route": { "rules": rules },
    });
    Ok(RenderedConfig {
        file_name: "worker.json".to_owned(),
        body: serde_json::to_vec_pretty(&config)
            .map_err(|error| EngineError::Render(error.to_string()))?,
        unsupported: Vec::new(),
        unsupported_probes: Vec::new(),
    })
}

pub(crate) fn render_probe(
    request: &ProbeRenderRequest<'_>,
) -> Result<RenderedConfig, EngineError> {
    let mut outbounds = Vec::with_capacity(request.nodes.len() + 1);
    let mut endpoints = Vec::new();
    let mut unsupported_probes = Vec::new();
    for (tag, node) in request.nodes {
        let socks = request.socks.iter().find(|(name, _)| name == tag);
        match socks {
            Some((_, endpoint)) => outbounds.push(socks_outbound(*endpoint, tag)),
            None if matches!(node.outbound, Outbound::WireGuard(_)) => {
                match wireguard_endpoint(node, tag) {
                    Ok(endpoint) => endpoints.push(endpoint),
                    Err(EngineError::Unsupported(_)) => unsupported_probes.push(tag.clone()),
                    Err(error) => return Err(error),
                }
            }
            None => match proxy_outbound(node, tag) {
                Ok(mut outbound) => {
                    if let Some((_, detour)) =
                        request.detours.iter().find(|(node_tag, _)| node_tag == tag)
                    {
                        outbound["detour"] = detour.as_str().into();
                        if matches!(node.outbound, Outbound::Socks5(_)) {
                            outbound["network"] = "tcp".into();
                        }
                    }
                    outbounds.push(outbound);
                }
                Err(EngineError::Unsupported(_)) => unsupported_probes.push(tag.clone()),
                Err(error) => return Err(error),
            },
        }
    }
    outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT }));

    let route = match request.interface {
        Some(interface) => json!({ "final": TAG_DIRECT, "default_interface": interface }),
        None => json!({ "final": TAG_DIRECT, "auto_detect_interface": true }),
    };
    let mut config = json!({
        "log": { "level": "info", "timestamp": true },
        "outbounds": outbounds,
        "route": route,
        "experimental": { "clash_api": {
            "external_controller": request.control.address.to_string(),
            "secret": request.control.secret,
        } },
    });
    if !endpoints.is_empty() {
        config["endpoints"] = Value::Array(endpoints);
    }
    let body = serde_json::to_vec_pretty(&config)
        .map_err(|error| EngineError::Render(error.to_string()))?;
    Ok(RenderedConfig {
        file_name: "probe.json".to_owned(),
        body,
        unsupported: Vec::new(),
        unsupported_probes,
    })
}

fn dns_section(settings: &DnsSettings) -> Result<Value, EngineError> {
    if settings.server_name.is_empty() || settings.server_name.chars().any(char::is_whitespace) {
        return Err(EngineError::Render(
            "DNS server_name must be non-empty and contain no whitespace".to_owned(),
        ));
    }
    if let Some(path) = &settings.path
        && !path.starts_with('/')
    {
        return Err(EngineError::Render(
            "DNS path must start with '/'".to_owned(),
        ));
    }
    if settings.port == Some(0) {
        return Err(EngineError::Render(
            "DNS port must be greater than zero".to_owned(),
        ));
    }

    let mut server = json!({
        "type": "https",
        "tag": TAG_DNS_PROXY,
        "server": settings.server.to_string(),
        "tls": { "server_name": settings.server_name },
        "detour": TAG_PROXY,
    });
    if let Some(port) = settings.port {
        server["server_port"] = port.into();
    }
    if let Some(path) = &settings.path {
        server["path"] = path.clone().into();
    }

    Ok(json!({ "servers": [server] }))
}

fn log_section(request: &RenderRequest<'_>) -> Value {
    engine_log(request.verbose_log, request.settings.log_level)
}

fn engine_log(verbose: bool, log_level: LogLevel) -> Value {
    // Startup readiness needs the INFO message, so the engine must not go below INFO.
    let level = match (verbose, log_level) {
        (false, _) => "info",
        (true, LogLevel::Trace) => "trace",
        (true, _) => "debug",
    };
    json!({ "level": level, "timestamp": true })
}

fn local_proxy_inbounds(listen: &LocalProxyListen) -> Vec<Value> {
    let mut inbounds: Vec<Value> = listen
        .addresses
        .iter()
        .enumerate()
        .map(|(index, address)| {
            let tag = match index {
                0 => "mixed-in".to_owned(),
                _ => format!("mixed-in-{index}"),
            };
            json!({
                "type": "mixed",
                "tag": tag,
                "listen": address.ip().to_string(),
                "listen_port": address.port(),
            })
        })
        .collect();
    inbounds.push(json!({
        "type": "direct",
        "tag": TAG_LOCAL_DNS,
        "network": "udp",
        "listen": listen.dns.ip().to_string(),
        "listen_port": listen.dns.port(),
    }));
    inbounds
}

fn socks_outbound(socks: SocksProxy<'_>, tag: &str) -> Value {
    json!({
        "type": "socks",
        "tag": tag,
        "version": "5",
        "server": "127.0.0.1",
        "server_port": socks.address.port(),
        "username": socks.username,
        "password": socks.password,
        // In 1.14.3 this disables auto_detect_interface for this outbound:
        // the local connection must not bind to the physical adapter.
        "inet4_bind_address": "127.0.0.1",
    })
}

fn proxy_outbound(node: &Node, tag: &str) -> Result<Value, EngineError> {
    node.validate_proxy()
        .map_err(|message| EngineError::Unsupported(message.into()))?;
    if node.stream.finalmask.is_some() {
        return Err(EngineError::Unsupported(
            "finalmask is only supported by the Xray backend".into(),
        ));
    }
    let mut outbound = Map::new();
    outbound.insert("tag".into(), tag.into());
    outbound.insert("server".into(), node.server.clone().into());
    outbound.insert("server_port".into(), node.port.into());

    match &node.outbound {
        Outbound::Http(credentials) | Outbound::Socks5(credentials) => {
            let socks = matches!(node.outbound, Outbound::Socks5(_));
            outbound.insert("type".into(), if socks { "socks" } else { "http" }.into());
            if socks {
                outbound.insert("version".into(), "5".into());
            }
            if !credentials.username.is_empty() {
                outbound.insert("username".into(), credentials.username.clone().into());
                outbound.insert("password".into(), credentials.password.clone().into());
            }
        }
        Outbound::Vless(params) => {
            outbound.insert("type".into(), "vless".into());
            outbound.insert("uuid".into(), params.uuid.clone().into());
            if let Some(flow) = &params.flow {
                outbound.insert("flow".into(), flow.clone().into());
            }
        }
        Outbound::Vmess(params) => {
            outbound.insert("type".into(), "vmess".into());
            outbound.insert("uuid".into(), params.uuid.clone().into());
            outbound.insert("alter_id".into(), params.alter_id.into());
            if let Some(security) = &params.security {
                outbound.insert("security".into(), security.clone().into());
            }
        }
        Outbound::Trojan(params) => {
            outbound.insert("type".into(), "trojan".into());
            outbound.insert("password".into(), params.password.clone().into());
        }
        Outbound::Shadowsocks(params) => {
            outbound.insert("type".into(), "shadowsocks".into());
            outbound.insert("method".into(), params.method.clone().into());
            outbound.insert("password".into(), params.password.clone().into());
        }
        Outbound::Hysteria2(params) => {
            if !matches!(node.stream.tls, TlsMode::Tls(_))
                || node.stream.transport != Transport::Tcp
            {
                return Err(EngineError::Unsupported(
                    "Hysteria2 requires TLS and its built-in QUIC transport".into(),
                ));
            }
            outbound.insert("type".into(), "hysteria2".into());
            outbound.insert("password".into(), params.password.clone().into());
            if let Some(password) = &params.obfs_password {
                outbound.insert(
                    "obfs".into(),
                    json!({ "type": "salamander", "password": password }),
                );
            }
            if !params.port_ranges.is_empty() {
                let first_port = params.port_ranges[0]
                    .split_once(['-', ':'])
                    .map_or(params.port_ranges[0].as_str(), |(start, _)| start);
                let mut ports = Vec::new();
                // server_port is ignored when server_ports is set, and every entry must be a range.
                if first_port.parse::<u16>().ok() != Some(node.port) {
                    ports.push(format!("{}:{}", node.port, node.port));
                }
                ports.extend(params.port_ranges.iter().map(|range| {
                    range.split_once(['-', ':']).map_or_else(
                        || format!("{range}:{range}"),
                        |(start, end)| format!("{start}:{end}"),
                    )
                }));
                outbound.insert("server_ports".into(), ports.into());
            }
            if let Some(up) = params.up_mbps {
                outbound.insert("up_mbps".into(), up.into());
            }
            if let Some(down) = params.down_mbps {
                outbound.insert("down_mbps".into(), down.into());
            }
        }
        Outbound::Tuic(params) => {
            if !matches!(node.stream.tls, TlsMode::Tls(_))
                || node.stream.transport != Transport::Tcp
            {
                return Err(EngineError::Unsupported(
                    "TUIC requires TLS and its built-in QUIC transport".into(),
                ));
            }
            outbound.insert("type".into(), "tuic".into());
            outbound.insert("uuid".into(), params.uuid.clone().into());
            if !params.password.is_empty() {
                outbound.insert("password".into(), params.password.clone().into());
            }
            if let Some(congestion_control) = params.congestion_control {
                outbound.insert(
                    "congestion_control".into(),
                    congestion_control.as_str().into(),
                );
            }
            if let Some(udp_relay_mode) = params.udp_relay_mode {
                outbound.insert("udp_relay_mode".into(), udp_relay_mode.as_str().into());
            }
            if params.zero_rtt_handshake {
                outbound.insert("zero_rtt_handshake".into(), true.into());
            }
            if let Some(heartbeat) = &params.heartbeat {
                outbound.insert("heartbeat".into(), heartbeat.clone().into());
            }
        }
        Outbound::AnyTls(params) => {
            if matches!(node.stream.tls, TlsMode::Plain) || node.stream.transport != Transport::Tcp
            {
                return Err(EngineError::Unsupported(
                    "AnyTLS requires TLS or REALITY over TCP".into(),
                ));
            }
            outbound.insert("type".into(), "anytls".into());
            outbound.insert("password".into(), params.password.clone().into());
            if let Some(interval) = &params.idle_session_check_interval {
                outbound.insert(
                    "idle_session_check_interval".into(),
                    interval.clone().into(),
                );
            }
            if let Some(timeout) = &params.idle_session_timeout {
                outbound.insert("idle_session_timeout".into(), timeout.clone().into());
            }
            if let Some(min_idle) = params.min_idle_session {
                outbound.insert("min_idle_session".into(), min_idle.into());
            }
        }
        Outbound::WireGuard(_) => {
            return Err(EngineError::Unsupported(
                "WireGuard must be rendered as a sing-box endpoint".into(),
            ));
        }
        Outbound::XrayBalancer(_) => {
            return Err(EngineError::Unsupported(
                "Xray balancer nodes require the Xray backend".into(),
            ));
        }
        Outbound::Unknown { scheme, .. } => {
            return Err(EngineError::Unsupported(format!(
                "protocol {scheme} not supported by the sing box backend"
            )));
        }
    }

    if let Some(mut tls) = tls_section(
        &node.stream.tls,
        !matches!(
            &node.outbound,
            Outbound::Hysteria2(_) | Outbound::Tuic(_) | Outbound::Http(_)
        ),
    ) {
        if matches!(&node.outbound, Outbound::Tuic(params) if params.disable_sni)
            && let Some(object) = tls.as_object_mut()
        {
            object.insert("disable_sni".into(), true.into());
        }
        outbound.insert("tls".into(), tls);
    }
    if let Some(transport) = transport_section(&node.stream.transport)? {
        outbound.insert("transport".into(), transport);
    }

    Ok(Value::Object(outbound))
}

fn wireguard_endpoint(node: &Node, tag: &str) -> Result<Value, EngineError> {
    node.validate_proxy()
        .map_err(|message| EngineError::Unsupported(message.into()))?;
    let Outbound::WireGuard(params) = &node.outbound else {
        return Err(EngineError::Unsupported(
            "expected a WireGuard node for endpoint rendering".into(),
        ));
    };
    let mut peer = Map::new();
    peer.insert("address".into(), node.server.clone().into());
    peer.insert("port".into(), node.port.into());
    peer.insert("public_key".into(), params.public_key.clone().into());
    if let Some(psk) = &params.pre_shared_key {
        peer.insert("pre_shared_key".into(), psk.clone().into());
    }
    peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
    if let Some(keepalive) = params.persistent_keepalive {
        peer.insert("persistent_keepalive_interval".into(), keepalive.into());
    }
    if let Some(reserved) = params.reserved {
        peer.insert("reserved".into(), json!(reserved));
    }

    let mut endpoint = Map::new();
    endpoint.insert("type".into(), "wireguard".into());
    endpoint.insert("tag".into(), tag.into());
    endpoint.insert("address".into(), json!(params.address));
    endpoint.insert("private_key".into(), params.private_key.clone().into());
    if let Some(mtu) = params.mtu {
        endpoint.insert("mtu".into(), mtu.into());
    }
    endpoint.insert("peers".into(), json!([Value::Object(peer)]));
    Ok(Value::Object(endpoint))
}

fn tls_section(mode: &TlsMode, use_utls: bool) -> Option<Value> {
    match mode {
        TlsMode::Plain => None,
        TlsMode::Tls(params) => {
            let mut tls = Map::new();
            tls.insert("enabled".into(), true.into());
            if let Some(sni) = &params.sni {
                tls.insert("server_name".into(), sni.clone().into());
            }
            if !params.alpn.is_empty() {
                tls.insert("alpn".into(), params.alpn.clone().into());
            }
            if params.allow_insecure {
                tls.insert("insecure".into(), true.into());
            }
            if use_utls {
                let fingerprint = params.fingerprint.as_deref().unwrap_or(DEFAULT_FINGERPRINT);
                tls.insert(
                    "utls".into(),
                    json!({ "enabled": true, "fingerprint": fingerprint }),
                );
            }
            Some(Value::Object(tls))
        }
        TlsMode::Reality(params) => {
            let mut reality = Map::new();
            reality.insert("enabled".into(), true.into());
            reality.insert("public_key".into(), params.public_key.clone().into());
            if let Some(short_id) = &params.short_id {
                reality.insert("short_id".into(), short_id.clone().into());
            }

            let mut tls = Map::new();
            tls.insert("enabled".into(), true.into());
            if let Some(sni) = &params.sni {
                tls.insert("server_name".into(), sni.clone().into());
            }
            tls.insert("reality".into(), Value::Object(reality));
            let fingerprint = params.fingerprint.as_deref().unwrap_or(DEFAULT_FINGERPRINT);
            tls.insert(
                "utls".into(),
                json!({ "enabled": true, "fingerprint": fingerprint }),
            );
            Some(Value::Object(tls))
        }
    }
}

fn transport_section(transport: &Transport) -> Result<Option<Value>, EngineError> {
    Ok(match transport {
        Transport::Tcp => None,
        Transport::Ws { path, host } => {
            let mut value = json!({ "type": "ws", "path": path });
            if let Some(host) = host {
                value["headers"] = json!({ "Host": host });
            }
            Some(value)
        }
        Transport::Grpc { service_name } => {
            Some(json!({ "type": "grpc", "service_name": service_name }))
        }
        Transport::HttpUpgrade { path, host } => {
            let mut value = json!({ "type": "httpupgrade", "path": path });
            if let Some(host) = host {
                value["host"] = host.clone().into();
            }
            Some(value)
        }
        Transport::Xhttp { .. } => {
            return Err(EngineError::Unsupported(
                "XHTTP is not supported by the sing box backend".into(),
            ));
        }
    })
}

#[cfg(test)]
pub(crate) fn route_section(
    rules: &RuleSet,
    capabilities: RuleCapabilities,
    allow_lan: bool,
) -> (Value, Vec<RuleId>) {
    route_section_with_lists(
        rules,
        capabilities,
        allow_lan.then_some(&[]),
        PrivateNetworks {
            on: allow_lan,
            servers: &[],
        },
        &[],
        &[],
        false,
    )
}

/// "Private networks behind the router", and the VPN servers it leaves out.
#[derive(Clone, Copy)]
struct PrivateNetworks<'a> {
    on: bool,
    servers: &'a [std::net::IpAddr],
}

/// `lan` is the connected networks when "Local network" is on;
/// `private` adds every private range after the user's rules.
fn route_section_with_lists(
    rules: &RuleSet,
    capabilities: RuleCapabilities,
    lan: Option<&[IpPrefix]>,
    private: PrivateNetworks<'_>,
    lists: &[ListRef],
    extra: &[ExtraOutbound<'_>],
    local_proxy: bool,
) -> (Value, Vec<RuleId>) {
    let mut route_rules = vec![
        json!({
            "action": "sniff",
            "sniffer": ["http", "tls", "quic", "dns"],
        }),
        json!({
            "protocol": "dns",
            "action": "hijack-dns",
        }),
    ];
    route_rules.extend(exit_trace_rule(rules));
    if local_proxy {
        route_rules.insert(
            2,
            json!({
                "inbound": [TAG_LOCAL_DNS],
                "action": "hijack-dns",
            }),
        );
    }
    // Before the user's rules: a rule that sends a site or a program through
    // the VPN must not take the devices next to this computer with it.
    if let Some(segment) = lan {
        let mut networks: Vec<String> = segment.iter().map(ToString::to_string).collect();
        networks.extend(
            LINK_LOCAL_V4
                .iter()
                .chain(&LINK_LOCAL_V6)
                .map(ToString::to_string),
        );
        route_rules.push(json!({
            "ip_cidr": networks,
            "action": "route",
            "outbound": TAG_DIRECT,
        }));
    }
    let mut unsupported = Vec::new();
    let mut used_lists = Vec::<&ListRef>::new();
    // Through a proxy a program often names a site instead of its address, and
    // an address rule matches a name only once it is resolved. Only from the
    // first rule that needs it: otherwise the server resolves names itself.
    let mut unresolved = local_proxy;

    for rule in rules.enabled() {
        if !capabilities.supports(&rule.matcher) || !capabilities.supports_target(rule.target) {
            unsupported.push(rule.id.clone());
            continue;
        }
        if unresolved
            && matches!(
                rule.matcher,
                RuleMatcher::IpCidr(_) | RuleMatcher::List { .. }
            )
        {
            route_rules.push(json!({ "action": "resolve" }));
            unresolved = false;
        }
        let Some(action) = route_action(rule, extra) else {
            unsupported.push(rule.id.clone());
            continue;
        };
        let value = match &rule.matcher {
            RuleMatcher::List { list, category } => {
                let tag = list_tag(list, category.as_deref());
                let mut matching = lists.iter().filter(|reference| reference.tag == tag);
                match (matching.next(), matching.next()) {
                    (Some(reference), None) => {
                        if !used_lists.iter().any(|used| used.tag == tag) {
                            used_lists.push(reference);
                        }
                        let mut value = Map::new();
                        value.insert("rule_set".into(), json!([tag]));
                        Some(value)
                    }
                    _ => None,
                }
            }
            _ => route_rule(rule),
        };
        if let Some(mut value) = value {
            if rule.target == RuleTarget::Exit
                && extra
                    .iter()
                    .any(|node| Some(node.exit) == rule.exit.as_ref() && node.via.is_some())
            {
                let mut blocked = value.clone();
                blocked.insert("network".into(), "udp".into());
                blocked.insert("action".into(), "reject".into());
                route_rules.push(Value::Object(blocked));
            }
            value.extend(action);
            route_rules.push(Value::Object(value));
        } else {
            unsupported.push(rule.id.clone());
        }
    }

    // After the user's rules: a rule that sends one of these networks
    // through the VPN (an office network on the server's side) still wins.
    if lan.is_some() && private.on {
        route_rules.push(if private.servers.is_empty() {
            json!({
                "ip_is_private": true,
                "action": "route",
                "outbound": TAG_DIRECT,
            })
        } else {
            // In one plain rule sing-box joins these two with OR. Past this
            // rule a server's address goes on to the default route, as any
            // address outside does.
            let servers: Vec<String> = private
                .servers
                .iter()
                .map(|server| match server {
                    std::net::IpAddr::V4(_) => format!("{server}/32"),
                    std::net::IpAddr::V6(_) => format!("{server}/128"),
                })
                .collect();
            json!({
                "type": "logical",
                "mode": "and",
                "rules": [
                    { "ip_is_private": true },
                    { "ip_cidr": servers, "invert": true },
                ],
                "action": "route",
                "outbound": TAG_DIRECT,
            })
        });
    }

    let final_outbound = match rules.default_target {
        RuleTarget::Proxy => TAG_PROXY,
        RuleTarget::Direct => TAG_DIRECT,
        RuleTarget::Block | RuleTarget::Exit => {
            route_rules.push(json!({ "action": "reject" }));
            TAG_DIRECT
        }
    };

    let mut route = json!({
        "rules": route_rules,
        "final": final_outbound,
        "auto_detect_interface": true,
    });
    if !used_lists.is_empty() {
        route["rule_set"] = Value::Array(
            used_lists
                .into_iter()
                .map(|reference| {
                    json!({
                        "type": "local",
                        "tag": reference.tag,
                        "format": match reference.format {
                            UploadedListFormat::Binary => "binary",
                            UploadedListFormat::Source => "source",
                        },
                        "path": format!("{}.{}", reference.tag, reference.format.extension()),
                    })
                })
                .collect(),
        );
    }
    (route, unsupported)
}

/// The rule's condition; the caller appends its [`route_action`].
fn route_rule(rule: &Rule) -> Option<Map<String, Value>> {
    let mut value = Map::new();
    match &rule.matcher {
        RuleMatcher::Domain(DomainMatch::Exact(domain)) => {
            value.insert("domain".into(), json!([domain]));
        }
        RuleMatcher::Domain(DomainMatch::Suffix(domain)) => {
            value.insert("domain_suffix".into(), json!([domain]));
        }
        RuleMatcher::Domain(DomainMatch::Keyword(keyword)) => {
            value.insert("domain_keyword".into(), json!([keyword]));
        }
        RuleMatcher::Process(ProcessMatch::Name(name)) => {
            value.insert(
                "process_path_regex".into(),
                json!([process_name_regex(name)]),
            );
        }
        RuleMatcher::Process(ProcessMatch::Path(path)) => {
            value.insert("process_path".into(), json!([path.to_string_lossy()]));
        }
        RuleMatcher::IpCidr(cidr) => {
            value.insert("ip_cidr".into(), json!([cidr]));
        }
        RuleMatcher::Port { .. }
        | RuleMatcher::Domain(DomainMatch::Regex(_))
        | RuleMatcher::Process(ProcessMatch::Dir(_) | ProcessMatch::PathRegex(_))
        | RuleMatcher::List { .. }
        | RuleMatcher::Group { .. } => return None,
    }

    Some(value)
}

/// A name matched against the whole path: Windows ignores letter case, Linux and macOS do not.
/// The GUI's look at its exit goes through the tunnel whatever the rules say. It
/// has to name the GUI: by address alone it would override the user's rules for
/// anyone's traffic to that address, a Block included. Linux reads other accounts'
/// programs only for a session with rules by program, so without them there is no
/// such rule, and the lookup goes as the rules send it.
fn exit_trace_rule(rules: &RuleSet) -> Option<Value> {
    (cfg!(any(windows, target_os = "macos"))
        || EngineRights::for_rules(rules) == EngineRights::NetworkAndProcesses)
        .then(|| {
            json!({
                "ip_cidr": [format!("{EXIT_TRACE_IP}/32")],
                "port": [EXIT_TRACE_PORT],
                "process_path_regex": [process_name_regex(GUI_PROCESS)],
                "action": "route",
                "outbound": TAG_PROXY,
            })
        })
}

pub(crate) fn process_name_regex(name: &str) -> String {
    let flags = if cfg!(windows) { "(?i)" } else { "" };
    format!(r"{flags}(?:^|[\\/]){}$", quote_process_name(name))
}

fn quote_process_name(name: &str) -> String {
    let mut quoted = String::with_capacity(name.len());
    for character in name.chars() {
        if "\\.+*?()|[]{}^$".contains(character) {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted
}

/// `None` for an `Exit` rule whose exit has no extra node in the request.
fn route_action(rule: &Rule, extra: &[ExtraOutbound<'_>]) -> Option<Map<String, Value>> {
    let outbound = match rule.target {
        RuleTarget::Proxy => TAG_PROXY.to_owned(),
        RuleTarget::Direct => TAG_DIRECT.to_owned(),
        RuleTarget::Block => {
            let mut action = Map::new();
            action.insert("action".into(), "reject".into());
            return Some(action);
        }
        RuleTarget::Exit => exit_outbound(rule.exit.as_ref()?, extra)?,
    };
    let mut action = Map::new();
    action.insert("action".into(), "route".into());
    action.insert("outbound".into(), outbound.into());
    Some(action)
}

fn exit_outbound(exit: &ExitId, extra: &[ExtraOutbound<'_>]) -> Option<String> {
    extra
        .iter()
        .find(|node| node.exit == exit)
        .map(|node| exit_tag(node.index))
}

#[cfg(test)]
#[path = "render_tests.rs"]
mod tests;

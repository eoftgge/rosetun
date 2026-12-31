use crate::errors::EngineError;
use crate::{ExtraOutbound, PROXY_TAG, ProbeRenderRequest, RenderedConfig, SocksProxy, exit_tag};
use rosetun_config::{LogLevel, Node, Outbound, TlsMode, Transport};
use serde_json::{Map, Value, json};

pub(crate) const TAG_PROXY: &str = PROXY_TAG;
const TAG_DIRECT: &str = "direct";
const DEFAULT_FINGERPRINT: &str = "chrome";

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
        unsupported_probes,
    })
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

fn socks_outbound(socks: SocksProxy<'_>, tag: &str) -> Value {
    json!({
        "type": "socks",
        "tag": tag,
        "version": "5",
        "server": "127.0.0.1",
        "server_port": socks.address.port(),
        "username": socks.username,
        "password": socks.password,
        // In 1.14.10 this disables auto_detect_interface for this outbound:
        // the local connection must not bind to the physical adapter.
        "inet4_bind_address": "127.0.0.1",
    })
}

fn proxy_outbound(node: &Node, tag: &str) -> Result<Value, EngineError> {
    node.validate_proxy()
        .map_err(|message| EngineError::Unsupported(message.into()))?;
    // Without the check the server would connect with less protection than it asks for.
    if node.requires_xray() {
        return Err(EngineError::Unsupported(
            "the server uses options only the Xray backend supports".into(),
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
            if !params.pinned_public_keys.is_empty() {
                tls.insert(
                    "certificate_public_key_sha256".into(),
                    params.pinned_public_keys.clone().into(),
                );
            }
            if let Some(ech) = &params.ech {
                tls.insert(
                    "ech".into(),
                    json!({
                        "enabled": true,
                        "config": ["-----BEGIN ECH CONFIGS-----", ech, "-----END ECH CONFIGS-----"],
                    }),
                );
            }
            if let Some(split) = &params.hello_split {
                if split.segments {
                    tls.insert("fragment".into(), true.into());
                }
                if split.records {
                    tls.insert("record_fragment".into(), true.into());
                }
                if let Some(delay) = &split.fallback_delay {
                    tls.insert("fragment_fallback_delay".into(), delay.clone().into());
                }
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
#[path = "render_tests.rs"]
mod tests;

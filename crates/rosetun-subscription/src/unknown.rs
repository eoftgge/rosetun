//! Names of the server options that the parsers do not read, so that the user can
//! decide about the server. Options that only tune this side of the connection, or
//! that belong to the server's own settings, are listed as known and stay silent.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::common::{clean, decode_base64};
use crate::json::{SING_BOX_CERTIFICATE_CHECKS, XRAY_CERTIFICATE_CHECKS, is_set};

const MAX_NAME_LENGTH: usize = 64;
const MAX_NAMES: usize = 16;

/// Certificate checks and ECH: they are followed, refuse the server or are off.
const LINK_LIMITS: &[&str] = &["pcs", "vcn", "pinSHA256", "hpkp", "ech"];

const VLESS_TROJAN: &[&str] = &[
    "encryption",
    "flow",
    "security",
    "type",
    "headerType",
    "path",
    "host",
    "serviceName",
    "mode",
    "extra",
    "sni",
    "alpn",
    "fp",
    "pbk",
    "sid",
    "allowInsecure",
    "insecure",
    "fm",
    // The page Xray opens when the Reality check has already failed.
    "spx",
    "pqv",
    "packetEncoding",
];
const HYSTERIA2: &[&str] = &[
    "sni",
    "alpn",
    "fp",
    "obfs",
    "obfs-password",
    "upmbps",
    "downmbps",
    "mport",
    "insecure",
    // Hysteria2 always uses TLS.
    "security",
];
const TUIC: &[&str] = &[
    "congestion_control",
    "congestion-control",
    "udp_relay_mode",
    "udp-relay-mode",
    "zero_rtt_handshake",
    "zero-rtt-handshake",
    "reduce_rtt",
    "reduce-rtt",
    "heartbeat",
    "sni",
    "peer",
    "alpn",
    "allow_insecure",
    "allowInsecure",
    "insecure",
    "disable_sni",
    "disable-sni",
    "fp",
    "fingerprint",
    "security",
    "version",
    "pbk",
    "sid",
    "udp_over_stream",
    "udp-over-stream",
    "tfo",
    "fastopen",
    "tcp_fast_open",
    "token",
    "network",
    "type",
    "transport",
    "net",
];
const ANYTLS: &[&str] = &[
    "sni",
    "peer",
    "alpn",
    "allow_insecure",
    "allowInsecure",
    "insecure",
    "fp",
    "fingerprint",
    "security",
    "pbk",
    "sid",
    "idle_session_check_interval",
    "idle-session-check-interval",
    "idle_session_timeout",
    "idle-session-timeout",
    "min_idle_session",
    "min-idle-session",
    "udp",
    "tfo",
    "fastopen",
    "tcp_fast_open",
    "type",
    "transport",
    "net",
    "client_metadata",
    "client-metadata",
    "padding_scheme",
    "padding-scheme",
];
// `outline` only marks the link as made by Outline.
const SHADOWSOCKS: &[&str] = &["plugin", "outline"];
const VMESS: &[&str] = &[
    "v",
    "ps",
    "add",
    "port",
    "id",
    "aid",
    "scy",
    "net",
    "type",
    "host",
    "path",
    "sni",
    "alpn",
    "fp",
    "tls",
    "allowInsecure",
    "fm",
    // Labels of provider panels.
    "class",
    "group",
    "remark",
    "remarks",
    // The certificate is always checked unless `allowInsecure` says otherwise.
    "verify_cert",
];

const XHTTP_EXTRA: &[&str] = &[
    "headers",
    "xPaddingBytes",
    "noGRPCHeader",
    "noSSEHeader",
    "scMaxEachPostBytes",
    "scMinPostsIntervalMs",
    "scMaxBufferedPosts",
    "xmux",
    "downloadSettings",
    // Read by the server only.
    "scStreamUpServerSecs",
    "serverMaxHeaderBytes",
    // The switch of a panel's form.
    "enableXmux",
];
const XHTTP_XMUX: &[&str] = &[
    "maxConcurrency",
    "maxConnections",
    "cMaxReuseTimes",
    "hMaxRequestTimes",
    "hMaxReusableSecs",
    "hKeepAlivePeriod",
];

#[derive(Default)]
struct Names(BTreeSet<String>);

impl Names {
    fn add(&mut self, prefix: &str, key: &str) {
        let name = clean(&format!("{prefix}{key}"), MAX_NAME_LENGTH);
        if !name.is_empty() && self.0.len() < MAX_NAMES {
            self.0.insert(name);
        }
    }

    fn object(&mut self, value: &Value, prefix: &str, known: &[&[&str]]) {
        for (key, value) in value.as_object().into_iter().flatten() {
            if !known.iter().any(|keys| keys.contains(&key.as_str())) && carries_value(value) {
                self.add(prefix, key);
            }
        }
    }

    fn headers(&mut self, value: Option<&Value>, prefix: &str) {
        for (key, value) in value.and_then(Value::as_object).into_iter().flatten() {
            if !key.eq_ignore_ascii_case("host") && is_set(Some(value)) {
                self.add(prefix, key);
            }
        }
    }

    fn xhttp_extra(&mut self, value: &Value, prefix: &str, also_known: &[&str]) {
        self.object(value, prefix, &[XHTTP_EXTRA, also_known]);
        self.object(&value["xmux"], &format!("{prefix}xmux."), &[XHTTP_XMUX]);
    }

    fn into_vec(self) -> Vec<String> {
        self.0.into_iter().collect()
    }
}

/// Exporters also write the options nobody set.
fn carries_value(value: &Value) -> bool {
    match value {
        Value::String(text) => text_carries_value(text),
        Value::Number(number) => number.as_f64() != Some(0.0),
        value => is_set(Some(value)),
    }
}

fn text_carries_value(text: &str) -> bool {
    !matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "none" | "null"
    )
}

pub(crate) fn in_link(scheme: &str, rest: &str) -> Vec<String> {
    let known = match scheme {
        "vless" | "trojan" => VLESS_TROJAN,
        "hysteria2" | "hy2" => HYSTERIA2,
        "tuic" => TUIC,
        "anytls" => ANYTLS,
        "ss" => SHADOWSOCKS,
        "vmess" => return in_vmess(rest),
        _ => return Vec::new(),
    };
    let query = rest
        .split_once('#')
        .map_or(rest, |(address, _)| address)
        .split_once('?')
        .map_or("", |(_, query)| query);
    let mut names = Names::default();
    let mut transport = String::new();
    let mut extra = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "type" => transport = value.to_string(),
            "extra" => extra = serde_json::from_str::<Value>(&value).ok(),
            _ => {}
        }
        let limit = LINK_LIMITS
            .iter()
            .any(|name| key.eq_ignore_ascii_case(name));
        if !limit && !known.contains(&key.as_ref()) && text_carries_value(&value) {
            names.add("", &key);
        }
    }
    if let Some(extra) = extra
        && matches!(transport.as_str(), "xhttp" | "splithttp")
    {
        names.xhttp_extra(&extra, "extra.", &[]);
    }
    names.into_vec()
}

fn in_vmess(rest: &str) -> Vec<String> {
    let mut names = Names::default();
    let value = decode_base64(rest).and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    if let Some(value) = value {
        names.object(&value, "", &[VMESS, LINK_LIMITS]);
    }
    names.into_vec()
}

pub(crate) fn in_xray(outbound: &Value) -> Vec<String> {
    const USER: &[&str] = &[
        "address",
        "port",
        "id",
        "flow",
        "encryption",
        "alterId",
        "security",
        "password",
        "method",
        "level",
        "email",
        "users",
    ];
    let mut names = Names::default();
    names.object(
        outbound,
        "",
        &[&[
            "tag",
            "protocol",
            "settings",
            "streamSettings",
            // How this side opens its connections; the server accepts either way.
            "mux",
            "sendThrough",
            "targetStrategy",
        ]],
    );

    let settings = &outbound["settings"];
    names.object(settings, "settings.", &[USER, &["vnext", "servers"]]);
    for server in ["/vnext/0", "/servers/0"] {
        if let Some(server) = settings.pointer(server) {
            names.object(server, "settings.", &[USER]);
            names.object(&server["users"][0], "settings.", &[USER]);
        }
    }

    let stream = &outbound["streamSettings"];
    names.object(
        stream,
        "streamSettings.",
        &[&[
            "network",
            "security",
            "finalmask",
            "sockopt",
            // Only the settings of the chosen transport and security matter.
            "tlsSettings",
            "realitySettings",
            "tcpSettings",
            "rawSettings",
            "wsSettings",
            "grpcSettings",
            "httpupgradeSettings",
            "xhttpSettings",
            "splithttpSettings",
            "kcpSettings",
            "quicSettings",
            "httpSettings",
            "dsSettings",
            "hysteriaSettings",
        ]],
    );
    names.object(
        &stream["sockopt"],
        "sockopt.",
        &[&[
            "mark",
            "interface",
            "tproxy",
            "domainStrategy",
            "happyEyeballs",
            "tcpFastOpen",
            "tcpMptcp",
            "tcpNoDelay",
            "tcpKeepAliveIdle",
            "tcpKeepAliveInterval",
            "tcpUserTimeout",
            "tcpCongestion",
            "tcpWindowClamp",
            "tcpMaxSeg",
            "V6Only",
            "acceptProxyProtocol",
            "trustedXForwardedFor",
        ]],
    );
    match stream.get("security").and_then(Value::as_str) {
        Some("tls") => names.object(
            &stream["tlsSettings"],
            "tlsSettings.",
            &[
                &[
                    "serverName",
                    "alpn",
                    "fingerprint",
                    "allowInsecure",
                    "enableSessionResumption",
                    "pinnedPeerCertSha256",
                    "verifyPeerCertByName",
                    "echConfigList",
                    // Work only together with ECH, or on the server.
                    "echForceQuery",
                    "echSockopt",
                    "echServerKeys",
                    "rejectUnknownSni",
                    "settings",
                    "show",
                ],
                XRAY_CERTIFICATE_CHECKS,
            ],
        ),
        Some("reality") => names.object(
            &stream["realitySettings"],
            "realitySettings.",
            &[&[
                "serverName",
                "shortId",
                "fingerprint",
                "publicKey",
                "password",
                "spiderX",
                "mldsa65Verify",
                "show",
                // The server's half, which some panels export as well.
                "target",
                "dest",
                "type",
                "xver",
                "serverNames",
                "shortIds",
                "privateKey",
                "minClientVer",
                "maxClientVer",
                "maxTimeDiff",
                "maxTimediff",
                "settings",
            ]],
        ),
        _ => {}
    }
    match stream.get("network").and_then(Value::as_str) {
        None | Some("tcp") => names.object(
            &stream["tcpSettings"],
            "tcpSettings.",
            &[&["header", "acceptProxyProtocol"]],
        ),
        Some("raw") => names.object(
            &stream["rawSettings"],
            "rawSettings.",
            &[&["header", "acceptProxyProtocol"]],
        ),
        Some(network @ ("ws" | "httpupgrade")) => {
            let key = format!("{network}Settings");
            let settings = &stream[&key];
            names.object(
                settings,
                &format!("{key}."),
                &[&[
                    "path",
                    "host",
                    "headers",
                    "acceptProxyProtocol",
                    "heartbeatPeriod",
                ]],
            );
            names.headers(settings.get("headers"), &format!("{key}.headers."));
        }
        Some("grpc") => names.object(
            &stream["grpcSettings"],
            "grpcSettings.",
            &[&[
                "serviceName",
                "multiMode",
                "idle_timeout",
                "health_check_timeout",
                "permit_without_stream",
                "initial_windows_size",
            ]],
        ),
        Some(network @ ("xhttp" | "splithttp")) => {
            let settings = stream
                .get(format!("{network}Settings"))
                .or_else(|| stream.get("xhttpSettings"))
                .or_else(|| stream.get("splithttpSettings"))
                .unwrap_or(&Value::Null);
            // Next to `extra`, Xray does not read the same options from the settings.
            match settings.get("extra").filter(|extra| !extra.is_null()) {
                Some(extra) => names.xhttp_extra(extra, "extra.", &[]),
                None => names.xhttp_extra(
                    settings,
                    &format!("{network}Settings."),
                    &["path", "host", "mode", "extra"],
                ),
            }
        }
        _ => {}
    }
    names.into_vec()
}

pub(crate) fn in_sing_box(outbound: &Value) -> Vec<String> {
    // How this side opens its connections; the server accepts either way.
    const LOCAL: &[&str] = &[
        "multiplex",
        "packet_encoding",
        "global_padding",
        "authenticated_length",
        "domain_strategy",
        "domain_resolver",
        "connect_timeout",
        "fallback_delay",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "routing_mark",
        "reuse_addr",
        "netns",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "udp_timeout",
        "hop_interval",
        "hop_interval_max",
        "brutal_debug",
    ];
    let mut names = Names::default();
    names.object(
        outbound,
        "",
        &[
            LOCAL,
            &[
                "type",
                "tag",
                "server",
                "server_port",
                "server_ports",
                "uuid",
                "flow",
                "password",
                "method",
                "alter_id",
                "security",
                "encryption",
                "plugin",
                "plugin_opts",
                "tls",
                "transport",
                "up_mbps",
                "down_mbps",
                "obfs",
                "udp_over_stream",
                "congestion_control",
                "udp_relay_mode",
                "zero_rtt_handshake",
                "heartbeat",
                "client_metadata",
                "idle_session_check_interval",
                "idle_session_timeout",
                "min_idle_session",
            ],
        ],
    );
    names.object(&outbound["obfs"], "obfs.", &[&["type", "password"]]);

    let tls = &outbound["tls"];
    if tls.get("enabled").and_then(Value::as_bool) != Some(false) {
        let reality = tls.pointer("/reality/enabled").and_then(Value::as_bool) == Some(true);
        let quic = matches!(
            outbound.get("type").and_then(Value::as_str),
            Some("hysteria2" | "tuic")
        );
        let split: &[&str] = if reality || quic {
            &[]
        } else {
            &["fragment", "record_fragment", "fragment_fallback_delay"]
        };
        names.object(
            tls,
            "tls.",
            &[
                &[
                    "enabled",
                    "server_name",
                    "alpn",
                    "insecure",
                    "disable_sni",
                    "utls",
                    "reality",
                    "ech",
                    "kernel_tx",
                    "kernel_rx",
                    "certificate_public_key_sha256",
                ],
                split,
                SING_BOX_CERTIFICATE_CHECKS,
            ],
        );
        names.object(&tls["utls"], "tls.utls.", &[&["enabled", "fingerprint"]]);
        if reality {
            names.object(
                &tls["reality"],
                "tls.reality.",
                &[&["enabled", "public_key", "short_id"]],
            );
        }
    }

    let transport = &outbound["transport"];
    names.object(
        transport,
        "transport.",
        &[&[
            "type",
            "path",
            "host",
            "headers",
            "service_name",
            "multi_mode",
            "max_early_data",
            "early_data_header_name",
            "idle_timeout",
            "ping_timeout",
            "permit_without_stream",
        ]],
    );
    names.headers(transport.get("headers"), "transport.headers.");
    names.into_vec()
}

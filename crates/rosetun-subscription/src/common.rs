use std::collections::BTreeMap;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use rosetun_config::{
    AnyTlsParams, HelloSplit, Hysteria2Params, Node, NodeId, Outbound, RealityParams,
    ShadowsocksParams, StreamSettings, TlsMode, TlsParams, Transport, TrojanParams,
    TuicCongestionControl, TuicParams, TuicUdpRelayMode, VlessParams, VmessParams, XhttpMode,
    is_valid_duration, is_valid_uuid,
};

use crate::{SkipReason, UnsupportedTransport, xhttp};

pub(crate) type Fields = BTreeMap<String, String>;

pub(crate) fn decode_base64(value: &str) -> Option<Vec<u8>> {
    let compact: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(&compact).ok())
}

pub(crate) fn percent_decode(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}

pub(crate) fn clean(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|ch| {
            !ch.is_control() && !matches!(*ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect::<String>()
        .trim()
        .chars()
        .take(limit)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

pub(crate) fn field<'a>(fields: &'a Fields, key: &str) -> &'a str {
    fields.get(key).map_or("", String::as_str)
}

pub(crate) fn optional(fields: &Fields, key: &str) -> Option<String> {
    let value = field(fields, key);
    (!value.is_empty()).then(|| value.to_owned())
}

pub(crate) fn truth(value: &str) -> bool {
    value == "1" || value.eq_ignore_ascii_case("true")
}

pub(crate) fn parse_bool(value: &str) -> Result<bool, SkipReason> {
    if value.is_empty() || value == "0" || value.eq_ignore_ascii_case("false") {
        Ok(false)
    } else if value == "1" || value.eq_ignore_ascii_case("true") {
        Ok(true)
    } else {
        Err(SkipReason::InvalidRecord)
    }
}

pub(crate) fn parse_duration(value: &str) -> Result<String, SkipReason> {
    if is_valid_duration(value) {
        return Ok(value.to_owned());
    }
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        let seconds: u32 = value.parse().map_err(|_| SkipReason::InvalidRecord)?;
        if (1..=86_400).contains(&seconds) {
            return Ok(format!("{seconds}s"));
        }
    }
    Err(SkipReason::InvalidRecord)
}

pub(crate) fn hysteria_ports(value: &str) -> Result<(u16, Vec<String>), SkipReason> {
    let mut first = None;
    let mut ranges = Vec::new();
    for (index, entry) in value.split(',').enumerate() {
        let (port, range) = if let Some((start, end)) = entry.split_once(['-', ':']) {
            let start = valid_port(start)?;
            let end = valid_port(end)?;
            if start > end {
                return Err(SkipReason::InvalidPort);
            }
            (start, (start != end).then(|| format!("{start}-{end}")))
        } else {
            (valid_port(entry)?, None)
        };
        first.get_or_insert(port);
        if let Some(range) = range {
            ranges.push(range);
        } else if index != 0 {
            ranges.push(port.to_string());
        }
    }
    Ok((first.ok_or(SkipReason::InvalidPort)?, ranges))
}

fn valid_port(value: &str) -> Result<u16, SkipReason> {
    value
        .parse()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(SkipReason::InvalidPort)
}

/// Copies the certificate checks and ECH a link asks for. No engine here can follow a
/// `pinSHA256` or `hpkp`, so `tls` refuses the server.
pub(crate) fn put_link_tls_checks(fields: &mut Fields, options: &Fields) {
    for (key, value) in options {
        let is = |name: &str| key.eq_ignore_ascii_case(name);
        if value.is_empty() {
            continue;
        }
        for (name, target) in [
            ("pcs", "certificate_pins"),
            ("vcn", "verify_names"),
            ("ech", "ech"),
            ("pinSHA256", "pin"),
            ("hpkp", "pin"),
        ] {
            if is(name) {
                fields.insert(target.to_owned(), value.clone());
            }
        }
    }
}

pub(crate) fn build(protocol: &str, fields: &Fields) -> Result<Node, SkipReason> {
    let server = field(fields, "server");
    if server.is_empty()
        || server
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(SkipReason::MissingField);
    }

    let port: u16 = field(fields, "port")
        .parse()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(SkipReason::InvalidPort)?;

    let outbound = match protocol {
        "vless" => {
            let encryption = field(fields, "encryption");
            if !matches!(encryption, "" | "none") {
                return Err(SkipReason::UnsupportedEncryption);
            }
            let flow = field(fields, "flow");
            if !matches!(flow, "" | "xtls-rprx-vision") {
                return Err(SkipReason::UnsupportedFlow);
            }
            Outbound::Vless(VlessParams {
                uuid: required(fields, "uuid")?,
                flow: optional(fields, "flow"),
            })
        }
        "vmess" => {
            let alter_id = match field(fields, "aid") {
                "" => 0,
                value => value.parse().map_err(|_| SkipReason::InvalidRecord)?,
            };
            Outbound::Vmess(VmessParams {
                uuid: required(fields, "uuid")?,
                alter_id,
                security: optional(fields, "cipher"),
            })
        }
        "trojan" => Outbound::Trojan(TrojanParams {
            password: required(fields, "password")?,
        }),
        "ss" => {
            if fields.contains_key("plugin") {
                return Err(SkipReason::ShadowsocksPlugin);
            }
            let method = field(fields, "method");
            if !matches!(
                method,
                "aes-128-gcm"
                    | "aes-192-gcm"
                    | "aes-256-gcm"
                    | "chacha20-ietf-poly1305"
                    | "xchacha20-ietf-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
                    | "2022-blake3-chacha20-poly1305"
            ) {
                return Err(SkipReason::UnsupportedShadowsocksMethod);
            }
            Outbound::Shadowsocks(ShadowsocksParams {
                method: method.to_owned(),
                password: required(fields, "password")?,
            })
        }
        "hysteria2" => {
            if !matches!(field(fields, "obfs"), "" | "salamander")
                || (field(fields, "obfs").is_empty() && fields.contains_key("obfs_password"))
            {
                return Err(SkipReason::UnsupportedObfs);
            }
            if fields.contains_key("pin") {
                return Err(SkipReason::UnsupportedPin);
            }
            let bandwidth = |key| -> Result<Option<u32>, SkipReason> {
                optional(fields, key)
                    .map(|value| value.parse().map_err(|_| SkipReason::InvalidRecord))
                    .transpose()
            };
            Outbound::Hysteria2(Hysteria2Params {
                password: required(fields, "password")?,
                obfs_password: if field(fields, "obfs") == "salamander" {
                    Some(required(fields, "obfs_password")?)
                } else {
                    None
                },
                port_ranges: field(fields, "port_ranges")
                    .split(',')
                    .filter(|entry| !entry.is_empty())
                    .map(str::to_owned)
                    .collect(),
                up_mbps: bandwidth("up_mbps")?,
                down_mbps: bandwidth("down_mbps")?,
            })
        }
        "tuic" => {
            if fields.contains_key("pin") {
                return Err(SkipReason::UnsupportedPin);
            }
            let uuid = required(fields, "uuid")?;
            if !is_valid_uuid(&uuid) {
                return Err(SkipReason::InvalidRecord);
            }
            let congestion_control = optional(fields, "congestion_control")
                .map(|value| {
                    let normalized = value.to_ascii_lowercase().replace('-', "_");
                    TuicCongestionControl::parse(&normalized)
                        .ok_or_else(|| SkipReason::option("congestion_control"))
                })
                .transpose()?;
            let udp_relay_mode = optional(fields, "udp_relay_mode")
                .map(|value| {
                    let normalized = value.to_ascii_lowercase();
                    TuicUdpRelayMode::parse(&normalized)
                        .ok_or_else(|| SkipReason::option("udp_relay_mode"))
                })
                .transpose()?;
            let zero_rtt_handshake = parse_bool(field(fields, "zero_rtt_handshake"))?;
            let heartbeat = optional(fields, "heartbeat")
                .map(|value| parse_duration(&value))
                .transpose()?;
            let disable_sni = parse_bool(field(fields, "disable_sni"))?;
            Outbound::Tuic(TuicParams {
                uuid,
                password: field(fields, "password").to_owned(),
                congestion_control,
                udp_relay_mode,
                zero_rtt_handshake,
                heartbeat,
                disable_sni,
            })
        }
        "anytls" => {
            if fields.contains_key("pin") {
                return Err(SkipReason::UnsupportedPin);
            }
            let idle_session_check_interval = optional(fields, "idle_session_check_interval")
                .map(|value| parse_duration(&value))
                .transpose()?;
            let idle_session_timeout = optional(fields, "idle_session_timeout")
                .map(|value| parse_duration(&value))
                .transpose()?;
            let min_idle_session = optional(fields, "min_idle_session")
                .map(|value| {
                    value
                        .parse::<u32>()
                        .ok()
                        .filter(|count| i32::try_from(*count).is_ok())
                        .ok_or(SkipReason::InvalidRecord)
                })
                .transpose()?;
            Outbound::AnyTls(AnyTlsParams {
                password: required(fields, "password")?,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
            })
        }
        _ => return Err(SkipReason::UnsupportedProtocol),
    };

    let transport = transport(fields)?;
    if matches!(protocol, "hysteria2" | "tuic" | "anytls") && transport != Transport::Tcp {
        return Err(SkipReason::UnsupportedTransport(
            UnsupportedTransport::Other,
        ));
    }
    let tls = tls(protocol, fields)?;
    if matches!(protocol, "hysteria2" | "tuic") && !matches!(tls, TlsMode::Tls(_)) {
        return Err(SkipReason::UnsupportedSecurity);
    }
    if protocol == "anytls" && !matches!(tls, TlsMode::Tls(_) | TlsMode::Reality(_)) {
        return Err(SkipReason::UnsupportedSecurity);
    }
    let mut name = clean(field(fields, "name"), 128);
    if name.is_empty() {
        name = clean(&endpoint(server, port), 128);
    }

    let node = Node {
        id: NodeId::new(""),
        name,
        server: server.to_owned(),
        port,
        outbound,
        stream: StreamSettings {
            transport,
            tls,
            finalmask: None,
        },
        raw: None,
    };
    node.validate_proxy()
        .map_err(|_| SkipReason::InvalidRecord)?;
    Ok(node)
}

fn required(fields: &Fields, key: &str) -> Result<String, SkipReason> {
    optional(fields, key).ok_or(SkipReason::MissingField)
}

fn transport(fields: &Fields) -> Result<Transport, SkipReason> {
    match field(fields, "transport") {
        "" | "tcp" | "raw" => {
            if field(fields, "header") == "http" {
                return Err(SkipReason::UnsupportedTcpHeader);
            }
            Ok(Transport::Tcp)
        }
        "ws" => Ok(Transport::Ws {
            path: field(fields, "path").to_owned(),
            host: optional(fields, "host"),
        }),
        "grpc" => {
            if field(fields, "mode") == "multi" || truth(field(fields, "multi")) {
                return Err(SkipReason::UnsupportedGrpcMultiMode);
            }
            Ok(Transport::Grpc {
                service_name: field(fields, "service").to_owned(),
            })
        }
        "httpupgrade" => Ok(Transport::HttpUpgrade {
            path: field(fields, "path").to_owned(),
            host: optional(fields, "host"),
        }),
        // splithttp is the transport's former name.
        "xhttp" | "splithttp" => Ok(Transport::Xhttp {
            path: field(fields, "path").to_owned(),
            host: optional(fields, "host"),
            mode: XhttpMode::parse(field(fields, "mode"))
                .ok_or(SkipReason::UnsupportedXhttpMode)?,
            extra: xhttp::parse_text(field(fields, "extra"))?,
        }),
        value => Err(SkipReason::UnsupportedTransport(match value {
            "kcp" => UnsupportedTransport::Kcp,
            "quic" => UnsupportedTransport::Quic,
            "h2" => UnsupportedTransport::H2,
            "http" => UnsupportedTransport::Http,
            _ => UnsupportedTransport::Other,
        })),
    }
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
}

/// SHA-256 of a certificate in hex; OpenSSL prints it with colons.
fn certificate_pin(value: &str) -> Result<String, SkipReason> {
    let pin = value.replace(':', "").to_ascii_lowercase();
    if pin.len() == 64 && pin.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(pin)
    } else {
        Err(SkipReason::UnsupportedPin)
    }
}

fn public_key_pin(value: &str) -> Result<String, SkipReason> {
    decode_base64(value)
        .filter(|hash| hash.len() == 32)
        .map(|hash| STANDARD.encode(hash))
        .ok_or(SkipReason::UnsupportedPin)
}

/// An `ECHConfigList`: its own length in two bytes, then the configs. A DNS server in place of
/// the keys is refused: the engine would ask it outside the routes of the session.
fn ech_keys(value: &str) -> Result<String, SkipReason> {
    // A link that leaves `+` unescaped gives a space.
    decode_base64(&value.replace(' ', "+"))
        .filter(|keys| {
            keys.len() > 2 && usize::from(u16::from_be_bytes([keys[0], keys[1]])) == keys.len() - 2
        })
        .map(|keys| STANDARD.encode(keys))
        .ok_or(SkipReason::UnsupportedEch)
}

fn hello_split(fields: &Fields) -> Result<Option<HelloSplit>, SkipReason> {
    let segments = parse_bool(field(fields, "fragment"))?;
    let records = parse_bool(field(fields, "record_fragment"))?;
    if !segments && !records {
        return Ok(None);
    }
    Ok(Some(HelloSplit {
        segments,
        records,
        fallback_delay: optional(fields, "fragment_fallback_delay")
            .map(|value| parse_duration(&value))
            .transpose()?,
    }))
}

fn tls(protocol: &str, fields: &Fields) -> Result<TlsMode, SkipReason> {
    let security = fields.get("security").map_or(
        if matches!(protocol, "trojan" | "hysteria2" | "tuic" | "anytls") {
            "tls"
        } else {
            ""
        },
        String::as_str,
    );

    match security {
        "" | "none" if matches!(protocol, "hysteria2" | "tuic" | "anytls") => {
            Err(SkipReason::UnsupportedSecurity)
        }
        "" | "none" => Ok(TlsMode::Plain),
        "tls" => {
            // Dropping these would connect with less protection than the provider set up:
            // a pin often comes with `insecure`, and alone that accepts any certificate.
            if !field(fields, "pin").is_empty() {
                return Err(SkipReason::UnsupportedPin);
            }
            let pinned_certificates = list(field(fields, "certificate_pins"))
                .map(certificate_pin)
                .collect::<Result<Vec<_>, _>>()?;
            let verify_names = list(field(fields, "verify_names"))
                .map(str::to_owned)
                .collect::<Vec<_>>();
            // Only Xray checks these, and it does not run these protocols.
            let sing_box_only = matches!(protocol, "hysteria2" | "tuic" | "anytls")
                || !matches!(field(fields, "aid"), "" | "0");
            if sing_box_only && !(pinned_certificates.is_empty() && verify_names.is_empty()) {
                return Err(SkipReason::UnsupportedPin);
            }
            let pinned_public_keys = list(field(fields, "public_key_pins"))
                .map(public_key_pin)
                .collect::<Result<Vec<_>, _>>()?;
            let ech = match field(fields, "ech") {
                "" => None,
                value => Some(ech_keys(value)?),
            };
            let enable_session_resumption = match field(fields, "enable_session_resumption") {
                "" => None,
                value => Some(parse_bool(value)?),
            };
            Ok(TlsMode::Tls(TlsParams {
                sni: optional(fields, "sni"),
                alpn: field(fields, "alpn")
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .collect(),
                allow_insecure: if matches!(protocol, "tuic" | "anytls") {
                    parse_bool(field(fields, "insecure"))?
                } else {
                    truth(field(fields, "insecure"))
                },
                fingerprint: optional(fields, "fingerprint"),
                enable_session_resumption,
                pinned_certificates,
                pinned_public_keys,
                verify_names,
                ech,
                hello_split: hello_split(fields)?,
            }))
        }
        "reality" => Ok(TlsMode::Reality(RealityParams {
            sni: optional(fields, "sni"),
            public_key: optional(fields, "public_key")
                .ok_or(SkipReason::MissingRealityPublicKey)?,
            short_id: optional(fields, "short_id"),
            fingerprint: optional(fields, "fingerprint"),
            mldsa65_verify: match field(fields, "mldsa65_verify") {
                "" => None,
                value => Some(
                    decode_base64(value)
                        .filter(|key| key.len() == 1952)
                        .map(|key| URL_SAFE_NO_PAD.encode(key))
                        .ok_or_else(|| SkipReason::option("pqv"))?,
                ),
            },
        })),
        _ => Err(SkipReason::UnsupportedSecurity),
    }
}

pub(crate) fn endpoint(server: &str, port: u16) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

// Panels deliver notices such as "subscription expired" as records whose address
// can never be a real node: 0.0.0.0 or :: (Remnawave), 127.0.0.1 (3x-ui).
pub(crate) fn is_service_address(host: &str) -> bool {
    host.trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .is_ok_and(|address| address.is_unspecified() || address.is_loopback())
}

fn is_service_parts(server: &str, outbound: &Outbound) -> bool {
    let uuid = match outbound {
        Outbound::Vless(params) => Some(params.uuid.as_str()),
        Outbound::Vmess(params) => Some(params.uuid.as_str()),
        Outbound::Tuic(params) => Some(params.uuid.as_str()),
        _ => None,
    };
    let zero_uuid = uuid.is_some_and(|uuid| {
        uuid == "00000000-0000-0000-0000-000000000000" || uuid == "00000000000000000000000000000000"
    });
    is_service_address(server) || zero_uuid
}

pub(crate) fn is_service(node: &Node) -> bool {
    match &node.outbound {
        Outbound::XrayBalancer(balancer) => balancer
            .members
            .iter()
            .all(|member| is_service_parts(&member.server, &member.outbound)),
        _ => is_service_parts(&node.server, &node.outbound),
    }
}

fn canonical_parts(
    server: &str,
    port: u16,
    outbound: &Outbound,
    stream: &StreamSettings,
) -> String {
    let protocol = match outbound {
        Outbound::Http(_) => "http",
        Outbound::Socks5(_) => "socks5",
        Outbound::Vless(_) => "vless",
        Outbound::Vmess(_) => "vmess",
        Outbound::Trojan(_) => "trojan",
        Outbound::Shadowsocks(_) => "ss",
        Outbound::Hysteria2(_) => "hysteria2",
        Outbound::Tuic(_) => "tuic",
        Outbound::AnyTls(_) => "anytls",
        Outbound::WireGuard(_) => "wireguard",
        Outbound::XrayBalancer(_) => "xray_balancer",
        Outbound::Unknown { .. } => "unknown",
    };
    let (transport, path, host, service) = match &stream.transport {
        Transport::Tcp => ("tcp", "", "", ""),
        Transport::Ws { path, host } => ("ws", path.as_str(), host.as_deref().unwrap_or(""), ""),
        Transport::Grpc { service_name } => ("grpc", "", "", service_name.as_str()),
        Transport::HttpUpgrade { path, host } => (
            "httpupgrade",
            path.as_str(),
            host.as_deref().unwrap_or(""),
            "",
        ),
        Transport::Xhttp { path, host, .. } => {
            ("xhttp", path.as_str(), host.as_deref().unwrap_or(""), "")
        }
    };
    let (security, sni) = match &stream.tls {
        TlsMode::Plain => ("none", ""),
        TlsMode::Tls(params) => ("tls", params.sni.as_deref().unwrap_or("")),
        TlsMode::Reality(params) => ("reality", params.sni.as_deref().unwrap_or("")),
    };
    format!(
        "{protocol}|{}|{}|{transport}|{path}|{host}|{service}|{security}|{sni}",
        server.to_lowercase(),
        port,
    )
}

pub(crate) fn stable_id(node: &Node) -> String {
    let canonical = match &node.outbound {
        Outbound::XrayBalancer(balancer) => {
            let members = balancer
                .members
                .iter()
                .map(|member| {
                    format!(
                        "{}:{}",
                        member.tag,
                        canonical_parts(
                            &member.server,
                            member.port,
                            &member.outbound,
                            &member.stream
                        )
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let mut canonical = format!(
                "xray_balancer|{}|{}|{}",
                balancer.selector.join(","),
                balancer.fallback_tag.as_deref().unwrap_or(""),
                members
            );
            for reserve in &balancer.reserves {
                canonical.push('|');
                canonical.push_str(&reserve.selector.join(","));
            }
            canonical
        }
        _ => canonical_parts(&node.server, node.port, &node.outbound, &node.stream),
    };

    // DefaultHasher does not guarantee a stable algorithm across Rust versions.
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in canonical.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

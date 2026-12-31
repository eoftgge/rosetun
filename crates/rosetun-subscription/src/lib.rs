#![forbid(unsafe_code)]

mod common;
mod happ;
mod json;
mod links;
mod meta;
mod proxy;
mod unknown;
mod wireguard;
mod xhttp;

use std::collections::BTreeMap;
use std::fmt;

use rosetun_config::{Node, NodeId, SubscriptionInfo};

pub use happ::{
    HappBucket, HappRouteOrder, HappRouting, parse_happ_routing_base64, parse_happ_routing_uri,
};
pub use proxy::parse_proxy_uri;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Links { base64: bool },
    XrayJson,
    SingBoxJson,
    WireGuardConf,
}

pub struct Parsed {
    pub format: Format,
    pub nodes: Vec<Node>,
    pub skipped: Vec<Skipped>,
    /// Options the parser does not know, with the servers that carry them.
    pub unknown_options: BTreeMap<String, Vec<NodeId>>,
    pub meta: SubscriptionMeta,
}

impl fmt::Debug for Parsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parsed")
            .field("format", &self.format)
            .field("node_count", &self.nodes.len())
            .field("skipped", &self.skipped)
            .field("unknown_option_count", &self.unknown_options.len())
            .field("meta", &self.meta)
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct SubscriptionMeta {
    pub title: Option<String>,
    pub info: Option<SubscriptionInfo>,
    pub update_interval_hours: Option<u64>,
    pub support_url: Option<String>,
    pub web_page_url: Option<String>,
    pub announce: Option<String>,
    pub notices: Vec<String>,
    pub routing: Option<HappRouting>,
}

impl fmt::Debug for SubscriptionMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriptionMeta")
            .field("has_title", &self.title.is_some())
            .field("info", &self.info)
            .field("update_interval_hours", &self.update_interval_hours)
            .field("has_support_url", &self.support_url.is_some())
            .field("has_web_page_url", &self.web_page_url.is_some())
            .field("has_announce", &self.announce.is_some())
            .field("notice_count", &self.notices.len())
            .field("has_routing", &self.routing.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub index: usize,
    pub scheme: Option<String>,
    pub reason: SkipReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnsupportedTransport {
    Kcp,
    Quic,
    H2,
    Http,
    Other,
}

impl fmt::Display for UnsupportedTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Kcp => "kcp",
            Self::Quic => "quic",
            Self::H2 => "h2",
            Self::Http => "http",
            Self::Other => "unknown",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SkipReason {
    InvalidRecord,
    InvalidPort,
    MissingField,
    InvalidJson {
        line: usize,
        column: usize,
    },
    UnsupportedProtocol,
    ClientSettings,
    UnsupportedVmessFormat,
    UnsupportedTransport(UnsupportedTransport),
    UnsupportedTcpHeader,
    UnsupportedGrpcMultiMode,
    UnsupportedXhttpMode,
    InvalidXhttpExtra,
    XhttpDownloadSettings,
    UnsupportedEncryption,
    UnsupportedFlow,
    UnsupportedSecurity,
    MissingRealityPublicKey,
    ShadowsocksPlugin,
    UnsupportedShadowsocksMethod,
    UnsupportedObfs,
    UnsupportedPin,
    UnsupportedEch,
    UnsupportedFinalmask,
    /// The option with a value Rosetun cannot follow, by name; never the value.
    UnsupportedOption(String),
    ServiceRecord,
}

impl SkipReason {
    pub(crate) fn option(name: &str) -> Self {
        Self::UnsupportedOption(name.to_owned())
    }

    /// For a name taken from the record. In a damaged record a key may stand in place of the name,
    /// so whatever does not look like a name stays out of the interface and the log.
    pub(crate) fn named_option(name: &str) -> Self {
        Self::option(plain_name(name))
    }

    /// For a balancer that also picks servers with a protocol it cannot use.
    pub(crate) fn balancer_member(protocol: &str) -> Self {
        Self::UnsupportedOption(format!("balancers ({})", plain_name(protocol)))
    }
}

fn plain_name(name: &str) -> &str {
    let is_name = !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    if is_name { name } else { "?" }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRecord => f.write_str("record is invalid"),
            Self::InvalidPort => f.write_str("port must be between 1 and 65535"),
            Self::MissingField => f.write_str("a required field is missing"),
            Self::InvalidJson { line, column } => {
                write!(f, "invalid JSON at line {line}, column {column}")
            }
            Self::UnsupportedProtocol => f.write_str("protocol is not supported yet"),
            Self::ClientSettings => f.write_str("client settings are not node records"),
            Self::UnsupportedVmessFormat => {
                f.write_str("only the v2rayN JSON vmess link format is supported")
            }
            Self::UnsupportedTransport(transport) => {
                write!(f, "{transport} transport is not supported")
            }
            Self::UnsupportedTcpHeader => {
                f.write_str("TCP HTTP header camouflage is not supported")
            }
            Self::UnsupportedGrpcMultiMode => f.write_str("gRPC multi mode is not supported"),
            Self::UnsupportedXhttpMode => f.write_str("XHTTP mode is not supported"),
            Self::InvalidXhttpExtra => f.write_str("XHTTP extra options are invalid"),
            Self::XhttpDownloadSettings => {
                f.write_str("XHTTP with a separate download server is not supported yet")
            }
            Self::UnsupportedEncryption => f.write_str("VLESS encryption is not supported"),
            Self::UnsupportedFlow => f.write_str("flow is not supported"),
            Self::UnsupportedSecurity => f.write_str("security mode is not supported"),
            Self::MissingRealityPublicKey => f.write_str("Reality public key is missing"),
            Self::ShadowsocksPlugin => f.write_str("Shadowsocks plugins are not supported"),
            Self::UnsupportedShadowsocksMethod => {
                f.write_str("Shadowsocks method is not supported")
            }
            Self::UnsupportedObfs => f.write_str("Hysteria2 obfuscation type is not supported"),
            Self::UnsupportedPin => f.write_str("this kind of certificate pin is not supported"),
            Self::UnsupportedEch => {
                f.write_str("Encrypted Client Hello (ECH) works only with keys in the link itself")
            }
            Self::UnsupportedFinalmask => f.write_str("finalmask type is not supported"),
            Self::UnsupportedOption(name) => {
                write!(f, "option or its value is not supported: {name}")
            }
            Self::ServiceRecord => f.write_str("record contains a provider notice"),
        }
    }
}

pub enum ParseError {
    Empty,
    WebPage,
    UnsupportedFormat,
    EncryptedHappLink,
    UnrecognizedFormat,
    InvalidUtf8,
    InvalidJson {
        line: usize,
        column: usize,
    },
    DeviceLimit {
        max_devices_reached: bool,
        not_supported: bool,
        announce: Option<String>,
    },
    NoUsableNodes {
        skipped: Vec<Skipped>,
        notices: Vec<String>,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("subscription body is empty"),
            Self::WebPage => f.write_str("server returned a web page instead of a subscription"),
            Self::UnsupportedFormat => f.write_str("subscription format is not supported"),
            Self::EncryptedHappLink => f.write_str(
                "Happ link is encrypted; ask your provider for a regular subscription link",
            ),
            Self::UnrecognizedFormat => f.write_str("subscription format is not recognized"),
            Self::InvalidUtf8 => f.write_str("subscription body is not valid UTF-8"),
            Self::InvalidJson { line, column } => {
                write!(
                    f,
                    "invalid subscription JSON at line {line}, column {column}"
                )
            }
            Self::DeviceLimit { .. } => {
                f.write_str("subscription access was refused by the device policy")
            }
            Self::NoUsableNodes { .. } => f.write_str("subscription contains no usable nodes"),
        }
    }
}

impl fmt::Debug for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceLimit {
                max_devices_reached,
                not_supported,
                announce,
            } => f
                .debug_struct("DeviceLimit")
                .field("max_devices_reached", max_devices_reached)
                .field("not_supported", not_supported)
                .field("has_announce", &announce.is_some())
                .finish(),
            Self::NoUsableNodes { skipped, notices } => f
                .debug_struct("NoUsableNodes")
                .field("skipped", skipped)
                .field("notice_count", &notices.len())
                .finish(),
            Self::InvalidJson { line, column } => f
                .debug_struct("InvalidJson")
                .field("line", line)
                .field("column", column)
                .finish(),
            Self::Empty => f.write_str("Empty"),
            Self::WebPage => f.write_str("WebPage"),
            Self::UnsupportedFormat => f.write_str("UnsupportedFormat"),
            Self::EncryptedHappLink => f.write_str("EncryptedHappLink"),
            Self::UnrecognizedFormat => f.write_str("UnrecognizedFormat"),
            Self::InvalidUtf8 => f.write_str("InvalidUtf8"),
        }
    }
}

impl std::error::Error for ParseError {}

pub fn parse(body: &[u8], header: &dyn Fn(&str) -> Option<String>) -> Result<Parsed, ParseError> {
    let max_devices_reached = header_true(header, "x-hwid-max-devices-reached");
    let not_supported = header_true(header, "x-hwid-not-supported");
    let limited = header_true(header, "x-hwid-limit");

    if max_devices_reached || not_supported || limited {
        let announce = header("announce").and_then(|value| meta::display_text(&value, 1000));
        return Err(ParseError::DeviceLimit {
            max_devices_reached,
            not_supported,
            announce,
        });
    }

    let body = body.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(body);
    let text = std::str::from_utf8(body)
        .map_err(|_| ParseError::InvalidUtf8)?
        .trim();
    if text.is_empty() {
        return Err(ParseError::Empty);
    }

    let mut metadata = meta::from_headers(header);
    match classify(text)? {
        Some(format) => parse_text(text, format, &mut metadata),
        None => {
            let decoded = common::decode_base64(text).ok_or(ParseError::UnrecognizedFormat)?;
            let text = std::str::from_utf8(&decoded)
                .map_err(|_| ParseError::UnrecognizedFormat)?
                .trim_start_matches('\u{feff}')
                .trim();
            let format = classify(text)?.ok_or(ParseError::UnrecognizedFormat)?;
            let format = match format {
                Format::Links { .. } => Format::Links { base64: true },
                other => other,
            };
            parse_text(text, format, &mut metadata)
        }
    }
}

fn header_true(header: &dyn Fn(&str) -> Option<String>, key: &str) -> bool {
    header(key).is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
}

fn classify(text: &str) -> Result<Option<Format>, ParseError> {
    if starts_ascii_case(text, "<!doctype") || starts_ascii_case(text, "<html") {
        return Err(ParseError::WebPage);
    }
    if wireguard::is_conf(text) {
        return Ok(Some(Format::WireGuardConf));
    }
    if text.starts_with('{') || text.starts_with('[') {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|error| ParseError::InvalidJson {
                line: error.line(),
                column: error.column(),
            })?;
        return json::format(&value).map(Some);
    }
    if text
        .lines()
        .any(|line| line.trim_start().starts_with("proxies:"))
    {
        return Err(ParseError::UnsupportedFormat);
    }
    if text.starts_with("happ://crypt") {
        return Err(ParseError::EncryptedHappLink);
    }
    if text
        .lines()
        .any(|line| !line.trim_start().starts_with('#') && line.contains("://"))
    {
        return Ok(Some(Format::Links { base64: false }));
    }
    Ok(None)
}

fn starts_ascii_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|part| part.eq_ignore_ascii_case(prefix))
}

fn parse_text(
    text: &str,
    format: Format,
    metadata: &mut SubscriptionMeta,
) -> Result<Parsed, ParseError> {
    let mut nodes = Vec::new();
    let mut skipped = Vec::new();
    let mut ids = BTreeMap::<String, usize>::new();
    let mut unknown_options = BTreeMap::<String, Vec<NodeId>>::new();

    let records = match format {
        Format::Links { .. } => {
            let mut records = Vec::new();
            for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
                if line.starts_with('#') {
                    meta::apply_comment(metadata, line);
                } else {
                    records.push(links::parse(line));
                }
            }
            records
        }
        Format::XrayJson | Format::SingBoxJson => {
            let value: serde_json::Value =
                serde_json::from_str(text).map_err(|error| ParseError::InvalidJson {
                    line: error.line(),
                    column: error.column(),
                })?;
            json::records(&value, format)
        }
        Format::WireGuardConf => wireguard::parse_conf(text, metadata),
    };

    for (offset, (scheme, entry)) in records.into_iter().enumerate() {
        let entry = match entry {
            Entry::Node(node, _) if common::is_service(&node) => Entry::Notice(node.name),
            entry => entry,
        };
        match entry {
            Entry::Node(mut node, unknown) => {
                let base = common::stable_id(&node);
                let count = ids.entry(base.clone()).or_default();
                *count += 1;
                node.id = if *count == 1 {
                    base.into()
                } else {
                    format!("{base}-{count}").into()
                };
                for name in unknown {
                    unknown_options
                        .entry(name)
                        .or_default()
                        .push(node.id.clone());
                }
                nodes.push(*node);
            }
            Entry::Notice(text) => {
                if !text.is_empty() {
                    metadata.notices.push(text);
                }
                skipped.push(Skipped {
                    index: offset + 1,
                    scheme,
                    reason: SkipReason::ServiceRecord,
                });
            }
            Entry::Skip(reason) => skipped.push(Skipped {
                index: offset + 1,
                scheme,
                reason,
            }),
        }
    }

    if nodes.is_empty() {
        return Err(ParseError::NoUsableNodes {
            skipped,
            notices: std::mem::take(&mut metadata.notices),
        });
    }

    Ok(Parsed {
        format,
        nodes,
        skipped,
        unknown_options,
        meta: std::mem::take(metadata),
    })
}

pub(crate) enum Entry {
    /// A server and the names of its options that the parser does not know.
    Node(Box<Node>, Vec<String>),
    Notice(String),
    Skip(SkipReason),
}

impl From<Result<Node, SkipReason>> for Entry {
    fn from(result: Result<Node, SkipReason>) -> Self {
        match result {
            Ok(node) => Self::Node(Box::new(node), Vec::new()),
            Err(reason) => Self::Skip(reason),
        }
    }
}

impl Entry {
    fn with_unknown(self, names: impl FnOnce() -> Vec<String>) -> Self {
        match self {
            Self::Node(node, _) => Self::Node(node, names()),
            entry => entry,
        }
    }
}

type Record = (Option<String>, Entry);

/// The name under which a skipped server is reported. A name listed here is
/// recognised, not necessarily supported: the parsers in `links.rs` and
/// `json.rs` decide that. The result is a constant, never the input, because a
/// malformed subscription can carry a secret where the scheme should be.
pub(crate) fn known_scheme(scheme: &str) -> Option<&'static str> {
    Some(match scheme {
        "vless" => "vless",
        "vmess" => "vmess",
        "trojan" => "trojan",
        "ss" => "ss",
        "shadowsocks" => "shadowsocks",
        "hysteria2" => "hysteria2",
        "hy2" => "hy2",
        "hysteria" => "hysteria",
        "tuic" => "tuic",
        "anytls" => "anytls",
        "wireguard" => "wireguard",
        "wg" => "wg",
        "amneziawg" => "amneziawg",
        "awg" => "awg",
        "socks" => "socks",
        "socks4" => "socks4",
        "socks5" => "socks5",
        "http" => "http",
        "https" => "https",
        "ssr" => "ssr",
        "shadowsocksr" => "shadowsocksr",
        "naive" => "naive",
        "naive+https" => "naive+https",
        "naive+quic" => "naive+quic",
        "shadowtls" => "shadowtls",
        "snell" => "snell",
        "ssh" => "ssh",
        "masque" => "masque",
        "juicity" => "juicity",
        "mieru" => "mieru",
        "tor" => "tor",
        "tailscale" => "tailscale",
        "happ" => "happ",
        "incy" => "incy",
        "v2raytun" => "v2raytun",
        "hiddify" => "hiddify",
        "streisand" => "streisand",
        "sing-box" => "sing-box",
        "clash" => "clash",
        "clashmeta" => "clashmeta",
        _ => return None,
    })
}

/// Canonical display name for a known protocol scheme recorded on a skipped entry.
pub fn protocol_display_name(scheme: &str) -> Option<&'static str> {
    Some(match scheme.to_ascii_lowercase().as_str() {
        "vless" => "VLESS",
        "vmess" => "VMess",
        "trojan" => "Trojan",
        "ss" | "shadowsocks" => "Shadowsocks",
        "hysteria2" | "hy2" => "Hysteria2",
        "hysteria" => "Hysteria",
        "tuic" => "TUIC",
        "anytls" => "AnyTLS",
        "wireguard" | "wg" => "WireGuard",
        "amneziawg" | "awg" => "AmneziaWG",
        "socks" | "socks4" => "SOCKS",
        "socks5" => "SOCKS5",
        "http" => "HTTP",
        "https" => "HTTPS",
        "ssr" | "shadowsocksr" => "ShadowsocksR",
        "naive" | "naive+https" | "naive+quic" => "NaiveProxy",
        "shadowtls" => "ShadowTLS",
        "snell" => "Snell",
        "ssh" => "SSH",
        "masque" => "MASQUE",
        "juicity" => "Juicity",
        "mieru" => "Mieru",
        "tor" => "Tor",
        "tailscale" => "Tailscale",
        _ => return None,
    })
}

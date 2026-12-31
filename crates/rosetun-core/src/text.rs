use std::collections::BTreeMap;

use rosetun_config::{Node, Outbound, SubscriptionInfo, TlsMode, Transport};
use rosetun_subscription::{ParseError, SkipReason};

use crate::{FetchError, UnsupportedProtocolCounts};

pub fn terminal_text(input: &str) -> String {
    input
        .chars()
        .map(|character| {
            if character.is_control()
                || matches!(
                    character,
                    '\u{061c}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{2028}'
                        | '\u{2029}'
                )
            {
                ' '
            } else {
                character
            }
        })
        .collect()
}

pub fn provider_text(text: &str, subscription_url: &str) -> String {
    let mut output = terminal_text(text);
    let secret = terminal_text(subscription_url);
    if !secret.is_empty() {
        output = output.replace(&secret, &crate::redacted_subscription_url(subscription_url));
    }

    if let Some(path_and_query) = token_path(subscription_url) {
        output = output.replace(&terminal_text(&path_and_query), "/…");
    }

    output
}

/// A provider's support or web page link as it may be shown, or `None` when
/// the link is the subscription itself: panels often put the subscription
/// link there, and its token must not reach a screen or a pasted issue.
pub fn provider_link(link: &str, subscription_url: &str) -> Option<String> {
    let link = link.trim();
    if link.is_empty()
        || link.trim_end_matches('/') == subscription_url.trim().trim_end_matches('/')
    {
        return None;
    }
    if let (Some(subscription_path), Some(link_path)) =
        (token_path(subscription_url), url_path_and_query(link))
        && link_path.trim_end_matches('/') == subscription_path.trim_end_matches('/')
    {
        return None;
    }
    Some(provider_text(link, subscription_url))
}

/// The path and query of a subscription link when they are long enough to
/// carry its token; a short path such as `/sub` is shown as it is.
fn token_path(subscription_url: &str) -> Option<String> {
    url_path_and_query(subscription_url).filter(|path_and_query| path_and_query.len() > 8)
}

fn url_path_and_query(link: &str) -> Option<String> {
    let url = url::Url::parse(link).ok()?;
    let mut path_and_query = url.path().to_owned();
    if let Some(query) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(query);
    }
    Some(path_and_query)
}

pub fn skipped_lines(
    skipped: &BTreeMap<SkipReason, usize>,
    unsupported: &UnsupportedProtocolCounts,
) -> Vec<String> {
    let mut lines = Vec::new();
    for (reason, count) in skipped {
        if *reason == SkipReason::UnsupportedProtocol && !unsupported.protocols.is_empty() {
            let mut parts: Vec<String> = unsupported
                .protocols
                .iter()
                .map(|(name, n)| format!("{name} {n}"))
                .collect();
            if unsupported.other > 0 {
                parts.push(format!("other {}", unsupported.other));
            }
            lines.push(format!("unsupported: {}", parts.join(", ")));
        } else {
            lines.push(format!(
                "skipped {count}: {}",
                terminal_text(&reason.to_string())
            ));
        }
    }
    lines
}

pub fn fetch_error_message(error: &FetchError, subscription_url: &str) -> String {
    match error {
        FetchError::Parse(ParseError::DeviceLimit {
            max_devices_reached,
            not_supported,
            announce,
        }) => {
            let message = if *max_devices_reached {
                "device limit reached for this subscription; remove an old device in your provider's panel"
            } else if *not_supported {
                "the panel did not accept this device ID"
            } else {
                "subscription access was refused by the device policy"
            };

            let mut output = message.to_owned();
            if let Some(announce) = announce {
                output.push_str("\n  announce: ");
                output.push_str(&provider_text(announce, subscription_url));
            }
            output
        }
        FetchError::Parse(ParseError::NoUsableNodes { skipped, notices }) => {
            let mut output = error.to_string();
            for notice in notices {
                output.push_str("\n  notice: ");
                output.push_str(&provider_text(notice, subscription_url));
            }
            let grouped = crate::group_skipped(skipped);
            let unsupported = crate::group_unsupported_protocols(skipped);
            for line in skipped_lines(&grouped, &unsupported) {
                output.push_str("\n  ");
                output.push_str(&line);
            }
            output
        }
        _ => terminal_text(&error.to_string()),
    }
}

fn count_text(count: u64, unit: &str) -> String {
    if count == 1 {
        format!("1 {unit}")
    } else {
        format!("{count} {unit}s")
    }
}

pub fn updated_text(timestamp: u64, now: u64) -> String {
    let elapsed = now.saturating_sub(timestamp);
    match elapsed {
        0..60 => "just now".to_owned(),
        60..3600 => format!("{} ago", count_text(elapsed / 60, "minute")),
        3600..86400 => format!("{} ago", count_text(elapsed / 3600, "hour")),
        _ => format!("{} ago", count_text(elapsed / 86400, "day")),
    }
}

pub fn expiry_text(expiry: u64, now: u64) -> String {
    const DAY: u64 = 24 * 60 * 60;
    if expiry >= now {
        format!("expires in {}", count_text((expiry - now) / DAY, "day"))
    } else {
        format!("expired {} ago", count_text((now - expiry) / DAY, "day"))
    }
}

pub fn traffic_text(info: &SubscriptionInfo) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let used = (info.upload as f64 + info.download as f64) / GIB;
    match info.total {
        Some(total) => format!("{used:.2} / {:.2} GiB", total as f64 / GIB),
        None => format!("{used:.2} GiB / unknown"),
    }
}

fn balancer_primary_member(
    balancer: &rosetun_config::XrayBalancer,
) -> Option<&rosetun_config::BalancerMember> {
    balancer
        .members
        .iter()
        .find(|member| {
            balancer
                .selector
                .iter()
                .any(|prefix| member.tag.starts_with(prefix))
        })
        .or_else(|| balancer.members.first())
}

fn outbound_transport(
    outbound: &Outbound,
    stream: &rosetun_config::StreamSettings,
) -> &'static str {
    if matches!(outbound, Outbound::Hysteria2(_) | Outbound::Tuic(_)) {
        return "quic";
    }
    if matches!(outbound, Outbound::WireGuard(_)) {
        return "udp";
    }
    match &stream.transport {
        Transport::Tcp => "tcp",
        Transport::Ws { .. } => "ws",
        Transport::Grpc { .. } => "grpc",
        Transport::HttpUpgrade { .. } => "httpupgrade",
        Transport::Xhttp { .. } => "xhttp",
    }
}

fn outbound_tls(outbound: &Outbound, stream: &rosetun_config::StreamSettings) -> &'static str {
    if matches!(outbound, Outbound::Hysteria2(_) | Outbound::Tuic(_)) {
        return "tls";
    }
    if matches!(outbound, Outbound::WireGuard(_)) {
        return "noise";
    }
    match &stream.tls {
        TlsMode::Plain => "plain",
        TlsMode::Tls(_) => "tls",
        TlsMode::Reality(_) => "reality",
    }
}

pub fn node_protocol(node: &Node) -> &'static str {
    match &node.outbound {
        Outbound::Http(_) if matches!(node.stream.tls, TlsMode::Tls(_)) => "https",
        Outbound::Http(_) => "http",
        Outbound::Socks5(_) => "socks5",
        Outbound::Vless(_) => "vless",
        Outbound::Vmess(_) => "vmess",
        Outbound::Trojan(_) => "trojan",
        Outbound::Shadowsocks(_) => "shadowsocks",
        Outbound::Hysteria2(_) => "hysteria2",
        Outbound::Tuic(_) => "tuic",
        Outbound::AnyTls(_) => "anytls",
        Outbound::WireGuard(_) => "wireguard",
        Outbound::XrayBalancer(_) => "balancer",
        Outbound::Unknown { .. } => "unknown",
    }
}

pub fn node_transport(node: &Node) -> &'static str {
    if let Outbound::XrayBalancer(balancer) = &node.outbound {
        return balancer_primary_member(balancer).map_or("tcp", |member| {
            outbound_transport(&member.outbound, &member.stream)
        });
    }
    outbound_transport(&node.outbound, &node.stream)
}

pub fn node_tls(node: &Node) -> &'static str {
    if let Outbound::XrayBalancer(balancer) = &node.outbound {
        return balancer_primary_member(balancer).map_or("plain", |member| {
            outbound_tls(&member.outbound, &member.stream)
        });
    }
    outbound_tls(&node.outbound, &node.stream)
}

pub fn node_address(node: &Node) -> String {
    if node.server.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{}]:{}", node.server, node.port)
    } else {
        format!("{}:{}", node.server, node.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rosetun_subscription::{SkipReason, Skipped};

    #[test]
    fn hysteria2_details_show_quic_and_tls() {
        let mut node = Node {
            id: rosetun_config::NodeId::new("test"),
            name: "Test".into(),
            server: "example.com".into(),
            port: 443,
            outbound: Outbound::Hysteria2(rosetun_config::Hysteria2Params {
                password: "test-secret".into(),
                obfs_password: None,
                port_ranges: Vec::new(),
                up_mbps: None,
                down_mbps: None,
            }),
            stream: rosetun_config::StreamSettings {
                tls: TlsMode::Tls(Default::default()),
                ..Default::default()
            },
            raw: None,
        };
        assert_eq!(node_protocol(&node), "hysteria2");
        assert_eq!(node_transport(&node), "quic");
        assert_eq!(node_tls(&node), "tls");

        node.outbound = Outbound::Tuic(rosetun_config::TuicParams {
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            password: String::new(),
            congestion_control: None,
            udp_relay_mode: None,
            zero_rtt_handshake: false,
            heartbeat: None,
            disable_sni: false,
        });
        assert_eq!(node_protocol(&node), "tuic");
        assert_eq!(node_transport(&node), "quic");
        assert_eq!(node_tls(&node), "tls");

        node.outbound = Outbound::AnyTls(rosetun_config::AnyTlsParams {
            password: "test-secret".into(),
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: None,
        });
        assert_eq!(node_protocol(&node), "anytls");
        assert_eq!(node_transport(&node), "tcp");
        assert_eq!(node_tls(&node), "tls");

        node.outbound = Outbound::WireGuard(rosetun_config::WireGuardParams {
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            public_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            pre_shared_key: None,
            address: vec!["10.0.0.2/32".into()],
            mtu: None,
            reserved: None,
            persistent_keepalive: None,
        });
        assert_eq!(node_protocol(&node), "wireguard");
        assert_eq!(node_transport(&node), "udp");
        assert_eq!(node_tls(&node), "noise");
        assert_eq!(node_address(&node), "example.com:443");
    }

    #[test]
    fn generic_device_policy_refusal_has_a_message() {
        let error = FetchError::Parse(ParseError::DeviceLimit {
            max_devices_reached: false,
            not_supported: false,
            announce: None,
        });
        assert_eq!(
            fetch_error_message(
                &error,
                "https://sub.example.com/private-token?key=query-secret"
            ),
            "subscription access was refused by the device policy"
        );
    }

    #[test]
    fn update_age_handles_interval_boundaries_and_future_timestamps() {
        for (elapsed, expected) in [
            (0, "just now"),
            (59, "just now"),
            (60, "1 minute ago"),
            (120, "2 minutes ago"),
            (3599, "59 minutes ago"),
            (3600, "1 hour ago"),
            (7200, "2 hours ago"),
            (86399, "23 hours ago"),
            (86400, "1 day ago"),
            (172800, "2 days ago"),
        ] {
            assert_eq!(updated_text(0, elapsed), expected);
        }
        assert_eq!(updated_text(101, 100), "just now");
        assert_eq!(updated_text(u64::MAX, 0), "just now");
    }

    #[test]
    fn expiry_uses_signed_direction_without_unsigned_underflow() {
        assert_eq!(expiry_text(86_400, 0), "expires in 1 day");
        assert_eq!(expiry_text(0, 86_400), "expired 1 day ago");
        assert_eq!(expiry_text(172_800, 0), "expires in 2 days");
        assert_eq!(expiry_text(0, 172_800), "expired 2 days ago");
        assert_eq!(expiry_text(100, 100), "expires in 0 days");
        assert_eq!(expiry_text(99, 100), "expired 0 days ago");
    }

    #[test]
    fn device_limit_message_uses_flags_and_redacts_announcement() {
        let error = FetchError::Parse(ParseError::DeviceLimit {
            max_devices_reached: true,
            not_supported: true,
            announce: Some("Visit https://sub.example.com/private-token".to_owned()),
        });
        let message = fetch_error_message(&error, "https://sub.example.com/private-token");
        assert!(message.contains("device limit reached"));
        assert!(message.contains("announce:"));
        assert!(!message.contains("private-token"));

        let error = FetchError::Parse(ParseError::DeviceLimit {
            max_devices_reached: false,
            not_supported: true,
            announce: None,
        });
        assert_eq!(
            fetch_error_message(&error, "https://sub.example.com/private-token"),
            "the panel did not accept this device ID"
        );
    }

    #[test]
    fn no_usable_nodes_includes_notices_and_grouped_skips() {
        let error = FetchError::Parse(ParseError::NoUsableNodes {
            skipped: vec![
                Skipped {
                    index: 1,
                    scheme: None,
                    reason: SkipReason::ServiceRecord,
                },
                Skipped {
                    index: 2,
                    scheme: None,
                    reason: SkipReason::ServiceRecord,
                },
            ],
            notices: vec!["Subscription expired".to_owned()],
        });
        let message = fetch_error_message(
            &error,
            "https://sub.example.com/private-token?key=query-secret",
        );
        assert!(message.contains("notice: Subscription expired"));
        assert!(message.contains("skipped 2: record contains a provider notice"));
    }

    #[test]
    fn traffic_preserves_binary_units_and_two_decimal_places() {
        let mut info = SubscriptionInfo {
            upload: 1 << 30,
            download: 1 << 29,
            total: Some(10 << 30),
            expire_unix: None,
        };
        assert_eq!(traffic_text(&info), "1.50 / 10.00 GiB");
        info.total = None;
        assert_eq!(traffic_text(&info), "1.50 GiB / unknown");
        info.upload = u64::MAX;
        info.download = u64::MAX;
        assert_eq!(traffic_text(&info), "34359738368.00 GiB / unknown");
    }

    #[test]
    fn node_labels_and_ipv6_address_preserve_cli_format() {
        let mut node: Node = serde_json::from_value(serde_json::json!({
            "id": "node", "name": "Test", "server": "example.com", "port": 443,
            "outbound": { "trojan": { "password": "secret" } }
        }))
        .unwrap();
        assert_eq!(node_protocol(&node), "trojan");
        assert_eq!(node_transport(&node), "tcp");
        assert_eq!(node_tls(&node), "plain");
        assert_eq!(node_address(&node), "example.com:443");
        node.server = "2001:db8::1".to_owned();
        assert_eq!(node_address(&node), "[2001:db8::1]:443");
        node.server = "192.0.2.1".to_owned();
        assert_eq!(node_address(&node), "192.0.2.1:443");
    }

    #[test]
    fn xray_balancer_details_use_primary_member_stream() {
        let node = Node {
            id: rosetun_config::NodeId::new("bal"),
            name: "NL".into(),
            server: "nl.example.invalid".into(),
            port: 443,
            outbound: Outbound::XrayBalancer(Box::new(rosetun_config::XrayBalancer {
                members: vec![
                    rosetun_config::BalancerMember {
                        tag: "mask".into(),
                        server: "nl4.example.invalid".into(),
                        port: 443,
                        outbound: Outbound::Vless(rosetun_config::VlessParams {
                            uuid: "00000000-0000-4000-8000-000000000001".into(),
                            flow: None,
                        }),
                        stream: rosetun_config::StreamSettings {
                            tls: TlsMode::Tls(Default::default()),
                            ..Default::default()
                        },
                    },
                    rosetun_config::BalancerMember {
                        tag: "proxy".into(),
                        server: "nl.example.invalid".into(),
                        port: 443,
                        outbound: Outbound::Vless(rosetun_config::VlessParams {
                            uuid: "00000000-0000-4000-8000-000000000001".into(),
                            flow: Some("xtls-rprx-vision".into()),
                        }),
                        stream: rosetun_config::StreamSettings {
                            transport: Transport::Tcp,
                            tls: TlsMode::Reality(rosetun_config::RealityParams {
                                sni: Some("blog.example.invalid".into()),
                                public_key: "pubkey".into(),
                                short_id: None,
                                fingerprint: Some("firefox".into()),
                                mldsa65_verify: None,
                            }),
                            finalmask: None,
                        },
                    },
                ],
                reserves: Vec::new(),
                selector: vec!["proxy".into()],
                strategy: rosetun_config::BalancerStrategy::Random,
                fallback_tag: Some("mask".into()),
                observatory: None,
            })),
            stream: rosetun_config::StreamSettings::default(),
            raw: None,
        };
        assert_eq!(node_protocol(&node), "balancer");
        assert_eq!(node_transport(&node), "tcp");
        assert_eq!(node_tls(&node), "reality");
    }

    #[test]
    fn no_usable_nodes_names_unsupported_protocols_when_known() {
        let error = FetchError::Parse(ParseError::NoUsableNodes {
            skipped: vec![
                Skipped {
                    index: 1,
                    scheme: Some("tuic".to_owned()),
                    reason: SkipReason::UnsupportedProtocol,
                },
                Skipped {
                    index: 2,
                    scheme: Some("tuic".to_owned()),
                    reason: SkipReason::UnsupportedProtocol,
                },
                Skipped {
                    index: 3,
                    scheme: Some("wireguard".to_owned()),
                    reason: SkipReason::UnsupportedProtocol,
                },
                Skipped {
                    index: 4,
                    scheme: Some("happ".to_owned()),
                    reason: SkipReason::ClientSettings,
                },
            ],
            notices: Vec::new(),
        });
        let message = fetch_error_message(&error, "https://sub.example.com/private");
        assert!(
            message.contains("unsupported: TUIC 2, WireGuard 1"),
            "{message}"
        );
        assert!(
            message.contains("skipped 1: client settings are not node records"),
            "{message}"
        );
    }
}

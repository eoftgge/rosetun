use fluent_bundle::FluentArgs;
use rosetun_config::{
    ConnectStage, FailureKind, Node, Outbound, ProtectionShortfallCode, RuleTemplate, TlsMode,
    XrayUse,
};

use super::{Language, tr_in};

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn tray_tooltip(status: &str, server: Option<&str>, warning: Option<&str>) -> String {
    let title = crate::constants::TITLE;
    let mut tooltip = match server {
        Some(server) => format!("{title} · {status}\n{server}"),
        None => format!("{title} · {status}"),
    };
    if let Some(warning) = warning {
        tooltip.push('\n');
        tooltip.push_str(warning);
    }
    tooltip
}

pub(crate) fn missing_protection(code: ProtectionShortfallCode) -> String {
    let reason = match code {
        ProtectionShortfallCode::FirewallUnavailable => {
            tr!("protection-reason-firewall-unavailable")
        }
        ProtectionShortfallCode::FirewallRefused => {
            tr!("protection-reason-firewall-refused")
        }
        ProtectionShortfallCode::TunnelNotPermitted => {
            tr!("protection-reason-tunnel-not-permitted")
        }
        ProtectionShortfallCode::NoTunnelDns => tr!("protection-reason-no-tunnel-dns"),
    };
    tr!("protection-missing", reason = reason.as_str())
}

pub(crate) fn scale(percent: u16) -> String {
    format!("{percent}%")
}

pub(crate) fn process_copies(name: &str, count: usize) -> String {
    format!("{name} ×{count}")
}

pub(crate) fn filter_count(label: &str, count: usize) -> String {
    format!("{label} {count}")
}

fn format_protocol_token(token: &str) -> String {
    match token {
        "vless" => "VLESS".to_owned(),
        "vmess" => "VMess".to_owned(),
        "trojan" => "Trojan".to_owned(),
        "shadowsocks" => "Shadowsocks".to_owned(),
        "hysteria2" => "Hysteria2".to_owned(),
        "tuic" => "TUIC".to_owned(),
        "anytls" => "AnyTLS".to_owned(),
        "wireguard" => "WireGuard".to_owned(),
        "balancer" => "Balancer".to_owned(),
        "reality" => "REALITY".to_owned(),
        "tls" => "TLS".to_owned(),
        "noise" => "Noise".to_owned(),
        "plain" => "Plain".to_owned(),
        "tcp" => "TCP".to_owned(),
        "udp" => "UDP".to_owned(),
        "quic" => "QUIC".to_owned(),
        "ws" => "WS".to_owned(),
        "grpc" => "gRPC".to_owned(),
        "http" => "HTTP".to_owned(),
        "https" => "HTTPS".to_owned(),
        "socks5" => "SOCKS5".to_owned(),
        "httpupgrade" => "HTTPUpgrade".to_owned(),
        "xhttp" => "XHTTP".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

pub(crate) fn node_details(protocol: &str, tls: &str, transport: &str) -> String {
    format!(
        "{} / {} / {}",
        format_protocol_token(protocol),
        format_protocol_token(tls),
        format_protocol_token(transport),
    )
}

pub(crate) fn server_tooltip(name: &str, details: &str, address: &str) -> String {
    format!("{name}\n{details}\n{address}")
}

pub(crate) fn session_time(hours: u64, minutes: u64, seconds: u64) -> String {
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

/// `m:ss` under an hour, `h:mm:ss` from then on.
pub(crate) fn connection_duration(seconds: u64) -> String {
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    if hours == 0 {
        format!("{minutes}:{seconds:02}")
    } else {
        format!("{hours}:{minutes:02}:{seconds:02}")
    }
}

/// `host:port`, with an IPv6 address in brackets.
pub(crate) fn connection_destination(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) fn plain_link(label: &str, value: &str) -> String {
    format!("{label}: {value}")
}

pub(crate) fn about_version(app: &str, helper: Option<&str>) -> String {
    match helper {
        Some(helper) => tr!("about-version-with-helper", app = app, helper = helper),
        None => tr!("about-version-without-helper", app = app),
    }
}

pub(crate) fn update_available(version: &str) -> String {
    tr!("update-available", version = version)
}

pub(crate) fn update_offer(version: &str) -> String {
    tr!("update-offer", version = version)
}

pub(crate) fn template_name(template: RuleTemplate) -> String {
    template.default_name(super::language())
}

pub(crate) fn template_description(template: RuleTemplate) -> String {
    rosetun_i18n::tr_plain(super::language(), template.description_key())
}

pub(crate) fn group_items_count(count: usize) -> String {
    tr!("group-items-count", count = count, n = count.to_string())
}

pub(crate) fn rules_grouped(count: usize) -> String {
    tr!("rules-grouped", count = count, n = count.to_string())
}

pub(crate) fn group_ungrouped(count: usize) -> String {
    tr!("group-ungrouped", count = count, n = count.to_string())
}

pub(crate) fn item_error(item: &str, error: &str) -> String {
    format!("{item}: {error}")
}

pub(crate) fn selected_rule_count(count: usize) -> String {
    tr!("selected-rule-count", n = count.to_string())
}

pub(crate) fn delete_selected_rules(count: usize) -> String {
    tr!("delete-selected-rules", n = count.to_string())
}

pub(crate) fn rules_deleted(count: usize) -> String {
    tr!("rules-deleted", count = count, n = count.to_string())
}

pub(crate) fn rules_moved(count: usize) -> String {
    tr!("rules-moved", count = count, n = count.to_string())
}

pub(crate) fn rules_not_restored(count: usize) -> String {
    tr!("rules-not-restored", count = count, n = count.to_string())
}

pub(crate) fn add_rules(count: usize) -> String {
    tr!("add-rules", count = count, n = count.to_string())
}

pub(crate) fn stored_as(ascii: &str) -> String {
    tr!("stored-as", ascii = ascii)
}

pub(crate) fn engine_detail(engine: &str) -> String {
    format!("{}: {engine}", tr!("engine"))
}

pub(crate) fn servers(count: usize) -> String {
    tr!("servers", count = count, n = count.to_string())
}

pub(crate) fn xray_off_warning(count: usize) -> String {
    tr!("xray-off-warning", count = count, n = count.to_string())
}

pub(crate) fn last_updated(age: &str) -> String {
    tr!("last-updated-template", age = age)
}

pub(crate) fn traffic_rates(down: &str, up: &str) -> String {
    tr!("traffic-rates-template", down = down, up = up)
}

pub(crate) fn traffic_chart_caption(range: &str, peak: &str) -> String {
    tr!("traffic-chart-caption-template", range = range, peak = peak)
}

pub(crate) fn temporary_count(count: usize) -> String {
    tr!("temporary-count", n = count.to_string())
}

pub(crate) fn more_rules(count: usize) -> String {
    tr!("more-rules", n = count.to_string())
}

pub(crate) fn switching_to(name: &str) -> String {
    tr!("switching-to", name = name)
}

pub(crate) fn selected_not_applied(name: &str) -> String {
    tr!("selected-not-applied", name = name)
}

pub(crate) fn apply_failed(reason: &str) -> String {
    tr!("apply-failed", reason = reason)
}

pub(crate) fn selected_pending(name: &str) -> String {
    tr!("selected-pending", name = name)
}

pub(crate) fn updated(added: usize, removed: usize, retained: usize) -> String {
    tr!(
        "updated-summary",
        added = added.to_string(),
        removed = removed.to_string(),
        retained = retained.to_string()
    )
}

pub(crate) fn helper_version(version: &str) -> String {
    tr!("helper-version", version = version)
}

pub(crate) fn verbose_log_on_detail(hours: u64) -> String {
    let hours = tr!("verbose-hours", count = hours, n = hours.to_string());
    tr!("verbose-log-on-detail", hours = hours)
}

pub(crate) fn updated_ago(timestamp: u64, now: u64) -> String {
    updated_ago_in(super::language(), timestamp, now)
}

pub(crate) fn updated_ago_in(language: Language, timestamp: u64, now: u64) -> String {
    let elapsed = now.saturating_sub(timestamp);
    let (unit, count) = match elapsed {
        0..60 => return tr_in(language, "updated-ago-just-now", &FluentArgs::new()),
        60..3600 => (0, elapsed / 60),
        3600..86400 => (1, elapsed / 3600),
        _ => (2, elapsed / 86400),
    };
    let mut args = FluentArgs::new();
    args.set("count", count);
    args.set("n", count.to_string());
    match unit {
        0 => tr_in(language, "updated-ago-minute", &args),
        1 => tr_in(language, "updated-ago-hour", &args),
        _ => tr_in(language, "updated-ago-day", &args),
    }
}

pub(crate) fn term_left(expire: u64, now: u64) -> (String, bool) {
    if expire <= now {
        return (tr!("term-expired"), true);
    }
    let days = (expire - now) / 86_400;
    if days == 0 {
        return (tr!("term-under-day"), false);
    }
    let unit = tr!("term-day-unit", count = days);
    (
        tr!("term-left-template", days = days.to_string(), unit = unit),
        false,
    )
}

pub(crate) fn bytes(value: u64) -> String {
    let mut amount = value as f64;
    let mut unit = 0;
    while amount >= 1000.0 && unit < 4 {
        amount /= 1024.0;
        unit += 1;
    }
    let number = if unit == 0 || amount >= 100.0 {
        format!("{amount:.0}")
    } else if amount >= 10.0 {
        format!("{amount:.1}")
    } else {
        format!("{amount:.2}")
    };
    let number = if super::language() == Language::Russian {
        number.replace('.', ",")
    } else {
        number
    };
    let label = match unit {
        0 => tr!("bytes-unit-b"),
        1 => tr!("bytes-unit-kib"),
        2 => tr!("bytes-unit-mib"),
        3 => tr!("bytes-unit-gib"),
        _ => tr!("bytes-unit-tib"),
    };
    format!("{number} {label}")
}

pub(crate) fn rate(bytes_per_second: u64) -> String {
    tr!("rate-format", bytes = bytes(bytes_per_second))
}

pub(crate) fn stage_label(stage: ConnectStage) -> String {
    match stage {
        ConnectStage::WaitingForAdapter => tr!("stage-waiting"),
        ConnectStage::WaitingForNetwork => tr!("stage-waiting-network"),
        ConnectStage::CheckingEngine => tr!("stage-checking-engine"),
        ConnectStage::StartingEngine => tr!("stage-starting"),
        ConnectStage::CheckingServer => tr!("stage-checking"),
    }
}

pub(crate) fn connection_stage(stage: ConnectStage, seconds: u64) -> String {
    tr!(
        "stage-elapsed",
        stage = stage_label(stage),
        seconds = seconds.to_string()
    )
}

pub(crate) fn connection_failure(
    kind: FailureKind,
    node: Option<&Node>,
    xray: XrayUse,
    lockdown: bool,
) -> (String, String) {
    let reality_without_xray = xray == XrayUse::Off
        && node.is_some_and(|node| {
            matches!(&node.outbound, Outbound::Vless(_))
                && matches!(&node.stream.tls, TlsMode::Reality(_))
        });
    let (title, hint) = match kind {
        FailureKind::EngineNotReady => (
            tr!("error-code-engine-not-ready"),
            tr!(
                "engine-not-ready-hint",
                retry = tr!("retry"),
                url_test = tr!("check-full")
            ),
        ),
        FailureKind::XrayStartFailed => {
            (tr!("error-code-xray-start-failed"), tr!("xray-start-hint"))
        }
        FailureKind::XrayStopped => (tr!("error-code-xray-stopped"), tr!("xray-stopped-hint")),
        FailureKind::NoNetwork => (tr!("error-code-no-network"), tr!("no-network-hint")),
        FailureKind::ServerUnreachable => (
            tr!("error-code-server-unreachable"),
            tr!(
                "server-unreachable-hint",
                retry = tr!("retry"),
                url_test = tr!("check-full")
            ),
        ),
        FailureKind::ServerRejected => (
            if reality_without_xray {
                tr!("server-rejected-reality-title")
            } else {
                tr!("error-code-server-rejected")
            },
            if reality_without_xray {
                tr!("server-rejected-reality-hint")
            } else {
                tr!("server-rejected-hint")
            },
        ),
        FailureKind::ServerClosed => (
            tr!("error-code-server-closed"),
            tr!(
                "server-closed-hint",
                retry = tr!("retry"),
                url_test = tr!("check-full")
            ),
        ),
        FailureKind::DnsTimeout => (
            tr!("error-code-dns-timeout"),
            tr!(
                "dns-timeout-hint",
                retry = tr!("retry"),
                url_test = tr!("check-full")
            ),
        ),
        // Never names the server: the text ends up in screenshots.
        FailureKind::ServerNameUnresolved => (
            tr!("error-code-server-name-unresolved"),
            if lockdown {
                format!(
                    "{} {}",
                    tr!("server-name-unresolved-hint"),
                    tr!("server-name-unresolved-lockdown")
                )
            } else {
                tr!("server-name-unresolved-hint")
            },
        ),
        FailureKind::LocalProxyPortBusy { port } => (
            tr!("error-code-local-proxy-port-busy", port = port.to_string()),
            tr!("local-proxy-port-busy-hint"),
        ),
    };
    (title, hint)
}

pub(crate) fn other_vpn(name: &str) -> String {
    tr!("other-vpn-hint", name = name, retry = tr!("retry"))
}

pub(crate) fn traffic_tool(name: &str) -> String {
    tr!("traffic-tool-hint", name = name)
}

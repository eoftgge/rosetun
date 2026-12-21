//! Pure macOS `pf` anchor rule generator, classifier and `/etc/pf.conf` hook
//! helpers.
//!
//! Everything lives in a dedicated anchor (`io.github.eoftgge.rosetun`) loaded
//! atomically via `pfctl -a io.github.eoftgge.rosetun -f -`. Every rule uses
//! `quick`, so evaluation inside the anchor is strictly first-match-wins from
//! top to bottom, ending with `block drop out quick all` (and `block drop in
//! quick all` under Lockdown).
//!
//! Because macOS `pf` filters local sockets by POSIX user/group rather than by
//! binary path (WFP) or cgroup (nftables), engine workers and the service are
//! identified via validated `PfUser` names (e.g. `_rosetun` / `root`).
//!
//! Kept free of macOS-only FFI so every rendering, classification and
//! `/etc/pf.conf` unit test runs on all platforms.

#![cfg_attr(
    not(target_os = "macos"),
    allow(
        dead_code,
        reason = "pf backend runs on macOS; pure module is compiled everywhere for tests"
    )
)]

use std::fmt::Write as _;

use rosetun_config::{IpPrefix, LINK_LOCAL_V4, LINK_LOCAL_V6};

use crate::lan::LanAccess;
use crate::{ProtectionScope, RoutingError};

/// Dedicated `pf` anchor owned by Rosetun.
pub const ANCHOR: &str = "io.github.eoftgge.rosetun";
/// Root-only anchor file referenced by `/etc/pf.conf` so boot-time `pfctl`
/// loads Lockdown rules if present.
pub const ANCHOR_FILE: &str = "/Library/Application Support/Rosetun/pf-anchor.conf";

const MAX_INTERFACE_BYTES: usize = 15;
const MAX_USER_BYTES: usize = 32;

/// "Private networks behind the router", matching Windows and Linux.
const PRIVATE_NETWORKS: [IpPrefix; 6] = [
    IpPrefix::v4([10, 0, 0, 0], 8),
    IpPrefix::v4([172, 16, 0, 0], 12),
    IpPrefix::v4([192, 168, 0, 0], 16),
    IpPrefix::v4([169, 254, 0, 0], 16),
    IpPrefix::v6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
    IpPrefix::v6([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
];

/// Validated network interface name (`utun0`, `en0`, etc.): 1..=15 bytes of
/// `[A-Za-z0-9_.-]`, never `.` or `..`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InterfaceName(String);

impl InterfaceName {
    pub(crate) fn new(name: &str) -> Result<Self, RoutingError> {
        let valid = !name.is_empty()
            && name.len() <= MAX_INTERFACE_BYTES
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'));
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(RoutingError::Tun {
                name: name.escape_debug().to_string(),
                reason: "not a valid interface name".to_owned(),
            })
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated POSIX user name or numeric UID for `pf` `user <name>` predicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PfUser(String);

impl PfUser {
    pub(crate) fn new(name: &str) -> Result<Self, RoutingError> {
        let valid = !name.is_empty()
            && name.len() <= MAX_USER_BYTES
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(RoutingError::Route(format!(
                "invalid pf user name: {}",
                name.escape_debug()
            )))
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a left-behind `pf` anchor found at service startup does to the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeftBehind {
    /// Anchor drops all outbound traffic by default: kill switch, Lockdown or hold.
    KillSwitch,
    /// Anchor only blocks outbound port 53: DNS lock alone.
    DnsLock,
    /// Anything else: treat conservatively as closed.
    Unknown,
}

/// What Lockdown adds to the kill switch anchor.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PfLockdown<'a> {
    /// Lockdown's own "Local network": opens LAN both outbound and inbound.
    pub(crate) lan: bool,
    /// Helper user permitted DNS for its own server name lookups; `None` at boot.
    pub(crate) helper: Option<&'a PfUser>,
}

/// Complete specification of one version of Rosetun's `pf` anchor.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PfRules<'a> {
    pub(crate) scope: ProtectionScope,
    /// "Local network" outbound; only with `AllTraffic`.
    pub(crate) allow_lan: bool,
    /// Segment and options for LAN / SharedProxy.
    pub(crate) lan: Option<&'a LanAccess>,
    /// User running outbound proxy engines (`xray`/`sing-box`).
    pub(crate) engines: Option<&'a PfUser>,
    /// User running the helper when native dataplane / SystemProxy sends Direct
    /// traffic and DoH directly.
    pub(crate) proxy_helper: Option<&'a PfUser>,
    /// Upgrade/crash hold: helper may resolve DNS to lift the hold.
    pub(crate) hold: Option<&'a PfUser>,
    /// Phase 2: authorized `utun*` interface once the tunnel is up.
    pub(crate) tunnel: Option<&'a InterfaceName>,
    /// Shared local proxy port restricted to `lan.segment`.
    pub(crate) shared_proxy: Option<u16>,
    /// Lockdown: always `AllTraffic`, closed inbound as well.
    pub(crate) lockdown: Option<PfLockdown<'a>>,
}

impl PfRules<'_> {
    fn effective_scope(&self) -> ProtectionScope {
        if self.lockdown.is_some() || self.hold.is_some() {
            ProtectionScope::AllTraffic
        } else {
            self.scope
        }
    }

    fn lan_enabled(&self) -> bool {
        let lockdown_lan = self.lockdown.is_some_and(|lockdown| lockdown.lan);
        (self.allow_lan || lockdown_lan) && self.effective_scope() == ProtectionScope::AllTraffic
    }
}

/// Renders the complete `pf` anchor ruleset for `rules`.
pub(crate) fn render(rules: &PfRules<'_>) -> String {
    let mut text = String::new();
    match rules.effective_scope() {
        ProtectionScope::SharedProxy => {
            if let Some(port) = rules.shared_proxy {
                render_shared_proxy(&mut text, port, rules.lan);
            }
        }
        ProtectionScope::DnsOnly => {
            if let Some(port) = rules.shared_proxy {
                render_shared_proxy(&mut text, port, rules.lan);
            }
            render_dns_only(&mut text, rules);
        }
        ProtectionScope::AllTraffic => {
            render_all_traffic(&mut text, rules);
        }
    }
    text
}

fn render_shared_proxy(text: &mut String, port: u16, lan: Option<&LanAccess>) {
    let _ = writeln!(
        text,
        "pass in quick on lo0 inet proto tcp to any port {port} keep state"
    );
    let _ = writeln!(
        text,
        "pass in quick on lo0 inet6 proto tcp to any port {port} keep state"
    );
    if let Some(access) = lan {
        let left_out = access.segment.left_out();
        for network in access.segment.networks() {
            let iface = access
                .segment
                .interface_name(network.interface)
                .and_then(|name| InterfaceName::new(name).ok());
            for prefix in network.prefix.without(left_out) {
                let af = af_word(prefix);
                match &iface {
                    Some(iface) => {
                        let _ = writeln!(
                            text,
                            "pass in quick on {} {af} proto tcp from {prefix} to any port {port} keep state",
                            iface.as_str()
                        );
                    }
                    None => {
                        let _ = writeln!(
                            text,
                            "pass in quick {af} proto tcp from {prefix} to any port {port} keep state"
                        );
                    }
                }
            }
        }
    }
    let _ = writeln!(text, "block drop in quick proto tcp to any port {port}");
}

fn render_dns_only(text: &mut String, rules: &PfRules<'_>) {
    text.push_str("pass out quick on lo0 all\n");
    if let Some(tunnel) = rules.tunnel {
        let _ = writeln!(text, "pass out quick on {} all", tunnel.as_str());
    }
    if let Some(engines) = rules.engines {
        let _ = writeln!(
            text,
            "pass out quick proto {{ tcp, udp }} to any port 53 user {} keep state",
            engines.as_str()
        );
    }
    if let Some(helper) = rules.proxy_helper
        && rules.engines != Some(helper)
    {
        let _ = writeln!(
            text,
            "pass out quick proto {{ tcp, udp }} to any port 53 user {} keep state",
            helper.as_str()
        );
    }
    text.push_str("block drop out quick proto { tcp, udp } to any port 53\n");
}

fn render_all_traffic(text: &mut String, rules: &PfRules<'_>) {
    let lockdown = rules.lockdown;
    // Loopback is always open in both directions.
    text.push_str("pass quick on lo0 all\n");

    // Shared proxy inbound rules sit before Lockdown's default inbound block.
    if let Some(port) = rules.shared_proxy {
        render_shared_proxy(text, port, rules.lan);
    }

    // DHCPv4, DHCPv6 and IPv6 Neighbor Discovery (link-local only).
    text.push_str("pass out quick inet proto udp from any port 68 to any port 67\n");
    text.push_str("pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547\n");
    text.push_str(
        "pass out quick inet6 proto icmp6 icmp6-type { routersol, neighbrsol, neighbradv } allow-opts\n",
    );
    if lockdown.is_some() {
        text.push_str("pass in quick inet proto udp from any port 67 to any port 68\n");
        text.push_str(
            "pass in quick inet6 proto udp from fe80::/10 port 547 to fe80::/10 port 546\n",
        );
        text.push_str(
            "pass in quick inet6 proto icmp6 icmp6-type { routeradv, neighbrsol, neighbradv } allow-opts\n",
        );
    }

    // Phase 2: once the tunnel interface exists, all traffic through it passes
    // statelessly in both directions (`no state`). macOS `pf` otherwise implies
    // `flags S/SA keep state`, which drops `MixedTcp`'s outbound `SYN-ACK`
    // replies on `utun*`, and Lockdown's `block drop in quick all` would drop
    // `MixedTcp`'s injected inbound `SYN` packets.
    if let Some(tunnel) = rules.tunnel {
        let _ = writeln!(text, "pass quick on {} all no state", tunnel.as_str());
    }

    // Outbound engine workers and native dataplane / SystemProxy helper.
    if let Some(engines) = rules.engines {
        let _ = writeln!(
            text,
            "pass out quick proto {{ tcp, udp }} all user {} keep state",
            engines.as_str()
        );
    }
    if let Some(helper) = rules.proxy_helper
        && rules.engines != Some(helper)
    {
        let _ = writeln!(
            text,
            "pass out quick proto {{ tcp, udp }} all user {} keep state",
            helper.as_str()
        );
    }

    // Hold or Lockdown without an active proxy helper: allow helper DNS lookups
    // so the service can resolve server hostnames to lift the hold/connect.
    let dns_helper = rules.hold.or_else(|| lockdown.and_then(|item| item.helper));
    if let Some(helper) = dns_helper
        && rules.engines != Some(helper)
        && rules.proxy_helper != Some(helper)
    {
        let _ = writeln!(
            text,
            "pass out quick proto {{ tcp, udp }} to any port 53 user {} keep state",
            helper.as_str()
        );
    }

    // Local network permits (always with DNS port 53 blocked first).
    if rules.lan_enabled() {
        let access = rules.lan.cloned().unwrap_or_default();
        render_lan(text, &access, lockdown.is_some_and(|item| item.lan));
    }

    // Final default drops.
    text.push_str("block drop out quick all\n");
    if lockdown.is_some() {
        text.push_str("block drop in quick all\n");
    }
}

fn render_lan(text: &mut String, access: &LanAccess, inbound: bool) {
    let left_out = access.segment.left_out();
    let servers = &access.servers;

    // 1. Block DNS (port 53) to LAN / private / link-local destinations before
    //    any LAN permit can match.
    for network in access.segment.networks() {
        for prefix in network.prefix.without(left_out) {
            write_dns_drop(text, prefix);
        }
    }
    if !access.segment.interfaces().is_empty() {
        for range in LINK_LOCAL_V4 {
            for prefix in range.without(servers) {
                write_dns_drop(text, prefix);
            }
        }
        let v6_ranges: &[IpPrefix] = if access.ipv6_multicast {
            &LINK_LOCAL_V6
        } else {
            &LINK_LOCAL_V6[..1]
        };
        for &range in v6_ranges {
            for prefix in range.without(servers) {
                write_dns_drop(text, prefix);
            }
        }
    }
    if access.private_networks {
        for range in PRIVATE_NETWORKS {
            for prefix in range.without(servers) {
                write_dns_drop(text, prefix);
            }
        }
    }

    // 2. Outbound LAN permits.
    for network in access.segment.networks() {
        let iface = access
            .segment
            .interface_name(network.interface)
            .and_then(|name| InterfaceName::new(name).ok());
        for prefix in network.prefix.without(left_out) {
            write_lan_permit(text, "out", iface.as_ref(), prefix);
            if inbound {
                write_lan_permit(text, "in", iface.as_ref(), prefix);
            }
        }
    }

    // Link-local, broadcast and link-local multicast on each physical adapter.
    let v6_out_ranges: &[IpPrefix] = if access.ipv6_multicast {
        &LINK_LOCAL_V6
    } else {
        &LINK_LOCAL_V6[..1]
    };
    for &interface in access.segment.interfaces() {
        let iface = access
            .segment
            .interface_name(interface)
            .and_then(|name| InterfaceName::new(name).ok());
        for range in LINK_LOCAL_V4 {
            for prefix in range.without(servers) {
                write_lan_permit(text, "out", iface.as_ref(), prefix);
            }
        }
        for &range in v6_out_ranges {
            for prefix in range.without(servers) {
                write_lan_permit(text, "out", iface.as_ref(), prefix);
            }
        }
        if inbound {
            for prefix in LINK_LOCAL_V4[0].without(servers) {
                write_lan_permit(text, "in", iface.as_ref(), prefix);
            }
            for prefix in LINK_LOCAL_V6[0].without(servers) {
                write_lan_permit(text, "in", iface.as_ref(), prefix);
            }
        }
    }

    // "Private networks behind the router", on any interface.
    if access.private_networks {
        for range in PRIVATE_NETWORKS {
            for prefix in range.without(servers) {
                write_lan_permit(text, "out", None, prefix);
                if inbound {
                    write_lan_permit(text, "in", None, prefix);
                }
            }
        }
    }
}

fn write_dns_drop(text: &mut String, prefix: IpPrefix) {
    let af = af_word(prefix);
    let _ = writeln!(
        text,
        "block drop out quick {af} proto {{ tcp, udp }} to {prefix} port 53"
    );
}

fn write_lan_permit(
    text: &mut String,
    direction: &str,
    iface: Option<&InterfaceName>,
    prefix: IpPrefix,
) {
    let af = af_word(prefix);
    let addr_clause = if direction == "in" {
        format!("from {prefix}")
    } else {
        format!("to {prefix}")
    };
    match iface {
        Some(iface) => {
            let _ = writeln!(
                text,
                "pass {direction} quick on {} {af} {addr_clause} keep state",
                iface.as_str()
            );
        }
        None => {
            let _ = writeln!(text, "pass {direction} quick {af} {addr_clause} keep state");
        }
    }
}

fn af_word(prefix: IpPrefix) -> &'static str {
    if prefix.is_ipv4() { "inet" } else { "inet6" }
}

/// Classifies a left-behind `pfctl -a io.github.eoftgge.rosetun -sr` listing.
pub(crate) fn classify(listing: &str) -> LeftBehind {
    let mut has_dns_drop = false;
    for raw in listing.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("block drop out quick all") {
            return LeftBehind::KillSwitch;
        }
        if line.starts_with("block drop out quick")
            && (line.contains("port = 53") || line.contains("port = domain"))
        {
            has_dns_drop = true;
        }
    }
    if has_dns_drop {
        LeftBehind::DnsLock
    } else {
        LeftBehind::Unknown
    }
}

/// Normalizes `pfctl -sr` output for `verify_protection()` comparison.
pub(crate) fn normalized(listing: &str) -> String {
    listing
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Parses the reference token printed by `pfctl -E` (e.g. `Token : 1234567890`).
pub(crate) fn parse_enable_token(output: &str) -> Option<String> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Token")
            .and_then(|s| s.trim_start().strip_prefix(':'))
        {
            let token = rest.trim();
            if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
                return Some(token.to_owned());
            }
        }
    }
    None
}

/// Returns updated `/etc/pf.conf` content with Rosetun's anchor hook appended,
/// or `None` if the anchor is already registered.
pub(crate) fn ensure_pf_conf_anchor(existing: &str) -> Option<String> {
    let anchor_line = format!("anchor \"{ANCHOR}\"");
    let load_line = format!("load anchor \"{ANCHOR}\" from \"{ANCHOR_FILE}\"");
    if existing.lines().any(|line| line.trim() == anchor_line) {
        return None;
    }
    let mut updated = existing.to_owned();
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    let _ = writeln!(updated, "{anchor_line}");
    let _ = writeln!(updated, "{load_line}");
    Some(updated)
}

/// Removes Rosetun's anchor lines from `/etc/pf.conf`, or returns `None` if
/// neither line was present.
#[cfg_attr(
    all(target_os = "macos", not(test)),
    expect(dead_code, reason = "reserved for pf.conf cleanup")
)]
pub(crate) fn remove_pf_conf_anchor(existing: &str) -> Option<String> {
    let anchor_line = format!("anchor \"{ANCHOR}\"");
    let load_line = format!("load anchor \"{ANCHOR}\" from \"{ANCHOR_FILE}\"");
    let mut removed = false;
    let mut lines = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == anchor_line || trimmed == load_line {
            removed = true;
            continue;
        }
        lines.push(line);
    }
    if !removed {
        return None;
    }
    let mut out = lines.join("\n");
    if existing.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::lan::LanSegment;

    fn user(name: &str) -> PfUser {
        PfUser::new(name).unwrap()
    }

    #[test]
    fn validates_interface_and_user_names() {
        assert!(InterfaceName::new("utun3").is_ok());
        assert!(InterfaceName::new("en0").is_ok());
        assert!(InterfaceName::new("").is_err());
        assert!(InterfaceName::new("..").is_err());
        assert!(InterfaceName::new("utun0; drop").is_err());
        assert!(InterfaceName::new("sixteen_char_ifs").is_err());

        assert!(PfUser::new("_rosetun").is_ok());
        assert!(PfUser::new("root").is_ok());
        assert!(PfUser::new("0").is_ok());
        assert!(PfUser::new("").is_err());
        assert!(PfUser::new("root; block").is_err());
    }

    #[test]
    fn kill_switch_renders_loopback_dhcp_ndp_tunnel_engine_and_final_block() {
        let engines = user("_rosetun");
        let tunnel = InterfaceName::new("utun4").unwrap();
        let rules = render(&PfRules {
            scope: ProtectionScope::AllTraffic,
            allow_lan: false,
            lan: None,
            engines: Some(&engines),
            proxy_helper: None,
            hold: None,
            tunnel: Some(&tunnel),
            shared_proxy: None,
            lockdown: None,
        });
        assert!(rules.contains("pass quick on lo0 all\n"));
        assert!(rules.contains("pass quick on utun4 all no state\n"));
        assert!(rules.contains("pass out quick proto { tcp, udp } all user _rosetun keep state\n"));
        assert!(rules.ends_with("block drop out quick all\n"));
        assert!(!rules.contains("block drop in quick all"));
        assert_eq!(classify(&rules), LeftBehind::KillSwitch);
    }

    #[test]
    fn dns_lock_only_blocks_port_53_outside_tunnel_and_engines() {
        let engines = user("_rosetun");
        let tunnel = InterfaceName::new("utun2").unwrap();
        let rules = render(&PfRules {
            scope: ProtectionScope::DnsOnly,
            allow_lan: true,
            lan: None,
            engines: Some(&engines),
            proxy_helper: None,
            hold: None,
            tunnel: Some(&tunnel),
            shared_proxy: None,
            lockdown: None,
        });
        assert!(rules.contains("pass out quick on lo0 all\n"));
        assert!(rules.contains("pass out quick on utun2 all\n"));
        assert!(rules.contains(
            "pass out quick proto { tcp, udp } to any port 53 user _rosetun keep state\n"
        ));
        assert!(rules.contains("block drop out quick proto { tcp, udp } to any port 53\n"));
        assert!(!rules.contains("block drop out quick all"));
        let pfctl_listing =
            "pass out quick on lo0 all\nblock drop out quick proto tcp from any to any port = 53\n";
        assert_eq!(classify(pfctl_listing), LeftBehind::DnsLock);
    }

    #[test]
    fn lan_blocks_dns_before_permitting_segment_and_excludes_vpn_server() {
        let lan_prefix = IpPrefix::v4([192, 168, 1, 0], 24);
        let server: IpAddr = "192.168.1.10".parse().unwrap();
        let segment = LanSegment::named_for_tests("en0", &[lan_prefix]).leaving_out(&[server]);
        let access = LanAccess {
            segment,
            private_networks: false,
            ipv6_multicast: false,
            servers: vec![server],
        };
        let rules = render(&PfRules {
            scope: ProtectionScope::AllTraffic,
            allow_lan: true,
            lan: Some(&access),
            engines: None,
            proxy_helper: None,
            hold: None,
            tunnel: None,
            shared_proxy: None,
            lockdown: None,
        });
        let dns_drop_pos = rules
            .find("block drop out quick inet proto { tcp, udp } to ")
            .expect("LAN DNS drop");
        let lan_permit_pos = rules
            .find("pass out quick on en0 inet to ")
            .expect("LAN permit");
        assert!(
            dns_drop_pos < lan_permit_pos,
            "DNS drop must precede LAN permit:\n{rules}"
        );
        assert!(
            !rules.contains("to 192.168.1.0/24 "),
            "VPN server inside LAN must be carved out:\n{rules}"
        );
    }

    #[test]
    fn lockdown_blocks_inbound_and_allows_helper_dns_only_without_session() {
        let helper = user("root");
        let rules = render(&PfRules {
            scope: ProtectionScope::DnsOnly,
            allow_lan: false,
            lan: None,
            engines: None,
            proxy_helper: None,
            hold: None,
            tunnel: None,
            shared_proxy: None,
            lockdown: Some(PfLockdown {
                lan: false,
                helper: Some(&helper),
            }),
        });
        assert!(
            rules.contains("pass out quick proto { tcp, udp } to any port 53 user root keep state")
        );
        assert!(rules.contains("block drop out quick all\n"));
        assert!(rules.contains("block drop in quick all\n"));
    }

    #[test]
    fn shared_proxy_permits_segment_and_blocks_other_inbound() {
        let lan_prefix = IpPrefix::v4([192, 168, 50, 0], 24);
        let segment = LanSegment::named_for_tests("en0", &[lan_prefix]);
        let access = LanAccess {
            segment,
            private_networks: false,
            ipv6_multicast: false,
            servers: Vec::new(),
        };
        let rules = render(&PfRules {
            scope: ProtectionScope::SharedProxy,
            allow_lan: false,
            lan: Some(&access),
            engines: None,
            proxy_helper: None,
            hold: None,
            tunnel: None,
            shared_proxy: Some(10808),
            lockdown: None,
        });
        assert!(rules.contains(
            "pass in quick on en0 inet proto tcp from 192.168.50.0/24 to any port 10808 keep state"
        ));
        assert!(rules.contains("block drop in quick proto tcp to any port 10808\n"));
        assert!(!rules.contains("block drop out quick all"));
    }

    #[test]
    fn parses_pfctl_enable_token() {
        let out = "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 9876543210987654321\n";
        assert_eq!(
            parse_enable_token(out).as_deref(),
            Some("9876543210987654321")
        );
        assert_eq!(parse_enable_token("pf already enabled\n"), None);
    }

    #[test]
    fn pf_conf_anchor_add_and_remove_are_idempotent() {
        let base = "scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n";
        let added = ensure_pf_conf_anchor(base).expect("should append anchor");
        assert!(added.contains(&format!("anchor \"{ANCHOR}\"")));
        assert!(added.contains(&format!("load anchor \"{ANCHOR}\" from \"{ANCHOR_FILE}\"")));
        assert!(ensure_pf_conf_anchor(&added).is_none());
        let restored = remove_pf_conf_anchor(&added).expect("should remove anchor");
        assert_eq!(restored, base);
        assert!(remove_pf_conf_anchor(&restored).is_none());
    }

    #[test]
    fn normalizes_pfctl_listings_for_verification() {
        let raw = "\n  pass quick on lo0 all  \n\n  block drop out quick all\n";
        assert_eq!(
            normalized(raw),
            "pass quick on lo0 all\nblock drop out quick all"
        );
    }
}

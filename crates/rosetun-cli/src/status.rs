//! `rosetun status`.

use std::process::ExitCode;

use rosetun_config::{
    ConnectionMode, ConnectionState, FailureKind, InstalledProtection, NodeId, ProtectionState,
    RequestedProtection, Rule, Status,
};
use rosetun_core::{LanAccess, terminal_text};
use rosetun_ipc::{ClientError, ErrorCode, HelperClient};

use crate::service::{local_result, report_helper_error};

pub(crate) fn run(client: &mut HelperClient, json: bool) -> ExitCode {
    if json {
        status_json(client)
    } else {
        status(client)
    }
}

fn status_has_no_network(status: &Status) -> bool {
    match &status.state {
        ConnectionState::Failed { failure_kind, .. }
        | ConnectionState::FailedProtected { failure_kind, .. } => {
            *failure_kind == Some(FailureKind::NoNetwork)
        }
        ConnectionState::Reconnecting => {
            status.reconnect_failure_kind == Some(FailureKind::NoNetwork)
        }
        _ => false,
    }
}

/// What protects the computer now, for `rosetun status`.
fn protection_lines(protection: &ProtectionState) -> Vec<String> {
    let installed = match protection.installed {
        InstalledProtection::None => "none",
        InstalledProtection::DnsLock => "DNS lock",
        InstalledProtection::SharedProxyPort => "shared proxy port limited to local networks",
        InstalledProtection::KillSwitch => "kill switch",
        InstalledProtection::Lockdown => "Lockdown",
        InstalledProtection::HoldAfterUpgrade => "network held closed after an upgrade",
        InstalledProtection::HoldAfterCrash => "network held closed after a service crash",
    };
    let mut lines = vec![format!("protection: {installed}")];
    if let Some(unmet) = protection.unmet() {
        let requested = match protection.requested {
            RequestedProtection::KillSwitch => "kill switch",
            RequestedProtection::DnsLock | RequestedProtection::None => "DNS lock",
        };
        lines.push(format!("protection missing: {requested}: {}", unmet.reason));
    }
    if protection.connection_mode == Some(ConnectionMode::SystemProxy) {
        lines.push(
            "connection mode: system proxy (programs that ignore it are not in the tunnel)"
                .to_owned(),
        );
    }
    if protection.check_failed {
        lines.push("firewall rules: cannot be checked or put back".to_owned());
    }
    if let Some(restored) = protection.restored_unix {
        lines.push(format!(
            "firewall rules: another program changed them; put back (unix time {restored})"
        ));
    }
    if protection.installed != InstalledProtection::None {
        lines.push(format!(
            "if the service crashes: {}",
            if protection.survives_service_crash {
                "this stays in place"
            } else {
                "this goes with it"
            }
        ));
    }
    lines
}

fn status_json(client: &mut HelperClient) -> ExitCode {
    match client.status() {
        Ok(status) => match serde_json::to_string(&status) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(error) => local_result(Err(error.to_string())),
        },
        Err(error) => {
            report_helper_error(&error, "failed to get status");
            ExitCode::FAILURE
        }
    }
}

fn network_lines(status: &Status) -> Vec<String> {
    let mut lines = vec![format!(
        "LAN policy: {}",
        LanAccess::new(status.allow_lan, status.private_networks).as_str()
    )];
    if status.protection.connection_mode == Some(ConnectionMode::Tun) {
        lines.push("connection mode: tun".to_owned());
    }
    if let Some(port) = status.running_local_proxy() {
        lines.push(format!("local proxy port: {port}"));
    }
    if status.virtual_networks {
        lines.push("virtual networks: enabled".to_owned());
    }
    if !status.server_ports.is_empty() {
        let ports = status
            .server_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("inbound TCP ports (IPv4): {ports}"));
    } else if cfg!(windows) && status.lockdown {
        lines.push("inbound TCP ports (IPv4): off".to_owned());
    }
    lines
}

fn status(client: &mut HelperClient) -> ExitCode {
    let result = client.status().and_then(|status| {
        temporary_rules_status(client.temporary_rules())
            .map(|temporary_count| (status, temporary_count))
    });
    match result {
        Ok((status, temporary_count)) => {
            println!("state: {:?}", status.state);
            if status_has_no_network(&status) {
                println!("network: no network");
            }
            println!("temporary rules: {temporary_count}");
            println!("lockdown: {}", if status.lockdown { "on" } else { "off" });
            if status.bypass_detected {
                println!("warning: a route bypasses VPN; turn on the kill switch");
            }
            if status.tunnel_dns_unregistered {
                println!("warning: the tunnel DNS is missing from systemd-resolved");
            }
            for line in network_lines(&status)
                .into_iter()
                .chain(protection_lines(&status.protection))
            {
                println!("{line}");
            }
            if status.upgrade_hold {
                println!("network: held closed (rosetun policy open opens it)");
            }
            println!(
                "node: {}",
                terminal_text(status.node.as_ref().map_or("none", NodeId::as_str))
            );
            println!("engine:      {:?}", status.engine);
            println!(
                "traffic: up {} B/s down {} B/s",
                status.traffic.up_bps, status.traffic.down_bps
            );
            println!(
                "total:   up {} B down {} B",
                status.traffic.up_total, status.traffic.down_total
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_helper_error(&error, "failed to get status");
            ExitCode::FAILURE
        }
    }
}

fn temporary_rules_status(result: Result<Vec<Rule>, ClientError>) -> Result<String, ClientError> {
    match result {
        Ok(rules) => Ok(rules.len().to_string()),
        Err(ClientError::Helper(helper)) if helper.code == ErrorCode::Busy => {
            Ok("unavailable while the service is busy".to_owned())
        }
        Err(ClientError::Helper(helper)) if helper.code == ErrorCode::AccessDenied => {
            Ok("unavailable for another account".to_owned())
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use rosetun_config::ProtectionShortfallCode;
    use rosetun_ipc::HelperError;

    use super::*;

    #[test]
    fn status_names_the_missing_protection_only_while_it_is_missing() {
        let missing = ProtectionState {
            requested: RequestedProtection::DnsLock,
            shortfall: Some(ProtectionShortfallCode::FirewallRefused.into()),
            ..ProtectionState::default()
        };
        assert_eq!(
            protection_lines(&missing),
            [
                "protection: none",
                "protection missing: DNS lock: the firewall refused the rules"
            ]
        );
        let kill_switch = ProtectionState {
            installed: InstalledProtection::KillSwitch,
            requested: RequestedProtection::DnsLock,
            shortfall: Some(ProtectionShortfallCode::FirewallRefused.into()),
            survives_service_crash: false,
            ..ProtectionState::default()
        };
        assert_eq!(
            protection_lines(&kill_switch),
            [
                "protection: kill switch",
                "if the service crashes: this goes with it"
            ]
        );
    }

    #[test]
    fn status_says_when_the_rules_were_put_back_or_cannot_be() {
        let lines = protection_lines(&ProtectionState {
            restored_unix: Some(1_700_000_000),
            check_failed: true,
            ..ProtectionState::default()
        });
        assert!(
            lines
                .iter()
                .any(|line| line.contains("put back (unix time 1700000000)"))
        );
        assert!(lines.iter().any(|line| line.contains("cannot be checked")));
    }

    #[test]
    fn status_says_the_proxy_mode_leaves_programs_out() {
        let lines = protection_lines(&ProtectionState {
            connection_mode: Some(ConnectionMode::SystemProxy),
            ..ProtectionState::default()
        });
        assert!(lines.iter().any(|line| line.contains("system proxy")));
    }

    #[test]
    fn status_labels_missing_network_on_failure_and_while_waiting() {
        for state in [
            ConnectionState::Failed {
                reason: "no route".into(),
                failure_kind: Some(FailureKind::NoNetwork),
            },
            ConnectionState::FailedProtected {
                reason: "no route".into(),
                failure_kind: Some(FailureKind::NoNetwork),
            },
        ] {
            assert!(status_has_no_network(&Status {
                state,
                ..Status::default()
            }));
        }
        assert!(status_has_no_network(&Status {
            state: ConnectionState::Reconnecting,
            reconnect_failure_kind: Some(FailureKind::NoNetwork),
            ..Status::default()
        }));
        assert!(!status_has_no_network(&Status {
            state: ConnectionState::Failed {
                reason: "server".into(),
                failure_kind: Some(FailureKind::ServerUnreachable),
            },
            ..Status::default()
        }));
    }

    #[test]
    fn status_hides_temporary_rules_when_busy_or_denied() {
        assert_eq!(temporary_rules_status(Ok(Vec::new())).unwrap(), "0");
        assert_eq!(
            temporary_rules_status(Err(ClientError::Helper(HelperError::new(
                ErrorCode::Busy,
                "another tunnel operation is in progress",
            ))))
            .unwrap(),
            "unavailable while the service is busy"
        );
        assert_eq!(
            temporary_rules_status(Err(ClientError::Helper(HelperError::new(
                ErrorCode::AccessDenied,
                "another account",
            ))))
            .unwrap(),
            "unavailable for another account"
        );
        assert!(matches!(
            temporary_rules_status(Err(ClientError::Helper(HelperError::new(
                ErrorCode::InvalidState,
                "no session",
            )))),
            Err(ClientError::Helper(_))
        ));
        assert!(matches!(
            temporary_rules_status(Err(ClientError::Closed)),
            Err(ClientError::Closed)
        ));
    }

    #[test]
    fn network_status_lists_runtime_ports_and_lan_policy() {
        let status = Status {
            state: ConnectionState::Connected,
            lockdown: true,
            allow_lan: true,
            private_networks: true,
            server_ports: vec![8080, 25565],
            local_proxy_port: Some(10808),
            ..Default::default()
        };
        let lines = network_lines(&status);
        assert!(lines.iter().any(|line| line == "LAN policy: private"));
        assert!(lines.iter().any(|line| line.contains("8080, 25565")));
        assert!(lines.iter().any(|line| line.contains("10808")));
        let json = serde_json::to_value(status).unwrap();
        assert_eq!(json["server_ports"], serde_json::json!([8080, 25565]));
    }
}

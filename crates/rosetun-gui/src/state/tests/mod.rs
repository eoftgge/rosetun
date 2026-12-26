use super::*;
use std::collections::BTreeMap;
use std::time::Duration;

use rosetun_config::{
    ConnectionState, DelayMode, DomainMatch, FailureKind, Node, NodeId, Outbound, ProcessMatch,
    ProtectionCapabilities, Rule, RuleMatcher, RuleSet, Selection, VlessParams,
};
use rosetun_core::{
    AddFromUrlError, FetchError, ParseError, Ping, Release, RemoveSubscriptionError, RuleSetError,
    StoreError, UpdateCheckError, UpdateReport, UpdateSubscriptionError,
};
use rosetun_ipc::{ConnectRequestError, ErrorCode, HelperError, ProbeOutcome, ProbeResult};
use rosetun_processes::RunningProcess;

use crate::actions::PrimaryAction;
use crate::errors;
use crate::rules::ProcessMatchMode;
use crate::worker::{HelperCommandError, LockdownChange};

fn main_delay(proxy: ProbeOutcome) -> rosetun_ipc::TunnelDelays {
    rosetun_ipc::TunnelDelays {
        proxy,
        exits: Vec::new(),
    }
}

fn report() -> UpdateReport {
    UpdateReport {
        added: 2,
        removed: 1,
        retained: 3,
        selection_cleared: true,
        skipped: BTreeMap::new(),
        unsupported_protocols: Default::default(),
        notices: vec![],
        routing: None,
    }
}

fn subscription(id: &str) -> rosetun_config::Subscription {
    rosetun_config::Subscription {
        id: SubscriptionId::new(id),
        name: "Provider".into(),
        url: "https://example.com/secret-path".into(),
        nodes: vec![],
        auto_update: false,
        updated_at_unix: None,
        user_agent: None,
        send_hwid: true,
        hwid_scope: rosetun_config::HwidScope::Machine,
        info: None,
        update_interval_hours: None,
        support_url: None,
        web_page_url: None,
        announce: None,
        notices: vec![],
        unknown_options: Vec::new(),
        favorites: Vec::new(),
        via: None,
    }
}

fn rule_set(id: &str) -> RuleSet {
    let mut set = RuleSet::new(RuleSetId::new(id), id, RuleTarget::Proxy);
    for (index, domain) in ["first.example", "second.example", "third.example"]
        .into_iter()
        .enumerate()
    {
        set.rules.push(Rule {
            id: RuleId::new(index.to_string()),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Exact(domain.into())),
            target: RuleTarget::Proxy,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        });
    }
    set
}

fn state_with_subscriptions() -> State {
    State {
        config_ready: true,
        config: AppConfig {
            subscriptions: ["1", "2", "3"].map(subscription).to_vec(),
            ..AppConfig::default()
        },
        ..State::default()
    }
}

fn state_with_rules() -> State {
    State {
        config_ready: true,
        config: AppConfig {
            rule_sets: vec![rule_set("1"), rule_set("2")],
            active_rule_set: Some(RuleSetId::new("2")),
            ..AppConfig::default()
        },
        ..State::default()
    }
}

fn state_for_auto_connect() -> State {
    let mut provider = subscription("1");
    provider.nodes.push(Node {
        id: NodeId::new("node"),
        name: "Test".into(),
        server: "127.0.0.1".into(),
        port: 443,
        outbound: Outbound::Vless(VlessParams {
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            flow: None,
        }),
        stream: Default::default(),
        raw: None,
    });
    let mut config = AppConfig::default();
    config.subscriptions.push(provider);
    config.active = Some(Selection {
        subscription: SubscriptionId::new("1"),
        node: NodeId::new("node"),
    });
    config.interface.connect_on_start = true;
    State {
        config,
        config_ready: true,
        helper_available: true,
        ..State::default()
    }
}

fn exit_info(ip: &str) -> rosetun_core::ExitInfo {
    rosetun_core::ExitInfo {
        ip: ip.parse().unwrap(),
        country: Some("NL".into()),
    }
}

fn connected_state_for_apply() -> State {
    let mut state = state_for_auto_connect();
    state.config.rule_sets.push(rule_set("1"));
    state.config.active_rule_set = Some(RuleSetId::new("1"));
    let request = ConnectRequest::from_config(&state.config).unwrap();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request)),
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            since_unix: Some(now_unix().saturating_sub(30)),
            ..Status::default()
        }),
    ));
    state
}

fn temporary_rule(id: &str, domain: &str) -> Rule {
    Rule {
        id: RuleId::new(id),
        enabled: true,
        matcher: RuleMatcher::Domain(DomainMatch::Exact(domain.into())),
        target: RuleTarget::Direct,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    }
}

fn temporary_dialog(state: &mut State, domain: &str) {
    let id = RuleSetId::new("1");
    state.rules.screen.selected_set = Some(id.clone());
    let mut dialog = AddRuleDialog::new(id);
    dialog.kind = RuleInputKind::Address;
    dialog.set_addresses(domain);
    dialog.subdomains = false;
    dialog.target = RuleDestination::Direct;
    dialog.temporary_only = true;
    state.rules.screen.add = Some(dialog);
}

fn complete_applied_restore(state: &mut State) -> AppliedSnapshot {
    let Some(Job::Session(SessionJob::RestoreApplied(snapshot))) = state.take_restore() else {
        panic!("failed apply must restore the running configuration");
    };
    let failed = AppliedSnapshot::from_config(&state.config);
    let mut restored = state.config.clone();
    if let Some(set) = snapshot.rule_set {
        if let Some(current) = restored.rule_sets.iter_mut().find(|item| item.id == set.id) {
            *current = set.clone();
        } else {
            restored.rule_sets.push(set.clone());
        }
        restored.active_rule_set = Some(set.id);
    } else {
        restored.active_rule_set = None;
    }
    restored.settings.dns = snapshot.dns;
    restored.exits = snapshot.exits;
    state.reduce(WorkerEvent::Config {
        generation: state.config_generation + 1,
        config: restored,
    });
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::RestoreApplied(Ok(failed.clone())),
    ));
    failed
}

mod connection;
mod exits;
mod lists;
mod protection;
mod qr;
#[cfg(any(windows, target_os = "linux"))]
mod quit;
mod recent;
mod route_reason;
mod rule_check;
mod rule_history;
mod rules;
mod schedule;
mod session;
mod settings;
mod startup;
mod subscriptions;
mod system_checks;
mod traffic;
mod updates;

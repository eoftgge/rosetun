//! What the clients check before they save or send a change. The app and the
//! CLI both ask here, so neither accepts what the other refuses.

use rosetun_config::{
    AppConfig, ConnectionMode, ConnectionState, Exit, ExitId, ExitTarget, ProtectionCapabilities,
    Rule, RuleMatcher, Settings, XrayUse,
};
use rosetun_ipc::{ConnectRequest, ExtraNode, MAX_EXTRA_NODES};

use crate::{SettingsError, Store, resolve_exits};

/// Why a change is refused before anything is saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChangeRefusal {
    #[error("rules by program are unavailable in proxy mode; turn them off first")]
    ProgramRules,
    #[error("the kill switch is not available on this system")]
    KillSwitchUnavailable,
    #[error("Lockdown is on and replaces the kill switch; turn Lockdown off first")]
    LockdownActive,
    #[error("TLS fragmentation needs Xray; set xray to auto or always first")]
    XrayOff,
    #[error("disconnect before resetting the settings")]
    SessionActive,
}

fn matcher_has_process(matcher: &RuleMatcher) -> bool {
    match matcher {
        RuleMatcher::Process(_) => true,
        RuleMatcher::Group { items, .. } => items.iter().any(matcher_has_process),
        RuleMatcher::Port { .. }
        | RuleMatcher::Domain(_)
        | RuleMatcher::IpCidr(_)
        | RuleMatcher::List { .. } => false,
    }
}

/// Proxy mode cannot tell which program connects, so the service refuses a
/// session with rules by program.
pub fn check_connection_mode(
    config: &AppConfig,
    temporary: &[Rule],
    mode: ConnectionMode,
) -> Result<(), ChangeRefusal> {
    let by_program = |rule: &Rule| rule.enabled && matcher_has_process(&rule.matcher);
    let blocked = mode == ConnectionMode::SystemProxy
        && (config
            .active_rules()
            .is_some_and(|set| set.rules.iter().any(by_program))
            || temporary.iter().any(by_program));
    if blocked {
        Err(ChangeRefusal::ProgramRules)
    } else {
        Ok(())
    }
}

/// `protection` is `None` until the service has said what it can give.
pub fn check_kill_switch(
    protection: Option<ProtectionCapabilities>,
    lockdown: bool,
) -> Result<(), ChangeRefusal> {
    if protection.is_some_and(|protection| !protection.kill_switch) {
        Err(ChangeRefusal::KillSwitchUnavailable)
    } else if lockdown {
        Err(ChangeRefusal::LockdownActive)
    } else {
        Ok(())
    }
}

/// In proxy mode the kill switch cuts off every program that ignores the
/// proxy, connected or not: that is worth a question first.
pub fn kill_switch_needs_confirmation(settings: &Settings, enabled: bool) -> bool {
    enabled && settings.connection_mode == ConnectionMode::SystemProxy
}

pub fn check_tls_fragment(settings: &Settings) -> Result<(), ChangeRefusal> {
    if settings.xray == XrayUse::Off {
        Err(ChangeRefusal::XrayOff)
    } else {
        Ok(())
    }
}

/// `state` is `None` when the service does not answer: then no session runs.
pub fn check_settings_reset(state: Option<&ConnectionState>) -> Result<(), ChangeRefusal> {
    match state {
        None | Some(ConnectionState::Disconnected | ConnectionState::Failed { .. }) => Ok(()),
        Some(_) => Err(ChangeRefusal::SessionActive),
    }
}

/// "Local network" and "Private networks behind the router" as one choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanAccess {
    Off,
    On,
    Private,
}

impl LanAccess {
    pub const ALL: [Self; 3] = [Self::Off, Self::On, Self::Private];

    pub const fn new(allow_lan: bool, private_networks: bool) -> Self {
        match (allow_lan, private_networks) {
            (false, _) => Self::Off,
            (true, false) => Self::On,
            (true, true) => Self::Private,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Private => "private",
        }
    }

    pub const fn allow_lan(self) -> bool {
        !matches!(self, Self::Off)
    }

    pub const fn private_networks(self) -> bool {
        matches!(self, Self::Private)
    }
}

/// Saves both flags in one step. `Off` keeps the choice about private
/// networks, as the app's switch does: it counts again once the local
/// network is allowed.
pub fn set_lan_access(store: &Store, access: LanAccess) -> Result<(), SettingsError> {
    store.modify(|config| {
        config.settings.allow_lan = access.allow_lan();
        if access.allow_lan() {
            config.settings.private_networks = access.private_networks();
        }
        Ok(())
    })
}

pub fn exits_full(config: &AppConfig) -> bool {
    config.exits.len() >= MAX_EXTRA_NODES
}

/// Uses the IPC contract for every resolved path, including children of an edited A.
pub fn exit_path_supported(
    config: &AppConfig,
    editing: Option<&ExitId>,
    target: &ExitTarget,
    via: Option<&ExitId>,
) -> bool {
    let mut draft = config.clone();
    if let Some(id) = editing {
        let Some(exit) = draft.exits.iter_mut().find(|exit| &exit.id == id) else {
            return false;
        };
        exit.target = target.clone();
        exit.via = via.cloned();
    } else {
        let mut id = String::from("draft");
        while draft.exits.iter().any(|exit| exit.id.as_str() == id) {
            id.push('_');
        }
        draft.exits.push(Exit {
            id: ExitId::new(id),
            name: String::from("Draft"),
            target: target.clone(),
            via: via.cloned(),
        });
    }
    if !draft.exits.iter().any(|exit| exit.via.is_some())
        && !draft.subscriptions.iter().any(|sub| sub.via.is_some())
    {
        return true;
    }
    if draft.validate().is_err() {
        return false;
    }
    let resolved = resolve_exits(&draft.exits, &draft.subscriptions, &[], &[]);
    let mut extra_nodes = Vec::new();
    for exit in &draft.exits {
        let involved = exit.via.is_some()
            || draft
                .exits
                .iter()
                .any(|child| child.via.as_ref() == Some(&exit.id));
        let selection = resolved
            .iter()
            .find(|(id, _)| id == &exit.id)
            .and_then(|(_, selection)| selection.as_ref());
        if !involved
            && !selection
                .and_then(|s| draft.node_at(s))
                .is_some_and(|(sub, _)| sub.via.is_some())
        {
            continue;
        }
        let Some(selection) = selection else {
            return false;
        };
        let Some((_, node)) = draft.node_at(selection) else {
            return false;
        };
        extra_nodes.push(ExtraNode {
            exit: exit.id.clone(),
            via: exit.via.clone(),
            selection: selection.clone(),
            node: node.clone(),
        });
    }
    let Some(first) = extra_nodes.first() else {
        return true;
    };
    let mut request = ConnectRequest {
        selection: first.selection.clone(),
        node: first.node.clone(),
        primary_via: None,
        rule_set: rosetun_config::RuleSet::new(
            rosetun_config::RuleSetId::new("draft"),
            "Draft",
            rosetun_config::RuleTarget::Proxy,
        ),
        extra_nodes,
        temporary_rules: Vec::new(),
        lists: Vec::new(),
        settings: draft.settings.clone(),
        rule_groups: Vec::new(),
    };
    request.inherit_proxy_paths(&draft).is_ok()
}

#[cfg(test)]
mod tests {
    use rosetun_config::{ProcessMatch, RuleId, RuleSet, RuleSetId, RuleTarget};

    use super::*;

    fn rule(matcher: RuleMatcher, enabled: bool) -> Rule {
        Rule {
            id: RuleId::new("1"),
            enabled,
            matcher,
            target: RuleTarget::Direct,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        }
    }

    fn program() -> RuleMatcher {
        RuleMatcher::Process(ProcessMatch::Name("example.exe".into()))
    }

    fn config_with(rule: Rule) -> AppConfig {
        let mut set = RuleSet::new(RuleSetId::new("set"), "Set", RuleTarget::Proxy);
        set.rules.push(rule);
        AppConfig {
            active_rule_set: Some(set.id.clone()),
            rule_sets: vec![set],
            ..AppConfig::default()
        }
    }

    #[test]
    fn proxy_mode_is_refused_while_a_rule_by_program_is_on() {
        let proxy = ConnectionMode::SystemProxy;
        let group = RuleMatcher::Group {
            name: "Group".into(),
            items: vec![program()],
        };
        for matcher in [program(), group] {
            let config = config_with(rule(matcher.clone(), true));
            assert_eq!(
                check_connection_mode(&config, &[], proxy),
                Err(ChangeRefusal::ProgramRules)
            );
            assert_eq!(
                check_connection_mode(&config, &[], ConnectionMode::Tun),
                Ok(())
            );
            let off = config_with(rule(matcher.clone(), false));
            assert_eq!(check_connection_mode(&off, &[], proxy), Ok(()));
            assert_eq!(
                check_connection_mode(&off, &[rule(matcher, true)], proxy),
                Err(ChangeRefusal::ProgramRules)
            );
        }
    }

    #[test]
    fn the_kill_switch_waits_for_lockdown_and_needs_the_service_to_have_it() {
        let available = ProtectionCapabilities {
            kill_switch: true,
            lockdown: true,
        };
        assert_eq!(check_kill_switch(None, false), Ok(()));
        assert_eq!(check_kill_switch(Some(available), false), Ok(()));
        assert_eq!(
            check_kill_switch(Some(available), true),
            Err(ChangeRefusal::LockdownActive)
        );
        assert_eq!(
            check_kill_switch(Some(ProtectionCapabilities::default()), false),
            Err(ChangeRefusal::KillSwitchUnavailable)
        );
    }

    #[test]
    fn settings_are_reset_only_without_a_session() {
        assert_eq!(check_settings_reset(None), Ok(()));
        assert_eq!(
            check_settings_reset(Some(&ConnectionState::Disconnected)),
            Ok(())
        );
        for state in [ConnectionState::Connected, ConnectionState::Reconnecting] {
            assert_eq!(
                check_settings_reset(Some(&state)),
                Err(ChangeRefusal::SessionActive)
            );
        }
    }

    #[test]
    fn turning_the_local_network_off_keeps_the_choice_about_private_networks() {
        let path =
            std::env::temp_dir().join(format!("rosetun-lan-access-{}.json", std::process::id()));
        let store = Store::at(&path);
        for (access, saved) in [
            (LanAccess::Private, (true, true)),
            (LanAccess::Off, (false, true)),
            (LanAccess::On, (true, false)),
            (LanAccess::Off, (false, false)),
        ] {
            set_lan_access(&store, access).unwrap();
            let settings = store.load().unwrap().settings;
            assert_eq!((settings.allow_lan, settings.private_networks), saved);
            assert_eq!(LanAccess::new(saved.0, saved.1), access);
        }
        let _ = std::fs::remove_file(&path);
    }
}

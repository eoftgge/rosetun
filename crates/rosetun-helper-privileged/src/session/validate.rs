use std::collections::HashSet;

use rosetun_config::{
    ConnectionMode, EngineKind, LocalProxySettings, RuleMatcher, RuleSet, RuleTarget, list_tag,
};
use rosetun_ipc::{ConnectRequest, ErrorCode, HelperError, MAX_EXTRA_NODES, MAX_TEMPORARY_RULES};

use crate::list_store::{valid_hash, valid_tag};

pub(super) fn validate_tun_name(name: &str) -> Result<(), HelperError> {
    if !(1..=64).contains(&name.len())
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'_' | b'.' | b'-'))
    {
        return Err(HelperError::new(
            ErrorCode::InvalidState,
            "TUN name must contain 1 to 64 characters from [A-Za-z0-9 _.-]",
        ));
    }
    Ok(())
}

pub(super) fn native_tun_requested(request: &ConnectRequest) -> bool {
    request.settings.connection_mode == ConnectionMode::Tun
}

/// Whether an enabled rule needs to know which program owns a connection.
pub(super) fn looks_at_programs(rules: &RuleSet) -> bool {
    rules
        .enabled()
        .any(|rule| matches!(rule.matcher, RuleMatcher::Process(_)))
}

pub(super) fn validate_request(request: &ConnectRequest) -> Result<(), HelperError> {
    if native_tun_requested(request)
        && !cfg!(any(
            target_os = "linux",
            target_os = "macos",
            all(
                windows,
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        ))
    {
        return Err(HelperError::new(
            ErrorCode::ProtectionUnavailable,
            "native TUN is unavailable on this platform",
        ));
    }
    for node in std::iter::once(&request.node)
        .chain(request.primary_via.iter())
        .chain(request.extra_nodes.iter().map(|extra| &extra.node))
    {
        node.validate_proxy()
            .map_err(|message| HelperError::new(ErrorCode::InvalidRequest, message))?;
    }
    validate_tun_name(&request.settings.tun.name)?;
    if !LocalProxySettings::port_is_valid(request.settings.local_proxy.port) {
        return Err(HelperError::new(
            ErrorCode::InvalidRequest,
            "the local proxy port is outside the allowed range",
        ));
    }
    if request
        .rule_set
        .rules
        .iter()
        .any(|rule| matches!(rule.matcher, RuleMatcher::Group { .. }))
    {
        return Err(HelperError::new(
            ErrorCode::UnsupportedRules,
            "rule set contains a group; expand groups before sending the request",
        ));
    }
    if request.temporary_rules.len() > MAX_TEMPORARY_RULES
        || request
            .temporary_rules
            .iter()
            .any(|rule| matches!(rule.matcher, RuleMatcher::Group { .. }))
    {
        return Err(HelperError::new(
            ErrorCode::UnsupportedRules,
            "temporary rules exceed the limit or contain a group",
        ));
    }
    if request.lists.len() > MAX_TEMPORARY_RULES {
        return Err(HelperError::new(
            ErrorCode::InvalidState,
            "too many list references",
        ));
    }
    if request.extra_nodes.len() > MAX_EXTRA_NODES {
        return Err(HelperError::new(
            ErrorCode::InvalidRequest,
            "too many extra nodes",
        ));
    }
    let mut exits = HashSet::new();
    if request
        .extra_nodes
        .iter()
        .any(|extra| !exits.insert(&extra.exit))
    {
        return Err(HelperError::new(
            ErrorCode::InvalidRequest,
            "duplicate extra node for an exit",
        ));
    }
    for extra in &request.extra_nodes {
        if let Some(via) = &extra.via {
            let parent = request.extra_nodes.iter().find(|entry| &entry.exit == via);
            if via == &extra.exit || parent.is_none_or(|entry| entry.via.is_some()) {
                return Err(HelperError::new(
                    ErrorCode::InvalidRequest,
                    "invalid exit dependency graph",
                ));
            }
        }
    }
    request
        .validate_exit_chains()
        .map_err(|error| HelperError::new(ErrorCode::UnsupportedRules, error.to_string()))?;
    let rules = request.effective_rule_set();
    if rules.enabled().any(|rule| {
        rule.target == RuleTarget::Exit && rule.exit.as_ref().is_none_or(|id| !exits.contains(id))
    }) {
        return Err(HelperError::new(
            ErrorCode::InvalidRequest,
            "exit rule has no matching extra node",
        ));
    }
    if request.settings.engine != EngineKind::SingBox
        && rules
            .enabled()
            .any(|rule| matches!(rule.matcher, RuleMatcher::List { .. }))
    {
        return Err(HelperError::new(
            ErrorCode::UnsupportedRules,
            "engine does not support list rules",
        ));
    }
    let expected: HashSet<_> = rules
        .enabled()
        .filter_map(|rule| match &rule.matcher {
            RuleMatcher::List { list, category } => Some(list_tag(list, category.as_deref())),
            _ => None,
        })
        .collect();
    let mut tags = HashSet::new();
    for reference in &request.lists {
        if !valid_tag(&reference.tag) || !valid_hash(&reference.sha256) {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "invalid list reference",
            ));
        }
        if !expected.contains(&reference.tag) || !tags.insert(&reference.tag) {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "unexpected or duplicate list reference",
            ));
        }
    }
    if tags.len() != expected.len() {
        return Err(HelperError::new(
            ErrorCode::ListMissing,
            "a list rule does not have exactly one matching reference",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rosetun_config::{
        DomainMatch, ExitId, FlowPriority, ProcessMatch, Rule, RuleId, RuleSetId,
    };

    use super::*;

    fn looks(rules: Vec<Rule>) -> bool {
        let mut set = RuleSet::new(RuleSetId::new("rules"), "rules", RuleTarget::Proxy);
        set.rules = rules;
        looks_at_programs(&set)
    }

    fn rule(enabled: bool, matcher: RuleMatcher) -> Rule {
        Rule {
            id: RuleId::new("rule"),
            enabled,
            matcher,
            target: RuleTarget::Direct,
            exit: None,
            priority: FlowPriority::Normal,
        }
    }

    #[test]
    fn only_enabled_rules_by_program_look_at_programs() {
        let name = || RuleMatcher::Process(ProcessMatch::Name("app".to_owned()));
        let path = RuleMatcher::Process(ProcessMatch::Path("/opt/example/app".into()));
        let site = RuleMatcher::Domain(DomainMatch::Exact("example.com".to_owned()));
        assert!(!looks(Vec::new()));
        assert!(!looks(vec![rule(true, site)]));
        assert!(!looks(vec![rule(false, name())]));
        assert!(looks(vec![rule(true, name())]));
        assert!(looks(vec![rule(true, path)]));
        let mut exit = rule(true, name());
        exit.target = RuleTarget::Exit;
        exit.exit = Some(ExitId::new("exit"));
        assert!(looks(vec![exit]));
    }
}

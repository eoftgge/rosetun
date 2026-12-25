//! `rosetun rule temporary`: rules of the running session alone. A change applies at once,
//! as in the app, and leaves saved changes that wait for `rosetun apply` out of the session.

use std::process::ExitCode;

use rosetun_config::{
    AppConfig, ConnectionState, DomainMatch, ProcessMatch, Rule, RuleMatcher, RuleTarget,
};
use rosetun_core::{PreparedConnection, RuleDestination, Store, terminal_text};
use rosetun_ipc::{ConnectRequest, HelperClient, KeptRule, SessionInputs, TemporaryUpdate};

use crate::args::{Priority, TemporaryCommand};
use crate::service::{access_denied_message, load, local_result, report_helper_error, with_helper};
use crate::session;

pub(crate) fn run(command: TemporaryCommand) -> ExitCode {
    match command {
        TemporaryCommand::List { plain } => with_helper(|client| temporary(client, plain)),
        TemporaryCommand::Add {
            condition,
            to,
            priority,
        } => with_helper(|client| local_result(add(client, condition.0, &to.0, priority))),
        TemporaryCommand::Remove { id } => with_helper(|client| local_result(remove(client, &id))),
        TemporaryCommand::Keep { id } => with_helper(|client| local_result(keep(client, &id))),
    }
}

fn add(
    client: &mut HelperClient,
    matcher: RuleMatcher,
    to: &RuleDestination,
    priority: Priority,
) -> Result<(), String> {
    let inputs = session_inputs(client)?;
    let (store, config) = load()?;
    rosetun_core::validate_list_matcher(&config, &matcher).map_err(|error| error.to_string())?;
    if let RuleDestination::Exit(id) = to
        && !config.exits.iter().any(|exit| &exit.id == id)
    {
        return Err("exit does not exist".to_owned());
    }
    let existing: Vec<_> = inputs
        .temporary_rules
        .iter()
        .chain(config.active_rules().into_iter().flat_map(|set| &set.rules))
        .cloned()
        .collect();
    let added = rosetun_core::temporary_rules(&existing, vec![matcher], to, priority.into())
        .map_err(|error| error.to_string())?
        .added;
    let Some(rule) = added.first() else {
        return Err(rosetun_core::RuleSetError::DuplicateRule.to_string());
    };
    let id = rule.id.to_string();
    let rest = inputs.temporary_rules.clone();
    send(client, &store, &config, &inputs, added, rest, None)?;
    println!("temporary rule added: {id}");
    Ok(())
}

fn remove(client: &mut HelperClient, id: &str) -> Result<(), String> {
    let inputs = session_inputs(client)?;
    let (store, config) = load()?;
    let mut rest = inputs.temporary_rules.clone();
    take(&mut rest, id)?;
    send(client, &store, &config, &inputs, Vec::new(), rest, None)?;
    println!("temporary rule removed");
    Ok(())
}

/// Saves the rule in the active set, then puts the saved one in place of the session's own.
fn keep(client: &mut HelperClient, id: &str) -> Result<(), String> {
    let inputs = session_inputs(client)?;
    let mut rest = inputs.temporary_rules.clone();
    let rule = take(&mut rest, id)?;
    let (store, config) = load()?;
    let set = config
        .active_rules()
        .ok_or(crate::rule_edit::NO_SET)?
        .id
        .clone();
    let saved = rosetun_core::add_rules(
        &store,
        &set,
        vec![rule.matcher.clone()],
        &RuleDestination::of(&rule),
        rule.priority,
    )
    .map_err(|error| error.to_string())?;
    let Some(saved) = saved.added.into_iter().next() else {
        return Err(rosetun_core::RuleSetError::DuplicateRule.to_string());
    };
    println!("rule saved: {}", saved.id);
    if inputs.rule_set != set {
        // Without the temporary rule nothing would apply it here until the set does.
        println!("the session runs another rule set, so there the rule stays temporary");
        return Ok(());
    }
    let kept = KeptRule {
        rule_set: set,
        rule: saved,
    };
    send(
        client,
        &store,
        &config,
        &inputs,
        Vec::new(),
        rest,
        Some(kept),
    )
    .map_err(|error| {
        format!("the rule is saved, but the session still has the temporary one: {error}")
    })
}

fn take(rules: &mut Vec<Rule>, id: &str) -> Result<Rule, String> {
    let index = rules
        .iter()
        .position(|rule| rule.id.as_str() == id)
        .ok_or("temporary rule does not exist")?;
    Ok(rules.remove(index))
}

fn describe(error: &rosetun_ipc::ClientError) -> String {
    access_denied_message(error).map_or_else(|| error.to_string(), str::to_owned)
}

fn session_inputs(client: &mut HelperClient) -> Result<SessionInputs, String> {
    let status = client.status().map_err(|error| describe(&error))?;
    if status.state != ConnectionState::Connected {
        return Err("not connected; temporary rules belong to a running session".to_owned());
    }
    client.session_inputs().map_err(|error| describe(&error))
}

fn send(
    client: &mut HelperClient,
    store: &Store,
    config: &AppConfig,
    inputs: &SessionInputs,
    added: Vec<Rule>,
    rest: Vec<Rule>,
    kept: Option<KeptRule>,
) -> Result<(), String> {
    let (prepared, update) = prepare(store, config, inputs, added, rest, kept)?;
    session::warn_about_categories(&prepared);
    rosetun_core::send_temporary(client, &prepared, &update).map_err(|error| describe(&error))
}

/// `added` go first, `rest` are rules the session already has: only the new ones need nodes
/// and lists.
fn prepare(
    store: &Store,
    config: &AppConfig,
    inputs: &SessionInputs,
    added: Vec<Rule>,
    rest: Vec<Rule>,
    kept: Option<KeptRule>,
) -> Result<(PreparedConnection, TemporaryUpdate), String> {
    let request = ConnectRequest::for_temporary_rules(config, inputs, added)
        .map_err(session::connect_request_error)?;
    let prepared = rosetun_core::prepare_temporary_lists(store, request, &rest)
        .map_err(|error| error.to_string())?;
    let mut rules = prepared.request.temporary_rules.clone();
    rules.extend(rest);
    let update = TemporaryUpdate {
        rules,
        kept,
        extra_nodes: prepared.request.extra_nodes.clone(),
        lists: prepared.request.lists.clone(),
    };
    Ok((prepared, update))
}

fn temporary(client: &mut HelperClient, plain: bool) -> ExitCode {
    match client.temporary_rules() {
        Ok(rules) if rules.is_empty() => {
            println!("none");
            ExitCode::SUCCESS
        }
        Ok(rules) => {
            for rule in &rules {
                if plain {
                    println!("{}", temporary_rule_line(rule));
                } else {
                    println!(
                        "{}\t{}",
                        terminal_text(rule.id.as_str()),
                        temporary_rule_line(rule)
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_helper_error(&error, "failed to get temporary rules");
            ExitCode::FAILURE
        }
    }
}

fn temporary_rule_line(rule: &Rule) -> String {
    let target = match (rule.target, &rule.exit) {
        (RuleTarget::Proxy, _) => "proxy".to_owned(),
        (RuleTarget::Direct, _) => "direct".to_owned(),
        (RuleTarget::Exit, Some(exit)) => format!("exit:{}", terminal_text(exit.as_str())),
        (RuleTarget::Block | RuleTarget::Exit, _) => "block".to_owned(),
    };
    let value = match &rule.matcher {
        RuleMatcher::Domain(DomainMatch::Exact(value)) => format!("domain exact {value}"),
        RuleMatcher::Domain(DomainMatch::Suffix(value)) => format!("domain suffix {value}"),
        RuleMatcher::Domain(DomainMatch::Keyword(value)) => format!("domain keyword {value}"),
        RuleMatcher::Process(ProcessMatch::Name(value)) => format!("process name {value}"),
        RuleMatcher::Process(ProcessMatch::Path(value)) => {
            format!("process path {}", value.display())
        }
        RuleMatcher::Domain(DomainMatch::Regex(s)) => format!("domain regex {s}"),
        RuleMatcher::Process(ProcessMatch::PathRegex(s)) => format!("process regex {s}"),
        RuleMatcher::Process(ProcessMatch::Dir(dir)) => {
            format!("process directory {}", dir.display())
        }
        RuleMatcher::Port { .. } => rosetun_core::rule_value_text(&rule.matcher),
        RuleMatcher::IpCidr(value) => format!("ip {value}"),
        RuleMatcher::List { list, category } => category.as_ref().map_or_else(
            || format!("list {list}"),
            |category| format!("list {list}:{category}"),
        ),
        RuleMatcher::Group { name, items } => {
            format!("group \"{name}\" ({} items)", items.len())
        }
    };
    let priority = match rule.priority {
        rosetun_config::FlowPriority::High => " [priority=high]",
        rosetun_config::FlowPriority::Normal => "",
        rosetun_config::FlowPriority::Low => " [priority=low]",
    };
    format!("{target}: {}{priority}", terminal_text(&value))
}

#[cfg(test)]
mod tests {
    use rosetun_config::{ExitId, RuleId, RuleSetId};
    use rosetun_ipc::SessionExit;

    use super::*;
    use crate::exits::tests::{config, selection};

    #[test]
    fn temporary_rule_values_are_sanitized_for_one_line_output() {
        let mut rule = Rule {
            id: RuleId::new("temporary"),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Exact("example.com\nspoofed".into())),
            target: RuleTarget::Direct,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        };
        assert_eq!(
            temporary_rule_line(&rule),
            "direct: domain exact example.com spoofed"
        );
        rule.matcher = RuleMatcher::Process(ProcessMatch::Path("C:\\apps\\foo\u{202e}.exe".into()));
        assert_eq!(
            temporary_rule_line(&rule),
            "direct: process path C:\\apps\\foo .exe"
        );
        rule.matcher = RuleMatcher::IpCidr("192.0.2.0/24".into());
        rule.target = RuleTarget::Block;
        assert_eq!(temporary_rule_line(&rule), "block: ip 192.0.2.0/24");
    }

    fn exit_rule(id: &str, exit: &str) -> Rule {
        Rule {
            id: RuleId::new(id),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Exact(format!("{id}.example.com"))),
            target: RuleTarget::Exit,
            exit: Some(ExitId::new(exit)),
            priority: rosetun_config::FlowPriority::Normal,
        }
    }

    fn update(running: Vec<SessionExit>, added: Vec<Rule>, rest: Vec<Rule>) -> TemporaryUpdate {
        let directory = std::env::temp_dir().join(format!(
            "rosetun-temporary-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let config = config();
        let inputs = SessionInputs {
            selection: selection("main"),
            rule_set: RuleSetId::new("set"),
            settings: config.settings.clone(),
            temporary_rules: rest.clone(),
            exits: running,
        };
        let store = Store::at(directory.join("config.json"));
        prepare(&store, &config, &inputs, added, rest, None)
            .unwrap()
            .1
    }

    #[test]
    fn a_new_rule_brings_the_node_of_an_exit_the_session_lacks() {
        let update = update(Vec::new(), vec![exit_rule("new", "nl")], Vec::new());
        assert_eq!(update.rules, [exit_rule("new", "nl")]);
        assert_eq!(update.extra_nodes.len(), 1);
        assert_eq!(update.extra_nodes[0].selection, selection("nl-1"));
    }

    #[test]
    fn a_rule_through_a_running_exit_sends_no_node() {
        // The exit goes through a node that an update has since removed.
        let running = SessionExit {
            exit: ExitId::new("nl"),
            selection: selection("gone"),
        };
        let update = update(vec![running], vec![exit_rule("new", "nl")], Vec::new());
        assert_eq!(update.rules, [exit_rule("new", "nl")]);
        assert!(update.extra_nodes.is_empty());
    }

    #[test]
    fn rules_the_session_has_are_sent_back_as_they_are() {
        // Its exit is gone from the saved configuration, which waits for an apply.
        let rest = exit_rule("old", "deleted");
        let update = update(
            Vec::new(),
            vec![exit_rule("new", "deleted")],
            vec![rest.clone()],
        );
        assert_eq!(update.rules[0].target, RuleTarget::Block, "nowhere to go");
        assert_eq!(update.rules[1], rest);
    }
}

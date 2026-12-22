//! `rosetun rule temporary`: rules of the running session alone. A change is an
//! apply, as in the app, so it also brings in saved changes that wait for one.

use std::process::ExitCode;

use rosetun_config::{
    AppConfig, ConnectionState, DomainMatch, ProcessMatch, Rule, RuleMatcher, RuleTarget,
};
use rosetun_core::{ListOperation, RuleDestination, terminal_text};
use rosetun_ipc::HelperClient;

use crate::args::{Priority, TemporaryCommand};
use crate::service::{access_denied_message, load, local_result, report_helper_error, with_helper};
use crate::{exits, session};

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
    change(client, |config, rules| {
        rosetun_core::validate_list_matcher(config, &matcher).map_err(|error| error.to_string())?;
        if let RuleDestination::Exit(id) = to
            && !config.exits.iter().any(|exit| &exit.id == id)
        {
            return Err("exit does not exist".to_owned());
        }
        let existing: Vec<_> = rules
            .iter()
            .chain(config.active_rules().into_iter().flat_map(|set| &set.rules))
            .cloned()
            .collect();
        let added = rosetun_core::temporary_rules_with_priority(
            &existing,
            vec![matcher],
            to,
            priority.into(),
        )
        .map_err(|error| error.to_string())?
        .added;
        let Some(rule) = added.first() else {
            return Err(rosetun_core::RuleSetError::DuplicateRule.to_string());
        };
        let id = rule.id.to_string();
        rules.splice(0..0, added);
        Ok(id)
    })
    .map(|id| println!("temporary rule added: {id}"))
}

fn remove(client: &mut HelperClient, id: &str) -> Result<(), String> {
    change(client, |_, rules| take(rules, id).map(|_| ()))
        .map(|()| println!("temporary rule removed"))
}

/// Saves the rule in the active set, then takes it out of the session's own.
fn keep(client: &mut HelperClient, id: &str) -> Result<(), String> {
    let mut rules = client.temporary_rules().map_err(|error| describe(&error))?;
    let rule = take(&mut rules, id)?;
    let (store, config) = load()?;
    let set = config.active_rules().ok_or(crate::rule_edit::NO_SET)?;
    require_connected(client)?;
    let saved = rosetun_core::add_rules_with_priority(
        &store,
        &set.id,
        vec![rule.matcher.clone()],
        &RuleDestination::of(&rule),
        rule.priority,
    )
    .map_err(|error| error.to_string())?;
    if let Some(rule) = saved.added.first() {
        println!("rule saved: {}", rule.id);
    }
    change(client, |_, rules| take(rules, id).map(|_| ())).map_err(|error| {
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

fn require_connected(client: &mut HelperClient) -> Result<(), String> {
    let status = client.status().map_err(|error| describe(&error))?;
    if status.state == ConnectionState::Connected {
        Ok(())
    } else {
        Err("not connected; temporary rules belong to a running session".to_owned())
    }
}

fn change<T>(
    client: &mut HelperClient,
    edit: impl FnOnce(&AppConfig, &mut Vec<Rule>) -> Result<T, String>,
) -> Result<T, String> {
    require_connected(client)?;
    let inputs = client.session_inputs().map_err(|error| describe(&error))?;
    let (store, config) = load()?;
    let mut rules = inputs.temporary_rules;
    let edited = edit(&config, &mut rules)?;
    let request = session::update_request(
        &store,
        &config,
        Some(&inputs.settings),
        rules,
        exits::pinned(inputs.exits),
    )?;
    session::send_connection(client, request, ListOperation::Apply).map_err(|error| {
        session::apply_error_message(&error).map_or_else(|| error.to_string(), str::to_owned)
    })?;
    Ok(edited)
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
    use rosetun_config::RuleId;

    use super::*;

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
}

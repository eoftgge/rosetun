//! `rosetun rule list|add|remove|enable|disable|move` and `rosetun ruleset`.

use rosetun_config::{AppConfig, FlowPriority, RuleId, RuleSet, RuleSetId, RuleTarget};
use rosetun_core::terminal_text;

use crate::args::{Priority, RulesetCommand};
use crate::condition::{Condition, Destination, condition_text, destination_text};
use crate::service::{load, require_confirmation};

pub(crate) const NO_SET: &str =
    "no rule set is active; use rosetun ruleset select <id> or rosetun ruleset create <name>";

fn set_in<'a>(config: &'a AppConfig, id: Option<&str>) -> Result<&'a RuleSet, String> {
    match id {
        None => config.active_rules().ok_or_else(|| NO_SET.to_owned()),
        Some(id) => config
            .rule_sets
            .iter()
            .find(|set| set.id.as_str() == id)
            .ok_or_else(|| "rule set does not exist".to_owned()),
    }
}

fn default_text(target: RuleTarget) -> &'static str {
    match target {
        RuleTarget::Proxy => "proxy",
        RuleTarget::Direct => "direct",
        RuleTarget::Block | RuleTarget::Exit => "block",
    }
}

pub(crate) fn list(set: Option<&str>) -> Result<(), String> {
    let (_, config) = load()?;
    println!("POS\tID\tSTATE\tCONDITION\tTO\tPRIORITY");
    for line in lines(set_in(&config, set)?) {
        println!("{line}");
    }
    Ok(())
}

fn lines(set: &RuleSet) -> Vec<String> {
    let rules = set.rules.iter().enumerate().map(|(index, rule)| {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            index + 1,
            terminal_text(rule.id.as_str()),
            if rule.enabled { "on" } else { "off" },
            condition_text(&rule.matcher).replace('\t', " "),
            destination_text(rule),
            match rule.priority {
                FlowPriority::High => "high",
                FlowPriority::Normal => "normal",
                FlowPriority::Low => "low",
            }
        )
    });
    let default = format!(
        "-\t-\ton\tdefault\t{}\tnormal",
        default_text(set.default_target)
    );
    rules.chain(std::iter::once(default)).collect()
}

pub(crate) fn add(
    set: Option<&str>,
    condition: Condition,
    to: &Destination,
    priority: Priority,
) -> Result<(), String> {
    let (store, config) = load()?;
    let rule = rosetun_core::add_rule_with_priority(
        &store,
        &set_in(&config, set)?.id,
        condition.0,
        &to.0,
        priority.into(),
    )
    .map_err(|error| error.to_string())?;
    println!("rule added: {}", rule.id);
    Ok(())
}

pub(crate) fn remove(set: Option<&str>, id: &str) -> Result<(), String> {
    let (store, config) = load()?;
    rosetun_core::remove_rule(&store, &set_in(&config, set)?.id, &RuleId::new(id))
        .map_err(|error| error.to_string())?;
    println!("rule removed");
    Ok(())
}

pub(crate) fn enable(set: Option<&str>, id: &str, enabled: bool) -> Result<(), String> {
    let (store, config) = load()?;
    rosetun_core::set_rule_enabled(&store, &set_in(&config, set)?.id, &RuleId::new(id), enabled)
        .map_err(|error| error.to_string())?;
    println!("rule {}", if enabled { "on" } else { "off" });
    Ok(())
}

pub(crate) fn move_to(set: Option<&str>, id: &str, position: u32) -> Result<(), String> {
    let (store, config) = load()?;
    let index = usize::try_from(position - 1).unwrap_or(usize::MAX);
    rosetun_core::move_rules(&store, &set_in(&config, set)?.id, &[RuleId::new(id)], index)
        .map_err(|error| error.to_string())?;
    println!("rule moved");
    Ok(())
}

pub(crate) fn run_set(command: RulesetCommand) -> Result<(), String> {
    let (store, config) = load()?;
    match command {
        RulesetCommand::List => {
            println!("  ID\tNAME\tRULES\tDEFAULT");
            for set in &config.rule_sets {
                println!(
                    "{} {}\t{}\t{}\t{}",
                    if config.active_rule_set.as_ref() == Some(&set.id) {
                        "*"
                    } else {
                        " "
                    },
                    terminal_text(set.id.as_str()),
                    terminal_text(&set.name),
                    set.rules.len(),
                    default_text(set.default_target)
                );
            }
            return Ok(());
        }
        RulesetCommand::Select { id, none: _ } => {
            rosetun_core::select_rule_set(&store, id.map(RuleSetId::new).as_ref())
                .map_err(|error| error.to_string())?;
            println!("saved");
        }
        RulesetCommand::Create { name } => {
            let set = rosetun_core::create_rule_set(&store, &name, RuleTarget::Proxy)
                .map_err(|error| error.to_string())?;
            println!("rule set created: {}", set.id);
        }
        RulesetCommand::Rename { id, name } => {
            rosetun_core::rename_rule_set(&store, &RuleSetId::new(id), &name)
                .map_err(|error| error.to_string())?;
            println!("saved");
        }
        RulesetCommand::Remove { id, yes } => {
            let set = set_in(&config, Some(&id))?;
            require_confirmation(
                &format!(
                    "Remove the rule set {} with {} rules?",
                    terminal_text(&set.name),
                    set.rules.len()
                ),
                yes,
            )?;
            rosetun_core::delete_rule_set(&store, &set.id).map_err(|error| error.to_string())?;
            println!("rule set removed");
        }
        RulesetCommand::Default { id, to } => {
            rosetun_core::set_default_target(&store, &RuleSetId::new(id), to.into())
                .map_err(|error| error.to_string())?;
            println!("saved");
        }
    }
    Ok(())
}

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;

use rosetun_config::{
    AppConfig, DnsSettings, DomainMatch, ExitId, ListCategoryError, MAX_GROUP_ITEMS, ProcessMatch,
    RULE_GROUP_NAME_LIMIT, Rule, RuleId, RuleMatcher, RuleSet, RuleSetId, RuleTarget,
};
pub use rosetun_config::{IpCidrError, RuleInputError, parse_domain_input, parse_ip_cidr};

use crate::exits::{ExitError, NewExit, exit_in};
use crate::{Store, StoreError};

#[derive(Debug, thiserror::Error)]
pub enum RuleSetError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("rule set does not exist")]
    SetNotFound,
    #[error("rules changed; review the import again")]
    ImportChanged,
    #[error("rule does not exist")]
    RuleNotFound,
    #[error("rule set name must not be empty")]
    EmptyName,
    #[error("this rule is already in the set")]
    DuplicateRule,
    #[error("rule group must have a valid name and at least one rule")]
    InvalidGroup,
    #[error("the selected list does not exist")]
    ListNotFound,
    #[error(transparent)]
    ListCategory(#[from] ListCategoryError),
    #[error(transparent)]
    Exit(ExitError),
}

impl From<ExitError> for RuleSetError {
    fn from(error: ExitError) -> Self {
        match error {
            ExitError::Store(error) => Self::Store(error),
            error => Self::Exit(error),
        }
    }
}

/// Where a rule sends its traffic: a plain target, an existing exit, or an
/// exit created in the same save as the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleDestination {
    Proxy,
    Direct,
    Block,
    Exit(ExitId),
    NewExit(NewExit),
}

impl RuleDestination {
    pub fn of(rule: &Rule) -> Self {
        match (rule.target, &rule.exit) {
            (RuleTarget::Proxy, _) => Self::Proxy,
            (RuleTarget::Direct, _) => Self::Direct,
            (RuleTarget::Exit, Some(id)) => Self::Exit(id.clone()),
            (RuleTarget::Block | RuleTarget::Exit, _) => Self::Block,
        }
    }

    /// The target and exit reference, unless an exit still has to be created.
    pub fn settled(&self) -> Option<(RuleTarget, Option<ExitId>)> {
        match self {
            Self::Proxy => Some((RuleTarget::Proxy, None)),
            Self::Direct => Some((RuleTarget::Direct, None)),
            Self::Block => Some((RuleTarget::Block, None)),
            Self::Exit(id) => Some((RuleTarget::Exit, Some(id.clone()))),
            Self::NewExit(_) => None,
        }
    }
}

impl From<RuleTarget> for RuleDestination {
    /// A bare `RuleTarget::Exit` points nowhere, so it blocks like an unresolved exit.
    fn from(target: RuleTarget) -> Self {
        match target {
            RuleTarget::Proxy => Self::Proxy,
            RuleTarget::Direct => Self::Direct,
            RuleTarget::Block | RuleTarget::Exit => Self::Block,
        }
    }
}

fn destination_in(
    config: &mut AppConfig,
    destination: &RuleDestination,
) -> Result<(RuleTarget, Option<ExitId>), RuleSetError> {
    match destination {
        RuleDestination::Exit(id) if !config.exits.iter().any(|exit| &exit.id == id) => {
            Err(ExitError::NotFound.into())
        }
        RuleDestination::NewExit(new) => Ok((RuleTarget::Exit, Some(exit_in(config, new)?.id))),
        settled => Ok(settled.settled().expect("only a new exit is unsettled")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSnapshot {
    pub exits: Vec<rosetun_config::Exit>,
    pub rule_set: Option<RuleSet>,
    pub dns: DnsSettings,
    pub missing_rule_set: Option<RuleSetId>,
}

impl AppliedSnapshot {
    pub fn from_config(config: &AppConfig) -> Self {
        Self {
            exits: config.exits.clone(),
            rule_set: config.active_rules().cloned(),
            dns: config.settings.dns.clone(),
            missing_rule_set: None,
        }
    }
}

pub fn restore_rules_and_dns(
    store: &Store,
    snapshot: &AppliedSnapshot,
) -> Result<AppliedSnapshot, RuleSetError> {
    store.modify(|config| {
        let mut previous = AppliedSnapshot::from_config(config);
        if let Some(set) = &snapshot.rule_set {
            if let Some(current) = config.rule_sets.iter_mut().find(|item| item.id == set.id) {
                *current = set.clone();
            } else {
                // The failed edit deleted the running set; keep that deletion recoverable.
                previous.missing_rule_set = Some(set.id.clone());
                config.rule_sets.push(set.clone());
            }
        }
        if let Some(id) = &snapshot.missing_rule_set {
            config.rule_sets.retain(|set| &set.id != id);
        }
        config.active_rule_set = snapshot.rule_set.as_ref().map(|set| set.id.clone());
        config.settings.dns = snapshot.dns.clone();
        config.exits = snapshot.exits.clone();
        Ok(previous)
    })
}

/// Rule sets as they stood before an edit, so that the edit can be undone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetsSnapshot {
    pub list_ids: Vec<rosetun_config::ListId>,
    pub lists: Option<Vec<rosetun_config::List>>,
    pub sets: Vec<SetSnapshot>,
    /// The active set, when the edit could change which one it is.
    pub active: Option<Option<RuleSetId>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetSnapshot {
    pub id: RuleSetId,
    /// Where the set stood in the list, so that a deleted set comes back in its place.
    pub index: usize,
    /// `None` when the set did not exist yet.
    pub set: Option<RuleSet>,
}

impl RuleSetsSnapshot {
    pub fn of(config: &AppConfig, ids: &[RuleSetId], with_active: bool) -> Self {
        let sets = ids
            .iter()
            .map(|id| {
                let index = config.rule_sets.iter().position(|set| &set.id == id);
                SetSnapshot {
                    id: id.clone(),
                    index: index.unwrap_or(config.rule_sets.len()),
                    set: index.map(|index| config.rule_sets[index].clone()),
                }
            })
            .collect();
        Self {
            list_ids: Vec::new(),
            lists: None,
            sets,
            active: with_active.then(|| config.active_rule_set.clone()),
        }
    }

    pub fn rule_count(&self) -> usize {
        self.sets
            .iter()
            .filter_map(|entry| entry.set.as_ref())
            .map(|set| set.rules.len())
            .sum()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredRuleSets {
    /// What the restore replaced, so that it can be put back in turn.
    pub previous: RuleSetsSnapshot,
    /// Rules left out because their list no longer exists.
    pub dropped: usize,
}

/// Puts rule sets back as a snapshot holds them. A rule whose list is gone
/// is left out, and a rule whose exit is gone blocks, as when the exit is
/// deleted.
pub fn restore_rule_sets(
    store: &Store,
    snapshot: &RuleSetsSnapshot,
) -> Result<RestoredRuleSets, RuleSetError> {
    store.modify(|config| {
        let ids: Vec<_> = snapshot.sets.iter().map(|entry| entry.id.clone()).collect();
        let mut previous = RuleSetsSnapshot::of(config, &ids, snapshot.active.is_some());
        if let Some(lists) = &snapshot.lists {
            previous.list_ids = snapshot.list_ids.clone();
            previous.lists = Some(
                config
                    .lists
                    .iter()
                    .filter(|list| snapshot.list_ids.contains(&list.id))
                    .cloned()
                    .collect(),
            );
            config
                .lists
                .retain(|list| !snapshot.list_ids.contains(&list.id));
            config.lists.extend(lists.clone());
        }
        let mut dropped = 0;
        for entry in &snapshot.sets {
            let current = config.rule_sets.iter().position(|set| set.id == entry.id);
            match (&entry.set, current) {
                (Some(set), current) => {
                    let mut set = set.clone();
                    dropped += settle_restored_rules(config, &mut set);
                    match current {
                        Some(index) => config.rule_sets[index] = set,
                        None => {
                            let index = entry.index.min(config.rule_sets.len());
                            config.rule_sets.insert(index, set);
                        }
                    }
                }
                (None, Some(index)) => {
                    config.rule_sets.remove(index);
                }
                (None, None) => {}
            }
        }
        if let Some(active) = &snapshot.active {
            config.active_rule_set = active.clone();
        }
        if config
            .active_rule_set
            .as_ref()
            .is_some_and(|id| !config.rule_sets.iter().any(|set| &set.id == id))
        {
            config.active_rule_set = None;
        }
        Ok(RestoredRuleSets { previous, dropped })
    })
}

fn settle_restored_rules(config: &AppConfig, set: &mut RuleSet) -> usize {
    let before = set.rules.len();
    set.rules.retain_mut(|rule| match &mut rule.matcher {
        RuleMatcher::Group { items, .. } => {
            items.retain(|item| validate_list_matcher(config, item).is_ok());
            !items.is_empty()
        }
        matcher => validate_list_matcher(config, matcher).is_ok(),
    });
    for rule in &mut set.rules {
        if let Some(exit) = &rule.exit
            && !config.exits.iter().any(|item| &item.id == exit)
        {
            rule.target = RuleTarget::Block;
            rule.exit = None;
        }
    }
    before - set.rules.len()
}

pub(crate) fn next_id<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    let occupied: BTreeSet<_> = ids.collect();
    let mut candidate = 1_u64;
    loop {
        let value = candidate.to_string();
        if !occupied.contains(value.as_str()) {
            return value;
        }
        candidate += 1;
    }
}

fn rule_set_mut<'a>(
    config: &'a mut AppConfig,
    id: &RuleSetId,
) -> Result<&'a mut RuleSet, RuleSetError> {
    config
        .rule_sets
        .iter_mut()
        .find(|set| &set.id == id)
        .ok_or(RuleSetError::SetNotFound)
}

fn rule_mut<'a>(set: &'a mut RuleSet, id: &RuleId) -> Result<&'a mut Rule, RuleSetError> {
    set.rules
        .iter_mut()
        .find(|rule| &rule.id == id)
        .ok_or(RuleSetError::RuleNotFound)
}

pub fn create_rule_set(
    store: &Store,
    name: &str,
    default_target: RuleTarget,
) -> Result<RuleSet, RuleSetError> {
    store.modify(|config| {
        let name = name.trim();
        if name.is_empty() {
            return Err(RuleSetError::EmptyName);
        }

        let id = RuleSetId::new(next_id(config.rule_sets.iter().map(|set| set.id.as_str())));
        let set = RuleSet::new(id.clone(), name, default_target);
        if config.rule_sets.is_empty() && config.active_rule_set.is_none() {
            config.active_rule_set = Some(id);
        }
        config.rule_sets.push(set.clone());
        Ok(set)
    })
}

pub fn rename_rule_set(store: &Store, id: &RuleSetId, name: &str) -> Result<(), RuleSetError> {
    store.modify(|config| {
        let set = rule_set_mut(config, id)?;
        let name = name.trim();
        if name.is_empty() {
            return Err(RuleSetError::EmptyName);
        }
        set.name = name.to_owned();
        Ok(())
    })
}

pub fn delete_rule_set(store: &Store, id: &RuleSetId) -> Result<(), RuleSetError> {
    store.modify(|config| {
        let index = config
            .rule_sets
            .iter()
            .position(|set| &set.id == id)
            .ok_or(RuleSetError::SetNotFound)?;
        config.rule_sets.remove(index);
        if config.active_rule_set.as_ref() == Some(id) {
            config.active_rule_set = None;
        }
        Ok(())
    })
}

pub fn set_default_target(
    store: &Store,
    id: &RuleSetId,
    target: RuleTarget,
) -> Result<(), RuleSetError> {
    store.modify(|config| {
        rule_set_mut(config, id)?.default_target = target;
        Ok(())
    })
}

pub fn validate_list_matcher(
    config: &AppConfig,
    matcher: &RuleMatcher,
) -> Result<(), RuleSetError> {
    match matcher {
        RuleMatcher::List { list, category } => {
            let entry = config
                .lists
                .iter()
                .find(|entry| &entry.id == list)
                .ok_or(RuleSetError::ListNotFound)?;
            entry.validate_category(category.as_deref())?;
        }
        RuleMatcher::Group { items, .. } => {
            for item in items {
                validate_list_matcher(config, item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_group_name(name: &str) -> Result<String, RuleSetError> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > RULE_GROUP_NAME_LIMIT
        || name.chars().any(char::is_control)
    {
        return Err(RuleSetError::InvalidGroup);
    }
    Ok(name.to_owned())
}

fn prepare_matcher(config: &AppConfig, matcher: RuleMatcher) -> Result<RuleMatcher, RuleSetError> {
    match matcher {
        RuleMatcher::Group { name, items } => {
            let name = validate_group_name(&name)?;
            let mut normalized = Vec::with_capacity(items.len());
            for item in items {
                if matches!(item, RuleMatcher::Group { .. }) {
                    return Err(RuleSetError::InvalidGroup);
                }
                validate_list_matcher(config, &item)?;
                if !normalized
                    .iter()
                    .any(|existing| same_matcher(existing, &item, cfg!(windows)))
                {
                    normalized.push(item);
                }
            }
            if normalized.is_empty() || normalized.len() > MAX_GROUP_ITEMS {
                return Err(RuleSetError::InvalidGroup);
            }
            Ok(RuleMatcher::Group {
                name,
                items: normalized,
            })
        }
        other => {
            validate_list_matcher(config, &other)?;
            Ok(other)
        }
    }
}

fn same_matcher(a: &RuleMatcher, b: &RuleMatcher, names_ignore_case: bool) -> bool {
    match (a, b) {
        (
            RuleMatcher::Process(ProcessMatch::Name(a)),
            RuleMatcher::Process(ProcessMatch::Name(b)),
        ) if names_ignore_case => a.to_lowercase() == b.to_lowercase(),
        (
            RuleMatcher::Process(ProcessMatch::Dir(a)),
            RuleMatcher::Process(ProcessMatch::Dir(b)),
        )
        | (
            RuleMatcher::Process(ProcessMatch::Path(a)),
            RuleMatcher::Process(ProcessMatch::Path(b)),
        ) if names_ignore_case => {
            rosetun_config::windows_rule_path(a) == rosetun_config::windows_rule_path(b)
        }
        (
            RuleMatcher::Group {
                name: a_name,
                items: a_items,
            },
            RuleMatcher::Group {
                name: b_name,
                items: b_items,
            },
        ) => {
            a_name == b_name
                && a_items.len() == b_items.len()
                && a_items
                    .iter()
                    .zip(b_items)
                    .all(|(left, right)| same_matcher(left, right, names_ignore_case))
        }
        _ => a == b,
    }
}

fn normalized_priority(
    target: RuleTarget,
    priority: rosetun_config::FlowPriority,
) -> rosetun_config::FlowPriority {
    if target == RuleTarget::Block {
        rosetun_config::FlowPriority::Normal
    } else {
        priority
    }
}

pub fn add_rule(
    store: &Store,
    set: &RuleSetId,
    matcher: RuleMatcher,
    destination: &RuleDestination,
) -> Result<Rule, RuleSetError> {
    add_rule_with_priority(
        store,
        set,
        matcher,
        destination,
        rosetun_config::FlowPriority::Normal,
    )
}

pub fn add_rule_with_priority(
    store: &Store,
    set: &RuleSetId,
    matcher: RuleMatcher,
    destination: &RuleDestination,
    priority: rosetun_config::FlowPriority,
) -> Result<Rule, RuleSetError> {
    store.modify(|config| {
        let matcher = prepare_matcher(config, matcher)?;
        let (target, exit) = destination_in(config, destination)?;
        let set = rule_set_mut(config, set)?;
        if set
            .rules
            .iter()
            .any(|rule| same_matcher(&rule.matcher, &matcher, cfg!(windows)))
        {
            return Err(RuleSetError::DuplicateRule);
        }

        let rule = Rule {
            id: RuleId::new(next_id(set.rules.iter().map(|rule| rule.id.as_str()))),
            enabled: true,
            matcher,
            target,
            exit,
            priority: normalized_priority(target, priority),
        };
        set.rules.insert(0, rule.clone());
        Ok(rule)
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedRules {
    pub added: Vec<Rule>,
    /// Matchers already in the set or repeated in the input.
    pub skipped: usize,
}

pub fn add_rules(
    store: &Store,
    set: &RuleSetId,
    matchers: Vec<RuleMatcher>,
    destination: &RuleDestination,
) -> Result<AddedRules, RuleSetError> {
    add_rules_with_priority(
        store,
        set,
        matchers,
        destination,
        rosetun_config::FlowPriority::Normal,
    )
}

pub fn add_rules_with_priority(
    store: &Store,
    set: &RuleSetId,
    matchers: Vec<RuleMatcher>,
    destination: &RuleDestination,
    priority: rosetun_config::FlowPriority,
) -> Result<AddedRules, RuleSetError> {
    if matchers.is_empty() {
        return Ok(AddedRules {
            added: Vec::new(),
            skipped: 0,
        });
    }
    store.modify(|config| {
        let mut prepared = Vec::with_capacity(matchers.len());
        for matcher in matchers {
            prepared.push(prepare_matcher(config, matcher)?);
        }
        let (target, exit) = destination_in(config, destination)?;
        let priority = normalized_priority(target, priority);
        let set = rule_set_mut(config, set)?;
        let mut added = Vec::new();
        let mut skipped = 0;
        for matcher in prepared {
            if set
                .rules
                .iter()
                .chain(added.iter())
                .any(|rule: &Rule| same_matcher(&rule.matcher, &matcher, cfg!(windows)))
            {
                skipped += 1;
                continue;
            }
            let id = next_id(
                set.rules
                    .iter()
                    .chain(added.iter())
                    .map(|rule| rule.id.as_str()),
            );
            added.push(Rule {
                id: RuleId::new(id),
                enabled: true,
                matcher,
                target,
                exit: exit.clone(),
                priority,
            });
        }
        if added.is_empty() {
            return Err(RuleSetError::DuplicateRule);
        }
        set.rules.splice(0..0, added.iter().cloned());
        Ok(AddedRules { added, skipped })
    })
}

/// Builds a session overlay without writing it to the configuration. A new
/// exit is saved first with `create_exit`, so `destination` must be settled.
pub fn temporary_rules(
    existing: &[Rule],
    matchers: Vec<RuleMatcher>,
    destination: &RuleDestination,
) -> Result<AddedRules, RuleSetError> {
    temporary_rules_with_priority(
        existing,
        matchers,
        destination,
        rosetun_config::FlowPriority::Normal,
    )
}

pub fn temporary_rules_with_priority(
    existing: &[Rule],
    matchers: Vec<RuleMatcher>,
    destination: &RuleDestination,
    priority: rosetun_config::FlowPriority,
) -> Result<AddedRules, RuleSetError> {
    let (target, exit) = destination
        .settled()
        .ok_or(RuleSetError::Exit(ExitError::NotFound))?;
    let priority = normalized_priority(target, priority);
    let mut added = Vec::new();
    let mut skipped = 0;
    let mut candidate = 1_u64;
    for matcher in matchers {
        if existing
            .iter()
            .chain(added.iter())
            .any(|rule: &Rule| same_matcher(&rule.matcher, &matcher, cfg!(windows)))
        {
            skipped += 1;
            continue;
        }
        let id = loop {
            let id = format!("t{candidate}");
            candidate += 1;
            if !existing
                .iter()
                .chain(added.iter())
                .any(|rule: &Rule| rule.id.as_str() == id)
            {
                break id;
            }
        };
        added.push(Rule {
            id: RuleId::new(id),
            enabled: true,
            matcher,
            target,
            exit: exit.clone(),
            priority,
        });
    }
    Ok(AddedRules { added, skipped })
}

/// Replaces a rule's matcher and target, keeping its id, position and enabled flag.
pub fn update_rule(
    store: &Store,
    set: &RuleSetId,
    rule: &RuleId,
    matcher: RuleMatcher,
    destination: &RuleDestination,
) -> Result<(), RuleSetError> {
    store.modify(|config| {
        let matcher = prepare_matcher(config, matcher)?;
        let rules = &rule_set_mut(config, set)?.rules;
        if !rules.iter().any(|item| &item.id == rule) {
            return Err(RuleSetError::RuleNotFound);
        }
        if rules
            .iter()
            .any(|item| &item.id != rule && same_matcher(&item.matcher, &matcher, cfg!(windows)))
        {
            return Err(RuleSetError::DuplicateRule);
        }
        let (target, exit) = destination_in(config, destination)?;
        let existing = rule_mut(rule_set_mut(config, set)?, rule)?;
        existing.matcher = matcher;
        existing.target = target;
        existing.exit = exit;
        existing.priority = normalized_priority(target, existing.priority);
        Ok(())
    })
}

/// Replaces a rule's matcher, target, and priority, keeping its id, position and enabled flag.
pub fn update_rule_with_priority(
    store: &Store,
    set: &RuleSetId,
    rule: &RuleId,
    matcher: RuleMatcher,
    destination: &RuleDestination,
    priority: rosetun_config::FlowPriority,
) -> Result<(), RuleSetError> {
    store.modify(|config| {
        let matcher = prepare_matcher(config, matcher)?;
        let rules = &rule_set_mut(config, set)?.rules;
        if !rules.iter().any(|item| &item.id == rule) {
            return Err(RuleSetError::RuleNotFound);
        }
        if rules
            .iter()
            .any(|item| &item.id != rule && same_matcher(&item.matcher, &matcher, cfg!(windows)))
        {
            return Err(RuleSetError::DuplicateRule);
        }
        let (target, exit) = destination_in(config, destination)?;
        let existing = rule_mut(rule_set_mut(config, set)?, rule)?;
        existing.matcher = matcher;
        existing.target = target;
        existing.exit = exit;
        existing.priority = normalized_priority(target, priority);
        Ok(())
    })
}

pub fn set_rule_target(
    store: &Store,
    set: &RuleSetId,
    rule: &RuleId,
    destination: &RuleDestination,
) -> Result<(), RuleSetError> {
    store.modify(|config| {
        rule_mut(rule_set_mut(config, set)?, rule)?;
        let (target, exit) = destination_in(config, destination)?;
        let existing = rule_mut(rule_set_mut(config, set)?, rule)?;
        existing.target = target;
        existing.exit = exit;
        existing.priority = normalized_priority(target, existing.priority);
        Ok(())
    })
}

pub fn set_rule_priority(
    store: &Store,
    set: &RuleSetId,
    rule: &RuleId,
    priority: rosetun_config::FlowPriority,
) -> Result<(), RuleSetError> {
    store.modify(|config| {
        let existing = rule_mut(rule_set_mut(config, set)?, rule)?;
        existing.priority = normalized_priority(existing.target, priority);
        Ok(())
    })
}

pub fn set_rule_enabled(
    store: &Store,
    set: &RuleSetId,
    rule: &RuleId,
    enabled: bool,
) -> Result<(), RuleSetError> {
    store.modify(|config| {
        rule_mut(rule_set_mut(config, set)?, rule)?.enabled = enabled;
        Ok(())
    })
}

pub fn move_rule(
    store: &Store,
    set: &RuleSetId,
    rule: &RuleId,
    to_index: usize,
) -> Result<(), RuleSetError> {
    store.modify(|config| {
        let set = rule_set_mut(config, set)?;
        let index = set
            .rules
            .iter()
            .position(|item| &item.id == rule)
            .ok_or(RuleSetError::RuleNotFound)?;
        let rule = set.rules.remove(index);
        set.rules.insert(to_index.min(set.rules.len()), rule);
        Ok(())
    })
}

pub fn move_rules(
    store: &Store,
    set: &RuleSetId,
    rules: &[RuleId],
    to_index: usize,
) -> Result<(), RuleSetError> {
    if rules.is_empty() {
        return Ok(());
    }

    let selected = rules.iter().cloned().collect::<BTreeSet<_>>();
    store.modify(|config| {
        let set = rule_set_mut(config, set)?;
        if !selected
            .iter()
            .all(|id| set.rules.iter().any(|rule| &rule.id == id))
        {
            return Err(RuleSetError::RuleNotFound);
        }

        let mut moved = Vec::with_capacity(selected.len());
        let mut remaining = Vec::with_capacity(set.rules.len() - selected.len());
        for rule in std::mem::take(&mut set.rules) {
            if selected.contains(&rule.id) {
                moved.push(rule);
            } else {
                remaining.push(rule);
            }
        }
        let index = to_index.min(remaining.len());
        remaining.splice(index..index, moved);
        set.rules = remaining;
        Ok(())
    })
}

pub fn remove_rule(store: &Store, set: &RuleSetId, rule: &RuleId) -> Result<(), RuleSetError> {
    store.modify(|config| {
        let set = rule_set_mut(config, set)?;
        let index = set
            .rules
            .iter()
            .position(|item| &item.id == rule)
            .ok_or(RuleSetError::RuleNotFound)?;
        set.rules.remove(index);
        Ok(())
    })
}

pub fn remove_rules(store: &Store, set: &RuleSetId, rules: &[RuleId]) -> Result<(), RuleSetError> {
    if rules.is_empty() {
        return Ok(());
    }

    let selected = rules.iter().cloned().collect::<BTreeSet<_>>();
    store.modify(|config| {
        let set = rule_set_mut(config, set)?;
        if !selected
            .iter()
            .all(|id| set.rules.iter().any(|rule| &rule.id == id))
        {
            return Err(RuleSetError::RuleNotFound);
        }

        set.rules.retain(|rule| !selected.contains(&rule.id));
        Ok(())
    })
}

/// Combines selected rules (flattening any existing groups among them) into a
/// single group rule placed at the first selected rule's position.
pub fn group_rules(
    store: &Store,
    set: &RuleSetId,
    rules: &[RuleId],
    name: &str,
    destination: &RuleDestination,
) -> Result<Rule, RuleSetError> {
    if rules.is_empty() {
        return Err(RuleSetError::InvalidGroup);
    }
    let name = validate_group_name(name)?;
    let selected = rules.iter().cloned().collect::<BTreeSet<_>>();
    store.modify(|config| {
        let (target, exit) = destination_in(config, destination)?;
        let set = rule_set_mut(config, set)?;
        if !selected
            .iter()
            .all(|id| set.rules.iter().any(|rule| &rule.id == id))
        {
            return Err(RuleSetError::RuleNotFound);
        }

        let insert_at = set
            .rules
            .iter()
            .position(|rule| selected.contains(&rule.id))
            .ok_or(RuleSetError::RuleNotFound)?;

        let mut items = Vec::new();
        let mut any_enabled = false;
        for rule in set.rules.iter().filter(|rule| selected.contains(&rule.id)) {
            any_enabled |= rule.enabled;
            match &rule.matcher {
                RuleMatcher::Group {
                    items: group_items, ..
                } => {
                    for item in group_items {
                        if !items
                            .iter()
                            .any(|existing| same_matcher(existing, item, cfg!(windows)))
                        {
                            items.push(item.clone());
                        }
                    }
                }
                other => {
                    if !items
                        .iter()
                        .any(|existing| same_matcher(existing, other, cfg!(windows)))
                    {
                        items.push(other.clone());
                    }
                }
            }
        }
        if items.is_empty() || items.len() > MAX_GROUP_ITEMS {
            return Err(RuleSetError::InvalidGroup);
        }

        let matcher = RuleMatcher::Group { name, items };
        if set.rules.iter().any(|rule| {
            !selected.contains(&rule.id) && same_matcher(&rule.matcher, &matcher, cfg!(windows))
        }) {
            return Err(RuleSetError::DuplicateRule);
        }

        set.rules.retain(|rule| !selected.contains(&rule.id));
        let group = Rule {
            id: RuleId::new(next_id(set.rules.iter().map(|rule| rule.id.as_str()))),
            enabled: any_enabled,
            matcher,
            target,
            exit,
            priority: rosetun_config::FlowPriority::Normal,
        };
        let index = insert_at.min(set.rules.len());
        set.rules.insert(index, group.clone());
        Ok(group)
    })
}

/// Moves selected rules (flattening any existing groups among them) into an
/// existing group rule, keeping the target group's name, destination, enabled
/// state, and position while skipping duplicate items.
pub fn add_rules_to_group(
    store: &Store,
    set: &RuleSetId,
    rules: &[RuleId],
    target_group: &RuleId,
) -> Result<Rule, RuleSetError> {
    let selected = rules
        .iter()
        .filter(|id| *id != target_group)
        .cloned()
        .collect::<BTreeSet<_>>();
    if selected.is_empty() {
        return Err(RuleSetError::InvalidGroup);
    }
    store.modify(|config| {
        let set = rule_set_mut(config, set)?;
        let target_index = set
            .rules
            .iter()
            .position(|rule| &rule.id == target_group)
            .ok_or(RuleSetError::RuleNotFound)?;
        let (name, mut items) = match &set.rules[target_index].matcher {
            RuleMatcher::Group { name, items } => (name.clone(), items.clone()),
            _ => return Err(RuleSetError::InvalidGroup),
        };
        if !selected
            .iter()
            .all(|id| set.rules.iter().any(|rule| &rule.id == id))
        {
            return Err(RuleSetError::RuleNotFound);
        }

        for rule in set.rules.iter().filter(|rule| selected.contains(&rule.id)) {
            match &rule.matcher {
                RuleMatcher::Group {
                    items: group_items, ..
                } => {
                    for item in group_items {
                        if !items
                            .iter()
                            .any(|existing| same_matcher(existing, item, cfg!(windows)))
                        {
                            items.push(item.clone());
                        }
                    }
                }
                other => {
                    if !items
                        .iter()
                        .any(|existing| same_matcher(existing, other, cfg!(windows)))
                    {
                        items.push(other.clone());
                    }
                }
            }
        }
        if items.is_empty() || items.len() > MAX_GROUP_ITEMS {
            return Err(RuleSetError::InvalidGroup);
        }

        let matcher = RuleMatcher::Group { name, items };
        if set.rules.iter().any(|rule| {
            &rule.id != target_group
                && !selected.contains(&rule.id)
                && same_matcher(&rule.matcher, &matcher, cfg!(windows))
        }) {
            return Err(RuleSetError::DuplicateRule);
        }

        set.rules[target_index].matcher = matcher;
        let updated = set.rules[target_index].clone();
        set.rules.retain(|rule| !selected.contains(&rule.id));
        Ok(updated)
    })
}

/// Replaces a group rule in place with individual rules inheriting its enabled
/// state and destination, skipping items already present in the set.
pub fn ungroup_rule(
    store: &Store,
    set: &RuleSetId,
    rule: &RuleId,
) -> Result<Vec<Rule>, RuleSetError> {
    store.modify(|config| {
        let set = rule_set_mut(config, set)?;
        let index = set
            .rules
            .iter()
            .position(|item| &item.id == rule)
            .ok_or(RuleSetError::RuleNotFound)?;
        let RuleMatcher::Group { .. } = &set.rules[index].matcher else {
            return Err(RuleSetError::InvalidGroup);
        };
        let removed = set.rules.remove(index);
        let RuleMatcher::Group { items, .. } = removed.matcher else {
            unreachable!();
        };

        let mut expanded = Vec::with_capacity(items.len());
        for matcher in items {
            if set
                .rules
                .iter()
                .chain(expanded.iter())
                .any(|existing: &Rule| same_matcher(&existing.matcher, &matcher, cfg!(windows)))
            {
                continue;
            }
            let id = next_id(
                set.rules
                    .iter()
                    .chain(expanded.iter())
                    .map(|existing| existing.id.as_str()),
            );
            expanded.push(Rule {
                id: RuleId::new(id),
                enabled: removed.enabled,
                matcher,
                target: removed.target,
                exit: removed.exit.clone(),
                priority: removed.priority,
            });
        }
        set.rules.splice(index..index, expanded.iter().cloned());
        Ok(expanded)
    })
}

/// Removes one condition from a group rule. Refuses to empty the group.
pub fn remove_group_item(
    store: &Store,
    set: &RuleSetId,
    rule: &RuleId,
    item_index: usize,
) -> Result<(), RuleSetError> {
    store.modify(|config| {
        let set = rule_set_mut(config, set)?;
        let index = set
            .rules
            .iter()
            .position(|item| &item.id == rule)
            .ok_or(RuleSetError::RuleNotFound)?;
        let RuleMatcher::Group { name, items } = &set.rules[index].matcher else {
            return Err(RuleSetError::InvalidGroup);
        };
        if item_index >= items.len() || items.len() <= 1 {
            return Err(RuleSetError::InvalidGroup);
        }
        let mut updated_items = items.clone();
        updated_items.remove(item_index);
        let updated = RuleMatcher::Group {
            name: name.clone(),
            items: updated_items,
        };
        if set
            .rules
            .iter()
            .any(|other| &other.id != rule && same_matcher(&other.matcher, &updated, cfg!(windows)))
        {
            return Err(RuleSetError::DuplicateRule);
        }
        set.rules[index].matcher = updated;
        Ok(())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainLineError {
    /// 1-based.
    pub line: usize,
    pub error: RuleInputError,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainLines {
    pub domains: Vec<DomainMatch>,
    pub errors: Vec<DomainLineError>,
}

/// One address per line, as the site tab of the rule dialog takes them.
pub fn parse_domain_lines(input: &str, subdomains: bool) -> DomainLines {
    let mut result = DomainLines::default();
    for (index, line) in input.split('\n').enumerate() {
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        match parse_domain_input(line) {
            Ok(domain) => {
                let domain = with_subdomains(domain, subdomains);
                if !result.domains.contains(&domain) {
                    result.domains.push(domain);
                }
            }
            Err(error) => result.errors.push(DomainLineError {
                line: index + 1,
                error,
            }),
        }
    }
    result
}

/// An exact domain as the rule dialog stores it: with `subdomains`, a suffix without a
/// leading `www.` (`www.example.com` covers `example.com` and everything under it).
pub fn with_subdomains(domain: DomainMatch, subdomains: bool) -> DomainMatch {
    match domain {
        DomainMatch::Exact(domain) if subdomains => {
            let domain = domain
                .strip_prefix("www.")
                .filter(|rest| rest.contains('.'))
                .unwrap_or(&domain)
                .to_owned();
            DomainMatch::Suffix(domain)
        }
        domain => domain,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpLineError {
    pub line: usize,
    pub error: IpCidrError,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpLines {
    pub addresses: Vec<String>,
    pub errors: Vec<IpLineError>,
}

pub fn parse_ip_lines(input: &str) -> IpLines {
    let mut result = IpLines::default();
    for (index, line) in input.split('\n').enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_ip_cidr(line) {
            Ok(address) if !result.addresses.contains(&address) => result.addresses.push(address),
            Ok(_) => {}
            Err(error) => result.errors.push(IpLineError {
                line: index + 1,
                error,
            }),
        }
    }
    result
}

pub fn ip_lines_have_local_address(lines: &IpLines) -> bool {
    lines
        .addresses
        .iter()
        .map(String::as_str)
        .chain(lines.errors.iter().filter_map(|error| match &error.error {
            IpCidrError::HostBits { corrected } => Some(corrected.as_str()),
            IpCidrError::Invalid => None,
        }))
        .any(|cidr| {
            let Some((ip, _)) = cidr.split_once('/') else {
                return false;
            };
            match ip.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => {
                    let [first, second, ..] = ip.octets();
                    local_v4_prefix(first, second)
                }
                Ok(IpAddr::V6(ip)) => {
                    let bytes = ip.octets();
                    local_v6_prefix(bytes[0], bytes[1])
                }
                Err(_) => false,
            }
        })
}

fn local_v4_prefix(first: u8, second: u8) -> bool {
    first == 10
        || (first == 172 && (16..=31).contains(&second))
        || (first == 192 && second == 168)
        || (first == 169 && second == 254)
}

fn local_v6_prefix(first: u8, second: u8) -> bool {
    first & 0xfe == 0xfc || (first == 0xfe && second & 0xc0 == 0x80)
}

pub fn parse_address_input(input: &str) -> Result<RuleMatcher, RuleInputError> {
    use rosetun_config::PortNetwork;
    let input = input.trim();
    if let Some(s) = input.strip_prefix("regex:") {
        rosetun_config::compile_rule_regex(s).ok_or(RuleInputError::InvalidRegex)?;
        return Ok(RuleMatcher::Domain(DomainMatch::Regex(s.into())));
    }
    for (prefix, network) in [
        ("port:", PortNetwork::Any),
        ("tcp:", PortNetwork::Tcp),
        ("udp:", PortNetwork::Udp),
    ] {
        if let Some(s) = input.strip_prefix(prefix) {
            let (a, b) = s.split_once('-').unwrap_or((s, s));
            let port = |v: &str| {
                v.parse::<u16>()
                    .ok()
                    .filter(|p| *p > 0 && v.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or(RuleInputError::InvalidPort)
            };
            let (start, end) = (port(a)?, port(b)?);
            if start > end {
                return Err(RuleInputError::InvalidPort);
            }
            return Ok(RuleMatcher::Port {
                network,
                start,
                end,
            });
        }
    }
    if let Ok(ip) = parse_ip_cidr(input) {
        return Ok(RuleMatcher::IpCidr(ip));
    }
    parse_domain_input(input).map(RuleMatcher::Domain)
}

pub fn parse_process_input(input: &str) -> Result<ProcessMatch, RuleInputError> {
    if let Some(s) = input.trim().strip_prefix("regex:") {
        rosetun_config::compile_rule_regex(s).ok_or(RuleInputError::InvalidRegex)?;
        return Ok(ProcessMatch::PathRegex(s.into()));
    }
    if let Some(s) = input.trim().strip_prefix("dir:") {
        let dir = PathBuf::from(s);
        return rosetun_config::valid_directory(&dir)
            .then_some(ProcessMatch::Dir(dir))
            .ok_or(RuleInputError::RelativePath);
    }
    let input = input.trim();
    let input = input
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(input);
    if input.is_empty() {
        return Err(RuleInputError::InvalidProcess);
    }

    if input.contains(['\\', '/']) {
        let bytes = input.as_bytes();
        let absolute = input.starts_with('/')
            || input.starts_with("\\\\")
            || (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && matches!(bytes[2], b'\\' | b'/'));
        if !absolute {
            return Err(RuleInputError::RelativePath);
        }
        Ok(ProcessMatch::Path(PathBuf::from(input)))
    } else if input.contains(['<', '>', ':', '"', '|', '?', '*']) {
        Err(RuleInputError::InvalidProcess)
    } else {
        Ok(ProcessMatch::Name(input.to_owned()))
    }
}

pub fn rule_value_text(matcher: &RuleMatcher) -> String {
    match matcher {
        RuleMatcher::Domain(DomainMatch::Exact(domain)) => idna::domain_to_unicode(domain).0,
        RuleMatcher::Domain(DomainMatch::Suffix(domain)) => {
            format!("*.{}", idna::domain_to_unicode(domain).0)
        }
        RuleMatcher::Domain(DomainMatch::Keyword(keyword)) => format!("contains \"{keyword}\""),
        RuleMatcher::Process(ProcessMatch::Name(name)) => name.clone(),
        RuleMatcher::Process(ProcessMatch::Path(path)) => path.to_string_lossy().into_owned(),
        RuleMatcher::Domain(DomainMatch::Regex(s))
        | RuleMatcher::Process(ProcessMatch::PathRegex(s)) => format!("regex:{s}"),
        RuleMatcher::Process(ProcessMatch::Dir(dir)) => format!("dir:{}", dir.display()),
        RuleMatcher::Port {
            network,
            start,
            end,
        } => {
            use rosetun_config::PortNetwork;
            let prefix = match network {
                PortNetwork::Any => "port",
                PortNetwork::Tcp => "tcp",
                PortNetwork::Udp => "udp",
            };
            if start == end {
                format!("{prefix}:{start}")
            } else {
                format!("{prefix}:{start}-{end}")
            }
        }
        RuleMatcher::IpCidr(cidr) => cidr.clone(),
        RuleMatcher::List { list, category } => category.as_ref().map_or_else(
            || format!("list:{list}"),
            |category| format!("list:{list}:{category}"),
        ),
        RuleMatcher::Group { name, .. } => name.clone(),
    }
}

/// The stored form when it differs from `rule_value_text`, so the UI can
/// show the punycode next to the readable name.
pub fn rule_value_ascii(matcher: &RuleMatcher) -> Option<String> {
    let (domain, suffix) = match matcher {
        RuleMatcher::Domain(DomainMatch::Exact(domain)) => (domain, false),
        RuleMatcher::Domain(DomainMatch::Suffix(domain)) => (domain, true),
        _ => return None,
    };
    let (unicode, _) = idna::domain_to_unicode(domain);
    (unicode != *domain).then(|| {
        if suffix {
            format!("*.{domain}")
        } else {
            domain.clone()
        }
    })
}

#[cfg(test)]
mod matcher_tests {
    use super::*;

    #[test]
    fn process_names_match_without_case_only_when_requested() {
        let upper = RuleMatcher::Process(ProcessMatch::Name("CURL.EXE".into()));
        let lower = RuleMatcher::Process(ProcessMatch::Name("curl.exe".into()));
        assert!(!same_matcher(&upper, &lower, false));
        assert!(same_matcher(&upper, &lower, true));
        assert!(same_matcher(&upper, &upper, false));
        assert!(same_matcher(
            &RuleMatcher::Process(ProcessMatch::Name("Программа.EXE".into())),
            &RuleMatcher::Process(ProcessMatch::Name("программа.exe".into())),
            true,
        ));
    }

    #[test]
    fn windows_paths_and_directories_ignore_case_and_separators() {
        let upper = RuleMatcher::Process(ProcessMatch::Path(PathBuf::from(r"C:\Apps\CURL.EXE")));
        let lower = RuleMatcher::Process(ProcessMatch::Path(PathBuf::from("c:/apps/curl.exe")));
        let name = RuleMatcher::Process(ProcessMatch::Name("CURL.EXE".into()));
        let domain = RuleMatcher::Domain(DomainMatch::Exact("EXAMPLE.COM".into()));
        let other_domain = RuleMatcher::Domain(DomainMatch::Exact("example.com".into()));
        for ignore_case in [false, true] {
            let dir = RuleMatcher::Process(ProcessMatch::Dir(r"C:\Games".into()));
            let other = RuleMatcher::Process(ProcessMatch::Dir("c:/games".into()));
            assert_eq!(same_matcher(&dir, &other, ignore_case), ignore_case);
            assert_eq!(same_matcher(&upper, &lower, ignore_case), ignore_case);
            assert!(same_matcher(&upper, &upper, ignore_case));
            assert!(!same_matcher(&name, &upper, ignore_case));
            assert!(!same_matcher(&domain, &other_domain, ignore_case));
        }
    }
}

#[cfg(test)]
mod domain_tests {
    use super::*;

    #[test]
    fn international_domains_round_trip_with_readable_and_stored_forms() {
        let exact = RuleMatcher::Domain(parse_domain_input("пример.рф").unwrap());
        assert_eq!(rule_value_text(&exact), "пример.рф");
        assert_eq!(
            rule_value_ascii(&exact).as_deref(),
            Some("xn--e1afmkfd.xn--p1ai")
        );
        assert_eq!(
            parse_domain_input(&rule_value_text(&exact)),
            Ok(DomainMatch::Exact("xn--e1afmkfd.xn--p1ai".into()))
        );

        let suffix = RuleMatcher::Domain(parse_domain_input("*.пример.рф").unwrap());
        assert_eq!(rule_value_text(&suffix), "*.пример.рф");
        assert_eq!(
            rule_value_ascii(&suffix).as_deref(),
            Some("*.xn--e1afmkfd.xn--p1ai")
        );
        assert_eq!(
            parse_domain_input(&rule_value_text(&suffix)),
            Ok(DomainMatch::Suffix("xn--e1afmkfd.xn--p1ai".into()))
        );
        assert_eq!(
            rule_value_ascii(&RuleMatcher::Domain(DomainMatch::Exact(
                "example.com".into()
            ))),
            None
        );
    }

    #[test]
    fn exact_domains_need_a_dot_but_top_level_suffixes_are_valid() {
        assert_eq!(parse_domain_input("вф"), Err(RuleInputError::SingleLabel));
        assert_eq!(
            parse_domain_input("localhost"),
            Err(RuleInputError::SingleLabel)
        );
        assert_eq!(
            parse_domain_input("https://localhost/"),
            Err(RuleInputError::SingleLabel)
        );
        assert_eq!(
            parse_domain_input("*.рф"),
            Ok(DomainMatch::Suffix("xn--p1ai".into()))
        );
        assert_eq!(
            parse_domain_input("*.ru"),
            Ok(DomainMatch::Suffix("ru".into()))
        );
    }
}

#[cfg(test)]
mod tests;

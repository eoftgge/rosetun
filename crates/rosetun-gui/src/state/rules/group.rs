use std::collections::{BTreeMap, BTreeSet};

use rosetun_config::{
    DomainMatch, List, ListId, MAX_GROUP_ITEMS, ProcessMatch, RULE_GROUP_NAME_LIMIT, Rule, RuleId,
    RuleMatcher, RuleSetId, RuleTemplate,
};
use rosetun_core::{IpCidrError, RuleDestination};

use super::super::{Action, Job, State};
use crate::errors;
use crate::rules::{ProcessMatchMode, RuleFilter, same_program_name};

#[derive(Default)]
pub(crate) struct TemplatesCatalogDialog {
    /// Per-preset destination overrides; defaults to `template.default_target()`.
    pub(crate) targets: BTreeMap<RuleTemplate, RuleDestination>,
    /// Presets whose item preview list is expanded inside the catalog modal.
    pub(crate) expanded: BTreeSet<RuleTemplate>,
}

impl TemplatesCatalogDialog {
    pub(crate) fn target(&self, template: RuleTemplate) -> RuleDestination {
        self.targets
            .get(&template)
            .cloned()
            .unwrap_or_else(|| template.default_target().into())
    }

    pub(crate) fn set_target(&mut self, template: RuleTemplate, target: RuleDestination) {
        self.targets.insert(template, target);
    }

    pub(crate) fn toggle_expanded(&mut self, template: RuleTemplate) {
        if !self.expanded.insert(template) {
            self.expanded.remove(&template);
        }
    }
}

pub(crate) struct GroupSelectionDialog {
    pub(crate) set: RuleSetId,
    pub(crate) rules: Vec<RuleId>,
    pub(crate) name: String,
    pub(crate) target: RuleDestination,
    pub(crate) mixed_targets: bool,
    pub(crate) error: Option<String>,
    pub(crate) focus: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) enum GroupItemKind {
    #[default]
    Address,
    Process,
    List,
}

pub(crate) struct GroupEditorDialog {
    pub(crate) programs: GroupPrograms,
    pub(crate) set: RuleSetId,
    pub(crate) editing: Option<RuleId>,
    pub(crate) name: String,
    pub(crate) items: Vec<RuleMatcher>,
    pub(crate) target: RuleDestination,
    pub(crate) priority: rosetun_config::FlowPriority,
    pub(crate) item_kind: GroupItemKind,
    pub(crate) subdomains: bool,
    pub(crate) list: Option<ListId>,
    pub(crate) category: String,
    pub(crate) input: String,
    pub(crate) input_error: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) focus: bool,
}

#[derive(Default)]
pub(crate) struct GroupPrograms {
    pub(crate) filter: String,
    draft: String,
    pub(crate) mode: ProcessMatchMode,
    directory: String,
    pattern: String,
    pub(crate) rows: Vec<crate::rules::ProcessGroup>,
    pub(crate) request: Option<u64>,
    pub(crate) error: Option<String>,
    #[cfg(windows)]
    pub(crate) browsing: bool,
}

impl GroupPrograms {
    pub(crate) fn row_matcher(&self, program: &crate::rules::ProcessGroup) -> Option<RuleMatcher> {
        Some(RuleMatcher::Process(match self.mode {
            ProcessMatchMode::Name => ProcessMatch::Name(program.name.clone()),
            ProcessMatchMode::Path => ProcessMatch::Path(program.path.clone()?),
            ProcessMatchMode::Dir | ProcessMatchMode::Regex => return None,
        }))
    }

    pub(crate) fn parse(&self, raw: &str) -> Result<ProcessMatch, rosetun_core::RuleInputError> {
        match self.mode {
            ProcessMatchMode::Dir => rosetun_core::parse_process_input(&format!("dir:{raw}")),
            ProcessMatchMode::Regex => rosetun_core::parse_process_input(&format!("regex:{raw}")),
            ProcessMatchMode::Name => rosetun_core::parse_process_input(raw),
            ProcessMatchMode::Path => match rosetun_core::parse_process_input(raw)? {
                path @ ProcessMatch::Path(_) => Ok(path),
                _ => Err(rosetun_core::RuleInputError::RelativePath),
            },
        }
    }
}

impl GroupEditorDialog {
    pub(crate) fn set_program_mode(&mut self, mode: ProcessMatchMode) {
        if self.programs.mode == mode {
            return;
        }
        for current in [self.programs.mode, mode] {
            match current {
                ProcessMatchMode::Dir => {
                    std::mem::swap(&mut self.input, &mut self.programs.directory);
                }
                ProcessMatchMode::Regex => {
                    std::mem::swap(&mut self.input, &mut self.programs.pattern);
                }
                ProcessMatchMode::Name | ProcessMatchMode::Path => {}
            }
        }
        self.programs.mode = mode;
        self.input_error = None;
    }

    pub(crate) fn new(set: RuleSetId) -> Self {
        Self {
            programs: GroupPrograms::default(),
            set,
            editing: None,
            name: String::new(),
            items: Vec::new(),
            target: RuleDestination::Proxy,
            priority: rosetun_config::FlowPriority::Normal,
            item_kind: GroupItemKind::Address,
            subdomains: true,
            list: None,
            category: String::new(),
            input: String::new(),
            input_error: None,
            error: None,
            focus: true,
        }
    }

    pub(crate) fn for_rule(set: RuleSetId, rule: &Rule) -> Option<Self> {
        let RuleMatcher::Group { name, items } = &rule.matcher else {
            return None;
        };
        Some(Self {
            programs: GroupPrograms::default(),
            set,
            editing: Some(rule.id.clone()),
            name: name.clone(),
            items: items.clone(),
            target: RuleDestination::of(rule),
            priority: rule.priority,
            item_kind: GroupItemKind::Address,
            subdomains: true,
            list: None,
            category: String::new(),
            input: String::new(),
            input_error: None,
            error: None,
            focus: true,
        })
    }

    pub(crate) fn set_item_kind(&mut self, kind: GroupItemKind) {
        if self.item_kind != kind {
            if self.item_kind == GroupItemKind::Process || kind == GroupItemKind::Process {
                std::mem::swap(&mut self.input, &mut self.programs.draft);
            }
            self.item_kind = kind;
            self.input_error = None;
        }
    }

    pub(crate) fn select_list(&mut self, list: ListId) {
        if self.list.as_ref() != Some(&list) {
            self.list = Some(list);
            self.category.clear();
            self.input_error = None;
        }
    }

    pub(crate) fn has_pending_text_input(&self) -> bool {
        matches!(
            self.item_kind,
            GroupItemKind::Address | GroupItemKind::Process
        ) && !self.input.trim().is_empty()
    }

    /// Parses the input for the active `item_kind` and appends to `items`, setting `input_error`
    /// on failure.
    pub(crate) fn commit_input(&mut self) {
        let raw = self.input.trim();
        if raw.is_empty() {
            return;
        }
        let parsed = match self.item_kind {
            GroupItemKind::Address => {
                let mut batch = Vec::new();
                for token in super::address::split_addresses(raw) {
                    match parse_address_item(token, self.subdomains) {
                        Ok(matcher) => batch.push(matcher),
                        Err(message) => {
                            self.input_error = Some(message);
                            return;
                        }
                    }
                }
                batch
            }
            GroupItemKind::Process => match self.programs.parse(raw) {
                Ok(process) => vec![RuleMatcher::Process(process)],
                Err(error) => {
                    self.input_error = Some(capitalize(errors::rule_input(
                        crate::i18n::language(),
                        &error,
                    )));
                    return;
                }
            },
            GroupItemKind::List => return,
        };
        let mut to_add = Vec::new();
        for matcher in parsed {
            let duplicate = self
                .items
                .iter()
                .chain(to_add.iter())
                .any(|item| same_group_item(item, &matcher));
            if !duplicate {
                to_add.push(matcher);
            }
        }
        if to_add.is_empty() {
            self.input_error = Some(tr!("group-item-duplicate"));
            return;
        }
        if self.items.len() + to_add.len() > MAX_GROUP_ITEMS {
            self.input_error = Some(tr!("error-invalid-group"));
            return;
        }
        self.items.extend(to_add);
        self.input.clear();
        self.input_error = None;
        self.error = None;
    }

    /// Validates and appends a `RuleMatcher::List` item for `list` (using `self.category` when the
    /// list format has categories).
    pub(crate) fn commit_list(&mut self, list: &List) {
        let category = if list.format.has_categories() {
            let trimmed = self.category.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        } else {
            None
        };
        if let Err(error) = list.validate_category(category.as_deref()) {
            self.input_error = Some(capitalize(errors::rule_set(
                crate::i18n::language(),
                &error.into(),
            )));
            return;
        }
        let matcher = RuleMatcher::List {
            list: list.id.clone(),
            category,
        };
        if self
            .items
            .iter()
            .any(|item| same_group_item(item, &matcher))
        {
            self.input_error = Some(tr!("group-item-duplicate"));
            return;
        }
        if self.items.len() >= MAX_GROUP_ITEMS {
            self.input_error = Some(tr!("error-invalid-group"));
            return;
        }
        self.items.push(matcher);
        self.category.clear();
        self.input_error = None;
        self.error = None;
    }

    pub(crate) fn toggle_list_category(&mut self, list: &List, category: &str) {
        let matcher = RuleMatcher::List {
            list: list.id.clone(),
            category: Some(category.to_owned()),
        };
        self.toggle_item(matcher);
    }

    pub(crate) fn contains_item(&self, matcher: &RuleMatcher) -> bool {
        self.items.iter().any(|item| same_group_item(item, matcher))
    }

    pub(crate) fn toggle_item(&mut self, matcher: RuleMatcher) {
        if let Some(index) = self
            .items
            .iter()
            .position(|item| same_group_item(item, &matcher))
        {
            self.items.remove(index);
            self.input_error = None;
            self.error = None;
            return;
        }
        if self.items.len() >= MAX_GROUP_ITEMS {
            self.input_error = Some(tr!("error-invalid-group"));
            return;
        }
        self.items.push(matcher);
        self.input_error = None;
        self.error = None;
    }

    pub(crate) fn contains_list_category(&self, list: &ListId, category: &str) -> bool {
        self.items.iter().any(|item| {
            matches!(
                item,
                RuleMatcher::List { list: id, category: Some(cat) }
                    if id == list && cat == category
            )
        })
    }

    pub(crate) fn remove_item(&mut self, index: usize) {
        if index < self.items.len() {
            self.items.remove(index);
            self.error = None;
        }
    }

    /// Moves the item at `from` to `to`, keeping the other items in order.
    pub(crate) fn move_item(&mut self, from: usize, to: usize) {
        if from < self.items.len() && to < self.items.len() && from != to {
            let item = self.items.remove(from);
            self.items.insert(to, item);
            self.error = None;
        }
    }
}

/// Parses a single address token: IP/CIDR, explicit suffix (`*.ru` / `.ru`), or domain whose
/// subdomain matching follows `include_subdomains`.
fn parse_address_item(token: &str, include_subdomains: bool) -> Result<RuleMatcher, String> {
    match rosetun_core::parse_ip_cidr(token) {
        Ok(cidr) => return Ok(RuleMatcher::IpCidr(cidr)),
        Err(IpCidrError::HostBits { corrected }) => {
            return Err(tr!("ip-host-bits", corrected = corrected));
        }
        Err(IpCidrError::Invalid) => {}
    }
    match rosetun_core::parse_address_input(token) {
        Ok(RuleMatcher::Domain(domain)) => Ok(RuleMatcher::Domain(rosetun_core::with_subdomains(
            domain,
            include_subdomains,
        ))),
        Ok(other) => Ok(other),
        Err(error) => Err(capitalize(errors::rule_input(
            crate::i18n::language(),
            &error,
        ))),
    }
}

fn capitalize(text: String) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => text,
    }
}

fn same_group_item(a: &RuleMatcher, b: &RuleMatcher) -> bool {
    match (a, b) {
        (
            RuleMatcher::Domain(DomainMatch::Exact(a)),
            RuleMatcher::Domain(DomainMatch::Exact(b)),
        )
        | (
            RuleMatcher::Domain(DomainMatch::Suffix(a)),
            RuleMatcher::Domain(DomainMatch::Suffix(b)),
        )
        | (
            RuleMatcher::Domain(DomainMatch::Keyword(a)),
            RuleMatcher::Domain(DomainMatch::Keyword(b)),
        ) => a.eq_ignore_ascii_case(b),
        (
            RuleMatcher::Process(ProcessMatch::Name(a)),
            RuleMatcher::Process(ProcessMatch::Name(b)),
        ) => same_program_name(a, b),
        (
            RuleMatcher::Process(ProcessMatch::Path(a)),
            RuleMatcher::Process(ProcessMatch::Path(b)),
        )
        | (
            RuleMatcher::Process(ProcessMatch::Dir(a)),
            RuleMatcher::Process(ProcessMatch::Dir(b)),
        ) => {
            if cfg!(windows) {
                rosetun_config::windows_rule_path(a) == rosetun_config::windows_rule_path(b)
            } else {
                a == b
            }
        }
        _ => a == b,
    }
}

impl State {
    pub(super) fn act_rule_groups(&mut self, action: Action) -> Option<Job> {
        match action {
            Action::Rules(crate::state::RulesAction::OpenTemplatesCatalog) => {
                if self.config_ready && self.selected_rules().is_some() {
                    self.rules
                        .screen
                        .templates_catalog
                        .get_or_insert_with(TemplatesCatalogDialog::default);
                }
            }
            Action::Rules(crate::state::RulesAction::CloseTemplatesCatalog) => {
                self.rules.screen.templates_catalog = None;
            }
            Action::Rules(crate::state::RulesAction::AddPresetGroup(template, destination)) => {
                if self.can_edit_rules()
                    && let Some(set) = self.selected_rules()
                {
                    let name = crate::i18n::template_name(template);
                    let matcher = template.to_group(name);
                    return self.start_rule_edit(Job::Rules(crate::state::RulesJob::AddRule(
                        set.id.clone(),
                        matcher,
                        destination,
                        rosetun_config::FlowPriority::Normal,
                    )));
                }
            }
            Action::Rules(crate::state::RulesAction::ToggleGroupExpanded(id)) => {
                let expanded = &mut self.rules.screen.expanded_groups;
                if !expanded.insert(id.clone()) {
                    expanded.remove(&id);
                }
            }
            Action::Rules(crate::state::RulesAction::OpenGroupSelection) => {
                if self.can_edit_rules()
                    && self.rules.screen.group_selection.is_none()
                    && let Some(set) = self.selected_rules()
                {
                    let ids = self.selected_rule_ids();
                    if ids.len() >= 2 {
                        let first_target = set
                            .rules
                            .iter()
                            .find(|rule| rule.id == ids[0])
                            .map_or(RuleDestination::Proxy, RuleDestination::of);
                        let mixed_targets = ids.iter().any(|id| {
                            set.rules
                                .iter()
                                .find(|rule| &rule.id == id)
                                .is_some_and(|rule| RuleDestination::of(rule) != first_target)
                        });
                        self.rules.screen.group_selection = Some(GroupSelectionDialog {
                            set: set.id.clone(),
                            rules: ids,
                            name: String::new(),
                            target: first_target,
                            mixed_targets,
                            error: None,
                            focus: true,
                        });
                    }
                }
            }
            Action::Rules(crate::state::RulesAction::CancelGroupSelection) => {
                if !self.operations.rules_edit {
                    self.rules.screen.group_selection = None;
                }
            }
            Action::Rules(crate::state::RulesAction::SubmitGroupSelection) => {
                if self.can_edit_rules()
                    && let Some(dialog) = &mut self.rules.screen.group_selection
                {
                    let name = dialog.name.trim().to_owned();
                    if name.is_empty() || name.chars().count() > RULE_GROUP_NAME_LIMIT {
                        dialog.error = Some(tr!("group-name-empty-error"));
                        return None;
                    }
                    let job = Job::Rules(crate::state::RulesJob::GroupRules(
                        dialog.set.clone(),
                        dialog.rules.clone(),
                        name,
                        dialog.target.clone(),
                    ));
                    dialog.error = None;
                    return self.start_rule_edit(job);
                }
            }
            Action::Rules(crate::state::RulesAction::AddRulesToGroup(rules, target_group)) => {
                if self.can_edit_rules()
                    && let Some(set) = self.selected_rules()
                    && set.rules.iter().any(|item| {
                        item.id == target_group && matches!(item.matcher, RuleMatcher::Group { .. })
                    })
                {
                    let sources: Vec<RuleId> = rules
                        .into_iter()
                        .filter(|id| {
                            id != &target_group && set.rules.iter().any(|item| item.id == *id)
                        })
                        .collect();
                    if !sources.is_empty() {
                        let set_id = set.id.clone();
                        for id in &sources {
                            self.rules.screen.expanded_groups.remove(id);
                        }
                        return self.start_rule_edit(Job::Rules(
                            crate::state::RulesJob::AddRulesToGroup(set_id, sources, target_group),
                        ));
                    }
                }
            }
            Action::Rules(crate::state::RulesAction::UngroupRule(rule)) => {
                if self.can_edit_rules()
                    && let Some(set_id) = self.selected_rules().and_then(|set| {
                        set.rules
                            .iter()
                            .any(|item| {
                                item.id == rule && matches!(item.matcher, RuleMatcher::Group { .. })
                            })
                            .then(|| set.id.clone())
                    })
                {
                    self.rules.screen.expanded_groups.remove(&rule);
                    return self.start_rule_edit(Job::Rules(crate::state::RulesJob::UngroupRule(
                        set_id, rule,
                    )));
                }
            }
            Action::Rules(crate::state::RulesAction::RemoveGroupItem(rule, index)) => {
                if self.can_edit_rules()
                    && let Some(set_id) = self.selected_rules().and_then(|set| {
                        set.rules
                            .iter()
                            .any(|item| {
                                item.id == rule
                                    && matches!(
                                        &item.matcher,
                                        RuleMatcher::Group { items, .. }
                                            if items.len() > 1 && index < items.len()
                                    )
                            })
                            .then(|| set.id.clone())
                    })
                {
                    return self.start_rule_edit(Job::Rules(
                        crate::state::RulesJob::RemoveGroupItem(set_id, rule, index),
                    ));
                }
            }
            Action::Rules(crate::state::RulesAction::OpenNewGroup) => {
                if self.can_edit_rules()
                    && self.rules.screen.group_editor.is_none()
                    && let Some(set_id) = self.selected_rules().map(|set| set.id.clone())
                {
                    self.rules.screen.templates_catalog = None;
                    self.rules.screen.group_editor = Some(GroupEditorDialog::new(set_id));
                }
            }
            Action::Rules(crate::state::RulesAction::CancelGroupEditor) => {
                if !self.operations.rules_edit {
                    self.rules.screen.group_editor = None;
                }
            }
            Action::Rules(crate::state::RulesAction::SubmitGroupEditor) => {
                if self.can_edit_rules()
                    && let Some(dialog) = &mut self.rules.screen.group_editor
                {
                    if dialog.has_pending_text_input() {
                        dialog.commit_input();
                        if dialog.input_error.is_some() {
                            return None;
                        }
                    }
                    let name = dialog.name.trim().to_owned();
                    if name.is_empty() || name.chars().count() > RULE_GROUP_NAME_LIMIT {
                        dialog.error = Some(tr!("group-name-empty-error"));
                        return None;
                    }
                    if dialog.items.is_empty() {
                        dialog.error = Some(tr!("group-empty-error"));
                        return None;
                    }
                    let matcher = RuleMatcher::Group {
                        name,
                        items: dialog.items.clone(),
                    };
                    let target = dialog.target.clone();
                    let priority = if target == RuleDestination::Block {
                        rosetun_config::FlowPriority::Normal
                    } else {
                        dialog.priority
                    };
                    let set_id = dialog.set.clone();
                    let editing = dialog.editing.clone();
                    dialog.error = None;
                    let job = if let Some(id) = editing {
                        let unchanged = self
                            .selected_rules()
                            .and_then(|set| set.rules.iter().find(|rule| rule.id == id))
                            .is_some_and(|current| {
                                current.matcher == matcher
                                    && RuleDestination::of(current) == target
                                    && current.priority == priority
                            });
                        if unchanged {
                            self.rules.screen.group_editor = None;
                            return None;
                        }
                        Job::Rules(crate::state::RulesJob::UpdateRule(
                            set_id, id, matcher, target, priority,
                        ))
                    } else {
                        Job::Rules(crate::state::RulesJob::AddRule(
                            set_id, matcher, target, priority,
                        ))
                    };
                    return self.start_rule_edit(job);
                }
            }
            _ => unreachable!("only group rule actions are dispatched here"),
        }
        None
    }

    fn focus_group_rule(&mut self, id: RuleId) {
        self.rules.screen.clear_selection();
        self.rules.screen.selected_rules.insert(id.clone());
        self.rules.screen.selection_anchor = Some(id.clone());
        self.rules.screen.reveal_selection = true;
        let next = self
            .rules
            .screen
            .highlight_rule
            .as_ref()
            .map_or(1, |(_, generation)| generation.wrapping_add(1));
        self.rules.screen.highlight_rule = Some((id, next));
    }

    pub(super) fn finish_group_selection(
        &mut self,
        result: Result<Rule, rosetun_core::RuleSetError>,
    ) {
        self.operations.rules_edit = false;
        match result {
            Ok(group) => {
                self.rules.screen.group_selection = None;
                self.focus_group_rule(group.id);
            }
            Err(error) => {
                let message = self.text(&errors::rule_set(crate::i18n::language(), &error));
                if let Some(dialog) = &mut self.rules.screen.group_selection {
                    dialog.error = Some(message);
                } else {
                    self.operation_error = Some(message);
                }
            }
        }
    }

    pub(super) fn finish_add_rules_to_group(
        &mut self,
        result: Result<Rule, rosetun_core::RuleSetError>,
    ) {
        self.operations.rules_edit = false;
        match result {
            Ok(group) => self.focus_group_rule(group.id),
            Err(error) => {
                self.operation_error =
                    Some(self.text(&errors::rule_set(crate::i18n::language(), &error)));
            }
        }
    }

    pub(super) fn finish_group_editor(&mut self, result: Result<(), rosetun_core::RuleSetError>) {
        self.operations.rules_edit = false;
        match result {
            Ok(()) => {
                self.rules.screen.group_editor = None;
                self.rules.screen.filter = RuleFilter::default();
                self.rules.screen.clear_selection();
            }
            Err(error) => {
                let message = self.text(&errors::rule_set(crate::i18n::language(), &error));
                if let Some(dialog) = &mut self.rules.screen.group_editor {
                    dialog.error = Some(message);
                } else {
                    self.operation_error = Some(message);
                }
            }
        }
    }
}

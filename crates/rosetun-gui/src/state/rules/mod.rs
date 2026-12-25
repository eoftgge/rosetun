use std::collections::BTreeSet;

use rosetun_config::{RuleId, RuleSet, RuleSetId, RuleTarget};
use rosetun_core::RuleDestination;

use super::{Action, Job, RulesAction, Screen, State};
use crate::errors;
use crate::reorder::drop_target;
use crate::rules::{RuleFilter, visible_rules};
use crate::worker::RulesEvent;

mod address;
mod check;
mod dialog;
pub(crate) mod exchange;
mod group;
mod history;
mod recent;

pub(crate) use address::{AddressError, MAX_ADDRESSES};
pub(crate) use check::{AddressCheck, CheckLine};
#[cfg(test)]
pub(crate) use dialog::PROCESS_LIST_STALE_MS;
pub(crate) use dialog::{AddRuleDialog, ChosenProgram, MAX_PROGRAMS, RuleInputKind};
pub(crate) use group::{
    GroupEditorDialog, GroupItemKind, GroupSelectionDialog, TemplatesCatalogDialog,
};
use history::RuleHistory;
pub(crate) use history::UndoNotice;
#[cfg(test)]
pub(crate) use history::{MAX_UNDO_RULES, MAX_UNDO_STEPS, UNDO_NOTICE_MS};
pub(crate) use recent::RecentSite;

pub(crate) enum NameDialogKind {
    Create,
    Rename(RuleSetId),
}

pub(crate) struct NameDialog {
    pub(crate) kind: NameDialogKind,
    pub(crate) name: String,
    pub(crate) error: Option<String>,
    pub(crate) focus: bool,
}

#[derive(Default)]
pub(crate) struct RuleScreen {
    pub(crate) selected_set: Option<RuleSetId>,
    pub(crate) filter: RuleFilter,
    pub(crate) selected_rules: BTreeSet<RuleId>,
    pub(crate) selection_anchor: Option<RuleId>,
    /// Group rules whose accordion drawer is expanded in the table.
    pub(crate) expanded_groups: BTreeSet<RuleId>,
    pub(crate) templates_catalog: Option<TemplatesCatalogDialog>,
    pub(crate) group_selection: Option<GroupSelectionDialog>,
    pub(crate) group_editor: Option<GroupEditorDialog>,
    pub(crate) name: Option<NameDialog>,
    /// The set waiting for the user's confirmation of its deletion.
    pub(crate) delete_set: Option<RuleSetId>,
    pub(crate) add: Option<AddRuleDialog>,
    /// Selected once the rules being deleted are gone.
    select_after_delete: Option<RuleId>,
    /// The selection moved by a key; the table scrolls it into view once.
    pub(crate) reveal_selection: bool,
    /// Rule briefly highlighted in the table after creating or adding to a group.
    pub(crate) highlight_rule: Option<(RuleId, u64)>,
    opened: bool,
}

impl RuleScreen {
    pub(super) fn clear_selection(&mut self) {
        self.selected_rules.clear();
        self.selection_anchor = None;
    }
}

#[derive(Default)]
pub(crate) struct RulesState {
    pub(crate) exchange: exchange::ExchangeState,
    pub(crate) screen: RuleScreen,
    pub(crate) history: RuleHistory,
    /// The "check an address or program" field and what it has read.
    pub(crate) check: AddressCheck,
    next_process_request: u64,
}

impl State {
    pub(crate) fn selected_rules(&self) -> Option<&RuleSet> {
        let id = self.rules.screen.selected_set.as_ref()?;
        self.config.rule_sets.iter().find(|set| &set.id == id)
    }

    fn visible_rule_ids(&self) -> Vec<RuleId> {
        self.selected_rules()
            .map(|set| {
                visible_rules(set, &self.rules.screen.filter)
                    .into_iter()
                    .map(|(_, rule)| rule.id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn selected_rule_ids(&self) -> Vec<RuleId> {
        self.visible_rule_ids()
            .into_iter()
            .filter(|id| self.rules.screen.selected_rules.contains(id))
            .collect()
    }

    fn select_rule(&mut self, rule: RuleId, additive: bool, range: bool) {
        let visible = self.visible_rule_ids();
        let Some(index) = visible.iter().position(|id| id == &rule) else {
            return;
        };
        let selection = &mut self.rules.screen.selected_rules;
        if range {
            let anchor = self
                .rules
                .screen
                .selection_anchor
                .as_ref()
                .filter(|id| selection.contains(*id))
                .and_then(|id| visible.iter().position(|item| item == id))
                .or_else(|| visible.iter().rposition(|id| selection.contains(id)))
                .unwrap_or(index);
            selection.clear();
            selection.extend(
                visible[anchor.min(index)..=anchor.max(index)]
                    .iter()
                    .cloned(),
            );
            self.rules.screen.selection_anchor = Some(visible[anchor].clone());
        } else if additive {
            if selection.insert(rule.clone()) {
                self.rules.screen.selection_anchor = Some(rule);
            } else {
                selection.remove(&rule);
                self.rules.screen.selection_anchor = visible
                    .iter()
                    .rev()
                    .find(|id| selection.contains(*id))
                    .cloned();
            }
        } else {
            selection.clear();
            selection.insert(rule.clone());
            self.rules.screen.selection_anchor = Some(rule);
        }
    }

    fn step_rule_selection(&mut self, down: bool) {
        let visible = self.visible_rule_ids();
        let selection = &self.rules.screen.selected_rules;
        let Some(index) = self
            .rules
            .screen
            .selection_anchor
            .as_ref()
            .filter(|id| selection.contains(*id))
            .and_then(|id| visible.iter().position(|item| item == id))
            .or_else(|| visible.iter().rposition(|id| selection.contains(id)))
        else {
            return;
        };
        let next = if down {
            (index + 1).min(visible.len() - 1)
        } else {
            index.saturating_sub(1)
        };
        self.select_rule(visible[next].clone(), false, false);
        self.rules.screen.reveal_selection = true;
    }

    /// The visible rule that takes the selection once `deleted` are gone:
    /// the next one below them, or the nearest above.
    fn neighbor_after_delete(&self, deleted: &[RuleId]) -> Option<RuleId> {
        let visible = self.visible_rule_ids();
        let last = visible.iter().rposition(|id| deleted.contains(id))?;
        visible[last + 1..]
            .iter()
            .find(|id| !deleted.contains(id))
            .or_else(|| {
                visible[..last]
                    .iter()
                    .rev()
                    .find(|id| !deleted.contains(id))
            })
            .cloned()
    }

    fn delete_rules(&mut self, rules: Vec<RuleId>) -> Option<Job> {
        let set = self.selected_rules()?;
        if rules.is_empty()
            || !rules
                .iter()
                .all(|id| set.rules.iter().any(|rule| &rule.id == id))
        {
            return None;
        }
        let set = set.id.clone();
        self.rules.screen.select_after_delete = rules
            .iter()
            .any(|id| self.rules.screen.selected_rules.contains(id))
            .then(|| self.neighbor_after_delete(&rules))
            .flatten();
        let job = match <[RuleId; 1]>::try_from(rules) {
            Ok([rule]) => Job::Rules(crate::state::RulesJob::RemoveRule(set, rule)),
            Err(rules) => Job::Rules(crate::state::RulesJob::RemoveRules(set, rules)),
        };
        self.start_rule_edit(job)
    }

    pub(crate) fn can_edit_rules(&self) -> bool {
        self.config_ready
            && !self.rules.exchange.busy
            && !self.operations.rules_edit
            && !self.operations.rules
            && !self.operations.helper
    }

    fn preferred_set(&self) -> Option<RuleSetId> {
        self.config
            .active_rules()
            .or_else(|| self.config.rule_sets.first())
            .map(|set| set.id.clone())
    }

    pub(super) fn reconcile_selected_set(&mut self) {
        let previous = self.rules.screen.selected_set.clone();
        if self.rules.screen.opened && self.selected_rules().is_none() {
            self.rules.screen.selected_set = self.preferred_set();
        }
        if self.rules.screen.selected_set == previous {
            let existing: BTreeSet<_> = self
                .selected_rules()
                .into_iter()
                .flat_map(|set| set.rules.iter().map(|rule| rule.id.clone()))
                .collect();
            self.rules
                .screen
                .selected_rules
                .retain(|id| existing.contains(id));
            self.rules
                .screen
                .expanded_groups
                .retain(|id| existing.contains(id));
            if self
                .rules
                .screen
                .selection_anchor
                .as_ref()
                .is_some_and(|id| !self.rules.screen.selected_rules.contains(id))
            {
                self.rules.screen.selection_anchor = None;
            }
        } else {
            self.rules.screen.clear_selection();
            self.rules.screen.expanded_groups.clear();
        }
        if self
            .rules
            .screen
            .add
            .as_ref()
            .is_some_and(|dialog| !self.config.rule_sets.iter().any(|set| set.id == dialog.set))
        {
            self.rules.screen.add = None;
        }
        if self
            .rules
            .screen
            .group_selection
            .as_ref()
            .is_some_and(|dialog| !self.config.rule_sets.iter().any(|set| set.id == dialog.set))
        {
            self.rules.screen.group_selection = None;
        }
        if self
            .rules
            .screen
            .group_editor
            .as_ref()
            .is_some_and(|dialog| !self.config.rule_sets.iter().any(|set| set.id == dialog.set))
        {
            self.rules.screen.group_editor = None;
        }
        if self.selected_rules().is_none() {
            self.rules.screen.templates_catalog = None;
        }
    }

    fn name_error(&mut self, error: String) {
        let message = self.text(&error);
        if let Some(dialog) = &mut self.rules.screen.name {
            dialog.error = Some(message);
        } else {
            self.operation_error = Some(message);
        }
    }

    fn finish_rule_edit(&mut self, result: Result<(), rosetun_core::RuleSetError>) {
        self.operations.rules_edit = false;
        self.operation_error = result
            .err()
            .map(|error| self.text(&errors::rule_set(crate::i18n::language(), &error)));
    }

    fn finish_dialog_rule_edit(&mut self, result: Result<(), rosetun_core::RuleSetError>) {
        if self.rules.screen.group_editor.is_some() {
            self.finish_group_editor(result);
            return;
        }
        self.operations.rules_edit = false;
        if self.rules.screen.add.is_some() {
            match result {
                Ok(()) => {
                    self.rules.screen.add = None;
                    self.rules.screen.filter = RuleFilter::default();
                    self.rules.screen.clear_selection();
                }
                Err(error) => {
                    let message = self.text(&errors::rule_set(crate::i18n::language(), &error));
                    if let Some(dialog) = &mut self.rules.screen.add {
                        dialog.busy = false;
                        dialog.error = Some(message);
                    }
                }
            }
        } else {
            self.operation_error = result
                .err()
                .map(|error| self.text(&errors::rule_set(crate::i18n::language(), &error)));
        }
    }

    /// Adds the temporary rule once its new exit is saved and the config reloaded.
    pub(crate) fn take_rule_resubmit(&mut self) -> Option<Job> {
        let dialog = self.rules.screen.add.as_mut()?;
        if !std::mem::take(&mut dialog.resubmit) {
            return None;
        }
        self.act(Action::Rules(RulesAction::SubmitAddRule))
    }

    pub(super) fn start_rule_edit(&mut self, job: Job) -> Option<Job> {
        self.operations.rules_edit = true;
        self.operation_error = None;
        Some(job)
    }

    pub(super) fn reduce_rules(&mut self, event: RulesEvent) {
        match event {
            RulesEvent::CreateRuleSet(result) => {
                self.operations.rules_edit = false;
                match result {
                    Ok(set) => {
                        self.rules.screen.selected_set = Some(set.id);
                        self.rules.screen.name = None;
                    }
                    Err(error) => {
                        self.name_error(errors::rule_set(crate::i18n::language(), &error));
                    }
                }
            }
            RulesEvent::RenameRuleSet(result) => {
                self.operations.rules_edit = false;
                match result {
                    Ok(()) => self.rules.screen.name = None,
                    Err(error) => {
                        self.name_error(errors::rule_set(crate::i18n::language(), &error));
                    }
                }
            }
            RulesEvent::DeleteRuleSet(result) => {
                self.rules.screen.delete_set = None;
                self.finish_rule_edit(result);
            }
            RulesEvent::SetDefaultTarget(result) => {
                self.finish_rule_edit(result);
            }
            RulesEvent::Processes { request, result } => self.reduce_processes(request, result),
            #[cfg(windows)]
            RulesEvent::BrowsedExecutable(path) => self.reduce_browsed_executable(path),
            RulesEvent::RulesRead(result) => self.reduce_rules_read(result),
            RulesEvent::RulesWritten(result) => self.reduce_rules_written(result),
            RulesEvent::ImportRules(result) => self.finish_import_rules(result),
            RulesEvent::AddRule(result) => {
                self.finish_dialog_rule_edit(result.map(|_| ()));
            }
            RulesEvent::AddRules(result) => {
                if let Some(id) = self.session.keep_temporary.take() {
                    let saved = result
                        .as_ref()
                        .ok()
                        .and_then(|rules| rules.added.first().cloned());
                    self.finish_rule_edit(result.map(|_| ()));
                    if self.session.temporary_rules_loaded {
                        self.session.keep_apply = saved.map(|rule| (id, rule));
                    }
                } else {
                    self.finish_dialog_rule_edit(result.map(|_| ()));
                }
            }
            RulesEvent::UpdateRule(result) => {
                self.finish_dialog_rule_edit(result);
            }
            RulesEvent::SetRuleTarget(result) => {
                self.finish_rule_edit(result);
            }
            RulesEvent::CreateExit(result) => {
                self.operations.rules_edit = false;
                let message = result
                    .as_ref()
                    .err()
                    .map(|error| self.text(&errors::exit(crate::i18n::language(), error)));
                if let Some(dialog) = &mut self.rules.screen.add {
                    dialog.busy = false;
                    match result {
                        Ok(exit) => {
                            dialog.target = RuleDestination::Exit(exit.id);
                            dialog.resubmit = true;
                        }
                        Err(_) => dialog.error = message,
                    }
                } else {
                    self.operation_error = message;
                }
            }
            RulesEvent::SetRuleEnabled(result) => {
                self.finish_rule_edit(result);
            }
            RulesEvent::MoveRule(result) => {
                self.finish_rule_edit(result);
            }
            RulesEvent::MoveRules(result) => {
                self.finish_rule_edit(result);
            }
            RulesEvent::RemoveRule(result) | RulesEvent::RemoveRules(result) => {
                let next = self.rules.screen.select_after_delete.take();
                if result.is_ok() {
                    self.rules.screen.clear_selection();
                    if let Some(next) = next {
                        self.select_rule(next, false, false);
                    }
                }
                self.finish_rule_edit(result);
            }
            RulesEvent::GroupRules(result) => {
                self.finish_group_selection(result);
            }
            RulesEvent::AddRulesToGroup(result) => {
                self.finish_add_rules_to_group(result);
            }
            RulesEvent::UngroupRule(result) => {
                if result.is_ok() {
                    self.rules.screen.clear_selection();
                }
                self.finish_rule_edit(result.map(|_| ()));
            }
            RulesEvent::RemoveGroupItem(result) => {
                self.finish_rule_edit(result);
            }
            RulesEvent::RestoreRuleSets(result) => {
                self.reduce_rule_restore(result);
            }
        }
    }

    pub(super) fn act_rules(&mut self, action: RulesAction) -> Option<Job> {
        match action {
            RulesAction::OpenRules => {
                if !self.rules.screen.opened {
                    self.rules.screen.selected_set = self.preferred_set();
                    self.rules.screen.clear_selection();
                }
                self.rules.screen.opened = true;
                return self.show_screen(Screen::Rules);
            }
            RulesAction::OpenActiveRules => {
                self.lists.tab = super::RulesTab::Rules;
                let preferred = self.preferred_set();
                if self.rules.screen.selected_set != preferred {
                    self.rules.screen.clear_selection();
                }
                self.rules.screen.selected_set = preferred;
                self.rules.screen.opened = true;
                return self.show_screen(Screen::Rules);
            }
            RulesAction::ChooseRuleSet(id) => {
                if self.config.rule_sets.iter().any(|set| set.id == id) {
                    if self.rules.screen.selected_set.as_ref() != Some(&id) {
                        self.rules.screen.clear_selection();
                    }
                    self.rules.screen.selected_set = Some(id);
                }
            }
            RulesAction::SetRuleTypeFilter(kind) => {
                if self.rules.screen.filter.kind != kind {
                    self.rules.screen.filter.kind = kind;
                    self.rules.screen.clear_selection();
                }
            }
            RulesAction::SetRuleTargetFilter(target) => {
                let filter = &mut self.rules.screen.filter;
                if filter.target != target || filter.exit.is_some() {
                    filter.target = target;
                    filter.exit = None;
                    self.rules.screen.clear_selection();
                }
            }
            RulesAction::SetRuleExitFilter(exit) => {
                let filter = &mut self.rules.screen.filter;
                if filter.exit.as_ref() != Some(&exit) {
                    filter.target = Some(RuleTarget::Exit);
                    filter.exit = Some(exit);
                    self.rules.screen.clear_selection();
                }
            }
            RulesAction::SelectRule {
                rule,
                additive,
                range,
            } => {
                if self.screen == Screen::Rules {
                    self.select_rule(rule, additive, range);
                }
            }
            RulesAction::SelectVisibleRules => {
                if self.screen == Screen::Rules {
                    let visible = self.visible_rule_ids();
                    self.rules.screen.selected_rules = visible.iter().cloned().collect();
                    self.rules.screen.selection_anchor = visible.last().cloned();
                }
            }
            RulesAction::ClearRuleSelection => {
                self.rules.screen.clear_selection();
            }
            RulesAction::ShowCheckedRule(rule) => {
                self.show_checked_rule(rule);
            }
            RulesAction::StepRuleSelection { down } => {
                if self.screen == Screen::Rules {
                    self.step_rule_selection(down);
                }
            }
            RulesAction::OpenCreateSet => {
                if self.can_edit_rules() && self.rules.screen.name.is_none() {
                    self.rules.screen.name = Some(NameDialog {
                        kind: NameDialogKind::Create,
                        name: tr!("basic").to_owned(),
                        error: None,
                        focus: true,
                    });
                }
            }
            RulesAction::OpenRenameSet => {
                if self.can_edit_rules()
                    && self.rules.screen.name.is_none()
                    && let Some(set) = self.selected_rules()
                {
                    self.rules.screen.name = Some(NameDialog {
                        kind: NameDialogKind::Rename(set.id.clone()),
                        name: set.name.clone(),
                        error: None,
                        focus: true,
                    });
                }
            }
            RulesAction::CancelSetName => {
                if !self.operations.rules_edit {
                    self.rules.screen.name = None;
                }
            }
            RulesAction::SubmitSetName => {
                if self.can_edit_rules()
                    && let Some(dialog) = &self.rules.screen.name
                    && !dialog.name.trim().is_empty()
                {
                    let name = dialog.name.trim().to_owned();
                    let job = match &dialog.kind {
                        NameDialogKind::Create => {
                            Job::Rules(crate::state::RulesJob::CreateRuleSet(name))
                        }
                        NameDialogKind::Rename(id) => {
                            Job::Rules(crate::state::RulesJob::RenameRuleSet(id.clone(), name))
                        }
                    };
                    if let Some(dialog) = &mut self.rules.screen.name {
                        dialog.error = None;
                    }
                    return self.start_rule_edit(job);
                }
            }
            RulesAction::RequestDeleteSet => {
                if self.can_edit_rules()
                    && self.rules.screen.delete_set.is_none()
                    && let Some(set) = self.selected_rules()
                {
                    self.rules.screen.delete_set = Some(set.id.clone());
                }
            }
            RulesAction::CancelDeleteSet => {
                if !self.operations.rules_edit {
                    self.rules.screen.delete_set = None;
                }
            }
            RulesAction::ConfirmDeleteSet => {
                if self.can_edit_rules()
                    && let Some(id) = &self.rules.screen.delete_set
                {
                    return self.start_rule_edit(Job::Rules(
                        crate::state::RulesJob::DeleteRuleSet(id.clone()),
                    ));
                }
            }
            RulesAction::DeleteRule(rule) => {
                if self.can_edit_rules() {
                    return self.delete_rules(vec![rule]);
                }
            }
            RulesAction::DeleteSelectedRules => {
                if self.can_edit_rules() {
                    let rules = self.selected_rule_ids();
                    return self.delete_rules(rules);
                }
            }
            RulesAction::SetDefaultTarget(target) => {
                if self.can_edit_rules()
                    && matches!(target, RuleTarget::Proxy | RuleTarget::Direct)
                    && let Some(set) = self.selected_rules()
                    && set.default_target != target
                {
                    return self.start_rule_edit(Job::Rules(
                        crate::state::RulesJob::SetDefaultTarget(set.id.clone(), target),
                    ));
                }
            }
            RulesAction::OpenTemplatesCatalog => self.open_templates_catalog(),
            RulesAction::CloseTemplatesCatalog => self.close_templates_catalog(),
            RulesAction::AddPresetGroup(template, destination) => {
                return self.add_preset_group(template, destination);
            }
            RulesAction::ToggleGroupExpanded(id) => self.toggle_group_expanded(id),
            RulesAction::OpenGroupSelection => self.open_group_selection(),
            RulesAction::CancelGroupSelection => self.cancel_group_selection(),
            RulesAction::SubmitGroupSelection => return self.submit_group_selection(),
            RulesAction::AddRulesToGroup(rules, target_group) => {
                return self.add_rules_to_group(rules, target_group);
            }
            RulesAction::UngroupRule(rule) => return self.ungroup_rule(rule),
            RulesAction::RemoveGroupItem(rule, index) => {
                return self.remove_group_item(rule, index);
            }
            RulesAction::OpenNewGroup => self.open_new_group(),
            RulesAction::CancelGroupEditor => self.cancel_group_editor(),
            RulesAction::SubmitGroupEditor => return self.submit_group_editor(),
            RulesAction::OpenAddRule => return self.open_add_rule(),
            RulesAction::OpenAddRuleFor(matcher) => return self.open_add_rule_for(matcher),
            RulesAction::OpenEditRule(id) => return self.open_edit_rule(id),
            RulesAction::CancelAddRule => self.cancel_add_rule(),
            RulesAction::SelectRuleInput(kind) => return self.select_rule_input(kind),
            RulesAction::CorrectRuleIps => self.correct_rule_ips(),
            RulesAction::RefreshProcesses => return self.load_processes(),
            RulesAction::SubmitAddRule => return self.submit_add_rule(),
            #[cfg(windows)]
            RulesAction::BrowseExecutable => return self.browse_executable(),
            RulesAction::SetRuleTarget(rule, target) => {
                if self.can_edit_rules()
                    && let Some(set) = self.selected_rules()
                    && set
                        .rules
                        .iter()
                        .any(|item| item.id == rule && RuleDestination::of(item) != target)
                {
                    return self.start_rule_edit(Job::Rules(
                        crate::state::RulesJob::SetRuleTarget(set.id.clone(), rule, target),
                    ));
                }
            }
            RulesAction::SetRuleEnabled(rule, enabled) => {
                if self.can_edit_rules()
                    && let Some(set) = self.selected_rules()
                    && set
                        .rules
                        .iter()
                        .any(|item| item.id == rule && item.enabled != enabled)
                {
                    return self.start_rule_edit(Job::Rules(
                        crate::state::RulesJob::SetRuleEnabled(set.id.clone(), rule, enabled),
                    ));
                }
            }
            RulesAction::DropRule(rule, slot) => {
                if self.can_edit_rules()
                    && !self.rules.screen.filter.is_active()
                    && let Some(set) = self.selected_rules()
                    && let Some(from) = set.rules.iter().position(|item| item.id == rule)
                    && let Some(to) = drop_target(from, slot, set.rules.len())
                {
                    return self.start_rule_edit(Job::Rules(crate::state::RulesJob::MoveRule(
                        set.id.clone(),
                        rule,
                        to,
                    )));
                }
            }
            RulesAction::DropRules(rules, slot) => {
                if self.can_edit_rules()
                    && !self.rules.screen.filter.is_active()
                    && rules.len() >= 2
                    && rules.len() == self.rules.screen.selected_rules.len()
                    && rules.iter().cloned().collect::<BTreeSet<_>>()
                        == self.rules.screen.selected_rules
                    && let Some(set) = self.selected_rules()
                    && rules.len() <= set.rules.len()
                    && slot <= set.rules.len() - rules.len()
                    && rules
                        .iter()
                        .all(|id| set.rules.iter().any(|rule| &rule.id == id))
                {
                    return self.start_rule_edit(Job::Rules(crate::state::RulesJob::MoveRules(
                        set.id.clone(),
                        rules,
                        slot,
                    )));
                }
            }
            RulesAction::MoveRuleToTop(rule) => {
                if self.can_edit_rules()
                    && let Some(set) = self.selected_rules()
                    && set
                        .rules
                        .iter()
                        .position(|item| item.id == rule)
                        .is_some_and(|index| index > 0)
                {
                    return self.start_rule_edit(Job::Rules(crate::state::RulesJob::MoveRule(
                        set.id.clone(),
                        rule,
                        0,
                    )));
                }
            }
            move_action @ (RulesAction::MoveSelectedRulesToTop
            | RulesAction::MoveSelectedRulesToEnd) => {
                if self.can_edit_rules()
                    && !self.rules.screen.filter.is_active()
                    && let Some(set) = self.selected_rules()
                {
                    let set_id = set.id.clone();
                    let len = set.rules.len();
                    let rules = self.selected_rule_ids();
                    if rules.len() >= 2 {
                        let at_end = matches!(move_action, RulesAction::MoveSelectedRulesToEnd);
                        let index = if at_end { len - rules.len() } else { 0 };
                        let already_there = if at_end {
                            set.rules[len - rules.len()..]
                                .iter()
                                .all(|rule| self.rules.screen.selected_rules.contains(&rule.id))
                        } else {
                            set.rules[..rules.len()]
                                .iter()
                                .all(|rule| self.rules.screen.selected_rules.contains(&rule.id))
                        };
                        if !already_there {
                            return self.start_rule_edit(Job::Rules(
                                crate::state::RulesJob::MoveRules(set_id, rules, index),
                            ));
                        }
                    }
                }
            }
            RulesAction::OpenRulesExport(selected) => return self.open_rules_export(selected),
            RulesAction::ConfirmRulesExport(urls) => return self.confirm_rules_export(urls),
            RulesAction::ReadRulesImport(file) => return self.read_rules_import(file),
            RulesAction::ConfirmRulesImport(replace) => return self.confirm_rules_import(replace),
            RulesAction::CancelRulesExchange => self.cancel_rules_exchange(),
            RulesAction::UndoRules => return self.undo_rules(),
            RulesAction::RedoRules => return self.redo_rules(),
            RulesAction::RevertRules => return self.revert_rules(),
        }
        None
    }
}

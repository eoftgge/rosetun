use rosetun_config::{
    AppConfig, CountryCode, Exit, ExitId, ExitTarget, RuleTarget, Selection, node_country,
};
use rosetun_core::exit_rule_count;

use super::{Action, Job, RulesTab, State};
use crate::errors;
use crate::rules::{RuleFilter, TypeFilter};
use crate::worker::WorkerEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitKind {
    Country,
    Node,
}

/// "Edit" and "New exit".
pub(crate) struct ExitDialog {
    pub(crate) editing: Option<ExitId>,
    pub(crate) name: String,
    pub(crate) via: Option<ExitId>,
    pub(crate) kind: ExitKind,
    pub(crate) country: Option<CountryCode>,
    pub(crate) node: Option<Selection>,
    pub(crate) node_search: String,
    /// The node's own country, the only fallback a node exit can have.
    pub(crate) fallback_country: Option<CountryCode>,
    pub(crate) fallback: bool,
    pub(crate) focus: bool,
    pub(crate) busy: bool,
    pub(crate) error: Option<String>,
    /// Checking a path clones the configuration, so the exits this draft can
    /// connect through are found once per target, not on every frame.
    via_candidates: Option<ViaCandidates>,
}

struct ViaCandidates {
    target: ExitTarget,
    editing: Option<ExitId>,
    exits: Vec<ExitId>,
    blocked_by_tls_fragmentation: bool,
}

impl ExitDialog {
    fn new() -> Self {
        Self {
            editing: None,
            via: None,
            name: String::new(),
            kind: ExitKind::Country,
            country: None,
            node: None,
            node_search: String::new(),
            fallback_country: None,
            fallback: true,
            focus: true,
            busy: false,
            error: None,
            via_candidates: None,
        }
    }

    fn edit(exit: &Exit) -> Self {
        let mut dialog = Self {
            editing: Some(exit.id.clone()),
            name: exit.name.clone(),
            via: exit.via.clone(),
            ..Self::new()
        };
        match &exit.target {
            ExitTarget::Country(code) => dialog.country = Some(code.clone()),
            ExitTarget::Node {
                selection,
                fallback,
            } => {
                dialog.kind = ExitKind::Node;
                dialog.node = Some(selection.clone());
                dialog.fallback = fallback.is_some();
                dialog.fallback_country = fallback.clone();
            }
        }
        dialog
    }

    pub(crate) fn pick_node(&mut self, config: &AppConfig, selection: Selection) {
        self.fallback_country = config
            .subscriptions
            .iter()
            .find(|subscription| subscription.id == selection.subscription)
            .and_then(|subscription| subscription.node(&selection.node))
            .and_then(|node| node_country(&node.name));
        self.node = Some(selection);
        self.error = None;
    }

    pub(crate) fn target(&self) -> Option<ExitTarget> {
        match self.kind {
            ExitKind::Country => self.country.clone().map(ExitTarget::Country),
            ExitKind::Node => self.node.clone().map(|selection| ExitTarget::Node {
                selection,
                fallback: self.fallback_country.clone().filter(|_| self.fallback),
            }),
        }
    }

    /// The exits this draft can connect through, in the configuration's order;
    /// empty until a target is chosen.
    pub(crate) fn via_candidates(&mut self, config: &AppConfig) -> &[ExitId] {
        let Some(target) = self.target() else {
            self.via_candidates = None;
            return &[];
        };
        let fresh = self
            .via_candidates
            .as_ref()
            .is_some_and(|cached| cached.target == target && cached.editing == self.editing);
        if !fresh {
            let supports_path = |config: &AppConfig, parent: &Exit| {
                crate::destinations::exit_path_supported(
                    config,
                    self.editing.as_ref(),
                    &target,
                    Some(&parent.id),
                )
            };
            let exits: Vec<_> = config
                .exits
                .iter()
                .filter(|parent| supports_path(config, parent))
                .map(|parent| parent.id.clone())
                .collect();
            let blocked_by_tls_fragmentation =
                exits.is_empty() && config.settings.tls_fragment.enabled && {
                    let mut probe = config.clone();
                    probe.settings.tls_fragment.enabled = false;
                    probe
                        .exits
                        .iter()
                        .any(|parent| supports_path(&probe, parent))
                };
            self.via_candidates = Some(ViaCandidates {
                target,
                editing: self.editing.clone(),
                exits,
                blocked_by_tls_fragmentation,
            });
        }
        self.via_candidates
            .as_ref()
            .map_or(&[], |cached| cached.exits.as_slice())
    }

    pub(crate) fn via_blocked_by_tls_fragmentation(&self) -> bool {
        self.via_candidates
            .as_ref()
            .is_some_and(|cached| cached.blocked_by_tls_fragmentation)
    }

    /// Whether Save is allowed; `full` is `destinations::exits_full`.
    pub(crate) fn can_save(&self, full: bool) -> bool {
        !self.busy
            && !self.name.trim().is_empty()
            && self.target().is_some()
            && (self.editing.is_some() || !full)
    }
}

pub(crate) struct RenameExitDialog {
    pub(crate) id: ExitId,
    pub(crate) name: String,
    pub(crate) focus: bool,
    pub(crate) busy: bool,
    pub(crate) error: Option<String>,
}

pub(crate) struct DeleteExitDialog {
    pub(crate) id: ExitId,
    /// Saved and temporary rules that turn into Block.
    pub(crate) rules: usize,
    pub(crate) dependents: Vec<String>,
    pub(crate) busy: bool,
    pub(crate) error: Option<String>,
}

#[derive(Default)]
pub(crate) struct ExitsState {
    pub(crate) dialog: Option<ExitDialog>,
    pub(crate) rename: Option<RenameExitDialog>,
    pub(crate) delete: Option<DeleteExitDialog>,
}

impl State {
    fn exit(&self, id: &ExitId) -> Option<&Exit> {
        self.config.exits.iter().find(|exit| &exit.id == id)
    }

    /// Saved and temporary rules that go through this exit.
    pub(crate) fn exit_rules(&self, id: &ExitId) -> usize {
        exit_rule_count(&self.config, id)
            + self
                .session
                .temporary_rules
                .iter()
                .filter(|rule| rule.target == RuleTarget::Exit && rule.exit.as_ref() == Some(id))
                .count()
    }

    fn exit_error(&self, error: &rosetun_core::ExitError) -> String {
        self.text(&errors::exit(crate::i18n::language(), error))
    }

    fn show_exit_rules(&mut self, id: ExitId) -> Option<Job> {
        let has_rules = |set: &rosetun_config::RuleSet| {
            set.rules
                .iter()
                .any(|rule| rule.target == RuleTarget::Exit && rule.exit.as_ref() == Some(&id))
        };
        let job = self.act_rules(Action::Rules(crate::state::RulesAction::OpenRules));
        self.lists.tab = RulesTab::Rules;
        if !self.selected_rules().is_some_and(has_rules)
            && let Some(set) = self
                .config
                .active_rules()
                .filter(|set| has_rules(set))
                .or_else(|| self.config.rule_sets.iter().find(|set| has_rules(set)))
        {
            self.rules.screen.selected_set = Some(set.id.clone());
        }
        self.rules.screen.filter = RuleFilter {
            search: String::new(),
            kind: TypeFilter::All,
            target: Some(RuleTarget::Exit),
            exit: Some(id),
        };
        self.rules.screen.clear_selection();
        job
    }

    fn block_temporary_exit_rules(&mut self, id: &ExitId) {
        for rule in &mut self.session.temporary_rules {
            if rule.exit.as_ref() == Some(id) {
                rule.target = RuleTarget::Block;
                rule.exit = None;
            }
        }
        if self.rules.screen.filter.exit.as_ref() == Some(id) {
            self.rules.screen.filter.exit = None;
        }
        self.refresh_cached_request();
    }

    pub(super) fn act_exits(&mut self, action: Action) -> Option<Job> {
        let can_edit = self.can_edit_rules();
        match action {
            Action::Exits(crate::state::ExitsAction::ShowExits) => {
                self.lists.tab = RulesTab::Exits;
                return self.act_rules(Action::Rules(crate::state::RulesAction::OpenRules));
            }
            Action::Exits(crate::state::ExitsAction::ShowExitRules(id)) => {
                return self.show_exit_rules(id);
            }
            Action::Exits(crate::state::ExitsAction::OpenNewExit) => {
                if can_edit && self.exits.dialog.is_none() {
                    self.exits.dialog = Some(ExitDialog::new());
                }
            }
            Action::Exits(crate::state::ExitsAction::OpenEditExit(id)) => {
                if can_edit
                    && self.exits.dialog.is_none()
                    && let Some(exit) = self.exit(&id)
                {
                    self.exits.dialog = Some(ExitDialog::edit(exit));
                }
            }
            Action::Exits(crate::state::ExitsAction::CancelExitDialog) => {
                if self
                    .exits
                    .dialog
                    .as_ref()
                    .is_some_and(|dialog| !dialog.busy)
                {
                    self.exits.dialog = None;
                }
            }
            Action::Exits(crate::state::ExitsAction::SubmitExitDialog) => {
                let full = crate::destinations::exits_full(&self.config);
                let dialog = self.exits.dialog.as_mut()?;
                if !can_edit || !dialog.can_save(full) {
                    return None;
                }
                let target = dialog.target()?;
                if !crate::destinations::exit_path_supported(
                    &self.config,
                    dialog.editing.as_ref(),
                    &target,
                    dialog.via.as_ref(),
                ) {
                    dialog.error = Some(tr!("exit-path-unsupported"));
                    return None;
                }
                dialog.busy = true;
                dialog.error = None;
                let job = Job::Exits(crate::state::ExitsJob::Save {
                    id: dialog.editing.clone(),
                    name: dialog.name.trim().to_owned(),
                    target,
                    via: dialog.via.clone(),
                });
                return self.start_rule_edit(job);
            }
            Action::Exits(crate::state::ExitsAction::OpenRenameExit(id)) => {
                if can_edit
                    && self.exits.rename.is_none()
                    && let Some(exit) = self.exit(&id)
                {
                    self.exits.rename = Some(RenameExitDialog {
                        id,
                        name: exit.name.clone(),
                        focus: true,
                        busy: false,
                        error: None,
                    });
                }
            }
            Action::Exits(crate::state::ExitsAction::CancelRenameExit) => {
                if self
                    .exits
                    .rename
                    .as_ref()
                    .is_some_and(|dialog| !dialog.busy)
                {
                    self.exits.rename = None;
                }
            }
            Action::Exits(crate::state::ExitsAction::SubmitRenameExit) => {
                let dialog = self.exits.rename.as_mut()?;
                if !can_edit || dialog.busy || dialog.name.trim().is_empty() {
                    return None;
                }
                dialog.busy = true;
                let job = Job::Exits(crate::state::ExitsJob::Rename(
                    dialog.id.clone(),
                    dialog.name.trim().to_owned(),
                ));
                return self.start_rule_edit(job);
            }
            Action::Exits(crate::state::ExitsAction::RequestDeleteExit(id)) => {
                if !can_edit || self.exits.delete.is_some() || self.exit(&id).is_none() {
                    return None;
                }
                let rules = self.exit_rules(&id);
                let dependents: Vec<String> = self
                    .config
                    .exits
                    .iter()
                    .filter(|exit| exit.via.as_ref() == Some(&id))
                    .map(|exit| crate::display::safe_text(&exit.name))
                    .collect();
                if rules == 0 && dependents.is_empty() {
                    return self.start_rule_edit(Job::Exits(crate::state::ExitsJob::Delete(id)));
                }
                self.exits.delete = Some(DeleteExitDialog {
                    id,
                    rules,
                    dependents,
                    busy: false,
                    error: None,
                });
            }
            Action::Exits(crate::state::ExitsAction::CancelDeleteExit) => {
                if self
                    .exits
                    .delete
                    .as_ref()
                    .is_some_and(|dialog| !dialog.busy)
                {
                    self.exits.delete = None;
                }
            }
            Action::Exits(crate::state::ExitsAction::ConfirmDeleteExit) => {
                let dialog = self.exits.delete.as_mut()?;
                if !can_edit || dialog.busy {
                    return None;
                }
                dialog.busy = true;
                dialog.error = None;
                if !dialog.dependents.is_empty() {
                    dialog.busy = false;
                    return None;
                }
                let job = Job::Exits(crate::state::ExitsJob::Delete(dialog.id.clone()));
                return self.start_rule_edit(job);
            }
            _ => unreachable!("only exit actions are dispatched here"),
        }
        None
    }

    pub(super) fn reduce_exits(&mut self, event: WorkerEvent) {
        self.operations.rules_edit = false;
        match event {
            WorkerEvent::Exits(crate::worker::ExitsEvent::Save(result)) => {
                let result = result.map_err(|error| self.exit_error(&error));
                if let Some(dialog) = &mut self.exits.dialog {
                    match result {
                        Ok(()) => self.exits.dialog = None,
                        Err(error) => {
                            dialog.busy = false;
                            dialog.error = Some(error);
                        }
                    }
                } else {
                    self.operation_error = result.err();
                }
            }
            WorkerEvent::Exits(crate::worker::ExitsEvent::Rename(result)) => {
                let result = result.map_err(|error| self.exit_error(&error));
                if let Some(dialog) = &mut self.exits.rename {
                    match result {
                        Ok(()) => self.exits.rename = None,
                        Err(error) => {
                            dialog.busy = false;
                            dialog.error = Some(error);
                        }
                    }
                } else {
                    self.operation_error = result.err();
                }
            }
            WorkerEvent::Exits(crate::worker::ExitsEvent::Delete { id, result }) => match result {
                Ok(_) => {
                    self.block_temporary_exit_rules(&id);
                    self.exits.delete = None;
                }
                Err(error) => {
                    let message = self.exit_error(&error);
                    match &mut self.exits.delete {
                        Some(dialog) => {
                            dialog.busy = false;
                            dialog.error = Some(message);
                        }
                        None => self.operation_error = Some(message),
                    }
                }
            },
            _ => unreachable!("only exit events are dispatched here"),
        }
    }

    pub(super) fn reconcile_exits(&mut self) {
        let exists = |id: &ExitId| self.config.exits.iter().any(|exit| &exit.id == id);
        if self
            .exits
            .rename
            .as_ref()
            .is_some_and(|dialog| !dialog.busy && !exists(&dialog.id))
        {
            self.exits.rename = None;
        }
        if self
            .exits
            .delete
            .as_ref()
            .is_some_and(|dialog| !dialog.busy && !exists(&dialog.id))
        {
            self.exits.delete = None;
        }
        if self.exits.dialog.as_ref().is_some_and(|dialog| {
            !dialog.busy && dialog.editing.as_ref().is_some_and(|id| !exists(id))
        }) {
            self.exits.dialog = None;
        } else if let Some(dialog) = &mut self.exits.dialog {
            dialog.via_candidates = None;
        }
    }
}

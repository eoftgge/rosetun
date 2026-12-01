use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rosetun_config::{AppConfig, ListFormat, ListId, ListSource, Rule, RuleMatcher};
use rosetun_core::{HappRouting, ListError, MissingListCategory};

use super::{Action, Job, Screen, State};
use crate::errors;
use crate::worker::WorkerEvent;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) enum RulesTab {
    #[default]
    Rules,
    Lists,
    Exits,
}

pub(crate) struct AddListDialog {
    pub(crate) url: String,
    pub(crate) file: Option<PathBuf>,
    pub(crate) name: String,
    pub(crate) name_manual: bool,
    pub(crate) busy: bool,
    pub(crate) browsing: bool,
    /// The system has no file dialog, so the path is typed in the address field.
    pub(crate) dialog_missing: bool,
    pub(crate) focus_url: bool,
    pub(crate) error: Option<ListError>,
    pub(crate) result: Option<(ListFormat, usize, Option<usize>)>,
}

impl Default for AddListDialog {
    fn default() -> Self {
        Self {
            url: String::new(),
            file: None,
            name: String::new(),
            name_manual: false,
            busy: false,
            browsing: false,
            dialog_missing: false,
            focus_url: true,
            error: None,
            result: None,
        }
    }
}

impl AddListDialog {
    pub(crate) fn update_url(&mut self, value: String) {
        self.url = value;
        self.file = None;
        self.error = None;
        if !self.name_manual {
            self.name = suggested_url_name(&self.url).unwrap_or_default();
        }
    }

    pub(crate) fn set_file(&mut self, path: PathBuf) {
        if !self.name_manual {
            self.name = path
                .file_stem()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_owned();
        }
        self.file = Some(path);
        self.url.clear();
        self.error = None;
    }
}

/// An absolute path typed where an address goes: the way to a file when the system
/// has no file dialog.
fn typed_path(input: &str) -> Option<PathBuf> {
    let path = PathBuf::from(input.trim());
    path.is_absolute().then_some(path)
}

fn suggested_url_name(input: &str) -> Option<String> {
    let url = url::Url::parse(input.trim()).ok()?;
    let name = url.path_segments()?.rfind(|part| !part.is_empty())?;
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    (!stem.is_empty()).then(|| stem.to_owned())
}

pub(crate) struct RenameListDialog {
    pub(crate) id: ListId,
    pub(crate) original_name: String,
    pub(crate) name: String,
    pub(crate) original_auto_update: bool,
    pub(crate) auto_update: bool,
    pub(crate) is_url: bool,
    pub(crate) focus: bool,
    pub(crate) busy: bool,
    pub(crate) error: Option<String>,
}

pub(crate) struct RemoveListDialog {
    pub(crate) id: ListId,
    pub(crate) busy: bool,
    pub(crate) error: Option<String>,
}

pub(crate) enum ListOutcome {
    Updated { applies_later: bool },
    Failed(ListError),
}

#[derive(Default)]
pub(crate) struct ListsState {
    pub(crate) tab: RulesTab,
    pub(crate) add: Option<AddListDialog>,
    pub(crate) confirm_preset: Option<&'static str>,
    pub(crate) adding_preset: Option<&'static str>,
    pub(crate) pending_happ_routing: Option<(String, HappRouting)>,
    pub(crate) importing_happ_routing: bool,
    pub(crate) rename: Option<RenameListDialog>,
    pub(crate) remove: Option<RemoveListDialog>,
    pub(crate) outcomes: BTreeMap<ListId, ListOutcome>,
    pub(crate) error: Option<String>,
    pub(crate) missing: Vec<MissingListCategory>,
    pub(crate) scan_error: Option<String>,
    scan_revision: u64,
    scan_needed: bool,
    scan_in_flight: Option<u64>,
}

pub(crate) fn matcher_uses_list(matcher: &RuleMatcher, id: &ListId) -> bool {
    match matcher {
        RuleMatcher::List { list, .. } => list == id,
        RuleMatcher::Group { items, .. } => items.iter().any(|item| matcher_uses_list(item, id)),
        _ => false,
    }
}

pub(crate) fn used_by(config: &AppConfig, id: &ListId) -> Vec<String> {
    config
        .rule_sets
        .iter()
        .filter(|set| {
            set.rules
                .iter()
                .any(|rule| matcher_uses_list(&rule.matcher, id))
        })
        .map(|set| set.name.clone())
        .collect()
}

impl State {
    pub(super) fn active_rules_use_list(&self, id: &ListId) -> bool {
        let uses_list = |rule: &Rule| rule.enabled && matcher_uses_list(&rule.matcher, id);
        self.config
            .active_rules()
            .is_some_and(|set| set.rules.iter().any(uses_list))
            || self.session.temporary_rules.iter().any(uses_list)
    }

    pub(super) fn clear_delayed_list_updates(&mut self) {
        self.lists.outcomes.retain(|_, outcome| {
            !matches!(
                outcome,
                ListOutcome::Updated {
                    applies_later: true
                }
            )
        });
    }

    pub(super) fn request_list_inspection(&mut self) {
        self.lists.scan_revision = self.lists.scan_revision.wrapping_add(1);
        self.lists.scan_needed = true;
        self.lists.missing.clear();
        self.lists.scan_error = None;
    }

    pub(crate) fn take_list_inspection(&mut self) -> Option<Job> {
        if !self.config_ready || !self.lists.scan_needed || self.lists.scan_in_flight.is_some() {
            return None;
        }
        let revision = self.lists.scan_revision;
        self.lists.scan_in_flight = Some(revision);
        self.lists.scan_needed = false;
        Some(Job::Lists(crate::state::ListsJob::InspectListCategories {
            revision,
            temporary: self.session.temporary_rules.clone(),
        }))
    }

    pub(crate) fn missing_list_rule(
        &self,
        set: Option<&rosetun_config::RuleSetId>,
        rule: &rosetun_config::RuleId,
    ) -> Option<&MissingListCategory> {
        self.lists
            .missing
            .iter()
            .find(|missing| missing.set.as_ref() == set && &missing.rule == rule)
    }

    pub(crate) fn list_rule_name(&self, id: &ListId, category: Option<&str>) -> String {
        let name = self
            .config
            .lists
            .iter()
            .find(|list| &list.id == id)
            .map_or_else(|| tr!("list-source-unknown"), |list| self.text(&list.name));
        category.map_or(name.clone(), |category| {
            format!("{name}: {}", self.text(category))
        })
    }

    pub(crate) fn active_missing_categories(&self) -> usize {
        let active = self.config.active_rule_set.as_ref();
        let saved = self
            .config
            .active_rules()
            .map(|set| {
                set.rules
                    .iter()
                    .filter(|rule| {
                        rule.enabled && self.missing_list_rule(Some(&set.id), &rule.id).is_some()
                    })
                    .count()
            })
            .unwrap_or_default();
        let temporary = if active.is_some() {
            self.session
                .temporary_rules
                .iter()
                .filter(|rule| rule.enabled && self.missing_list_rule(None, &rule.id).is_some())
                .count()
        } else {
            0
        };
        saved + temporary
    }

    pub(super) fn reconcile_lists(&mut self) {
        self.lists
            .outcomes
            .retain(|id, _| self.config.lists.iter().any(|list| &list.id == id));
        if self
            .lists
            .rename
            .as_ref()
            .is_some_and(|dialog| !self.config.lists.iter().any(|list| list.id == dialog.id))
        {
            self.lists.rename = None;
        }
        if self
            .lists
            .remove
            .as_ref()
            .is_some_and(|dialog| !self.config.lists.iter().any(|list| list.id == dialog.id))
        {
            self.lists.remove = None;
        }
    }

    pub(super) fn reduce_lists(&mut self, event: WorkerEvent) {
        match event {
            WorkerEvent::Lists(crate::worker::ListsEvent::ListAvailability {
                revision,
                result,
            }) => {
                if self.lists.scan_in_flight != Some(revision) {
                    return;
                }
                self.lists.scan_in_flight = None;
                if revision != self.lists.scan_revision {
                    self.lists.scan_needed = true;
                    return;
                }
                match result {
                    Ok(missing) => self.lists.missing = missing,
                    Err(error) => {
                        self.lists.scan_error =
                            Some(self.text(&errors::list(crate::i18n::language(), &error)));
                    }
                }
            }
            WorkerEvent::Lists(crate::worker::ListsEvent::BrowsedListFile(path)) => {
                if let Some(dialog) = &mut self.lists.add {
                    dialog.browsing = false;
                    if let Some(path) = path {
                        dialog.set_file(path);
                    }
                }
            }
            WorkerEvent::Lists(crate::worker::ListsEvent::FileDialogUnavailable) => {
                if let Some(dialog) = &mut self.lists.add {
                    dialog.dialog_missing = true;
                } else {
                    self.lists.error = Some(tr!("error-file-dialog-unavailable"));
                }
            }
            WorkerEvent::Lists(crate::worker::ListsEvent::AddList(result)) => {
                if self.lists.adding_preset.take().is_some() {
                    if let Err(error) = result {
                        self.lists.error =
                            Some(self.text(&errors::list(crate::i18n::language(), &error)));
                    }
                } else if let Some(dialog) = &mut self.lists.add {
                    dialog.busy = false;
                    match result {
                        Ok((list, entries)) => {
                            dialog.result = Some((list.format, list.categories.len(), entries));
                            dialog.error = None;
                        }
                        Err(error) => dialog.error = Some(error),
                    }
                }
            }
            WorkerEvent::Lists(crate::worker::ListsEvent::UpdateList { id, result, manual }) => {
                self.operations.updating_lists.remove(&id);
                if manual
                    && result.is_ok()
                    && self.session.session_request.is_some()
                    && self.active_rules_use_list(&id)
                {
                    self.session.lists_changed_since_apply = true;
                }
                self.lists.outcomes.insert(
                    id,
                    match result {
                        Ok(_) => ListOutcome::Updated {
                            applies_later: false,
                        },
                        Err(error) => ListOutcome::Failed(error),
                    },
                );
            }
            WorkerEvent::Lists(crate::worker::ListsEvent::FileListUpdateCancelled(id)) => {
                self.operations.updating_lists.remove(&id);
            }
            WorkerEvent::Lists(crate::worker::ListsEvent::RenameList(result)) => {
                let result = result
                    .map_err(|error| self.text(&errors::list(crate::i18n::language(), &error)));
                if let Some(dialog) = &mut self.lists.rename {
                    dialog.busy = false;
                    match result {
                        Ok(_) => self.lists.rename = None,
                        Err(error) => dialog.error = Some(error),
                    }
                }
            }
            WorkerEvent::Lists(crate::worker::ListsEvent::RemoveList(result)) => {
                let result = result
                    .map_err(|error| self.text(&errors::list(crate::i18n::language(), &error)));
                if let Some(dialog) = &mut self.lists.remove {
                    dialog.busy = false;
                    match result {
                        Ok(()) => self.lists.remove = None,
                        Err(error) => dialog.error = Some(error),
                    }
                }
            }
            WorkerEvent::Lists(crate::worker::ListsEvent::ImportHappRouting(result)) => {
                self.lists.importing_happ_routing = false;
                match result {
                    Ok(report) => {
                        self.lists.pending_happ_routing = None;
                        self.rules.screen.selected_set = Some(report.rule_set.id);
                        self.screen = Screen::Rules;
                        self.lists.tab = RulesTab::Rules;
                        self.request_list_inspection();
                    }
                    Err(error) => {
                        self.operation_error =
                            Some(self.text(&errors::happ_import(crate::i18n::language(), &error)));
                    }
                }
            }
            _ => unreachable!("only list events are dispatched here"),
        }
    }

    pub(super) fn act_lists(&mut self, action: Action) -> Option<Job> {
        match action {
            Action::Lists(crate::state::ListsAction::ShowLists) => {
                self.lists.tab = RulesTab::Lists;
                return self.act_rules(Action::Rules(crate::state::RulesAction::OpenRules));
            }
            Action::Lists(crate::state::ListsAction::ShowRuleSets) => {
                self.lists.tab = RulesTab::Rules;
            }
            Action::Lists(crate::state::ListsAction::OpenAddList) => {
                if self.config_ready && self.lists.add.is_none() {
                    self.lists.add = Some(AddListDialog::default());
                }
            }
            Action::Lists(crate::state::ListsAction::CancelAddList) => {
                if self
                    .lists
                    .add
                    .as_ref()
                    .is_some_and(|dialog| !dialog.busy && !dialog.browsing)
                {
                    self.lists.add = None;
                }
            }
            Action::Lists(crate::state::ListsAction::BrowseListFile) => {
                if let Some(dialog) = &mut self.lists.add
                    && !dialog.busy
                    && !dialog.browsing
                    && dialog.result.is_none()
                {
                    dialog.browsing = true;
                    return Some(Job::Lists(crate::state::ListsJob::BrowseListFile));
                }
            }
            Action::Lists(crate::state::ListsAction::SubmitAddList) => {
                if let Some(dialog) = &mut self.lists.add
                    && !dialog.busy
                    && !dialog.browsing
                    && dialog.result.is_none()
                {
                    let name = dialog.name.trim();
                    if name.is_empty() {
                        dialog.error = Some(ListError::EmptyName);
                    } else if let Some(path) = dialog.file.as_ref() {
                        dialog.busy = true;
                        dialog.error = None;
                        return Some(Job::Lists(crate::state::ListsJob::AddListFile(
                            path.clone(),
                            name.to_owned(),
                        )));
                    } else if let Some(path) = typed_path(&dialog.url) {
                        dialog.busy = true;
                        dialog.error = None;
                        return Some(Job::Lists(crate::state::ListsJob::AddListFile(
                            path,
                            name.to_owned(),
                        )));
                    } else if url::Url::parse(dialog.url.trim()).is_ok_and(|url| {
                        matches!(url.scheme(), "http" | "https") && url.host_str().is_some()
                    }) {
                        dialog.busy = true;
                        dialog.error = None;
                        return Some(Job::Lists(crate::state::ListsJob::AddListUrl(
                            dialog.url.trim().to_owned(),
                            name.to_owned(),
                        )));
                    } else {
                        dialog.error = Some(ListError::InvalidUrl);
                    }
                }
            }
            action @ Action::Lists(
                crate::state::ListsAction::UpdateListManual(_)
                | crate::state::ListsAction::UpdateListFile(_),
            ) => {
                let (id, choose_file) = match action {
                    Action::Lists(crate::state::ListsAction::UpdateListManual(id)) => (id, false),
                    Action::Lists(crate::state::ListsAction::UpdateListFile(id)) => (id, true),
                    _ => unreachable!(),
                };
                if self.config_ready
                    && !self.operations.update_all
                    && !self.operations.updating_lists.contains(&id)
                    && let Some(list) = self.config.lists.iter().find(|list| list.id == id)
                {
                    let file = matches!(list.source, ListSource::File { .. });
                    if file == choose_file {
                        self.operations.updating_lists.insert(id.clone());
                        self.lists.outcomes.remove(&id);
                        return Some(if file {
                            Job::Lists(crate::state::ListsJob::UpdateListFile(id))
                        } else {
                            Job::Lists(crate::state::ListsJob::UpdateListManual(id))
                        });
                    }
                }
            }
            Action::Lists(crate::state::ListsAction::OpenRenameList(id)) => {
                if self.lists.rename.is_none()
                    && let Some(list) = self.config.lists.iter().find(|list| list.id == id)
                {
                    let is_url = matches!(list.source, ListSource::Url(_));
                    self.lists.rename = Some(RenameListDialog {
                        id,
                        original_name: list.name.clone(),
                        name: list.name.clone(),
                        original_auto_update: list.auto_update,
                        auto_update: list.auto_update,
                        is_url,
                        focus: true,
                        busy: false,
                        error: None,
                    });
                }
            }
            Action::Lists(crate::state::ListsAction::CancelRenameList) => {
                if self
                    .lists
                    .rename
                    .as_ref()
                    .is_some_and(|dialog| !dialog.busy)
                {
                    self.lists.rename = None;
                }
            }
            Action::Lists(crate::state::ListsAction::SubmitRenameList) => {
                if let Some(dialog) = &mut self.lists.rename
                    && !dialog.busy
                {
                    let name = dialog.name.trim();
                    if name == dialog.original_name.trim()
                        && (!dialog.is_url || dialog.auto_update == dialog.original_auto_update)
                    {
                        self.lists.rename = None;
                    } else {
                        dialog.busy = true;
                        dialog.error = None;
                        return Some(Job::Lists(crate::state::ListsJob::RenameList(
                            dialog.id.clone(),
                            name.to_owned(),
                            dialog.auto_update,
                        )));
                    }
                }
            }
            Action::Lists(crate::state::ListsAction::OpenRemoveList(id)) => {
                if self.lists.remove.is_none()
                    && self.config.lists.iter().any(|list| list.id == id)
                    && used_by(&self.config, &id).is_empty()
                {
                    self.lists.remove = Some(RemoveListDialog {
                        id,
                        busy: false,
                        error: None,
                    });
                }
            }
            Action::Lists(crate::state::ListsAction::CancelRemoveList) => {
                if self
                    .lists
                    .remove
                    .as_ref()
                    .is_some_and(|dialog| !dialog.busy)
                {
                    self.lists.remove = None;
                }
            }
            Action::Lists(crate::state::ListsAction::ConfirmRemoveList) => {
                if let Some(dialog) = &mut self.lists.remove
                    && !dialog.busy
                    && used_by(&self.config, &dialog.id).is_empty()
                {
                    dialog.busy = true;
                    dialog.error = None;
                    return Some(Job::Lists(crate::state::ListsJob::RemoveList(
                        dialog.id.clone(),
                    )));
                }
            }
            Action::Lists(crate::state::ListsAction::RequestListPreset(preset_id)) => {
                if self.config_ready
                    && self.lists.adding_preset.is_none()
                    && self.lists.confirm_preset.is_none()
                    && self.lists.add.is_none()
                    && let Some(preset) = rosetun_core::LIST_PRESETS
                        .iter()
                        .find(|preset| preset.id == preset_id)
                    && !self.config.lists.iter().any(
                        |list| matches!(&list.source, ListSource::Url(url) if url == preset.url),
                    )
                {
                    self.lists.confirm_preset = Some(preset.id);
                }
            }
            Action::Lists(crate::state::ListsAction::CancelListPreset) => {
                self.lists.confirm_preset = None;
            }
            Action::Lists(crate::state::ListsAction::ConfirmListPreset) => {
                if self.config_ready
                    && self.lists.adding_preset.is_none()
                    && let Some(preset_id) = self.lists.confirm_preset.take()
                    && let Some(preset) = rosetun_core::LIST_PRESETS
                        .iter()
                        .find(|preset| preset.id == preset_id)
                    && !self.config.lists.iter().any(
                        |list| matches!(&list.source, ListSource::Url(url) if url == preset.url),
                    )
                {
                    self.lists.adding_preset = Some(preset.id);
                    self.lists.error = None;
                    return Some(Job::Lists(crate::state::ListsJob::AddListUrl(
                        preset.url.to_owned(),
                        preset.name.to_owned(),
                    )));
                }
            }
            Action::Lists(crate::state::ListsAction::ImportHappRouting) => {
                if self.config_ready
                    && !self.lists.importing_happ_routing
                    && let Some((name, routing)) = self.lists.pending_happ_routing.clone()
                {
                    self.lists.importing_happ_routing = true;
                    self.operation_error = None;
                    return Some(Job::Lists(crate::state::ListsJob::ImportHappRouting {
                        routing: Box::new(routing),
                        fallback_name: name,
                        activate: false,
                    }));
                }
            }
            Action::Lists(crate::state::ListsAction::DismissHappRouting) => {
                if !self.lists.importing_happ_routing {
                    self.lists.pending_happ_routing = None;
                }
            }
            Action::Lists(crate::state::ListsAction::DismissListsError) => self.lists.error = None,
            _ => unreachable!("only list actions are dispatched here"),
        }
        None
    }
}

pub(crate) fn source_file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned()
}

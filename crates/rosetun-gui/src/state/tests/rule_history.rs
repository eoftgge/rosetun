use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rosetun_core::Store;

use super::*;
use crate::state::rules::{MAX_UNDO_RULES, MAX_UNDO_STEPS, UNDO_NOTICE_MS};

static NEXT_STORE: AtomicU64 = AtomicU64::new(0);

/// A configuration file of its own and the worker's part of every rule job, run in place.
struct Saved {
    directory: PathBuf,
    store: Store,
    generation: u64,
}

impl Saved {
    fn new(state: &State) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "rosetun-gui-rule-history-{}-{}",
            std::process::id(),
            NEXT_STORE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).unwrap();
        let store = Store::at(directory.join("config.json"));
        let config = state.config.clone();
        store
            .modify(|current| {
                *current = config;
                Ok::<_, StoreError>(())
            })
            .unwrap();
        Self {
            directory,
            store,
            generation: 100,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        fs::read(self.store.path()).unwrap()
    }

    fn run(&mut self, state: &mut State, job: Option<Job>) {
        let store = &self.store;
        let event = match job.expect("the action starts a job") {
            Job::Connection(ConnectionJob::SelectRuleSet(id)) => {
                WorkerEvent::Connection(crate::worker::ConnectionEvent::SelectRuleSet(
                    rosetun_core::select_rule_set(store, id.as_ref()),
                ))
            }
            Job::Rules(RulesJob::CreateRuleSet(name)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::CreateRuleSet(
                    rosetun_core::create_rule_set(store, &name, RuleTarget::Proxy),
                ))
            }
            Job::Rules(RulesJob::RenameRuleSet(id, name)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::RenameRuleSet(
                    rosetun_core::rename_rule_set(store, &id, &name),
                ))
            }
            Job::Rules(RulesJob::DeleteRuleSet(id)) => WorkerEvent::Rules(
                crate::worker::RulesEvent::DeleteRuleSet(rosetun_core::delete_rule_set(store, &id)),
            ),
            Job::Rules(RulesJob::SetDefaultTarget(id, target)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::SetDefaultTarget(
                    rosetun_core::set_default_target(store, &id, target),
                ))
            }
            Job::Rules(RulesJob::ImportRules(set, preview, replace, default_target)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::ImportRules(
                    rosetun_core::rules_exchange::apply(
                        store,
                        &set,
                        &preview,
                        replace,
                        default_target,
                    ),
                ))
            }
            Job::Rules(RulesJob::AddRule(set, matcher, target, priority)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::AddRule(
                    rosetun_core::add_rule_with_priority(store, &set, matcher, &target, priority),
                ))
            }
            Job::Rules(RulesJob::AddRules(set, matchers, target, priority)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::AddRules(
                    rosetun_core::add_rules_with_priority(store, &set, matchers, &target, priority),
                ))
            }
            Job::Rules(RulesJob::UpdateRule(set, rule, matcher, target, priority)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::UpdateRule(
                    rosetun_core::update_rule_with_priority(
                        store, &set, &rule, matcher, &target, priority,
                    ),
                ))
            }
            Job::Rules(RulesJob::SetRuleTarget(set, rule, target)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::SetRuleTarget(
                    rosetun_core::set_rule_target(store, &set, &rule, &target),
                ))
            }
            Job::Rules(RulesJob::SetRuleEnabled(set, rule, enabled)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::SetRuleEnabled(
                    rosetun_core::set_rule_enabled(store, &set, &rule, enabled),
                ))
            }
            Job::Rules(RulesJob::MoveRule(set, rule, to)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::MoveRule(
                    rosetun_core::move_rule(store, &set, &rule, to),
                ))
            }
            Job::Rules(RulesJob::MoveRules(set, rules, to)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::MoveRules(
                    rosetun_core::move_rules(store, &set, &rules, to),
                ))
            }
            Job::Rules(RulesJob::RemoveRule(set, rule)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::RemoveRule(
                    rosetun_core::remove_rule(store, &set, &rule),
                ))
            }
            Job::Rules(RulesJob::RemoveRules(set, rules)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::RemoveRules(
                    rosetun_core::remove_rules(store, &set, &rules),
                ))
            }
            Job::Rules(RulesJob::GroupRules(set, rules, name, target)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::GroupRules(
                    rosetun_core::group_rules(store, &set, &rules, &name, &target),
                ))
            }
            Job::Rules(RulesJob::AddRulesToGroup(set, rules, target_group)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::AddRulesToGroup(
                    rosetun_core::add_rules_to_group(store, &set, &rules, &target_group),
                ))
            }
            Job::Rules(RulesJob::UngroupRule(set, rule)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::UngroupRule(
                    rosetun_core::ungroup_rule(store, &set, &rule),
                ))
            }
            Job::Rules(RulesJob::RemoveGroupItem(set, rule, index)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::RemoveGroupItem(
                    rosetun_core::remove_group_item(store, &set, &rule, index),
                ))
            }
            Job::Rules(RulesJob::RestoreRuleSets(snapshot)) => {
                WorkerEvent::Rules(crate::worker::RulesEvent::RestoreRuleSets(
                    rosetun_core::restore_rule_sets(store, &snapshot),
                ))
            }
            _ => panic!("not a rule job"),
        };
        self.generation += 1;
        state.reduce(WorkerEvent::Config {
            generation: self.generation,
            config: store.load().unwrap(),
        });
        state.reduce(event);
    }

    fn act(&mut self, state: &mut State, action: Action) {
        let job = state.act(action);
        self.run(state, job);
    }
}

impl Drop for Saved {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn rules_state() -> State {
    let mut state = state_with_rules();
    state.act(Action::Rules(RulesAction::OpenRules));
    state
}

fn select(state: &mut State, rule: &str) {
    state.act(Action::Rules(RulesAction::SelectRule {
        rule: RuleId::new(rule),
        additive: false,
        range: false,
    }));
}

/// Puts the state where an edit needs it; the edit's own action comes after.
type Prepare = fn(&mut State);

fn no_preparation(_: &mut State) {}

fn select_first_and_last(state: &mut State) {
    select(state, "0");
    state.act(Action::Rules(RulesAction::SelectRule {
        rule: RuleId::new("2"),
        additive: true,
        range: false,
    }));
}

fn select_first(state: &mut State) {
    select(state, "0");
}

fn open_rename(state: &mut State) {
    state.act(Action::Rules(RulesAction::OpenRenameSet));
    state.rules.screen.name.as_mut().unwrap().name = "Renamed".into();
}

fn open_create(state: &mut State) {
    state.act(Action::Rules(RulesAction::OpenCreateSet));
}

fn open_delete_set(state: &mut State) {
    state.act(Action::Rules(RulesAction::RequestDeleteSet));
}

fn open_new_domain(state: &mut State) {
    state.act(Action::Rules(RulesAction::OpenAddRule));
    state.act(Action::Rules(RulesAction::SelectRuleInput(
        RuleInputKind::Address,
    )));
    let dialog = state.rules.screen.add.as_mut().unwrap();
    dialog.set_addresses("new.example");
    dialog.subdomains = false;
}

fn open_new_addresses(state: &mut State) {
    state.act(Action::Rules(RulesAction::OpenAddRule));
    state.act(Action::Rules(RulesAction::SelectRuleInput(
        RuleInputKind::Address,
    )));
    let dialog = state.rules.screen.add.as_mut().unwrap();
    dialog.add_addresses("a.example b.example 192.0.2.1 198.51.100.0/24");
}

fn open_new_program(state: &mut State) {
    state.act(Action::Rules(RulesAction::OpenAddRule));
    state
        .rules
        .screen
        .add
        .as_mut()
        .unwrap()
        .tick_program("Tool.exe");
}

fn open_new_programs(state: &mut State) {
    state.act(Action::Rules(RulesAction::OpenAddRule));
    let dialog = state.rules.screen.add.as_mut().unwrap();
    for name in ["Tool.exe", "Other.exe", "Curl.exe"] {
        dialog.tick_program(name);
    }
}

fn open_edit_first(state: &mut State) {
    state.act(Action::Rules(RulesAction::OpenEditRule(RuleId::new("0"))));
    let dialog = state.rules.screen.add.as_mut().unwrap();
    dialog.set_addresses("changed.example");
    dialog.subdomains = false;
}

fn rule_edits() -> Vec<(&'static str, Prepare, Action)> {
    vec![
        (
            "enable",
            no_preparation,
            Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("1"), false)),
        ),
        (
            "target",
            no_preparation,
            Action::Rules(RulesAction::SetRuleTarget(
                RuleId::new("1"),
                RuleDestination::Block,
            )),
        ),
        (
            "drag",
            no_preparation,
            Action::Rules(RulesAction::DropRule(RuleId::new("2"), 0)),
        ),
        (
            "to top",
            no_preparation,
            Action::Rules(RulesAction::MoveRuleToTop(RuleId::new("2"))),
        ),
        (
            "move selected",
            select_first_and_last,
            Action::Rules(RulesAction::MoveSelectedRulesToEnd),
        ),
        (
            "delete",
            no_preparation,
            Action::Rules(RulesAction::DeleteRule(RuleId::new("1"))),
        ),
        (
            "delete key",
            select_first,
            Action::Rules(RulesAction::DeleteSelectedRules),
        ),
        (
            "delete selected",
            select_first_and_last,
            Action::Rules(RulesAction::DeleteSelectedRules),
        ),
        (
            "default",
            no_preparation,
            Action::Rules(RulesAction::SetDefaultTarget(RuleTarget::Direct)),
        ),
        (
            "preset group",
            no_preparation,
            Action::Rules(RulesAction::AddPresetGroup(
                RuleTemplate::Youtube,
                RuleDestination::Proxy,
            )),
        ),
        (
            "group selected",
            |state| {
                select_first_and_last(state);
                state.act(Action::Rules(RulesAction::OpenGroupSelection));
                state.rules.screen.group_selection.as_mut().unwrap().name = "Selected".into();
            },
            Action::Rules(RulesAction::SubmitGroupSelection),
        ),
        (
            "add",
            open_new_domain,
            Action::Rules(RulesAction::SubmitAddRule),
        ),
        (
            "add addresses",
            open_new_addresses,
            Action::Rules(RulesAction::SubmitAddRule),
        ),
        (
            "add program",
            open_new_program,
            Action::Rules(RulesAction::SubmitAddRule),
        ),
        (
            "add programs",
            open_new_programs,
            Action::Rules(RulesAction::SubmitAddRule),
        ),
        (
            "edit",
            open_edit_first,
            Action::Rules(RulesAction::SubmitAddRule),
        ),
        (
            "rename set",
            open_rename,
            Action::Rules(RulesAction::SubmitSetName),
        ),
        (
            "create set",
            open_create,
            Action::Rules(RulesAction::SubmitSetName),
        ),
        (
            "delete set",
            open_delete_set,
            Action::Rules(RulesAction::ConfirmDeleteSet),
        ),
        (
            "make active",
            no_preparation,
            Action::Connection(ConnectionAction::SelectRuleSet(Some(RuleSetId::new("1")))),
        ),
    ]
}

#[test]
fn every_rule_edit_is_one_step_and_undo_writes_the_file_as_before() {
    for (name, prepare, action) in rule_edits() {
        let mut state = rules_state();
        let mut saved = Saved::new(&state);
        let before = saved.bytes();
        let config = saved.store.load().unwrap();
        prepare(&mut state);

        saved.act(&mut state, action);
        assert_ne!(saved.bytes(), before, "{name}: the edit is saved");
        assert_eq!(state.rules.history.undo_len(), 1, "{name}");
        assert!(state.can_undo_rules(), "{name}");

        saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
        assert_eq!(saved.bytes(), before, "{name}: undo restores the file");
        assert_eq!(state.config, config, "{name}");
        assert_eq!(state.rules.history.undo_len(), 0, "{name}");
        assert_eq!(state.rules.history.redo_len(), 1, "{name}");
        assert!(
            state.act(Action::Rules(RulesAction::UndoRules)).is_none(),
            "{name}"
        );
    }
}

#[test]
fn undo_saves_the_same_configuration_format() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);
    saved.act(
        &mut state,
        Action::Rules(RulesAction::DeleteRule(RuleId::new("0"))),
    );
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));

    let file: serde_json::Value = serde_json::from_slice(&saved.bytes()).unwrap();
    assert_eq!(
        file["version"].as_u64(),
        Some(u64::from(rosetun_config::CONFIG_VERSION))
    );
}

#[test]
fn several_steps_undo_one_by_one_in_reverse_and_redo_forward() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);
    let mut files = vec![saved.bytes()];
    for action in [
        Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("0"), false)),
        Action::Rules(RulesAction::DropRule(RuleId::new("2"), 0)),
        Action::Rules(RulesAction::DeleteRule(RuleId::new("1"))),
    ] {
        saved.act(&mut state, action);
        files.push(saved.bytes());
    }
    assert_eq!(state.rules.history.undo_len(), 3);

    for expected in files.iter().rev().skip(1) {
        saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
        assert_eq!(&saved.bytes(), expected);
    }
    assert!(!state.can_undo_rules());
    for expected in files.iter().skip(1) {
        saved.act(&mut state, Action::Rules(RulesAction::RedoRules));
        assert_eq!(&saved.bytes(), expected);
    }
    assert!(!state.can_redo_rules());

    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    saved.act(
        &mut state,
        Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("2"), false)),
    );
    assert!(
        !state.can_redo_rules(),
        "a new edit drops the steps to redo"
    );
}

#[test]
fn history_keeps_only_the_latest_steps() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);
    for step in 0..MAX_UNDO_STEPS + 5 {
        saved.act(
            &mut state,
            Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("0"), step % 2 == 1)),
        );
    }
    assert_eq!(state.rules.history.undo_len(), MAX_UNDO_STEPS);
}

#[test]
fn history_drops_the_oldest_steps_beyond_its_rule_budget() {
    let mut state = rules_state();
    let set = &mut state.config.rule_sets[1];
    for index in 3..=MAX_UNDO_RULES / 2 {
        set.rules.push(Rule {
            id: RuleId::new(index.to_string()),
            ..set.rules[0].clone()
        });
    }
    let mut saved = Saved::new(&state);
    for enabled in [false, true, false] {
        saved.act(
            &mut state,
            Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("0"), enabled)),
        );
    }
    assert_eq!(state.rules.history.undo_len(), 1);
}

#[test]
fn undo_waits_for_a_running_save_and_is_not_taken_twice() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);
    saved.act(
        &mut state,
        Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("0"), false)),
    );
    saved.act(
        &mut state,
        Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("1"), false)),
    );

    state.operations.settings = Some(0);
    assert!(state.act(Action::Rules(RulesAction::UndoRules)).is_none());
    state.operations.settings = None;
    state.operations.rules_edit = true;
    assert!(state.act(Action::Rules(RulesAction::UndoRules)).is_none());
    state.operations.rules_edit = false;

    let job = state.act(Action::Rules(RulesAction::UndoRules));
    assert!(matches!(
        job,
        Some(Job::Rules(RulesJob::RestoreRuleSets(_)))
    ));
    assert!(state.act(Action::Rules(RulesAction::UndoRules)).is_none());
    assert!(state.act(Action::Rules(RulesAction::RedoRules)).is_none());
    saved.run(&mut state, job);
    assert_eq!(state.rules.history.undo_len(), 1);
    assert!(!state.config.rule_sets[1].rules[0].enabled);
    assert!(state.config.rule_sets[1].rules[1].enabled);
}

#[test]
fn a_failed_edit_leaves_no_step_and_a_failed_undo_keeps_it() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);
    let job = state.act(Action::Rules(RulesAction::SetRuleEnabled(
        RuleId::new("0"),
        false,
    )));
    assert!(job.is_some());
    state.reduce(WorkerEvent::Rules(
        crate::worker::RulesEvent::SetRuleEnabled(Err(RuleSetError::RuleNotFound)),
    ));
    assert_eq!(state.rules.history.undo_len(), 0);

    saved.act(
        &mut state,
        Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("0"), false)),
    );
    assert!(state.act(Action::Rules(RulesAction::UndoRules)).is_some());
    state.reduce(WorkerEvent::Rules(
        crate::worker::RulesEvent::RestoreRuleSets(Err(RuleSetError::SetNotFound)),
    ));
    assert!(state.operation_error.is_some());
    assert_eq!(state.rules.history.undo_len(), 1);
    assert!(state.can_undo_rules());
}

#[test]
fn deleting_shows_an_undo_notice_until_it_expires() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);
    state.set_frame_time(1_000);
    saved.act(
        &mut state,
        Action::Rules(RulesAction::DeleteRule(RuleId::new("1"))),
    );
    assert!(matches!(
        state.rule_notice(),
        Some((UndoNotice::RulesDeleted(1), _))
    ));
    state.set_frame_time(1_000 + UNDO_NOTICE_MS);
    assert!(state.rule_notice().is_none());

    state.set_frame_time(20_000);
    select_first_and_last(&mut state);
    saved.act(&mut state, Action::Rules(RulesAction::DeleteSelectedRules));
    assert!(matches!(
        state.rule_notice(),
        Some((UndoNotice::RulesDeleted(2), _))
    ));
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    assert!(state.rule_notice().is_none());

    saved.act(
        &mut state,
        Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("0"), false)),
    );
    assert!(state.rule_notice().is_none(), "a toggle needs no notice");

    state.set_frame_time(30_000);
    select_first_and_last(&mut state);
    state.act(Action::Rules(RulesAction::OpenGroupSelection));
    state.rules.screen.group_selection.as_mut().unwrap().name = "Bundle".into();
    saved.act(&mut state, Action::Rules(RulesAction::SubmitGroupSelection));
    assert!(matches!(
        state.rule_notice(),
        Some((UndoNotice::RulesGrouped(2), _))
    ));
    let group_id = state.config.rule_sets[1].rules[0].id.clone();
    saved.act(
        &mut state,
        Action::Rules(RulesAction::RemoveGroupItem(group_id.clone(), 0)),
    );
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    saved.act(
        &mut state,
        Action::Rules(RulesAction::UngroupRule(group_id)),
    );
    assert!(matches!(
        state.rule_notice(),
        Some((UndoNotice::GroupUngrouped(2), _))
    ));
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));

    open_delete_set(&mut state);
    saved.act(&mut state, Action::Rules(RulesAction::ConfirmDeleteSet));
    assert!(matches!(
        state.rule_notice(),
        Some((UndoNotice::SetDeleted, _))
    ));
}

#[test]
fn add_rules_to_group_can_be_undone_and_redone() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);

    // First create a group from rules 0 and 1.
    select(&mut state, "0");
    state.act(Action::Rules(RulesAction::SelectRule {
        rule: RuleId::new("1"),
        additive: true,
        range: false,
    }));
    state.act(Action::Rules(RulesAction::OpenGroupSelection));
    state.rules.screen.group_selection.as_mut().unwrap().name = "Bundle".into();
    saved.act(&mut state, Action::Rules(RulesAction::SubmitGroupSelection));

    let group_id = state.config.rule_sets[1].rules[0].id.clone();
    let third_id = state.config.rule_sets[1].rules[1].id.clone();
    assert_eq!(state.config.rule_sets[1].rules.len(), 2);

    // Move the remaining rule into the existing group.
    state.set_frame_time(40_000);
    saved.act(
        &mut state,
        Action::Rules(RulesAction::AddRulesToGroup(
            vec![third_id.clone()],
            group_id.clone(),
        )),
    );
    assert!(matches!(
        state.rule_notice(),
        Some((UndoNotice::RulesGrouped(1), _))
    ));
    assert_eq!(state.config.rule_sets[1].rules.len(), 1);
    assert!(matches!(
        &state.config.rule_sets[1].rules[0].matcher,
        RuleMatcher::Group { name, items } if name == "Bundle" && items.len() == 3
    ));

    // Undo restores the separate rule and the 2-item group; Redo merges it again.
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    assert_eq!(state.config.rule_sets[1].rules.len(), 2);
    assert!(matches!(
        &state.config.rule_sets[1].rules[0].matcher,
        RuleMatcher::Group { items, .. } if items.len() == 2
    ));

    saved.act(&mut state, Action::Rules(RulesAction::RedoRules));
    assert_eq!(state.config.rule_sets[1].rules.len(), 1);
    assert!(matches!(
        &state.config.rule_sets[1].rules[0].matcher,
        RuleMatcher::Group { items, .. } if items.len() == 3
    ));
}

#[test]
fn arrows_move_one_selection_and_delete_selects_the_neighbour() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);
    select(&mut state, "0");
    state.act(Action::Rules(RulesAction::StepRuleSelection { down: true }));
    assert_eq!(
        state.rules.screen.selected_rules.iter().collect::<Vec<_>>(),
        [&RuleId::new("1")]
    );
    assert!(state.rules.screen.reveal_selection);
    state.act(Action::Rules(RulesAction::StepRuleSelection { down: true }));
    state.act(Action::Rules(RulesAction::StepRuleSelection { down: true }));
    assert_eq!(state.rules.screen.selection_anchor, Some(RuleId::new("2")));
    state.act(Action::Rules(RulesAction::StepRuleSelection {
        down: false,
    }));
    assert_eq!(state.rules.screen.selection_anchor, Some(RuleId::new("1")));

    saved.act(&mut state, Action::Rules(RulesAction::DeleteSelectedRules));
    assert_eq!(
        state.rules.screen.selected_rules.iter().collect::<Vec<_>>(),
        [&RuleId::new("2")]
    );
    saved.act(&mut state, Action::Rules(RulesAction::DeleteSelectedRules));
    assert_eq!(
        state.rules.screen.selected_rules.iter().collect::<Vec<_>>(),
        [&RuleId::new("0")],
        "the last rule passes the selection up"
    );

    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    let ids: Vec<_> = state.config.rule_sets[1]
        .rules
        .iter()
        .map(|rule| rule.id.as_str())
        .collect();
    assert_eq!(ids, ["0", "2"], "the rule is back in its place");
}

#[test]
fn keeping_a_temporary_rule_is_not_a_step() {
    let mut state = connected_state_for_apply();
    state.session.temporary_rules_loaded = true;
    state.session.temporary_rules = vec![temporary_rule("t1", "temporary.example")];
    state.act(Action::Rules(RulesAction::OpenRules));
    let mut saved = Saved::new(&state);
    saved.act(
        &mut state,
        Action::Session(SessionAction::KeepTemporary(RuleId::new("t1"))),
    );
    assert_eq!(state.rules.history.undo_len(), 0);
}

fn connected_with_rules() -> (State, Saved) {
    let mut state = connected_state_for_apply();
    state.session.temporary_rules_loaded = true;
    state.act(Action::Rules(RulesAction::OpenRules));
    let saved = Saved::new(&state);
    (state, saved)
}

#[test]
fn revert_appears_only_when_the_rules_differ_from_the_session() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);
    saved.act(
        &mut state,
        Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("0"), false)),
    );
    assert!(!state.can_revert_rules(), "no connection, no revert");
    assert!(state.act(Action::Rules(RulesAction::RevertRules)).is_none());

    let (mut state, mut saved) = connected_with_rules();
    assert!(!state.can_revert_rules());
    saved.act(
        &mut state,
        Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("0"), false)),
    );
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(state.can_revert_rules());
}

#[test]
fn revert_restores_the_session_rules_and_can_be_undone() {
    let (mut state, mut saved) = connected_with_rules();
    let applied = saved.bytes();
    saved.act(
        &mut state,
        Action::Rules(RulesAction::SetRuleEnabled(RuleId::new("0"), false)),
    );
    saved.act(
        &mut state,
        Action::Rules(RulesAction::DeleteRule(RuleId::new("2"))),
    );
    let edited = saved.bytes();

    saved.act(&mut state, Action::Rules(RulesAction::RevertRules));
    assert_eq!(saved.bytes(), applied);
    assert!(!state.pending_reconnect(SessionPart::Rules));
    assert!(!state.can_revert_rules());
    assert!(matches!(
        state.rule_notice(),
        Some((UndoNotice::Reverted, _))
    ));

    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    assert_eq!(saved.bytes(), edited);
    assert!(state.can_revert_rules());
}

#[test]
fn revert_makes_the_session_set_active_again_while_it_exists() {
    let (mut state, mut saved) = connected_with_rules();
    open_create(&mut state);
    saved.act(&mut state, Action::Rules(RulesAction::SubmitSetName));
    let created = state.config.rule_sets[1].id.clone();
    saved.act(
        &mut state,
        Action::Connection(ConnectionAction::SelectRuleSet(Some(created.clone()))),
    );
    state.act(Action::Rules(RulesAction::ChooseRuleSet(created)));
    assert!(state.can_revert_rules());

    saved.act(&mut state, Action::Rules(RulesAction::RevertRules));
    assert_eq!(state.config.active_rule_set, Some(RuleSetId::new("1")));
    assert!(!state.pending_reconnect(SessionPart::Rules));

    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    state.act(Action::Rules(RulesAction::ChooseRuleSet(RuleSetId::new(
        "1",
    ))));
    open_delete_set(&mut state);
    saved.act(&mut state, Action::Rules(RulesAction::ConfirmDeleteSet));
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(!state.can_revert_rules(), "the session set is gone");
}

#[test]
fn undo_and_notice_edits_suppress_fallback_apply_pill_while_saving() {
    let (mut state, mut saved) = connected_with_rules();
    assert!(!state.rule_history_transition_pending());

    let job = state
        .act(Action::Rules(RulesAction::DeleteRule(RuleId::new("2"))))
        .expect("delete job");
    assert!(
        state.rule_history_transition_pending(),
        "deleting a rule must suppress fallback apply pill until the undo notice arrives"
    );
    saved.run(&mut state, Some(job));
    assert!(!state.rule_history_transition_pending());
    assert!(matches!(
        state.rule_notice(),
        Some((UndoNotice::RulesDeleted(1), _))
    ));

    let job = state
        .act(Action::Rules(RulesAction::UndoRules))
        .expect("undo job");
    assert!(state.rule_notice().is_none());
    assert!(
        state.rule_history_transition_pending(),
        "clicking Undo must suppress fallback apply pill while restoring"
    );
    saved.run(&mut state, Some(job));
    assert!(!state.rule_history_transition_pending());
    assert!(!state.pending_reconnect(SessionPart::Rules));
}

fn import_document() -> String {
    r#"{"format":"rosetun-rules","version":1,"exported_by":"test","system":"windows","default_target":"direct","rules":[{"enabled":true,"matcher":{"domain":{"exact":"import.example.com"}},"target":"proxy"}],"lists":[]}"#.into()
}
#[test]
fn import_preview_requires_confirmation_and_defaults_to_keeping_the_default() {
    let mut state = rules_state();
    let before = state.config.clone();
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
        Ok(Some(import_document())),
    )));
    let preview = state.rules.exchange.import.as_ref().unwrap();
    assert_eq!(preview.add.rules.len(), 1);
    assert!(!preview.default_target);
    assert_eq!(state.config, before);
    state.act(Action::Rules(RulesAction::CancelRulesExchange));
    assert!(state.rules.exchange.import.is_none());
}
#[test]
fn adding_and_replacing_an_import_are_one_undo_step() {
    for replace in [false, true] {
        let mut state = rules_state();
        let before = state.config.clone();
        let mut saved = Saved::new(&state);
        state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
            Ok(Some(import_document())),
        )));
        saved.act(
            &mut state,
            Action::Rules(RulesAction::ConfirmRulesImport(replace)),
        );
        let count = state.selected_rules().unwrap().rules.len();
        assert_eq!(
            count,
            if replace {
                1
            } else {
                before.active_rules().unwrap().rules.len() + 1
            }
        );
        assert_eq!(state.rules.history.undo_len(), 1);
        assert_eq!(
            state.selected_rules().unwrap().default_target,
            before.active_rules().unwrap().default_target
        );
        saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
        assert_eq!(state.config, before);
        saved.act(&mut state, Action::Rules(RulesAction::RedoRules));
        assert_eq!(state.selected_rules().unwrap().rules.len(), count);
    }
}
#[test]
fn invalid_imports_report_a_reason_and_do_not_change_rules() {
    let mut state = rules_state();
    let before = state.config.clone();
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
        Ok(Some("{}".into())),
    )));
    assert!(state.rules.exchange.error.is_some());
    assert!(state.rules.exchange.import.is_none());
    assert_eq!(state.config, before);
}
#[test]
fn exported_list_links_require_an_explicit_choice() {
    use rosetun_config::{List, ListFormat, ListSource};
    let mut state = rules_state();
    let id = ListId::new("999");
    state.config.lists.push(List {
        id: id.clone(),
        name: "Sites".into(),
        source: ListSource::Url("https://lists.example.com/private-token".into()),
        format: ListFormat::Text,
        auto_update: true,
        updated_at: None,
        size: None,
        sha256: None,
        categories: vec![],
    });
    let set_id = state.rules.screen.selected_set.clone().unwrap();
    state
        .config
        .rule_sets
        .iter_mut()
        .find(|set| set.id == set_id)
        .unwrap()
        .rules
        .push(Rule {
            id: RuleId::new("999"),
            enabled: true,
            matcher: RuleMatcher::List {
                list: id,
                category: None,
            },
            target: RuleTarget::Proxy,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        });
    for consent in [false, true] {
        assert!(
            state
                .act(Action::Rules(RulesAction::OpenRulesExport(false)))
                .is_none()
        );
        assert_eq!(
            state.rules.exchange.export.as_ref().unwrap().hosts,
            ["lists.example.com"]
        );
        let Some(Job::Rules(RulesJob::WriteRules(text, _))) =
            state.act(Action::Rules(RulesAction::ConfirmRulesExport(consent)))
        else {
            panic!("export job");
        };
        assert_eq!(text.contains("private-token"), consent);
        state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesWritten(
            Ok(crate::worker::RulesExportOutcome::Copied),
        )));
    }
}
#[test]
fn importing_lists_and_the_default_can_be_undone_together() {
    let mut state = rules_state();
    let before = state.config.clone();
    let mut saved = Saved::new(&state);
    let text = r#"{"format":"rosetun-rules","version":1,"exported_by":"test","system":"linux","default_target":"direct","lists":[{"name":"Sites","format":"text"}],"rules":[{"enabled":true,"matcher":{"list":{"list":0,"category":null}},"target":"proxy"}]}"#;
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
        Ok(Some(text.into())),
    )));
    state.rules.exchange.import.as_mut().unwrap().default_target = true;
    saved.act(
        &mut state,
        Action::Rules(RulesAction::ConfirmRulesImport(false)),
    );
    assert_eq!(state.config.lists.len(), before.lists.len() + 1);
    assert_eq!(
        state.selected_rules().unwrap().default_target,
        RuleTarget::Direct
    );
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    assert_eq!(state.config, before);
    saved.act(&mut state, Action::Rules(RulesAction::RedoRules));
    assert_eq!(state.config.lists.len(), before.lists.len() + 1);
}

#[test]
fn undoing_an_import_preserves_lists_added_after_it() {
    let mut state = rules_state();
    let mut saved = Saved::new(&state);
    let text = r#"{"format":"rosetun-rules","version":1,"exported_by":"test","system":"linux","lists":[{"name":"Sites","format":"text"}],"rules":[{"enabled":true,"matcher":{"list":{"list":0,"category":null}},"target":"proxy"}]}"#;
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
        Ok(Some(text.into())),
    )));
    saved.act(
        &mut state,
        Action::Rules(RulesAction::ConfirmRulesImport(false)),
    );
    let unrelated = rosetun_config::List {
        id: ListId::new("987654321"),
        name: "Independent".into(),
        source: ListSource::File {
            original_name: "independent.txt".into(),
        },
        format: rosetun_config::ListFormat::Text,
        auto_update: true,
        updated_at: None,
        size: None,
        sha256: None,
        categories: vec![],
    };
    saved
        .store
        .modify::<_, StoreError>(|config| {
            config.lists.push(unrelated.clone());
            Ok(())
        })
        .unwrap();
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    assert_eq!(state.config.lists, vec![unrelated.clone()]);
    saved.act(&mut state, Action::Rules(RulesAction::RedoRules));
    assert!(state.config.lists.contains(&unrelated));
}

#[test]
fn export_reports_saving_and_failure_but_not_a_cancelled_save_dialog() {
    use crate::worker::{RulesExportOutcome, RulesTransferError};
    let mut state = rules_state();
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesWritten(
        Ok(RulesExportOutcome::Saved),
    )));
    assert!(state.rules.exchange.notice.is_some());
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesWritten(
        Ok(RulesExportOutcome::Cancelled),
    )));
    assert!(state.rules.exchange.notice.is_none());
    assert!(state.rules.exchange.error.is_none());
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesWritten(
        Err(RulesTransferError::Io),
    )));
    assert!(state.rules.exchange.error.is_some());
    assert!(state.rules.exchange.notice.is_none());
}

#[test]
fn missing_rules_file_dialog_offers_the_clipboard() {
    use crate::worker::RulesTransferError;
    let mut state = rules_state();
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
        Err(RulesTransferError::FileDialogUnavailable),
    )));
    assert_eq!(
        state.rules.exchange.error,
        Some(tr!("rules-transfer-import-dialog-unavailable"))
    );
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesWritten(
        Err(RulesTransferError::FileDialogUnavailable),
    )));
    assert_eq!(
        state.rules.exchange.error,
        Some(tr!("rules-transfer-export-dialog-unavailable"))
    );
}

#[test]
fn importing_into_a_new_named_set_is_atomic_and_undoable() {
    let mut state = rules_state();
    let before = state.config.clone();
    let mut saved = Saved::new(&state);
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
        Ok(Some(import_document())),
    )));
    state.rules.exchange.import.as_mut().unwrap().choose(None);
    assert!(
        state
            .act(Action::Rules(RulesAction::ConfirmRulesImport(false)))
            .is_none()
    );
    assert!(
        state
            .rules
            .exchange
            .import
            .as_ref()
            .unwrap()
            .error
            .is_some()
    );
    assert_eq!(state.config, before);
    state.rules.exchange.import.as_mut().unwrap().name = "  Imported set  ".into();
    saved.act(
        &mut state,
        Action::Rules(RulesAction::ConfirmRulesImport(false)),
    );
    let set = state.selected_rules().unwrap();
    assert_eq!(set.name, "Imported set");
    assert_eq!(set.rules.len(), 1);
    assert_eq!(state.config.rule_sets.len(), before.rule_sets.len() + 1);
    assert_eq!(state.config.active_rule_set, before.active_rule_set);
    let imported = state.config.clone();
    assert_eq!(state.rules.history.undo_len(), 1);
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    assert_eq!(state.config, before);
    saved.act(&mut state, Action::Rules(RulesAction::RedoRules));
    assert_eq!(state.config, imported);
}

#[test]
fn cancelling_a_new_set_import_does_not_create_a_set() {
    let mut state = rules_state();
    let before = state.config.clone();
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
        Ok(Some(import_document())),
    )));
    let import = state.rules.exchange.import.as_mut().unwrap();
    import.choose(None);
    import.name = "Cancelled".into();
    state.act(Action::Rules(RulesAction::CancelRulesExchange));
    assert_eq!(state.config, before);
    assert_eq!(state.rules.history.undo_len(), 0);
}

#[test]
fn changing_import_destination_recalculates_duplicates_without_activating_it() {
    let mut state = rules_state();
    let other = RuleSetId::new("99");
    state
        .config
        .rule_sets
        .push(RuleSet::new(other.clone(), "Other", RuleTarget::Proxy));
    let mut saved = Saved::new(&state);
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
        Ok(Some(import_document())),
    )));
    saved.act(
        &mut state,
        Action::Rules(RulesAction::ConfirmRulesImport(false)),
    );
    let before = state.config.clone();
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(
        Ok(Some(import_document())),
    )));
    let import = state.rules.exchange.import.as_mut().unwrap();
    assert_eq!(import.add.duplicates, 1);
    import.choose(Some(other.clone()));
    assert_eq!(import.add.duplicates, 0);
    assert_eq!(import.add.rules.len(), 1);
    saved.act(
        &mut state,
        Action::Rules(RulesAction::ConfirmRulesImport(false)),
    );
    assert_eq!(state.rules.screen.selected_set, Some(other));
    assert_eq!(state.config.active_rule_set, before.active_rule_set);
    assert_eq!(state.selected_rules().unwrap().rules.len(), 1);
    saved.act(&mut state, Action::Rules(RulesAction::UndoRules));
    assert_eq!(state.config, before);
}

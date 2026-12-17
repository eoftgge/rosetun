use std::path::PathBuf;

use rosetun_config::{List, ListFormat, ListSource};
use rosetun_core::ListError;

use super::*;

fn list(id: &str, source: ListSource) -> List {
    List {
        id: ListId::new(id),
        name: "Example".into(),
        source,
        format: ListFormat::Text,
        auto_update: true,
        updated_at: Some(100),
        size: Some(12),
        sha256: Some("a".repeat(64)),
        categories: Vec::new(),
    }
}

fn geosite_state() -> State {
    let mut state = state_with_rules();
    let mut added = list(
        "geo",
        ListSource::Url("https://example.com/geosite.dat".into()),
    );
    added.format = ListFormat::GeoSite;
    added.categories = ["alpha", "beta", "google"].map(str::to_owned).to_vec();
    state.config.lists.push(added);
    state.act(Action::Rules(RulesAction::OpenRules));
    state.act(Action::Rules(RulesAction::OpenAddRule));
    state.act(Action::Rules(RulesAction::SelectRuleInput(
        RuleInputKind::List,
    )));
    state
        .rules
        .screen
        .add
        .as_mut()
        .unwrap()
        .select_list(ListId::new("geo"));
    state
}

#[test]
fn selected_list_categories_submit_one_ordered_batch() {
    let mut state = geosite_state();
    let dialog = state.rules.screen.add.as_mut().unwrap();
    for category in ["beta", "google", "alpha", "beta"] {
        dialog.toggle_category(category);
    }
    dialog.toggle_category("beta");
    assert_eq!(dialog.selected_categories, ["google", "alpha", "beta"]);
    let Some(Job::Rules(RulesJob::AddRules(_, matchers, RuleDestination::Proxy, _))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("list categories must produce one batch job");
    };
    assert_eq!(
        matchers,
        ["google", "alpha", "beta"].map(|category| RuleMatcher::List {
            list: ListId::new("geo"),
            category: Some(category.into()),
        })
    );
}

#[test]
fn attribute_category_from_search_submits_and_invalid_batch_stays_open() {
    let mut state = geosite_state();
    let dialog = state.rules.screen.add.as_mut().unwrap();
    dialog.category_filter = "google@cn".into();
    dialog.toggle_category("google@cn");
    assert!(
        matches!(state.act(Action::Rules(RulesAction::SubmitAddRule)), Some(Job::Rules(RulesJob::AddRules(_, rules, _, _)))
        if matches!(&rules[0], RuleMatcher::List { category: Some(category), .. } if category == "google@cn"))
    );

    let mut state = geosite_state();
    state.rules.screen.add.as_mut().unwrap().selected_categories =
        vec!["google".into(), "missing".into()];
    assert!(
        state
            .act(Action::Rules(RulesAction::SubmitAddRule))
            .is_none()
    );
    let dialog = state.rules.screen.add.as_ref().unwrap();
    assert!(dialog.error.is_some());
    assert!(!dialog.busy);
}

#[test]
fn changing_lists_clears_category_selection_and_search() {
    let mut dialog = AddRuleDialog::new(RuleSetId::new("2"));
    dialog.select_list(ListId::new("geo"));
    dialog.toggle_category("google");
    dialog.category_filter = "google@cn".into();
    dialog.select_list(ListId::new("other"));
    assert!(dialog.selected_categories.is_empty());
    assert!(dialog.category_filter.is_empty());
}

#[test]
fn list_batch_limit_includes_existing_rules_in_the_selected_set() {
    let mut state = geosite_state();
    for index in 0..255 {
        state.config.rule_sets[1].rules.push(Rule {
            id: RuleId::new(format!("list-{index}")),
            enabled: true,
            matcher: RuleMatcher::List {
                list: ListId::new("geo"),
                category: Some("alpha".into()),
            },
            target: RuleTarget::Proxy,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        });
    }
    let existing = state.selected_list_rule_count();
    let dialog = state.rules.screen.add.as_mut().unwrap();
    dialog.toggle_category("google");
    assert!(!dialog.exceeds_list_limit(existing, true));
    dialog.toggle_category("beta");
    assert!(dialog.exceeds_list_limit(existing, true));
    assert!(
        state
            .act(Action::Rules(RulesAction::SubmitAddRule))
            .is_none()
    );
    assert!(!state.rules.screen.add.as_ref().unwrap().busy);
    state
        .rules
        .screen
        .add
        .as_mut()
        .unwrap()
        .toggle_category("beta");
    assert!(matches!(
        state.act(Action::Rules(RulesAction::SubmitAddRule)),
        Some(Job::Rules(RulesJob::AddRules(_, _, _, _)))
    ));
}

#[test]
fn editing_list_rule_keeps_one_category() {
    let mut state = geosite_state();
    state.act(Action::Rules(RulesAction::CancelAddRule));
    let id = RuleId::new("list-edit");
    state.config.rule_sets[1].rules.push(Rule {
        id: id.clone(),
        enabled: true,
        matcher: RuleMatcher::List {
            list: ListId::new("geo"),
            category: Some("alpha".into()),
        },
        target: RuleTarget::Proxy,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    });
    state.act(Action::Rules(RulesAction::OpenEditRule(id)));
    let dialog = state.rules.screen.add.as_mut().unwrap();
    assert_eq!(dialog.selected_categories, ["alpha"]);
    dialog.toggle_category("beta");
    assert_eq!(dialog.selected_categories, ["beta"]);
    assert!(
        matches!(state.act(Action::Rules(RulesAction::SubmitAddRule)), Some(Job::Rules(RulesJob::UpdateRule(_, _, RuleMatcher::List { category: Some(category), .. }, _, _))) if category == "beta")
    );
}

#[test]
fn temporary_list_batch_applies_three_rules_together() {
    let mut state = connected_state_for_apply();
    let mut added = list(
        "geo",
        ListSource::Url("https://example.com/geosite.dat".into()),
    );
    added.format = ListFormat::GeoSite;
    added.categories = ["alpha", "beta", "google"].map(str::to_owned).to_vec();
    state.config.lists.push(added);
    let mut dialog = AddRuleDialog::new(RuleSetId::new("1"));
    dialog.kind = RuleInputKind::List;
    dialog.list = Some(ListId::new("geo"));
    dialog.selected_categories = ["beta", "google", "alpha"].map(str::to_owned).to_vec();
    dialog.temporary_only = true;
    state.rules.screen.selected_set = Some(RuleSetId::new("1"));
    state.rules.screen.add = Some(dialog);
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("a temporary list batch must produce one apply job");
    };
    let categories: Vec<_> = request
        .temporary_rules
        .iter()
        .map(|rule| match &rule.matcher {
            RuleMatcher::List {
                category: Some(category),
                ..
            } => category.as_str(),
            other => panic!("unexpected temporary matcher: {other:?}"),
        })
        .collect();
    assert_eq!(categories, ["beta", "google", "alpha"]);
    assert_eq!(state.session.temporary_rules.len(), 3);
}

#[test]
fn adding_url_list_keeps_detection_result_in_dialog() {
    let mut state = State {
        config_ready: true,
        ..State::default()
    };
    state.act(Action::Lists(ListsAction::OpenAddList));
    let dialog = state.lists.add.as_mut().unwrap();
    dialog.update_url("https://example.com/lists/sites.txt?token=private".into());
    assert_eq!(dialog.name, "sites");
    assert!(matches!(
        state.act(Action::Lists(ListsAction::SubmitAddList)),
        Some(Job::Lists(ListsJob::AddListUrl(url, name))) if url.ends_with("token=private") && name == "sites"
    ));
    let added = list("1", ListSource::Url("https://example.com/sites.txt".into()));
    state.reduce(WorkerEvent::Lists(crate::worker::ListsEvent::AddList(Ok(
        (added.clone(), Some(56)),
    ))));
    assert_eq!(
        state.lists.add.as_ref().unwrap().result,
        Some((ListFormat::Text, 0, Some(56)))
    );
    let mut config = state.config.clone();
    config.lists.push(added);
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config,
    });
    assert_eq!(state.config.lists.len(), 1);
    assert!(state.lists.add.is_some());
}

#[test]
fn list_urls_are_redacted_from_visible_text() {
    let mut state = State::default();
    let url = "https://user:secret@example.com/private?token=private";
    state
        .config
        .lists
        .push(list("1", ListSource::Url(url.into())));
    assert_eq!(state.text(url), "example.com");
    assert!(!state.text(&format!("Failed: {url}")).contains("private"));
}

#[test]
fn adding_file_list_uses_only_a_transient_path() {
    let mut state = State {
        config_ready: true,
        ..State::default()
    };
    state.act(Action::Lists(ListsAction::OpenAddList));
    assert!(matches!(
        state.act(Action::Lists(ListsAction::BrowseListFile)),
        Some(Job::Lists(ListsJob::BrowseListFile))
    ));
    state.reduce(WorkerEvent::Lists(
        crate::worker::ListsEvent::BrowsedListFile(Some(PathBuf::from("C:/lists/example.srs"))),
    ));
    let dialog = state.lists.add.as_ref().unwrap();
    assert_eq!(dialog.name, "example");
    assert_eq!(dialog.url, "");
    assert!(matches!(
        state.act(Action::Lists(ListsAction::SubmitAddList)),
        Some(Job::Lists(ListsJob::AddListFile(path, name))) if path == std::path::Path::new("C:/lists/example.srs") && name == "example"
    ));
    let added = list(
        "1",
        ListSource::File {
            original_name: "example.srs".into(),
        },
    );
    state.reduce(WorkerEvent::Lists(crate::worker::ListsEvent::AddList(Ok(
        (added.clone(), None),
    ))));
    let mut config = state.config.clone();
    config.lists.push(added);
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config,
    });
    assert!(matches!(
        &state.config.lists[0].source,
        ListSource::File { original_name } if original_name == "example.srs"
    ));
}

#[test]
fn used_list_cannot_be_removed_and_switching_tabs_preserves_rule_selection() {
    let mut state = state_with_rules();
    let list = list("1", ListSource::Url("https://example.com/rules.txt".into()));
    state.config.lists.push(list.clone());
    state.config.rule_sets[1].rules[0].matcher = RuleMatcher::List {
        list: list.id.clone(),
        category: None,
    };
    state.act(Action::Rules(RulesAction::OpenRules));
    let selected = state.rules.screen.selected_set.clone();
    state.act(Action::Rules(RulesAction::SelectRule {
        rule: state.config.rule_sets[1].rules[0].id.clone(),
        additive: false,
        range: false,
    }));
    let rule_selection = state.rules.screen.selected_rules.clone();
    state.act(Action::Lists(ListsAction::ShowLists));
    assert_eq!(state.lists.tab, RulesTab::Lists);
    state.act(Action::Lists(ListsAction::ShowRuleSets));
    assert_eq!(state.rules.screen.selected_set, selected);
    assert_eq!(state.rules.screen.selected_rules, rule_selection);
    state.act(Action::Lists(ListsAction::OpenRemoveList(list.id)));
    assert!(state.lists.remove.is_none());
}

#[test]
fn stale_category_inspection_is_ignored_and_retried_for_new_config() {
    let mut state = State::default();
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config: AppConfig::default(),
    });
    let Some(Job::Lists(ListsJob::InspectListCategories { revision, .. })) =
        state.take_list_inspection()
    else {
        panic!("config must schedule inspection");
    };
    state.reduce(WorkerEvent::Config {
        generation: 2,
        config: AppConfig::default(),
    });
    state.reduce(WorkerEvent::Lists(
        crate::worker::ListsEvent::ListAvailability {
            revision,
            result: Ok(vec![rosetun_core::MissingListCategory {
                set: None,
                rule: RuleId::new("old"),
                list: ListId::new("1"),
                category: "old".into(),
                last_good: false,
            }]),
        },
    ));
    assert!(state.lists.missing.is_empty());
    assert!(matches!(
        state.take_list_inspection(),
        Some(Job::Lists(ListsJob::InspectListCategories { revision: next, .. })) if next != revision
    ));
}

#[test]
fn list_rule_requires_a_dat_category_and_submits_a_valid_matcher() {
    let mut state = state_with_rules();
    let mut added = list(
        "1",
        ListSource::Url("https://example.com/geosite.dat".into()),
    );
    added.format = ListFormat::GeoSite;
    added.categories = vec!["example".into()];
    state.config.lists.push(added);
    state.act(Action::Rules(RulesAction::OpenRules));
    state.act(Action::Rules(RulesAction::OpenAddRule));
    state.act(Action::Rules(RulesAction::SelectRuleInput(
        RuleInputKind::List,
    )));
    let dialog = state.rules.screen.add.as_mut().unwrap();
    dialog.list = Some(ListId::new("1"));
    assert!(
        state
            .act(Action::Rules(RulesAction::SubmitAddRule))
            .is_none()
    );
    assert!(state.rules.screen.add.as_ref().unwrap().error.is_none());
    state
        .rules
        .screen
        .add
        .as_mut()
        .unwrap()
        .selected_categories
        .push("example@cn".into());
    let Some(Job::Rules(RulesJob::AddRules(set, mut matchers, RuleDestination::Proxy, _))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("a valid category must produce a list rule job");
    };
    assert_eq!(matchers.len(), 1);
    let matcher = matchers.pop().unwrap();
    assert!(
        matches!(&matcher, RuleMatcher::List { category: Some(value), .. } if value == "example@cn")
    );
    let mut config = state.config.clone();
    config
        .rule_sets
        .iter_mut()
        .find(|item| item.id == set)
        .unwrap()
        .rules
        .push(Rule {
            id: RuleId::new("list-rule"),
            enabled: true,
            matcher,
            target: RuleTarget::Proxy,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        });
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config,
    });
    assert!(state.config.rule_sets[1].rules.iter().any(|rule| {
        matches!(&rule.matcher, RuleMatcher::List { category: Some(value), .. } if value == "example@cn")
    }));
}

#[test]
fn missing_categories_expose_fallback_and_disabled_states_then_clear() {
    let mut state = state_with_rules();
    let mut added = list(
        "1",
        ListSource::Url("https://example.com/geosite.dat".into()),
    );
    added.format = ListFormat::GeoSite;
    state.config.lists.push(added);
    assert_eq!(
        state.list_rule_name(&ListId::new("1"), Some("example@cn")),
        "Example: example@cn"
    );
    state.config.rule_sets[1].rules[0].matcher = RuleMatcher::List {
        list: ListId::new("1"),
        category: Some("example@cn".into()),
    };
    state.config.active_rule_set = Some(RuleSetId::new("2"));
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config: state.config.clone(),
    });
    let Some(Job::Lists(ListsJob::InspectListCategories { revision, .. })) =
        state.take_list_inspection()
    else {
        panic!("config must schedule inspection");
    };
    let item = rosetun_core::MissingListCategory {
        set: Some(RuleSetId::new("2")),
        rule: RuleId::new("0"),
        list: ListId::new("1"),
        category: "example@cn".into(),
        last_good: true,
    };
    state.reduce(WorkerEvent::Lists(
        crate::worker::ListsEvent::ListAvailability {
            revision,
            result: Ok(vec![item.clone()]),
        },
    ));
    assert_eq!(state.active_missing_categories(), 1);
    assert!(
        state
            .missing_list_rule(Some(&RuleSetId::new("2")), &RuleId::new("0"))
            .unwrap()
            .last_good
    );
    assert_eq!(state.lists.missing[0].category, "example@cn");
    assert_eq!(
        crate::i18n::tr_in(
            crate::i18n::Language::Russian,
            "rule-category-last-good",
            &fluent_bundle::FluentArgs::new()
        ),
        "Категории больше нет в списке · используется прошлая версия"
    );
    state.lists.missing[0].last_good = false;
    assert!(
        !state
            .missing_list_rule(Some(&RuleSetId::new("2")), &RuleId::new("0"))
            .unwrap()
            .last_good
    );
    assert_eq!(
        crate::i18n::tr_in(
            crate::i18n::Language::English,
            "rule-category-disabled",
            &fluent_bundle::FluentArgs::new()
        ),
        "Category no longer in list · rule does not work"
    );
    state.config.rule_sets[1].rules[0].matcher = RuleMatcher::List {
        list: ListId::new("1"),
        category: Some("replacement".into()),
    };
    state.reduce(WorkerEvent::Config {
        generation: 2,
        config: state.config.clone(),
    });
    assert_eq!(state.active_missing_categories(), 0);
    assert!(state.lists.missing.is_empty());
}

fn connected_state_with_list_rule() -> (State, ListId) {
    let mut state = state_for_auto_connect();
    let id = ListId::new("1");
    state.config.lists.push(list(
        "1",
        ListSource::Url("https://example.com/rules.txt".into()),
    ));
    let mut set = rule_set("1");
    set.rules[0].matcher = RuleMatcher::List {
        list: id.clone(),
        category: None,
    };
    state.config.rule_sets.push(set);
    state.config.active_rule_set = Some(RuleSetId::new("1"));
    let request = ConnectRequest::from_config(&state.config).unwrap();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request)),
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    (state, id)
}

fn background_update_list(state: &mut State, list: List) {
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::UpdateAll {
            subscriptions: Ok(Vec::new()),
            lists: Ok(vec![(list.id.clone(), Ok(list))]),
        },
    ));
}

#[test]
fn manual_update_of_active_list_applies_on_leave_and_clears_after_apply() {
    let (mut state, id) = connected_state_with_list_rule();
    state.reduce(WorkerEvent::Lists(crate::worker::ListsEvent::UpdateList {
        id: id.clone(),
        result: Ok(state.config.lists[0].clone()),
        manual: true,
    }));
    assert!(matches!(
        state.lists.outcomes.get(&id),
        Some(ListOutcome::Updated {
            applies_later: false
        })
    ));
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Session(SessionAction::Apply))
    else {
        panic!("manual update of the active list must apply");
    };
    assert!(state.session.lists_changed_since_apply);
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    assert!(!state.session.lists_changed_since_apply);
    assert!(!state.has_pending_apply());
    assert!(state.act(Action::Session(SessionAction::Apply)).is_none());
}

#[test]
fn background_update_of_active_list_does_not_mark_pending_apply() {
    let (mut state, id) = connected_state_with_list_rule();
    state.reduce(WorkerEvent::Lists(crate::worker::ListsEvent::UpdateList {
        id,
        result: Ok(state.config.lists[0].clone()),
        manual: false,
    }));
    assert!(!state.session.lists_changed_since_apply);
    assert!(state.act(Action::Session(SessionAction::Apply)).is_none());
}

#[test]
fn background_update_of_used_list_is_marked_until_connect() {
    let (mut state, id) = connected_state_with_list_rule();
    let list = state.config.lists[0].clone();
    background_update_list(&mut state, list);

    assert!(matches!(
        state.lists.outcomes.get(&id),
        Some(ListOutcome::Updated {
            applies_later: true
        })
    ));
    assert!(!state.session.lists_changed_since_apply);
    assert!(state.act(Action::Session(SessionAction::Apply)).is_none());

    let request = state.session.session_request.as_ref().unwrap().clone();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request)),
    ));
    assert!(!state.lists.outcomes.contains_key(&id));
}

#[test]
fn background_update_marker_clears_after_apply() {
    let (mut state, id) = connected_state_with_list_rule();
    let list = state.config.lists[0].clone();
    background_update_list(&mut state, list);
    state.config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Session(SessionAction::Apply))
    else {
        panic!("rule edit must apply");
    };
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    assert!(!state.lists.outcomes.contains_key(&id));
}

#[test]
fn background_update_of_unused_or_disconnected_list_is_not_marked() {
    let (mut state, id) = connected_state_with_list_rule();
    let unused = list(
        "2",
        ListSource::Url("https://example.com/unused.txt".into()),
    );
    state.config.lists.push(unused.clone());
    background_update_list(&mut state, unused.clone());
    assert!(matches!(
        state.lists.outcomes.get(&unused.id),
        Some(ListOutcome::Updated {
            applies_later: false
        })
    ));

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Disconnected,
            ..Status::default()
        }),
    ));
    let used = state.config.lists[0].clone();
    background_update_list(&mut state, used);
    assert!(matches!(
        state.lists.outcomes.get(&id),
        Some(ListOutcome::Updated {
            applies_later: false
        })
    ));
}

#[test]
fn background_update_of_temporary_list_needs_an_enabled_rule() {
    let (mut state, _) = connected_state_with_list_rule();
    let temporary = list(
        "2",
        ListSource::Url("https://example.com/temporary.txt".into()),
    );
    state.config.lists.push(temporary.clone());
    state.session.temporary_rules.push(Rule {
        id: RuleId::new("temporary-list"),
        enabled: true,
        matcher: RuleMatcher::List {
            list: temporary.id.clone(),
            category: None,
        },
        target: RuleTarget::Block,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    });
    background_update_list(&mut state, temporary.clone());
    assert!(matches!(
        state.lists.outcomes.get(&temporary.id),
        Some(ListOutcome::Updated {
            applies_later: true
        })
    ));
    state.session.temporary_rules[0].enabled = false;
    background_update_list(&mut state, temporary.clone());
    assert!(matches!(
        state.lists.outcomes.get(&temporary.id),
        Some(ListOutcome::Updated {
            applies_later: false
        })
    ));
}

#[test]
fn manual_update_of_unused_list_does_not_mark_pending_apply() {
    let (mut state, _) = connected_state_with_list_rule();
    let unused = list(
        "2",
        ListSource::Url("https://example.com/unused.txt".into()),
    );
    state.config.lists.push(unused.clone());
    state.reduce(WorkerEvent::Lists(crate::worker::ListsEvent::UpdateList {
        id: unused.id.clone(),
        result: Ok(unused),
        manual: true,
    }));
    assert!(!state.session.lists_changed_since_apply);
    assert!(state.act(Action::Session(SessionAction::Apply)).is_none());
}

#[test]
fn manual_update_of_temporary_list_can_be_applied() {
    let (mut state, _) = connected_state_with_list_rule();
    let temporary = list(
        "2",
        ListSource::Url("https://example.com/temporary.txt".into()),
    );
    state.config.lists.push(temporary.clone());
    state.session.temporary_rules.push(Rule {
        id: RuleId::new("temporary-list"),
        enabled: true,
        matcher: RuleMatcher::List {
            list: temporary.id.clone(),
            category: None,
        },
        target: RuleTarget::Block,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    });
    state.reduce(WorkerEvent::Lists(crate::worker::ListsEvent::UpdateList {
        id: temporary.id.clone(),
        result: Ok(temporary),
        manual: true,
    }));
    assert!(matches!(
        state.act(Action::Session(SessionAction::Apply)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
}

#[test]
fn connecting_with_original_list_request_has_no_pending_apply() {
    let (mut state, _) = connected_state_with_list_rule();
    assert_eq!(
        state.session.session_request.as_ref().unwrap().lists.len(),
        0
    );
    assert!(!state.has_pending_apply());
    assert!(state.act(Action::Session(SessionAction::Apply)).is_none());
}

#[test]
fn list_update_failures_stay_local_and_unrelated_success_does_not_clear_them() {
    let mut state = State::default();
    let id = ListId::new("1");
    state.operations.updating_lists.insert(id.clone());
    state.reduce(WorkerEvent::Lists(crate::worker::ListsEvent::UpdateList {
        id: id.clone(),
        result: Err(ListError::Integrity),
        manual: false,
    }));
    assert!(matches!(
        state.lists.outcomes.get(&id),
        Some(ListOutcome::Failed(_))
    ));
    assert!(state.operation_error.is_none());
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::UpdateAll {
            subscriptions: Ok(Vec::new()),
            lists: Ok(Vec::new()),
        },
    ));
    assert!(matches!(
        state.lists.outcomes.get(&id),
        Some(ListOutcome::Failed(_))
    ));
}

#[test]
fn base_list_preset_requires_confirmation_and_list_settings_updates_auto_update() {
    let mut state = State {
        config_ready: true,
        ..State::default()
    };
    let preset = &rosetun_core::LIST_PRESETS[0];

    // Requesting a base list opens confirmation without starting download yet.
    assert!(
        state
            .act(Action::Lists(ListsAction::RequestListPreset(preset.id)))
            .is_none()
    );
    assert_eq!(state.lists.confirm_preset, Some(preset.id));

    // Confirming starts the download.
    let job = state.act(Action::Lists(ListsAction::ConfirmListPreset));
    assert!(matches!(
        job,
        Some(Job::Lists(ListsJob::AddListUrl(ref url, ref name))) if url == preset.url && name == preset.name
    ));
    assert!(state.lists.confirm_preset.is_none());
    assert_eq!(state.lists.adding_preset, Some(preset.id));
    assert!(
        state
            .act(Action::Lists(ListsAction::RequestListPreset(preset.id)))
            .is_none()
    );

    let added = list("geo", ListSource::Url(preset.url.to_owned()));
    state.config.lists.push(added.clone());
    state.reduce(WorkerEvent::Lists(crate::worker::ListsEvent::AddList(Ok(
        (added, None),
    ))));
    assert!(state.lists.adding_preset.is_none());
    assert!(
        state
            .act(Action::Lists(ListsAction::RequestListPreset(preset.id)))
            .is_none()
    );

    // List settings dialog combines renaming and per-list auto-update.
    assert!(
        state
            .act(Action::Lists(ListsAction::OpenRenameList(ListId::new(
                "geo"
            ))))
            .is_none()
    );
    let dialog = state.lists.rename.as_mut().expect("settings dialog open");
    assert!(dialog.is_url);
    assert!(dialog.auto_update);
    dialog.auto_update = false;
    assert!(matches!(
        state.act(Action::Lists(ListsAction::SubmitRenameList)),
        Some(Job::Lists(ListsJob::RenameList(id, name, false))) if id == ListId::new("geo") && name == "Example"
    ));
}

#[test]
fn subscription_happ_routing_offers_import_without_overwriting_rules() {
    let mut state = state_with_rules();
    let (routing, _) = rosetun_core::parse_happ_routing_uri(
        "happ://routing/add/eyJOYW1lIjoiUnUgVGVzdCIsIkRpcmVjdFNpdGVzIjpbImdlb3NpdGU6cnUiXX0=",
    )
    .expect("valid happ routing");
    let mut update = report();
    update.routing = Some(Box::new(routing));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Add(Ok((subscription("sub1"), update))),
    ));

    assert!(state.lists.pending_happ_routing.is_some());
    let job = state.act(Action::Lists(ListsAction::ImportHappRouting));
    assert!(matches!(
        job,
        Some(Job::Lists(ListsJob::ImportHappRouting {
            activate: false,
            ..
        }))
    ));
    assert!(state.lists.importing_happ_routing);
}

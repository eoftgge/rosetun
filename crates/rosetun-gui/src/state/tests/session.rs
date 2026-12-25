use super::*;

#[test]
fn switching_screens_and_minimizing_do_not_auto_apply_pending_edits() {
    let mut state = connected_state_for_apply();
    assert!(state.act(Action::Rules(RulesAction::OpenRules)).is_none());
    state.config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    assert!(
        state
            .act(Action::Connection(ConnectionAction::ShowConnection))
            .is_none()
    );
    assert!(state.has_pending_apply());

    state.act(Action::Settings(SettingsAction::OpenSettings));
    state.config.settings.dns = DnsPreset::Google.settings();
    assert!(
        state
            .act(Action::Connection(ConnectionAction::ShowConnection))
            .is_none()
    );
    #[cfg(windows)]
    assert!(
        state
            .act(Action::Session(SessionAction::WindowMinimized))
            .is_none()
    );
    assert!(state.take_apply().is_none());
    assert!(matches!(
        state.act(Action::Session(SessionAction::Apply)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
}

#[test]
fn temporary_rules_load_once_and_retry_busy_after_the_next_status() {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperAvailable {
            version: "test".into(),
            protection: crate::worker::FULL_PROTECTION,
        },
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    let Some(Job::Session(SessionJob::LoadTemporaryRules(request))) =
        state.take_temporary_load(1_000)
    else {
        panic!("connected status must load temporary rules");
    };
    assert!(state.take_temporary_load(1_000).is_none());
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request,
            result: Err(HelperCommandError::Client(ClientError::Helper(
                HelperError::new(ErrorCode::Busy, "busy"),
            ))),
        },
    ));
    assert!(state.take_temporary_load(1_000).is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    let Some(Job::Session(SessionJob::LoadTemporaryRules(next))) = state.take_temporary_load(1_000)
    else {
        panic!("busy load must retry on the next status");
    };
    assert_ne!(request, next);
    let rule = temporary_rule("t1", "session.example");
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request,
            result: Ok(vec![temporary_rule("t2", "stale.example")]),
        },
    ));
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request: next,
            result: Ok(vec![rule.clone()]),
        },
    ));
    assert_eq!(state.session.temporary_rules, vec![rule.clone()]);
    assert_eq!(
        state
            .session
            .session_request
            .as_ref()
            .unwrap()
            .temporary_rules,
        vec![rule]
    );
    assert!(state.take_temporary_load(1_000).is_none());
}

#[test]
fn temporary_rules_retry_closed_after_ten_seconds_and_restore_apply() {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    let Some(Job::Session(SessionJob::LoadTemporaryRules(first))) =
        state.take_temporary_load(1_000)
    else {
        panic!("connected status must load temporary rules");
    };
    state.config.settings.dns = DnsPreset::Google.settings();
    assert!(state.act(Action::Session(SessionAction::Apply)).is_none());
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request: first,
            result: Err(HelperCommandError::Client(ClientError::Closed)),
        },
    ));
    let error = state.operation_error.clone();
    assert!(error.is_some());
    assert!(state.take_temporary_load(1_009).is_none());
    let Some(Job::Session(SessionJob::LoadTemporaryRules(second))) =
        state.take_temporary_load(1_010)
    else {
        panic!("closed load must retry after ten seconds");
    };
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request: second,
            result: Err(HelperCommandError::Client(ClientError::Helper(
                HelperError::new(ErrorCode::Internal, "later failure"),
            ))),
        },
    ));
    assert_eq!(state.operation_error, error);
    assert!(state.take_temporary_load(1_019).is_none());
    let Some(Job::Session(SessionJob::LoadTemporaryRules(third))) =
        state.take_temporary_load(1_020)
    else {
        panic!("repeated errors must keep retrying");
    };
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request: third,
            result: Ok(vec![]),
        },
    ));
    assert!(state.session.temporary_rules_loaded);
    assert!(matches!(
        state.act(Action::Session(SessionAction::Apply)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
    assert!(state.operation_error.is_none());
}

#[test]
fn denied_temporary_rules_are_empty_without_an_error_or_retry() {
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    let Some(Job::Session(SessionJob::LoadTemporaryRules(request))) =
        state.take_temporary_load(1_000)
    else {
        panic!("connected status must load temporary rules");
    };
    state.session.temporary_rules = vec![temporary_rule("stale", "example.com")];
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request,
            result: Err(HelperCommandError::Client(ClientError::Helper(
                HelperError::new(ErrorCode::AccessDenied, "another account"),
            ))),
        },
    ));
    assert!(state.session.temporary_rules_loaded);
    assert!(state.session.temporary_rules.is_empty());
    assert!(state.operation_error.is_none());
    assert!(state.take_temporary_load(10_000).is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    assert!(state.take_temporary_load(20_000).is_none());
}

#[test]
fn denied_apply_finishes_without_queuing_another_apply() {
    let mut state = connected_state_for_apply();
    state.config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    assert!(matches!(
        state.act(Action::Session(SessionAction::Apply)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Err(HelperCommandError::Client(ClientError::Helper(
            HelperError::new(ErrorCode::AccessDenied, "another account"),
        ))),
    )));
    assert!(!state.operations.helper);
    assert!(state.take_apply().is_none());
}

#[test]
fn temporary_rules_loaded_before_config_are_kept_in_the_session_snapshot() {
    let mut state = state_for_auto_connect();
    state.config_ready = false;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    let Some(Job::Session(SessionJob::LoadTemporaryRules(request))) =
        state.take_temporary_load(1_000)
    else {
        panic!("connected status must load temporary rules");
    };
    let rule = temporary_rule("t1", "session.example");
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request,
            result: Ok(vec![rule.clone()]),
        },
    ));
    state.config_ready = true;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    assert_eq!(
        state.session.session_request.unwrap().temporary_rules,
        vec![rule]
    );
}

#[test]
fn adding_temporary_rule_applies_immediately_without_saving() {
    let mut state = connected_state_for_apply();
    temporary_dialog(&mut state, "session.example");
    let config = state.config.clone();
    state.config.settings.dns = DnsPreset::Google.settings();
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("temporary rule must apply immediately");
    };
    assert_eq!(
        request.temporary_rules,
        vec![temporary_rule("t1", "session.example")]
    );
    assert_eq!(state.session.temporary_rules, request.temporary_rules);
    assert!(state.rules.screen.add.is_none());
    assert_eq!(state.config.rule_sets, config.rule_sets);
    assert_ne!(request.settings.dns, state.config.settings.dns);
    assert!(!state.pending_reconnect(SessionPart::Rules));
    assert!(state.operations.helper);
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request.clone()),
    )));
    assert_eq!(
        state.session.session_request.as_ref(),
        Some(request.as_ref())
    );
    assert_eq!(state.session.temporary_rules, request.temporary_rules);
    assert!(!state.pending_reconnect(SessionPart::Rules));
    assert!(state.pending_reconnect(SessionPart::Dns), "still waits");
}

#[test]
fn temporary_applies_to_every_ticked_program() {
    let mut state = connected_state_for_apply();
    temporary_dialog(&mut state, "");
    let dialog = state.rules.screen.add.as_mut().unwrap();
    dialog.kind = RuleInputKind::Process;
    for name in ["Tool.exe", "Other.exe"] {
        dialog.tick_program(name);
    }
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("temporary programs apply at once");
    };
    let mut names: Vec<_> = request
        .temporary_rules
        .iter()
        .filter_map(|rule| match &rule.matcher {
            RuleMatcher::Process(ProcessMatch::Name(name)) => Some(name.clone()),
            _ => None,
        })
        .collect();
    names.sort();
    assert_eq!(names, ["Other.exe", "Tool.exe"]);
    assert!(
        request
            .temporary_rules
            .iter()
            .all(|rule| RuleDestination::of(rule) == RuleDestination::Direct)
    );
}

#[test]
fn temporary_applies_to_programs_and_to_every_address_of_the_field() {
    let mut state = connected_state_for_apply();
    temporary_dialog(&mut state, "session.example 192.0.2.1");
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("temporary addresses apply at once");
    };
    let matchers: Vec<_> = request
        .temporary_rules
        .iter()
        .map(|rule| rule.matcher.clone())
        .collect();
    assert_eq!(
        matchers,
        [
            RuleMatcher::Domain(DomainMatch::Exact("session.example".into())),
            RuleMatcher::IpCidr("192.0.2.1/32".into()),
        ]
    );
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));

    temporary_dialog(&mut state, "");
    let dialog = state.rules.screen.add.as_mut().unwrap();
    dialog.kind = RuleInputKind::Process;
    dialog.tick_program("Tool.exe");
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("a temporary program rule applies at once");
    };
    assert!(request.temporary_rules.iter().any(|rule| rule.matcher
        == RuleMatcher::Process(ProcessMatch::Name("Tool.exe".into()))));
    assert_eq!(
        state.config.rule_sets,
        connected_state_for_apply().config.rule_sets
    );
}

#[test]
fn temporary_rule_guards_and_duplicate_dialog_error() {
    let mut state = connected_state_for_apply();
    temporary_dialog(&mut state, "first.example");
    assert!(
        state
            .act(Action::Rules(RulesAction::SubmitAddRule))
            .is_none()
    );
    assert!(state.rules.screen.add.as_ref().unwrap().error.is_some());
    assert!(state.session.temporary_rules.is_empty());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Disconnected,
            ..Status::default()
        }),
    ));
    temporary_dialog(&mut state, "session.example");
    assert!(!state.can_change_temporary());
    assert!(
        state
            .act(Action::Rules(RulesAction::SubmitAddRule))
            .is_none()
    );
    assert!(state.session.temporary_rules.is_empty());
}

#[test]
fn disconnect_resets_the_open_rule_dialog_to_permanent() {
    let mut state = connected_state_for_apply();
    temporary_dialog(&mut state, "session.example");
    assert!(state.rules.screen.add.as_ref().unwrap().temporary_only);
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Disconnected,
            ..Status::default()
        }),
    ));
    assert!(!state.rules.screen.add.as_ref().unwrap().temporary_only);
    assert!(matches!(
        state.act(Action::Rules(RulesAction::SubmitAddRule)),
        Some(Job::Rules(RulesJob::AddRules(
            _,
            _,
            RuleDestination::Direct,
            _
        )))
    ));
}

#[test]
fn new_temporary_rules_precede_existing_ones_and_survive_other_applies() {
    let mut state = connected_state_for_apply();
    let old = temporary_rule("t1", "old.example");
    state.session.temporary_rules.push(old.clone());
    state
        .session
        .session_request
        .as_mut()
        .unwrap()
        .temporary_rules
        .push(old.clone());
    temporary_dialog(&mut state, "first.example.org\nsecond.example.org");
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("new temporary rules must apply");
    };
    assert_eq!(request.temporary_rules[0].id, RuleId::new("t2"));
    assert_eq!(request.temporary_rules[1].id, RuleId::new("t3"));
    assert_eq!(request.temporary_rules[2], old);
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    state.config.settings.dns = DnsPreset::Google.settings();
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Session(SessionAction::Apply))
    else {
        panic!("DNS changes must apply with the temporary overlay");
    };
    assert_eq!(request.temporary_rules, state.session.temporary_rules);
}

#[test]
fn failed_temporary_apply_restores_the_last_helper_snapshot() {
    let mut state = connected_state_for_apply();
    let rule = temporary_rule("t1", "existing.example");
    state.session.temporary_rules.push(rule.clone());
    state
        .session
        .session_request
        .as_mut()
        .unwrap()
        .temporary_rules
        .push(rule.clone());
    temporary_dialog(&mut state, "session.example");
    assert!(matches!(
        state.act(Action::Rules(RulesAction::SubmitAddRule)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
    assert_eq!(state.session.temporary_rules.len(), 2);
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Err(HelperCommandError::Client(ClientError::Helper(
            HelperError::new(ErrorCode::Busy, "busy"),
        ))),
    )));
    assert_eq!(state.session.temporary_rules, vec![rule.clone()]);
    assert_eq!(
        state.session.session_request.unwrap().temporary_rules,
        vec![rule]
    );
    assert!(
        state
            .operation_error
            .unwrap()
            .starts_with("Changes were not applied: ")
    );
}

#[test]
fn removing_temporary_rule_applies_and_rolls_back_on_error() {
    let mut state = connected_state_for_apply();
    let rule = temporary_rule("t1", "session.example");
    state.session.temporary_rules.push(rule.clone());
    state
        .session
        .session_request
        .as_mut()
        .unwrap()
        .temporary_rules
        .push(rule.clone());
    let Some(Job::Session(SessionJob::Apply(request))) = state.act(Action::Session(
        SessionAction::RemoveTemporary(rule.id.clone()),
    )) else {
        panic!("remove must apply");
    };
    assert!(request.temporary_rules.is_empty());
    assert!(state.session.temporary_rules.is_empty());
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Err(HelperCommandError::Client(ClientError::Helper(
            HelperError::new(ErrorCode::Busy, "busy"),
        ))),
    )));
    assert_eq!(state.session.temporary_rules, vec![rule.clone()]);
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Session(SessionAction::RemoveTemporary(rule.id)))
    else {
        panic!("remove must remain retryable");
    };
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    assert!(state.session.temporary_rules.is_empty());
    assert!(
        state
            .session
            .session_request
            .unwrap()
            .temporary_rules
            .is_empty()
    );
}

#[test]
fn keeping_temporary_rule_saves_first_then_applies_without_the_overlay() {
    let mut state = connected_state_for_apply();
    let rule = temporary_rule("t1", "session.example");
    state.session.temporary_rules.push(rule.clone());
    state
        .session
        .session_request
        .as_mut()
        .unwrap()
        .temporary_rules
        .push(rule.clone());
    state.rules.screen.selected_set = Some(RuleSetId::new("1"));
    assert!(matches!(
        state.act(Action::Session(SessionAction::KeepTemporary(rule.id.clone()))),
        Some(Job::Rules(RulesJob::AddRules(set, matchers, RuleDestination::Direct, _)))
            if set == RuleSetId::new("1") && matchers == vec![rule.matcher.clone()]
    ));
    assert!(state.take_keep_apply().is_none());
    let permanent = Rule {
        id: RuleId::new("4"),
        ..rule.clone()
    };
    state.config.rule_sets[0].rules.insert(0, permanent.clone());
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::AddRules(Ok(
        rosetun_core::AddedRules {
            added: vec![permanent],
            skipped: 0,
        },
    ))));
    let Some(Job::Session(SessionJob::Apply(request))) = state.take_keep_apply() else {
        panic!("keep must apply after the permanent rule is saved");
    };
    assert!(request.temporary_rules.is_empty());
    assert_eq!(request.rule_set.rules[0].id, RuleId::new("4"));
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    assert!(state.session.temporary_rules.is_empty());
    assert!(!state.pending_reconnect(SessionPart::Rules));
}

#[test]
fn keep_failure_leaves_temporary_rule_in_place() {
    let mut state = connected_state_for_apply();
    let rule = temporary_rule("t1", "session.example");
    state.session.temporary_rules.push(rule.clone());
    state.rules.screen.selected_set = Some(RuleSetId::new("1"));
    assert!(matches!(
        state.act(Action::Session(SessionAction::KeepTemporary(
            rule.id.clone()
        ))),
        Some(Job::Rules(RulesJob::AddRules(_, _, _, _)))
    ));
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::AddRules(
        Err(RuleSetError::DuplicateRule),
    )));
    assert!(state.take_keep_apply().is_none());
    assert_eq!(state.session.temporary_rules, vec![rule]);
    assert!(state.operation_error.is_some());
}

#[test]
fn terminal_status_clears_temporary_rules_and_ignores_late_loads() {
    for status in [
        ConnectionState::Disconnected,
        ConnectionState::Failed {
            failure_kind: None,
            reason: "failed".into(),
        },
        ConnectionState::FailedProtected {
            failure_kind: None,
            reason: "blocked".into(),
        },
    ] {
        let mut state = connected_state_for_apply();
        state
            .session
            .temporary_rules
            .push(temporary_rule("t1", "session.example"));
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(Status {
                state: status,
                ..Status::default()
            }),
        ));
        assert!(state.session.temporary_rules.is_empty());
        assert!(!state.session.temporary_rules_loaded);
    }
    let mut state = state_for_auto_connect();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            ..Status::default()
        }),
    ));
    let Some(Job::Session(SessionJob::LoadTemporaryRules(request))) =
        state.take_temporary_load(1_000)
    else {
        panic!("connected status must load temporary rules");
    };
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperUnavailable(ClientError::Helper(HelperError::new(
            ErrorCode::Internal,
            "gone",
        ))),
    ));
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request,
            result: Ok(vec![temporary_rule("t1", "stale.example")]),
        },
    ));
    assert!(state.session.temporary_rules.is_empty());
}

#[test]
fn helper_loss_clears_inflight_apply_and_ignores_late_response() {
    let mut state = connected_state_for_apply();
    state.config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    let request = state.apply_request().unwrap();
    assert!(matches!(
        state.act(Action::Session(SessionAction::Apply)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
    assert!(state.operations.helper);

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperUnavailable(ClientError::Helper(HelperError::new(
            ErrorCode::Internal,
            "gone",
        ))),
    ));
    assert!(!state.operations.helper);
    assert!(state.session.session_request.is_none());
    let error = state.operation_error.clone();

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::HelperAvailable {
            version: "test".to_owned(),
            protection: crate::worker::FULL_PROTECTION,
        },
    ));
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(request),
    )));
    assert!(!state.operations.helper);
    assert!(state.session.session_request.is_none());
    assert_eq!(state.operation_error, error);
}

#[test]
fn late_apply_cannot_restore_rules_after_disconnect() {
    let mut state = connected_state_for_apply();
    temporary_dialog(&mut state, "session.example");
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("temporary rule must apply");
    };
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Disconnected,
            ..Status::default()
        }),
    ));
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    assert!(state.session.temporary_rules.is_empty());
    assert!(state.session.session_request.is_none());
}

#[test]
fn repeated_checks_reuse_the_request_until_config_or_temporary_rules_change() {
    let mut state = state_for_auto_connect();
    let config = state.config.clone();
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config: config.clone(),
    });
    let request = ConnectRequest::from_config(&config).unwrap();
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
    assert_eq!(state.session.request_builds, 1);

    for _ in 0..2 {
        assert!(!state.pending_reconnect(SessionPart::Rules));
        assert!(!state.can_apply());
        assert!(state.apply_request().is_some());
    }
    assert_eq!(state.session.request_builds, 1);

    let mut updated = config;
    updated.settings.dns = DnsPreset::Google.settings();
    state.reduce(WorkerEvent::Config {
        generation: 2,
        config: updated,
    });
    assert!(state.pending_reconnect(SessionPart::Dns));
    assert_eq!(state.session.request_builds, 2);

    state.session.temporary_load = Some(1);
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request: 1,
            result: Ok(vec![temporary_rule("temp", "example.com")]),
        },
    ));
    assert_eq!(state.session.request_builds, 3);
    assert_eq!(state.apply_request().unwrap().temporary_rules.len(), 1);
}

#[test]
fn country_exit_uses_check_results_but_keeps_its_session_node() {
    use rosetun_config::{CountryCode, Exit, ExitId, ExitTarget};

    let mut state = state_for_auto_connect();
    state.config.subscriptions[0].nodes[0].server = "203.0.113.10".into();
    let mut first = state.config.subscriptions[0].nodes[0].clone();
    first.id = NodeId::new("gb-first");
    first.name = "GB first".into();
    first.server = "192.0.2.10".into();
    let mut second = first.clone();
    second.id = NodeId::new("gb-second");
    second.name = "GB second".into();
    second.server = "198.51.100.10".into();
    state.config.subscriptions[0].nodes.extend([first, second]);
    let exit = ExitId::new("gb");
    state.config.exits.push(Exit {
        via: None,
        id: exit.clone(),
        name: "GB exit".into(),
        target: ExitTarget::Country(CountryCode::parse("GB").unwrap()),
    });
    let mut set = RuleSet::new(RuleSetId::new("exits"), "Exits", RuleTarget::Proxy);
    set.rules.push(Rule {
        id: RuleId::new("country"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("203.0.113.0/24".into()),
        target: RuleTarget::Exit,
        exit: Some(exit),

        priority: rosetun_config::FlowPriority::Normal,
    });
    state.config.rule_sets.push(set);
    state.config.active_rule_set = Some(RuleSetId::new("exits"));
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config: state.config.clone(),
    });
    let subscription = SubscriptionId::new("1");
    state.subscriptions.pings.insert(
        (subscription.clone(), NodeId::new("gb-first")),
        PingResult::Answered(Duration::from_millis(20)),
    );
    state.subscriptions.pings.insert(
        (subscription.clone(), NodeId::new("gb-second")),
        PingResult::Fails,
    );
    state.refresh_cached_request();
    let Some(Job::Connection(ConnectionJob::Connect(inputs))) =
        state.act(Action::Connection(ConnectionAction::Primary))
    else {
        panic!("expected connect job");
    };
    let request = ConnectRequest::from_config_with_exits(&state.config, inputs.context()).unwrap();
    assert_eq!(
        request.extra_nodes[0].selection.node,
        NodeId::new("gb-first")
    );
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request)),
    ));
    state.status.state = ConnectionState::Connected;
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::FullCheck(
            subscription.clone()
        ))),
        Some(Job::Subscriptions(SubscriptionsJob::FullCheck(_)))
    ));
    let builds = state.session.request_builds;
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FullCheck {
            subscription,
            result: Ok(vec![
                ProbeResult {
                    node: NodeId::new("gb-first"),
                    outcome: ProbeOutcome::Works { millis: 90 },
                },
                ProbeResult {
                    node: NodeId::new("gb-second"),
                    outcome: ProbeOutcome::Works { millis: 10 },
                },
            ]),
        },
    ));
    assert!(state.session.request_builds > builds);
    assert!(!state.pending_reconnect(SessionPart::Rules));
    assert!(!state.has_pending_apply());
    assert_eq!(
        state.apply_request().unwrap().extra_nodes[0].selection.node,
        NodeId::new("gb-first")
    );

    let country_config = state.config.clone();
    let mut retargeted = country_config.clone();
    retargeted.exits[0].target = ExitTarget::Node {
        selection: Selection {
            subscription: SubscriptionId::new("1"),
            node: NodeId::new("gb-second"),
        },
        fallback: None,
    };
    state.reduce(WorkerEvent::Config {
        generation: 2,
        config: retargeted,
    });
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(state.has_pending_apply());
    assert_eq!(
        state.apply_request().unwrap().extra_nodes[0].selection.node,
        NodeId::new("gb-second")
    );
    state.reduce(WorkerEvent::Config {
        generation: 3,
        config: country_config,
    });
    assert!(!state.pending_reconnect(SessionPart::Rules));

    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status::default()),
    ));
    let Some(Job::Connection(ConnectionJob::Connect(inputs))) =
        state.act(Action::Connection(ConnectionAction::Primary))
    else {
        panic!("expected a new connect job");
    };
    let request = ConnectRequest::from_config_with_exits(&state.config, inputs.context()).unwrap();
    assert_eq!(
        request.extra_nodes[0].selection.node,
        NodeId::new("gb-second")
    );
}

#[test]
fn successful_connect_has_no_pending_changes_until_dns_or_protection_changes() {
    let mut state = state_for_auto_connect();
    let request = ConnectRequest::from_config(&state.config).unwrap();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request.clone())),
    ));
    assert_eq!(state.session.session_request, Some(request));
    for part in [
        SessionPart::Server,
        SessionPart::Rules,
        SessionPart::Dns,
        SessionPart::Fragment,
        SessionPart::Protection,
    ] {
        assert!(!state.pending_reconnect(part));
    }

    state.config.settings.tls_fragment.enabled = true;
    assert!(state.pending_reconnect(SessionPart::Fragment));
    assert!(state.has_pending_apply());
    assert!(!state.pending_reconnect(SessionPart::Dns));
    state.config.settings.tls_fragment.enabled = false;
    assert!(!state.pending_reconnect(SessionPart::Fragment));
    assert!(!state.has_pending_apply());

    state.config.settings.dns = DnsPreset::Google.settings();
    assert!(state.pending_reconnect(SessionPart::Dns));
    assert!(!state.pending_reconnect(SessionPart::Rules));
    assert!(!state.pending_reconnect(SessionPart::Protection));

    state.config.settings.kill_switch = !state.config.settings.kill_switch;
    assert!(state.pending_reconnect(SessionPart::Protection));
    assert!(state.pending_reconnect(SessionPart::Dns));
    assert!(!state.pending_reconnect(SessionPart::Rules));

    state.config.active = None;
    for part in [
        SessionPart::Server,
        SessionPart::Rules,
        SessionPart::Dns,
        SessionPart::Fragment,
        SessionPart::Protection,
    ] {
        assert!(!state.pending_reconnect(part));
    }
}

#[test]
fn selecting_a_server_in_gui_waits_for_explicit_reconnect() {
    let mut state = connected_state_for_apply();
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("other");
    state.config.subscriptions[0].nodes.push(other);
    let selection = Selection {
        subscription: SubscriptionId::new("1"),
        node: NodeId::new("other"),
    };

    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::SelectNode(
            selection.subscription.clone(),
            selection.node.clone()
        ))),
        Some(Job::Connection(ConnectionJob::SelectNode(_, _)))
    ));
    state.config.active = Some(selection);
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectNode(Ok("Other".into())),
    ));
    assert!(state.pending_reconnect(SessionPart::Server));
    assert!(
        state.take_apply().is_none(),
        "GUI server selection must not switch the running tunnel automatically"
    );
    assert!(!state.operations.helper);
}

#[test]
fn selecting_a_server_from_tray_applies_once_with_the_running_protection() {
    let mut state = connected_state_for_apply();
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("other");
    state.config.subscriptions[0].nodes.push(other);
    let selection = Selection {
        subscription: SubscriptionId::new("1"),
        node: NodeId::new("other"),
    };
    let original = state.session.session_request.clone().unwrap();
    state.config.settings.kill_switch = !original.settings.kill_switch;
    state.config.settings.allow_lan = !original.settings.allow_lan;

    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::SelectNodeFromTray(
            selection.subscription.clone(),
            selection.node.clone()
        ))),
        Some(Job::Connection(ConnectionJob::SelectNode(_, _)))
    ));
    state.config.active = Some(selection.clone());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectNode(Ok("Other".into())),
    ));
    assert!(state.pending_reconnect(SessionPart::Server));
    let Some(Job::Session(SessionJob::Apply(request))) = state.take_apply() else {
        panic!("tray server choice must apply");
    };
    assert_eq!(request.selection, selection);
    assert_eq!(request.settings.kill_switch, original.settings.kill_switch);
    assert_eq!(request.settings.allow_lan, original.settings.allow_lan);
    assert!(state.operations.helper);
    assert!(
        state
            .act(Action::Connection(ConnectionAction::SelectNode(
                SubscriptionId::new("1"),
                NodeId::new("node")
            )))
            .is_none()
    );
    assert!(state.take_apply().is_none());
}

#[test]
fn a_server_picked_in_the_tray_while_disconnected_is_selected_then_connected() {
    let mut state = state_for_auto_connect();
    state.status_received = true;
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("other");
    state.config.subscriptions[0].nodes.push(other);

    assert!(matches!(
        state.act(Action::Connection(ConnectionAction::SelectNodeFromTray(
            SubscriptionId::new("1"),
            NodeId::new("other")
        ))),
        Some(Job::Connection(ConnectionJob::SelectNode(_, _)))
    ));
    assert!(state.take_choice_connect().is_none(), "waits for the save");
    state.config.active = Some(Selection {
        subscription: SubscriptionId::new("1"),
        node: NodeId::new("other"),
    });
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectNode(Ok("Other".into())),
    ));
    assert!(matches!(
        state.take_choice_connect(),
        Some(Job::Connection(ConnectionJob::Connect(_)))
    ));
    assert!(state.operations.helper);
    assert!(state.take_choice_connect().is_none(), "connects once");
}

#[test]
fn a_failed_tray_choice_does_not_connect() {
    let mut state = state_for_auto_connect();
    assert!(
        state
            .act(Action::Connection(ConnectionAction::SelectNodeFromTray(
                SubscriptionId::new("1"),
                NodeId::new("missing")
            )))
            .is_some()
    );
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectNode(Err(
            rosetun_core::SelectNodeError::NodeNotFound,
        )),
    ));
    assert!(state.take_choice_connect().is_none());
}

#[test]
fn a_server_picked_in_the_tray_while_connected_applies_without_a_new_connect() {
    let mut state = connected_state_for_apply();
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("other");
    state.config.subscriptions[0].nodes.push(other);
    let selection = Selection {
        subscription: SubscriptionId::new("1"),
        node: NodeId::new("other"),
    };
    assert!(
        state
            .act(Action::Connection(ConnectionAction::SelectNodeFromTray(
                selection.subscription.clone(),
                selection.node.clone()
            )))
            .is_some()
    );
    state.config.active = Some(selection.clone());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectNode(Ok("Other".into())),
    ));
    assert!(state.take_choice_connect().is_none());
    let Some(Job::Session(SessionJob::Apply(request))) = state.take_apply() else {
        panic!("a tray choice applies as one made in the window");
    };
    assert_eq!(request.selection, selection);
}

#[test]
fn server_choice_during_reconnect_does_not_apply() {
    let mut state = connected_state_for_apply();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Reconnecting,
            ..Status::default()
        }),
    ));
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("other");
    state.config.subscriptions[0].nodes.push(other);
    state.config.active.as_mut().unwrap().node = NodeId::new("other");
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectNode(Ok("Other".into())),
    ));
    assert!(state.pending_reconnect(SessionPart::Server));
    assert!(!state.can_apply());
    assert!(state.take_apply().is_none());
}

#[test]
fn choosing_named_or_default_rule_set_waits_for_explicit_apply() {
    for (selected, expected) in [(Some(RuleSetId::new("2")), "2"), (None, "default")] {
        let mut state = connected_state_for_apply();
        state.config.rule_sets.push(rule_set("2"));
        let previous_request = state.session.session_request.clone();
        assert!(matches!(
            state.act(Action::Connection(ConnectionAction::SelectRuleSet(
                selected.clone()
            ))),
            Some(Job::Connection(ConnectionJob::SelectRuleSet(id))) if id == selected
        ));
        state.config.active_rule_set = selected;
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::SelectRuleSet(Ok(())),
        ));
        assert!(state.pending_reconnect(SessionPart::Rules));
        assert!(state.can_apply());
        assert!(state.take_apply().is_none());
        assert_eq!(state.session.session_request, previous_request);
        assert!(!state.operations.helper);
        assert!(matches!(
            state.act(Action::Session(SessionAction::Apply)),
            Some(Job::Session(SessionJob::Apply(request)))
                if request.rule_set.id == RuleSetId::new(expected)
        ));
        assert!(state.act(Action::Session(SessionAction::Apply)).is_none());
    }
}

#[test]
fn explicit_rule_set_apply_preserves_the_helper_overlay() {
    let mut state = connected_state_for_apply();
    state.session.temporary_rules_loaded = false;
    state.config.rule_sets.push(rule_set("2"));
    state.config.active_rule_set = Some(RuleSetId::new("2"));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectRuleSet(Ok(())),
    ));
    assert!(state.take_apply().is_none());
    assert!(!state.can_apply());
    state.session.temporary_load = Some(1);
    let temporary = temporary_rule("t1", "session.example");
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::TemporaryRules {
            request: 1,
            result: Ok(vec![temporary.clone()]),
        },
    ));
    assert!(state.take_apply().is_none());
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Session(SessionAction::Apply))
    else {
        panic!("explicit apply must be available after loading temporary rules");
    };
    assert_eq!(request.temporary_rules, vec![temporary]);
    assert_eq!(request.rule_set.id, RuleSetId::new("2"));
}

#[test]
fn selecting_the_same_server_consumes_auto_apply_without_a_job() {
    let mut state = connected_state_for_apply();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::SelectNode(Ok("Test".into())),
    ));
    assert!(state.take_apply().is_none());
    assert!(!state.session.apply_after_choice());
}

#[test]
fn protection_only_cannot_apply() {
    let mut state = connected_state_for_apply();
    state.config.settings.kill_switch = !state.config.settings.kill_switch;
    assert!(state.pending_reconnect(SessionPart::Protection));
    assert!(!state.can_apply());
    assert!(state.act(Action::Session(SessionAction::Apply)).is_none());
}

#[test]
fn applying_changes_refreshes_the_session_exit_and_delay() {
    let mut state = connected_state_for_apply();
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("other");
    state.config.subscriptions[0].nodes.push(other);
    state.config.active.as_mut().unwrap().node = NodeId::new("other");
    state.config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    state.config.settings.dns = DnsPreset::Google.settings();
    assert!(state.pending_reconnect(SessionPart::Server));
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(state.pending_reconnect(SessionPart::Dns));
    assert!(matches!(
        state.take_exit_lookup(),
        Some(Job::Connection(ConnectionJob::LookupExit { .. }))
    ));
    state.exit = ExitLookup::Failed(ExitRoute::Tunnel);
    state.tunnel_delay = TunnelDelay::Done(main_delay(ProbeOutcome::Fails));
    state.delay_last_auto = Some(now_unix());
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Session(SessionAction::Apply))
    else {
        panic!("DNS change must apply");
    };
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request.clone()),
    )));
    assert_eq!(
        state.session.session_request.as_ref(),
        Some(request.as_ref())
    );
    assert!(!state.pending_reconnect(SessionPart::Server));
    assert!(!state.pending_reconnect(SessionPart::Rules));
    assert!(!state.pending_reconnect(SessionPart::Dns));
    assert!(matches!(
        state.take_exit_lookup(),
        Some(Job::Connection(ConnectionJob::LookupExit {
            route: ExitRoute::Tunnel,
            ..
        }))
    ));
    assert_eq!(state.tunnel_delay, TunnelDelay::Idle);
    assert!(state.delay_last_auto.is_none());
    assert!(!state.operations.helper);
}

#[test]
fn failed_apply_preserves_session_and_shows_error() {
    let mut state = connected_state_for_apply();
    let original = state.session.session_request.clone();
    state.config.settings.dns = DnsPreset::Google.settings();
    assert!(matches!(
        state.act(Action::Session(SessionAction::Apply)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Err(HelperCommandError::Client(ClientError::Helper(
            HelperError::new(ErrorCode::Busy, "busy"),
        ))),
    )));
    assert_eq!(state.session.session_request, original);
    let failed = complete_applied_restore(&mut state);
    assert_eq!(state.session.failed_edits().cloned(), Some(failed));
    assert!(!state.pending_reconnect(SessionPart::Dns));
    assert!(
        state
            .session
            .apply_failure()
            .unwrap()
            .starts_with("The rules could not be applied: ")
    );
    assert!(!state.operations.helper);
    assert!(!state.can_apply());
}

#[test]
fn successful_connections_and_applies_capture_unexpanded_rule_sets() {
    let mut state = state_for_auto_connect();
    let mut set = rule_set("1");
    set.rules[0].matcher = RuleTemplate::Youtube.to_group("YouTube");
    state.config.rule_sets.push(set.clone());
    state.config.active_rule_set = Some(set.id.clone());
    let running = AppliedSnapshot::from_config(&state.config);
    let request = ConnectRequest::from_config(&state.config).unwrap();
    assert!(
        request
            .rule_set
            .rules
            .iter()
            .all(|rule| !matches!(rule.matcher, RuleMatcher::Group { .. }))
    );

    state.connect_in_flight = true;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::ConnectSnapshot(running.clone()),
    ));
    state.config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request)),
    ));
    assert_eq!(state.session.applied_snapshot, Some(running.clone()));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    let candidate = AppliedSnapshot::from_config(&state.config);
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Session(SessionAction::Apply))
    else {
        panic!("changed group must apply");
    };
    assert_eq!(state.session.applied_snapshot, Some(running));
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    assert_eq!(state.session.applied_snapshot, Some(candidate));
    assert!(matches!(
        &state
            .session
            .applied_snapshot
            .as_ref()
            .unwrap()
            .rule_set
            .as_ref()
            .unwrap()
            .rules[0]
            .matcher,
        RuleMatcher::Group { name, .. } if name == "YouTube"
    ));
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status::default()),
    ));
    assert!(state.session.applied_snapshot.is_none());
}

#[test]
fn unsupported_rules_and_terminal_apply_failures_restore_config() {
    for terminal in [
        None,
        Some(ConnectionState::Failed {
            failure_kind: None,
            reason: "failed".into(),
        }),
        Some(ConnectionState::FailedProtected {
            failure_kind: None,
            reason: "blocked".into(),
        }),
    ] {
        let mut state = connected_state_for_apply();
        let running = state.session.applied_snapshot.clone().unwrap();
        state.config.rule_sets[0].rules[0].target = RuleTarget::Block;
        state.config.settings.dns = DnsPreset::Google.settings();
        assert!(matches!(
            state.act(Action::Session(SessionAction::Apply)),
            Some(Job::Session(SessionJob::Apply(_)))
        ));
        if let Some(terminal) = terminal {
            state.reduce(WorkerEvent::Connection(
                crate::worker::ConnectionEvent::Status(Status {
                    state: terminal,
                    ..Status::default()
                }),
            ));
        }
        state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
            Err(HelperCommandError::Client(ClientError::Helper(
                HelperError::new(ErrorCode::UnsupportedRules, "unsupported"),
            ))),
        )));
        assert!(state.take_apply().is_none());
        assert!(state.session.restore_pending());
        let failed = complete_applied_restore(&mut state);
        assert_eq!(state.session.failed_edits().cloned(), Some(failed));
        assert_eq!(AppliedSnapshot::from_config(&state.config), running);
        assert!(state.session.apply_failure().is_some());
        assert!(state.take_apply().is_none());
    }
}

#[test]
fn restore_my_edits_makes_the_failed_variant_pending_again() {
    let mut state = connected_state_for_apply();
    state.config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    state.config.settings.dns = DnsPreset::Google.settings();
    state.act(Action::Session(SessionAction::Apply));
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Err(HelperCommandError::Client(ClientError::Helper(
            HelperError::new(ErrorCode::Busy, "busy"),
        ))),
    )));
    let failed = complete_applied_restore(&mut state);
    state.act(Action::Rules(RulesAction::OpenRules));
    let Some(Job::Session(SessionJob::RestoreEdits(edited))) =
        state.act(Action::Session(SessionAction::RestoreMyEdits))
    else {
        panic!("the recovery link must save the failed variant");
    };
    assert_eq!(edited, failed);
    assert!(
        state
            .act(Action::Connection(ConnectionAction::ShowConnection))
            .is_none()
    );
    let mut config = state.config.clone();
    config.rule_sets[0] = edited.rule_set.unwrap();
    config.settings.dns = edited.dns;
    state.reduce(WorkerEvent::Config {
        generation: state.config_generation + 1,
        config,
    });
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::RestoreEdits(Ok(failed)),
    ));
    assert!(state.session.failed_edits().is_none());
    assert!(state.session.apply_failure().is_none());
    assert!(state.can_apply());
    assert!(matches!(
        state.act(Action::Session(SessionAction::Apply)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
}

#[test]
fn failed_disk_rollback_does_not_claim_the_rules_were_restored() {
    let mut state = connected_state_for_apply();
    state.config.settings.dns = DnsPreset::Google.settings();
    state.act(Action::Session(SessionAction::Apply));
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Err(HelperCommandError::Client(ClientError::Helper(
            HelperError::new(ErrorCode::Busy, "busy"),
        ))),
    )));
    assert!(matches!(
        state.take_restore(),
        Some(Job::Session(SessionJob::RestoreApplied(_)))
    ));
    state.reduce(WorkerEvent::Session(
        crate::worker::SessionEvent::RestoreApplied(Err(RuleSetError::Store(
            StoreError::NoConfigDir,
        ))),
    ));
    assert!(state.session.apply_failure().is_none());
    assert!(state.session.failed_edits().is_none());
    assert!(
        state
            .operation_error
            .as_deref()
            .unwrap()
            .contains("Could not restore")
    );
    state.act(Action::Settings(SettingsAction::OpenSettings));
    assert!(
        state
            .act(Action::Connection(ConnectionAction::ShowConnection))
            .is_none()
    );
    assert!(matches!(
        state.act(Action::Session(SessionAction::Apply)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
}

#[test]
fn active_status_during_connect_does_not_replace_the_submitted_request() {
    let mut state = state_for_auto_connect();
    let request = ConnectRequest::from_config(&state.config).unwrap();
    state.operations.helper = true;
    state.config.settings.dns = DnsPreset::Google.settings();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    assert!(state.session.session_request.is_none());
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request)),
    ));
    assert!(state.pending_reconnect(SessionPart::Dns));
}

#[test]
fn rule_change_in_active_set_remains_pending_until_reverted() {
    let mut state = state_for_auto_connect();
    state.config.rule_sets.push(rule_set("1"));
    state.config.active_rule_set = Some(RuleSetId::new("1"));
    let request = ConnectRequest::from_config(&state.config).unwrap();
    state.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Connect(Ok(request)),
    ));

    state.config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(!state.pending_reconnect(SessionPart::Dns));
    state.config.rule_sets[0].rules[0].target = RuleTarget::Proxy;
    assert!(!state.pending_reconnect(SessionPart::Rules));
}

#[test]
fn disconnected_and_failed_statuses_clear_session_request_but_reconnecting_does_not() {
    for status in [
        ConnectionState::Disconnected,
        ConnectionState::Failed {
            failure_kind: None,
            reason: "failed".into(),
        },
        ConnectionState::FailedProtected {
            failure_kind: None,
            reason: "blocked".into(),
        },
    ] {
        let mut state = state_for_auto_connect();
        let request = ConnectRequest::from_config(&state.config).unwrap();
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Connect(Ok(request)),
        ));
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(Status {
                state: ConnectionState::Reconnecting,
                ..Status::default()
            }),
        ));
        assert!(state.session.session_request.is_some());
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(Status {
                state: status,
                ..Status::default()
            }),
        ));
        assert!(state.session.session_request.is_none());
        assert!(!state.pending_reconnect(SessionPart::Rules));
    }
}

#[test]
fn active_status_seeds_session_only_once_and_only_for_the_selected_node() {
    let mut matching = state_for_auto_connect();
    matching.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    assert_eq!(
        matching.session.session_request,
        Some(ConnectRequest::from_config(&matching.config).unwrap())
    );
    assert!(!matching.pending_reconnect(SessionPart::Dns));

    let mut mismatched = state_for_auto_connect();
    mismatched.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("other")),
            ..Status::default()
        }),
    ));
    assert!(mismatched.session.session_request.is_none());
    mismatched.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    assert!(mismatched.session.session_request.is_none());

    let mut missing_selection = state_for_auto_connect();
    missing_selection.config.active = None;
    missing_selection.reduce(WorkerEvent::Connection(
        crate::worker::ConnectionEvent::Status(Status {
            state: ConnectionState::Connected,
            node: Some(NodeId::new("node")),
            ..Status::default()
        }),
    ));
    assert!(missing_selection.session.session_request.is_none());
    assert!(!missing_selection.pending_reconnect(SessionPart::Dns));
}

#[test]
fn grouped_edit_while_connected_requires_explicit_apply() {
    let mut state = connected_state_for_apply();
    state.session.temporary_rules_loaded = true;
    state.act(Action::Rules(RulesAction::OpenRules));
    state.act(Action::Rules(RulesAction::SelectRule {
        rule: RuleId::new("0"),
        additive: false,
        range: false,
    }));
    state.act(Action::Rules(RulesAction::SelectRule {
        rule: RuleId::new("2"),
        additive: true,
        range: false,
    }));
    assert!(matches!(
        state.act(Action::Rules(RulesAction::MoveSelectedRulesToEnd)),
        Some(Job::Rules(RulesJob::MoveRules(_, _, 1)))
    ));
    let mut config = state.config.clone();
    let first = config.rule_sets[0].rules.remove(0);
    let last = config.rule_sets[0].rules.remove(1);
    config.rule_sets[0].rules.extend([first, last]);
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config,
    });
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::MoveRules(
        Ok(()),
    )));
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(state.can_apply());
    assert!(state.take_apply().is_none());
    assert!(matches!(
        state.act(Action::Rules(RulesAction::DeleteSelectedRules)),
        Some(Job::Rules(RulesJob::RemoveRules(_, _)))
    ));
    let mut config = state.config.clone();
    config.rule_sets[0]
        .rules
        .retain(|rule| !state.rules.screen.selected_rules.contains(&rule.id));
    state.reduce(WorkerEvent::Config {
        generation: 2,
        config,
    });
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RemoveRules(
        Ok(()),
    )));
    assert_eq!(
        state.rules.screen.selected_rules.iter().collect::<Vec<_>>(),
        [&RuleId::new("1")]
    );
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(state.can_apply());
    assert!(state.take_apply().is_none());
}

#[test]
fn temporary_rule_through_a_new_exit_saves_the_exit_then_applies() {
    let mut state = connected_state_for_apply();
    temporary_dialog(&mut state, "session.example");
    let code = rosetun_config::CountryCode::parse("NL").unwrap();
    let new = NewExit::Country {
        code: code.clone(),
        name: "Netherlands".into(),
    };
    state.rules.screen.add.as_mut().unwrap().target = RuleDestination::NewExit(new.clone());
    assert!(matches!(
        state.act(Action::Rules(RulesAction::SubmitAddRule)),
        Some(Job::Exits(ExitsJob::Create(exit))) if exit == new
    ));
    assert!(state.rules.screen.add.as_ref().unwrap().busy);
    assert!(state.take_rule_resubmit().is_none());

    let exit = rosetun_config::Exit {
        via: None,
        id: ExitId::new("1"),
        name: "Netherlands".into(),
        target: ExitTarget::Country(code),
    };
    state.config.exits.push(exit.clone());
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::CreateExit(
        Ok(exit.clone()),
    )));
    let Some(Job::Session(SessionJob::Apply(request))) = state.take_rule_resubmit() else {
        panic!("the temporary rule must apply once its exit is saved");
    };
    let rule = &state.session.temporary_rules[0];
    assert_eq!(rule.target, RuleTarget::Exit);
    assert_eq!(rule.exit.as_ref(), Some(&exit.id));
    assert_eq!(&request.temporary_rules[0].matcher, &rule.matcher);
    assert!(state.rules.screen.add.is_none());
    assert!(state.take_rule_resubmit().is_none());
}

#[test]
fn failed_exit_for_a_temporary_rule_keeps_the_dialog_with_the_error() {
    let mut state = connected_state_for_apply();
    temporary_dialog(&mut state, "session.example");
    state.rules.screen.add.as_mut().unwrap().target = RuleDestination::NewExit(NewExit::Country {
        code: rosetun_config::CountryCode::parse("NL").unwrap(),
        name: "Netherlands".into(),
    });
    assert!(
        state
            .act(Action::Rules(RulesAction::SubmitAddRule))
            .is_some()
    );
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::CreateExit(
        Err(rosetun_core::ExitError::TooMany),
    )));
    let dialog = state.rules.screen.add.as_ref().unwrap();
    assert!(!dialog.busy);
    assert!(dialog.error.as_deref().unwrap().contains("16"));
    assert!(state.take_rule_resubmit().is_none());
    assert!(state.session.temporary_rules.is_empty());
}

#[test]
fn can_show_apply_stays_true_while_apply_is_in_flight() {
    let mut state = connected_state_for_apply();
    state.config.rule_sets[0].rules.push(Rule {
        id: RuleId::new("extra"),
        enabled: true,
        matcher: RuleMatcher::Domain(DomainMatch::Exact("example.org".into())),
        target: RuleTarget::Direct,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    });
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(state.can_show_apply());
    assert!(state.can_apply());

    assert!(matches!(
        state.act(Action::Session(SessionAction::Apply)),
        Some(Job::Session(SessionJob::Apply(_)))
    ));
    assert!(
        state.can_show_apply(),
        "pill must keep showing live-apply wording while apply is in flight"
    );
    assert!(
        !state.can_apply(),
        "apply button itself stays disabled while helper is busy"
    );
}

/// Edits of every kind that waits for "Apply now".
fn leave_edits_waiting(state: &mut State) {
    state.config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    state.config.settings.dns = DnsPreset::Google.settings();
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(state.pending_reconnect(SessionPart::Dns));
}

fn assert_edits_still_wait(state: &State, edited: &AppConfig) {
    assert_eq!(state.config.rule_sets, edited.rule_sets);
    assert_eq!(state.config.settings, edited.settings);
    assert!(state.pending_reconnect(SessionPart::Rules));
    assert!(state.pending_reconnect(SessionPart::Dns));
}

#[test]
fn a_temporary_rule_leaves_waiting_edits_out_of_the_session() {
    let mut state = connected_state_for_apply();
    let running = state.session.session_request.clone().unwrap();
    temporary_dialog(&mut state, "session.example");
    leave_edits_waiting(&mut state);
    let edited = state.config.clone();
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("a temporary rule applies at once");
    };
    assert_eq!(request.temporary_rules.len(), 1);
    assert_eq!(
        ConnectRequest {
            temporary_rules: Vec::new(),
            ..*request.clone()
        },
        running
    );
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    assert_edits_still_wait(&state, &edited);
    assert!(state.can_show_revert_rules());

    let id = state.session.temporary_rules[0].id.clone();
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Session(SessionAction::RemoveTemporary(id)))
    else {
        panic!("removing a temporary rule applies at once");
    };
    assert_eq!(*request, running);
}

#[test]
fn a_failed_temporary_rule_leaves_waiting_edits_in_the_config() {
    let mut state = connected_state_for_apply();
    temporary_dialog(&mut state, "session.example");
    leave_edits_waiting(&mut state);
    let edited = state.config.clone();
    assert!(
        state
            .act(Action::Rules(RulesAction::SubmitAddRule))
            .is_some()
    );
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Err(HelperCommandError::Client(ClientError::Helper(
            HelperError::new(ErrorCode::Busy, "busy"),
        ))),
    )));
    assert!(state.take_restore().is_none());
    assert!(state.session.temporary_rules.is_empty());
    assert!(state.operation_error.is_some());
    assert_edits_still_wait(&state, &edited);
}

#[test]
fn a_temporary_rule_keeps_the_server_the_session_uses() {
    let mut state = connected_state_for_apply();
    let running = state.session.session_request.clone().unwrap();
    temporary_dialog(&mut state, "session.example");
    // The user picked another server, and an update removed the running one.
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("other");
    state.config.subscriptions[0].nodes = vec![other];
    state.config.active.as_mut().unwrap().node = NodeId::new("other");
    let Some(Job::Session(SessionJob::Apply(request))) =
        state.act(Action::Rules(RulesAction::SubmitAddRule))
    else {
        panic!("a temporary rule applies at once");
    };
    assert_eq!(request.selection, running.selection);
    assert_eq!(request.node, running.node);
}

#[test]
fn a_tray_server_leaves_waiting_edits_out_of_the_session() {
    let mut state = connected_state_for_apply();
    let running = state.session.session_request.clone().unwrap();
    leave_edits_waiting(&mut state);
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("other");
    state.config.subscriptions[0].nodes.push(other);
    let pick = |state: &mut State, node: &str| {
        let selection = Selection {
            subscription: SubscriptionId::new("1"),
            node: NodeId::new(node),
        };
        state.act(Action::Connection(ConnectionAction::SelectNodeFromTray(
            selection.subscription.clone(),
            selection.node.clone(),
        )));
        state.config.active = Some(selection);
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::SelectNode(Ok("Other".into())),
        ));
        state.take_apply()
    };
    assert!(
        pick(&mut state, "node").is_none(),
        "the running server again applies nothing"
    );
    let Some(Job::Session(SessionJob::Apply(request))) = pick(&mut state, "other") else {
        panic!("a tray server applies at once");
    };
    assert_eq!(request.selection.node, NodeId::new("other"));
    assert_eq!(request.node.id, NodeId::new("other"));
    assert_eq!(request.rule_set, running.rule_set);
    assert_eq!(request.settings, running.settings);
    let edited = state.config.clone();
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    assert!(!state.pending_reconnect(SessionPart::Server));
    assert_edits_still_wait(&state, &edited);
}

/// Saves the temporary rule `t1` as `saved` in the active set and hands back what applies.
fn keep_temporary(state: &mut State, saved: &Rule) -> Option<Job> {
    let rule = temporary_rule("t1", "session.example");
    state.session.temporary_rules = vec![rule.clone()];
    state
        .session
        .session_request
        .as_mut()
        .unwrap()
        .temporary_rules = vec![rule.clone()];
    state.rules.screen.selected_set = state.config.active_rule_set.clone();
    assert!(
        state
            .act(Action::Session(SessionAction::KeepTemporary(rule.id)))
            .is_some()
    );
    let active = state.config.active_rule_set.clone();
    state
        .config
        .rule_sets
        .iter_mut()
        .find(|set| Some(&set.id) == active.as_ref())
        .unwrap()
        .rules
        .insert(0, saved.clone());
    state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::AddRules(Ok(
        rosetun_core::AddedRules {
            added: vec![saved.clone()],
            skipped: 0,
        },
    ))));
    state.take_keep_apply()
}

#[test]
fn a_kept_rule_goes_on_working_while_other_edits_wait() {
    let mut state = connected_state_for_apply();
    let running = state.session.session_request.clone().unwrap();
    leave_edits_waiting(&mut state);
    let saved = temporary_rule("4", "session.example");
    let Some(Job::Session(SessionJob::Apply(request))) = keep_temporary(&mut state, &saved) else {
        panic!("a kept rule applies at once");
    };
    assert!(request.temporary_rules.is_empty());
    assert_eq!(request.rule_set.rules[0], saved);
    assert_eq!(request.rule_set.rules[1..], running.rule_set.rules[..]);
    assert_eq!(request.settings, running.settings);
    let edited = state.config.clone();
    state.reduce(WorkerEvent::Session(crate::worker::SessionEvent::Apply(
        Ok(*request),
    )));
    assert_edits_still_wait(&state, &edited);
}

#[test]
fn a_rule_kept_in_a_set_that_waits_stays_temporary_in_the_session() {
    let mut state = connected_state_for_apply();
    state.config.rule_sets.push(rule_set("2"));
    state.config.active_rule_set = Some(RuleSetId::new("2"));
    let saved = temporary_rule("4", "session.example");
    assert!(keep_temporary(&mut state, &saved).is_none());
    assert_eq!(state.session.temporary_rules.len(), 1);
    assert!(!state.operations.helper);
}

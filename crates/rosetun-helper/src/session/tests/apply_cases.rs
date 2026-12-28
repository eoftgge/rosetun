use rosetun_ipc::{KeptRule, TemporaryUpdate};

use super::*;

#[test]
fn apply_temporary_rule_precedes_base_and_survives_supervisor_restart() {
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let base = Rule {
        id: RuleId::new("base-domain"),
        enabled: true,
        matcher: RuleMatcher::Domain(DomainMatch::Exact("example.com".to_owned())),
        target: RuleTarget::Block,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    };
    request.rule_set.rules.push(base.clone());
    helper.connect(&request).expect("connect");
    let since = helper.status().since_unix;
    let mut changed = request.clone();
    changed.temporary_rules.push(temporary_rule());

    helper.apply(&changed).expect("apply temporary rule");
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    assert_eq!(helper.status().since_unix, since);
    assert_eq!(helper.temporary_rules().unwrap(), changed.temporary_rules);
    assert_eq!(
        helper.session().unwrap().endpoints.request.as_ref(),
        Some(&changed)
    );
    assert_eq!(request.rule_set.rules, vec![base.clone()]);

    controls.kill();
    helper.supervise(Instant::now());
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(helper.temporary_rules().unwrap(), changed.temporary_rules);
    assert_eq!(controls.spawns(), 2);
    let running = helper.session().unwrap();
    assert_eq!(
        running
            .endpoints
            .request
            .as_ref()
            .unwrap()
            .effective_rule_set()
            .rules,
        vec![temporary_rule(), base]
    );
}

#[test]
fn temporary_rules_end_on_disconnect_and_new_connect() {
    let (helper, _, _, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.temporary_rules.push(temporary_rule());
    helper
        .connect(&request)
        .expect("connect with temporary rule");
    assert_eq!(helper.temporary_rules().unwrap(), request.temporary_rules);

    helper.disconnect().expect("disconnect");
    assert!(helper.temporary_rules().unwrap().is_empty());
    let mut next = request.clone();
    next.temporary_rules.clear();
    helper.connect(&next).expect("new session");
    assert!(helper.temporary_rules().unwrap().is_empty());
    assert_eq!(
        helper.session().unwrap().endpoints.request.as_ref(),
        Some(&next)
    );
}

#[test]
fn temporary_rules_end_when_reconnect_attempts_are_exhausted() {
    let (helper, controls, _, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.temporary_rules.push(temporary_rule());
    helper.connect(&request).expect("connect");
    controls.fail_next(RECONNECT_ATTEMPTS as usize);
    controls.kill();
    let now = Instant::now();
    for attempt in 1..=RECONNECT_ATTEMPTS {
        helper.supervise(now + Duration::from_secs(u64::from(attempt) * 60));
    }
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { .. }
    ));
    assert!(helper.temporary_rules().unwrap().is_empty());
}

#[test]
fn apply_new_ip_and_named_node_updates_status_without_releasing_protection() {
    let _dns_slots = DNS_SLOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let since = helper.status().since_unix;
    let mut changed = request.clone();
    changed.node.id = NodeId::new("second-node");
    changed.selection.node = changed.node.id.clone();
    changed.node.server = "127.0.0.2".to_owned();
    helper.apply(&changed).expect("apply IP node");
    assert_eq!(helper.status().node, Some(changed.node.id.clone()));
    assert_eq!(helper.status().since_unix, since);

    let mut named = changed.clone();
    named.node.id = NodeId::new("local-node");
    named.selection.node = named.node.id.clone();
    named.node.server = "localhost".to_owned();
    helper.apply(&named).expect("resolve name through tunnel");
    assert_eq!(helper.status().node, Some(named.node.id.clone()));
    assert_eq!(helper.status().since_unix, since);
    assert_eq!(controls.spawns(), 3);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    assert_eq!(
        helper
            .session()
            .unwrap()
            .endpoints
            .last
            .as_ref()
            .unwrap()
            .server,
        "localhost"
    );
}

#[test]
fn apply_waits_for_a_busy_resolver_slot() {
    let _dns_slots = DNS_SLOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (ready_tx, ready_rx) = channel();
    let holder = thread::spawn(move || {
        let _slot = reserve_apply_worker();
        ready_tx.send(()).unwrap();
        thread::sleep(Duration::from_millis(100));
    });
    ready_rx.recv().unwrap();

    let mut node = connect_request().node;
    node.server = "localhost".to_owned();
    let address = probe::resolve_for_apply(&node, NameLookup::System);
    holder.join().unwrap();
    assert!(address.is_some());
}

#[test]
fn apply_resolver_slot_wait_respects_the_deadline() {
    let _dns_slots = DNS_SLOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (ready_tx, ready_rx) = channel();
    let (release_tx, release_rx) = channel();
    let holder = thread::spawn(move || {
        let _slot = reserve_apply_worker();
        ready_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    });
    ready_rx.recv().unwrap();

    let mut node = connect_request().node;
    node.server = "localhost".to_owned();
    let timeout = Duration::from_millis(250);
    let started = Instant::now();
    let address = probe::resolve_for_apply_with_timeout(&node, NameLookup::System, timeout);
    let elapsed = started.elapsed();
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    assert_eq!(address, None);
    assert!(
        elapsed >= timeout,
        "resolver returned before the deadline: {elapsed:?}"
    );
    assert!(
        elapsed <= timeout + Duration::from_millis(250),
        "resolver exceeded the deadline: {elapsed:?}"
    );
}

#[test]
fn apply_reuses_normalized_cached_server_name() {
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let address = helper
        .session()
        .unwrap()
        .endpoints
        .last
        .as_ref()
        .unwrap()
        .address;
    helper.session().unwrap().endpoints.last = Some(SuccessfulEndpoint {
        server: "cached.invalid".to_owned(),
        address,
        members: HashMap::new(),
    });
    let mut changed = request.clone();
    changed.node.server = "CACHED.INVALID.".to_owned();
    changed.node.port = 8443;

    helper.apply(&changed).expect("reuse cached address");
    assert_eq!(
        helper
            .session()
            .unwrap()
            .endpoints
            .last
            .as_ref()
            .unwrap()
            .address,
        address
    );
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn apply_dns_lock_reuses_guard() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, controls, prepared, reverted) =
        supervised_helper_with_dns(false, Some(server.address()));
    shorten_dns_timeouts(&helper);
    let request = connect_request();
    helper.connect(&request).expect("connect under DNS lock");

    helper
        .apply(&request_with_new_rules(&request))
        .expect("apply under DNS lock");
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(
        helper.session().unwrap().protection.scope().unwrap(),
        ProtectionScope::DnsOnly
    );
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn apply_unresolvable_node_leaves_the_running_session_intact() {
    let _dns_slots = DNS_SLOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let mut changed = request.clone();
    changed.node.server = "name.invalid".to_owned();

    let error = helper.apply(&changed).expect_err("name cannot be resolved");
    assert_eq!(error.code, ErrorCode::RoutingFailed);
    assert_eq!(
        error.message,
        "cannot resolve the new server through the tunnel"
    );
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(
        helper.session().unwrap().endpoints.request.as_ref(),
        Some(&request)
    );
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn apply_unsupported_rules_does_not_restart_or_change_request() {
    let (helper, controls, prepared, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let mut changed = request_with_new_rules(&request);
    changed.rule_set.rules[0].matcher = RuleMatcher::IpCidr("invalid".into());

    let error = helper.apply(&changed).expect_err("unsupported rules");
    assert_eq!(error.code, ErrorCode::UnsupportedRules);
    assert!(error.message.contains("invalid"));
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(
        helper.session().unwrap().endpoints.request.as_ref(),
        Some(&request)
    );
}

#[test]
fn invalid_temporary_rules_leave_connect_and_apply_untouched() {
    let (helper, controls, prepared, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let mut too_many = request.clone();
    too_many.temporary_rules = vec![temporary_rule(); MAX_TEMPORARY_RULES + 1];
    let mut group = request.clone();
    group.temporary_rules.push(Rule {
        matcher: RuleTemplate::Youtube.to_group("YouTube"),
        enabled: false,
        ..temporary_rule()
    });

    for invalid in [&too_many, &group] {
        let error = helper.connect(invalid).expect_err("invalid connect");
        assert_eq!(error.code, ErrorCode::UnsupportedRules);
        assert!(matches!(
            helper.status().state,
            ConnectionState::Disconnected
        ));
        assert_eq!(controls.spawns(), 0);
    }

    helper.connect(&request).expect("connect");
    for invalid in [&too_many, &group] {
        let error = helper.apply(invalid).expect_err("invalid apply");
        assert_eq!(error.code, ErrorCode::UnsupportedRules);
        assert!(matches!(helper.status().state, ConnectionState::Connected));
        assert_eq!(
            helper.session().unwrap().endpoints.request.as_ref(),
            Some(&request)
        );
        assert!(helper.temporary_rules().unwrap().is_empty());
        assert_eq!(controls.spawns(), 1);
        assert_eq!(prepared.load(Ordering::Acquire), 0);
    }
}

#[test]
fn invalid_extra_nodes_are_rejected_before_connect_and_apply() {
    let (helper, controls, prepared, _) = supervised_helper(true);
    let mut request = connect_request();
    request.node.server = "203.0.113.10".into();
    let mut other = request.node.clone();
    other.id = NodeId::new("other");
    other.server = "192.0.2.10".into();
    let extra = ExtraNode {
        via: None,
        exit: ExitId::new("other"),
        selection: Selection {
            subscription: SubscriptionId::new("sub"),
            node: other.id.clone(),
        },
        node: other,
    };
    let mut too_many = request.clone();
    too_many.extra_nodes = vec![extra.clone(); MAX_EXTRA_NODES + 1];
    let mut duplicate = request.clone();
    duplicate.extra_nodes = vec![extra.clone(), extra.clone()];
    let mut missing = request.clone();
    missing.rule_set.rules.push(Rule {
        id: RuleId::new("exit"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("192.0.2.0/24".into()),
        target: RuleTarget::Exit,
        exit: Some(extra.exit.clone()),
        priority: rosetun_config::FlowPriority::Normal,
    });
    let invalid = [&too_many, &duplicate, &missing];
    for candidate in invalid {
        let error = helper.connect(candidate).expect_err("invalid connect");
        assert_eq!(error.code, ErrorCode::InvalidRequest);
        assert_eq!(controls.spawns(), 0);
    }

    helper.connect(&request).expect("connect");
    for candidate in invalid {
        let error = helper.apply(candidate).expect_err("invalid apply");
        assert_eq!(error.code, ErrorCode::InvalidRequest);
        assert_eq!(
            helper.session().unwrap().endpoints.request.as_ref(),
            Some(&request)
        );
        assert_eq!(controls.spawns(), 1);
        assert_eq!(prepared.load(Ordering::Acquire), 0);
    }

    missing.extra_nodes.push(extra);
    assert!(validate_request(&missing).is_ok());
    let effective = missing.effective_rule_set();
    let unresolved = exits::ExtraNodes::new(&missing.extra_nodes, &[None], &effective);
    let safe = unresolved.rules(&effective);
    assert_eq!(unresolved.blocked_rules(), 1);
    assert_eq!(safe.rules[0].target, RuleTarget::Block);
    assert_eq!(missing.rule_set.rules[0].target, RuleTarget::Exit);
}

#[test]
fn invalid_tun_names_leave_connect_and_apply_untouched() {
    let (helper, controls, prepared, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    assert!(validate_tun_name("a").is_ok());
    assert!(validate_tun_name(&"a".repeat(64)).is_ok());

    let too_long = "a".repeat(65);
    for name in ["", too_long.as_str(), "bad/name", "tün"] {
        let mut invalid = request.clone();
        invalid.settings.tun.name = name.to_owned();
        let error = helper.connect(&invalid).expect_err("invalid TUN name");
        assert_eq!(error.code, ErrorCode::InvalidState);
        assert!(error.message.contains("TUN name"));
        assert_eq!(helper.status(), Status::default());
        assert_eq!(controls.spawns(), 0);
    }

    helper.connect(&request).expect("connect");
    let mut invalid = request.clone();
    invalid.settings.tun.name = "bad/name".to_owned();
    let error = helper.apply(&invalid).expect_err("invalid TUN name");
    assert_eq!(error.code, ErrorCode::InvalidState);
    assert!(error.message.contains("TUN name"));
    assert_eq!(
        helper.session().unwrap().endpoints.request.as_ref(),
        Some(&request)
    );
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
}

#[test]
fn base_rule_set_groups_leave_connect_and_apply_untouched() {
    let (helper, controls, prepared, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let mut invalid = request.clone();
    invalid.rule_set.rules.push(Rule {
        matcher: RuleTemplate::Youtube.to_group("YouTube"),
        enabled: false,
        ..temporary_rule()
    });

    let error = helper.connect(&invalid).expect_err("base group rejected");
    assert_eq!(error.code, ErrorCode::UnsupportedRules);
    assert!(error.message.contains("rule set contains a group"));
    assert_eq!(helper.status(), Status::default());
    assert_eq!(controls.spawns(), 0);

    helper.connect(&request).expect("connect");
    let error = helper.apply(&invalid).expect_err("base group rejected");
    assert_eq!(error.code, ErrorCode::UnsupportedRules);
    assert!(error.message.contains("rule set contains a group"));
    assert_eq!(
        helper.session().unwrap().endpoints.request.as_ref(),
        Some(&request)
    );
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
}

#[test]
fn temporary_rules_are_busy_while_apply_holds_the_session() {
    let (helper, _, _, _) = supervised_helper(true);
    let helper = Arc::new(helper);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let mut changed = request.clone();
    changed.temporary_rules.push(temporary_rule());
    let held = helper.session().unwrap();
    assert_eq!(helper.temporary_rules().unwrap_err().code, ErrorCode::Busy);
    drop(held);
    helper
        .apply(&changed)
        .expect("apply succeeds after the session is available");
    assert_eq!(helper.temporary_rules().unwrap(), vec![temporary_rule()]);
}

#[test]
fn apply_failed_start_rolls_back_to_original_node_and_endpoint() {
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let since = helper.status().since_unix;
    let previous = helper
        .session()
        .unwrap()
        .endpoints
        .last
        .as_ref()
        .unwrap()
        .address;
    let mut changed = request.clone();
    changed.node.id = NodeId::new("second-node");
    changed.node.server = "127.0.0.2".to_owned();
    changed.selection.node = changed.node.id.clone();
    controls.fail_readiness_next(1);

    let error = helper.apply(&changed).expect_err("new engine not ready");
    assert_eq!(error.code, ErrorCode::EngineFailed);
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(helper.status().node, Some(request.node.id.clone()));
    assert_eq!(helper.status().since_unix, since);
    let session = helper.session().unwrap();
    assert_eq!(session.endpoints.request.as_ref(), Some(&request));
    assert_eq!(session.endpoints.last.as_ref().unwrap().address, previous);
    drop(session);
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn probe_mixes_plain_and_reality_nodes_in_one_xray_process() {
    let _dns_slots = DNS_SLOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (helper, stopped, dir) = probe_fixture(true, None);
    let runner = Arc::new(FakeXrayRunner {
        controls: Arc::new(EngineControls::default()),
        running: Mutex::new(None),
        starts: AtomicUsize::new(0),
        endpoint_count: AtomicUsize::new(0),
        fail_next: AtomicBool::new(false),
        probe_path: dir.join("xray-probe.json"),
        binary: None,
        last_config: Mutex::new(Vec::new()),
    });
    let helper = helper
        .with_xray_runner(Arc::clone(&runner) as Arc<dyn XrayRunner>)
        .with_test_physical_interface(|_| Some("Ethernet".into()));
    let mut request = probe_request();
    request.settings.xray = rosetun_config::XrayUse::Auto;
    let reality = reality_request().node;
    request.nodes[0].outbound = reality.outbound;
    request.nodes[0].stream.tls = reality.stream.tls;
    let mut plain = connect_request().node;
    plain.id = NodeId::new("plain");
    request.nodes.push(plain);
    let mut second = request.nodes[0].clone();
    second.id = NodeId::new("second-reality");
    request.nodes.push(second);
    let results = helper.probe_nodes(&request).unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(runner.starts.load(Ordering::Acquire), 1);
    assert_eq!(runner.endpoint_count.load(Ordering::Acquire), 3);
    assert_eq!(stopped.load(Ordering::Acquire), 1);
    assert!(!runner.probe_path.exists());
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn probe_takes_the_fragmented_path_of_the_connection() {
    let _dns_slots = DNS_SLOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (helper, stopped, dir) = probe_fixture(true, None);
    let runner = Arc::new(FakeXrayRunner {
        controls: Arc::new(EngineControls::default()),
        running: Mutex::new(None),
        starts: AtomicUsize::new(0),
        endpoint_count: AtomicUsize::new(0),
        fail_next: AtomicBool::new(false),
        probe_path: dir.join("xray-probe.json"),
        binary: None,
        last_config: Mutex::new(Vec::new()),
    });
    let helper = helper
        .with_xray_runner(Arc::clone(&runner) as Arc<dyn XrayRunner>)
        .with_test_physical_interface(|_| Some("Ethernet".into()));
    let mut request = probe_request();
    request.settings.xray = rosetun_config::XrayUse::Auto;
    request.settings.tls_fragment.enabled = true;
    request.nodes[0].stream.tls =
        rosetun_config::TlsMode::Tls(rosetun_config::TlsParams::default());
    let mut hysteria = hysteria_request().node;
    hysteria.id = NodeId::new("hysteria");
    request.nodes.push(hysteria);
    let results = helper.probe_nodes(&request).unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(runner.starts.load(Ordering::Acquire), 1);
    assert_eq!(runner.endpoint_count.load(Ordering::Acquire), 1);
    let config = runner.last_config();
    assert!(config.contains(r#""tag": "probe-0-fragment""#));
    assert!(config.contains(r#""packets": "tlshello""#));
    assert_eq!(stopped.load(Ordering::Acquire), 1);
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn probe_results_keep_request_order_and_cleanup_secrets() {
    use rosetun_ipc::ProbeOutcome;

    let _dns_slots = DNS_SLOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (helper, stopped, dir) = probe_fixture(true, None);
    let mut request = probe_request();
    let mut failed = request.nodes[0].clone();
    failed.id = NodeId::new("failed");
    request.nodes.push(failed);
    let mut unsupported = request.nodes[0].clone();
    unsupported.id = NodeId::new("unsupported");
    unsupported.outbound = Outbound::Unknown {
        scheme: "unknown".into(),
        params: Default::default(),
    };
    request.nodes.push(unsupported);
    let mut unresolved = request.nodes[0].clone();
    unresolved.id = NodeId::new("unresolved");
    unresolved.server = "name.invalid".into();
    request.nodes.push(unresolved);
    let mut last = request.nodes[0].clone();
    last.id = NodeId::new("last");
    request.nodes.push(last);

    let results = helper.probe_nodes(&request).unwrap();
    assert_eq!(
        results
            .iter()
            .map(|result| &result.node)
            .collect::<Vec<_>>(),
        request
            .nodes
            .iter()
            .map(|node| &node.id)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        results
            .iter()
            .map(|result| result.outcome)
            .collect::<Vec<_>>(),
        [
            ProbeOutcome::Works { millis: 17 },
            ProbeOutcome::Fails,
            ProbeOutcome::Unsupported,
            ProbeOutcome::Unresolved,
            ProbeOutcome::Works { millis: 45 },
        ]
    );
    assert_eq!(stopped.load(Ordering::Acquire), 1);
    assert!(!dir.join("probe.json").exists());
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn probe_workers_advance_past_a_blocked_url_test() {
    use rosetun_ipc::ProbeOutcome;
    use std::time::Instant;

    let (entered, entered_rx) = channel();
    let (release_tx, release) = channel();
    let completed = Arc::new(AtomicUsize::new(0));
    let (helper, stopped, dir) = probe_fixture_with_counter(
        true,
        Some((entered, release)),
        false,
        false,
        Arc::clone(&completed),
    );
    let mut request = probe_request();
    request.nodes = (0..20)
        .map(|index| {
            let mut node = request.nodes[0].clone();
            node.id = NodeId::new(format!("node-{index}"));
            node
        })
        .collect();
    let worker = thread::spawn(move || helper.probe_nodes(&request));
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while completed.load(Ordering::Acquire) < 39 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    let completed_while_blocked = completed.load(Ordering::Acquire);
    while !worker.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        worker.is_finished(),
        "slow losing URL test held the probe worker"
    );
    release_tx.send(()).unwrap();
    let results = worker.join().unwrap().unwrap();
    assert_eq!(completed_while_blocked, 39);
    assert_eq!(results.len(), 20);
    assert!(results.iter().all(|result| matches!(
        result.outcome,
        ProbeOutcome::Works { .. } | ProbeOutcome::Fails
    )));
    while completed.load(Ordering::Acquire) < 40 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(completed.load(Ordering::Acquire), 40);
    assert_eq!(stopped.load(Ordering::Acquire), 1);
    assert!(!dir.join("probe.json").exists());
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn probe_cleans_up_when_engine_is_not_ready() {
    let (helper, stopped, dir) = probe_fixture(false, None);
    assert_eq!(
        helper.probe_nodes(&probe_request()).unwrap_err().code,
        ErrorCode::EngineFailed
    );
    assert_eq!(stopped.load(Ordering::Acquire), 1);
    assert!(!dir.join("probe.json").exists());
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn probe_cleans_up_after_spawn_error_and_worker_panic() {
    use rosetun_ipc::ProbeOutcome;

    let (helper, stopped, dir) = probe_fixture_with_failures(true, None, true, false);
    assert_eq!(
        helper.probe_nodes(&probe_request()).unwrap_err().code,
        ErrorCode::EngineFailed
    );
    assert_eq!(stopped.load(Ordering::Acquire), 0);
    assert!(!dir.join("probe.json").exists());
    std::fs::remove_dir(dir).unwrap();

    let (helper, stopped, dir) = probe_fixture_with_failures(true, None, false, true);
    let outcomes = helper
        .probe_nodes(&probe_request())
        .expect("worker panic is contained");
    assert!(
        outcomes
            .iter()
            .all(|result| result.outcome == ProbeOutcome::Fails)
    );
    assert_eq!(stopped.load(Ordering::Acquire), 1);
    assert!(!dir.join("probe.json").exists());
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn slow_losing_url_test_does_not_hold_probe_or_tunnel_operations() {
    let (entered, entered_rx) = channel();
    let (release_tx, release) = channel();
    let (helper, stopped, dir) = probe_fixture(true, Some((entered, release)));
    let helper = Arc::new(helper);
    let request = probe_request();
    let worker = {
        let helper = Arc::clone(&helper);
        let request = request.clone();
        thread::spawn(move || helper.probe_nodes(&request))
    };
    entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !worker.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(worker.is_finished(), "slow losing request held the probe");
    worker.join().unwrap().unwrap();
    assert_eq!(helper.probe_nodes(&request).unwrap().len(), 1);
    assert!(matches!(
        helper.status().state,
        ConnectionState::Disconnected
    ));
    helper.connect(&connect_request()).unwrap();
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    helper.disconnect().unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(stopped.load(Ordering::Acquire), 3);
    assert!(!dir.join("probe.json").exists());
    drop(helper);
    std::fs::remove_file(dir.join("worker-a.json")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn probe_rejects_empty_and_oversized_batches() {
    let (helper, _, dir) = probe_fixture(true, None);
    let mut request = probe_request();
    request.nodes.clear();
    assert_eq!(
        helper.probe_nodes(&request).unwrap_err().code,
        ErrorCode::InvalidState
    );
    request.nodes = vec![connect_request().node; rosetun_ipc::MAX_PROBE_NODES + 1];
    assert_eq!(
        helper.probe_nodes(&request).unwrap_err().code,
        ErrorCode::InvalidState
    );
    request.nodes = vec![connect_request().node];
    request.settings.tun.name = "bad/name".into();
    let error = helper.probe_nodes(&request).expect_err("invalid TUN name");
    assert_eq!(error.code, ErrorCode::InvalidState);
    assert!(error.message.contains("TUN name"));
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn a_session_gets_an_entry_with_an_account_for_the_main_node_and_each_exit() {
    let (helper, dir, entry) = session_with_one_exit(Arc::new(AtomicUsize::new(0)));
    assert!(entry.address.ip().is_loopback());
    let tags: Vec<_> = entry
        .accounts
        .iter()
        .map(|account| account.tag.as_str())
        .collect();
    assert_eq!(tags, ["proxy", "exit-0", "subscription"]);
    assert_ne!(entry.accounts[0].password, entry.accounts[1].password);
    finish_probe_fixture(&helper, dir);
}

#[test]
fn a_repeated_delay_asks_the_entry_with_the_account_of_each_outbound() {
    use rosetun_ipc::{ExitOutcome, ProbeOutcome};

    let completed = Arc::new(AtomicUsize::new(0));
    let (helper, dir, entry) = session_with_one_exit(Arc::clone(&completed));
    // The entry takes the right accounts and then closes, so no check has a time.
    let fake = repeated::fake::FakeEntry::start(None, accounts_of(&entry), Vec::new(), false);
    helper
        .session()
        .unwrap()
        .running
        .proxy
        .as_mut()
        .unwrap()
        .entry
        .address = fake.address;
    let delays = helper.tunnel_delay(DelayMode::Repeated).unwrap();

    assert_eq!(delays.proxy, ProbeOutcome::Fails);
    assert_eq!(
        delays.exits[0].outcome,
        ExitOutcome::Probed(ProbeOutcome::Fails)
    );
    let mut users = fake.users.lock().unwrap().clone();
    users.sort();
    users.dedup();
    assert_eq!(users, ["exit-0", "proxy"]);
    assert_eq!(fake.refused.load(Ordering::Acquire), 0);
    // A failed repeated check is never made up by the full one.
    assert_eq!(completed.load(Ordering::Acquire), 0);
    finish_probe_fixture(&helper, dir);
}

#[test]
fn a_repeated_delay_without_an_answering_entry_does_not_fall_back_to_the_full_check() {
    use rosetun_ipc::ProbeOutcome;

    let completed = Arc::new(AtomicUsize::new(0));
    let (helper, dir, _) = session_with_one_exit(Arc::clone(&completed));
    helper
        .session()
        .unwrap()
        .running
        .proxy
        .as_mut()
        .unwrap()
        .entry
        .address
        .set_port(0);
    let delays = helper.tunnel_delay(DelayMode::Repeated).unwrap();
    assert_eq!(delays.proxy, ProbeOutcome::Fails);
    assert_eq!(completed.load(Ordering::Acquire), 0);

    // Both modes require the session entry.
    let delays = helper.tunnel_delay(DelayMode::Full).unwrap();
    assert_eq!(delays.proxy, ProbeOutcome::Fails);
    assert_eq!(completed.load(Ordering::Acquire), 0);
    finish_probe_fixture(&helper, dir);
}

#[test]
fn a_full_delay_uses_the_authenticated_entry() {
    let (helper, dir, entry) = session_with_one_exit(Arc::new(AtomicUsize::new(0)));
    let fake = repeated::fake::FakeEntry::start(None, accounts_of(&entry), Vec::new(), false);
    helper
        .session()
        .unwrap()
        .running
        .proxy
        .as_mut()
        .unwrap()
        .entry
        .address = fake.address;
    helper.tunnel_delay(DelayMode::Full).unwrap();
    assert!(fake.connections.load(Ordering::Acquire) > 0);
    assert_eq!(fake.refused.load(Ordering::Acquire), 0);
    finish_probe_fixture(&helper, dir);
}

#[test]
fn subscription_credentials_belong_only_to_the_session_owner_and_expire_on_disconnect() {
    let (helper, dir, entry) = session_with_one_exit(Arc::new(AtomicUsize::new(0)));
    let proxy = helper
        .subscription_proxy_as(&test_caller())
        .unwrap()
        .unwrap();
    assert_eq!(proxy.username, rosetun_dataplane::SUBSCRIPTION_PROXY_USER);
    assert_eq!(proxy.port, entry.address.port());
    assert_ne!(proxy.password, entry.accounts[0].password);
    assert_ne!(proxy.password, entry.accounts[1].password);
    assert!(
        !format!(
            "{:?}",
            rosetun_ipc::Response::SubscriptionProxy(Some(proxy.clone()))
        )
        .contains(&proxy.password)
    );
    let other = Caller::fake(b"other", true);
    assert_eq!(
        helper.subscription_proxy_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    helper.with_status(|status| status.state = ConnectionState::Reconnecting);
    assert!(helper.subscription_proxy_as(&test_caller()).is_err());
    finish_probe_fixture(&helper, dir);
    assert!(
        helper
            .subscription_proxy_as(&test_caller())
            .unwrap()
            .is_none()
    );
}

#[test]
fn bypass_checks_require_a_connected_tun_without_full_protection() {
    let (helper, _, dir) =
        probe_fixture_with_counter(true, None, false, false, Arc::new(AtomicUsize::new(0)));
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).unwrap();
    let now = Instant::now();
    {
        let mut session = helper.session.lock().unwrap();
        session.recovery.bypass.lookup = |_| Ok("physical-test-interface".into());
        for seconds in [0, 2] {
            session.observe_bypass(now + Duration::from_secs(seconds));
            assert!(!helper.status().bypass_detected);
        }
        session.observe_bypass(now + Duration::from_secs(4));
        assert!(helper.status().bypass_detected);
        session.recovery.bypass.lookup = |_| Ok("rosetun0".into());
        session.observe_bypass(now + Duration::from_secs(6));
        assert!(!helper.status().bypass_detected);
        session.recovery.bypass.lookup =
            |_| panic!("protected or proxy sessions must not query routes");
        session
            .endpoints
            .request
            .as_mut()
            .unwrap()
            .settings
            .kill_switch = true;
        session.observe_bypass(now + Duration::from_secs(8));
        session
            .endpoints
            .request
            .as_mut()
            .unwrap()
            .settings
            .kill_switch = false;
        session
            .endpoints
            .request
            .as_mut()
            .unwrap()
            .settings
            .connection_mode = ConnectionMode::SystemProxy;
        session.observe_bypass(now + Duration::from_secs(10));
        session
            .endpoints
            .request
            .as_mut()
            .unwrap()
            .settings
            .connection_mode = ConnectionMode::Tun;
        session.shared.lockdown.lock().unwrap().enabled = true;
        session.observe_bypass(now + Duration::from_secs(12));
        session.shared.lockdown.lock().unwrap().enabled = false;
        session.endpoints.last.as_mut().unwrap().address = "1.1.1.1".parse().unwrap();
        session.recovery.bypass.lookup = |address| {
            assert_ne!(address, "1.1.1.1".parse::<IpAddr>().unwrap());
            assert!(
                address.is_ipv4(),
                "an IPv4-only TUN must not report strict_route's IPv6 block as a bypass"
            );
            Ok("rosetun0".into())
        };
        session.observe_bypass(now + Duration::from_secs(14));
    }
    finish_probe_fixture(&helper, dir);
}

#[test]
fn cancellation_at_each_stage_releases_the_session_and_guard() {
    use super::dns::test_support::{Behavior, Server};
    use rosetun_config::ConnectStage;
    for stage in [
        ConnectStage::WaitingForAdapter,
        ConnectStage::StartingEngine,
        ConnectStage::CheckingServer,
    ] {
        let dns = Server::new(Behavior::Silent);
        let ready = Arc::new(AtomicBool::new(stage != ConnectStage::StartingEngine));
        let stopped = Arc::new(AtomicUsize::new(0));
        let reverted = Arc::new(AtomicUsize::new(0));
        let mut engines = EngineRegistry::new();
        let (started, spawned) = channel();
        engines.register(Box::new(CancellableEngine {
            spawned: Some(started),
            ready: Arc::clone(&ready),
            stopped: Arc::clone(&stopped),
        }));
        let helper = Arc::new(Helper::new(
            engines,
            Box::new(CountingRouting {
                reverted: Arc::clone(&reverted),
            }),
            VerboseGate::default(),
        ));
        if stage == ConnectStage::CheckingServer {
            helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
        }
        if stage == ConnectStage::WaitingForAdapter {
            helper.session().unwrap().hooks.adapter_lookup = |_| Ok(true);
        }
        let mut request = connect_request();
        request.settings.kill_switch = true;
        let worker = {
            let helper = Arc::clone(&helper);
            let request = request.clone();
            thread::spawn(move || helper.connect(&request))
        };
        wait_for_stage(&helper, stage);
        // StartingEngine is first published before the routing guard is installed.
        if stage == ConnectStage::StartingEngine {
            spawned
                .recv_timeout(Duration::from_secs(3))
                .expect("engine spawned under protection");
        }
        helper
            .disconnect()
            .expect("cancellation is accepted while startup owns session");
        assert_eq!(
            worker.join().unwrap().unwrap_err().code,
            ErrorCode::Cancelled
        );
        assert_eq!(helper.status(), Status::default());
        let session = helper.session().expect("session lock is released");
        assert!(!session.protection.is_active());
        assert!(session.running.proxy.is_none());
        assert!(session.endpoints.request.is_none());
        drop(session);
        if stage != ConnectStage::WaitingForAdapter {
            assert_eq!(reverted.load(Ordering::Acquire), 1);
        }
        if stage != ConnectStage::CheckingServer {
            ready.store(true, Ordering::Release);
            helper.session().unwrap().hooks.adapter_lookup = |_| Ok(false);
            helper
                .connect(&request)
                .expect("the next connection resets cancellation");
            helper.disconnect().unwrap();
        }
    }
}

#[test]
fn shutdown_cancels_a_running_connect_before_waiting_for_session() {
    use rosetun_config::ConnectStage;

    let ready = Arc::new(AtomicBool::new(false));
    let reverted = Arc::new(AtomicUsize::new(0));
    let mut engines = EngineRegistry::new();
    let (started, spawned) = channel();
    engines.register(Box::new(CancellableEngine {
        spawned: Some(started),
        ready: Arc::clone(&ready),
        stopped: Arc::new(AtomicUsize::new(0)),
    }));
    let helper = Arc::new(Helper::new(
        engines,
        Box::new(CountingRouting {
            reverted: Arc::clone(&reverted),
        }),
        VerboseGate::default(),
    ));
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let (connect_tx, connect_rx) = channel();
    let connecting = {
        let helper = Arc::clone(&helper);
        thread::spawn(move || connect_tx.send(helper.connect(&request)).unwrap())
    };
    wait_for_stage(&helper, ConnectStage::StartingEngine);
    spawned
        .recv_timeout(Duration::from_secs(3))
        .expect("engine spawned under protection");

    let started = Instant::now();
    let (shutdown_tx, shutdown_rx) = channel();
    let stopping = {
        let helper = Arc::clone(&helper);
        thread::spawn(move || {
            helper.shutdown();
            shutdown_tx.send(()).unwrap();
        })
    };
    assert_eq!(
        connect_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("connect cancels promptly")
            .unwrap_err()
            .code,
        ErrorCode::Cancelled,
    );
    shutdown_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("shutdown completes promptly");
    assert!(started.elapsed() < Duration::from_secs(3));
    connecting.join().unwrap();
    stopping.join().unwrap();
    assert!(reverted.load(Ordering::Acquire) <= 1);
    assert!(!helper.session.lock().unwrap().protection.is_active());
    assert_eq!(helper.status(), Status::default());
}

fn temporary_update(rules: Vec<Rule>) -> TemporaryUpdate {
    TemporaryUpdate {
        rules,
        kept: None,
        extra_nodes: Vec::new(),
        lists: Vec::new(),
    }
}

fn running_request(helper: &Helper) -> ConnectRequest {
    helper.session().unwrap().endpoints.request.clone().unwrap()
}

#[test]
fn a_temporary_update_changes_only_the_temporary_rules() {
    let (helper, controls, _, _) = supervised_helper(true);
    let request = exit_request("other", "198.51.100.20");
    helper.connect(&request).unwrap();

    let update = temporary_update(vec![temporary_rule()]);
    helper
        .set_temporary_rules_as(&test_caller(), &update)
        .unwrap();
    let mut expected = request.clone();
    expected.temporary_rules = vec![temporary_rule()];
    assert_eq!(running_request(&helper), expected);
    assert!(matches!(helper.status().state, ConnectionState::Connected));

    helper
        .set_temporary_rules_as(&test_caller(), &temporary_update(Vec::new()))
        .unwrap();
    assert_eq!(running_request(&helper), request);
    assert_eq!(controls.spawns(), 1);
}

#[test]
fn a_temporary_update_adds_exits_and_drops_them_with_their_last_rule() {
    let (helper, _, _, _) = supervised_helper(true);
    let request = exit_request("other", "198.51.100.20");
    helper.connect(&request).unwrap();
    let through = |id: &str, exit: &str| Rule {
        id: RuleId::new(id),
        target: RuleTarget::Exit,
        exit: Some(ExitId::new(exit)),
        ..temporary_rule()
    };

    let mut update = temporary_update(vec![through("t1", "new"), through("t2", "other")]);
    let error = helper
        .set_temporary_rules_as(&test_caller(), &update)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest, "no node for it");
    assert_eq!(running_request(&helper), request);

    // The session keeps its own node for an exit it already has.
    update.extra_nodes = vec![
        extra_node("new", "198.51.100.30"),
        extra_node("other", "198.51.100.40"),
    ];
    helper
        .set_temporary_rules_as(&test_caller(), &update)
        .unwrap();
    assert_eq!(
        running_request(&helper).extra_nodes,
        [
            extra_node("other", "198.51.100.20"),
            extra_node("new", "198.51.100.30"),
        ]
    );

    helper
        .set_temporary_rules_as(&test_caller(), &temporary_update(Vec::new()))
        .unwrap();
    assert_eq!(running_request(&helper), request);
}

#[test]
fn a_temporary_update_keeps_the_lists_the_session_has() {
    let directory = ListSessionDirectory::new();
    let used = rosetun_config::ListId::new("used");
    let new = rosetun_config::ListId::new("new");
    let running = directory.reference(&used, "example.com");
    let updated = directory.reference(&used, "example.net");
    let added = directory.reference(&new, "example.org");
    let (helper, _) = directory.helper();
    let request = with_list_rule(connect_request(), used.clone(), running.clone());
    helper.connect(&request).unwrap();

    let by_list = |id: &str, list: &rosetun_config::ListId| Rule {
        id: RuleId::new(id),
        matcher: RuleMatcher::List {
            list: list.clone(),
            category: None,
        },
        ..temporary_rule()
    };
    let mut update = temporary_update(vec![by_list("t1", &new), by_list("t2", &used)]);
    update.lists = vec![added.clone(), updated];
    helper
        .set_temporary_rules_as(&test_caller(), &update)
        .unwrap();
    assert_eq!(running_request(&helper).lists, [running, added]);

    helper
        .set_temporary_rules_as(&test_caller(), &temporary_update(Vec::new()))
        .unwrap();
    assert_eq!(running_request(&helper), request);
    helper.disconnect().unwrap();
}

#[test]
fn a_kept_rule_goes_first_in_the_running_set_only() {
    let (helper, _, _, _) = supervised_helper(true);
    let mut request = exit_request("other", "198.51.100.20");
    request.temporary_rules.push(temporary_rule());
    helper.connect(&request).unwrap();
    let saved = Rule {
        id: RuleId::new("saved"),
        ..temporary_rule()
    };
    let keep = |rule_set: &RuleSetId, rule: &Rule| TemporaryUpdate {
        kept: Some(KeptRule {
            rule_set: rule_set.clone(),
            rule: rule.clone(),
        }),
        ..temporary_update(Vec::new())
    };
    let taken = Rule {
        id: request.rule_set.rules[0].id.clone(),
        ..temporary_rule()
    };
    for refused in [
        keep(&RuleSetId::new("another"), &saved),
        keep(&request.rule_set.id, &taken),
    ] {
        let error = helper
            .set_temporary_rules_as(&test_caller(), &refused)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidState);
        assert_eq!(running_request(&helper), request);
    }

    helper
        .set_temporary_rules_as(&test_caller(), &keep(&request.rule_set.id, &saved))
        .unwrap();
    let running = running_request(&helper);
    assert!(running.temporary_rules.is_empty());
    assert_eq!(running.rule_set.rules[0], saved);
    assert_eq!(running.rule_set.rules[1..], request.rule_set.rules[..]);
}

#[test]
fn a_temporary_update_needs_the_session_and_its_owner() {
    let helper = owned_helper();
    let owner = Caller::fake(b"owner", false);
    let update = temporary_update(vec![temporary_rule()]);
    let code = |caller: &Caller| {
        helper
            .set_temporary_rules_as(caller, &update)
            .unwrap_err()
            .code
    };
    assert_eq!(code(&owner), ErrorCode::InvalidState);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect_as(&owner, &request).unwrap();
    assert_eq!(
        code(&Caller::fake(b"other", false)),
        ErrorCode::AccessDenied
    );
    helper.disconnect_as(&owner).unwrap();
}

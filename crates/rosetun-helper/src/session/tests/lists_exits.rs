use super::*;

#[test]
fn accepted_cancellation_cannot_publish_connected() {
    let (helper, _, _, _) = supervised_helper(false);
    helper.begin_connect(&test_caller()).unwrap();
    let _session = helper.session().unwrap();
    helper.disconnect().unwrap();
    assert_eq!(
        helper
            .publish_terminal(|status| status.state = ConnectionState::Connected)
            .unwrap_err()
            .code,
        ErrorCode::Cancelled
    );
    assert_ne!(helper.status().state, ConnectionState::Connected);
}

#[test]
fn missing_list_is_rejected_before_engine_spawn() {
    let directory = ListSessionDirectory::new();
    let (helper, controls) = directory.helper();
    let id = rosetun_config::ListId::new("missing");
    let request = with_list_rule(
        connect_request(),
        id.clone(),
        ListRef {
            tag: list_tag(&id, None),
            sha256: "0".repeat(64),
            format: rosetun_config::UploadedListFormat::Source,
        },
    );
    let error = helper.connect(&request).expect_err("list is not stored");
    assert_eq!(error.code, ErrorCode::ListMissing);
    assert_eq!(controls.spawns(), 0);
    assert!(matches!(
        helper.status().state,
        ConnectionState::Disconnected
    ));
}

#[test]
fn invalid_list_tag_is_rejected_before_spawn() {
    let directory = ListSessionDirectory::new();
    let list_id = rosetun_config::ListId::new("one");
    let reference = directory.reference(&list_id, "example.com");
    let (helper, controls) = directory.helper();
    let mut request = with_list_rule(connect_request(), list_id, reference);
    request.lists[0].tag = "../bad".into();
    assert_eq!(
        helper.connect(&request).unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert_eq!(controls.spawns(), 0);
}

#[test]
fn missing_rule_reference_retries_but_extra_references_are_invalid() {
    let directory = ListSessionDirectory::new();
    let list_id = rosetun_config::ListId::new("one");
    let reference = directory.reference(&list_id, "example.com");
    let (helper, controls) = directory.helper();
    let mut request = with_list_rule(connect_request(), list_id, reference.clone());

    request.lists.clear();
    assert_eq!(
        helper.connect(&request).unwrap_err().code,
        ErrorCode::ListMissing
    );
    request.lists = vec![reference.clone(), reference.clone()];
    assert_eq!(
        helper.connect(&request).unwrap_err().code,
        ErrorCode::InvalidState
    );
    request.lists = vec![reference];
    request.lists[0].tag = list_tag(&rosetun_config::ListId::new("other"), None);
    assert_eq!(
        helper.connect(&request).unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert_eq!(controls.spawns(), 0);
    assert!(matches!(
        helper.status().state,
        ConnectionState::Disconnected
    ));
}

#[test]
fn enabled_temporary_list_rule_without_reference_is_list_missing() {
    let directory = ListSessionDirectory::new();
    let (helper, controls) = directory.helper();
    let mut request = connect_request();
    request.temporary_rules.push(Rule {
        id: RuleId::new("temporary-list"),
        enabled: true,
        matcher: RuleMatcher::List {
            list: rosetun_config::ListId::new("temporary"),
            category: None,
        },
        target: RuleTarget::Block,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    assert_eq!(
        helper.connect(&request).unwrap_err().code,
        ErrorCode::ListMissing
    );
    assert_eq!(controls.spawns(), 0);
}

#[test]
fn skipped_category_rule_does_not_require_a_stored_list() {
    let directory = ListSessionDirectory::new();
    let (helper, controls) = directory.helper();
    let mut request = connect_request();
    request.rule_set.rules.push(Rule {
        id: RuleId::new("vanished"),
        enabled: false,
        matcher: RuleMatcher::List {
            list: rosetun_config::ListId::new("dat"),
            category: Some("removed".into()),
        },
        target: RuleTarget::Block,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    helper
        .connect(&request)
        .expect("disabled list rule does not need list bytes");
    assert_eq!(controls.spawns(), 1);
    helper.disconnect().unwrap();
}

#[test]
fn protected_reconnect_blocks_rules_of_an_extra_name_without_an_address() {
    let (helper, controls, _, reverted) = supervised_helper(true);
    helper
        .connect(&exit_request("other", "198.51.100.20"))
        .unwrap();
    assert_eq!(last_extra_servers(&helper), ["198.51.100.20"]);
    {
        let mut session = helper.session().unwrap();
        // This name must never be resolved under the kill switch.
        session.endpoints.request_mut().unwrap().extra_nodes[0]
            .node
            .server = "exit.invalid".into();
        session.endpoints.last_extra_mut().clear();
    }

    controls.kill();
    helper.supervise(Instant::now());

    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(helper.status().node, Some(NodeId::new("node")));
    assert_eq!(controls.spawns(), 2);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    assert!(last_extra_servers(&helper).is_empty());
    let session = helper.session().unwrap();
    assert_eq!(
        session.endpoints.exit_tags(),
        [(ExitId::new("other"), None)]
    );
    assert_eq!(
        session.endpoints.last().unwrap().address,
        "203.0.113.10".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn protected_reconnect_uses_the_remembered_extra_address() {
    let (helper, controls, _, _) = supervised_helper(true);
    helper
        .connect(&exit_request("other", "198.51.100.20"))
        .unwrap();
    {
        let mut session = helper.session().unwrap();
        assert_eq!(
            session.endpoints.last_extra()[&ExitId::new("other")].address,
            "198.51.100.20".parse::<IpAddr>().unwrap()
        );
        session.endpoints.request_mut().unwrap().extra_nodes[0]
            .node
            .server = "EXIT.INVALID.".into();
        session.endpoints.last_extra_mut().insert(
            ExitId::new("other"),
            SuccessfulEndpoint {
                server: "exit.invalid".into(),
                address: "198.51.100.21".parse().unwrap(),
                members: HashMap::new(),
            },
        );
    }

    controls.kill();
    helper.supervise(Instant::now());

    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(last_extra_servers(&helper), ["198.51.100.21"]);
}

#[test]
fn xray_is_permitted_when_only_an_extra_node_needs_it() {
    let (helper, _, runner, binaries, _, _) = xray_chain_helper();
    let mut request = exit_request("other", "198.51.100.20");
    request.node = hysteria_request().node;
    let reality = reality_request().node;
    request.extra_nodes[0].node.outbound = reality.outbound;
    request.extra_nodes[0].node.stream.tls = reality.stream.tls;
    helper.connect(&request).unwrap();

    let permitted = binaries.lock().unwrap()[0].clone();
    assert_eq!(permitted.len(), 2);
    assert_eq!(permitted[1].file_name().unwrap(), "xray.exe");
    assert_eq!(runner.starts.load(Ordering::Acquire), 1);
    assert_eq!(runner.endpoint_count.load(Ordering::Acquire), 1);
    assert!(
        !helper
            .session()
            .unwrap()
            .running
            .as_ref()
            .is_some_and(|running| running.session.main_uses_xray())
    );
    assert!(!helper.status().xray);
}

#[test]
fn xray_is_not_permitted_when_no_node_needs_it() {
    let (helper, _, runner, binaries, _, _) = xray_chain_helper();
    let mut request = exit_request("other", "198.51.100.20");
    request.settings.xray = rosetun_config::XrayUse::Off;
    helper.connect(&request).unwrap();

    assert_eq!(binaries.lock().unwrap()[0].len(), 1);
    assert_eq!(runner.starts.load(Ordering::Acquire), 0);
    assert!(
        !helper
            .session()
            .unwrap()
            .running
            .as_ref()
            .is_some_and(|running| running.session.main_uses_xray())
    );
}

#[test]
fn main_and_extra_nodes_share_one_xray_process() {
    let (helper, _, runner, binaries, _, _) = xray_chain_helper();
    let mut request = exit_request("other", "198.51.100.20");
    let reality = reality_request().node;
    request.node.outbound = reality.outbound.clone();
    request.node.stream.tls = reality.stream.tls.clone();
    request.extra_nodes[0].node.outbound = reality.outbound;
    request.extra_nodes[0].node.stream.tls = reality.stream.tls;
    helper.connect(&request).unwrap();

    assert_eq!(binaries.lock().unwrap()[0].len(), 1);
    assert_eq!(runner.starts.load(Ordering::Acquire), 1);
    assert_eq!(runner.endpoint_count.load(Ordering::Acquire), 2);
    assert!(helper.status().xray);
}

#[test]
fn names_are_resolved_directly_only_under_lockdown_without_a_tunnel() {
    assert_eq!(NameLookup::new(false, false), NameLookup::System);
    assert_eq!(NameLookup::new(false, true), NameLookup::System);
    assert_eq!(NameLookup::new(true, true), NameLookup::System);
    assert_eq!(NameLookup::new(true, false), NameLookup::Direct);
    // An IP literal needs no server under either.
    for lookup in [NameLookup::System, NameLookup::Direct] {
        assert_eq!(
            resolve_quiet("192.0.2.7", 443, lookup).unwrap(),
            [IpAddr::from([192, 0, 2, 7])]
        );
    }
}

#[test]
fn a_connect_waits_for_the_network_to_look_up_the_server_name() {
    static UP: AtomicBool = AtomicBool::new(false);
    static TRIES: AtomicUsize = AtomicUsize::new(0);
    let helper = network_wait_helper(Duration::from_secs(5), |_, _, _| {
        TRIES.fetch_add(1, Ordering::AcqRel);
        if UP.load(Ordering::Acquire) {
            Ok(vec![IpAddr::from([127, 0, 0, 1])])
        } else {
            Err(offline())
        }
    });
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let worker = {
        let helper = Arc::clone(&helper);
        thread::spawn(move || helper.connect(&request))
    };
    wait_for_stage(&helper, rosetun_config::ConnectStage::WaitingForNetwork);
    while TRIES.load(Ordering::Acquire) < 3 {
        thread::sleep(Duration::from_millis(1));
    }
    UP.store(true, Ordering::Release);

    worker.join().unwrap().expect("the network came up in time");
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    helper.disconnect().unwrap();
}

#[test]
fn a_network_that_stays_down_fails_as_an_unresolved_server_name() {
    let helper = network_wait_helper(Duration::from_millis(100), |_, _, _| Err(offline()));
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let started = Instant::now();

    let error = helper
        .connect(&request)
        .expect_err("the network never came up");
    assert_eq!(error.code, ErrorCode::ServerNameUnresolved);
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert!(matches!(
        helper.status().state,
        ConnectionState::Failed {
            failure_kind: Some(rosetun_config::FailureKind::ServerNameUnresolved),
            ..
        }
    ));
}

#[test]
fn a_name_that_does_not_exist_fails_without_waiting() {
    static TRIES: AtomicUsize = AtomicUsize::new(0);
    let helper = network_wait_helper(Duration::from_secs(30), |_, _, _| {
        TRIES.fetch_add(1, Ordering::AcqRel);
        Err(Unresolved {
            error: HelperError::new(ErrorCode::ServerNameUnresolved, "not found"),
            offline: false,
        })
    });
    let started = Instant::now();

    let error = helper
        .connect(&connect_request())
        .expect_err("the name does not exist");
    assert_eq!(error.code, ErrorCode::ServerNameUnresolved);
    assert_eq!(TRIES.load(Ordering::Acquire), 1);
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_system_lookup_that_fails_while_the_network_is_down_is_tried_again() {
    static UP: AtomicBool = AtomicBool::new(false);
    let helper = network_wait_helper(Duration::from_secs(5), |_, _, _| {
        if UP.load(Ordering::Acquire) {
            Ok(vec![IpAddr::from([127, 0, 0, 1])])
        } else {
            Err(Unresolved {
                error: HelperError::new(ErrorCode::ServerNameUnresolved, "no such host"),
                offline: false,
            })
        }
    });
    helper.session().unwrap().hooks.network_down = |_| !UP.load(Ordering::Acquire);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let worker = {
        let helper = Arc::clone(&helper);
        thread::spawn(move || helper.connect(&request))
    };
    wait_for_stage(&helper, rosetun_config::ConnectStage::WaitingForNetwork);
    UP.store(true, Ordering::Release);

    worker.join().unwrap().expect("the network came up in time");
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    helper.disconnect().unwrap();
}

#[test]
fn disconnect_ends_the_wait_for_the_network_at_once() {
    let helper = network_wait_helper(Duration::from_secs(30), |_, _, _| Err(offline()));
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let worker = {
        let helper = Arc::clone(&helper);
        thread::spawn(move || helper.connect(&request))
    };
    wait_for_stage(&helper, rosetun_config::ConnectStage::WaitingForNetwork);
    let started = Instant::now();

    helper
        .disconnect()
        .expect("cancellation is accepted while waiting");
    assert_eq!(
        worker.join().unwrap().unwrap_err().code,
        ErrorCode::Cancelled
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(helper.status(), Status::default());
}

#[test]
fn forged_dependencies_are_invalid_and_valid_chains_are_unsupported() {
    let mut request = connect_request();
    request.extra_nodes = vec![
        extra_node("parent", "192.0.2.1"),
        extra_node("child", "192.0.2.2"),
    ];
    request.extra_nodes[1].via = Some(ExitId::new("parent"));
    assert_eq!(
        validate_request(&request).unwrap_err().code,
        ErrorCode::UnsupportedRules
    );
    for id in ["missing", "child"] {
        request.extra_nodes[1].via = Some(ExitId::new(id));
        assert_eq!(
            validate_request(&request).unwrap_err().code,
            ErrorCode::InvalidRequest
        );
    }
    request.extra_nodes[1].via = Some(ExitId::new("parent"));
    request.extra_nodes[0].via = Some(ExitId::new("child"));
    assert_eq!(
        validate_request(&request).unwrap_err().code,
        ErrorCode::InvalidRequest
    );
}

#[test]
fn native_chain_apply_rollback_and_protected_reconnect_keep_the_path() {
    let (helper, controls, _, _) = supervised_helper(true);
    let request = native_exit_chain_request();
    helper.connect(&request).unwrap();
    let mut changed = request.clone();
    changed.extra_nodes[1].node.server = "2001:db8::1".into();
    helper.apply(&changed).unwrap();
    assert_eq!(last_extra_servers(&helper), ["198.51.100.2", "2001:db8::1"]);
    let mut failing = changed.clone();
    failing.extra_nodes[0].node.server = "2001:db8::2".into();
    controls.fail_next(1);
    assert!(helper.apply(&failing).is_err());
    assert_eq!(
        helper.session().unwrap().endpoints.request(),
        Some(&changed)
    );
    controls.kill();
    helper.supervise(Instant::now());
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(last_extra_servers(&helper), ["198.51.100.2", "2001:db8::1"]);
}

#[test]
fn chain_validation_precedes_spawn_and_protection_changes() {
    let (helper, controls, prepared, _) = supervised_helper(true);
    for mode in 0..3 {
        let mut request = native_exit_chain_request();
        match mode {
            0 => request.extra_nodes[0].node.server = "b.invalid".into(),
            1 => request.settings.tls_fragment.enabled = true,
            _ => request.settings.engine = EngineKind::Xray,
        }
        assert!(helper.connect(&request).is_err());
        assert_eq!(controls.spawns(), 0);
        assert_eq!(prepared.load(Ordering::Acquire), 0);
    }
}

#[test]
fn a_first_hop_through_xray_connects_and_b_gets_no_direct_path() {
    let (helper, _, runner, binaries, _, _) = xray_chain_helper();
    let mut request = native_exit_chain_request();
    request.extra_nodes[1].node.stream.tls = reality_request().node.stream.tls;
    request.extra_nodes[1].node.outbound = Outbound::Vless(VlessParams {
        uuid: "00000000-0000-0000-0000-000000000000".into(),
        flow: None,
    });
    assert!(validate_request(&request).is_ok());
    helper.connect(&request).unwrap();

    assert_eq!(binaries.lock().unwrap()[0].len(), 2);
    assert_eq!(runner.starts.load(Ordering::Acquire), 1);
    assert_eq!(runner.endpoint_count.load(Ordering::Acquire), 2);
    let config = runner.last_config();
    assert!(config.contains("192.0.2.1"));
    assert!(!config.contains("198.51.100.2"));
    let session = helper.session().unwrap();
    assert!(
        session
            .running
            .as_ref()
            .is_some_and(|running| running.session.main_uses_xray())
    );
    assert!(
        session
            .endpoints
            .last_extra()
            .contains_key(&ExitId::new("parent"))
    );
    assert!(
        !session
            .endpoints
            .last_extra()
            .contains_key(&ExitId::new("child"))
    );
}

#[test]
fn unavailable_first_hop_blocks_b_and_retains_independent_exit_identity() {
    let mut request = native_exit_chain_request();
    request.extra_nodes[1].node.server = "a.invalid".into();
    request
        .extra_nodes
        .push(extra_node("independent", "203.0.113.3"));
    let endpoints = exits::start_endpoints(
        &request.extra_nodes,
        StartMode::ProtectedReconnect,
        &Default::default(),
        NameLookup::System,
    );
    assert_eq!(
        endpoints
            .iter()
            .map(|resolved| resolved.as_ref().map(|r| r.primary))
            .collect::<Vec<_>>(),
        [
            Some("198.51.100.2".parse().unwrap()),
            None,
            Some("203.0.113.3".parse().unwrap())
        ]
    );
    let effective = request.effective_rule_set();
    let extra = exits::ExtraNodes::new(&request.extra_nodes, &endpoints, &effective);
    assert_eq!(
        extra.rules(&effective).rules.last().unwrap().target,
        RuleTarget::Block
    );
    let outbounds = extra.slots();
    assert_eq!(outbounds.len(), 1);
    assert_eq!(outbounds[0].index, 2);
    assert_eq!(
        exits::exit_tags(&request.extra_nodes, &endpoints)[0].1,
        None
    );
}

#[test]
fn chain_b_never_populates_the_bootstrap_cache() {
    let request = native_exit_chain_request();
    let endpoints = exits::apply_endpoints(
        &request.extra_nodes,
        &Default::default(),
        NameLookup::System,
    );
    let mut remembered = Default::default();
    exits::remember(&mut remembered, &request.extra_nodes, &endpoints);
    assert!(!remembered.contains_key(&ExitId::new("child")));
    assert!(remembered.contains_key(&ExitId::new("parent")));
}

#[test]
fn domain_b_is_never_looked_up_by_endpoint_preparation() {
    let mut request = native_exit_chain_request();
    request.extra_nodes[0].node.server = "b.invalid".into();
    for lookup in [NameLookup::System, NameLookup::Direct] {
        let remembered = Default::default();
        assert_eq!(
            exits::start_endpoints(&request.extra_nodes, StartMode::Fresh, &remembered, lookup)[0],
            None
        );
        assert_eq!(
            exits::apply_endpoints(&request.extra_nodes, &remembered, lookup)[0],
            None
        );
    }
}

#[test]
fn actual_tunnel_interface_drives_bypass_and_physical_exclusion() {
    static EXCLUDED_TUN: Mutex<Option<String>> = Mutex::new(None);
    fn record_excluded(alias: &str) -> Option<String> {
        *EXCLUDED_TUN.lock().unwrap() = Some(alias.to_owned());
        Some("en0".to_owned())
    }

    let _guard = ROUTE_TEST_LOCK.lock().unwrap();
    *EXCLUDED_TUN.lock().unwrap() = None;

    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    helper.session.lock().unwrap().hooks.physical_interface = record_excluded;

    let mut request = connect_request();
    request.settings.kill_switch = false;
    request.settings.tun.name = "rosetun0".into();
    helper.session().unwrap().hooks.test_tun_name = Some("utun6".into());
    helper.connect(&request).unwrap();

    let now = Instant::now();
    {
        let mut session = helper.session.lock().unwrap();
        assert_eq!(session.effective_tun_name(&request.settings.tun), "utun6");
        session.recovery.bypass.lookup = |_| Ok("utun6".into());
        for seconds in [0, 2, 4, 6] {
            session.observe_bypass(now + Duration::from_secs(seconds));
            assert!(!helper.status().bypass_detected);
        }
        session.recovery.bypass.lookup = |_| Ok("en0".into());
        for seconds in [8, 10] {
            session.observe_bypass(now + Duration::from_secs(seconds));
            assert!(!helper.status().bypass_detected);
        }
        session.observe_bypass(now + Duration::from_secs(12));
        assert!(helper.status().bypass_detected);
    }

    helper.supervise(now + Duration::from_secs(14));
    assert_eq!(EXCLUDED_TUN.lock().unwrap().as_deref(), Some("utun6"));

    helper.disconnect().unwrap();
    let session = helper.session.lock().unwrap();
    assert_eq!(
        session.effective_tun_name(&request.settings.tun),
        "rosetun0"
    );
    assert_eq!(helper.effective_tun_name(&request.settings.tun), "rosetun0");
}

#[test]
fn native_tunnel_reconnects_when_physical_interface_changes() {
    static CURRENT_IF: Mutex<&'static str> = Mutex::new("en0");
    fn current_physical(_: &str) -> Option<String> {
        Some((*CURRENT_IF.lock().unwrap()).to_owned())
    }

    let _guard = ROUTE_TEST_LOCK.lock().unwrap();
    *CURRENT_IF.lock().unwrap() = "en0";

    let (helper, _, runner, _, _, _) = xray_chain_helper();
    let helper = helper.with_test_physical_interface(current_physical);
    let mut request = reality_request();
    request.settings.kill_switch = false;
    request.settings.auto_reconnect = true;
    request.settings.xray = rosetun_config::XrayUse::Always;
    helper.connect(&request).unwrap();
    assert_eq!(runner.starts.load(Ordering::Acquire), 1);
    assert_eq!(
        helper
            .session()
            .unwrap()
            .running
            .as_ref()
            .and_then(RunningEngine::tunnel_egress),
        Some("en0")
    );

    *CURRENT_IF.lock().unwrap() = "en5";
    helper.supervise(Instant::now());
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(runner.starts.load(Ordering::Acquire), 2);
    assert_eq!(
        helper
            .session()
            .unwrap()
            .running
            .as_ref()
            .and_then(RunningEngine::tunnel_egress),
        Some("en5")
    );
}

#[test]
fn probes_exclude_the_actual_utun_after_a_live_apply() {
    static SEEN_ALIASES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn record_alias(alias: &str) -> Option<String> {
        SEEN_ALIASES.lock().unwrap().push(alias.to_owned());
        Some("en0".to_owned())
    }

    let _guard = ROUTE_TEST_LOCK.lock().unwrap();
    SEEN_ALIASES.lock().unwrap().clear();

    let (helper, _, runner, _, _, _) = xray_chain_helper();
    let helper = helper.with_test_physical_interface(record_alias);
    let mut request = reality_request();
    request.settings.kill_switch = false;
    request.settings.tun.name = "rosetun0".into();
    request.settings.xray = rosetun_config::XrayUse::Off;
    helper.connect_as(&test_caller(), &request).unwrap();

    {
        let session = helper.session.lock().unwrap();
        session.shared.set_active_tun(Some("utun6".to_owned()));
    }
    assert_eq!(helper.effective_tun_name(&request.settings.tun), "utun6");

    let mut switched = request.clone();
    switched.settings.xray = rosetun_config::XrayUse::Always;
    helper.apply_as(&test_caller(), &switched).unwrap();
    assert_eq!(helper.effective_tun_name(&request.settings.tun), "utun6");
    assert_eq!(runner.starts.load(Ordering::Acquire), 1);

    // Probing while connected must also exclude the live active TUN name.
    {
        let session = helper.session.lock().unwrap();
        session.shared.set_active_tun(Some("utun7".to_owned()));
    }
    SEEN_ALIASES.lock().unwrap().clear();
    let _ = helper.probe_nodes(&rosetun_ipc::ProbeRequest {
        nodes: vec![request.node.clone()],
        via: None,
        settings: request.settings.clone(),
        url: None,
    });
    assert_eq!(
        SEEN_ALIASES.lock().unwrap().first().map(String::as_str),
        Some("utun7")
    );

    helper.disconnect_as(&test_caller()).unwrap();
    assert_eq!(helper.effective_tun_name(&request.settings.tun), "rosetun0");
}

#[test]
fn xray_balancer_endpoints_preserve_sni_failover_on_partial_dns_and_cache_for_reconnect() {
    use rosetun_config::{
        BalancerMember, BalancerStrategy, BurstObservatory, LeastLoadSettings, RealityParams,
        StreamSettings, TlsMode, TlsParams, Transport, VlessParams, XrayBalancer, XrayObservatory,
    };

    let balanced = Node {
        id: NodeId::new("bal-nl"),
        name: "NL".into(),
        server: "nl.example.invalid".into(),
        port: 443,
        outbound: Outbound::XrayBalancer(Box::new(XrayBalancer {
            members: vec![
                BalancerMember {
                    tag: "proxy".into(),
                    server: "nl.example.invalid".into(),
                    port: 443,
                    outbound: Outbound::Vless(VlessParams {
                        uuid: "00000000-0000-4000-8000-000000000001".into(),
                        flow: Some("xtls-rprx-vision".into()),
                    }),
                    stream: StreamSettings {
                        transport: Transport::Tcp,
                        tls: TlsMode::Reality(RealityParams {
                            sni: None,
                            public_key: "test-public-key".into(),
                            short_id: None,
                            fingerprint: Some("firefox".into()),
                            mldsa65_verify: None,
                        }),
                        finalmask: None,
                    },
                },
                BalancerMember {
                    tag: "mask".into(),
                    server: "nl4.example.invalid".into(),
                    port: 443,
                    outbound: Outbound::Vless(VlessParams {
                        uuid: "00000000-0000-4000-8000-000000000001".into(),
                        flow: Some("xtls-rprx-vision".into()),
                    }),
                    stream: StreamSettings {
                        transport: Transport::Tcp,
                        tls: TlsMode::Tls(TlsParams::default()),
                        finalmask: None,
                    },
                },
            ],
            reserves: Vec::new(),
            selector: vec!["proxy".into()],
            strategy: BalancerStrategy::LeastLoad(LeastLoadSettings {
                max_rtt: Some("3000ms".into()),
                tolerance_bp: Some(5000),
                expected: None,
                baselines: Vec::new(),
            }),
            fallback_tag: Some("mask".into()),
            observatory: Some(XrayObservatory::Burst(BurstObservatory {
                subject_selector: vec!["proxy".into()],
                destination: Some("https://connectivitycheck.gstatic.com/generate_204".into()),
                interval: Some("15s".into()),
                timeout: Some("5s".into()),
                sampling: Some(2),
                http_method: Some("GET".into()),
            })),
        })),
        stream: StreamSettings::default(),
        raw: None,
    };

    // Case 1: both members resolve -> SNI preserved on both, both cached for protected reconnect.
    let mut map = HashMap::new();
    map.insert("nl.example.invalid".into(), "192.0.2.10".parse().unwrap());
    map.insert("nl4.example.invalid".into(), "192.0.2.11".parse().unwrap());
    let both = ResolvedNodeEndpoints::from_members("192.0.2.10".parse().unwrap(), map);
    let prepared = node_with_endpoints(&balanced, &both);
    prepared.validate_proxy().unwrap();
    let Outbound::XrayBalancer(bal) = &prepared.outbound else {
        panic!("expected balancer");
    };
    assert_eq!(bal.members.len(), 2);
    assert_eq!(bal.members[0].server, "192.0.2.10");
    assert_eq!(bal.members[1].server, "192.0.2.11");
    assert!(matches!(
        &bal.members[0].stream.tls,
        TlsMode::Reality(r) if r.sni.as_deref() == Some("nl.example.invalid")
    ));
    assert!(matches!(
        &bal.members[1].stream.tls,
        TlsMode::Tls(t) if t.sni.as_deref() == Some("nl4.example.invalid")
    ));

    let cached = both.clone().into_successful(&balanced.server);
    let reconnected = protected_endpoints(&balanced, Some(&cached)).unwrap();
    let mut ips = Vec::new();
    reconnected.push_unique_ips(&mut ips);
    assert!(ips.contains(&"192.0.2.10".parse().unwrap()));
    assert!(ips.contains(&"192.0.2.11".parse().unwrap()));

    // Case 2: primary fails DNS, only fallback resolves -> fallback promoted to selector.
    let mut fallback_only_map = HashMap::new();
    fallback_only_map.insert("nl4.example.invalid".into(), "192.0.2.11".parse().unwrap());
    let fallback_only =
        ResolvedNodeEndpoints::from_members("192.0.2.11".parse().unwrap(), fallback_only_map);
    let failover = node_with_endpoints(&balanced, &fallback_only);
    failover.validate_proxy().unwrap();
    let Outbound::XrayBalancer(bal) = &failover.outbound else {
        panic!("expected balancer");
    };
    assert_eq!(bal.members.len(), 1);
    assert_eq!(bal.members[0].tag, "mask");
    assert_eq!(bal.selector, ["mask"]);
    assert_eq!(bal.fallback_tag, None);
    let Some(XrayObservatory::Burst(obs)) = &bal.observatory else {
        panic!("expected burst observatory");
    };
    assert_eq!(obs.subject_selector, ["mask"]);

    // The same with a reserve group: it takes the place of the main one with its strategy.
    let mut chained = balanced.clone();
    if let Outbound::XrayBalancer(bal) = &mut chained.outbound {
        bal.fallback_tag = None;
        bal.reserves = vec![rosetun_config::BalancerReserve {
            selector: vec!["mask".into()],
            strategy: BalancerStrategy::RoundRobin,
        }];
    }
    for (endpoints, selector, reserves) in [(&both, "proxy", 1), (&fallback_only, "mask", 0)] {
        let prepared = node_with_endpoints(&chained, endpoints);
        prepared.validate_proxy().unwrap();
        let Outbound::XrayBalancer(bal) = &prepared.outbound else {
            panic!("expected balancer");
        };
        assert_eq!(bal.selector, [selector]);
        assert_eq!(bal.reserves.len(), reserves);
        assert_eq!(bal.strategy == BalancerStrategy::RoundRobin, reserves == 0);
    }

    // Case 3: connecting a balanced node via helper resolves both members and starts Xray,
    // and probing with XrayUse::Off marks it Unsupported.
    let (helper, _, runner, _, _, _) = xray_chain_helper();
    {
        let mut session = helper.session.lock().unwrap();
        session.hooks.name_lookup = |server, _, _| match server {
            "nl.example.invalid" => Ok(vec!["192.0.2.10".parse().unwrap()]),
            "nl4.example.invalid" => Ok(vec!["192.0.2.11".parse().unwrap()]),
            _ => Err(Unresolved {
                error: HelperError::new(ErrorCode::ServerNameUnresolved, "unknown"),
                offline: false,
            }),
        };
    }
    let mut request = reality_request();
    request.node = balanced.clone();
    request.settings.kill_switch = false;
    request.settings.xray = rosetun_config::XrayUse::Auto;
    helper.connect_as(&test_caller(), &request).unwrap();
    assert_eq!(runner.starts.load(Ordering::Acquire), 1);
    {
        let session = helper.session.lock().unwrap();
        let saved = session.endpoints.last().unwrap();
        assert!(saved.contains_address("192.0.2.10".parse().unwrap()));
        assert!(saved.contains_address("192.0.2.11".parse().unwrap()));
    }
    helper.disconnect_as(&test_caller()).unwrap();

    let mut off_settings = request.settings.clone();
    off_settings.xray = rosetun_config::XrayUse::Off;
    let probe = helper
        .probe_nodes(&rosetun_ipc::ProbeRequest {
            nodes: vec![balanced],
            via: None,
            settings: off_settings,
            url: None,
        })
        .unwrap();
    assert_eq!(probe.len(), 1);
    assert_eq!(probe[0].outcome, rosetun_ipc::ProbeOutcome::Unsupported);
}

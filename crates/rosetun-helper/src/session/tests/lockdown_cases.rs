use super::*;

#[test]
fn status_shows_the_engine_check_while_a_connect_waits_for_it() {
    let checked = Arc::new(AtomicBool::new(false));
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(SlowCheckEngine {
        checked: Arc::clone(&checked),
    }));
    let helper = Arc::new(Helper::new(
        engines,
        Box::new(UnusedRouting),
        VerboseGate::default(),
    ));
    let mut request = connect_request();
    request.settings.kill_switch = false;
    let worker = {
        let helper = Arc::clone(&helper);
        thread::spawn(move || helper.connect(&request))
    };

    wait_for_stage(&helper, rosetun_config::ConnectStage::CheckingEngine);
    assert!(helper.status().state.is_transitional());
    checked.store(true, Ordering::Release);
    worker
        .join()
        .unwrap()
        .expect("connect succeeds after the check");
    assert_eq!(helper.status().connect_stage, None);
    helper.disconnect().unwrap();
}

#[test]
fn lockdown_program_permits_leave_with_a_session_and_return_after_it() {
    use super::dns::test_support::{Behavior, Server};

    for administrator in [false, true] {
        let server = Server::new(Behavior::Noerror);
        let mut engines = EngineRegistry::new();
        engines.register(Box::new(DnsEngine {
            stopped: Arc::new(AtomicUsize::new(0)),
        }));
        let plans = Arc::new(Mutex::new(Vec::new()));
        let enabled = Arc::new(Mutex::new(Vec::new()));
        let helper = Helper::new(
            engines,
            Box::new(LockdownSessionRouting {
                plans: Arc::clone(&plans),
                enabled: Arc::clone(&enabled),
            }),
            VerboseGate::default(),
        );
        shorten_dns_timeouts(&helper);
        helper.session().unwrap().hooks.test_local_dns = Some(server.address());
        let caller = Caller::fake(b"owner", administrator);
        let with_programs = |apps: &LockdownApps| apps.gui.is_some() && apps.cli.is_some();

        helper.restore_lockdown();
        assert!(with_programs(&enabled.lock().unwrap()[0]));

        let mut request = connect_request();
        request.settings.allow_lan = true;
        helper.connect_as(&caller, &request).expect("DNS responds");
        assert_eq!(*plans.lock().unwrap(), [true]);
        assert!(helper.session().unwrap().protection.programs_withdrawn());
        // Only an administrator's connect syncs Lockdown's LAN permits; it
        // runs before protection, and the routing layer removes the
        // programs' permits in the transaction that adds the session's.
        let synced = usize::from(administrator);
        assert_eq!(enabled.lock().unwrap().len(), 1 + synced);
        assert_eq!(
            helper.session().unwrap().lockdown_programs(),
            LockdownApps {
                gui: None,
                cli: None,
                ..lockdown::test_apps()
            }
        );

        helper.disconnect_as(&caller).unwrap();
        let after = enabled.lock().unwrap().clone();
        assert_eq!(after.len(), 2 + synced);
        assert!(with_programs(&after[1 + synced]));
        assert!(!helper.session().unwrap().protection.programs_withdrawn());
    }
}

#[test]
fn a_connect_lifts_the_upgrade_hold_only_once_its_session_is_above_the_block() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, events) = held_dns_helper(server.address());
    let caller = Caller::fake(b"owner", false);

    helper
        .connect_as(&caller, &connect_request())
        .expect("DNS responds");

    assert_eq!(
        *events.lock().unwrap(),
        [
            "session begins, Lockdown sublayer true",
            "session moves, Lockdown sublayer false",
            "block removed",
        ]
    );
    let status = helper.status();
    assert_eq!(status.state, ConnectionState::Connected);
    assert!(!status.upgrade_hold);
    assert!(!status.lockdown);
    helper.disconnect_as(&caller).unwrap();
    assert_eq!(events.lock().unwrap().len(), 3);
}

#[test]
fn a_disconnect_lifts_the_upgrade_hold() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, events) = held_dns_helper(server.address());

    helper.disconnect_as(&Caller::fake(b"user", false)).unwrap();

    assert_eq!(*events.lock().unwrap(), ["block removed"]);
    assert!(!helper.status().upgrade_hold);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_uids_preserve_session_and_owner_only_read_policies() {
    let helper = Helper::new(
        EngineRegistry::new(),
        Box::new(UnusedRouting),
        VerboseGate::default(),
    );
    let owner = Caller {
        account: AccountIdentity::LinuxUid(1000),
        administrator: false,
    };
    let other = Caller {
        account: AccountIdentity::LinuxUid(1001),
        administrator: false,
    };
    let admin = Caller {
        account: AccountIdentity::LinuxUid(0),
        administrator: true,
    };
    *helper.shared.owner.lock().unwrap() = Some(owner.account.clone());
    *helper.last_owner.lock().unwrap() = Some(owner.account.clone());
    assert!(helper.connections_as(&owner).is_ok());
    assert!(helper.diagnostic_log_as(&owner).is_ok());
    for denied in [&other, &admin] {
        assert_eq!(
            helper.connections_as(denied).unwrap_err().code,
            ErrorCode::AccessDenied
        );
        assert_eq!(
            helper.diagnostic_log_as(denied).unwrap_err().code,
            ErrorCode::AccessDenied
        );
        assert_eq!(
            helper
                .close_connection_as(denied, "fixture")
                .unwrap_err()
                .code,
            ErrorCode::AccessDenied
        );
    }
    assert_eq!(
        helper.disconnect_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert_eq!(
        helper.temporary_rules_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert_eq!(
        helper.session_exits_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert!(helper.temporary_rules_as(&admin).is_ok());
    assert!(helper.session_exits_as(&admin).is_ok());
    helper.disconnect_as(&admin).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn macos_uids_preserve_session_and_owner_only_read_policies() {
    let helper = Helper::new(
        EngineRegistry::new(),
        Box::new(UnusedRouting),
        VerboseGate::default(),
    );
    let owner = Caller {
        account: AccountIdentity::MacOsUid(501),
        administrator: false,
    };
    let other = Caller {
        account: AccountIdentity::MacOsUid(502),
        administrator: false,
    };
    let admin = Caller {
        account: AccountIdentity::MacOsUid(0),
        administrator: true,
    };
    *helper.shared.owner.lock().unwrap() = Some(owner.account.clone());
    *helper.last_owner.lock().unwrap() = Some(owner.account.clone());
    assert!(helper.connections_as(&owner).is_ok());
    assert!(helper.diagnostic_log_as(&owner).is_ok());
    for denied in [&other, &admin] {
        assert_eq!(
            helper.connections_as(denied).unwrap_err().code,
            ErrorCode::AccessDenied
        );
        assert_eq!(
            helper.diagnostic_log_as(denied).unwrap_err().code,
            ErrorCode::AccessDenied
        );
        assert_eq!(
            helper
                .close_connection_as(denied, "fixture")
                .unwrap_err()
                .code,
            ErrorCode::AccessDenied
        );
    }
    assert_eq!(
        helper.disconnect_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert_eq!(
        helper.temporary_rules_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert_eq!(
        helper.session_exits_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert!(helper.temporary_rules_as(&admin).is_ok());
    assert!(helper.session_exits_as(&admin).is_ok());
    helper.disconnect_as(&admin).unwrap();
}

#[test]
fn the_helper_reports_the_protection_its_backend_implements() {
    let none = Helper::new(
        EngineRegistry::new(),
        Box::new(NoProtectionRouting),
        VerboseGate::default(),
    );
    assert_eq!(
        none.protection_capabilities(),
        ProtectionCapabilities {
            kill_switch: false,
            lockdown: false,
        }
    );

    // A backend whose preflight fails right now still implements the kill switch.
    let full = Helper::new(
        EngineRegistry::new(),
        Box::new(FailingRouting),
        VerboseGate::default(),
    );
    assert_eq!(full.protection_capabilities(), FULL_PROTECTION);
}

#[test]
fn a_kill_switch_connect_without_the_capability_is_refused_before_the_engine_starts() {
    let (helper, controls) = unprotected_helper();
    let mut request = connect_request();
    request.settings.kill_switch = true;

    let error = helper.connect(&request).expect_err("no kill switch here");

    assert_eq!(error.code, ErrorCode::ProtectionUnavailable);
    assert_eq!(controls.spawns(), 0);
    assert_eq!(helper.status().state, ConnectionState::Disconnected);
    let session = helper.session().unwrap();
    assert!(session.endpoints.request.is_none());
    assert!(!session.protection.is_active());
}

#[test]
fn lockdown_without_the_capability_refuses_a_connect_even_without_the_kill_switch() {
    let (helper, controls) = unprotected_helper();
    *helper.shared.lockdown.lock().unwrap() = lockdown::LockdownState {
        enabled: true,
        allow_lan: false,
        private_networks: false,
        upgrade_hold: false,
        hold_after_crash: false,
    };
    let mut request = connect_request();
    request.settings.kill_switch = false;

    let error = helper.connect(&request).expect_err("Lockdown needs it");

    assert_eq!(error.code, ErrorCode::ProtectionUnavailable);
    assert_eq!(controls.spawns(), 0);
}

#[test]
fn a_connect_without_the_kill_switch_still_works_where_none_exists() {
    let (helper, controls) = unprotected_helper();
    let mut request = connect_request();
    request.settings.kill_switch = false;

    helper
        .connect(&request)
        .expect("connect without protection");

    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(controls.spawns(), 1);
    assert_eq!(
        helper.session().unwrap().endpoints.request.as_ref(),
        Some(&request)
    );
}

/// The real Linux backend when the service has no cgroup leaves: engines
/// run, the kill switch is refused with the reason, nothing is installed.
#[cfg(target_os = "linux")]
#[test]
fn without_cgroup_leaves_engines_run_and_only_the_kill_switch_is_refused() {
    let reason = "the cgroup of rosetun-helper.service is not delegated to it (Delegate=yes)";
    let controls = Arc::new(EngineControls::default());
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
    }));
    let helper = Helper::new(
        engines,
        rosetun_policy::backend_with_cgroups(Err(reason.to_owned())),
        VerboseGate::default(),
    );
    assert_eq!(
        helper.protection_capabilities(),
        ProtectionCapabilities::default()
    );
    assert!(
        helper
            .protection_unavailable
            .as_deref()
            .is_some_and(|said| said.contains(reason))
    );

    let mut request = connect_request();
    request.settings.kill_switch = true;
    let error = helper.connect(&request).expect_err("no kill switch here");
    assert_eq!(error.code, ErrorCode::ProtectionUnavailable);
    assert!(error.message.contains(reason), "{}", error.message);
    assert_eq!(controls.spawns(), 0);

    request.settings.kill_switch = false;
    helper
        .connect(&request)
        .expect("connect without protection");
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(controls.spawns(), 1);
    assert!(!helper.session().unwrap().protection.is_active());
}

#[test]
fn a_connect_with_the_kill_switch_still_works_where_it_exists() {
    let (helper, controls, prepared, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;

    helper.connect(&request).expect("connect with protection");

    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert!(helper.session().unwrap().protection.is_active());
}

#[test]
fn an_apply_that_turns_the_kill_switch_on_is_refused_and_leaves_the_session_alone() {
    let (helper, controls) = unprotected_helper();
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper
        .connect(&request)
        .expect("connect without protection");
    let mut changed = request_with_new_rules(&request);
    changed.settings.kill_switch = true;

    let error = helper.apply(&changed).expect_err("no kill switch here");

    assert_eq!(error.code, ErrorCode::ProtectionUnavailable);
    assert_eq!(controls.spawns(), 1);
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(
        helper.session().unwrap().endpoints.request.as_ref(),
        Some(&request)
    );
}

#[test]
fn an_apply_waits_for_a_session_another_thread_holds_briefly() {
    let (helper, changed) = connected_helper_with_a_metadata_change();
    let worker = hold_session_elsewhere(
        &helper,
        SessionHolder::Supervisor,
        Duration::from_millis(100),
    );

    let started = Instant::now();
    helper.apply(&changed).expect("apply waits and passes");

    assert!(started.elapsed() >= Duration::from_millis(50));
    worker.join().expect("holder thread");
    assert_eq!(
        helper.session().unwrap().endpoints.request.as_ref(),
        Some(&changed)
    );
}

#[test]
fn an_apply_gets_busy_after_the_wait_and_the_log_names_the_holder() {
    let (helper, changed) = connected_helper_with_a_metadata_change();
    let held = helper
        .try_session(SessionHolder::Connect)
        .expect("session is free");

    let log = debug_log();
    let started = Instant::now();
    let error = helper.apply(&changed).expect_err("session is held");
    let waited = started.elapsed();

    assert_eq!(error.code, ErrorCode::Busy);
    assert!(waited >= SESSION_WAIT, "answered after {waited:?}");
    assert!(waited < SESSION_WAIT * 6, "answered after {waited:?}");
    let text = log.text();
    assert!(
        text.lines().any(|line| line.contains("session busy")
            && line.contains("requested=\"apply\"")
            && line.contains("held_by=\"connect\"")),
        "{text}"
    );
    drop(held);
    assert_eq!(helper.session_holder(), SessionHolder::Nobody);
}

#[test]
fn status_answers_at_once_while_an_apply_waits_for_the_session() {
    let (helper, changed) = connected_helper_with_a_metadata_change();
    let held = helper
        .try_session(SessionHolder::Supervisor)
        .expect("session is free");
    let waiting = {
        let helper = Arc::clone(&helper);
        thread::spawn(move || helper.apply(&changed))
    };
    thread::sleep(Duration::from_millis(50));

    let started = Instant::now();
    let status = helper.status();

    assert!(started.elapsed() < SESSION_WAIT / 5);
    assert!(matches!(status.state, ConnectionState::Connected));
    assert!(!waiting.is_finished(), "the apply is still waiting");
    drop(held);
    waiting
        .join()
        .expect("apply thread")
        .expect("apply passes once the session is free");
}

#[test]
fn the_holder_mark_follows_the_guard() {
    let (helper, _, _, _) = supervised_helper(false);
    assert_eq!(helper.session_holder(), SessionHolder::Nobody);
    let held = helper
        .try_session(SessionHolder::Probe)
        .expect("session is free");
    assert_eq!(helper.session_holder(), SessionHolder::Probe);
    drop(held);
    assert_eq!(helper.session_holder(), SessionHolder::Nobody);
    // A request that fails after taking the session leaves no mark either.
    let _ = helper.apply(&connect_request());
    assert_eq!(helper.session_holder(), SessionHolder::Nobody);
}

#[test]
fn a_disconnect_during_a_connect_sets_the_cancel_flag_without_waiting() {
    let (entered, entered_rx) = channel();
    let (release_tx, release) = channel();
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    let helper = Arc::new(Helper::new(
        engines,
        Box::new(BlockingRouting {
            entered,
            release,
            received_plan: Arc::new(Mutex::new(None)),
        }),
        VerboseGate::default(),
    ));
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let worker = {
        let helper = Arc::clone(&helper);
        thread::spawn(move || helper.connect(&request))
    };
    entered_rx.recv().expect("connect reached routing apply");

    let started = Instant::now();
    helper
        .disconnect()
        .expect("disconnect accepts cancellation");

    assert!(started.elapsed() < SESSION_WAIT / 5);
    assert!(helper.shared.cancelled.load(Ordering::Acquire));
    release_tx.send(()).expect("release apply");
    assert_eq!(
        worker.join().expect("worker thread").unwrap_err().code,
        ErrorCode::Cancelled
    );
}

#[test]
fn a_disconnect_waits_for_a_session_held_while_nothing_is_changing() {
    let (helper, _, _, _) = supervised_helper(false);
    let helper = Arc::new(helper);
    let worker = hold_session_elsewhere(
        &helper,
        SessionHolder::Supervisor,
        Duration::from_millis(100),
    );

    let started = Instant::now();
    helper.disconnect().expect("disconnect waits and passes");

    assert!(started.elapsed() >= Duration::from_millis(50));
    worker.join().expect("holder thread");
}

#[test]
fn a_disconnect_gets_busy_when_the_session_stays_held_and_nothing_is_changing() {
    let (helper, _, _, _) = supervised_helper(false);
    let held = helper
        .try_session(SessionHolder::Supervisor)
        .expect("session is free");

    let started = Instant::now();
    let error = helper.disconnect().expect_err("session is held");

    assert_eq!(error.code, ErrorCode::Busy);
    assert!(started.elapsed() >= SESSION_WAIT);
    drop(held);
}

#[test]
fn the_supervisor_does_not_wait_for_a_busy_session() {
    let (helper, _, _, _) = supervised_helper(true);
    let helper = Arc::new(helper);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let worker = hold_session_elsewhere(&helper, SessionHolder::Apply, Duration::from_millis(300));

    let started = Instant::now();
    helper.supervise(Instant::now());

    assert!(started.elapsed() < SESSION_WAIT / 5);
    worker.join().expect("holder thread");
}

#[test]
fn a_new_local_network_is_followed_by_a_protected_reconnect() {
    let controls = Arc::new(EngineControls::default());
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
    }));
    let helper = Helper::new(
        engines,
        Box::new(LanRouting {
            events: Arc::clone(&events),
        }),
        VerboseGate::default(),
    )
    .with_lan_scan(switching_scan);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.allow_lan = true;
    LAN_VARIANT.store(0, Ordering::Release);
    helper.connect(&request).expect("connect");
    assert_eq!(*events.lock().unwrap(), ["begin 192.0.2.0/24", "authorize"]);

    let now = Instant::now();
    helper.supervise(now);
    assert_eq!(controls.spawns(), 1, "the same network changes nothing");

    LAN_VARIANT.store(1, Ordering::Release);
    helper.supervise(now);
    helper.supervise(now);
    assert_eq!(controls.spawns(), 1, "a new network has to hold first");
    helper.supervise(now);
    assert_eq!(controls.spawns(), 2);
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    // The new segment's filters replace the old ones inside the protection
    // session; nothing is reverted, so the machine is never open.
    assert_eq!(
        *events.lock().unwrap(),
        [
            "begin 192.0.2.0/24",
            "authorize",
            "prepare 192.0.2.0/24",
            "prepare 198.51.100.0/24",
            "authorize"
        ]
    );
    helper.supervise(now);
    assert_eq!(controls.spawns(), 2);
    LAN_VARIANT.store(0, Ordering::Release);
}

#[test]
fn another_server_address_moves_the_hole_in_the_segment_by_a_protected_reconnect() {
    let controls = Arc::new(EngineControls::default());
    let events = Arc::new(Mutex::new(Vec::new()));
    let helper = lan_helper(&events, &controls);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.allow_lan = true;
    request.node.server = "192.0.2.10".to_owned();
    helper.connect(&request).expect("connect");
    assert_eq!(
        *events.lock().unwrap(),
        ["begin 192.0.2.0/24 without [192.0.2.10]", "authorize"]
    );

    let now = Instant::now();
    for _ in 0..4 {
        helper.supervise(now);
    }
    assert_eq!(controls.spawns(), 1, "the server's own hole is no change");

    request.node.server = "192.0.2.20".to_owned();
    helper.apply(&request).expect("apply");
    assert_eq!(
        *events.lock().unwrap(),
        [
            "begin 192.0.2.0/24 without [192.0.2.10]",
            "authorize",
            "prepare 192.0.2.0/24 without [192.0.2.20]",
            "authorize"
        ]
    );
    for _ in 0..4 {
        helper.supervise(now);
    }
    assert_eq!(controls.spawns(), 2, "the new hole holds");

    // A server outside the network leaves the network whole.
    request.node.server = "203.0.113.5".to_owned();
    helper.apply(&request).expect("apply");
    assert_eq!(
        events.lock().unwrap().iter().rev().nth(1).unwrap(),
        "prepare 192.0.2.0/24"
    );
}

#[test]
fn the_tunnels_routes_skip_the_server_and_the_log_list_does_not() {
    let prefix = rosetun_config::IpPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap();
    let segment = rosetun_policy::lan::LanSegment::for_tests(&[prefix])
        .leaving_out(&["192.0.2.128".parse().unwrap()]);
    assert_eq!(segment.prefixes(), [prefix]);
    let routes = segment
        .route_networks()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    assert_eq!(routes[0], "192.0.2.0/25");
    assert!(routes.contains(&"192.0.2.129/32".to_owned()));
    assert!(!routes.contains(&"192.0.2.128/32".to_owned()));
}

#[test]
fn local_network_keeps_the_broadcast_route_off_the_tunnel_at_connect_and_on_every_tick() {
    static RELEASES: AtomicUsize = AtomicUsize::new(0);
    let (helper, _, _, _) = supervised_helper(true);
    let helper = helper.with_broadcast_route_release(|tunnel| {
        assert_eq!(tunnel.alias, rosetun_config::TunSettings::default().name);
        RELEASES.fetch_add(1, Ordering::AcqRel);
        rosetun_policy::RouteRelease::default()
    });
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.allow_lan = true;
    helper.connect(&request).expect("connect");
    assert_eq!(RELEASES.load(Ordering::Acquire), 1);
    helper.supervise(Instant::now());
    helper.supervise(Instant::now());
    assert_eq!(RELEASES.load(Ordering::Acquire), 3);
}

#[test]
fn a_failure_to_release_the_broadcast_route_does_not_fail_the_connect() {
    let (helper, controls, _, _) = supervised_helper(true);
    let helper = helper.with_broadcast_route_release(|_| rosetun_policy::RouteRelease {
        removed: 0,
        failure: Some(5),
    });
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.allow_lan = true;
    helper.connect(&request).expect("connect");
    helper.supervise(Instant::now());
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(controls.spawns(), 1);
}

#[test]
fn without_local_network_the_broadcast_route_stays() {
    let (helper, _, _, _) = supervised_helper(true);
    let helper =
        helper.with_broadcast_route_release(|_| panic!("the route stays without Local network"));
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    for _ in 0..4 {
        helper.supervise(Instant::now());
    }
}

#[test]
fn without_local_network_the_segment_is_not_watched() {
    let (helper, controls, prepared, _) = supervised_helper(true);
    let helper = helper.with_lan_scan(|_| panic!("the segment is read only with Local network on"));
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    for _ in 0..4 {
        helper.supervise(Instant::now());
    }
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
}

#[test]
fn the_proxy_mode_with_a_kill_switch_stays_in_its_first_phase() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, controls) = ordered_helper();
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    let request = local_proxy_request(true);
    helper
        .connect(&request)
        .expect("connected through the proxy");

    let status = helper.status();
    assert_eq!(status.state, ConnectionState::Connected);
    assert_eq!(
        status.running_local_proxy(),
        Some(request.settings.local_proxy.port)
    );
    let events = controls.events.lock().unwrap().clone();
    assert!(events.contains(&"protect"));
    assert!(
        !events.contains(&"tunnel"),
        "no adapter to authorize: {events:?}"
    );
}

#[test]
fn the_proxy_mode_without_a_kill_switch_installs_nothing() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, controls) = ordered_helper();
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    helper
        .connect(&local_proxy_request(false))
        .expect("connected through the proxy");

    assert_eq!(helper.status().state, ConnectionState::Connected);
    let events = controls.events.lock().unwrap().clone();
    assert!(!events.contains(&"protect"), "{events:?}");
}

#[test]
fn proxy_apply_reuses_listeners_and_only_restarts_workers_that_change() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, controls) = ordered_helper();
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    let mut request = local_proxy_request(true);
    helper.connect(&request).unwrap();
    let bound = || {
        let session = helper.session().unwrap();
        let proxy = session.running.dataplane.as_ref().unwrap();
        (
            proxy.dataplane.proxy_addrs().to_vec(),
            proxy.dataplane.dns_addr(),
            proxy.entry.clone(),
        )
    };
    let (listeners, dns_addr, entry) = bound();
    controls.events.lock().unwrap().clear();
    request.rule_set.default_target = RuleTarget::Block;
    request.settings.dns.path = Some("/dns-query".into());
    helper.apply(&request).unwrap();
    assert_eq!(controls.spawns.load(Ordering::Acquire), 1);
    assert!(controls.events.lock().unwrap().is_empty());

    request.node.server = "198.51.100.8".into();
    helper.apply(&request).unwrap();
    assert_eq!(controls.spawns.load(Ordering::Acquire), 2);
    let (new_listeners, new_dns, new_entry) = bound();
    assert_eq!(new_listeners, listeners);
    assert_eq!(new_dns, dns_addr);
    assert_eq!(new_entry, entry);
    assert!(!controls.events.lock().unwrap().contains(&"revert"));
}

use super::*;

#[test]
fn missing_route_fails_before_starting_engine_or_protection() {
    let controls = Arc::new(EngineControls::default());
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
    }));
    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default())
        .with_test_physical_interface(|_| None);
    let mut request = connect_request();
    request.settings.kill_switch = true;

    let started = Instant::now();
    let error = helper.connect(&request).expect_err("no physical route");
    assert_eq!(error.code, ErrorCode::NoNetwork);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(controls.spawns(), 0);
    assert!(!helper.session().unwrap().protection.is_active());
    assert!(matches!(
        helper.status().state,
        ConnectionState::Failed {
            failure_kind: Some(rosetun_config::FailureKind::NoNetwork),
            ..
        }
    ));
}

#[test]
fn supervisor_marks_the_session_failed_when_reconnect_is_disabled() {
    let running = Arc::new(AtomicBool::new(true));

    let mut engines = EngineRegistry::new();
    engines.register(Box::new(RunningThenExitedEngine {
        running: Arc::clone(&running),
    }));

    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    let mut request = connect_request();
    request.settings.kill_switch = false;
    request.settings.auto_reconnect = false;

    helper
        .connect(&request)
        .expect("connection succeeds while the engine is running");

    let connected = helper.status();
    assert!(matches!(connected.state, ConnectionState::Connected));
    assert!(connected.since_unix.is_some());

    // Exit only after connect has completed its readiness checks.
    running.store(false, Ordering::Release);
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    helper.supervise(Instant::now());
    let status = helper.status();

    assert!(matches!(
        status.state,
        ConnectionState::Failed { ref reason, .. } if reason == "sing-box outbound worker stopped"
    ));
    assert!(status.since_unix.is_none());
}

#[test]
fn connect_rejects_an_engine_that_exits_before_startup_readiness() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ExitedEngine));

    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    let mut request = connect_request();
    request.settings.kill_switch = false;

    let error = helper
        .connect(&request)
        .expect_err("an exited process cannot complete startup readiness");

    assert_eq!(error.code, ErrorCode::EngineFailed);
    assert_eq!(error.message, "engine exited before startup readiness");

    let status = helper.status();
    assert!(matches!(
        status.state,
        ConnectionState::Failed { ref reason, .. }
            if reason == "engine exited before startup readiness"
    ));
    assert!(status.since_unix.is_none());
}

#[test]
fn supervisor_reports_failed_protected_when_reconnect_is_disabled() {
    let running = Arc::new(AtomicBool::new(true));
    let reverted = Arc::new(AtomicUsize::new(0));

    let mut engines = EngineRegistry::new();
    engines.register(Box::new(RunningThenExitedEngine {
        running: Arc::clone(&running),
    }));

    let helper = Helper::new(
        engines,
        Box::new(CountingRouting {
            reverted: Arc::clone(&reverted),
        }),
        VerboseGate::default(),
    );

    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.tun.name = "rosetun-test".to_owned();
    request.settings.tun.ipv4 = "172.29.10.1/30".to_owned();
    request.settings.auto_reconnect = false;

    helper
        .connect(&request)
        .expect("connection succeeds while the engine is running");

    running.store(false, Ordering::Release);
    helper.supervise(Instant::now());

    let status = helper.status();
    assert!(matches!(
        status.state,
        ConnectionState::FailedProtected { ref reason, .. }
            if reason == "sing-box outbound worker stopped"
    ));
    assert_eq!(
        reverted.load(Ordering::Acquire),
        0,
        "routing protection must remain active after engine failure"
    );

    helper
        .disconnect()
        .expect("disconnect tears down failed protected state");

    assert!(matches!(
        helper.status().state,
        ConnectionState::Disconnected
    ));
    assert_eq!(
        reverted.load(Ordering::Acquire),
        1,
        "disconnect must revert the routing protection"
    );
}

#[test]
fn disconnect_from_failed_protected_state_returns_to_disconnected() {
    let running = Arc::new(AtomicBool::new(true));

    let mut engines = EngineRegistry::new();
    engines.register(Box::new(RunningThenExitedEngine {
        running: Arc::clone(&running),
    }));

    let helper = Helper::new(
        engines,
        Box::new(CountingRouting {
            reverted: Arc::new(AtomicUsize::new(0)),
        }),
        VerboseGate::default(),
    );

    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.tun.name = "rosetun-test".to_owned();
    request.settings.tun.ipv4 = "172.29.10.1/30".to_owned();

    request.settings.auto_reconnect = false;
    helper.connect(&request).expect("connection succeeds");
    running.store(false, Ordering::Release);
    helper.supervise(Instant::now());

    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { .. }
    ));

    helper
        .disconnect()
        .expect("disconnect succeeds from failed protected state");

    assert!(matches!(
        helper.status().state,
        ConnectionState::Disconnected
    ));
}

#[test]
fn supervisor_restarts_unprotected_engine_after_exit() {
    let (helper, controls, _, _) = supervised_helper(false);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).expect("first connect");
    let since = helper.status().since_unix;

    controls.kill();
    helper.supervise(Instant::now());

    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(helper.status().since_unix, since);
    assert_eq!(controls.spawns(), 2);
}

#[test]
fn supervisor_reuses_protection_after_exit() {
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("first protected connect");

    controls.kill();
    helper.supervise(Instant::now());

    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 2);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn supervisor_waits_for_route_and_recovers_without_releasing_protection() {
    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    NETWORK_PRESENT.store(true, Ordering::Release);
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let helper = helper.with_test_physical_interface(changing_route);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("first protected connect");

    NETWORK_PRESENT.store(false, Ordering::Release);
    let now = Instant::now();
    helper.supervise(now);
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert!(helper.session().unwrap().recovery.reconnect().is_none());
    assert_eq!(controls.spawns(), 1);
    assert_eq!(reverted.load(Ordering::Acquire), 0);

    helper.supervise(now + SUPERVISOR_TICK);
    let status = helper.status();
    assert_eq!(status.state, ConnectionState::Reconnecting);
    assert_eq!(
        status.reconnect_failure_kind,
        Some(rosetun_config::FailureKind::NoNetwork)
    );
    assert_eq!(controls.spawns(), 1);
    assert_eq!(reverted.load(Ordering::Acquire), 0);

    helper.supervise(now + Duration::from_secs(3600));
    assert_eq!(
        controls.spawns(),
        1,
        "missing route must not consume retries"
    );
    assert_eq!(
        helper
            .session()
            .unwrap()
            .recovery
            .reconnect()
            .unwrap()
            .failures,
        0
    );
    assert_eq!(reverted.load(Ordering::Acquire), 0);

    NETWORK_PRESENT.store(true, Ordering::Release);
    helper.supervise(now + Duration::from_secs(3601));
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(helper.status().reconnect_failure_kind, None);
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 2);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn supervisor_resets_missing_route_ticks_after_network_returns() {
    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    NETWORK_PRESENT.store(true, Ordering::Release);
    let (helper, controls, _, reverted) = supervised_helper(true);
    let helper = helper.with_test_physical_interface(changing_route);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("first protected connect");

    let now = Instant::now();
    NETWORK_PRESENT.store(false, Ordering::Release);
    helper.supervise(now);
    NETWORK_PRESENT.store(true, Ordering::Release);
    helper.supervise(now + SUPERVISOR_TICK);
    NETWORK_PRESENT.store(false, Ordering::Release);
    helper.supervise(now + 2 * SUPERVISOR_TICK);

    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert!(helper.session().unwrap().recovery.reconnect().is_none());
    assert_eq!(controls.spawns(), 1);
    assert_eq!(reverted.load(Ordering::Acquire), 0);

    helper.supervise(now + 3 * SUPERVISOR_TICK);
    assert_eq!(helper.status().state, ConnectionState::Reconnecting);
    assert_eq!(controls.spawns(), 1);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    NETWORK_PRESENT.store(true, Ordering::Release);
}

#[test]
fn network_loss_for_twenty_ticks_reuses_a_live_tunnel() {
    use super::dns::test_support::{Behavior, Server};

    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    set_route_script(20);
    let server = Server::new(Behavior::Addresses);
    let (helper, controls, prepared, reverted) =
        supervised_helper_with_dns(true, Some(server.address()));
    let helper = helper.with_test_physical_interface(scripted_route);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("initial tunnel");
    let since = helper.status().since_unix;
    let now = Instant::now();

    for tick in 0..20 {
        helper.supervise(now + tick * SUPERVISOR_TICK);
        if tick == 0 {
            assert_eq!(helper.status().state, ConnectionState::Connected);
            assert_eq!(helper.status().reconnect_failure_kind, None);
        } else {
            assert_waiting_for_network(&helper, &controls, &reverted, 1);
        }
        assert_eq!(controls.spawns(), 1);
        assert_eq!(reverted.load(Ordering::Acquire), 0);
    }
    helper.supervise(now + 20 * SUPERVISOR_TICK);
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(helper.status().reconnect_failure_kind, None);
    assert_eq!(helper.status().since_unix, since);
    assert_eq!(
        controls.spawns(),
        1,
        "the live tunnel must not be restarted"
    );
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn engine_exit_during_network_loss_restarts_only_when_route_returns() {
    use super::dns::test_support::{Behavior, Server};

    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    set_route_script(20);
    let server = Server::new(Behavior::Addresses);
    let (helper, controls, prepared, reverted) =
        supervised_helper_with_dns(true, Some(server.address()));
    let helper = helper.with_test_physical_interface(scripted_route);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("initial tunnel");
    let now = Instant::now();

    for tick in 0..20 {
        if tick == 3 {
            controls.kill();
        }
        helper.supervise(now + tick * SUPERVISOR_TICK);
        if tick == 0 {
            assert_eq!(helper.status().state, ConnectionState::Connected);
        } else {
            assert_waiting_for_network(&helper, &controls, &reverted, 1);
        }
    }
    assert!(helper.session().unwrap().running.is_none());
    helper.supervise(now + 20 * SUPERVISOR_TICK);
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(helper.status().reconnect_failure_kind, None);
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 2);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn brief_network_change_keeps_the_engine_and_protection() {
    use super::dns::test_support::{Behavior, Server};

    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    set_route_script(3);
    let server = Server::new(Behavior::Addresses);
    let (helper, controls, prepared, reverted) =
        supervised_helper_with_dns(true, Some(server.address()));
    let helper = helper.with_test_physical_interface(scripted_route);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("initial tunnel");
    let now = Instant::now();

    for tick in 0..3 {
        helper.supervise(now + tick * SUPERVISOR_TICK);
        if tick == 0 {
            assert_eq!(helper.status().state, ConnectionState::Connected);
            assert_eq!(helper.status().reconnect_failure_kind, None);
        } else {
            assert_waiting_for_network(&helper, &controls, &reverted, 1);
        }
    }
    helper.supervise(now + 3 * SUPERVISOR_TICK);
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(helper.status().reconnect_failure_kind, None);
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn network_loss_longer_than_grace_stops_engine_and_restarts_on_return() {
    use super::dns::test_support::{Behavior, Server};

    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    set_route_script(65);
    let server = Server::new(Behavior::Addresses);
    let (helper, controls, prepared, reverted) =
        supervised_helper_with_dns(true, Some(server.address()));
    let helper = helper.with_test_physical_interface(scripted_route);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("initial tunnel");
    let now = Instant::now();

    for tick in 0..65 {
        helper.supervise(now + tick * SUPERVISOR_TICK);
        if tick == 0 {
            assert_eq!(helper.status().state, ConnectionState::Connected);
        } else {
            assert_waiting_for_network(&helper, &controls, &reverted, 1);
        }
        if tick < 30 {
            assert!(helper.session().unwrap().running.is_some());
        } else {
            assert!(helper.session().unwrap().running.is_none());
        }
    }
    helper.supervise(now + 65 * SUPERVISOR_TICK);
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(helper.status().reconnect_failure_kind, None);
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 2);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn failed_live_dns_check_restarts_inside_existing_protection() {
    use super::dns::test_support::{Behavior, Server};

    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    set_route_script(3);
    let server = Server::new(Behavior::Addresses);
    let (helper, controls, prepared, reverted) =
        supervised_helper_with_dns(true, Some(server.address()));
    let helper = helper.with_test_physical_interface(scripted_route);
    shorten_dns_timeouts(&helper);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("initial tunnel");
    drop(server);
    let now = Instant::now();
    for tick in 0..3 {
        helper.supervise(now + tick * SUPERVISOR_TICK);
    }
    assert_waiting_for_network(&helper, &controls, &reverted, 1);

    helper.supervise(now + 3 * SUPERVISOR_TICK);
    assert_eq!(helper.status().state, ConnectionState::Reconnecting);
    assert_eq!(helper.status().reconnect_failure_kind, None);
    assert_eq!(
        controls.spawns(),
        2,
        "failed DNS must trigger an immediate restart"
    );
    assert_eq!(prepared.load(Ordering::Acquire), 3);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn network_reconnect_does_not_wait_for_the_full_dns_timeout() {
    use super::dns::test_support::{Behavior, Server};

    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    set_route_script(32);
    let server = Server::new(Behavior::Addresses);
    let (helper, controls, prepared, reverted) =
        supervised_helper_with_dns(true, Some(server.address()));
    let helper = helper.with_test_physical_interface(scripted_route);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("initial tunnel");
    drop(server);
    let now = Instant::now();

    for tick in 0..32 {
        helper.supervise(now + tick * SUPERVISOR_TICK);
        if tick == 0 {
            assert_eq!(helper.status().state, ConnectionState::Connected);
        } else {
            assert_waiting_for_network(&helper, &controls, &reverted, 1);
        }
    }
    assert!(helper.session().unwrap().running.is_none());
    let started = Instant::now();
    helper.supervise(now + 32 * SUPERVISOR_TICK);
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "retry must not wait for the full 60-second DNS deadline"
    );
    assert_eq!(helper.status().state, ConnectionState::Reconnecting);
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 3);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn network_loss_without_auto_reconnect_keeps_live_session() {
    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    set_route_script(20);
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let helper = helper.with_test_physical_interface(scripted_route);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.auto_reconnect = false;
    helper.connect(&request).expect("first protected connect");
    let since = helper.status().since_unix;
    let now = Instant::now();

    for tick in 0..20 {
        helper.supervise(now + tick * SUPERVISOR_TICK);
        assert_eq!(helper.status().state, ConnectionState::Connected);
        assert_eq!(helper.status().reconnect_failure_kind, None);
        assert_eq!(helper.status().since_unix, since);
        assert!(helper.session().unwrap().endpoints.has_request());
        assert!(helper.session().unwrap().running.is_some());
        assert_eq!(controls.spawns(), 1);
        assert_eq!(prepared.load(Ordering::Acquire), 0);
        assert_eq!(reverted.load(Ordering::Acquire), 0);
    }

    helper.supervise(now + 20 * SUPERVISOR_TICK);
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn engine_exit_without_auto_reconnect_still_fails_protected_during_network_loss() {
    let _lock = ROUTE_TEST_LOCK.lock().unwrap();
    set_route_script(20);
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let helper = helper.with_test_physical_interface(scripted_route);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.auto_reconnect = false;
    helper.connect(&request).expect("first protected connect");
    let now = Instant::now();

    for tick in 0..4 {
        helper.supervise(now + tick * SUPERVISOR_TICK);
        assert_eq!(helper.status().state, ConnectionState::Connected);
    }
    controls.kill();
    helper.supervise(now + 4 * SUPERVISOR_TICK);
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected {
            ref reason,
            failure_kind: None,
        } if reason == "sing-box outbound worker stopped"
    ));
    assert!(helper.session().unwrap().endpoints.request().is_none());
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 1);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn dns_stall_reuses_supervisor_retry_pipeline_and_cause() {
    for protected in [false, true] {
        let (helper, controls, prepared, reverted) = supervised_helper(protected);
        let mut request = connect_request();
        request.settings.kill_switch = protected;
        helper.connect(&request).expect("first connect");
        let since = helper.status().since_unix;
        controls.fail_next(1);
        signal_dns_stall(&helper);

        let now = Instant::now();
        helper.supervise(now);
        assert!(matches!(
            helper.status().state,
            ConnectionState::Reconnecting
        ));
        assert_eq!(helper.status().since_unix, since);
        assert_eq!(controls.spawns(), 2);
        let session = helper.session().expect("session");
        let pending = session.recovery.reconnect().expect("retry scheduled");
        assert_eq!(pending.cause, "dns stalled");
        assert_eq!(pending.failures, 1);
        assert!(session.running.is_none());
        drop(session);

        helper.supervise(now + Duration::from_secs(60));
        assert!(matches!(helper.status().state, ConnectionState::Connected));
        assert_eq!(helper.status().since_unix, since);
        assert_eq!(controls.spawns(), 3);
        assert_eq!(prepared.load(Ordering::Acquire), usize::from(protected) * 3);
        assert_eq!(reverted.load(Ordering::Acquire), 0);
        helper.supervise(now + Duration::from_secs(120));
        assert_eq!(controls.spawns(), 3, "old stall must not recur");
    }
}

#[test]
fn disabled_auto_reconnect_consumes_stall_but_stays_connected() {
    for protected in [false, true] {
        let (helper, controls, _, reverted) = supervised_helper(protected);
        let mut request = connect_request();
        request.settings.kill_switch = protected;
        request.settings.auto_reconnect = false;
        helper.connect(&request).expect("first connect");
        signal_dns_stall(&helper);

        helper.supervise(Instant::now());
        helper.supervise(Instant::now() + Duration::from_secs(60));
        assert!(matches!(helper.status().state, ConnectionState::Connected));
        assert!(helper.status().since_unix.is_some());
        assert_eq!(controls.spawns(), 1);
        assert_eq!(reverted.load(Ordering::Acquire), 0);
        assert!(
            !helper
                .session()
                .expect("session")
                .running
                .as_ref()
                .and_then(RunningEngine::watchdog)
                .expect("test watchdog")
                .take_stalled()
        );
    }
}

#[test]
fn dns_stall_reconnect_starts_a_fresh_watchdog_and_disconnect_cleans_up() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, controls, _, _) = supervised_helper_with_dns(false, Some(server.address()));
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).expect("first DNS-checked connect");
    assert_eq!(
        helper.session().expect("session").tunnel_dns(),
        Some(server.address())
    );
    assert!(
        helper
            .session()
            .expect("session")
            .running
            .as_ref()
            .is_some_and(RunningEngine::has_watchdog)
    );
    signal_dns_stall(&helper);

    helper.supervise(Instant::now());
    let session = helper.session().expect("session");
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(session.tunnel_dns(), Some(server.address()));
    assert!(
        !session
            .running
            .as_ref()
            .and_then(RunningEngine::watchdog)
            .expect("new watchdog")
            .take_stalled()
    );
    drop(session);
    assert_eq!(controls.spawns(), 2);

    helper.disconnect().expect("disconnect stops watchdog");
    let session = helper.session().expect("session");
    assert!(session.running.is_none());
    assert!(session.tunnel_dns().is_none());
    drop(session);
    helper.supervise(Instant::now() + Duration::from_secs(60));
    assert_eq!(controls.spawns(), 2);
}

#[test]
fn dns_lock_survives_engine_restarts() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, controls, prepared, reverted) =
        supervised_helper_with_dns(false, Some(server.address()));
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper
        .connect(&request)
        .expect("first connect with DNS lock");
    assert_eq!(
        helper.session().expect("session").protection.scope(),
        Some(ProtectionScope::DnsOnly)
    );

    controls.kill();
    helper.supervise(Instant::now());
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 1);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    assert_eq!(
        helper.session().expect("session").protection.scope(),
        Some(ProtectionScope::DnsOnly)
    );
}

#[test]
fn dns_lock_is_released_when_reconnects_are_exhausted() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, controls, prepared, reverted) =
        supervised_helper_with_dns(false, Some(server.address()));
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper
        .connect(&request)
        .expect("first connect with DNS lock");
    controls.fail_next(RECONNECT_ATTEMPTS as usize);
    controls.kill();
    let now = Instant::now();
    helper.supervise(now);
    assert!(matches!(
        helper.status().state,
        ConnectionState::Reconnecting
    ));
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    for attempt in 2..=RECONNECT_ATTEMPTS {
        helper.supervise(now + Duration::from_secs(u64::from(attempt) * 60));
    }

    assert!(matches!(
        helper.status().state,
        ConnectionState::Failed { .. }
    ));
    assert_eq!(
        prepared.load(Ordering::Acquire),
        RECONNECT_ATTEMPTS as usize
    );
    assert_eq!(reverted.load(Ordering::Acquire), 1);
    let session = helper.session().expect("session");
    assert!(!session.protection.is_active());
    assert!(session.running.is_none());
    assert!(session.tunnel_dns().is_none());
}

#[test]
fn dns_lock_is_released_when_auto_reconnect_is_off() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, controls, _, reverted) = supervised_helper_with_dns(false, Some(server.address()));
    let mut request = connect_request();
    request.settings.kill_switch = false;
    request.settings.auto_reconnect = false;
    helper
        .connect(&request)
        .expect("first connect with DNS lock");
    controls.kill();
    helper.supervise(Instant::now());

    assert!(matches!(
        helper.status().state,
        ConnectionState::Failed { .. }
    ));
    assert_eq!(reverted.load(Ordering::Acquire), 1);
    let session = helper.session().expect("session");
    assert!(!session.protection.is_active());
    assert!(session.running.is_none());
    assert!(session.tunnel_dns().is_none());
}

#[test]
fn disconnect_releases_dns_lock() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, _, _, reverted) = supervised_helper_with_dns(false, Some(server.address()));
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).expect("connect with DNS lock");
    helper.disconnect().expect("disconnect releases DNS lock");

    assert!(matches!(
        helper.status().state,
        ConnectionState::Disconnected
    ));
    assert_eq!(reverted.load(Ordering::Acquire), 1);
    assert!(!helper.session().expect("session").protection.is_active());
}

#[test]
fn disabled_reconnect_leaves_both_session_types_failed() {
    for protected in [false, true] {
        let (helper, controls, _, reverted) = supervised_helper(protected);
        let mut request = connect_request();
        request.settings.kill_switch = protected;
        request.settings.auto_reconnect = false;
        helper.connect(&request).expect("first connect");
        controls.kill();
        helper.supervise(Instant::now());
        if protected {
            assert!(matches!(
                helper.status().state,
                ConnectionState::FailedProtected { .. }
            ));
        } else {
            assert!(matches!(
                helper.status().state,
                ConnectionState::Failed { .. }
            ));
        }
        helper.supervise(Instant::now() + Duration::from_secs(60));
        assert_eq!(controls.spawns(), 1);
        assert_eq!(reverted.load(Ordering::Acquire), 0);
    }
}

#[test]
fn supervisor_backs_off_and_gives_up_after_five_failures() {
    for protected in [false, true] {
        let (helper, controls, prepared, reverted) = supervised_helper(protected);
        let mut request = connect_request();
        request.settings.kill_switch = protected;
        helper.connect(&request).expect("first connect");
        controls.fail_next(RECONNECT_ATTEMPTS as usize);
        controls.kill();
        let now = Instant::now();
        helper.supervise(now);
        assert!(matches!(
            helper.status().state,
            ConnectionState::Reconnecting
        ));
        assert_eq!(controls.spawns(), 2);
        helper.supervise(now);
        assert_eq!(controls.spawns(), 2, "backoff prevents immediate retry");

        for attempt in 2..=RECONNECT_ATTEMPTS {
            helper.supervise(now + Duration::from_secs(u64::from(attempt) * 60));
            assert_eq!(controls.spawns(), (attempt + 1) as usize);
        }
        let status = helper.status();
        if protected {
            assert!(matches!(
                status.state,
                ConnectionState::FailedProtected { .. }
            ));
        } else {
            assert!(matches!(status.state, ConnectionState::Failed { .. }));
        }
        assert!(status.since_unix.is_none());
        assert!(
            helper
                .session()
                .expect("session")
                .endpoints
                .request()
                .is_none()
        );
        assert!(
            helper
                .session()
                .expect("session")
                .recovery
                .reconnect()
                .is_none()
        );
        assert_eq!(reverted.load(Ordering::Acquire), 0);
        if protected {
            assert_eq!(
                prepared.load(Ordering::Acquire),
                (RECONNECT_ATTEMPTS + 1) as usize
            );
            assert!(helper.session().expect("session").protection.is_active());
        }
        helper.supervise(now + Duration::from_secs(600));
        assert_eq!(controls.spawns(), (RECONNECT_ATTEMPTS + 1) as usize);
    }
}

#[test]
fn supervisor_delays_resume_reconnect_and_consumes_resume_flag() {
    let (helper, controls, _, _) = supervised_helper(false);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).expect("first connect");
    let now = Instant::now();
    helper.notify_resume();
    helper.supervise(now);
    assert!(matches!(
        helper.status().state,
        ConnectionState::Reconnecting
    ));
    assert_eq!(controls.spawns(), 1);
    helper.supervise(now + Duration::from_secs(3));
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(controls.spawns(), 2);
    helper.supervise(now + Duration::from_secs(10));
    assert_eq!(controls.spawns(), 2);
}

#[test]
fn disabled_reconnect_ignores_resume_while_engine_is_running() {
    let (helper, controls, _, _) = supervised_helper(false);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    request.settings.auto_reconnect = false;
    helper.connect(&request).expect("first connect");
    helper.notify_resume();
    helper.supervise(Instant::now());
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert!(!helper.resumed.load(Ordering::Acquire));
    assert_eq!(controls.spawns(), 1);
}

#[test]
fn supervisor_does_not_wait_for_a_busy_session() {
    let (helper, controls, _, _) = supervised_helper(false);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).expect("first connect");
    controls.kill();
    let session = helper.session().expect("hold session lock");
    helper.supervise(Instant::now());
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(controls.spawns(), 1);
    drop(session);
    helper.supervise(Instant::now());
    assert_eq!(controls.spawns(), 2);
}

#[test]
fn supervisor_ignores_resume_without_a_tunnel() {
    let (helper, controls, _, _) = supervised_helper(false);
    helper.notify_resume();
    helper.supervise(Instant::now());
    assert!(matches!(
        helper.status().state,
        ConnectionState::Disconnected
    ));
    assert!(!helper.resumed.load(Ordering::Acquire));
    assert_eq!(controls.spawns(), 0);
}

#[test]
fn disconnect_cancels_pending_reconnect() {
    let (helper, controls, _, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("first connect");
    controls.fail_next(1);
    controls.kill();
    let now = Instant::now();
    helper.supervise(now);
    assert!(matches!(
        helper.status().state,
        ConnectionState::Reconnecting
    ));

    helper.disconnect().expect("disconnect during backoff");
    helper.supervise(now + Duration::from_secs(60));
    assert!(matches!(
        helper.status().state,
        ConnectionState::Disconnected
    ));
    assert_eq!(controls.spawns(), 2);
    assert_eq!(reverted.load(Ordering::Acquire), 1);
}

#[test]
fn wall_clock_gap_detects_sleep_only_for_large_forward_jumps() {
    let now = SystemTime::now();
    assert!(slept(now, now + Duration::from_secs(31)));
    assert!(!slept(now, now + Duration::from_secs(1)));
    assert!(!slept(now, now - Duration::from_secs(31)));
}

#[test]
fn protected_reconnect_reuses_guard_and_cached_domain_endpoint() {
    let (helper, prepared, authorized, reverted) = protected_helper(Box::new(StubEngine));
    helper
        .connect(&protected_request())
        .expect("protected reconnect");

    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(prepared.load(Ordering::Acquire), 1);
    assert_eq!(authorized.load(Ordering::Acquire), 1);
    assert_eq!(reverted.load(Ordering::Acquire), 0);

    helper.disconnect().expect("disconnect");
    assert_eq!(reverted.load(Ordering::Acquire), 1);
}

#[test]
fn failed_protected_reconnect_does_not_revert_guard() {
    let (helper, prepared, _, reverted) = protected_helper(Box::new(ExitedEngine));
    helper
        .connect(&protected_request())
        .expect_err("new engine exits");

    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { .. }
    ));
    assert_eq!(prepared.load(Ordering::Acquire), 1);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    assert!(helper.session().expect("session").protection.is_active());
}

#[test]
fn protected_reconnect_to_other_domain_fails_without_dns_or_guard_release() {
    let (helper, prepared, _, reverted) = protected_helper(Box::new(StubEngine));
    let mut request = protected_request();
    request.node.server = "another.invalid".into();

    let error = helper.connect(&request).expect_err("different domain");
    assert_eq!(
        error.message,
        "cannot resolve a new server name while protection is active; use an IP address or the last connected server",
    );
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { .. }
    ));
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn protected_reconnect_cannot_disable_kill_switch() {
    let (helper, prepared, _, reverted) = protected_helper(Box::new(StubEngine));
    let mut request = protected_request();
    request.settings.kill_switch = false;

    helper
        .connect(&request)
        .expect_err("explicit disconnect required");
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { .. }
    ));
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn connect_from_connected_is_still_rejected() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    let request = connect_request();

    helper.connect(&request).expect("fresh connect");
    let error = helper.connect(&request).expect_err("already connected");
    assert_eq!(error.code, ErrorCode::InvalidState);
    assert!(matches!(helper.status().state, ConnectionState::Connected));
}

#[test]
fn disconnect_recovers_poisoned_session_and_releases_protection() {
    let reverted = Arc::new(AtomicUsize::new(0));
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    let helper = Arc::new(Helper::new(
        engines,
        Box::new(CountingRouting {
            reverted: Arc::clone(&reverted),
        }),
        VerboseGate::default(),
    ));
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper
        .connect(&request)
        .expect("protected connection starts");

    let panicking_helper = Arc::clone(&helper);
    let worker = thread::spawn(move || {
        let _session = panicking_helper.session.lock().unwrap();
        panic!("simulated session panic");
    });
    assert!(worker.join().is_err());
    assert_eq!(
        helper.connect(&request).unwrap_err().code,
        ErrorCode::Internal
    );

    helper.disconnect().expect("poisoned session is torn down");
    assert_eq!(reverted.load(Ordering::Acquire), 1);
    assert_eq!(helper.status(), Status::default());
    helper
        .connect(&request)
        .expect("a new connection is accepted");
    helper.disconnect().expect("new connection is torn down");
    assert_eq!(reverted.load(Ordering::Acquire), 2);
}

#[test]
fn protected_endpoint_requires_matching_cache_but_accepts_literal_ip() {
    let mut request = protected_request();
    assert!(protected_endpoint(&request.node, None).is_err());

    request.node.server = "198.51.100.7".into();
    assert_eq!(
        protected_endpoint(&request.node, None).expect("literal IP"),
        "198.51.100.7".parse::<IpAddr>().expect("IP"),
    );
}

#[test]
fn plain_vless_node_uses_xray_in_auto_mode() {
    let (helper, controls, runner, binaries, _, _) = xray_chain_helper();
    let mut vless = connect_request();
    vless.settings.kill_switch = true;
    vless.node.outbound = Outbound::Vless(VlessParams {
        uuid: "00000000-0000-0000-0000-000000000000".to_owned(),
        flow: None,
    });
    vless.node.stream.tls = rosetun_config::TlsMode::Tls(rosetun_config::TlsParams::default());

    helper.connect(&vless).unwrap();
    assert_eq!(binaries.lock().unwrap()[0].len(), 1);
    assert_eq!(
        *controls.events.lock().unwrap(),
        ["protect", "tunnel", "xray"]
    );
    assert_eq!(runner.starts.load(Ordering::Acquire), 1);
    assert!(helper.status().xray);
}

#[test]
fn xray_crash_keeps_protection_and_distinguishes_stopped_from_not_started() {
    let (helper, controls, runner, _, _, _) = xray_chain_helper();
    let request = reality_request();
    helper.connect(&request).unwrap();
    runner.kill();
    runner.fail_next.store(true, Ordering::Release);
    helper.supervise(Instant::now());
    assert_eq!(helper.status().state, ConnectionState::Reconnecting);
    assert!(helper.status().xray_stopped);
    assert_eq!(controls.spawns(), 0);
    assert!(helper.session().unwrap().protection.is_active());
    helper.supervise(Instant::now() + Duration::from_secs(3));
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert!(!helper.status().xray_stopped);

    helper.disconnect().unwrap();
    runner.fail_next.store(true, Ordering::Release);
    let error = helper.connect(&request).unwrap_err();
    assert_eq!(error.code, ErrorCode::XrayStartFailed);
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected {
            failure_kind: Some(rosetun_config::FailureKind::XrayStartFailed),
            ..
        }
    ));
    assert!(helper.session().unwrap().protection.is_active());
    helper.disconnect().unwrap();
}

#[test]
fn xray_stop_without_auto_reconnect_is_a_protected_failure() {
    let (helper, _, runner, _, _, _) = xray_chain_helper();
    let mut request = reality_request();
    request.settings.auto_reconnect = false;
    helper.connect(&request).unwrap();
    runner.kill();
    helper.supervise(Instant::now());
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected {
            failure_kind: Some(rosetun_config::FailureKind::XrayStopped),
            ..
        }
    ));
    assert!(helper.session().unwrap().running.is_none());
    assert!(helper.session().unwrap().protection.is_active());
    helper.disconnect().unwrap();
}

#[test]
fn fragmentation_sends_a_tls_node_through_xray_and_reports_it() {
    let (helper, _, runner, _, _, _) = xray_chain_helper();
    helper.connect(&fragmenting(tls_request())).unwrap();
    let status = helper.status();
    assert!(status.xray && status.fragmented && status.fragment_requested);
    let config = runner.last_config();
    assert!(config.contains(r#""protocol": "freedom""#));
    assert!(config.contains(r#""packets": "tlshello""#));
    assert!(!config.contains(r#""interface""#));
    helper.disconnect().unwrap();
    assert!(!helper.status().fragmented);
}

#[test]
fn a_hysteria2_node_connects_without_xray_or_fragmentation() {
    let (helper, _, runner, binaries, _, _) = xray_chain_helper();
    helper.connect(&fragmenting(hysteria_request())).unwrap();
    let status = helper.status();
    assert_eq!(status.state, ConnectionState::Connected);
    assert!(!status.xray);
    assert!(!status.fragmented);
    assert!(status.fragment_requested);
    assert_eq!(runner.starts.load(Ordering::Acquire), 0);
    assert_eq!(binaries.lock().unwrap()[0].len(), 1);
}

#[test]
fn fragmentation_with_xray_off_connects_without_it() {
    let (helper, _, runner, _, _, _) = xray_chain_helper();
    let mut request = fragmenting(tls_request());
    request.settings.xray = rosetun_config::XrayUse::Off;
    helper.connect(&request).unwrap();
    let status = helper.status();
    assert_eq!(status.state, ConnectionState::Connected);
    assert!(!status.xray && !status.fragmented && status.fragment_requested);
    assert_eq!(runner.starts.load(Ordering::Acquire), 0);
}

#[test]
fn temporary_rules_are_empty_without_a_session() {
    let (helper, _, _, _) = supervised_helper(true);
    assert!(helper.temporary_rules().unwrap().is_empty());
}

#[test]
fn reconnect_replaces_the_engine_under_the_guard_without_teardown() {
    let (helper, controls) = ordered_helper();
    let request = killswitch_request(false);
    helper.connect(&request).unwrap();
    let since = helper.status().since_unix;
    controls.events.lock().unwrap().clear();

    helper.reconnect().unwrap();

    assert_eq!(
        *controls.events.lock().unwrap(),
        ["sing-box"],
        "soft reconnect restarts only the proxy worker without touching TUN or protection"
    );
    let status = helper.status();
    assert!(matches!(status.state, ConnectionState::Connected));
    assert_eq!(status.since_unix, since);
    assert_eq!(
        helper.session().unwrap().endpoints.request(),
        Some(&request),
        "the same session goes on"
    );

    controls.events.lock().unwrap().clear();
    helper.disconnect().unwrap();
    assert_eq!(*controls.events.lock().unwrap(), ["prepare", "revert"]);
}

#[test]
fn reconnect_without_a_running_engine_starts_it_whole() {
    let (helper, controls) = ordered_helper();
    helper.connect(&killswitch_request(false)).unwrap();
    helper.session().unwrap().stop_engine().unwrap();
    assert_eq!(helper.status().state, ConnectionState::Connected);
    controls.events.lock().unwrap().clear();

    helper.reconnect().unwrap();

    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert!(helper.session().unwrap().running.is_some());
    assert!(controls.events.lock().unwrap().contains(&"sing-box"));
}

#[test]
fn reconnect_is_refused_unless_connected() {
    let (helper, controls) = ordered_helper();
    assert_eq!(
        helper.reconnect().unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert!(controls.events.lock().unwrap().is_empty());

    helper.connect(&killswitch_request(false)).unwrap();
    controls.events.lock().unwrap().clear();
    helper.with_status(|status| status.state = ConnectionState::Reconnecting);
    assert_eq!(
        helper.reconnect().unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert!(controls.events.lock().unwrap().is_empty());
}

#[test]
fn reconnect_answers_busy_while_the_session_is_held() {
    let (helper, controls) = ordered_helper();
    helper.connect(&killswitch_request(false)).unwrap();
    controls.events.lock().unwrap().clear();
    let session = helper.session().expect("session");
    assert_eq!(helper.reconnect().unwrap_err().code, ErrorCode::Busy);
    drop(session);
    assert!(controls.events.lock().unwrap().is_empty());
}

#[test]
fn reconnect_follows_the_rights_of_disconnect() {
    let (helper, controls) = ordered_helper();
    helper.connect(&killswitch_request(false)).unwrap();
    controls.events.lock().unwrap().clear();

    let other = Caller::fake(b"another-account", false);
    assert_eq!(
        helper.reconnect_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert!(controls.events.lock().unwrap().is_empty());

    let administrator = Caller::fake(b"an-administrator", true);
    helper.reconnect_as(&administrator).unwrap();
    assert_eq!(controls.spawns(), 2);
}

#[test]
fn a_failed_reconnect_without_retries_keeps_the_guard_and_blocks() {
    let (helper, controls) = ordered_helper();
    helper.connect(&killswitch_request(false)).unwrap();
    controls.events.lock().unwrap().clear();
    controls.fail_next(1);

    assert!(helper.reconnect().is_err());

    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { .. }
    ));
    let events = controls.events.lock().unwrap();
    assert!(!events.contains(&"revert"), "{events:?}");
    assert!(helper.session().unwrap().protection.is_active());
}

#[test]
fn a_failed_reconnect_with_retries_stays_reconnecting_under_the_guard() {
    let (helper, controls) = ordered_helper();
    helper.connect(&killswitch_request(true)).unwrap();
    controls.events.lock().unwrap().clear();
    controls.fail_next(1);

    assert!(helper.reconnect().is_err());

    assert!(matches!(
        helper.status().state,
        ConnectionState::Reconnecting
    ));
    assert!(!controls.events.lock().unwrap().contains(&"revert"));
    let session = helper.session().unwrap();
    assert!(session.protection.is_active());
    assert_eq!(
        session.recovery.reconnect().map(|retry| retry.cause),
        Some("reconnect failed")
    );
}

#[test]
fn apply_requires_a_connected_and_unlocked_session() {
    let (helper, controls, _, _) = supervised_helper(false);
    let request = connect_request();
    assert_eq!(
        helper.apply(&request).unwrap_err().code,
        ErrorCode::InvalidState
    );
    let session = helper.session().expect("session");
    assert_eq!(helper.apply(&request).unwrap_err().code, ErrorCode::Busy);
    drop(session);
    assert_eq!(controls.spawns(), 0);
}

#[test]
fn apply_identical_request_does_not_restart_the_engine() {
    let (helper, controls, _, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let since = helper.status().since_unix;

    helper.apply(&request).expect("no changes");
    assert_eq!(controls.spawns(), 1);
    assert_eq!(helper.status().since_unix, since);
}

#[test]
fn apply_rejects_each_protection_change_without_a_restart() {
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let mut changes = Vec::new();
    let mut engine = request.clone();
    engine.settings.engine = EngineKind::Xray;
    changes.push(engine);
    let mut tun = request.clone();
    tun.settings.tun.name = "other-tun".to_owned();
    changes.push(tun);
    let mut kill_switch = request.clone();
    kill_switch.settings.kill_switch = false;
    changes.push(kill_switch);
    let mut allow_lan = request.clone();
    allow_lan.settings.allow_lan = true;
    changes.push(allow_lan);

    for changed in changes {
        assert!(apply::needs_reconnect(&request, &changed));
        let error = helper.apply(&changed).expect_err("reconnect required");
        assert_eq!(error.code, ErrorCode::InvalidState);
        assert_eq!(error.message, "reconnect to change protection settings");
        assert_eq!(
            helper.session().unwrap().endpoints.request(),
            Some(&request)
        );
    }
    assert!(!apply::needs_reconnect(&request, &request));
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn apply_rejects_private_network_changes_while_lan_is_enabled() {
    let (helper, controls, _, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.allow_lan = true;
    request.settings.private_networks = false;
    helper.connect(&request).unwrap();
    let mut changed = request.clone();
    changed.settings.private_networks = true;

    assert!(!apply::can_soft_reconnect(&request, &changed));
    let error = helper.apply(&changed).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidState);
    assert_eq!(
        helper.session().unwrap().endpoints.request(),
        Some(&request)
    );
    assert_eq!(controls.spawns(), 1);
}

#[test]
fn apply_metadata_only_updates_supervisor_without_restarting() {
    let (helper, controls, prepared, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.auto_reconnect = false;
    helper.connect(&request).expect("connect");
    let mut changed = request.clone();
    changed.settings.autostart = !request.settings.autostart;
    helper.apply(&changed).expect("update autostart");
    assert_eq!(controls.spawns(), 1);
    assert_eq!(
        helper.session().unwrap().endpoints.request(),
        Some(&changed)
    );

    changed.settings.auto_reconnect = true;
    helper.apply(&changed).expect("update auto-reconnect");
    assert_eq!(controls.spawns(), 1);
    assert_eq!(
        helper.session().unwrap().endpoints.request(),
        Some(&changed)
    );
    controls.kill();
    helper.supervise(Instant::now());
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 2);
    assert!(matches!(helper.status().state, ConnectionState::Connected));
}

#[test]
fn apply_rules_stays_under_the_guard_and_supervisor_uses_new_rules() {
    let (helper, controls, prepared, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let changed = request_with_new_rules(&request);
    let since = helper.status().since_unix;

    helper.apply(&changed).expect("apply rules");
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(helper.status().since_unix, since);
    assert_eq!(controls.spawns(), 1);
    assert_eq!(prepared.load(Ordering::Acquire), 0);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    assert_eq!(
        helper.session().unwrap().endpoints.request(),
        Some(&changed)
    );

    controls.kill();
    helper.supervise(Instant::now());
    assert_eq!(controls.spawns(), 2);
    assert_eq!(prepared.load(Ordering::Acquire), 2);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    assert_eq!(
        helper.session().unwrap().endpoints.request(),
        Some(&changed)
    );
}

#[test]
fn application_rules_are_applied_without_restarting_the_outbound_worker() {
    let (helper, controls, _, reverted) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let with_program = request_with_a_rule_by_program(&request);
    helper.apply(&with_program).expect("rule by program added");
    assert_eq!(
        helper.session().unwrap().endpoints.request(),
        Some(&with_program)
    );
    helper.apply(&request).expect("rule by program removed");
    assert_eq!(
        *controls.rights.lock().unwrap(),
        [EngineRights::OutboundWorker]
    );
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    assert!(helper.session().unwrap().protection.is_active());
    assert_eq!(helper.status().state, ConnectionState::Connected);
}

#[test]
fn a_restart_by_the_supervisor_keeps_outbound_worker_rights() {
    let (helper, controls, _, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let request = request_with_a_rule_by_program(&request);
    helper.connect(&request).expect("connect");

    controls.kill();
    helper.supervise(Instant::now());

    assert_eq!(
        *controls.rights.lock().unwrap(),
        [EngineRights::OutboundWorker, EngineRights::OutboundWorker]
    );
}

#[test]
fn a_temporary_application_rule_keeps_outbound_worker_rights() {
    let (helper, controls, _, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");

    let mut changed = request.clone();
    changed.temporary_rules = request_with_a_rule_by_program(&request).rule_set.rules;
    helper.apply(&changed).expect("temporary rule added");

    assert_eq!(
        controls.rights.lock().unwrap().last(),
        Some(&EngineRights::OutboundWorker)
    );
}

#[test]
fn reconnect_with_applies_kill_switch_and_soft_reconnect_eligibility() {
    let (helper, _, _, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).expect("connect");

    let mut with_kill_switch = request.clone();
    with_kill_switch.settings.kill_switch = true;
    assert!(apply::can_soft_reconnect(&request, &with_kill_switch));

    let mut with_allow_lan = request.clone();
    with_allow_lan.settings.allow_lan = !request.settings.allow_lan;
    assert!(!apply::can_soft_reconnect(&request, &with_allow_lan));

    let mut with_tun = request.clone();
    with_tun.settings.tun.mtu = 1400;
    assert!(!apply::can_soft_reconnect(&request, &with_tun));

    helper
        .reconnect_with(&with_kill_switch)
        .expect("reconnect_with applies kill_switch");
    assert_eq!(helper.status().state, ConnectionState::Connected);
}

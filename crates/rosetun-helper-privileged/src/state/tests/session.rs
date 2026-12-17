use super::*;

#[test]
fn invalid_proxy_apply_is_rejected_before_the_running_session_changes() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).unwrap();
    let mut invalid = request.clone();
    invalid.node.outbound = Outbound::Socks5(Default::default());
    invalid.node.stream.tls = rosetun_config::TlsMode::Tls(Default::default());
    assert_eq!(
        helper.apply_as(&test_caller(), &invalid).unwrap_err().code,
        ErrorCode::InvalidRequest
    );
    assert_eq!(helper.session().unwrap().request.as_ref(), Some(&request));
    assert_eq!(helper.status().state, ConnectionState::Connected);
}

#[test]
fn resolved_https_proxy_keeps_the_original_certificate_name() {
    let mut node = connect_request().node;
    node.server = "proxy.example.com".into();
    node.outbound = Outbound::Http(Default::default());
    node.stream = rosetun_config::StreamSettings {
        tls: rosetun_config::TlsMode::Tls(Default::default()),
        ..Default::default()
    };
    let resolved = node_with_endpoint(&node, "2001:db8::1".parse().unwrap());
    assert_eq!(resolved.server, "2001:db8::1");
    let rosetun_config::TlsMode::Tls(tls) = resolved.stream.tls else {
        panic!()
    };
    assert_eq!(tls.sni.as_deref(), Some("proxy.example.com"));
    assert!(!tls.allow_insecure);
}

#[test]
fn startup_hint_extends_only_slow_tunnel_deadline() {
    assert_eq!(
        startup_timeout(rosetun_engine::StartupHints::default(), false),
        Duration::from_secs(15)
    );
    assert_eq!(
        startup_timeout(
            rosetun_engine::StartupHints {
                slow_tunnel_creation: true,
                ..Default::default()
            },
            false
        ),
        Duration::from_secs(45)
    );
}

#[test]
fn a_cold_start_gets_the_slow_start_deadline() {
    assert_eq!(
        startup_timeout(rosetun_engine::StartupHints::default(), true),
        Duration::from_secs(45)
    );
}

#[test]
fn only_windows_tun_post_start_progress_extends_a_warm_start() {
    let hints = rosetun_engine::StartupHints {
        tunnel_created: true,
        ..Default::default()
    };
    assert_eq!(
        startup_timeout(hints, false),
        Duration::from_secs(if cfg!(windows) { 45 } else { 15 })
    );
    assert_eq!(
        startup_timeout(rosetun_engine::StartupHints::default(), false),
        Duration::from_secs(15)
    );
}

#[test]
fn tunnel_creation_alone_never_completes_readiness_and_can_be_cancelled() {
    #[derive(Debug)]
    struct PostStartProcess;

    impl EngineProcess for PostStartProcess {
        fn is_running(&mut self) -> Result<bool, EngineError> {
            Ok(true)
        }

        fn is_ready(&mut self) -> Result<bool, EngineError> {
            Ok(false)
        }

        fn stop(&mut self) -> Result<(), EngineError> {
            Ok(())
        }

        fn startup_hints(&self) -> rosetun_engine::StartupHints {
            rosetun_engine::StartupHints {
                tunnel_created: true,
                ..Default::default()
            }
        }
    }

    let error = wait_for_engine_ready_from(
        &mut PostStartProcess,
        Instant::now() - Duration::from_secs(46),
        false,
        &AtomicBool::new(false),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::EngineNotReady);
    assert!(
        error
            .message
            .contains(if cfg!(windows) { "45" } else { "15" })
    );
    let error = wait_for_engine_ready_from(
        &mut PostStartProcess,
        Instant::now(),
        false,
        &AtomicBool::new(true),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Cancelled);
}

#[test]
fn the_first_engine_start_is_cold_and_clears_it_on_success() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    assert!(helper.session().unwrap().cold_start);
    let mut request = connect_request();
    request.settings.kill_switch = false;

    helper.connect(&request).expect("connect succeeds");
    assert!(!helper.session().unwrap().cold_start);

    helper.disconnect().unwrap();
    helper.connect(&request).expect("connect succeeds again");
    assert!(!helper.session().unwrap().cold_start);
    helper.disconnect().unwrap();
}

#[test]
fn a_failed_first_engine_start_clears_the_cold_start_too() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ExitedEngine));
    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    let mut request = connect_request();
    request.settings.kill_switch = false;

    helper
        .connect(&request)
        .expect_err("an exited process cannot complete startup readiness");
    assert!(!helper.session().unwrap().cold_start);
}

#[test]
fn a_connect_refused_before_the_engine_starts_stays_cold() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    let mut request = connect_request();
    request.settings.tun.name.clear();
    helper.connect(&request).expect_err("invalid tunnel name");
    assert!(helper.session().unwrap().cold_start);
}

#[test]
fn previous_adapter_waits_until_it_disappears() {
    let mut calls = 0;
    wait_for_previous_adapter(
        "test-tun",
        Duration::from_secs(1),
        Duration::from_millis(1),
        |_| {
            calls += 1;
            Ok(calls < 3)
        },
    )
    .unwrap();
    assert_eq!(calls, 3);
}

#[test]
fn previous_adapter_wait_has_a_deadline() {
    let started = Instant::now();
    let result = wait_for_previous_adapter(
        "test-tun",
        Duration::from_millis(5),
        Duration::from_millis(1),
        |_| Ok(true),
    );
    assert!(result.is_ok(), "start after the adapter removal deadline");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn previous_adapter_lookup_errors_do_not_block_startup() {
    wait_for_previous_adapter(
        "test-tun",
        Duration::from_secs(1),
        Duration::from_millis(1),
        |_| Err(std::io::Error::other("test lookup failure")),
    )
    .unwrap();
}

#[test]
fn a_connection_seen_in_one_poll_is_closed_by_the_next_while_the_list_is_read() {
    let mut book = ConnectionBook::default();
    book.watch(Instant::now());
    let (monitor, polls, book) = start_recorded_monitor(book);

    let deadline = Instant::now() + Duration::from_secs(5);
    let closed = loop {
        let (_, closed) = book.lock().expect("test book mutex").snapshot();
        if !closed.is_empty() {
            break closed;
        }
        assert!(
            Instant::now() < deadline,
            "the short connection never closed"
        );
        thread::sleep(Duration::from_millis(10));
    };
    let seen = polls.lock().expect("test polls mutex").clone();
    monitor.stop();

    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].host, "example.com");
    assert!(seen.iter().all(|(_, connections)| *connections));
    let gap = seen[1].0.saturating_duration_since(seen[0].0);
    assert!(
        gap < TRAFFIC_POLL_INTERVAL,
        "polled {gap:?} apart while read"
    );
}

#[test]
fn opening_the_connection_list_shortens_the_pending_idle_poll() {
    let (monitor, polls, book) = start_recorded_monitor(ConnectionBook::default());
    let first = wait_for_polls(&polls, 1);
    assert!(!first[0].1);
    book.lock().unwrap().watch(Instant::now());
    let seen = wait_for_polls(&polls, 2);
    monitor.stop();
    assert!(seen[1].1);
    let gap = seen[1].0.saturating_duration_since(seen[0].0);
    assert!(gap < TRAFFIC_POLL_INTERVAL - MONITOR_TICK, "gap {gap:?}");
}

#[test]
fn without_a_reader_the_engine_is_polled_once_a_second() {
    let (monitor, polls, _book) = start_recorded_monitor(ConnectionBook::default());
    let seen = wait_for_polls(&polls, 2);
    monitor.stop();

    assert!(seen.iter().all(|(_, connections)| !*connections));
    let gap = seen[1].0.saturating_duration_since(seen[0].0);
    assert!(
        gap >= TRAFFIC_POLL_INTERVAL - MONITOR_TICK,
        "polled {gap:?} apart without a reader"
    );
}

#[test]
fn rates_handle_elapsed_time_resets_and_zero_interval() {
    let instant = Instant::now();
    let first = (
        TrafficTotals {
            up: 500,
            down: 900,
            ..TrafficTotals::default()
        },
        instant,
    );
    let later = instant + Duration::from_millis(500);
    assert_eq!(
        rates(
            first,
            (
                TrafficTotals {
                    up: 1500,
                    down: 1900,
                    ..TrafficTotals::default()
                },
                later
            )
        ),
        (2000, 2000)
    );
    assert_eq!(
        rates(
            first,
            (
                TrafficTotals {
                    up: 100,
                    down: 200,
                    ..TrafficTotals::default()
                },
                later
            )
        ),
        (0, 0)
    );
    assert_eq!(
        rates(
            first,
            (
                TrafficTotals {
                    up: 1500,
                    down: 1900,
                    ..TrafficTotals::default()
                },
                instant
            )
        ),
        (0, 0)
    );
}

#[test]
fn the_owner_closes_a_connection_and_an_unknown_id_is_not_an_error() {
    let (helper, _) = closing_helper();
    let owner = Caller::fake(b"owner", false);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect_as(&owner, &request).expect("owner connects");

    helper
        .close_connection_as(&owner, "connection")
        .expect("owner closes");
    helper
        .close_connection_as(&owner, "gone")
        .expect("an id that already closed");
    helper.disconnect_as(&owner).expect("owner disconnects");
}

#[test]
fn session_inputs_belong_to_the_connected_account() {
    let (helper, _) = closing_helper();
    let owner = Caller::fake(b"owner", false);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect_as(&owner, &request).unwrap();
    let inputs = helper.session_inputs_as(&owner).unwrap();
    assert_eq!(inputs.settings, request.settings);
    assert_eq!(inputs.temporary_rules, request.temporary_rules);
    for caller in [Caller::fake(b"other", false), Caller::fake(b"admin", true)] {
        assert_eq!(
            helper.session_inputs_as(&caller).unwrap_err().code,
            ErrorCode::AccessDenied
        );
    }
    helper.disconnect_as(&owner).unwrap();
    assert_eq!(
        helper.session_inputs_as(&owner).unwrap_err().code,
        ErrorCode::InvalidState
    );
}

#[test]
fn only_the_session_owner_closes_connections() {
    let (helper, closed) = closing_helper();
    let owner = Caller::fake(b"owner", false);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect_as(&owner, &request).expect("owner connects");

    for caller in [
        &Caller::fake(b"other", false),
        &Caller::fake(b"admin", true),
    ] {
        assert_eq!(
            helper
                .close_connection_as(caller, "connection")
                .unwrap_err()
                .code,
            ErrorCode::AccessDenied
        );
    }
    assert!(closed.lock().expect("closed").is_empty());
    helper.disconnect_as(&owner).expect("owner disconnects");
}

#[test]
fn closing_without_a_session_reads_like_the_list_and_sends_nothing() {
    let (helper, closed) = closing_helper();
    let owner = test_caller();
    assert_eq!(
        helper.connections_as(&owner).expect("no session"),
        (Vec::new(), Vec::new())
    );
    helper
        .close_connection_as(&owner, "connection")
        .expect("nothing to close");

    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).expect("connect");
    helper.disconnect().expect("disconnect");
    helper
        .close_connection_as(&owner, "connection")
        .expect("nothing to close after a disconnect");
    assert!(closed.lock().expect("closed").is_empty());
}

#[test]
fn an_empty_or_long_connection_id_is_refused() {
    let (helper, _) = closing_helper();
    let owner = test_caller();
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).expect("connect");

    for id in [
        String::new(),
        "a".repeat(rosetun_engine::MAX_CONNECTION_ID_CHARS + 1),
    ] {
        assert_eq!(
            helper.close_connection_as(&owner, &id).unwrap_err().code,
            ErrorCode::InvalidRequest
        );
    }
    helper
        .close_connection_as(&owner, &"a".repeat(rosetun_engine::MAX_CONNECTION_ID_CHARS))
        .expect("the longest id is accepted");
    helper.disconnect().expect("disconnect");
}

#[test]
fn only_the_session_owner_reads_connections() {
    let asked = Arc::new(AtomicUsize::new(0));
    let helper = connections_helper(&asked);
    let owner = Caller::fake(b"owner", false);
    let other = Caller::fake(b"other", false);
    let admin = Caller::fake(b"admin", true);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect_as(&owner, &request).expect("owner connects");

    for caller in [&other, &admin] {
        assert_eq!(
            helper.connections_as(caller).unwrap_err().code,
            ErrorCode::AccessDenied
        );
    }
    assert_eq!(
        asked.load(Ordering::Acquire),
        0,
        "a denied read does not start collecting"
    );
    assert!(helper.connections_as(&owner).is_ok());
    helper.disconnect_as(&owner).expect("owner disconnects");
}

#[test]
fn verbose_log_is_passed_to_engine_and_closed_on_disconnect_or_expiry() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    let gate = VerboseGate::default();
    let helper = Helper::new(engines, Box::new(UnusedRouting), gate.clone());
    let mut request = connect_request();
    request.settings.kill_switch = false;
    request.settings.verbose_log_until = Some(now_unix() + 60);

    helper.connect(&request).expect("verbose connect");
    assert!(gate.is_open(now_unix()));
    helper.disconnect().expect("disconnect closes verbose log");
    assert!(!gate.is_open(now_unix()));

    request.settings.verbose_log_until = Some(now_unix().saturating_sub(1));
    helper.connect(&request).expect("expired verbose connect");
    assert!(!gate.is_open(now_unix()));
}

#[test]
fn fresh_connect_waits_for_dns_with_and_without_kill_switch() {
    use super::dns::test_support::{Behavior, Server};

    for kill_switch in [false, true] {
        let server = Server::new(Behavior::Noerror);
        let stopped = Arc::new(AtomicUsize::new(0));
        let reverted = Arc::new(AtomicUsize::new(0));
        let mut engines = EngineRegistry::new();
        engines.register(Box::new(DnsEngine {
            server: Some(server.address()),
            stopped: Arc::clone(&stopped),
        }));

        let routing: Box<dyn RoutingBackend> = Box::new(CountingRouting {
            reverted: Arc::clone(&reverted),
        });
        let helper = Helper::new(engines, routing, VerboseGate::default());
        shorten_dns_timeouts(&helper);

        let mut request = connect_request();
        request.settings.kill_switch = kill_switch;
        helper.connect(&request).expect("DNS responds");

        assert!(matches!(helper.status().state, ConnectionState::Connected));
        assert_eq!(stopped.load(Ordering::Acquire), 0);
        assert_eq!(reverted.load(Ordering::Acquire), 0);
        assert!(helper.session().expect("session").last_endpoint.is_some());
        assert_eq!(
            helper.session().expect("session").tunnel_dns,
            Some(server.address())
        );
        assert!(helper.session().expect("session").watchdog.is_some());
        assert_eq!(
            helper.session().expect("session").protection.scope(),
            Some(if kill_switch {
                ProtectionScope::AllTraffic
            } else {
                ProtectionScope::DnsOnly
            }),
        );
    }
}

#[test]
fn fresh_dns_timeout_stops_workers_and_retains_the_kill_switch() {
    use super::dns::test_support::{Behavior, Server};

    for kill_switch in [false, true] {
        let server = Server::new(Behavior::Silent);
        let stopped = Arc::new(AtomicUsize::new(0));
        let reverted = Arc::new(AtomicUsize::new(0));
        let mut engines = EngineRegistry::new();
        engines.register(Box::new(DnsEngine {
            server: Some(server.address()),
            stopped: Arc::clone(&stopped),
        }));

        let helper = Helper::new(
            engines,
            Box::new(CountingRouting {
                reverted: Arc::clone(&reverted),
            }),
            VerboseGate::default(),
        );
        shorten_dns_timeouts(&helper);

        let mut request = connect_request();
        request.settings.kill_switch = kill_switch;
        let error = helper.connect(&request).expect_err("DNS is silent");

        assert_eq!(error.code, ErrorCode::DnsTimeout);
        assert!(error.message.contains("last: timeout"));
        match helper.status().state {
            ConnectionState::FailedProtected { reason, .. } if kill_switch => {
                assert_eq!(reason, error.message);
            }
            ConnectionState::Failed { reason, .. } if !kill_switch => {
                assert_eq!(reason, error.message);
            }
            state => panic!("unexpected failure state: {state:?}"),
        }
        assert_eq!(stopped.load(Ordering::Acquire), 1);
        assert_eq!(reverted.load(Ordering::Acquire), usize::from(!kill_switch));

        let session = helper.session().expect("session");
        assert_eq!(session.protection.is_active(), kill_switch);
        assert!(session.proxy_session.is_none());
        assert!(session.last_endpoint.is_none());
        assert!(session.tunnel_dns.is_none());
        assert!(session.watchdog.is_none());
    }
}

#[test]
fn dns_lock_failure_does_not_block_connect() {
    use super::dns::test_support::{Behavior, Server};

    for kill_switch in [false, true] {
        let server = Server::new(Behavior::Noerror);
        let stopped = Arc::new(AtomicUsize::new(0));
        let mut engines = EngineRegistry::new();
        engines.register(Box::new(DnsEngine {
            server: Some(server.address()),
            stopped: Arc::clone(&stopped),
        }));
        let helper = Helper::new(engines, Box::new(FailingRouting), VerboseGate::default());
        shorten_dns_timeouts(&helper);
        let mut request = connect_request();
        request.settings.kill_switch = kill_switch;

        if kill_switch {
            let error = helper
                .connect(&request)
                .expect_err("kill switch cannot be skipped");
            assert_eq!(error.code, ErrorCode::RoutingFailed);
            assert!(matches!(
                helper.status().state,
                ConnectionState::Failed { .. }
            ));
            assert!(helper.session().expect("session").watchdog.is_none());
        } else {
            helper
                .connect(&request)
                .expect("DNS lock failure is optional");
            assert!(matches!(helper.status().state, ConnectionState::Connected));
            let session = helper.session().expect("session");
            assert!(!session.protection.is_active());
            assert_eq!(session.tunnel_dns, Some(server.address()));
            assert!(session.watchdog.is_some());
            assert_eq!(stopped.load(Ordering::Acquire), 0);
        }
    }
}

#[test]
fn dns_lock_is_dropped_when_the_tunnel_cannot_be_authorized() {
    use super::dns::test_support::{Behavior, Server};

    for kill_switch in [false, true] {
        let server = Server::new(Behavior::Noerror);
        let stopped = Arc::new(AtomicUsize::new(0));
        let reverted = Arc::new(AtomicUsize::new(0));
        let mut engines = EngineRegistry::new();
        engines.register(Box::new(DnsEngine {
            server: Some(server.address()),
            stopped: Arc::clone(&stopped),
        }));
        let helper = Helper::new(
            engines,
            Box::new(RejectingTunnelRouting {
                reverted: Arc::clone(&reverted),
            }),
            VerboseGate::default(),
        );
        shorten_dns_timeouts(&helper);
        let mut request = connect_request();
        request.settings.kill_switch = kill_switch;

        if kill_switch {
            let error = helper
                .connect(&request)
                .expect_err("kill switch cannot be skipped");
            assert_eq!(error.code, ErrorCode::RoutingFailed);
            assert!(matches!(
                helper.status().state,
                ConnectionState::FailedProtected { .. }
            ));
            assert!(helper.session().expect("session").protection.is_active());
        } else {
            helper.connect(&request).expect("DNS lock is optional");
            assert!(matches!(helper.status().state, ConnectionState::Connected));
            let session = helper.session().expect("session");
            assert!(!session.protection.is_active());
            assert_eq!(session.tunnel_dns, Some(server.address()));
        }
        assert_eq!(reverted.load(Ordering::Acquire), usize::from(!kill_switch));
    }
}

#[test]
fn protected_dns_timeout_stops_engine_but_retains_guard_and_cache() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Silent);
    let stopped = Arc::new(AtomicUsize::new(0));
    let (helper, prepared, authorized, reverted) = protected_helper(Box::new(DnsEngine {
        server: Some(server.address()),
        stopped: Arc::clone(&stopped),
    }));
    shorten_dns_timeouts(&helper);

    let error = helper
        .connect(&protected_request())
        .expect_err("DNS is silent");

    assert_eq!(error.code, ErrorCode::DnsTimeout);
    assert!(error.message.contains("last: timeout"));
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { ref reason, .. } if reason == &error.message
    ));
    assert_eq!(prepared.load(Ordering::Acquire), 2);
    assert_eq!(authorized.load(Ordering::Acquire), 1);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
    assert_eq!(stopped.load(Ordering::Acquire), 1);

    let session = helper.session().expect("session");
    assert!(session.protection.is_active());
    assert!(session.proxy_session.is_none());
    assert!(session.tunnel_dns.is_none());
    assert!(session.watchdog.is_none());
    let cached = session.last_endpoint.as_ref().expect("retained cache");
    assert_eq!(cached.server, "cached.invalid");
    assert_eq!(
        cached.address,
        "203.0.113.10".parse::<IpAddr>().expect("cached address"),
    );
}

#[test]
fn backend_without_dns_server_connects_without_checking_dns() {
    let stopped = Arc::new(AtomicUsize::new(0));
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(DnsEngine {
        server: None,
        stopped: Arc::clone(&stopped),
    }));

    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    {
        let mut session = helper.session().expect("session");
        session.dns_timeout = Duration::ZERO;
        session.dns_attempt_timeout = Duration::ZERO;
    }

    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect(&request).expect("DNS check is skipped");

    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(stopped.load(Ordering::Acquire), 0);
    assert!(helper.session().expect("session").tunnel_dns.is_none());
    assert!(helper.session().expect("session").watchdog.is_none());
}

#[test]
fn status_answers_while_connect_holds_the_session() {
    let (entered, entered_rx) = channel();
    let (release_tx, release) = channel();
    let received_plan = Arc::new(Mutex::new(None));

    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));

    let helper = Arc::new(Helper::new(
        engines,
        Box::new(BlockingRouting {
            entered,
            release,
            received_plan: Arc::clone(&received_plan),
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

    let plan = received_plan
        .lock()
        .expect("test routing plan mutex is not poisoned")
        .clone()
        .expect("routing receives a protection plan");
    assert!(!plan.allow_lan);

    assert!(matches!(helper.status().state, ConnectionState::Connecting));

    release_tx.send(()).expect("release apply");
    worker
        .join()
        .expect("worker thread")
        .expect("connect succeeds");
    assert!(matches!(helper.status().state, ConnectionState::Connected));
}

#[test]
fn disconnect_cancels_while_a_second_connect_reports_busy() {
    let (entered, entered_rx) = channel();
    let (release_tx, release) = channel();
    let received_plan = Arc::new(Mutex::new(None));

    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));

    let helper = Arc::new(Helper::new(
        engines,
        Box::new(BlockingRouting {
            entered,
            release,
            received_plan,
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
    let error = helper
        .connect(&connect_request())
        .expect_err("session is held");
    assert_eq!(error.code, ErrorCode::Busy);
    helper
        .disconnect()
        .expect("disconnect accepts cancellation");

    release_tx.send(()).expect("release apply");
    assert_eq!(
        worker.join().expect("worker thread").unwrap_err().code,
        ErrorCode::Cancelled
    );
    assert_eq!(helper.status(), Status::default());
}

#[test]
fn session_owner_controls_connected_operations_and_releases_it_on_disconnect() {
    let helper = owned_helper();
    let owner = Caller::fake(b"owner", false);
    let other = Caller::fake(b"other", false);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    request.temporary_rules.push(temporary_rule());

    helper.connect_as(&owner, &request).expect("owner connects");
    assert_eq!(
        helper.temporary_rules_as(&owner).unwrap(),
        request.temporary_rules
    );
    helper.apply_as(&owner, &request).expect("owner applies");
    assert!(!matches!(
        helper.tunnel_delay_as(&owner, DelayMode::Full, None),
        Err(HelperError {
            code: ErrorCode::AccessDenied,
            ..
        })
    ));
    helper.disconnect_as(&owner).expect("owner disconnects");

    helper
        .connect_as(&other, &request)
        .expect("another account connects after disconnect");
    assert_eq!(
        helper.disconnect_as(&owner).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    helper.disconnect_as(&other).expect("new owner disconnects");
}

#[test]
fn diagnostic_log_is_only_available_to_the_last_session_owner() {
    let helper = owned_helper();
    let owner = Caller::fake(b"owner", false);
    let other = Caller::fake(b"other", false);
    let admin = Caller::fake(b"admin", true);
    assert_eq!(
        helper.diagnostic_log_as(&owner).unwrap_err().code,
        ErrorCode::AccessDenied
    );

    let mut request = connect_request();
    request.settings.kill_switch = false;
    helper.connect_as(&owner, &request).expect("owner connects");
    for caller in [&other, &admin] {
        assert_eq!(
            helper.diagnostic_log_as(caller).unwrap_err().code,
            ErrorCode::AccessDenied
        );
    }
    assert!(helper.diagnostic_log_as(&owner).is_ok());
    helper.disconnect_as(&owner).expect("owner disconnects");
    assert!(helper.diagnostic_log_as(&owner).is_ok());
    assert_eq!(
        helper.diagnostic_log_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );

    helper
        .connect_as(&other, &request)
        .expect("new owner connects");
    assert_eq!(
        helper.diagnostic_log_as(&owner).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    helper.disconnect_as(&other).expect("new owner disconnects");
}

#[test]
fn another_account_cannot_change_or_read_an_active_session() {
    let helper = owned_helper();
    let owner = Caller::fake(b"owner", false);
    let other = Caller::fake(b"other", false);
    let admin = Caller::fake(b"admin", true);
    let mut request = connect_request();
    request.settings.kill_switch = false;
    request.temporary_rules.push(temporary_rule());
    helper.connect_as(&owner, &request).expect("owner connects");

    for result in [
        helper.connect_as(&other, &request),
        helper.apply_as(&other, &request),
        helper.temporary_rules_as(&other).map(|_| ()),
        helper.session_exits_as(&other).map(|_| ()),
        helper
            .tunnel_delay_as(&other, DelayMode::Full, None)
            .map(|_| ()),
        helper.disconnect_as(&other),
    ] {
        assert_eq!(result.unwrap_err().code, ErrorCode::AccessDenied);
    }
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(
        helper.temporary_rules_as(&owner).unwrap(),
        request.temporary_rules
    );
    assert_eq!(
        helper.connect_as(&admin, &request).unwrap_err().code,
        ErrorCode::InvalidState
    );
    helper.apply_as(&admin, &request).expect("admin applies");
    assert_eq!(
        helper.temporary_rules_as(&admin).unwrap(),
        request.temporary_rules
    );
    assert!(!matches!(
        helper.tunnel_delay_as(&admin, DelayMode::Full, None),
        Err(HelperError {
            code: ErrorCode::AccessDenied,
            ..
        })
    ));
    helper.disconnect_as(&admin).expect("admin disconnects");
}

#[test]
fn another_account_cannot_cancel_a_connect_holding_the_session() {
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
    let owner = Caller::fake(b"owner", false);
    let other = Caller::fake(b"other", false);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    let worker = {
        let helper = Arc::clone(&helper);
        let caller = Caller::fake(b"owner", false);
        let request = request.clone();
        thread::spawn(move || helper.connect_as(&caller, &request))
    };
    entered_rx.recv().expect("connect holds the session");

    assert_eq!(
        helper.connect_as(&other, &request).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert_eq!(
        helper.disconnect_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert_eq!(
        helper.apply_as(&other, &request).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert_eq!(
        helper.temporary_rules_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert_eq!(
        helper
            .tunnel_delay_as(&other, DelayMode::Full, None)
            .unwrap_err()
            .code,
        ErrorCode::AccessDenied
    );
    assert!(!helper.cancelled.load(Ordering::Acquire));
    helper.disconnect_as(&owner).expect("owner cancels");
    release_tx.send(()).expect("release routing");
    assert_eq!(
        worker.join().unwrap().unwrap_err().code,
        ErrorCode::Cancelled
    );
    assert_eq!(helper.status(), Status::default());
}

#[test]
fn failed_connect_releases_owner_for_another_account() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    let helper = Helper::new(engines, Box::new(FailingRouting), VerboseGate::default());
    let owner = Caller::fake(b"owner", false);
    let other = Caller::fake(b"other", false);
    let mut request = connect_request();
    request.settings.kill_switch = true;

    assert_eq!(
        helper.connect_as(&owner, &request).unwrap_err().code,
        ErrorCode::RoutingFailed
    );
    assert!(matches!(
        helper.status().state,
        ConnectionState::Failed { .. }
    ));
    request.settings.kill_switch = false;
    helper
        .connect_as(&other, &request)
        .expect("new owner after failure");
    assert_eq!(
        helper.disconnect_as(&owner).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    helper.disconnect_as(&other).expect("new owner disconnects");
}

#[test]
fn administrator_takes_over_a_protected_session() {
    let (helper, _, _, _) = protected_helper(Box::new(StubEngine));
    let owner = Caller::fake(b"owner", false);
    let admin = Caller::fake(b"admin", true);
    *helper.owner.lock().unwrap() = Some(owner.account.clone());

    helper
        .connect_as(&admin, &protected_request())
        .expect("admin reconnects");
    assert_eq!(
        helper.disconnect_as(&owner).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    helper
        .disconnect_as(&admin)
        .expect("administrator disconnects");
}

#[test]
fn failed_protected_connect_keeps_the_previous_owner() {
    let (helper, _, _, _) = protected_helper(Box::new(ExitedEngine));
    let owner = Caller::fake(b"owner", false);
    let other = Caller::fake(b"other", false);
    let admin = Caller::fake(b"admin", true);
    *helper.owner.lock().unwrap() = Some(owner.account.clone());

    helper
        .connect_as(&admin, &protected_request())
        .expect_err("engine exits");
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { .. }
    ));
    assert_eq!(
        helper.disconnect_as(&other).unwrap_err().code,
        ErrorCode::AccessDenied
    );
    assert_eq!(*helper.owner.lock().unwrap(), Some(owner.account.clone()));
    assert!(helper.temporary_rules_as(&admin).is_ok());
    helper
        .disconnect_as(&owner)
        .expect("previous owner retains protected session");
}

#[test]
fn connect_without_kill_switch_does_not_use_routing_backend() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));

    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    let mut request = connect_request();
    request.settings.kill_switch = false;

    helper.connect(&request).expect("connect succeeds");

    let status = helper.status();
    assert!(matches!(status.state, ConnectionState::Connected));
    assert_eq!(status.node, Some(request.node.id));
    assert_eq!(status.traffic, Traffic::default());

    helper.disconnect().expect("disconnect succeeds");
    assert!(matches!(
        helper.status().state,
        ConnectionState::Disconnected
    ));
}

#[test]
fn connect_rejects_unsupported_rules_before_starting_the_engine() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(UnsupportedRuleEngine));

    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    let mut request = request_with_new_rules(&connect_request());
    request.rule_set.rules[0].matcher = RuleMatcher::IpCidr("invalid".into());
    let error = helper
        .connect(&request)
        .expect_err("unsupported rules reject the connection");

    assert_eq!(error.code, ErrorCode::UnsupportedRules);
    assert!(error.message.contains("invalid"));
    assert!(matches!(
        helper.status().state,
        ConnectionState::Failed { .. }
    ));
}

#[test]
fn kill_switch_rejects_an_unresolvable_vpn_endpoint_before_routing() {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));

    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    let mut request = connect_request();
    request.node.server = "invalid host name with spaces".to_owned();
    request.settings.kill_switch = true;

    let error = helper
        .connect(&request)
        .expect_err("an invalid VPN endpoint rejects the connection");

    assert_eq!(error.code, ErrorCode::ServerNameUnresolved);
    assert!(
        error
            .message
            .contains("failed to resolve the VPN server name")
    );
    assert!(!error.message.contains("invalid host name"));
    assert!(matches!(
        helper.status().state,
        ConnectionState::Failed {
            failure_kind: Some(rosetun_config::FailureKind::ServerNameUnresolved),
            ..
        }
    ));
}

#[test]
fn kill_switch_authorizes_the_native_tunnel_before_spawning_the_worker() {
    let (spawned, spawn_observed) = channel();
    let (authorized, authorized_rx) = channel();

    let mut engines = EngineRegistry::new();
    engines.register(Box::new(SpawnSignalingEngine { spawned }));

    let helper = Helper::new(
        engines,
        Box::new(AuthorizingRouting {
            spawned: Some(spawn_observed),
            authorized,
        }),
        VerboseGate::default(),
    );
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.tun.name = "rosetun-test".to_owned();
    request.settings.tun.ipv4 = "172.29.10.1/30".to_owned();

    helper
        .connect(&request)
        .expect("the native tunnel is authorized");

    assert_eq!(
        authorized_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("helper authorizes the tunnel before spawn"),
        TunnelInterface {
            alias: "rosetun-test".to_owned(),
            ipv4: "172.29.10.1".parse().expect("valid test IPv4"),
        }
    );
    assert!(matches!(helper.status().state, ConnectionState::Connected));
}

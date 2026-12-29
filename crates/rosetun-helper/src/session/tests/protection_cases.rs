use super::*;

#[test]
fn a_lock_that_goes_in_later_takes_the_reason_away() {
    let report = protection::SharedReport::default();
    let mut runtime = protection::ProtectionRuntime::new(Arc::clone(&report));
    runtime.record_shortfall(ProtectionShortfallCode::FirewallRefused);
    let mut backend = UnusedLockBackend;
    runtime
        .install(
            &mut backend,
            &RoutingPlan {
                proxy_application: None,
                scope: ProtectionScope::DnsOnly,
                allow_lan: false,
                lan: Default::default(),
                lockdown: false,
                shared_proxy: None,
            },
        )
        .unwrap();
    let state = report
        .lock()
        .unwrap()
        .state(lockdown::LockdownState::default());
    assert_eq!(state.shortfall, None);
    assert_eq!(state.installed, InstalledProtection::DnsLock);
}

#[test]
fn the_kill_switch_is_reported_and_outlives_the_service_only_on_linux() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, _controls, _prepared, _reverted) =
        supervised_helper_with_dns(true, Some(server.address()));
    shorten_dns_timeouts(&helper);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).unwrap();

    let protection = helper.status().protection;
    assert_eq!(protection.installed, InstalledProtection::KillSwitch);
    assert_eq!(protection.requested, RequestedProtection::KillSwitch);
    assert_eq!(protection.survives_service_crash, cfg!(target_os = "linux"));
    assert_eq!(protection.unmet(), None);
}

#[test]
fn lockdown_and_the_holds_are_reported_over_what_the_session_has() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let helper = dns_engine_helper(Box::new(FailingRouting), &server);
    helper.connect(&dns_lock_request()).unwrap();
    for (state, installed) in [
        (
            lockdown::LockdownState {
                enabled: true,
                ..Default::default()
            },
            InstalledProtection::Lockdown,
        ),
        (
            lockdown::LockdownState {
                enabled: true,
                upgrade_hold: true,
                ..Default::default()
            },
            InstalledProtection::HoldAfterUpgrade,
        ),
        (
            lockdown::LockdownState {
                enabled: true,
                upgrade_hold: true,
                hold_after_crash: true,
                ..Default::default()
            },
            InstalledProtection::HoldAfterCrash,
        ),
    ] {
        *helper.shared.lockdown.lock().unwrap() = state;
        let protection = helper.status().protection;
        assert_eq!(protection.installed, installed);
        assert!(protection.survives_service_crash, "{installed:?}");
        assert_eq!(protection.unmet(), None, "{installed:?}");
    }
    *helper.shared.lockdown.lock().unwrap() = lockdown::LockdownState::default();
}

#[test]
fn the_proxy_mode_without_a_kill_switch_asks_for_nothing_and_says_so() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, _controls, _prepared, _reverted) =
        supervised_helper_with_dns(false, Some(dns.address()));
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    helper.connect(&local_proxy_request(false)).unwrap();

    let protection = helper.status().protection;
    assert_eq!(protection.requested, RequestedProtection::None);
    assert_eq!(protection.installed, InstalledProtection::None);
    assert_eq!(protection.unmet(), None);
    assert_eq!(
        protection.connection_mode,
        Some(ConnectionMode::SystemProxy)
    );
}

#[test]
fn the_proxy_mode_with_a_kill_switch_reports_it() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, _controls, _prepared, _reverted) =
        supervised_helper_with_dns(true, Some(dns.address()));
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    helper.connect(&local_proxy_request(true)).unwrap();

    let protection = helper.status().protection;
    assert_eq!(protection.requested, RequestedProtection::KillSwitch);
    assert_eq!(protection.installed, InstalledProtection::KillSwitch);
    assert_eq!(
        protection.connection_mode,
        Some(ConnectionMode::SystemProxy)
    );
}

#[test]
fn the_rules_are_checked_at_most_every_two_seconds_also_without_a_session() {
    let intact = Some(rosetun_policy::ProtectionCheck::Intact);
    let (helper, checks) = checked_helper(&[intact, intact, intact]);
    let start = Instant::now();
    helper.supervise(start);
    helper.supervise(start + Duration::from_millis(500));
    helper.supervise(start + Duration::from_millis(1999));
    assert_eq!(checks.load(Ordering::SeqCst), 1);
    helper.supervise(start + Duration::from_secs(2));
    assert_eq!(checks.load(Ordering::SeqCst), 2);
}

#[test]
fn restored_rules_show_in_the_status_and_stay_there() {
    let (helper, _checks) = checked_helper(&[
        Some(rosetun_policy::ProtectionCheck::Restored),
        Some(rosetun_policy::ProtectionCheck::Intact),
    ]);
    assert_eq!(helper.status().protection.restored_unix, None);
    let start = Instant::now();
    helper.supervise(start);
    let restored = helper.status().protection.restored_unix;
    assert!(restored.is_some());
    helper.supervise(start + Duration::from_secs(2));
    assert_eq!(helper.status().protection.restored_unix, restored);
    assert!(!helper.status().protection.check_failed);
}

#[test]
fn rules_that_cannot_be_checked_show_in_the_status_until_they_can() {
    let (helper, _checks) = checked_helper(&[None, Some(rosetun_policy::ProtectionCheck::Intact)]);
    let start = Instant::now();
    helper.supervise(start);
    assert!(helper.status().protection.check_failed);
    helper.supervise(start + Duration::from_secs(2));
    assert!(!helper.status().protection.check_failed);
}

#[test]
fn enabling_lockdown_on_live_native_tun_keeps_helper_permit_and_uses_live_policy() {
    let helper = Helper::new(
        EngineRegistry::new(),
        Box::new(WholeLockdownRouting),
        VerboseGate::default(),
    );
    let caller = Caller::fake(b"admin", true);
    let mut request = connect_request();
    request.settings.connection_mode = ConnectionMode::Tun;
    request.settings.kill_switch = false;
    let updates = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&updates);
    {
        let mut session = helper.session().unwrap();
        session.endpoints.set_request(request);
        session.protection.install_for_test(
            RoutingGuard::new_with_live_policy(
                |_, _| panic!("enabling Lockdown must update live policy without discarding the tunnel"),
                move |plan, _| {
                    assert!(plan.lockdown);
                    assert!(
                        plan.proxy_application.is_some(),
                        "native TUN requires the helper application permit for direct traffic and DoH"
                    );
                    recorded.lock().unwrap().push(plan.scope);
                    Ok(())
                },
                |_| Ok(()),
                || Ok(()),
            ),
            ProtectionScope::DnsOnly,
        );
    }

    helper.set_lockdown_as(&caller, true, false, false).unwrap();

    assert!(helper.status().lockdown);
    assert_eq!(*updates.lock().unwrap(), [ProtectionScope::AllTraffic]);
    assert_eq!(
        helper.session().unwrap().protection.scope(),
        Some(ProtectionScope::AllTraffic)
    );
}

#[test]
fn disabling_lockdown_keeps_the_live_native_dns_lock_and_tunnel_permits() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let controls = Arc::new(EngineControls::default());
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
    }));
    let helper = Helper::new(
        engines,
        Box::new(WholeLockdownRouting),
        VerboseGate::default(),
    );
    shorten_dns_timeouts(&helper);
    helper.session().unwrap().hooks.test_local_dns = Some(server.address());
    let caller = Caller::fake(b"admin", true);
    helper.set_lockdown_as(&caller, true, false, false).unwrap();
    let mut request = connect_request();
    request.settings.connection_mode = ConnectionMode::Tun;
    request.settings.kill_switch = false;
    helper.connect_as(&caller, &request).unwrap();
    let scopes = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&scopes);
    {
        let mut session = helper.session().unwrap();
        session.protection.install_for_test(
            RoutingGuard::new_with_live_policy(
                |_, _| {
                    panic!(
                        "disabling Lockdown must update live policy without discarding the tunnel"
                    )
                },
                move |plan, _| {
                    assert!(!plan.lockdown);
                    assert!(
                        plan.proxy_application.is_some(),
                        "native TUN keeps the helper application permit in DnsOnly"
                    );
                    recorded.lock().unwrap().push(plan.scope);
                    Ok(())
                },
                |_| panic!("the running tunnel must stay authorized"),
                || Ok(()),
            ),
            ProtectionScope::AllTraffic,
        );
    }

    helper
        .set_lockdown_as(&caller, false, false, false)
        .unwrap();

    assert!(!helper.status().lockdown);
    assert_eq!(*scopes.lock().unwrap(), [ProtectionScope::DnsOnly]);
    assert_eq!(
        helper.session().unwrap().protection.scope(),
        Some(ProtectionScope::DnsOnly)
    );
}

#[test]
fn clients_at_once_do_not_block_each_other_and_leave_the_state_right() {
    use super::dns::test_support::{Behavior, Server};
    use std::sync::mpsc::RecvTimeoutError;

    const ATTEMPTS: usize = 40;
    let server = Server::new(Behavior::Noerror);
    let controls = Arc::new(EngineControls::default());
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
    }));
    let helper = Helper::new(
        engines,
        Box::new(WholeLockdownRouting),
        VerboseGate::default(),
    );
    shorten_dns_timeouts(&helper);
    helper.session().unwrap().hooks.test_local_dns = Some(server.address());
    let helper = Arc::new(helper);
    let owner = test_caller;
    let other = || Caller::fake(b"another-account", false);
    let admin = || Caller::fake(b"an-administrator", true);
    let mut request = connect_request();
    request.settings.kill_switch = true;

    let (finished, ended) = channel();
    let mut clients: Vec<Box<dyn FnOnce() + Send>> = Vec::new();
    {
        let (helper, caller, request) = (Arc::clone(&helper), owner(), request.clone());
        clients.push(Box::new(move || {
            run_client(ATTEMPTS, || helper.connect_as(&caller, &request));
        }));
    }
    {
        let (helper, caller, request) = (
            Arc::clone(&helper),
            other(),
            request_with_new_rules(&request),
        );
        clients.push(Box::new(move || {
            run_client(ATTEMPTS, || helper.apply_as(&caller, &request));
        }));
    }
    {
        let (helper, caller) = (Arc::clone(&helper), owner());
        clients.push(Box::new(move || {
            run_client(ATTEMPTS, || helper.reconnect_as(&caller));
        }));
    }
    {
        let (helper, caller) = (Arc::clone(&helper), admin());
        clients.push(Box::new(move || {
            let mut enabled = true;
            run_client(ATTEMPTS, || {
                let result = helper.set_lockdown_as(&caller, enabled, false, false);
                enabled = !enabled;
                result
            });
        }));
    }
    {
        let (helper, caller) = (Arc::clone(&helper), other());
        clients.push(Box::new(move || {
            run_client(ATTEMPTS, || helper.disconnect_as(&caller));
        }));
    }
    {
        let (helper, caller) = (Arc::clone(&helper), owner());
        clients.push(Box::new(move || {
            run_client(ATTEMPTS, || helper.disconnect_as(&caller));
        }));
    }
    {
        let helper = Arc::clone(&helper);
        clients.push(Box::new(move || {
            for _ in 0..ATTEMPTS {
                helper.supervise(Instant::now());
                let _ = helper.status();
                thread::sleep(Duration::from_millis(5));
            }
        }));
    }
    let count = clients.len();
    let handles = clients
        .into_iter()
        .map(|client| {
            let finished = Finished(finished.clone());
            thread::spawn(move || {
                // Told also by a client that panics, which `join` then reports:
                // only a client that never ends runs into the timeout.
                let _finished = finished;
                client();
            })
        })
        .collect::<Vec<_>>();
    for _ in 0..count {
        match ended.recv_timeout(Duration::from_secs(120)) {
            Ok(()) => {}
            Err(RecvTimeoutError::Timeout) => panic!("the clients are blocking each other"),
            Err(RecvTimeoutError::Disconnected) => unreachable!("this test keeps a sender"),
        }
    }
    for handle in handles {
        handle.join().unwrap();
    }

    // Whoever won, an administrator ends it, and nothing is left behind.
    let admin = admin();
    helper
        .disconnect_as(&admin)
        .expect("an administrator disconnects");
    helper
        .set_lockdown_as(&admin, false, false, false)
        .expect("an administrator turns Lockdown off");
    let status = helper.status();
    assert!(matches!(status.state, ConnectionState::Disconnected));
    assert_eq!(status.protection, ProtectionState::default());
    let session = helper.session().unwrap();
    assert!(!session.protection.is_active());
    assert!(session.running.is_none());
    assert!(session.endpoints.request().is_none());
    drop(session);
    assert!(controls.spawns() > 0, "no client got anywhere");
}

#[derive(Debug, Default)]
struct PermitLedger {
    active_ports: Mutex<Vec<u16>>,
    active_virtual: AtomicUsize,
    port_grants: AtomicUsize,
    virtual_grants: AtomicUsize,
}

#[derive(Debug)]
struct PermitTrackingLockdownRouting(Arc<PermitLedger>);

impl RoutingBackend for PermitTrackingLockdownRouting {
    fn name(&self) -> &'static str {
        "permit-tracking-lockdown"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        Ok(RoutingGuard::noop())
    }

    fn lockdown_status(&self) -> Result<rosetun_policy::LockdownStatus, RoutingError> {
        Ok(rosetun_policy::LockdownStatus::default())
    }

    fn enable_lockdown(
        &self,
        _lan: Option<&rosetun_policy::lan::LanAccess>,
        _apps: &LockdownApps,
    ) -> Result<rosetun_policy::LockdownStatus, RoutingError> {
        Ok(rosetun_policy::LockdownStatus {
            enabled: true,
            complete: true,
            ..Default::default()
        })
    }

    fn disable_lockdown(&self) -> Result<bool, RoutingError> {
        Ok(true)
    }

    fn permit_server_ports(&self, ports: &[u16]) -> Result<RoutingGuard, RoutingError> {
        self.0.port_grants.fetch_add(1, Ordering::AcqRel);
        *self.0.active_ports.lock().unwrap() = ports.to_vec();
        let ledger = Arc::clone(&self.0);
        Ok(RoutingGuard::new(move || {
            ledger.active_ports.lock().unwrap().clear();
            Ok(())
        }))
    }

    fn permit_virtual_networks(
        &self,
        _tunnel: &TunnelInterface,
    ) -> Result<RoutingGuard, RoutingError> {
        self.0.virtual_grants.fetch_add(1, Ordering::AcqRel);
        self.0.active_virtual.fetch_add(1, Ordering::AcqRel);
        let ledger = Arc::clone(&self.0);
        Ok(RoutingGuard::new(move || {
            ledger.active_virtual.fetch_sub(1, Ordering::AcqRel);
            Ok(())
        }))
    }
}

fn lockdown_permit_test_helper() -> (
    Helper,
    Arc<EngineControls>,
    Arc<PermitLedger>,
    dns::test_support::Server,
) {
    use dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let controls = Arc::new(EngineControls::default());
    let ledger = Arc::new(PermitLedger::default());
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
    }));
    let helper = Helper::new(
        engines,
        Box::new(PermitTrackingLockdownRouting(Arc::clone(&ledger))),
        VerboseGate::default(),
    );
    shorten_dns_timeouts(&helper);
    helper.session().unwrap().hooks.test_local_dns = Some(server.address());
    (helper, controls, ledger, server)
}

#[test]
fn temporary_lockdown_permits_survive_in_session_reconnects_and_close_while_offline() {
    let (helper, controls, ledger, _dns) = lockdown_permit_test_helper();
    let admin = Caller::fake(b"admin", true);
    helper.set_lockdown_as(&admin, true, false, false).unwrap();

    let mut request = connect_request();
    request.settings.connection_mode = ConnectionMode::Tun;
    request.settings.tun.auto_route = true;
    helper.connect_as(&admin, &request).unwrap();

    helper.set_server_ports_as(&admin, &[25565]).unwrap();
    helper.set_virtual_networks_as(&admin, true).unwrap();
    assert_eq!(helper.status().server_ports, [25565]);
    assert!(helper.status().virtual_networks);
    assert_eq!(*ledger.active_ports.lock().unwrap(), [25565]);
    assert_eq!(ledger.active_virtual.load(Ordering::Acquire), 1);

    // A failed first supervisor retry drops the live guards while the tunnel is down;
    // the successful retry restores both against the reconnected session.
    let now = Instant::now();
    controls.fail_next(1);
    controls.kill();
    helper.supervise(now);
    assert!(matches!(
        helper.status().state,
        ConnectionState::Reconnecting
    ));
    assert!(ledger.active_ports.lock().unwrap().is_empty());
    assert_eq!(ledger.active_virtual.load(Ordering::Acquire), 0);
    assert!(helper.status().server_ports.is_empty());
    assert!(!helper.status().virtual_networks);

    helper.supervise(now + Duration::from_secs(3));
    assert!(matches!(helper.status().state, ConnectionState::Connected));
    assert_eq!(helper.status().server_ports, [25565]);
    assert!(helper.status().virtual_networks);
    assert_eq!(*ledger.active_ports.lock().unwrap(), [25565]);
    assert_eq!(ledger.active_virtual.load(Ordering::Acquire), 1);
    assert_eq!(ledger.port_grants.load(Ordering::Acquire), 2);
    assert_eq!(ledger.virtual_grants.load(Ordering::Acquire), 2);

    // A full client reconnect (changed LAN policy) keeps both permits; switching
    // to manual TUN routes retires virtual networks while keeping server ports.
    let mut lan_changed = request.clone();
    lan_changed.settings.allow_lan = !request.settings.allow_lan;
    helper.reconnect_with_as(&admin, &lan_changed).unwrap();
    assert_eq!(helper.status().server_ports, [25565]);
    assert!(helper.status().virtual_networks);
    assert_eq!(ledger.port_grants.load(Ordering::Acquire), 3);
    assert_eq!(ledger.virtual_grants.load(Ordering::Acquire), 3);

    let mut manual_routes = lan_changed;
    manual_routes.settings.tun.auto_route = false;
    helper.reconnect_with_as(&admin, &manual_routes).unwrap();
    assert_eq!(helper.status().server_ports, [25565]);
    assert!(!helper.status().virtual_networks);
    assert_eq!(*ledger.active_ports.lock().unwrap(), [25565]);
    assert_eq!(ledger.active_virtual.load(Ordering::Acquire), 0);

    // Explicit disconnect revokes the session permits so the next connect starts clean.
    helper.disconnect_as(&admin).unwrap();
    assert!(ledger.active_ports.lock().unwrap().is_empty());
    assert!(helper.status().server_ports.is_empty());

    helper.connect_as(&admin, &request).unwrap();
    assert!(helper.status().server_ports.is_empty());
    assert!(!helper.status().virtual_networks);
    assert!(ledger.active_ports.lock().unwrap().is_empty());
    assert_eq!(ledger.active_virtual.load(Ordering::Acquire), 0);
}

#[test]
fn temporary_lockdown_permits_do_not_outlive_terminal_failures_or_lockdown_disable() {
    let (helper, controls, ledger, _dns) = lockdown_permit_test_helper();
    let admin = Caller::fake(b"admin", true);
    helper.set_lockdown_as(&admin, true, false, false).unwrap();

    let mut request = connect_request();
    request.settings.connection_mode = ConnectionMode::Tun;
    request.settings.tun.auto_route = true;
    request.settings.auto_reconnect = false;
    helper.connect_as(&admin, &request).unwrap();

    helper.set_server_ports_as(&admin, &[25565]).unwrap();
    helper.set_virtual_networks_as(&admin, true).unwrap();

    controls.kill();
    helper.supervise(Instant::now());
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { .. }
    ));
    assert!(ledger.active_ports.lock().unwrap().is_empty());
    assert_eq!(ledger.active_virtual.load(Ordering::Acquire), 0);

    // Connecting again from FailedProtected begins a new session without old temporary permits.
    helper.connect_as(&admin, &request).unwrap();
    assert!(helper.status().server_ports.is_empty());
    assert!(!helper.status().virtual_networks);

    helper.set_server_ports_as(&admin, &[25565]).unwrap();
    helper.set_virtual_networks_as(&admin, true).unwrap();
    helper.set_lockdown_as(&admin, false, false, false).unwrap();
    assert!(helper.status().server_ports.is_empty());
    assert!(!helper.status().virtual_networks);
    assert!(ledger.active_ports.lock().unwrap().is_empty());
    assert_eq!(ledger.active_virtual.load(Ordering::Acquire), 0);
}

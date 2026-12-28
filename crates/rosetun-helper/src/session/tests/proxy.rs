use super::*;

#[test]
fn an_xray_only_proxy_session_skips_singbox_and_closes_the_proxy_when_xray_exits() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, controls, runner, _, _, reverted) = xray_chain_helper();
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    let mut request = reality_request();
    let local = local_proxy_request(true);
    request.settings.connection_mode = local.settings.connection_mode;
    request.settings.local_proxy = local.settings.local_proxy;
    request.settings.auto_reconnect = false;
    helper.connect(&request).unwrap();
    assert_eq!(controls.spawns.load(Ordering::Acquire), 0);
    assert_eq!(runner.endpoint_count.load(Ordering::Acquire), 1);
    assert!(!runner.last_config().contains("sockopt"));
    runner.kill();
    helper.supervise(Instant::now());
    assert!(matches!(
        helper.status().state,
        ConnectionState::FailedProtected { .. }
    ));
    assert!(helper.session().unwrap().running.dataplane.is_none());
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

#[test]
fn the_proxy_mode_checks_the_session_through_its_dns_listener() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Silent);
    let (helper, _controls) = ordered_helper();
    shorten_dns_timeouts(&helper);
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    let error = helper
        .connect(&local_proxy_request(false))
        .expect_err("nothing answers");
    assert_eq!(error.code, ErrorCode::DnsTimeout);
    assert!(matches!(
        helper.status().state,
        ConnectionState::Failed { .. }
    ));
}

#[test]
fn native_tun_without_kill_switch_uses_dns_lock_scope_for_listener_permits() {
    let scope = protection::protection_scope(StartMode::Fresh, false, true, false, false, false);
    assert_eq!(scope, Some(ProtectionScope::DnsOnly));
}

#[test]
fn proxy_auto_falls_back_to_singbox_for_optional_xray_nodes_when_xray_is_missing() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, controls) = ordered_helper();
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    let mut request = local_proxy_request(false);
    request.settings.xray = rosetun_config::XrayUse::Auto;
    helper
        .connect(&request)
        .expect("Trojan in auto falls back to sing-box when Xray is unavailable");
    assert_eq!(controls.spawns.load(Ordering::Acquire), 1);
    helper.disconnect().unwrap();

    let mut reality = reality_request();
    reality.settings.connection_mode = ConnectionMode::SystemProxy;
    reality.settings.local_proxy.port = free_local_port();
    reality.settings.kill_switch = false;
    reality.settings.auto_reconnect = false;
    let error = helper
        .connect(&reality)
        .expect_err("VLESS+REALITY still requires Xray");
    assert_eq!(error.code, ErrorCode::XrayStartFailed);
}

#[test]
fn a_taken_proxy_port_fails_before_the_engine_and_protection() {
    let holder = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let (helper, controls) = ordered_helper();
    let mut request = local_proxy_request(true);
    request.settings.local_proxy.port = holder.local_addr().unwrap().port();

    let error = helper.connect(&request).expect_err("the port is taken");

    assert_eq!(error.code, ErrorCode::LocalProxyPortBusy);
    assert_eq!(
        error.local_proxy_port(),
        Some(request.settings.local_proxy.port)
    );
    assert_eq!(controls.spawns.load(Ordering::SeqCst), 0);
    assert!(controls.events.lock().unwrap().is_empty());
    assert!(matches!(
        helper.status().state,
        ConnectionState::Failed {
            failure_kind: Some(rosetun_config::FailureKind::LocalProxyPortBusy { port }),
            ..
        } if port == request.settings.local_proxy.port
    ));
}

#[test]
fn a_proxy_port_below_the_allowed_range_is_refused() {
    let (helper, controls) = ordered_helper();
    let mut request = local_proxy_request(false);
    request.settings.local_proxy.port = 80;
    let error = helper.connect(&request).expect_err("refused");
    assert_eq!(error.code, ErrorCode::InvalidRequest);
    assert_eq!(controls.spawns.load(Ordering::SeqCst), 0);
}

#[test]
fn changing_the_mode_keeps_the_kill_switch_standing() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, controls) = ordered_helper();
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    let mut request = killswitch_request(false);
    helper.connect(&request).unwrap();
    controls.events.lock().unwrap().clear();

    request.settings.connection_mode = ConnectionMode::SystemProxy;
    request.settings.local_proxy.port = free_local_port();
    request.settings.xray = rosetun_config::XrayUse::Off;
    helper.apply(&request).expect("TUN to the proxy");
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(
        helper.status().running_local_proxy(),
        Some(request.settings.local_proxy.port)
    );

    request.settings.connection_mode = ConnectionMode::Tun;
    helper.apply(&request).expect("the proxy back to TUN");
    assert_eq!(helper.status().running_local_proxy(), None);

    let events = controls.events.lock().unwrap().clone();
    assert!(!events.contains(&"revert"), "never open: {events:?}");
    assert!(!events.contains(&"protect"), "the same guard: {events:?}");
    assert_eq!(
        events.iter().filter(|event| **event == "prepare").count(),
        4,
        "{events:?}"
    );
    assert_eq!(
        events.iter().filter(|event| **event == "tunnel").count(),
        1,
        "only the way back has an adapter: {events:?}"
    );
}

#[test]
fn changing_to_the_proxy_without_a_kill_switch_drops_the_dns_lock() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, _controls, _prepared, reverted) =
        supervised_helper_with_dns(false, Some(dns.address()));
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    let mut request = connect_request();
    request.settings.kill_switch = false;
    request.settings.auto_reconnect = false;
    helper.connect(&request).unwrap();
    assert_eq!(reverted.load(Ordering::SeqCst), 0);

    request.settings.connection_mode = ConnectionMode::SystemProxy;
    request.settings.local_proxy.port = free_local_port();
    request.settings.xray = rosetun_config::XrayUse::Off;
    helper.apply(&request).expect("TUN to the proxy");

    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(reverted.load(Ordering::SeqCst), 1);
    assert!(!helper.session().unwrap().protection.is_active());

    request.settings.connection_mode = ConnectionMode::Tun;
    helper.apply(&request).expect("the proxy back to TUN");
    assert!(
        helper.session().unwrap().protection.is_active(),
        "the lock is back"
    );
}

#[test]
fn a_failed_change_to_the_proxy_brings_the_session_back() {
    use super::dns::test_support::{Behavior, Server};

    let holder = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let dns = Server::new(Behavior::Noerror);
    let (helper, _controls, _prepared, _reverted) =
        supervised_helper_with_dns(false, Some(dns.address()));
    let mut request = connect_request();
    request.settings.kill_switch = false;
    request.settings.auto_reconnect = false;
    helper.connect(&request).unwrap();

    let mut next = request.clone();
    next.settings.connection_mode = ConnectionMode::SystemProxy;
    next.settings.local_proxy.port = holder.local_addr().unwrap().port();
    let error = helper.apply(&next).expect_err("the port is taken");

    assert_eq!(error.code, ErrorCode::LocalProxyPortBusy);
    assert_eq!(helper.status().state, ConnectionState::Connected);
    assert_eq!(helper.status().running_local_proxy(), None);
    assert!(helper.session().unwrap().protection.is_active());
}

#[test]
fn a_new_server_name_in_the_proxy_mode_is_asked_of_the_engine() {
    use super::dns::test_support::{Behavior, Server};

    let dns = Server::new(Behavior::Noerror);
    let (helper, _controls) = ordered_helper();
    helper.session().unwrap().hooks.test_local_dns = Some(dns.address());
    helper.connect(&local_proxy_request(true)).unwrap();
    assert_eq!(
        helper.session().unwrap().engine_lookup(),
        NameLookup::Engine(dns.address())
    );
    helper.disconnect().unwrap();

    let (helper, _controls) = ordered_helper();
    helper.connect(&killswitch_request(false)).unwrap();
    assert_eq!(
        helper.session().unwrap().engine_lookup(),
        NameLookup::System
    );
}

#[test]
fn a_shared_proxy_reads_the_networks_without_local_network_and_follows_them() {
    use super::dns::test_support::{Behavior, Server};

    static SCANS: AtomicUsize = AtomicUsize::new(0);

    let dns = Server::new(Behavior::Noerror);
    let (helper, _controls) = ordered_helper();
    {
        let mut session = helper.session().unwrap();
        session.hooks.test_local_dns = Some(dns.address());
        session.lan.scan = |_| panic!("not read until sharing is on");
    }
    helper.connect(&local_proxy_request(false)).unwrap();
    assert!(!helper.session().unwrap().local_network_changed());
    helper.disconnect().unwrap();

    {
        let mut session = helper.session().unwrap();
        session.lan.scan = |_| {
            SCANS.fetch_add(1, Ordering::SeqCst);
            Ok(rosetun_policy::lan::SegmentScan::default())
        };
    }
    let mut request = local_proxy_request(true);
    request.settings.local_proxy.share_on_lan = true;
    helper.connect(&request).unwrap();
    let after_connect = SCANS.load(Ordering::SeqCst);
    assert!(after_connect > 0);
    assert!(!helper.session().unwrap().local_network_changed());
    assert!(SCANS.load(Ordering::SeqCst) > after_connect);
}

#[test]
fn a_shared_proxy_follows_the_addresses_it_listens_on() {
    use super::dns::test_support::{Behavior, Server};

    fn first() -> Vec<IpAddr> {
        vec!["127.0.0.2".parse().unwrap()]
    }
    fn second() -> Vec<IpAddr> {
        vec!["127.0.0.3".parse().unwrap()]
    }

    let dns = Server::new(Behavior::Noerror);
    let (helper, _controls) = ordered_helper();
    {
        let mut session = helper.session().unwrap();
        session.hooks.test_local_dns = Some(dns.address());
        session.hooks.shared_proxy_addresses = first;
    }
    let mut request = local_proxy_request(true);
    request.settings.local_proxy.share_on_lan = true;
    helper.connect(&request).unwrap();

    let mut session = helper.session().unwrap();
    assert!(!session.local_network_changed(), "the same addresses");
    session.hooks.shared_proxy_addresses = second;
    assert!(!session.local_network_changed());
    assert!(!session.local_network_changed());
    assert!(
        session.local_network_changed(),
        "the third equal read counts"
    );
}

#[test]
fn the_scope_of_the_proxy_mode_follows_the_kill_switch_and_sharing() {
    use crate::session::protection::protection_scope;
    use rosetun_policy::ProtectionScope;

    let scope = |kill_switch, lockdown, shared| {
        protection_scope(
            StartMode::ProtectedReconnect,
            kill_switch,
            true,
            lockdown,
            true,
            shared,
        )
    };
    assert_eq!(scope(true, false, false), Some(ProtectionScope::AllTraffic));
    assert_eq!(scope(true, false, true), Some(ProtectionScope::AllTraffic));
    assert_eq!(scope(false, true, false), Some(ProtectionScope::AllTraffic));
    assert_eq!(
        scope(false, false, false),
        None,
        "no DNS lock without an adapter"
    );
    assert_eq!(
        scope(false, false, true),
        cfg!(windows).then_some(ProtectionScope::SharedProxy)
    );
}

#[test]
fn sharing_under_lockdown_needs_its_local_network() {
    use super::local_proxy::{shared_port, sharing_allowed};
    use crate::session::lockdown::LockdownState;

    let mut settings = Settings {
        connection_mode: ConnectionMode::SystemProxy,
        ..Default::default()
    };
    settings.local_proxy.port = 20808;
    settings.local_proxy.share_on_lan = true;
    let off = LockdownState::default();
    let closed = LockdownState {
        enabled: true,
        ..LockdownState::default()
    };
    let open = LockdownState {
        enabled: true,
        allow_lan: true,
        ..LockdownState::default()
    };
    assert!(sharing_allowed(&off) && sharing_allowed(&open) && !sharing_allowed(&closed));
    assert_eq!(shared_port(&settings, &off), Some(20808));
    assert_eq!(shared_port(&settings, &open), Some(20808));
    assert_eq!(shared_port(&settings, &closed), None);
    settings.local_proxy.share_on_lan = false;
    assert_eq!(shared_port(&settings, &off), None);
    settings.local_proxy.share_on_lan = true;
    settings.connection_mode = ConnectionMode::Tun;
    assert_eq!(shared_port(&settings, &off), None);
}

#[test]
fn a_dns_lock_that_cannot_be_installed_is_reported_with_its_reason() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let helper = dns_engine_helper(Box::new(FailingRouting), &server);
    helper.connect(&dns_lock_request()).unwrap();

    let status = helper.status();
    assert!(matches!(status.state, ConnectionState::Connected));
    assert_eq!(status.protection.installed, InstalledProtection::None);
    assert_eq!(status.protection.requested, RequestedProtection::DnsLock);
    let unmet = status.protection.unmet().expect("the lock is missing");
    assert_eq!(unmet.code, ProtectionShortfallCode::FirewallUnavailable);
    assert_eq!(unmet.reason, unmet.code.reason());

    helper.disconnect().unwrap();
    assert_eq!(helper.status().protection, ProtectionState::default());
}

#[test]
fn a_refused_dns_lock_is_told_apart_and_its_reason_names_no_address() {
    let refused = protection::shortfall_of(&RoutingError::Route(
        "route to 203.0.113.1 refused".to_owned(),
    ));
    assert_eq!(refused, ProtectionShortfallCode::FirewallRefused);
    assert!(!refused.reason().contains("203.0.113.1"));
    assert_eq!(
        protection::shortfall_of(&RoutingError::Unavailable("no cgroup".to_owned())),
        ProtectionShortfallCode::FirewallUnavailable
    );
}

#[test]
fn a_dns_lock_that_cannot_permit_the_tunnel_is_reported_with_its_reason() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let helper = dns_engine_helper(
        Box::new(RejectingTunnelRouting {
            reverted: Arc::new(AtomicUsize::new(0)),
        }),
        &server,
    );
    helper.connect(&dns_lock_request()).unwrap();

    let protection = helper.status().protection;
    assert_eq!(protection.installed, InstalledProtection::None);
    assert_eq!(
        protection.unmet().expect("the lock is gone").code,
        ProtectionShortfallCode::TunnelNotPermitted
    );
}

#[test]
fn a_dns_lock_in_place_reports_no_shortfall() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let (helper, _controls, _prepared, _reverted) =
        supervised_helper_with_dns(false, Some(server.address()));
    shorten_dns_timeouts(&helper);
    helper.connect(&dns_lock_request()).unwrap();

    let protection = helper.status().protection;
    assert_eq!(protection.installed, InstalledProtection::DnsLock);
    assert_eq!(protection.requested, RequestedProtection::DnsLock);
    assert_eq!(protection.unmet(), None);
    assert!(!protection.survives_service_crash);
    assert_eq!(protection.connection_mode, Some(ConnectionMode::Tun));
}

#[test]
fn a_missing_lock_is_reported_through_an_engine_restart() {
    use super::dns::test_support::{Behavior, Server};

    let server = Server::new(Behavior::Noerror);
    let controls = Arc::new(EngineControls::default());
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
    }));
    let helper = Helper::new(engines, Box::new(FailingRouting), VerboseGate::default());
    shorten_dns_timeouts(&helper);
    helper.session().unwrap().hooks.test_local_dns = Some(server.address());
    let request = dns_lock_request();
    helper.connect(&request).unwrap();
    assert!(helper.status().protection.unmet().is_some());

    // What the status says while the new start has not got to the lock.
    helper
        .session()
        .unwrap()
        .protection
        .begin_attempt(&request.settings);
    assert!(helper.status().protection.unmet().is_some());

    controls.kill();
    helper.supervise(Instant::now());
    assert_eq!(controls.spawns(), 2);
    let status = helper.status();
    assert!(matches!(status.state, ConnectionState::Connected));
    assert_eq!(
        status.protection.unmet().expect("still missing").code,
        ProtectionShortfallCode::FirewallUnavailable
    );
}

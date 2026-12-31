use std::time::Duration;

#[test]
fn chain_support_is_checked_from_endpoints_and_settings() {
    let mut config = selected_config();
    config.subscriptions[0].nodes[0].outbound = Outbound::Http(Default::default());
    config.subscriptions[0].nodes[0].server = "192.0.2.1".into();
    let mut request = ConnectRequest::from_config(&config).unwrap();
    let node = request.node.clone();
    request.extra_nodes = vec![
        super::ExtraNode {
            exit: ExitId::new("a"),
            via: None,
            node: node.clone(),
            selection: request.selection.clone(),
        },
        super::ExtraNode {
            exit: ExitId::new("b"),
            via: Some(ExitId::new("a")),
            node,
            selection: request.selection.clone(),
        },
    ];
    assert!(request.validate_exit_chains().is_ok());
    request.extra_nodes[1].node.server = "b.invalid".into();
    assert_eq!(
        request.validate_exit_chains(),
        Err(ConnectRequestError::UnsupportedExitChain)
    );
    request.extra_nodes[1].node.server = "2001:db8::2".into();
    assert!(request.validate_exit_chains().is_ok());
    request.settings.tls_fragment.enabled = true;
    assert_eq!(
        request.validate_exit_chains(),
        Err(ConnectRequestError::UnsupportedExitChain)
    );
}

#[test]
fn a_first_hop_through_xray_is_accepted_only_where_sing_box_reaches_it() {
    let mut config = selected_config();
    config.subscriptions[0].nodes[0].outbound = Outbound::Http(Default::default());
    config.subscriptions[0].nodes[0].server = "198.51.100.2".into();
    let mut request = ConnectRequest::from_config(&config).unwrap();
    let mut first = request.node.clone();
    first.server = "192.0.2.1".into();
    first.outbound = Outbound::Vless(rosetun_config::VlessParams {
        uuid: "00000000-0000-0000-0000-000000000000".into(),
        flow: None,
    });
    first.stream.tls = rosetun_config::TlsMode::Reality(rosetun_config::RealityParams {
        sni: Some("example.com".into()),
        public_key: "test-public-key".into(),
        short_id: None,
        fingerprint: None,
        mldsa65_verify: None,
    });
    assert_eq!(request.settings.xray, rosetun_config::XrayUse::Auto);
    assert!(rosetun_config::uses_xray(&first, &request.settings));
    request.extra_nodes = vec![
        super::ExtraNode {
            exit: ExitId::new("a"),
            via: None,
            node: first,
            selection: request.selection.clone(),
        },
        super::ExtraNode {
            exit: ExitId::new("b"),
            via: Some(ExitId::new("a")),
            node: request.node.clone(),
            selection: request.selection.clone(),
        },
    ];
    assert!(request.validate_exit_chains().is_ok());

    let mut xray_engine = request.clone();
    xray_engine.settings.engine = EngineKind::Xray;
    let mut fragmented = request.clone();
    fragmented.settings.tls_fragment.enabled = true;
    let mut domain_b = request.clone();
    domain_b.extra_nodes[1].node.server = "b.example.com".into();
    for rejected in [xray_engine, fragmented, domain_b] {
        assert_eq!(
            rejected.validate_exit_chains(),
            Err(ConnectRequestError::UnsupportedExitChain)
        );
    }
}

fn selected_proxy_config() -> AppConfig {
    let mut config = selected_config();
    let first_sub_id = config.subscriptions[0].id.clone();
    let first_node_id = config.subscriptions[0].nodes[0].id.clone();
    let mut proxy_node = config.subscriptions[0].nodes[0].clone();
    proxy_node.id = NodeId::new("proxy-1");
    proxy_node.name = "Singapore".into();
    proxy_node.server = "198.51.100.2".into();
    proxy_node.port = 1080;
    proxy_node.outbound = Outbound::Socks5(Default::default());
    proxy_node.stream = StreamSettings::default();
    let proxy_sub_id = SubscriptionId::new("sub-proxy");
    let mut proxy_sub = config.subscriptions[0].clone();
    proxy_sub.id = proxy_sub_id.clone();
    proxy_sub.name = "Singapore".into();
    proxy_sub.nodes = vec![proxy_node];
    proxy_sub.via = Some(Selection {
        subscription: first_sub_id,
        node: first_node_id,
    });
    config.subscriptions.push(proxy_sub);
    config.active = Some(Selection {
        subscription: proxy_sub_id,
        node: NodeId::new("proxy-1"),
    });
    config
}

#[test]
fn an_exit_inherits_the_proxy_server_unless_it_selects_another_exit() {
    let mut config = selected_proxy_config();
    let proxy = config.active.take().unwrap();
    let parent = config.subscriptions[1].via.clone().unwrap();
    config.active = Some(parent.clone());
    let id = ExitId::new("proxy");
    config.exits.push(Exit {
        id: id.clone(),
        name: "Proxy".into(),
        via: None,
        target: ExitTarget::Node {
            selection: proxy.clone(),
            fallback: None,
        },
    });
    let rule = &mut config.rule_sets[0].rules[0];
    rule.target = RuleTarget::Exit;
    rule.exit = Some(id);
    let request = ConnectRequest::from_config(&config).unwrap();
    assert_eq!(request.extra_nodes.len(), 2);
    assert_eq!(request.extra_nodes[0].selection, proxy);
    assert_eq!(
        request.extra_nodes[0].via.as_ref(),
        Some(&request.extra_nodes[1].exit)
    );
    assert_eq!(request.extra_nodes[1].selection, parent);
    assert!(request.primary_via.is_none());

    config.subscriptions[1].via.as_mut().unwrap().node = NodeId::new("missing");
    assert!(matches!(
        ConnectRequest::from_config(&config),
        Err(ConnectRequestError::UnsupportedExitChain)
    ));

    let other = ExitId::new("other");
    config.exits[0].via = Some(other.clone());
    config.exits.push(Exit {
        id: other.clone(),
        name: "Other".into(),
        via: None,
        target: ExitTarget::Node {
            selection: parent.clone(),
            fallback: None,
        },
    });
    let request = ConnectRequest::from_config(&config).unwrap();
    assert_eq!(request.extra_nodes.len(), 2);
    assert_eq!(request.extra_nodes[0].via, Some(other));
    assert_eq!(request.extra_nodes[1].selection, parent);
    config.subscriptions[1].via = Some(parent);
    config.exits[0].via = None;
    config.active = Some(proxy);
    let request = ConnectRequest::from_config(&config).unwrap();
    assert!(request.primary_via.is_some());
    assert!(request.extra_nodes.is_empty());
    assert_eq!(request.rule_set.rules[0].target, RuleTarget::Proxy);
}

#[test]
fn a_proxy_with_an_inherited_path_cannot_be_a_third_hop() {
    let mut config = selected_proxy_config();
    let proxy = config.active.clone().unwrap();
    let parent = ExitId::new("parent");
    let child = ExitId::new("child");
    for (id, via) in [(parent.clone(), None), (child.clone(), Some(parent))] {
        config.exits.push(Exit {
            id,
            name: "Example".into(),
            target: ExitTarget::Node {
                selection: proxy.clone(),
                fallback: None,
            },
            via,
        });
    }
    config.rule_sets[0].rules[0].target = RuleTarget::Exit;
    config.rule_sets[0].rules[0].exit = Some(child);
    assert!(matches!(
        ConnectRequest::from_config(&config),
        Err(ConnectRequestError::UnsupportedExitChain)
    ));
}

#[test]
fn primary_via_is_built_from_subscription_and_validated() {
    let config = selected_proxy_config();

    let request = ConnectRequest::from_config(&config).unwrap();
    assert!(request.primary_via.is_some());
    assert!(request.validate_exit_chains().is_ok());

    let mut domain_proxy = request.clone();
    domain_proxy.node.server = "proxy.example.com".into();
    assert_eq!(
        domain_proxy.validate_exit_chains(),
        Err(ConnectRequestError::UnsupportedExitChain)
    );

    let mut fragmented = request.clone();
    fragmented.settings.tls_fragment.enabled = true;
    assert_eq!(
        fragmented.validate_exit_chains(),
        Err(ConnectRequestError::UnsupportedExitChain)
    );

    let mut non_proxy = request.clone();
    non_proxy.node.outbound = Outbound::Vless(rosetun_config::VlessParams {
        uuid: "00000000-0000-0000-0000-000000000000".into(),
        flow: None,
    });
    assert_eq!(
        non_proxy.validate_exit_chains(),
        Err(ConnectRequestError::UnsupportedExitChain)
    );
}

#[test]
fn a_busy_port_error_names_its_port() {
    let error = super::HelperError::local_proxy_port_busy(10808);
    assert_eq!(error.code, super::ErrorCode::LocalProxyPortBusy);
    assert!(error.message.contains("10808"));
    assert_eq!(error.local_proxy_port(), Some(10808));
    let other = super::HelperError::new(super::ErrorCode::Busy, "10808");
    assert_eq!(other.local_proxy_port(), None);
}

#[test]
fn classified_errors_round_trip() {
    for code in [
        super::ErrorCode::AccessDenied,
        super::ErrorCode::XrayStartFailed,
        super::ErrorCode::XrayStopped,
        super::ErrorCode::NoNetwork,
        super::ErrorCode::ServerUnreachable,
        super::ErrorCode::ServerRejected,
        super::ErrorCode::ServerClosed,
        super::ErrorCode::DnsTimeout,
        super::ErrorCode::LocalProxyPortBusy,
        super::ErrorCode::ServerNameUnresolved,
        super::ErrorCode::ProtectionUnavailable,
    ] {
        let value = serde_json::to_string(&code).unwrap();
        assert_eq!(
            serde_json::from_str::<super::ErrorCode>(&value).unwrap(),
            code
        );
    }
    assert_eq!(
        serde_json::to_string(&super::ErrorCode::AccessDenied).unwrap(),
        "\"access_denied\""
    );
    assert_eq!(super::PROTOCOL_VERSION, 36);
    assert_eq!(
        serde_json::to_string(&Request::OpenNetwork).unwrap(),
        "\"open_network\""
    );
    assert_eq!(
        serde_json::to_string(&super::ErrorCode::ProtectionUnavailable).unwrap(),
        "\"protection_unavailable\""
    );
    let lockdown = Request::SetLockdown {
        enabled: true,
        allow_lan: false,
        private_networks: false,
    };
    let encoded = serde_json::to_string(&lockdown).unwrap();
    assert_eq!(
        encoded,
        r#"{"set_lockdown":{"enabled":true,"allow_lan":false,"private_networks":false}}"#
    );
    // An older client's request still reads.
    assert_eq!(
        serde_json::from_str::<Request>(r#"{"set_lockdown":{"enabled":true,"allow_lan":false}}"#)
            .unwrap(),
        lockdown
    );
    assert_eq!(serde_json::from_str::<Request>(&encoded).unwrap(), lockdown);
}

#[test]
fn hello_carries_the_protection_the_helper_can_give() {
    let hello = super::Response::Hello {
        helper_version: "test".to_owned(),
        protocol_version: super::PROTOCOL_VERSION,
        sing_box_version: None,
        xray_version: None,
        protection: super::ProtectionCapabilities {
            kill_switch: true,
            lockdown: false,
        },
    };
    let encoded = serde_json::to_value(&hello).unwrap();
    assert_eq!(
        encoded["hello"]["protection"],
        serde_json::json!({"kill_switch": true, "lockdown": false})
    );
    assert_eq!(
        serde_json::from_value::<super::Response>(encoded).unwrap(),
        hello
    );
}

#[test]
fn a_hello_without_the_protection_field_gives_nothing() {
    let hello: super::Response =
        serde_json::from_str(r#"{"hello":{"helper_version":"test","protocol_version":14}}"#)
            .unwrap();
    let super::Response::Hello { protection, .. } = hello else {
        panic!("expected a hello");
    };
    assert_eq!(protection, super::ProtectionCapabilities::default());
    assert!(!protection.kill_switch && !protection.lockdown);
}

use rosetun_config::{
    AppConfig, CountryCode, EngineKind, Exit, ExitId, ExitTarget, Node, NodeId, Outbound, Rule,
    RuleId, RuleMatcher, RuleSet, RuleSetId, RuleTarget, RuleTemplate, Selection, StreamSettings,
    Subscription, SubscriptionId, TrojanParams,
};

use super::{
    ConnectRequest, ConnectRequestError, ExitContext, ListFormat, ListRef, ProbeRequest, Request,
};

#[test]
fn list_requests_round_trip_without_exposing_chunks_in_debug() {
    let hash = "a".repeat(64);
    let status = Request::ListStatus {
        hashes: vec![hash.clone()],
    };
    let chunk = Request::PutListChunk {
        sha256: hash.clone(),
        format: ListFormat::Source,
        total_size: 6,
        offset: 0,
        data: "c2VjcmV0".into(),
    };
    for request in [status, chunk] {
        let encoded = serde_json::to_string(&request).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&encoded).unwrap(), request);
        let debug = format!("{request:?}");
        assert!(!debug.contains("c2VjcmV0"));
        assert!(!debug.contains(&hash) || matches!(request, Request::PutListChunk { .. }));
    }
    assert_eq!(
        serde_json::to_string(&super::ErrorCode::ListMissing).unwrap(),
        "\"list_missing\""
    );
}

#[test]
fn list_references_are_optional_and_debug_is_redacted() {
    let mut request = ConnectRequest::from_config(&selected_config()).unwrap();
    let old = serde_json::to_value(&request).unwrap();
    assert!(old.get("lists").is_none());
    assert!(old.get("extra_nodes").is_none());
    let decoded: ConnectRequest = serde_json::from_value(old).unwrap();
    assert!(decoded.lists.is_empty());
    assert!(decoded.extra_nodes.is_empty());

    request.lists.push(ListRef {
        tag: "list-test".into(),
        sha256: "b".repeat(64),
        format: ListFormat::Binary,
    });
    let json = serde_json::to_value(&request).unwrap();
    assert_eq!(json["lists"][0]["format"], "binary");
    assert_eq!(
        serde_json::from_value::<ConnectRequest>(json).unwrap(),
        request
    );
    assert!(!format!("{request:?}").contains("list-test"));
    assert!(!format!("{:?}", request.lists[0]).contains("list-test"));
}

fn selected_config() -> AppConfig {
    let subscription_id = SubscriptionId::new("subscription");
    let node_id = NodeId::new("node");
    let rule_set_id = RuleSetId::new("rules");
    let node = Node {
        id: node_id.clone(),
        name: "Test node".to_owned(),
        server: "example.com".to_owned(),
        port: 443,
        outbound: Outbound::Trojan(TrojanParams {
            password: "test-secret".to_owned(),
        }),
        stream: StreamSettings::default(),
        raw: None,
    };

    let mut rule_set = RuleSet::new(rule_set_id.clone(), "Test rules", RuleTarget::Proxy);
    rule_set.rules.push(Rule {
        id: RuleId::new("block"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("192.0.2.0/24".to_owned()),
        target: RuleTarget::Block,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });

    AppConfig {
        subscriptions: vec![Subscription {
            id: subscription_id.clone(),
            name: "Test subscription".to_owned(),
            url: "https://example.com/subscription".to_owned(),
            nodes: vec![node],
            auto_update: false,
            updated_at_unix: None,
            user_agent: None,
            send_hwid: true,
            hwid_scope: rosetun_config::HwidScope::Machine,
            info: None,
            update_interval_hours: None,
            support_url: None,
            web_page_url: None,
            announce: None,
            notices: Vec::new(),
            unknown_options: Vec::new(),
            favorites: Vec::new(),
            via: None,
        }],
        rule_sets: vec![rule_set],
        active: Some(Selection {
            subscription: subscription_id,
            node: node_id,
        }),
        active_rule_set: Some(rule_set_id),
        ..AppConfig::default()
    }
}

#[test]
fn dependencies_count_towards_the_extra_node_limit() {
    let mut config = selected_config();
    let selection = config.active.clone().unwrap();
    let parent = ExitId::new("parent");
    config.exits.push(Exit {
        id: parent.clone(),
        name: "Parent".into(),
        via: None,
        target: ExitTarget::Node {
            selection: selection.clone(),
            fallback: None,
        },
    });
    let mut rules = Vec::new();
    for index in 0..super::MAX_EXTRA_NODES {
        let id = ExitId::new(format!("child-{index}"));
        config.exits.push(Exit {
            id: id.clone(),
            name: "Child".into(),
            via: Some(parent.clone()),
            target: ExitTarget::Node {
                selection: selection.clone(),
                fallback: None,
            },
        });
        rules.push(Rule {
            id: RuleId::new(format!("rule-{index}")),
            enabled: true,
            matcher: RuleTemplate::Youtube.to_group("YouTube"),
            target: RuleTarget::Exit,
            exit: Some(id),
            priority: rosetun_config::FlowPriority::Normal,
        });
    }
    assert!(matches!(
        ConnectRequest::for_apply(&config, None, rules),
        Err(ConnectRequestError::TooManyExtraNodes)
    ));
}

#[test]
fn chained_exit_collects_its_parent_even_on_the_primary_node() {
    let mut config = selected_config();
    config.subscriptions[0].nodes[0].outbound = Outbound::Socks5(Default::default());
    config.subscriptions[0].nodes[0].server = "192.0.2.1".into();
    let selection = config.active.clone().unwrap();
    let parent = ExitId::new("parent");
    let child = ExitId::new("child");
    for (id, via) in [
        (parent.clone(), None),
        (child.clone(), Some(parent.clone())),
    ] {
        config.exits.push(Exit {
            id,
            name: "Example".into(),
            via,
            target: ExitTarget::Node {
                selection: selection.clone(),
                fallback: None,
            },
        });
    }
    let rule = Rule {
        id: RuleId::new("chain"),
        enabled: true,
        matcher: RuleTemplate::Youtube.to_group("YouTube"),
        target: RuleTarget::Exit,
        exit: Some(child.clone()),
        priority: rosetun_config::FlowPriority::Normal,
    };
    let request = ConnectRequest::for_apply(&config, None, vec![rule.clone()]).unwrap();
    assert_eq!(request.extra_nodes.len(), 2);
    assert_eq!(request.temporary_rules[0].target, RuleTarget::Exit);
    assert_eq!(request.extra_nodes[0].via, Some(parent));
    config.exits.remove(0);
    let request = ConnectRequest::for_apply(&config, None, vec![rule]).unwrap();
    assert_eq!(request.temporary_rules[0].target, RuleTarget::Block);
    assert!(request.extra_nodes.is_empty());
}

fn dangling_node_config() -> AppConfig {
    AppConfig {
        active: Some(Selection {
            subscription: SubscriptionId::new("missing"),
            node: NodeId::new("missing"),
        }),
        ..AppConfig::default()
    }
}

#[test]
fn unresolved_exit_rules_are_blocked_in_requests() {
    let mut config = selected_config();
    let exit_id = ExitId::new("1");
    config.exits.push(Exit {
        via: None,
        id: exit_id.clone(),
        name: "Example exit".into(),
        target: ExitTarget::Country(CountryCode::parse("GB").unwrap()),
    });
    config.rule_sets[0].rules.push(Rule {
        id: RuleId::new("exit"),
        enabled: true,
        matcher: RuleTemplate::Youtube.to_group("YouTube"),
        target: RuleTarget::Exit,
        exit: Some(exit_id.clone()),
        priority: rosetun_config::FlowPriority::Normal,
    });
    assert!(config.validate().is_ok());

    let request = ConnectRequest::from_config(&config).unwrap();
    let exit_rules: Vec<_> = request
        .rule_set
        .rules
        .iter()
        .filter(|rule| rule.id.as_str() == "exit")
        .collect();
    assert_eq!(exit_rules.len(), RuleTemplate::Youtube.matchers().len());
    assert!(
        exit_rules
            .iter()
            .all(|rule| rule.target == RuleTarget::Block && rule.exit.is_none())
    );
    assert_eq!(request.rule_set.rules[0].target, RuleTarget::Block);
    assert_eq!(config.rule_sets[0].rules[1].target, RuleTarget::Exit);

    let temporary = Rule {
        id: RuleId::new("temporary"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("198.51.100.0/24".into()),
        target: RuleTarget::Exit,
        exit: Some(exit_id),
        priority: rosetun_config::FlowPriority::Normal,
    };
    let applied = ConnectRequest::for_apply(&config, None, vec![temporary]).unwrap();
    assert_eq!(applied.temporary_rules[0].target, RuleTarget::Block);
    assert!(applied.temporary_rules[0].exit.is_none());
    assert!(applied.extra_nodes.is_empty());
}

#[test]
fn exit_rules_share_one_extra_node_and_disabled_rules_add_none() {
    let mut config = selected_config();
    let exit = ExitId::new("gb");
    let mut other = config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("gb-node");
    other.name = "GB example node".into();
    other.server = "192.0.2.10".into();
    config.subscriptions[0].nodes.push(other.clone());
    config.exits.push(Exit {
        via: None,
        id: exit.clone(),
        name: "GB exit".into(),
        target: ExitTarget::Country(CountryCode::parse("GB").unwrap()),
    });
    let rule = Rule {
        id: RuleId::new("exit"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("198.51.100.0/24".into()),
        target: RuleTarget::Exit,
        exit: Some(exit.clone()),
        priority: rosetun_config::FlowPriority::Normal,
    };
    config.rule_sets[0].rules.push(rule.clone());
    config.rule_sets[0].rules.push(Rule {
        id: RuleId::new("disabled"),
        enabled: false,
        ..rule.clone()
    });
    let request = ConnectRequest::for_apply(&config, None, vec![rule.clone()]).unwrap();
    assert_eq!(request.rule_set.rules[1].target, RuleTarget::Exit);
    assert_eq!(request.temporary_rules[0].target, RuleTarget::Exit);
    assert_eq!(request.extra_nodes.len(), 1);
    assert_eq!(request.extra_nodes[0].exit, exit);
    assert_eq!(request.extra_nodes[0].node, other);
    assert_eq!(
        serde_json::from_str::<ConnectRequest>(&serde_json::to_string(&request).unwrap()).unwrap(),
        request
    );
    let debug = format!("{request:?}");
    assert!(debug.contains("extra_node_count: 1"));
    assert!(!debug.contains("192.0.2.10"));
    assert!(!debug.contains("test-secret"));

    config.rule_sets[0].rules[1].enabled = false;
    let request = ConnectRequest::from_config(&config).unwrap();
    assert!(request.extra_nodes.is_empty());
    assert_eq!(request.rule_set.rules[1].target, RuleTarget::Exit);
}

#[test]
fn selected_country_node_stays_fixed_when_another_node_gets_faster() {
    let mut config = selected_config();
    let exit = ExitId::new("gb");
    config.exits.push(Exit {
        via: None,
        id: exit.clone(),
        name: "GB exit".into(),
        target: ExitTarget::Country(CountryCode::parse("GB").unwrap()),
    });
    config.rule_sets[0].rules.push(Rule {
        id: RuleId::new("country"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("203.0.113.0/24".into()),
        target: RuleTarget::Exit,
        exit: Some(exit.clone()),
        priority: rosetun_config::FlowPriority::Normal,
    });
    let mut first = config.subscriptions[0].nodes[0].clone();
    first.id = NodeId::new("gb-first");
    first.name = "GB first".into();
    let mut second = first.clone();
    second.id = NodeId::new("gb-second");
    second.name = "GB second".into();
    config.subscriptions[0].nodes.extend([first, second]);
    let first = Selection {
        subscription: config.subscriptions[0].id.clone(),
        node: NodeId::new("gb-first"),
    };
    let second = Selection {
        subscription: config.subscriptions[0].id.clone(),
        node: NodeId::new("gb-second"),
    };
    let delays = [
        (first.clone(), Duration::from_millis(80)),
        (second.clone(), Duration::from_millis(10)),
    ];
    let request = ConnectRequest::from_config_with_exits(
        &config,
        ExitContext {
            delays: &delays,
            selected: &[],
        },
    )
    .unwrap();
    assert_eq!(request.extra_nodes[0].selection, second);
    let pinned = [(exit, first.clone())];
    let request = ConnectRequest::from_config_with_exits(
        &config,
        ExitContext {
            delays: &delays,
            selected: &pinned,
        },
    )
    .unwrap();
    assert_eq!(request.extra_nodes[0].selection, first);
}

#[test]
fn exit_on_main_node_becomes_proxy_in_base_and_temporary_rules() {
    let mut config = selected_config();
    let exit = ExitId::new("main");
    config.exits.push(Exit {
        via: None,
        id: exit.clone(),
        name: "Main exit".into(),
        target: ExitTarget::Node {
            selection: config.active.clone().unwrap(),
            fallback: None,
        },
    });
    let rule = Rule {
        id: RuleId::new("exit"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("203.0.113.0/24".into()),
        target: RuleTarget::Exit,
        exit: Some(exit),
        priority: rosetun_config::FlowPriority::Normal,
    };
    config.rule_sets[0].rules.push(rule.clone());
    let request = ConnectRequest::for_apply(&config, None, vec![rule]).unwrap();
    assert!(request.extra_nodes.is_empty());
    for rule in [&request.rule_set.rules[1], &request.temporary_rules[0]] {
        assert_eq!(rule.target, RuleTarget::Proxy);
        assert!(rule.exit.is_none());
    }
}

#[test]
fn request_contains_selected_node_rules_and_settings() {
    let config = selected_config();

    let request = ConnectRequest::from_config(&config).unwrap();

    assert_eq!(Some(&request.selection), config.active.as_ref());
    assert_eq!(&request.node, config.active_node().unwrap().1);
    assert_eq!(&request.rule_set, config.active_rules().unwrap());
    assert_eq!(request.settings, config.settings);
    assert!(request.temporary_rules.is_empty());
}

#[test]
fn a_request_asks_for_the_kill_switch_only_where_the_helper_can_give_it() {
    use rosetun_config::ProtectionCapabilities;

    let mut config = selected_config();
    config.settings.kill_switch = true;
    let request = ConnectRequest::from_config(&config).unwrap();

    let full = request.clone().limited_to(ProtectionCapabilities {
        kill_switch: true,
        lockdown: true,
    });
    assert!(full.settings.kill_switch);
    assert_eq!(full, request);

    let mut none = request
        .clone()
        .limited_to(ProtectionCapabilities::default());
    assert!(!none.settings.kill_switch);
    none.settings.kill_switch = true;
    assert_eq!(none, request, "nothing else changes");
    assert!(config.settings.kill_switch, "the saved setting is kept");

    config.settings.kill_switch = false;
    let off = ConnectRequest::from_config(&config)
        .unwrap()
        .limited_to(ProtectionCapabilities {
            kill_switch: true,
            lockdown: true,
        });
    assert!(!off.settings.kill_switch);
}

#[test]
fn apply_request_uses_config_settings_without_running_session() {
    let mut config = selected_config();
    config.settings.kill_switch = true;
    config.settings.dns.server_name = "dns.example.com".to_owned();
    let temporary = Rule {
        id: RuleId::new("temporary"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("198.51.100.0/24".to_owned()),
        target: RuleTarget::Direct,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    };

    let request = ConnectRequest::for_apply(&config, None, vec![temporary.clone()]).unwrap();

    assert_eq!(request.settings, config.settings);
    assert_eq!(request.temporary_rules, vec![temporary]);
    assert!(request.lists.is_empty());
}

#[test]
fn an_apply_request_takes_the_mode_from_the_config_not_the_session() {
    let mut config = selected_config();
    let running = config.settings.clone();
    config.settings.connection_mode = rosetun_config::ConnectionMode::SystemProxy;
    config.settings.local_proxy.port = 20808;
    config.settings.local_proxy.share_on_lan = true;
    let request = ConnectRequest::for_apply(&config, Some(&running), Vec::new()).unwrap();
    assert_eq!(
        request.settings.connection_mode,
        rosetun_config::ConnectionMode::SystemProxy
    );
    assert_eq!(request.settings.local_proxy, config.settings.local_proxy);
}

#[test]
fn apply_request_keeps_running_protection_but_new_other_settings() {
    let mut config = selected_config();
    config.settings.dns.server_name = "dns.example.com".to_owned();
    config.settings.auto_reconnect = false;
    let mut running = config.settings.clone();
    running.engine = EngineKind::Xray;
    running.xray = rosetun_config::XrayUse::Off;
    running.tun.name = "old-tun".to_owned();
    running.kill_switch = true;
    running.allow_lan = true;
    running.dns.server_name = "old.example.com".to_owned();
    running.auto_reconnect = true;

    let request = ConnectRequest::for_apply(&config, Some(&running), Vec::new()).unwrap();

    assert_eq!(request.settings.engine, running.engine);
    assert_eq!(request.settings.xray, running.xray);
    assert_eq!(request.settings.tun, running.tun);
    assert_eq!(request.settings.kill_switch, running.kill_switch);
    assert_eq!(request.settings.allow_lan, running.allow_lan);
    assert_eq!(request.settings.dns, config.settings.dns);
    assert_eq!(
        request.settings.auto_reconnect,
        config.settings.auto_reconnect
    );
}

#[test]
fn request_requires_an_existing_selected_node() {
    let cases = [
        (
            AppConfig::default(),
            ConnectRequestError::SelectionMissing,
            "no node is selected",
        ),
        (
            dangling_node_config(),
            ConnectRequestError::NodeNotFound,
            "the selected node does not exist",
        ),
    ];

    for (config, expected, message) in cases {
        let error = ConnectRequest::from_config(&config).unwrap_err();

        assert_eq!(error, expected);
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn a_routing_check_needs_no_selected_node_and_keeps_the_rules() {
    let mut config = selected_config();
    config.active = None;

    let request =
        ConnectRequest::for_routing_check(&config, Vec::new(), ExitContext::default()).unwrap();

    assert_eq!(request.rule_set.rules, selected_config().rule_sets[0].rules);
    assert_eq!(
        ConnectRequest::for_routing_check(
            &dangling_node_config(),
            Vec::new(),
            ExitContext::default()
        )
        .unwrap()
        .selection
        .node,
        NodeId::new("")
    );
    assert_eq!(
        ConnectRequest::from_config(&config).unwrap_err(),
        ConnectRequestError::SelectionMissing
    );
}

#[test]
fn request_expands_groups_in_place_before_sending_to_helper() {
    let mut config = selected_config();
    let group = Rule {
        id: RuleId::new("group"),
        enabled: false,
        matcher: RuleTemplate::Torrents.to_group("Torrents"),
        target: RuleTarget::Block,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    };
    config.rule_sets[0].rules.insert(0, group.clone());
    let request = ConnectRequest::from_config(&config).unwrap();
    let conditions = RuleTemplate::Torrents.matchers().len();
    assert_eq!(request.rule_set.rules.len(), conditions + 1);
    for (rule, matcher) in request.rule_set.rules[..conditions]
        .iter()
        .zip(RuleTemplate::Torrents.matchers())
    {
        assert_eq!(rule.id, group.id);
        assert!(!rule.enabled);
        assert_eq!(rule.target, group.target);
        assert_eq!(rule.matcher, matcher);
    }
    assert_eq!(
        request.rule_set.rules[conditions],
        config.rule_sets[0].rules[1]
    );
    assert!(
        request
            .rule_set
            .rules
            .iter()
            .all(|rule| !matches!(rule.matcher, RuleMatcher::Group { .. }))
    );
    assert_eq!(
        request.rule_groups,
        vec![(group.id.clone(), "Torrents".into())]
    );
    assert_eq!(config.rule_sets[0].rules[0], group);
}

#[test]
fn request_expands_enabled_groups_for_routing() {
    let mut config = selected_config();
    config.rule_sets[0].rules[0].matcher = RuleTemplate::Youtube.to_group("YouTube");
    config.rule_sets[0].rules[0].target = RuleTarget::Proxy;
    let request = ConnectRequest::from_config(&config).unwrap();
    assert_eq!(request.rule_set.rules.len(), 7);
    assert_eq!(
        request.rule_set.rules[0].matcher,
        RuleTemplate::Youtube.matchers()[0]
    );
    assert!(request.rule_set.rules.iter().all(|rule| rule.enabled));
}

#[test]
fn request_uses_default_proxy_rules_when_no_rule_set_is_selected() {
    let config = AppConfig {
        active_rule_set: None,
        ..selected_config()
    };

    let request = ConnectRequest::from_config(&config).unwrap();

    assert_eq!(
        request.rule_set,
        RuleSet::new(RuleSetId::new("default"), "Default", RuleTarget::Proxy)
    );
}

#[test]
fn request_does_not_replace_a_dangling_rule_set_with_defaults() {
    let config = AppConfig {
        active_rule_set: Some(RuleSetId::new("missing")),
        ..selected_config()
    };

    assert_eq!(
        ConnectRequest::from_config(&config),
        Err(ConnectRequestError::RuleSetNotFound)
    );
}

#[test]
fn temporary_rules_precede_base_rules_without_changing_them() {
    let mut request = ConnectRequest::from_config(&selected_config()).unwrap();
    request.temporary_rules = vec![
        Rule {
            id: RuleId::new("first"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("198.51.100.0/24".into()),
            target: RuleTarget::Direct,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        },
        Rule {
            id: RuleId::new("second"),
            enabled: false,
            matcher: RuleMatcher::IpCidr("203.0.113.0/24".into()),
            target: RuleTarget::Block,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        },
    ];
    let base = request.rule_set.clone();

    let effective = request.effective_rule_set();
    assert_eq!(effective.rules[..2], request.temporary_rules);
    assert_eq!(effective.rules[2..], base.rules);
    assert_eq!(effective.id, base.id);
    assert_eq!(effective.default_target, base.default_target);
    assert_eq!(request.rule_set, base);
}

#[test]
fn request_debug_does_not_expose_credentials_or_rule_values() {
    let config = selected_config();
    let mut request = ConnectRequest::from_config(&config).unwrap();
    request.temporary_rules.push(Rule {
        id: RuleId::new("temporary"),
        enabled: true,
        matcher: RuleMatcher::Domain(rosetun_config::DomainMatch::Exact(
            "private.example.com".into(),
        )),
        target: RuleTarget::Direct,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    for debug in [
        format!("{request:?}"),
        format!("{:?}", Request::Apply(Box::new(request))),
    ] {
        assert!(debug.contains("temporary_rule_count: 1"));
        assert!(!debug.contains("private.example.com"));
        assert!(!debug.contains("test-secret"));
        assert!(!debug.contains(&config.subscriptions[0].url));
    }
}

#[test]
fn probe_debug_only_contains_count_and_engine() {
    let config = selected_config();
    let mut node = config.subscriptions[0].nodes[0].clone();
    node.id = NodeId::new("secret-node-uuid");
    let request = ProbeRequest {
        nodes: vec![node.clone()],
        via: None,
        settings: config.settings,
        url: None,
    };
    let debug = format!("{:?}", Request::ProbeNodes(Box::new(request)));

    assert!(debug.contains("node_count: 1"));
    assert!(debug.contains("engine:"));
    assert!(!debug.contains("test-secret"));
    assert!(!debug.contains("example.com"));
    assert!(!debug.contains(node.id.as_str()));
}

#[test]
fn exit_responses_debug_has_no_node_addresses() {
    use super::{ExitDelay, ExitOutcome, ProbeOutcome, Response, SessionExit, TunnelDelays};
    use rosetun_config::ExitId;

    let config = selected_config();
    let node = &config.subscriptions[0].nodes[0];
    let responses = [
        Response::SessionExits(vec![SessionExit {
            exit: ExitId::new("exit"),
            selection: config.active.clone().unwrap(),
        }]),
        Response::Delay(TunnelDelays {
            proxy: ProbeOutcome::Works { millis: 12 },
            exits: vec![ExitDelay {
                exit: ExitId::new("exit"),
                outcome: ExitOutcome::NoAddress,
            }],
        }),
    ];
    for response in responses {
        let debug = format!("{response:?}");
        assert!(debug.contains("exit"));
        assert!(!debug.contains(&node.server));
        assert!(!debug.contains("test-secret"));
    }
}
#[test]
fn close_connection_debug_has_no_id() {
    let request = Request::CloseConnection {
        id: "0d5c1f2e-7a3b-4c9d-8e1f-2a3b4c5d6e7f".to_owned(),
    };
    assert_eq!(format!("{request:?}"), "CloseConnection");
    assert_eq!(
        serde_json::to_string(&request).unwrap(),
        r#"{"close_connection":{"id":"0d5c1f2e-7a3b-4c9d-8e1f-2a3b4c5d6e7f"}}"#
    );
}

#[test]
fn connections_debug_has_no_destinations_or_programs() {
    use super::Response;
    use rosetun_config::{ConnectionNetwork, ConnectionRoute, ExitId, LiveConnection};

    let connection = LiveConnection {
        id: "0d5c1f2e-7a3b-4c9d-8e1f-2a3b4c5d6e7f".to_owned(),
        start_unix_ms: 1,
        end_unix_ms: Some(2),
        process: Some(r"C:\Program Files\Example\app.exe".to_owned()),
        host: "example.com".to_owned(),
        ip: Some("192.0.2.10".to_owned()),
        port: 443,
        network: ConnectionNetwork::Tcp,
        route: ConnectionRoute::Exit(ExitId::new("work-exit")),
        download: 7,
        upload: 5,
    };
    let debug = format!(
        "{:?}",
        Response::Connections {
            active: vec![connection.clone()],
            closed: vec![connection],
        }
    );

    assert!(debug.contains("download: 7"));
    for secret in [
        "example.com",
        "192.0.2",
        "Example",
        "443",
        "work-exit",
        "0d5c1f2e",
    ] {
        assert!(!debug.contains(secret), "{secret} in {debug}");
    }
}

#[test]
fn tuic_anytls_and_wireguard_are_allowed_as_two_hop_parent_and_refused_as_exit_b() {
    use super::{ConnectRequestError, ExtraNode};
    use rosetun_config::{
        AnyTlsParams, ExitId, ProxyCredentials, TlsMode, TlsParams, Transport, TuicParams,
        WireGuardParams,
    };

    let config = selected_config();
    let base_request = ConnectRequest::from_config(&config).unwrap();
    let selection = config.active.clone().unwrap();

    let make_node = |id: &str, outbound: Outbound, tls: TlsMode| Node {
        id: NodeId::new(id),
        name: id.to_owned(),
        server: "192.0.2.50".into(),
        port: 443,
        outbound,
        stream: StreamSettings {
            transport: Transport::Tcp,
            tls,
            finalmask: None,
        },
        raw: None,
    };

    let socks = make_node(
        "socks",
        Outbound::Socks5(ProxyCredentials::default()),
        TlsMode::Plain,
    );
    let tuic = make_node(
        "tuic",
        Outbound::Tuic(TuicParams {
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            password: "test-password".into(),
            congestion_control: None,
            udp_relay_mode: None,
            zero_rtt_handshake: false,
            heartbeat: None,
            disable_sni: false,
        }),
        TlsMode::Tls(TlsParams::default()),
    );
    let anytls = make_node(
        "anytls",
        Outbound::AnyTls(AnyTlsParams {
            password: "test-password".into(),
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: None,
        }),
        TlsMode::Tls(TlsParams::default()),
    );
    let wireguard = make_node(
        "wireguard",
        Outbound::WireGuard(WireGuardParams {
            private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
            pre_shared_key: None,
            address: vec!["10.0.0.2/32".into()],
            reserved: None,
            mtu: None,
            persistent_keepalive: None,
        }),
        TlsMode::Plain,
    );

    for parent in [&tuic, &anytls, &wireguard] {
        let mut request = base_request.clone();
        request.extra_nodes = vec![
            ExtraNode {
                via: None,
                exit: ExitId::new("a"),
                selection: selection.clone(),
                node: parent.clone(),
            },
            ExtraNode {
                via: Some(ExitId::new("a")),
                exit: ExitId::new("b"),
                selection: selection.clone(),
                node: socks.clone(),
            },
        ];
        assert!(request.validate_exit_chains().is_ok());

        let mut reversed = base_request.clone();
        reversed.extra_nodes = vec![
            ExtraNode {
                via: None,
                exit: ExitId::new("a"),
                selection: selection.clone(),
                node: socks.clone(),
            },
            ExtraNode {
                via: Some(ExitId::new("a")),
                exit: ExitId::new("b"),
                selection: selection.clone(),
                node: parent.clone(),
            },
        ];
        assert!(matches!(
            reversed.validate_exit_chains(),
            Err(ConnectRequestError::UnsupportedExitChain)
        ));
    }
}

#[test]
fn a_temporary_update_round_trips_without_rules_or_nodes_in_debug() {
    let node = ConnectRequest::from_config(&selected_config())
        .unwrap()
        .node;
    let rule = Rule {
        id: RuleId::new("t1"),
        enabled: true,
        matcher: RuleMatcher::Domain(rosetun_config::DomainMatch::Exact(
            "private.example.com".into(),
        )),
        target: RuleTarget::Exit,
        exit: Some(ExitId::new("exit")),
        priority: rosetun_config::FlowPriority::Normal,
    };
    let kept = super::KeptRule {
        rule_set: RuleSetId::new("set"),
        rule: rule.clone(),
    };
    assert!(!format!("{kept:?}").contains("private.example.com"));
    let request = Request::SetTemporaryRules(Box::new(super::TemporaryUpdate {
        rules: vec![rule],
        kept: Some(kept),
        extra_nodes: vec![super::ExtraNode {
            via: None,
            exit: ExitId::new("exit"),
            selection: Selection {
                subscription: SubscriptionId::new("sub"),
                node: node.id.clone(),
            },
            node,
        }],
        lists: Vec::new(),
    }));
    let encoded = serde_json::to_string(&request).unwrap();
    assert_eq!(serde_json::from_str::<Request>(&encoded).unwrap(), request);
    let debug = format!("{request:?}");
    assert!(debug.contains("rule_count: 1"));
    assert!(!debug.contains("private.example.com"));
    assert!(!debug.contains("test-secret"));
}

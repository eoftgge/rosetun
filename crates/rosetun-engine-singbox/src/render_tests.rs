use rosetun_config::Settings;
use rosetun_config::{
    AnyTlsParams, ExitId, Hysteria2Params, ListId, NodeId, RealityParams, Rule, RuleSetId,
    RuleTemplate, StreamSettings, TlsParams, TuicCongestionControl, TuicParams, TuicUdpRelayMode,
};

#[test]
fn native_http_and_https_chain_keep_tls_identity_and_verify_certificates() {
    let main = shadowsocks_node("main", "203.0.113.1");
    let a = ExitId::new("a");
    let b = ExitId::new("b");
    for secure in [false, true] {
        let mut last = shadowsocks_node("b", "2001:db8::2");
        last.outbound = Outbound::Http(Default::default());
        if secure {
            last.stream.tls = TlsMode::Tls(TlsParams {
                sni: Some("b.example.com".into()),
                ..Default::default()
            });
        }
        let extra = [
            ExtraOutbound {
                index: 0,
                via: None,
                exit: &a,
                node: &main,
                socks: None,
            },
            ExtraOutbound {
                index: 1,
                via: Some(&a),
                exit: &b,
                node: &last,
                socks: None,
            },
        ];
        let settings = Settings::default();
        let rules = RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Proxy);
        let request = RenderRequest {
            node: &main,
            socks: None,
            extra: &extra,
            rules: &rules,
            lists: &[],
            settings: &settings,
            lan_segment: &[],
            lan_servers: &[],
            control: None,
            verbose_log: false,
            local_proxy: None,
        };
        let value: Value = serde_json::from_slice(&render(&request).unwrap().body).unwrap();
        let last = value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["tag"] == "exit-1")
            .unwrap();
        assert_eq!(last["detour"], "hop-exit-0");
        assert_eq!(last["server"], "2001:db8::2");
        if secure {
            assert_eq!(last["tls"]["server_name"], "b.example.com");
            assert_ne!(last["tls"]["insecure"], true);
        } else {
            assert!(last["tls"].is_null());
        }
    }
}

#[test]
fn native_chain_routes_to_b_and_blocks_udp_without_fallback() {
    let main = shadowsocks_node("main", "203.0.113.1");
    let first = shadowsocks_node("first", "192.0.2.1");
    let mut last = shadowsocks_node("last", "198.51.100.2");
    last.outbound = Outbound::Socks5(Default::default());
    let a = ExitId::new("a");
    let b = ExitId::new("b");
    let extra = [
        ExtraOutbound {
            index: 2,
            via: Some(&a),
            exit: &b,
            node: &last,
            socks: None,
        },
        ExtraOutbound {
            index: 5,
            via: None,
            exit: &a,
            node: &first,
            socks: None,
        },
    ];
    let mut rules = RuleSet::new(RuleSetId::new("chain"), "Chain", RuleTarget::Direct);
    rules.rules.push(exit_rule(
        "b",
        RuleMatcher::Domain(DomainMatch::Suffix("example.com".into())),
        "b",
    ));
    let settings = Settings::default();
    let request = RenderRequest {
        node: &main,
        socks: None,
        extra: &extra,
        rules: &rules,
        lists: &[],
        settings: &settings,
        lan_segment: &[],
        lan_servers: &[],
        control: None,
        verbose_log: false,
        local_proxy: None,
    };
    let rendered = render(&request).unwrap();
    assert!(rendered.unsupported.is_empty());
    let value: Value = serde_json::from_slice(&rendered.body).unwrap();
    let actual = json!({"b": value["outbounds"][1], "rules": value["route"]["rules"].as_array().unwrap().iter().filter(|rule| !rule["domain_suffix"].is_null()).collect::<Vec<_>>()});
    let golden: Value =
        serde_json::from_str(include_str!("../tests/fixtures/native-chain.json")).unwrap();
    assert_eq!(actual, golden);
    let mut invalid = extra;
    invalid[1].via = Some(&b);
    assert!(
        render(&RenderRequest {
            extra: &invalid,
            ..request
        })
        .is_err()
    );
    assert!(
        render(&RenderRequest {
            extra: &extra[..1],
            ..request
        })
        .is_err()
    );
}

#[test]
fn first_hop_through_xray_is_reached_by_a_hop_copy_of_its_socks_outbound() {
    let main = shadowsocks_node("main", "203.0.113.1");
    let first = shadowsocks_node("first", "192.0.2.1");
    let a = ExitId::new("a");
    let b = ExitId::new("b");
    let socks = SocksProxy {
        address: "127.0.0.1:10802".parse().unwrap(),
        username: "fixture-user",
        password: "fixture-password",
    };
    let settings = Settings::default();
    let rules = RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Proxy);
    for (outbound, network) in [
        (Outbound::Http(Default::default()), Value::Null),
        (Outbound::Socks5(Default::default()), json!("tcp")),
    ] {
        let mut last = shadowsocks_node("last", "198.51.100.2");
        last.outbound = outbound;
        let extra = [
            ExtraOutbound {
                index: 0,
                via: None,
                exit: &a,
                node: &first,
                socks: Some(socks),
            },
            ExtraOutbound {
                index: 1,
                via: Some(&a),
                exit: &b,
                node: &last,
                socks: None,
            },
        ];
        let request = RenderRequest {
            node: &main,
            socks: None,
            extra: &extra,
            rules: &rules,
            lists: &[],
            settings: &settings,
            lan_segment: &[],
            lan_servers: &[],
            control: None,
            verbose_log: false,
            local_proxy: None,
        };
        let value: Value = serde_json::from_slice(&render(&request).unwrap().body).unwrap();
        let outbounds = value["outbounds"].as_array().unwrap();
        let tagged = |tag: &str| {
            outbounds
                .iter()
                .find(|outbound| outbound["tag"] == tag)
                .unwrap()
                .clone()
        };
        let (first, hop, last) = (tagged("exit-0"), tagged("hop-exit-0"), tagged("exit-1"));
        assert_eq!(first["type"], "socks");
        assert_eq!(first["server"], "127.0.0.1");
        let mut copy = hop.clone();
        copy["tag"] = "exit-0".into();
        assert_eq!(copy, first);
        assert_eq!(last["detour"], "hop-exit-0");
        assert_eq!(last["server"], "198.51.100.2");
        assert_eq!(last["network"], network);
    }
}

#[test]
fn second_hop_through_xray_is_unsupported() {
    let main = shadowsocks_node("main", "203.0.113.1");
    let first = shadowsocks_node("first", "192.0.2.1");
    let mut last = shadowsocks_node("last", "198.51.100.2");
    last.outbound = Outbound::Http(Default::default());
    let a = ExitId::new("a");
    let b = ExitId::new("b");
    let extra = [
        ExtraOutbound {
            index: 0,
            via: None,
            exit: &a,
            node: &first,
            socks: None,
        },
        ExtraOutbound {
            index: 1,
            via: Some(&a),
            exit: &b,
            node: &last,
            socks: Some(SocksProxy {
                address: "127.0.0.1:10803".parse().unwrap(),
                username: "fixture-user",
                password: "fixture-password",
            }),
        },
    ];
    let settings = Settings::default();
    let rules = RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Proxy);
    assert!(
        render(&RenderRequest {
            node: &main,
            socks: None,
            extra: &extra,
            rules: &rules,
            lists: &[],
            settings: &settings,
            lan_segment: &[],
            lan_servers: &[],
            control: None,
            verbose_log: false,
            local_proxy: None,
        })
        .is_err()
    );
}

#[test]
fn rules_by_program_are_offered_on_every_system() {
    const { assert!(RULE_CAPABILITIES.process_name && RULE_CAPABILITIES.process_path) };
}

#[test]
fn the_exit_lookup_has_a_rule_only_where_it_can_name_the_gui() {
    let mut set = RuleSet::new(RuleSetId::new("set"), "Set", RuleTarget::Proxy);
    assert_eq!(
        exit_trace_rule(&set).is_some(),
        cfg!(any(windows, target_os = "macos"))
    );

    set.rules.push(Rule {
        id: RuleId::new("curl"),
        enabled: true,
        matcher: RuleMatcher::Process(ProcessMatch::Name("curl".into())),
        target: RuleTarget::Direct,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    });
    let rule = exit_trace_rule(&set).expect("this session reads programs");
    assert!(rule.get("process_path_regex").is_some());
    assert_eq!(rule["outbound"], TAG_PROXY);
}

use super::*;

/// Sniffing, DNS and, where it can name the GUI, the exit lookup.
const OWN_RULES: usize = if cfg!(any(windows, target_os = "macos")) {
    3
} else {
    2
};

const NO_PRIVATE: PrivateNetworks<'static> = PrivateNetworks {
    on: false,
    servers: &[],
};

// A rule by program renders differently per system, and so do the rule templates.
#[cfg(windows)]
const GOLDEN_FULL: &[u8] = include_bytes!("../tests/fixtures/full-config.json");
#[cfg(not(windows))]
const GOLDEN_FULL: &[u8] = include_bytes!("../tests/fixtures/full-config-unix.json");
#[cfg(windows)]
const GOLDEN_XRAY_CHAIN: &[u8] = include_bytes!("../tests/fixtures/xray-chain-config.json");
#[cfg(not(windows))]
const GOLDEN_XRAY_CHAIN: &[u8] = include_bytes!("../tests/fixtures/xray-chain-config-unix.json");
#[cfg(windows)]
const GOLDEN_EXTRA_EXITS: &[u8] = include_bytes!("../tests/fixtures/extra-exits-config.json");
#[cfg(windows)]
const GOLDEN_LOCAL_PROXY: &[u8] = include_bytes!("../tests/fixtures/local-proxy-config.json");
#[cfg(not(windows))]
const GOLDEN_LOCAL_PROXY: &[u8] = include_bytes!("../tests/fixtures/local-proxy-config-unix.json");
#[cfg(windows)]
const GOLDEN_LOCAL_PROXY_SHARED: &[u8] =
    include_bytes!("../tests/fixtures/local-proxy-shared-config.json");
#[cfg(not(windows))]
const GOLDEN_LOCAL_PROXY_SHARED: &[u8] =
    include_bytes!("../tests/fixtures/local-proxy-shared-config-unix.json");
#[cfg(windows)]
const GOLDEN_LOCAL_PROXY_XRAY: &[u8] =
    include_bytes!("../tests/fixtures/local-proxy-xray-config.json");
#[cfg(not(windows))]
const GOLDEN_LOCAL_PROXY_XRAY: &[u8] =
    include_bytes!("../tests/fixtures/local-proxy-xray-config-unix.json");
#[cfg(not(windows))]
const GOLDEN_EXTRA_EXITS: &[u8] = include_bytes!("../tests/fixtures/extra-exits-config-unix.json");

#[cfg(windows)]
#[test]
fn process_names_match_complete_paths_without_case_sensitivity() {
    let mut rule = Rule {
        id: RuleId::new("process"),
        enabled: true,
        matcher: RuleMatcher::Process(ProcessMatch::Name("Telegram.exe".into())),
        target: RuleTarget::Direct,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    };
    assert_eq!(
        route_rule(&rule).unwrap()["process_path_regex"],
        json!([r"(?i)(?:^|[\\/])Telegram\.exe$"])
    );

    rule.matcher = RuleMatcher::Process(ProcessMatch::Name("C++(test).exe".into()));
    assert_eq!(
        route_rule(&rule).unwrap()["process_path_regex"],
        json!([r"(?i)(?:^|[\\/])C\+\+\(test\)\.exe$"])
    );
    assert_eq!(
        quote_process_name(r"a\.+*?()|[]{}^$"),
        r"a\\\.\+\*\?\(\)\|\[\]\{\}\^\$"
    );
}

#[cfg(not(windows))]
#[test]
fn process_names_match_complete_paths_in_their_own_case() {
    let mut rule = Rule {
        id: RuleId::new("process"),
        enabled: true,
        matcher: RuleMatcher::Process(ProcessMatch::Name("Telegram".into())),
        target: RuleTarget::Direct,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    };
    assert_eq!(
        route_rule(&rule).unwrap()["process_path_regex"],
        json!([r"(?:^|[\\/])Telegram$"])
    );
    rule.matcher = RuleMatcher::Process(ProcessMatch::Path("/opt/App/app".into()));
    assert_eq!(
        route_rule(&rule).unwrap()["process_path"],
        json!(["/opt/App/app"])
    );
}

#[test]
fn the_exit_lookup_is_told_by_this_systems_program_name() {
    let path = format!("/opt/rosetun/{GUI_PROCESS}");
    assert!(is_exit_trace(Some(&path), EXIT_TRACE_IP, EXIT_TRACE_PORT));
    assert!(!is_exit_trace(
        Some("/opt/other"),
        EXIT_TRACE_IP,
        EXIT_TRACE_PORT
    ));
    assert!(!is_exit_trace(None, EXIT_TRACE_IP, EXIT_TRACE_PORT));
    assert_eq!(
        is_exit_trace(
            Some(&GUI_PROCESS.to_uppercase()),
            EXIT_TRACE_IP,
            EXIT_TRACE_PORT
        ),
        cfg!(windows)
    );
}

#[test]
fn xhttp_is_refused_with_a_typed_error() {
    let node = Node {
        id: NodeId::new("example-xhttp"),
        name: "Example".into(),
        server: "203.0.113.10".into(),
        port: 443,
        outbound: Outbound::Trojan(rosetun_config::TrojanParams {
            password: "test-secret".into(),
        }),
        stream: StreamSettings {
            transport: Transport::Xhttp {
                path: "/example".into(),
                host: None,
                mode: rosetun_config::XhttpMode::Auto,
                extra: rosetun_config::XhttpExtra::default(),
            },
            tls: TlsMode::Plain,
            finalmask: None,
        },
        raw: None,
    };
    assert!(matches!(
        proxy_outbound(&node, "proxy"),
        Err(EngineError::Unsupported(message)) if message.contains("XHTTP")
    ));
}

#[test]
fn full_rendered_config_matches_golden() {
    use rosetun_config::ShadowsocksParams;

    let node = Node {
        id: NodeId::new("example-node"),
        name: "Example node".into(),
        server: "203.0.113.10".into(),
        port: 443,
        outbound: Outbound::Shadowsocks(ShadowsocksParams {
            method: "aes-128-gcm".into(),
            password: "test-secret".into(),
        }),
        stream: StreamSettings::default(),
        raw: None,
    };
    let mut rules = RuleSet::new(
        RuleSetId::new("example-rules"),
        "Examples",
        RuleTarget::Block,
    );
    for (id, matcher, target) in [
        (
            "exact",
            RuleMatcher::Domain(DomainMatch::Exact("example.com".into())),
            RuleTarget::Direct,
        ),
        (
            "suffix",
            RuleMatcher::Domain(DomainMatch::Suffix("example.org".into())),
            RuleTarget::Proxy,
        ),
        (
            "keyword",
            RuleMatcher::Domain(DomainMatch::Keyword("example".into())),
            RuleTarget::Block,
        ),
        (
            "name",
            RuleMatcher::Process(ProcessMatch::Name("example.exe".into())),
            RuleTarget::Direct,
        ),
        (
            "path",
            RuleMatcher::Process(ProcessMatch::Path("C:\\example\\example.exe".into())),
            RuleTarget::Proxy,
        ),
        (
            "cidr",
            RuleMatcher::IpCidr("198.51.100.0/24".into()),
            RuleTarget::Block,
        ),
        (
            "group",
            RuleTemplate::Torrents.to_group("Torrents"),
            RuleTarget::Direct,
        ),
        (
            "list",
            RuleMatcher::List {
                list: ListId::new("golden-list"),
                category: None,
            },
            RuleTarget::Direct,
        ),
    ] {
        rules.rules.push(rosetun_config::Rule {
            id: RuleId::new(id),
            enabled: true,
            matcher,
            target,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        });
    }
    let rules = rules.with_groups_expanded();
    let mut settings = Settings {
        kill_switch: true,
        allow_lan: true,
        private_networks: true,
        dns: DnsSettings {
            server: "192.0.2.53".parse().unwrap(),
            server_name: "dns.example.com".into(),
            port: Some(443),
            path: Some("/dns-query".into()),
        },
        ..Settings::default()
    };
    settings.tun.ipv4 = "198.51.100.1/30".into();
    let control = rosetun_engine::ControlEndpoint {
        address: "127.0.0.1:9090".parse().unwrap(),
        secret: "fixture-secret".into(),
        delay: None,
    };
    let lists = [ListRef {
        tag: list_tag(&ListId::new("golden-list"), None),
        sha256: "a".repeat(64),
        format: UploadedListFormat::Source,
    }];
    let request = RenderRequest {
        extra: &[],
        node: &node,
        socks: None,
        rules: &rules,
        lists: &lists,
        settings: &settings,
        lan_segment: &[IpPrefix::new("203.0.113.0".parse().unwrap(), 24).unwrap()],
        lan_servers: &[],
        control: Some(&control),
        verbose_log: false,
        local_proxy: None,
    };
    let rendered = render(&request).unwrap();
    assert!(rendered.unsupported.is_empty());
    assert_golden_session(&rendered.body, GOLDEN_FULL);

    let chained = render(&RenderRequest {
        extra: &[],
        socks: Some(SocksProxy {
            address: "127.0.0.1:10801".parse().unwrap(),
            username: "fixture-user",
            password: "fixture-password",
        }),
        ..request
    })
    .unwrap();
    assert!(chained.unsupported.is_empty());
    assert_golden_session(&chained.body, GOLDEN_XRAY_CHAIN);
}

fn assert_golden_session(actual: &[u8], expected: &[u8]) {
    #[cfg(not(target_os = "macos"))]
    assert_eq!(actual, expected);

    #[cfg(target_os = "macos")]
    {
        let mut expected: Value = serde_json::from_slice(expected).unwrap();
        let rules = expected["route"]["rules"].as_array_mut().unwrap();
        let has_exit_trace = rules
            .iter()
            .any(|rule| rule.get("ip_cidr") == Some(&json!([format!("{EXIT_TRACE_IP}/32")])));
        if !has_exit_trace {
            rules.insert(
                2,
                json!({
                    "action": "route",
                    "ip_cidr": [format!("{EXIT_TRACE_IP}/32")],
                    "outbound": TAG_PROXY,
                    "port": [EXIT_TRACE_PORT],
                    "process_path_regex": [process_name_regex(GUI_PROCESS)],
                }),
            );
        }
        let actual: Value = serde_json::from_slice(actual).unwrap();
        assert_eq!(actual, expected);
    }
}

fn shadowsocks_node(id: &str, server: &str) -> Node {
    Node {
        id: NodeId::new(id),
        name: format!("Node {id}"),
        server: server.into(),
        port: 443,
        outbound: Outbound::Shadowsocks(rosetun_config::ShadowsocksParams {
            method: "aes-128-gcm".into(),
            password: "test-secret".into(),
        }),
        stream: StreamSettings::default(),
        raw: None,
    }
}

fn exit_rule(id: &str, matcher: RuleMatcher, exit: &str) -> Rule {
    Rule {
        id: RuleId::new(id),
        enabled: true,
        matcher,
        target: RuleTarget::Exit,
        exit: Some(ExitId::new(exit)),

        priority: rosetun_config::FlowPriority::Normal,
    }
}

#[test]
fn a_rule_by_program_to_an_exit_renders_through_its_node() {
    let node = shadowsocks_node("main", "203.0.113.10");
    let work = shadowsocks_node("work", "198.51.100.20");
    let work_exit = ExitId::new("work-exit");
    let mut rules = RuleSet::new(RuleSetId::new("exit-rules"), "Exits", RuleTarget::Proxy);
    rules.rules = vec![exit_rule(
        "program-exit",
        RuleMatcher::Process(ProcessMatch::Name("example-app".into())),
        "work-exit",
    )];
    let settings = Settings::default();
    let rendered = render(&RenderRequest {
        node: &node,
        socks: None,
        extra: &[ExtraOutbound {
            index: 0,
            via: None,
            exit: &work_exit,
            node: &work,
            socks: None,
        }],
        rules: &rules,
        lists: &[],
        settings: &settings,
        lan_segment: &[],
        lan_servers: &[],
        control: None,
        verbose_log: false,
        local_proxy: None,
    })
    .unwrap();
    assert!(rendered.unsupported.is_empty());
    let value: Value = serde_json::from_slice(&rendered.body).unwrap();
    let rule = value["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["outbound"] == "exit-0")
        .expect("the rule by program");
    assert_eq!(
        rule["process_path_regex"],
        json!([process_name_regex("example-app")])
    );
}

#[test]
fn exit_rules_render_through_extra_nodes_golden() {
    let node = shadowsocks_node("main", "203.0.113.10");
    let work = shadowsocks_node("work", "198.51.100.20");
    let media = shadowsocks_node("media", "198.51.100.30");
    let work_exit = ExitId::new("work-exit");
    let media_exit = ExitId::new("media-exit");
    let mut rules = RuleSet::new(RuleSetId::new("exit-rules"), "Exits", RuleTarget::Proxy);
    rules.rules = vec![
        exit_rule(
            "work-suffix",
            RuleMatcher::Domain(DomainMatch::Suffix("example.org".into())),
            "work-exit",
        ),
        exit_rule(
            "work-keyword",
            RuleMatcher::Domain(DomainMatch::Keyword("example".into())),
            "work-exit",
        ),
        exit_rule(
            "media-cidr",
            RuleMatcher::IpCidr("192.0.2.0/24".into()),
            "media-exit",
        ),
    ];
    let mut settings = Settings {
        dns: DnsSettings {
            server: "192.0.2.53".parse().unwrap(),
            server_name: "dns.example.com".into(),
            port: None,
            path: None,
        },
        ..Settings::default()
    };
    settings.tun.ipv4 = "198.51.100.1/30".into();
    let extra = [
        ExtraOutbound {
            index: 0,
            via: None,
            exit: &work_exit,
            node: &work,
            socks: None,
        },
        ExtraOutbound {
            index: 1,
            via: None,
            exit: &media_exit,
            node: &media,
            socks: Some(SocksProxy {
                address: "127.0.0.1:10802".parse().unwrap(),
                username: "fixture-user",
                password: "fixture-password",
            }),
        },
    ];
    let rendered = render(&RenderRequest {
        node: &node,
        socks: None,
        extra: &extra,
        rules: &rules,
        lists: &[],
        settings: &settings,
        lan_segment: &[],
        lan_servers: &[],
        control: None,
        verbose_log: false,
        local_proxy: None,
    })
    .unwrap();
    assert!(rendered.unsupported.is_empty());
    assert_golden_session(&rendered.body, GOLDEN_EXTRA_EXITS);

    let value: Value = serde_json::from_slice(&rendered.body).unwrap();
    let tags = value["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|outbound| outbound["tag"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(tags, ["proxy", "exit-0", "exit-1", "direct"]);
    assert_eq!(value["outbounds"][2]["type"], "socks");
    let routed = value["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|rule| rule["outbound"].as_str())
        .filter(|outbound| outbound.starts_with("exit-"))
        .collect::<Vec<_>>();
    assert_eq!(routed, ["exit-0", "exit-0", "exit-1"]);
}

fn local_proxy_request_body(
    address: &str,
    socks: Option<SocksProxy<'_>>,
    rules: &RuleSet,
) -> Vec<u8> {
    let node = shadowsocks_node("main", "203.0.113.10");
    render(&RenderRequest {
        node: &node,
        socks,
        extra: &[],
        rules,
        lists: &[],
        settings: &Settings::default(),
        lan_segment: &[],
        lan_servers: &[],
        control: None,
        verbose_log: false,
        local_proxy: Some(&LocalProxyListen {
            addresses: vec![address.parse().unwrap()],
            dns: "127.0.0.1:53535".parse().unwrap(),
        }),
    })
    .unwrap()
    .body
}

fn local_proxy_rules() -> RuleSet {
    let mut rules = RuleSet::new(RuleSetId::new("local"), "Local", RuleTarget::Proxy);
    rules.rules = vec![
        Rule {
            id: RuleId::new("site"),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Suffix("example.com".into())),
            target: RuleTarget::Direct,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        },
        Rule {
            id: RuleId::new("program"),
            enabled: true,
            matcher: RuleMatcher::Process(ProcessMatch::Name("example".into())),
            target: RuleTarget::Direct,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        },
        Rule {
            id: RuleId::new("network"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("198.51.100.0/24".into()),
            target: RuleTarget::Block,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        },
    ];
    rules
}

fn assert_golden(body: &[u8], golden: &[u8]) {
    let actual: Value = serde_json::from_slice(body).unwrap();
    let expected: Value = serde_json::from_slice(golden).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn the_local_proxy_replaces_the_adapter_and_listens_on_loopback() {
    let rules = local_proxy_rules();
    let body = local_proxy_request_body("127.0.0.1:10808", None, &rules);
    assert_golden(&body, GOLDEN_LOCAL_PROXY);
    let value: Value = serde_json::from_slice(&body).unwrap();
    let inbounds = value["inbounds"].as_array().unwrap();
    assert!(inbounds.iter().all(|inbound| inbound["type"] != "tun"));
    assert_eq!(inbounds[0]["type"], "mixed");
    assert_eq!(inbounds[0]["listen"], "127.0.0.1");
    assert_eq!(inbounds[0]["listen_port"], 10808);
}

#[test]
fn a_shared_local_proxy_listens_on_one_dual_stack_socket() {
    let rules = local_proxy_rules();
    let body = local_proxy_request_body("[::]:10808", None, &rules);
    assert_golden(&body, GOLDEN_LOCAL_PROXY_SHARED);
    let value: Value = serde_json::from_slice(&body).unwrap();
    let inbounds = value["inbounds"].as_array().unwrap();
    let mixed: Vec<_> = inbounds
        .iter()
        .filter(|inbound| inbound["type"] == "mixed")
        .collect();
    assert_eq!(mixed.len(), 1);
    assert_eq!(mixed[0]["listen"], "::");
    // Only the proxy is shared.
    assert_eq!(inbounds[1]["listen"], "127.0.0.1");
}

#[test]
fn a_proxy_on_several_addresses_gets_an_inbound_for_each() {
    let node = shadowsocks_node("main", "203.0.113.10");
    let rules = local_proxy_rules();
    let body = render(&RenderRequest {
        node: &node,
        socks: None,
        extra: &[],
        rules: &rules,
        lists: &[],
        settings: &Settings::default(),
        lan_segment: &[],
        lan_servers: &[],
        control: None,
        verbose_log: false,
        local_proxy: Some(&LocalProxyListen {
            addresses: vec![
                "127.0.0.1:10808".parse().unwrap(),
                "192.168.1.5:10808".parse().unwrap(),
                "[fd00:1::5]:10808".parse().unwrap(),
            ],
            dns: "127.0.0.1:53535".parse().unwrap(),
        }),
    })
    .unwrap()
    .body;
    let value: Value = serde_json::from_slice(&body).unwrap();
    let inbounds = value["inbounds"].as_array().unwrap();
    let mixed: Vec<_> = inbounds
        .iter()
        .filter(|inbound| inbound["type"] == "mixed")
        .collect();
    assert_eq!(mixed.len(), 3);
    assert_eq!(mixed[0]["tag"], "mixed-in");
    assert_eq!(mixed[1]["listen"], "192.168.1.5");
    assert_eq!(mixed[2]["tag"], "mixed-in-2");
    assert_eq!(mixed[2]["listen"], "fd00:1::5");
}

#[test]
fn the_local_proxy_stands_in_front_of_xray_as_the_tunnel_does() {
    let rules = local_proxy_rules();
    for (address, golden) in [
        ("127.0.0.1:10808", GOLDEN_LOCAL_PROXY_XRAY),
        ("[::]:10808", GOLDEN_LOCAL_PROXY_XRAY),
    ] {
        let body = local_proxy_request_body(
            address,
            Some(SocksProxy {
                address: "127.0.0.1:20000".parse().unwrap(),
                username: "fixture-user",
                password: "fixture-password",
            }),
            &rules,
        );
        let mut actual: Value = serde_json::from_slice(&body).unwrap();
        let listen = actual["inbounds"][0]["listen"].take();
        assert_eq!(
            listen,
            address.rsplit_once(':').unwrap().0.trim_matches(['[', ']'])
        );
        let mut expected: Value = serde_json::from_slice(golden).unwrap();
        expected["inbounds"][0]["listen"].take();
        assert_eq!(actual, expected);
    }
}

#[test]
fn address_rules_through_the_local_proxy_resolve_names_first() {
    let rules = local_proxy_rules();
    let body = local_proxy_request_body("127.0.0.1:10808", None, &rules);
    let value: Value = serde_json::from_slice(&body).unwrap();
    let route = value["route"]["rules"].as_array().unwrap();
    let resolve = route
        .iter()
        .position(|rule| rule["action"] == "resolve")
        .expect("a resolve step");
    let network = route
        .iter()
        .position(|rule| rule.get("ip_cidr").is_some() && rule["action"] == "reject")
        .expect("the address rule");
    let site = route
        .iter()
        .position(|rule| rule.get("domain_suffix").is_some())
        .expect("the site rule");
    assert!(site < resolve && resolve + 1 == network);

    let mut no_addresses = rules.clone();
    no_addresses.rules.pop();
    let body = local_proxy_request_body("127.0.0.1:10808", None, &no_addresses);
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        value["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["action"] != "resolve")
    );
}

#[test]
fn the_engines_own_dns_answers_on_its_loopback_port() {
    let rules = local_proxy_rules();
    let body = local_proxy_request_body("127.0.0.1:10808", None, &rules);
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["inbounds"][1]["type"], "direct");
    assert_eq!(value["inbounds"][1]["network"], "udp");
    assert_eq!(value["inbounds"][1]["listen_port"], 53535);
    assert!(
        value["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| {
                rule["inbound"] == serde_json::json!(["dns-in"]) && rule["action"] == "hijack-dns"
            })
    );
}

#[test]
fn exit_rule_without_extra_node_is_unsupported() {
    let node = shadowsocks_node("main", "203.0.113.10");
    let mut rules = RuleSet::new(RuleSetId::new("exit-rules"), "Exits", RuleTarget::Proxy);
    rules.rules = vec![exit_rule(
        "orphan",
        RuleMatcher::Domain(DomainMatch::Exact("example.com".into())),
        "missing-exit",
    )];
    let rendered = render(&RenderRequest {
        node: &node,
        socks: None,
        extra: &[],
        rules: &rules,
        lists: &[],
        settings: &Settings::default(),
        lan_segment: &[],
        lan_servers: &[],
        control: None,
        verbose_log: false,
        local_proxy: None,
    })
    .unwrap();
    assert_eq!(rendered.unsupported, vec![RuleId::new("orphan")]);
    let value: Value = serde_json::from_slice(&rendered.body).unwrap();
    assert!(
        value["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule.get("domain").is_none())
    );
}

#[test]
fn render_request_debug_hides_extra_node_addresses() {
    let node = shadowsocks_node("main", "203.0.113.10");
    let work = shadowsocks_node("work", "198.51.100.20");
    let work_exit = ExitId::new("work-exit");
    let rules = RuleSet::new(RuleSetId::new("rules"), "Rules", RuleTarget::Proxy);
    let extra = [ExtraOutbound {
        index: 0,
        via: None,
        exit: &work_exit,
        node: &work,
        socks: Some(SocksProxy {
            address: "127.0.0.1:10802".parse().unwrap(),
            username: "fixture-user",
            password: "fixture-password",
        }),
    }];
    let debug = format!(
        "{:?}",
        RenderRequest {
            node: &node,
            socks: None,
            extra: &extra,
            rules: &rules,
            lists: &[],
            settings: &Settings::default(),
            lan_segment: &[],
            lan_servers: &[],
            control: None,
            verbose_log: false,
            local_proxy: None,
        }
    );
    assert!(debug.contains("work-exit"));
    for secret in [
        "198.51.100.20",
        "203.0.113.10",
        "10802",
        "fixture-user",
        "fixture-password",
        "test-secret",
    ] {
        assert!(!debug.contains(secret), "{secret} leaked into {debug}");
    }
}

#[test]
fn tls_without_fingerprint_uses_chrome_utls() {
    let tls = tls_section(&TlsMode::Tls(Default::default()), true).unwrap();
    assert_eq!(
        tls["utls"],
        json!({ "enabled": true, "fingerprint": "chrome" })
    );
}

#[test]
fn tls_preserves_explicit_fingerprint() {
    let mut mode = TlsMode::Tls(Default::default());
    let TlsMode::Tls(params) = &mut mode else {
        unreachable!();
    };
    params.fingerprint = Some("firefox".into());
    let tls = tls_section(&mode, true).unwrap();
    assert_eq!(
        tls["utls"],
        json!({ "enabled": true, "fingerprint": "firefox" })
    );
}

#[test]
fn hysteria2_renders_quic_ports_obfs_bandwidth_and_tls_without_utls() {
    let mut node = Node {
        id: NodeId::new("test"),
        name: "Test".into(),
        server: "192.0.2.1".into(),
        port: 443,
        outbound: Outbound::Hysteria2(Hysteria2Params {
            password: "test-secret".into(),
            obfs_password: Some("test-secret-obfs".into()),
            port_ranges: vec!["20000-30000".into()],
            up_mbps: Some(100),
            down_mbps: Some(200),
        }),
        stream: StreamSettings {
            tls: TlsMode::Tls(TlsParams {
                sni: Some("example.com".into()),
                fingerprint: Some("firefox".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
        raw: None,
    };
    let outbound = proxy_outbound(&node, "proxy").unwrap();
    assert_eq!(outbound["type"], "hysteria2");
    assert_eq!(outbound["server_ports"], json!(["443:443", "20000:30000"]));
    assert_eq!(
        outbound["obfs"],
        json!({ "type": "salamander", "password": "test-secret-obfs" })
    );
    assert_eq!(outbound["password"], "test-secret");
    assert_eq!(outbound["up_mbps"], 100);
    assert_eq!(outbound["down_mbps"], 200);
    assert_eq!(outbound["tls"]["server_name"], "example.com");
    assert!(outbound["tls"].get("utls").is_none());
    assert!(outbound["tls"].get("alpn").is_none());
    let rendered = RenderedConfig {
        file_name: "config.json".into(),
        body: serde_json::to_vec(&outbound).unwrap(),
        unsupported: Vec::new(),
        unsupported_probes: Vec::new(),
    };
    assert!(!format!("{rendered:?}").contains("test-secret"));

    node.port = 20000;
    if let TlsMode::Tls(tls) = &mut node.stream.tls {
        tls.fingerprint = None;
    }
    let outbound = proxy_outbound(&node, "proxy").unwrap();
    assert_eq!(outbound["server_ports"], json!(["20000:30000"]));
    assert!(outbound["tls"].get("utls").is_none());

    let Outbound::Hysteria2(params) = &mut node.outbound else {
        unreachable!();
    };
    params.port_ranges = vec!["30001".into()];
    let outbound = proxy_outbound(&node, "proxy").unwrap();
    assert_eq!(
        outbound["server_ports"],
        json!(["20000:20000", "30001:30001"])
    );

    let Outbound::Hysteria2(params) = &mut node.outbound else {
        unreachable!();
    };
    params.port_ranges.clear();
    let outbound = proxy_outbound(&node, "proxy").unwrap();
    assert!(outbound.get("server_ports").is_none());
    assert_eq!(outbound["server_port"], 20000);

    node.stream.tls = TlsMode::Plain;
    assert!(matches!(
        proxy_outbound(&node, "proxy"),
        Err(EngineError::Unsupported(_))
    ));
}

#[test]
fn tuic_outbound_matches_golden_and_handles_optional_fields() {
    let mut node = Node {
        id: NodeId::new("tuic-node"),
        name: "TUIC".into(),
        server: "192.0.2.1".into(),
        port: 8444,
        outbound: Outbound::Tuic(TuicParams {
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            password: "test-secret".into(),
            congestion_control: Some(TuicCongestionControl::Bbr),
            udp_relay_mode: Some(TuicUdpRelayMode::Quic),
            zero_rtt_handshake: true,
            heartbeat: Some("10s".into()),
            disable_sni: true,
        }),
        stream: StreamSettings {
            tls: TlsMode::Tls(TlsParams {
                sni: Some("tuic.example.com".into()),
                alpn: vec!["h3".into()],
                fingerprint: Some("firefox".into()),
                allow_insecure: true,
                enable_session_resumption: None,
            }),
            ..Default::default()
        },
        raw: None,
    };
    let outbound = proxy_outbound(&node, "proxy").unwrap();
    let golden: Value =
        serde_json::from_str(include_str!("../tests/fixtures/tuic-outbound.json")).unwrap();
    assert_eq!(outbound, golden);
    assert!(outbound["tls"].get("utls").is_none());

    let rendered = RenderedConfig {
        file_name: "config.json".into(),
        body: serde_json::to_vec(&outbound).unwrap(),
        unsupported: Vec::new(),
        unsupported_probes: Vec::new(),
    };
    let shown = format!("{rendered:?}");
    assert!(!shown.contains("test-secret"));
    assert!(!shown.contains("00000000-0000-4000-8000-000000000001"));

    node.outbound = Outbound::Tuic(TuicParams {
        uuid: "00000000-0000-4000-8000-000000000001".into(),
        password: String::new(),
        congestion_control: None,
        udp_relay_mode: None,
        zero_rtt_handshake: false,
        heartbeat: None,
        disable_sni: false,
    });
    node.stream.tls = TlsMode::Tls(TlsParams::default());
    let minimal = proxy_outbound(&node, "proxy").unwrap();
    assert_eq!(
        minimal,
        json!({
            "tag": "proxy",
            "type": "tuic",
            "server": "192.0.2.1",
            "server_port": 8444,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "tls": { "enabled": true },
        })
    );

    node.stream.tls = TlsMode::Reality(RealityParams {
        sni: Some("tuic.example.com".into()),
        public_key: "test-key".into(),
        short_id: None,
        fingerprint: None,
    });
    assert!(matches!(
        proxy_outbound(&node, "proxy"),
        Err(EngineError::Unsupported(_))
    ));

    node.stream.tls = TlsMode::Plain;
    assert!(matches!(
        proxy_outbound(&node, "proxy"),
        Err(EngineError::Unsupported(_))
    ));
}

#[test]
fn anytls_outbound_matches_golden_and_supports_reality() {
    let mut node = Node {
        id: NodeId::new("anytls-node"),
        name: "AnyTLS".into(),
        server: "192.0.2.2".into(),
        port: 8445,
        outbound: Outbound::AnyTls(AnyTlsParams {
            password: "test-secret".into(),
            idle_session_check_interval: Some("30s".into()),
            idle_session_timeout: Some("60s".into()),
            min_idle_session: Some(2),
        }),
        stream: StreamSettings {
            tls: TlsMode::Tls(TlsParams {
                sni: Some("anytls.example.com".into()),
                alpn: vec!["h2".into(), "http/1.1".into()],
                fingerprint: Some("firefox".into()),
                allow_insecure: false,
                enable_session_resumption: None,
            }),
            ..Default::default()
        },
        raw: None,
    };
    let outbound = proxy_outbound(&node, "proxy").unwrap();
    let golden: Value =
        serde_json::from_str(include_str!("../tests/fixtures/anytls-outbound.json")).unwrap();
    assert_eq!(outbound, golden);

    node.outbound = Outbound::AnyTls(AnyTlsParams {
        password: "test-secret".into(),
        idle_session_check_interval: None,
        idle_session_timeout: None,
        min_idle_session: None,
    });
    node.stream.tls = TlsMode::Reality(RealityParams {
        sni: Some("anytls.example.com".into()),
        public_key: "test-pubkey".into(),
        short_id: Some("abcd".into()),
        fingerprint: Some("chrome".into()),
    });
    let reality = proxy_outbound(&node, "proxy").unwrap();
    assert_eq!(reality["type"], "anytls");
    assert_eq!(reality["tls"]["reality"]["enabled"], true);
    assert_eq!(reality["tls"]["reality"]["public_key"], "test-pubkey");
    assert_eq!(reality["tls"]["reality"]["short_id"], "abcd");
    assert_eq!(reality["tls"]["utls"]["fingerprint"], "chrome");
    assert!(reality.get("idle_session_check_interval").is_none());
    assert!(reality.get("idle_session_timeout").is_none());
    assert!(reality.get("min_idle_session").is_none());

    node.stream.tls = TlsMode::Plain;
    assert!(matches!(
        proxy_outbound(&node, "proxy"),
        Err(EngineError::Unsupported(_))
    ));
}

#[test]
fn tuic_and_anytls_render_in_probes_and_as_first_hop_in_a_two_hop_chain() {
    let tuic = Node {
        id: NodeId::new("tuic-probe"),
        name: "TUIC".into(),
        server: "192.0.2.1".into(),
        port: 8444,
        outbound: Outbound::Tuic(TuicParams {
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            password: "test-secret".into(),
            congestion_control: Some(TuicCongestionControl::Bbr),
            udp_relay_mode: None,
            zero_rtt_handshake: false,
            heartbeat: None,
            disable_sni: false,
        }),
        stream: StreamSettings {
            tls: TlsMode::Tls(TlsParams {
                sni: Some("tuic.example.com".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
        raw: None,
    };
    let anytls = Node {
        id: NodeId::new("anytls-probe"),
        name: "AnyTLS".into(),
        server: "192.0.2.2".into(),
        port: 8445,
        outbound: Outbound::AnyTls(AnyTlsParams {
            password: "test-secret".into(),
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: None,
        }),
        stream: StreamSettings {
            tls: TlsMode::Tls(TlsParams {
                sni: Some("anytls.example.com".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
        raw: None,
    };
    let control = rosetun_engine::ControlEndpoint {
        address: "127.0.0.1:9090".parse().unwrap(),
        secret: "fixture-secret".into(),
        delay: None,
    };
    let nodes = vec![
        ("probe-tuic".to_owned(), tuic.clone()),
        ("probe-anytls".to_owned(), anytls.clone()),
    ];
    let probe = render_probe(&ProbeRenderRequest {
        nodes: &nodes,
        socks: &[],
        detours: &[],
        interface: None,
        control: &control,
    })
    .unwrap();
    assert!(probe.unsupported_probes.is_empty());
    let probe_json: Value = serde_json::from_slice(&probe.body).unwrap();
    assert_eq!(probe_json["outbounds"][0]["type"], "tuic");
    assert_eq!(probe_json["outbounds"][1]["type"], "anytls");

    let main = shadowsocks_node("main", "203.0.113.1");
    let mut exit_b = shadowsocks_node("exit-b", "198.51.100.2");
    exit_b.outbound = Outbound::Socks5(Default::default());
    let (a, b) = (ExitId::new("a"), ExitId::new("b"));
    let rules = RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Proxy);
    let settings = Settings::default();
    for (parent, expected_type) in [(&tuic, "tuic"), (&anytls, "anytls")] {
        let extra = [
            ExtraOutbound {
                index: 0,
                via: None,
                exit: &a,
                node: parent,
                socks: None,
            },
            ExtraOutbound {
                index: 1,
                via: Some(&a),
                exit: &b,
                node: &exit_b,
                socks: None,
            },
        ];
        let rendered = render(&RenderRequest {
            node: &main,
            socks: None,
            extra: &extra,
            rules: &rules,
            lists: &[],
            settings: &settings,
            lan_segment: &[],
            lan_servers: &[],
            control: None,
            verbose_log: false,
            local_proxy: None,
        })
        .unwrap();
        let value: Value = serde_json::from_slice(&rendered.body).unwrap();
        let outbounds = value["outbounds"].as_array().unwrap();
        let hop = outbounds
            .iter()
            .find(|outbound| outbound["tag"] == "hop-exit-0")
            .unwrap();
        let second = outbounds
            .iter()
            .find(|outbound| outbound["tag"] == "exit-1")
            .unwrap();
        assert_eq!(hop["type"], expected_type);
        assert_eq!(second["detour"], "hop-exit-0");
    }
}

#[test]
fn list_matcher_is_reported_without_a_match_all_route() {
    let mut set = RuleSet::new(RuleSetId::new("set"), "Test", RuleTarget::Proxy);
    let list = Rule {
        id: RuleId::new("list"),
        enabled: true,
        matcher: RuleMatcher::List {
            list: ListId::new("1"),
            category: None,
        },
        target: RuleTarget::Direct,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    };
    assert_eq!(route_rule(&list), None);
    set.rules.push(list.clone());
    let (route, unsupported) = route_section(&set, RuleCapabilities::ALL, false);
    assert_eq!(unsupported, vec![list.id]);
    assert_eq!(route["rules"].as_array().unwrap().len(), OWN_RULES);
}

#[test]
fn list_rules_share_one_local_rule_set_and_keep_their_actions() {
    let list = ListId::new("example-list");
    let tag = list_tag(&list, None);
    let reference = ListRef {
        tag: tag.clone(),
        sha256: "a".repeat(64),
        format: UploadedListFormat::Binary,
    };
    let mut set = RuleSet::new(RuleSetId::new("set"), "Test", RuleTarget::Proxy);
    for (id, target) in [("direct", RuleTarget::Direct), ("block", RuleTarget::Block)] {
        set.rules.push(rosetun_config::Rule {
            id: RuleId::new(id),
            enabled: true,
            matcher: RuleMatcher::List {
                list: list.clone(),
                category: None,
            },
            target,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        });
    }
    let (route, unsupported) = route_section_with_lists(
        &set,
        RULE_CAPABILITIES,
        None,
        NO_PRIVATE,
        &[reference],
        &[],
        false,
    );
    assert!(unsupported.is_empty());
    assert_eq!(
        route["rule_set"],
        json!([{
            "type": "local", "tag": tag, "format": "binary", "path": format!("{tag}.srs")
        }])
    );
    assert_eq!(
        route["rules"][OWN_RULES],
        json!({
            "rule_set": [tag], "action": "route", "outbound": "direct"
        })
    );
    assert_eq!(
        route["rules"][OWN_RULES + 1],
        json!({"rule_set": [tag], "action": "reject"})
    );
    assert_eq!(
        route_section_with_lists(
            &set,
            RuleCapabilities::NONE,
            None,
            NO_PRIVATE,
            &[],
            &[],
            false,
        )
        .1
        .len(),
        2
    );
}

#[test]
fn exit_target_is_unsupported_until_renderer_can_route_it() {
    let mut set = RuleSet::new(RuleSetId::new("set"), "Test", RuleTarget::Proxy);
    set.rules.push(Rule {
        id: RuleId::new("exit"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("192.0.2.0/24".into()),
        target: RuleTarget::Exit,
        exit: Some(rosetun_config::ExitId::new("1")),

        priority: rosetun_config::FlowPriority::Normal,
    });
    let (route, unsupported) = route_section(&set, RuleCapabilities::ALL, false);
    assert_eq!(unsupported, vec![RuleId::new("exit")]);
    assert!(
        !route["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| { rule["ip_cidr"] == serde_json::json!(["192.0.2.0/24"]) })
    );
}

#[test]
fn missing_list_reference_is_unsupported_without_affecting_other_list_rules() {
    let mut set = RuleSet::new(RuleSetId::new("set"), "Test", RuleTarget::Proxy);
    let vanished = RuleId::new("vanished");
    set.rules.push(rosetun_config::Rule {
        id: vanished.clone(),
        enabled: true,
        matcher: RuleMatcher::List {
            list: ListId::new("dat"),
            category: Some("missing@ads".into()),
        },
        target: RuleTarget::Block,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    });
    let remaining = ListId::new("still-present");
    let tag = list_tag(&remaining, None);
    set.rules.push(rosetun_config::Rule {
        id: RuleId::new("remaining"),
        enabled: true,
        matcher: RuleMatcher::List {
            list: remaining,
            category: None,
        },
        target: RuleTarget::Direct,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    });
    let reference = ListRef {
        tag: tag.clone(),
        sha256: "b".repeat(64),
        format: UploadedListFormat::Source,
    };
    let (route, unsupported) = route_section_with_lists(
        &set,
        RULE_CAPABILITIES,
        None,
        NO_PRIVATE,
        &[reference],
        &[],
        false,
    );
    assert_eq!(unsupported, [vanished]);
    assert_eq!(route["rules"].as_array().unwrap().len(), OWN_RULES + 1);
    assert_eq!(
        route["rules"][OWN_RULES],
        json!({
            "rule_set": [tag], "action": "route", "outbound": "direct"
        })
    );
    assert_eq!(route["rule_set"][0]["format"], "source");
    assert_eq!(route["rule_set"][0]["path"], format!("{tag}.json"));
}

#[test]
fn unexpanded_group_is_reported_without_a_match_all_route() {
    let mut set = RuleSet::new(RuleSetId::new("set"), "Test", RuleTarget::Proxy);
    let group = Rule {
        id: RuleId::new("group"),
        enabled: true,
        matcher: RuleTemplate::RussianSites.to_group("Russian sites"),
        target: RuleTarget::Direct,
        exit: None,

        priority: rosetun_config::FlowPriority::Normal,
    };
    assert_eq!(route_rule(&group), None);
    set.rules.push(group.clone());
    let (route, unsupported) = route_section(&set, RuleCapabilities::ALL, false);
    assert_eq!(unsupported, vec![group.id]);
    assert_eq!(route["rules"].as_array().unwrap().len(), OWN_RULES);
}

fn delay_control(tags: &[&str]) -> rosetun_engine::ControlEndpoint {
    let accounts = tags
        .iter()
        .enumerate()
        .map(|(index, tag)| rosetun_engine::DelayAccount {
            tag: (*tag).to_owned(),
            password: format!("fixture-password-{index}"),
        })
        .collect();
    rosetun_engine::ControlEndpoint {
        address: "127.0.0.1:9090".parse().unwrap(),
        secret: "fixture-secret".into(),
        delay: Some(DelayInbound {
            address: "127.0.0.1:9091".parse().unwrap(),
            accounts,
        }),
    }
}

fn delay_body(
    control: &rosetun_engine::ControlEndpoint,
    socks: Option<SocksProxy<'_>>,
    extra: &[ExtraOutbound<'_>],
    local_proxy: Option<&LocalProxyListen>,
) -> Value {
    let node = shadowsocks_node("main", "203.0.113.10");
    let rules = local_proxy_rules();
    let rendered = render(&RenderRequest {
        node: &node,
        socks,
        extra,
        rules: &rules,
        lists: &[],
        settings: &Settings::default(),
        lan_segment: &[],
        lan_servers: &[],
        control: Some(control),
        verbose_log: false,
        local_proxy,
    })
    .unwrap();
    serde_json::from_slice(&rendered.body).unwrap()
}

fn rules_of(value: &Value) -> &Vec<Value> {
    value["route"]["rules"].as_array().unwrap()
}

fn mentions_the_delay_inbound(rule: &Value) -> bool {
    rule["inbound"]
        .as_array()
        .is_some_and(|tags| tags.iter().any(|tag| tag == TAG_DELAY_INBOUND))
}

#[test]
fn a_session_with_a_control_endpoint_gets_one_loopback_entry_for_timing() {
    let control = delay_control(&["proxy"]);
    let value = delay_body(&control, None, &[], None);
    let entries: Vec<_> = value["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|inbound| inbound["tag"] == TAG_DELAY_INBOUND)
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["type"], "socks");
    assert_eq!(entries[0]["listen"], "127.0.0.1");
    assert_eq!(entries[0]["listen_port"], 9091);
    assert_eq!(
        entries[0]["users"],
        json!([{ "username": "proxy", "password": "fixture-password-0" }])
    );
}

#[test]
fn subscription_requests_reach_the_main_outbound_before_user_rules() {
    let control = delay_control(&["proxy", rosetun_engine::SUBSCRIPTION_PROXY_USER]);
    let value = delay_body(&control, None, &[], None);
    let rules = rules_of(&value);
    assert_eq!(rules[1]["auth_user"], json!(["subscription"]));
    assert_eq!(rules[1]["outbound"], "proxy");
    assert_eq!(rules[1]["network"], "tcp");
    assert_eq!(rules[2]["action"], "reject");
    assert_eq!(rules[2]["inbound"], json!([TAG_DELAY_INBOUND]));
}

#[test]
fn the_entry_is_absent_without_a_control_endpoint_or_an_account() {
    let node = shadowsocks_node("main", "203.0.113.10");
    let rules = local_proxy_rules();
    let settings = Settings::default();
    let mut control = delay_control(&["proxy"]);
    let has_entry = |control: Option<&rosetun_engine::ControlEndpoint>| {
        let body = render(&RenderRequest {
            node: &node,
            socks: None,
            extra: &[],
            rules: &rules,
            lists: &[],
            settings: &settings,
            lan_segment: &[],
            lan_servers: &[],
            control,
            verbose_log: false,
            local_proxy: None,
        })
        .unwrap()
        .body;
        String::from_utf8(body).unwrap().contains(TAG_DELAY_INBOUND)
    };
    assert!(has_entry(Some(&control)));
    assert!(!has_entry(None));
    control.delay.as_mut().unwrap().accounts.clear();
    assert!(!has_entry(Some(&control)));
    control.delay = None;
    assert!(!has_entry(Some(&control)));
}

#[test]
fn every_outbound_gets_an_account_and_a_rule_before_the_users_rules() {
    let first = shadowsocks_node("first", "192.0.2.1");
    let second = shadowsocks_node("second", "198.51.100.2");
    let (a, b) = (ExitId::new("a"), ExitId::new("b"));
    let extra = [
        ExtraOutbound {
            index: 0,
            via: None,
            exit: &a,
            node: &first,
            socks: None,
        },
        ExtraOutbound {
            index: 2,
            via: None,
            exit: &b,
            node: &second,
            socks: None,
        },
    ];
    // `exit-1` has no node in this request, so its account has nothing to reach.
    let control = delay_control(&["proxy", "exit-0", "exit-1", "exit-2"]);
    let value = delay_body(&control, None, &extra, None);

    let users = value["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|inbound| inbound["tag"] == TAG_DELAY_INBOUND)
        .unwrap()["users"]
        .clone();
    let names: Vec<_> = users
        .as_array()
        .unwrap()
        .iter()
        .map(|user| user["username"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["proxy", "exit-0", "exit-2"]);

    let rules = rules_of(&value);
    for (position, tag) in ["proxy", "exit-0", "exit-2"].into_iter().enumerate() {
        assert_eq!(rules[position]["inbound"], json!([TAG_DELAY_INBOUND]));
        assert_eq!(rules[position]["auth_user"], json!([tag]));
        assert_eq!(rules[position]["action"], "route");
        assert_eq!(rules[position]["outbound"], tag);
    }
    assert_eq!(
        rules[3],
        json!({ "inbound": [TAG_DELAY_INBOUND], "action": "reject" })
    );
    // The sniffer and the user's rules come after, and none of them names the entry.
    assert_eq!(rules[4]["action"], "sniff");
    assert!(
        rules[4..]
            .iter()
            .all(|rule| !mentions_the_delay_inbound(rule))
    );
}

#[test]
fn the_entry_carries_tcp_only_and_refuses_all_else() {
    let control = delay_control(&["proxy"]);
    let value = delay_body(&control, None, &[], None);
    let rules = rules_of(&value);
    assert_eq!(rules[0]["network"], "tcp");
    // No `network`, no `auth_user`: UDP and any other account fall here.
    assert_eq!(rules[1].as_object().unwrap().len(), 2);
    assert_eq!(rules[1]["action"], "reject");
}

#[test]
fn a_node_behind_xray_is_timed_through_the_same_outbound() {
    let control = delay_control(&["proxy"]);
    let socks = SocksProxy {
        address: "127.0.0.1:10801".parse().unwrap(),
        username: "fixture-user",
        password: "fixture-password",
    };
    let value = delay_body(&control, Some(socks), &[], None);
    let proxy = value["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|outbound| outbound["tag"] == "proxy")
        .unwrap();
    assert_eq!(proxy["type"], "socks");
    assert_eq!(rules_of(&value)[0]["outbound"], "proxy");
}

#[test]
fn a_two_hop_exit_is_timed_through_its_own_outbound() {
    let first = shadowsocks_node("first", "192.0.2.1");
    let mut last = shadowsocks_node("last", "198.51.100.2");
    last.outbound = Outbound::Http(Default::default());
    let (a, b) = (ExitId::new("a"), ExitId::new("b"));
    let extra = [
        ExtraOutbound {
            index: 0,
            via: None,
            exit: &a,
            node: &first,
            socks: None,
        },
        ExtraOutbound {
            index: 1,
            via: Some(&a),
            exit: &b,
            node: &last,
            socks: None,
        },
    ];
    let control = delay_control(&["proxy", "exit-0", "exit-1"]);
    let value = delay_body(&control, None, &extra, None);
    let rules = rules_of(&value);
    assert_eq!(rules[2]["auth_user"], json!(["exit-1"]));
    assert_eq!(rules[2]["outbound"], "exit-1");
    let outbounds = value["outbounds"].as_array().unwrap();
    let last = outbounds
        .iter()
        .find(|outbound| outbound["tag"] == "exit-1")
        .unwrap();
    assert_eq!(last["detour"], "hop-exit-0");
}

#[test]
fn the_proxy_mode_keeps_its_own_inbound_apart_from_the_entry() {
    let control = delay_control(&["proxy"]);
    let listen = LocalProxyListen {
        addresses: vec!["127.0.0.1:10808".parse().unwrap()],
        dns: "127.0.0.1:53535".parse().unwrap(),
    };
    let value = delay_body(&control, None, &[], Some(&listen));
    let inbounds = value["inbounds"].as_array().unwrap();
    assert_eq!(inbounds[0]["type"], "mixed");
    assert_eq!(inbounds[0]["listen_port"], 10808);
    assert!(inbounds[0].get("users").is_none());
    assert_eq!(inbounds.last().unwrap()["tag"], TAG_DELAY_INBOUND);
    assert!(
        !inbounds
            .iter()
            .filter(|inbound| inbound["tag"] != TAG_DELAY_INBOUND)
            .any(|inbound| inbound["listen_port"] == 9091)
    );
}

#[test]
fn the_entry_passwords_stay_out_of_debug_output() {
    let control = delay_control(&["proxy"]);
    let node = shadowsocks_node("main", "203.0.113.10");
    let rules = local_proxy_rules();
    let request = RenderRequest {
        node: &node,
        socks: None,
        extra: &[],
        rules: &rules,
        lists: &[],
        settings: &Settings::default(),
        lan_segment: &[],
        lan_servers: &[],
        control: Some(&control),
        verbose_log: false,
        local_proxy: None,
    };
    let shown = format!("{request:?} {control:?}");
    assert!(!shown.contains("fixture-password"));
    assert!(!shown.contains("fixture-secret"));
    let rendered = render(&request).unwrap();
    assert!(!format!("{rendered:?}").contains("fixture-password"));
}

#[test]
fn macos_bundle_paths_and_helper_names_render_for_process_rules() {
    let node = shadowsocks_node("main", "203.0.113.10");
    let mut rules = RuleSet::new(RuleSetId::new("macos"), "macOS", RuleTarget::Proxy);
    let bundle_path = "/Applications/Visual Studio Code.app/Contents/MacOS/Electron";
    let helper_name = "Google Chrome Helper (Renderer)";
    rules.rules = vec![
        Rule {
            id: RuleId::new("bundle"),
            enabled: true,
            matcher: RuleMatcher::Process(ProcessMatch::Path(std::path::PathBuf::from(
                bundle_path,
            ))),
            target: RuleTarget::Direct,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        },
        Rule {
            id: RuleId::new("helper"),
            enabled: true,
            matcher: RuleMatcher::Process(ProcessMatch::Name(helper_name.into())),
            target: RuleTarget::Block,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        },
    ];

    let rendered = render(&RenderRequest {
        node: &node,
        socks: None,
        extra: &[],
        rules: &rules,
        lists: &[],
        settings: &Settings::default(),
        lan_segment: &[],
        lan_servers: &[],
        control: None,
        verbose_log: false,
        local_proxy: None,
    })
    .unwrap();
    assert!(rendered.unsupported.is_empty());

    let value: Value = serde_json::from_slice(&rendered.body).unwrap();
    let route_rules = rules_of(&value);

    let bundle_rule = route_rules
        .iter()
        .find(|rule| rule["process_path"] == json!([bundle_path]))
        .expect("bundle process_path rule");
    assert_eq!(bundle_rule["action"], "route");
    assert_eq!(bundle_rule["outbound"], "direct");

    let expected_regex = if cfg!(windows) {
        r"(?i)(?:^|[\\/])Google Chrome Helper \(Renderer\)$"
    } else {
        r"(?:^|[\\/])Google Chrome Helper \(Renderer\)$"
    };
    let helper_rule = route_rules
        .iter()
        .find(|rule| rule["process_path_regex"] == json!([expected_regex]))
        .expect("escaped helper process_path_regex rule");
    assert_eq!(helper_rule["action"], "reject");
}

#[test]
fn wireguard_endpoint_matches_fixture_and_omits_optional_fields() {
    let mut node = Node {
        id: NodeId::new("wg-full"),
        name: "WireGuard".into(),
        server: "192.0.2.42".into(),
        port: 51820,
        outbound: Outbound::WireGuard(rosetun_config::WireGuardParams {
            private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
            pre_shared_key: Some("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=".into()),
            address: vec!["10.0.0.2/32".into(), "fd00::2/128".into()],
            reserved: Some([1, 2, 3]),
            mtu: Some(1280),
            persistent_keepalive: Some(25),
        }),
        stream: StreamSettings::default(),
        raw: None,
    };
    let endpoint = wireguard_endpoint(&node, "proxy").unwrap();
    let golden: Value =
        serde_json::from_str(include_str!("../tests/fixtures/wireguard-endpoint.json")).unwrap();
    assert_eq!(endpoint, golden);

    node.outbound = Outbound::WireGuard(rosetun_config::WireGuardParams {
        private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
        pre_shared_key: None,
        address: vec!["10.0.0.2/32".into()],
        reserved: None,
        mtu: None,
        persistent_keepalive: None,
    });
    let minimal = wireguard_endpoint(&node, "proxy").unwrap();
    assert!(minimal.get("mtu").is_none());
    let peer = &minimal["peers"][0];
    assert!(peer.get("pre_shared_key").is_none());
    assert!(peer.get("persistent_keepalive_interval").is_none());
    assert!(peer.get("reserved").is_none());
    assert_eq!(peer["allowed_ips"], json!(["0.0.0.0/0", "::/0"]));

    node.stream.tls = TlsMode::Tls(TlsParams::default());
    assert!(matches!(
        wireguard_endpoint(&node, "proxy"),
        Err(EngineError::Unsupported(_))
    ));
}

#[test]
fn wireguard_renders_in_endpoints_probes_and_two_hop_without_duplicating_endpoint() {
    let wg = Node {
        id: NodeId::new("wg-main"),
        name: "WireGuard".into(),
        server: "192.0.2.42".into(),
        port: 51820,
        outbound: Outbound::WireGuard(rosetun_config::WireGuardParams {
            private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
            pre_shared_key: None,
            address: vec!["10.0.0.2/32".into()],
            reserved: Some([1, 2, 3]),
            mtu: Some(1280),
            persistent_keepalive: None,
        }),
        stream: StreamSettings::default(),
        raw: None,
    };
    let mut socks = shadowsocks_node("socks", "198.51.100.2");
    socks.port = 1080;
    socks.outbound = Outbound::Socks5(Default::default());

    let (a, b) = (ExitId::new("a"), ExitId::new("b"));
    let extra = [
        ExtraOutbound {
            index: 0,
            via: None,
            exit: &a,
            node: &wg,
            socks: None,
        },
        ExtraOutbound {
            index: 1,
            via: Some(&a),
            exit: &b,
            node: &socks,
            socks: None,
        },
    ];
    let mut rules = local_proxy_rules();
    rules.rules.push(Rule {
        id: RuleId::new("wg-chain"),
        enabled: true,
        matcher: RuleMatcher::Domain(DomainMatch::Suffix("example.com".into())),
        target: RuleTarget::Exit,
        exit: Some(b.clone()),

        priority: rosetun_config::FlowPriority::Normal,
    });
    let rendered = render(&RenderRequest {
        node: &wg,
        socks: None,
        extra: &extra,
        rules: &rules,
        lists: &[],
        settings: &Settings::default(),
        lan_segment: &[],
        lan_servers: &[],
        control: None,
        verbose_log: false,
        local_proxy: None,
    })
    .unwrap();
    let value: Value = serde_json::from_slice(&rendered.body).unwrap();
    let endpoints = value["endpoints"].as_array().unwrap();
    let endpoint_tags: Vec<_> = endpoints
        .iter()
        .map(|entry| entry["tag"].as_str().unwrap())
        .collect();
    // Primary `proxy` and single `exit-0` endpoint — no cloned `hop-exit-0`.
    assert_eq!(endpoint_tags, ["proxy", "exit-0"]);

    let outbounds = value["outbounds"].as_array().unwrap();
    let second = outbounds
        .iter()
        .find(|outbound| outbound["tag"] == "exit-1")
        .unwrap();
    assert_eq!(second["detour"], "exit-0");
    assert_eq!(second["network"], "tcp");
    assert!(
        !outbounds
            .iter()
            .any(|outbound| outbound["tag"] == "hop-exit-0")
    );

    // Probe places WireGuard in `endpoints` and keeps `direct` in `outbounds`.
    let control = rosetun_engine::ControlEndpoint::local().unwrap();
    let probe_nodes = [("probe-0".to_owned(), wg)];
    let probe = render_probe(&ProbeRenderRequest {
        nodes: &probe_nodes,
        socks: &[],
        detours: &[],
        interface: None,
        control: &control,
    })
    .unwrap();
    assert!(probe.unsupported_probes.is_empty());
    let probe_json: Value = serde_json::from_slice(&probe.body).unwrap();
    assert_eq!(probe_json["endpoints"][0]["tag"], "probe-0");
    assert_eq!(probe_json["endpoints"][0]["type"], "wireguard");
    assert_eq!(probe_json["outbounds"][0]["tag"], "direct");
}

#[test]
fn primary_via_worker_and_probe_detour_render_correctly() {
    let first_hop = shadowsocks_node("japan", "192.0.2.10");
    let mut proxy = shadowsocks_node("singapore", "198.51.100.20");
    proxy.outbound = Outbound::Socks5(Default::default());
    proxy.stream = StreamSettings::default();

    let worker = render_outbound_worker(
        Some(&proxy),
        Some(PrimaryViaOutbound {
            node: &first_hop,
            socks: None,
        }),
        &[],
        &[],
        false,
        LogLevel::Warn,
    )
    .unwrap();
    let json: Value = serde_json::from_slice(&worker.body).unwrap();
    let outbounds = json["outbounds"].as_array().unwrap();
    assert!(outbounds.iter().any(|o| o["tag"] == "hop-proxy"));
    let main = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
    assert_eq!(main["detour"], "hop-proxy");
    assert_eq!(main["network"], "tcp");

    let control = rosetun_engine::ControlEndpoint::local().unwrap();
    let probe_nodes = [
        ("hop-probe".to_owned(), first_hop),
        ("probe-0".to_owned(), proxy),
    ];
    let detours = [("probe-0".to_owned(), "hop-probe".to_owned())];
    let probe = render_probe(&ProbeRenderRequest {
        nodes: &probe_nodes,
        socks: &[],
        detours: &detours,
        interface: None,
        control: &control,
    })
    .unwrap();
    let probe_json: Value = serde_json::from_slice(&probe.body).unwrap();
    let probe_outbounds = probe_json["outbounds"].as_array().unwrap();
    let probed = probe_outbounds
        .iter()
        .find(|o| o["tag"] == "probe-0")
        .unwrap();
    assert_eq!(probed["detour"], "hop-probe");
    assert_eq!(probed["network"], "tcp");
}

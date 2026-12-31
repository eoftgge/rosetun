mod support;

use rosetun_config::{
    AccentPreset, AnyTlsParams, AppConfig, BalancerMember, BalancerReserve, BalancerStrategy,
    BurstObservatory, CONFIG_VERSION, ConfigError, ConnectionMode, CountryCode, DelayMode,
    DomainMatch, EngineKind, Exit, ExitId, ExitTarget, FinalMask, FormatError, HeaderCustomItem,
    HeaderCustomPacket, HeaderCustomPacketType, HeaderCustomTcp, HelloSplit, HwidScope,
    Hysteria2Params, LeastLoadSettings, List, ListFormat, ListId, ListSource, LocalProxySettings,
    Node, NodeId, Outbound, ProcessMatch, QuitAction, RealityParams, Rule, RuleId, RuleMatcher,
    RuleTarget, RuleTemplate, Selection, StreamSettings, SubscriptionId, TcpFinalMask, TlsFragment,
    TlsMode, TlsParams, Transport, TuicCongestionControl, TuicParams, TuicUdpRelayMode,
    VlessParams, WireGuardParams, XhttpExtra, XhttpMode, XhttpRange, XhttpXmux, XrayBalancer,
    XrayObservatory, from_json,
};
use serde_json::{Value, json};

const ALPHA_1: &[u8] = include_bytes!("fixtures/v0.1.0-alpha.1.json");
const ALPHA_2: &[u8] = include_bytes!("fixtures/v0.1.0-alpha.2.json");
const ALPHA_3: &[u8] = include_bytes!("fixtures/v0.1.0-alpha.3.json");
const V2: &[u8] = include_bytes!("fixtures/v2.json");
const V3: &[u8] = include_bytes!("fixtures/v3.json");
const V4: &[u8] = include_bytes!("fixtures/v4.json");
const V5: &[u8] = include_bytes!("fixtures/v5.json");
const V6: &[u8] = include_bytes!("fixtures/v6.json");
const V7: &[u8] = include_bytes!("fixtures/v7.json");
const V8: &[u8] = include_bytes!("fixtures/v8.json");
const V9: &[u8] = include_bytes!("fixtures/v9.json");
const V10: &[u8] = include_bytes!("fixtures/v10.json");
const V11: &[u8] = include_bytes!("fixtures/v11.json");
const V12: &[u8] = include_bytes!("fixtures/v12.json");
const V13: &[u8] = include_bytes!("fixtures/v13.json");
const V14: &[u8] = include_bytes!("fixtures/v14.json");
const V15: &[u8] = include_bytes!("fixtures/v15.json");
const V16: &[u8] = include_bytes!("fixtures/v16.json");
const V17: &[u8] = include_bytes!("fixtures/v17.json");
const V18: &[u8] = include_bytes!("fixtures/v18.json");

#[test]
fn subscription_vpn_updates_are_enabled_when_migrating_released_settings() {
    let loaded = from_json(V8).unwrap();
    assert!(loaded.0.interface.subscriptions_via_vpn);
    let mut value: Value = serde_json::from_slice(V9).unwrap();
    value["interface"]["subscriptions_via_vpn"] = json!(false);
    let loaded = from_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(!loaded.0.interface.subscriptions_via_vpn);
}

fn current_config() -> AppConfig {
    let mut config = support::legacy_config();
    config.version = CONFIG_VERSION;
    config.settings.engine = EngineKind::SingBox;
    config.interface.check_updates = false;
    config.interface.skipped_version = Some("v9.9.9-test".to_owned());
    config.interface.last_update_check = Some(1_700_000_003);
    config.subscriptions[1].nodes.push(Node {
        id: NodeId::new("hysteria2"),
        name: "Hysteria2".to_owned(),
        server: "192.0.2.20".to_owned(),
        port: 8443,
        outbound: Outbound::Hysteria2(Hysteria2Params {
            password: "test-secret".to_owned(),
            obfs_password: Some("test-secret-obfs".to_owned()),
            port_ranges: vec!["8443-8445".to_owned(), "9443".to_owned()],
            up_mbps: Some(100),
            down_mbps: Some(200),
        }),
        stream: StreamSettings {
            transport: Transport::Tcp,
            tls: TlsMode::Tls(TlsParams {
                sni: Some("hysteria.example.com".to_owned()),
                alpn: vec!["h3".to_owned()],
                allow_insecure: false,
                fingerprint: Some("chrome".to_owned()),
                enable_session_resumption: None,
                ..Default::default()
            }),
            finalmask: None,
        },
        raw: None,
    });
    config.lists = vec![
        List {
            id: ListId::new("1"),
            name: "Example domains".to_owned(),
            source: ListSource::Url("https://lists.example.com/example.txt".to_owned()),
            format: ListFormat::Text,
            updated_at: Some(1_700_000_004),
            size: Some(12),
            sha256: Some(
                "391196688aa55d3321deffa736f8d103b4813470952b748e9c2c9deb17fa60f5".to_owned(),
            ),
            categories: Vec::new(),
            auto_update: true,
        },
        List {
            id: ListId::new("2"),
            name: "Example categories".to_owned(),
            source: ListSource::File {
                original_name: "geosite.dat".to_owned(),
            },
            format: ListFormat::GeoSite,
            updated_at: Some(1_700_000_005),
            size: Some(7),
            sha256: Some("a".repeat(64)),
            categories: vec!["example".to_owned()],
            auto_update: true,
        },
    ];
    config.rule_sets[0].rules.push(Rule {
        id: RuleId::new("list-example"),
        enabled: true,
        matcher: RuleMatcher::List {
            list: ListId::new("2"),
            category: Some("example@cn".to_owned()),
        },
        target: RuleTarget::Direct,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    config
}

fn format_five_config() -> AppConfig {
    let mut config = current_config();
    let country = CountryCode::parse("CN").unwrap();
    config.exits = vec![
        Exit {
            via: None,
            id: ExitId::new("node-exit"),
            name: "Example node exit".to_owned(),
            target: ExitTarget::Node {
                selection: Selection {
                    subscription: SubscriptionId::new("subscription-one"),
                    node: NodeId::new("vless-reality"),
                },
                fallback: Some(country.clone()),
            },
        },
        Exit {
            via: None,
            id: ExitId::new("country-exit"),
            name: "Example country exit".to_owned(),
            target: ExitTarget::Country(country),
        },
    ];
    config.rule_sets[0].rules[0].target = RuleTarget::Exit;
    config.rule_sets[0].rules[0].exit = Some(ExitId::new("node-exit"));
    config
}

fn range(from: u32, to: u32) -> Option<XhttpRange> {
    Some(XhttpRange { from, to })
}

fn format_six_config() -> AppConfig {
    let mut config = format_five_config();
    config.subscriptions[1].nodes.push(Node {
        id: NodeId::new("vless-xhttp"),
        name: "VLESS XHTTP".to_owned(),
        server: "192.0.2.30".to_owned(),
        port: 443,
        outbound: Outbound::Vless(VlessParams {
            uuid: "00000000-0000-4000-8000-000000000030".to_owned(),
            flow: None,
        }),
        stream: StreamSettings {
            transport: Transport::Xhttp {
                path: "/example-xhttp".to_owned(),
                host: Some("xhttp.example.com".to_owned()),
                mode: XhttpMode::StreamOne,
                extra: XhttpExtra {
                    headers: [("X-Example".to_owned(), "example-value".to_owned())].into(),
                    x_padding_bytes: range(100, 1000),
                    no_grpc_header: true,
                    no_sse_header: true,
                    sc_max_each_post_bytes: range(1_000_000, 1_000_000),
                    sc_min_posts_interval_ms: range(10, 50),
                    sc_max_buffered_posts: Some(30),
                    xmux: Some(XhttpXmux {
                        max_concurrency: range(16, 32),
                        max_connections: None,
                        c_max_reuse_times: range(0, 0),
                        h_max_request_times: range(600, 900),
                        h_max_reusable_secs: range(1800, 3000),
                        h_keep_alive_period: Some(0),
                    }),
                },
            },
            tls: TlsMode::Reality(RealityParams {
                sni: Some("example.com".to_owned()),
                public_key: "test-public-key".to_owned(),
                short_id: Some("0123abcd".to_owned()),
                fingerprint: Some("chrome".to_owned()),
                mldsa65_verify: None,
            }),
            finalmask: None,
        },
        raw: None,
    });
    config
}

fn format_seven_config() -> AppConfig {
    let mut config = format_six_config();
    config.subscriptions[1].hwid_scope = HwidScope::Provider;
    config.interface.accent = AccentPreset::TokyoNight;
    config.interface.recent_servers = vec![
        Selection {
            subscription: SubscriptionId::new("subscription-one"),
            node: NodeId::new("vless-reality"),
        },
        Selection {
            subscription: SubscriptionId::new("subscription-two"),
            node: NodeId::new("trojan-grpc"),
        },
    ];
    config.interface.notifications = false;
    config.interface.newest_release = Some("9.9.10".to_owned());
    config.interface.announced_update = Some("9.9.10".to_owned());
    config.interface.quit_action = QuitAction::KeepConnected;
    config
}

fn expected_migrated_legacy_config() -> AppConfig {
    let mut config = support::legacy_config();
    config.version = CONFIG_VERSION;
    config.settings.engine = EngineKind::SingBox;
    config
}

fn value(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("fixture contains JSON")
}

fn with_migrated_accent(mut config: Value) -> Value {
    if let Some(accent) = config
        .get_mut("interface")
        .and_then(|interface| interface.get_mut("accent"))
    {
        let migrated = match accent.as_str().unwrap_or_default() {
            "rose" => "rose",
            "graphite" | "rose_pine" => "rose_pine",
            "lilac" | "catppuccin_mocha" => "catppuccin_mocha",
            "teal" | "tokyo_night" => "tokyo_night",
            "cocoa" | "amber" | "kanagawa" => "kanagawa",
            "dracula" => "dracula",
            "black" | "pure_black" => "pure_black",
            "white" | "one_light" => "one_light",
            _ => "rose",
        };
        *accent = json!(migrated);
    }
    config
}

#[test]
fn migration_from_fourteen_remaps_accents_to_format_fifteen() {
    let (migrated, migrated_from) = from_json(V14).expect("version fourteen should migrate");
    let (current, current_migrated) = from_json(V15).expect("version fifteen should load");
    assert_eq!(migrated_from, Some(14));
    assert_eq!(current_migrated, Some(15));
    assert_eq!(migrated.version, CONFIG_VERSION);
    assert_eq!(migrated, current);

    for (legacy, expected_preset, expected_key) in [
        ("rose", AccentPreset::Rose, "rose"),
        ("graphite", AccentPreset::RosePine, "rose_pine"),
        ("lilac", AccentPreset::CatppuccinMocha, "catppuccin_mocha"),
        ("teal", AccentPreset::TokyoNight, "tokyo_night"),
        ("cocoa", AccentPreset::Kanagawa, "kanagawa"),
        ("amber", AccentPreset::Kanagawa, "kanagawa"),
        ("black", AccentPreset::PureBlack, "pure_black"),
        ("white", AccentPreset::OneLight, "one_light"),
        ("unknown_legacy", AccentPreset::Rose, "rose"),
    ] {
        let mut input = value(V14);
        input["interface"]["accent"] = json!(legacy);

        let (config, migrated_from) =
            from_json(&serde_json::to_vec(&input).unwrap()).expect("version fourteen migrates");
        assert_eq!(migrated_from, Some(14));
        assert_eq!(config.interface.accent, expected_preset);
        assert_eq!(
            serde_json::to_value(&config).unwrap()["interface"]["accent"],
            json!(expected_key),
            "legacy accent {legacy} must serialize as {expected_key}"
        );
    }

    for (preset, key) in [
        (AccentPreset::Rose, "rose"),
        (AccentPreset::RoseGarden, "rose_garden"),
        (AccentPreset::RosePine, "rose_pine"),
        (AccentPreset::CatppuccinMocha, "catppuccin_mocha"),
        (AccentPreset::TokyoNight, "tokyo_night"),
        (AccentPreset::Kanagawa, "kanagawa"),
        (AccentPreset::Everforest, "everforest"),
        (AccentPreset::PureBlack, "pure_black"),
        (AccentPreset::OneLight, "one_light"),
    ] {
        let mut input = value(V15);
        input["interface"]["accent"] = json!(key);

        let (config, migrated_from) =
            from_json(&serde_json::to_vec(&input).unwrap()).expect("version fifteen loads");
        assert_eq!(migrated_from, Some(15));
        assert_eq!(config.interface.accent, preset);
    }
}

#[test]
fn released_configurations_migrate_to_the_expected_configuration() {
    assert_eq!(
        CONFIG_VERSION, 18,
        "add a fixture when bumping the settings format; v18.json and older are frozen"
    );
    let expected = expected_migrated_legacy_config();

    for (name, bytes) in [
        ("v0.1.0-alpha.1", ALPHA_1),
        ("v0.1.0-alpha.2", ALPHA_2),
        ("v0.1.0-alpha.3", ALPHA_3),
    ] {
        let (config, migrated_from) = from_json(bytes).unwrap_or_else(|error| {
            panic!("{name} fixture should load: {error}");
        });
        assert_eq!(
            migrated_from,
            Some(1),
            "{name} must report its source version"
        );
        assert_eq!(config, expected, "{name} must preserve every saved setting");
    }
}

#[test]
fn current_configuration_fixture_guards_the_serialized_format() {
    let mut expected = format_seven_config();
    for (protocol, tls) in [("http", false), ("https", true), ("socks5", false)] {
        let credentials = rosetun_config::ProxyCredentials {
            username: "fixture-user".into(),
            password: "fixture-password".into(),
        };
        expected.subscriptions[1].nodes.push(Node {
            id: NodeId::new(protocol),
            name: protocol.into(),
            server: "2001:db8::1".into(),
            port: 8080,
            outbound: if protocol == "socks5" {
                Outbound::Socks5(credentials)
            } else {
                Outbound::Http(credentials)
            },
            stream: StreamSettings {
                tls: if tls {
                    TlsMode::Tls(TlsParams::default())
                } else {
                    TlsMode::Plain
                },
                ..Default::default()
            },
            raw: None,
        });
    }
    expected.subscriptions[1].nodes.push(Node {
        id: NodeId::new("tuic"),
        name: "TUIC".into(),
        server: "192.0.2.40".into(),
        port: 8444,
        outbound: Outbound::Tuic(TuicParams {
            uuid: "00000000-0000-4000-8000-000000000040".into(),
            password: "test-secret".into(),
            congestion_control: Some(TuicCongestionControl::Bbr),
            udp_relay_mode: Some(TuicUdpRelayMode::Native),
            zero_rtt_handshake: true,
            heartbeat: Some("10s".into()),
            disable_sni: false,
        }),
        stream: StreamSettings {
            transport: Transport::Tcp,
            tls: TlsMode::Tls(TlsParams {
                sni: Some("tuic.example.com".into()),
                alpn: vec!["h3".into()],
                allow_insecure: false,
                fingerprint: None,
                enable_session_resumption: None,
                ..Default::default()
            }),
            finalmask: None,
        },
        raw: None,
    });
    expected.subscriptions[1].nodes.push(Node {
        id: NodeId::new("anytls"),
        name: "AnyTLS".into(),
        server: "192.0.2.41".into(),
        port: 8445,
        outbound: Outbound::AnyTls(AnyTlsParams {
            password: "test-secret".into(),
            idle_session_check_interval: Some("30s".into()),
            idle_session_timeout: Some("1m".into()),
            min_idle_session: Some(2),
        }),
        stream: StreamSettings {
            transport: Transport::Tcp,
            tls: TlsMode::Tls(TlsParams {
                sni: Some("anytls.example.com".into()),
                alpn: vec!["h2".into(), "http/1.1".into()],
                allow_insecure: false,
                fingerprint: Some("chrome".into()),
                enable_session_resumption: None,
                ..Default::default()
            }),
            finalmask: None,
        },
        raw: None,
    });
    expected.subscriptions[1].nodes.push(Node {
        id: NodeId::new("wireguard"),
        name: "WireGuard".into(),
        server: "192.0.2.42".into(),
        port: 51820,
        outbound: Outbound::WireGuard(WireGuardParams {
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
    });
    expected.subscriptions[1].nodes.push(Node {
        id: NodeId::new("xray-balancer"),
        name: "Balanced NL".into(),
        server: "192.0.2.43".into(),
        port: 443,
        outbound: Outbound::XrayBalancer(Box::new(XrayBalancer {
            members: vec![
                BalancerMember {
                    tag: "proxy".into(),
                    server: "192.0.2.43".into(),
                    port: 443,
                    outbound: Outbound::Vless(VlessParams {
                        uuid: "00000000-0000-4000-8000-000000000043".into(),
                        flow: Some("xtls-rprx-vision".into()),
                    }),
                    stream: StreamSettings {
                        transport: Transport::Tcp,
                        tls: TlsMode::Reality(RealityParams {
                            sni: Some("reality.example.com".into()),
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
                    server: "192.0.2.44".into(),
                    port: 443,
                    outbound: Outbound::Vless(VlessParams {
                        uuid: "00000000-0000-4000-8000-000000000043".into(),
                        flow: Some("xtls-rprx-vision".into()),
                    }),
                    stream: StreamSettings {
                        transport: Transport::Tcp,
                        tls: TlsMode::Tls(TlsParams {
                            sni: Some("mask.example.com".into()),
                            alpn: vec!["http/1.1".into()],
                            allow_insecure: false,
                            fingerprint: Some("firefox".into()),
                            enable_session_resumption: Some(false),
                            ..Default::default()
                        }),
                        finalmask: Some(FinalMask {
                            tcp: vec![TcpFinalMask::HeaderCustom(HeaderCustomTcp {
                                clients: Vec::new(),
                                servers: vec![vec![HeaderCustomItem {
                                    delay: None,
                                    rand: None,
                                    rand_range: None,
                                    packet_type: Some(HeaderCustomPacketType::Str),
                                    packet: Some(HeaderCustomPacket::Text(
                                        "SSH-2.0-OpenSSH_9.6p1\r\n".into(),
                                    )),
                                }]],
                                errors: Vec::new(),
                            })],
                        }),
                    },
                },
            ],
            reserves: Vec::new(),
            selector: vec!["proxy".into()],
            fallback_tag: Some("mask".into()),
            strategy: BalancerStrategy::LeastLoad(LeastLoadSettings {
                expected: None,
                max_rtt: Some("3000ms".into()),
                tolerance_bp: Some(5000),
                baselines: Vec::new(),
            }),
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
    });
    expected.settings.tls_fragment = TlsFragment {
        enabled: true,
        packets: "1-3".parse().unwrap(),
        length: "100-200".parse().unwrap(),
        interval: "10-20".parse().unwrap(),
    };
    expected.settings.connection_mode = ConnectionMode::SystemProxy;
    expected.settings.local_proxy = LocalProxySettings {
        port: 20808,
        share_on_lan: true,
    };
    expected.interface.delay_mode = DelayMode::Full;
    expected.interface.show_country_flags = false;
    // Keep the v13 serialized fixture OS-independent by replacing the 4 migrated
    // template rules (some of which contain OS-specific process names) with
    // deterministic group rules.
    expected.rule_sets[0]
        .rules
        .retain(|rule| !rule.id.as_str().starts_with("template-"));
    expected.rule_sets[0].rules.push(Rule {
        id: RuleId::new("group-example"),
        enabled: true,
        matcher: RuleMatcher::Group {
            name: "Example group".into(),
            items: vec![
                RuleMatcher::Domain(DomainMatch::Suffix("youtube.com".into())),
                RuleMatcher::Process(ProcessMatch::Name("example.exe".into())),
                RuleMatcher::IpCidr("198.51.100.0/24".into()),
            ],
        },
        target: RuleTarget::Proxy,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    expected.interface.auto_update_lists = false;
    expected.lists[0].auto_update = false;
    expected.interface.startup_reminder_hidden = true;
    expected.subscriptions[1].unknown_options = vec![rosetun_config::UnknownOption {
        name: "pqv".to_owned(),
        choice: rosetun_config::OptionChoice::Keep,
        nodes: vec![expected.subscriptions[1].nodes[0].id.clone()],
    }];
    expected.subscriptions[1].favorites = vec![expected.subscriptions[1].nodes[0].id.clone()];
    let Outbound::XrayBalancer(mut chain) = expected.subscriptions[1]
        .nodes
        .last()
        .unwrap()
        .outbound
        .clone()
    else {
        panic!("the balancer is the last node of format 17");
    };
    chain.reserves = vec![BalancerReserve {
        selector: vec!["mask".into()],
        strategy: BalancerStrategy::RoundRobin,
    }];
    chain.fallback_tag = None;
    let vless = || {
        Outbound::Vless(VlessParams {
            uuid: "00000000-0000-4000-8000-000000000045".into(),
            flow: None,
        })
    };
    let ech = Some("AAT+DQAA".to_owned());
    for (id, outbound, tls) in [
        (
            "xray-balancer-chain",
            Outbound::XrayBalancer(chain),
            TlsMode::Plain,
        ),
        (
            "certificate-pin",
            vless(),
            TlsMode::Tls(TlsParams {
                pinned_certificates: vec!["ab".repeat(32)],
                verify_names: vec!["name.example.com".into()],
                ech: ech.clone(),
                ..TlsParams::default()
            }),
        ),
        (
            "public-key-pin",
            vless(),
            TlsMode::Tls(TlsParams {
                pinned_public_keys: vec!["AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into()],
                ech,
                hello_split: Some(HelloSplit {
                    segments: true,
                    records: true,
                    fallback_delay: Some("300ms".into()),
                }),
                ..TlsParams::default()
            }),
        ),
        (
            "post-quantum",
            vless(),
            TlsMode::Reality(RealityParams {
                sni: None,
                public_key: "test-public-key".into(),
                short_id: None,
                fingerprint: None,
                mldsa65_verify: Some("A".repeat(2603)),
            }),
        ),
    ] {
        expected.subscriptions[1].nodes.push(Node {
            id: NodeId::new(id),
            name: id.into(),
            server: "192.0.2.45".into(),
            port: 443,
            outbound,
            stream: StreamSettings {
                tls,
                ..StreamSettings::default()
            },
            raw: None,
        });
    }
    let (loaded, migrated_from) = from_json(V18).expect("current fixture should load");

    assert_eq!(migrated_from, None);
    assert_eq!(loaded, expected);
    assert_eq!(loaded.exits.len(), 2);
    assert!(matches!(
        &loaded.exits[0].target,
        ExitTarget::Node { selection, fallback }
            if selection.subscription == SubscriptionId::new("subscription-one")
                && selection.node == NodeId::new("vless-reality")
                && fallback.as_ref() == CountryCode::parse("CN").as_ref()
    ));
    assert_eq!(
        loaded.exits[1].target,
        ExitTarget::Country(CountryCode::parse("CN").unwrap())
    );
    assert_eq!(loaded.rule_sets[0].rules[0].target, RuleTarget::Exit);
    assert_eq!(
        loaded.rule_sets[0].rules[0].exit,
        Some(loaded.exits[0].id.clone())
    );
    let encoded = serde_json::to_vec(&loaded).expect("serialize current fixture");
    let (round_trip, migrated_from) = from_json(&encoded).expect("current fixture round trip");
    assert_eq!(migrated_from, None);
    assert_eq!(round_trip.exits, loaded.exits);
    assert!(!round_trip.interface.show_country_flags);
    assert_eq!(
        round_trip.rule_sets[0].rules[0],
        loaded.rule_sets[0].rules[0]
    );
    assert_eq!(
        serde_json::to_value(&expected).expect("serialize expected configuration"),
        value(V18),
        "the serialized configuration shape changed; rewrite v18.json until a release freezes format 18, then open the next one"
    );
}

#[test]
fn saved_tun_backend_names_are_ignored() {
    for fixture in [V13, V14] {
        let (expected, migration) = from_json(fixture).unwrap();
        for name in ["sing_tun", "native_mixed"] {
            let mut legacy = value(fixture);
            legacy["settings"]["tun"]["backend"] = json!(name);
            let (loaded, loaded_migration) =
                from_json(&serde_json::to_vec(&legacy).unwrap()).unwrap();
            assert_eq!(loaded_migration, migration);
            assert_eq!(loaded, expected);
        }
    }
}

#[test]
fn migration_from_sixteen_shows_the_startup_reminder_and_preserves_saved_settings() {
    let (config, migrated_from) = from_json(V16).unwrap();
    assert_eq!(migrated_from, Some(16));
    assert!(!config.interface.startup_reminder_hidden);
    let mut expected = value(V16);
    expected["version"] = json!(CONFIG_VERSION);
    assert_eq!(serde_json::to_value(config).unwrap(), expected);
}

#[test]
fn migration_from_seventeen_preserves_saved_settings() {
    let (config, migrated_from) = from_json(V17).unwrap();
    assert_eq!(migrated_from, Some(17));
    let mut expected = value(V17);
    expected["version"] = json!(CONFIG_VERSION);
    assert_eq!(serde_json::to_value(config).unwrap(), expected);
}

#[test]
fn migration_from_twelve_preserves_saved_settings() {
    let (config, migrated_from) = from_json(V12).unwrap();
    assert_eq!(migrated_from, Some(12));
    let mut expected = with_migrated_accent(value(V12));
    expected["version"] = json!(CONFIG_VERSION);
    assert_eq!(serde_json::to_value(config).unwrap(), expected);
}

fn with_migrated_templates(mut config: Value) -> Value {
    let language = config
        .get("interface")
        .and_then(|interface| interface.get("language"))
        .and_then(Value::as_str)
        .and_then(rosetun_i18n::Language::from_setting_key)
        .unwrap_or(rosetun_i18n::Language::English);
    if let Some(rule_sets) = config.get_mut("rule_sets").and_then(Value::as_array_mut) {
        for set in rule_sets {
            if let Some(rules) = set.get_mut("rules").and_then(Value::as_array_mut) {
                for rule in rules {
                    if let Some(key) = rule
                        .get("matcher")
                        .and_then(|matcher| matcher.get("template"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        && let Some(template) = RuleTemplate::from_key(&key)
                    {
                        rule["matcher"] = serde_json::to_value(
                            template.to_group(template.default_name(language)),
                        )
                        .unwrap();
                    }
                }
            }
        }
    }
    with_migrated_accent(config)
}

#[test]
fn migration_from_eleven_converts_templates_to_editable_groups() {
    let (config, migrated_from) = from_json(V11).unwrap();
    assert_eq!(migrated_from, Some(11));
    let mut expected = with_migrated_templates(value(V11));
    expected["version"] = json!(CONFIG_VERSION);
    assert_eq!(serde_json::to_value(&config).unwrap(), expected);

    let mut ru = value(V11);
    ru["interface"]["language"] = json!("russian");
    let (ru_config, migrated_from) = from_json(&serde_json::to_vec(&ru).unwrap()).unwrap();
    assert_eq!(migrated_from, Some(11));
    assert!(ru_config.rule_sets[0].rules.iter().any(|rule| {
        matches!(&rule.matcher, RuleMatcher::Group { name, .. } if name == "Российские сайты")
    }));
}

#[test]
fn migration_from_ten_preserves_saved_settings() {
    let (config, migrated_from) = from_json(V10).unwrap();
    assert_eq!(migrated_from, Some(10));
    let mut expected = with_migrated_templates(value(V10));
    expected["version"] = json!(CONFIG_VERSION);
    assert_eq!(serde_json::to_value(config).unwrap(), expected);
}

#[test]
fn migration_from_nine_enables_flags_and_preserves_saved_settings() {
    let (config, migrated_from) = from_json(V9).unwrap();
    assert_eq!(migrated_from, Some(9));
    let mut expected = with_migrated_templates(value(V9));
    expected["version"] = json!(CONFIG_VERSION);
    expected["interface"]["show_country_flags"] = json!(true);
    assert_eq!(serde_json::to_value(config).unwrap(), expected);
}

/// Settings saved by an older release have no fragmentation; loading adds it switched off.
/// The format 8 and 9 fields an older file gets when it is loaded.
fn with_default_fragmentation(mut config: Value) -> Value {
    config["interface"]["delay_mode"] = json!("repeated");
    config["interface"]["subscriptions_via_vpn"] = json!(true);
    config["interface"]["show_country_flags"] = json!(true);
    config["settings"]["tls_fragment"] = serde_json::to_value(TlsFragment::default()).unwrap();
    config["settings"]["private_networks"] = json!(false);
    config["settings"]["connection_mode"] = json!("tun");
    config["settings"]["local_proxy"] =
        serde_json::to_value(LocalProxySettings::default()).unwrap();
    with_migrated_templates(config)
}

#[test]
fn a_local_proxy_port_below_the_system_range_is_refused() {
    let mut config = value(V8);
    config["settings"]["local_proxy"]["port"] = json!(80);
    assert!(matches!(
        from_json(&serde_json::to_vec(&config).unwrap()),
        Err(FormatError::Config(ConfigError::InvalidLocalProxyPort))
    ));
}

fn with_machine_scope(mut config: Value) -> Value {
    for subscription in config["subscriptions"].as_array_mut().unwrap() {
        subscription["hwid_scope"] = json!("machine");
    }
    config
}

#[test]
fn version_seven_migration_changes_only_the_version() {
    let (config, migrated_from) = from_json(V7).unwrap();
    assert_eq!(migrated_from, Some(7));
    assert_eq!(config, format_seven_config());
    let mut expected = with_default_fragmentation(value(V7));
    expected["version"] = json!(CONFIG_VERSION);
    assert_eq!(serde_json::to_value(config).unwrap(), expected);
}

#[test]
fn version_five_loads_and_saves_as_version_seven() {
    let (config, migrated_from) = from_json(V5).expect("version five should migrate");
    assert_eq!(migrated_from, Some(5));
    assert_eq!(config, format_five_config());

    let mut expected = with_default_fragmentation(with_machine_scope(value(V5)));
    expected["version"] = json!(CONFIG_VERSION);
    expected["interface"]["accent"] = json!("rose");
    expected["interface"]["notifications"] = json!(true);
    expected["interface"]["quit_action"] = json!("ask");
    assert_eq!(
        serde_json::to_value(&config).expect("serialize migrated configuration"),
        expected
    );
}

#[test]
fn version_six_keeps_the_machine_id_of_every_subscription() {
    let (config, migrated_from) = from_json(V6).expect("version six should migrate");
    assert_eq!(migrated_from, Some(6));
    assert_eq!(config, format_six_config());
    assert!(
        config
            .subscriptions
            .iter()
            .all(|subscription| subscription.hwid_scope == HwidScope::Machine)
    );

    let mut expected = with_default_fragmentation(with_machine_scope(value(V6)));
    expected["version"] = json!(CONFIG_VERSION);
    expected["interface"]["accent"] = json!("rose");
    expected["interface"]["notifications"] = json!(true);
    expected["interface"]["quit_action"] = json!("ask");
    assert_eq!(
        serde_json::to_value(&config).expect("serialize migrated configuration"),
        expected
    );
}

#[test]
fn version_six_overrides_a_stray_hwid_scope_with_machine() {
    let mut input = value(V6);
    input["subscriptions"][0]["hwid_scope"] = json!("provider");

    let (config, _) = from_json(&serde_json::to_vec(&input).unwrap()).expect("version six");
    assert_eq!(config.subscriptions[0].hwid_scope, HwidScope::Machine);
}

#[test]
fn a_format_seven_subscription_without_hwid_scope_keeps_the_machine_id() {
    let mut input = value(V7);
    input["subscriptions"][1]
        .as_object_mut()
        .unwrap()
        .remove("hwid_scope");

    let (config, migrated_from) =
        from_json(&serde_json::to_vec(&input).unwrap()).expect("hand-edited format seven");
    assert_eq!(migrated_from, Some(7));
    assert_eq!(config.subscriptions[1].hwid_scope, HwidScope::Machine);
}

#[test]
fn a_format_seven_interface_without_accent_reads_as_rose() {
    let mut input = value(V7);
    input["interface"].as_object_mut().unwrap().remove("accent");

    let (config, migrated_from) =
        from_json(&serde_json::to_vec(&input).unwrap()).expect("format seven without accent");
    assert_eq!(migrated_from, Some(7));
    assert_eq!(config.interface.accent, AccentPreset::Rose);
}

#[test]
fn a_format_seven_interface_without_notifications_shows_them() {
    let mut input = value(V7);
    input["interface"]
        .as_object_mut()
        .unwrap()
        .remove("notifications");

    let (config, migrated_from) = from_json(&serde_json::to_vec(&input).unwrap())
        .expect("format seven without notifications");
    assert_eq!(migrated_from, Some(7));
    assert!(config.interface.notifications);
}

#[test]
fn a_format_seven_interface_without_a_found_release_has_none() {
    let mut input = value(V7);
    input["interface"]
        .as_object_mut()
        .unwrap()
        .remove("newest_release");
    input["interface"]
        .as_object_mut()
        .unwrap()
        .remove("announced_update");

    let (config, migrated_from) = from_json(&serde_json::to_vec(&input).unwrap())
        .expect("format seven without a found release");
    assert_eq!(migrated_from, Some(7));
    assert_eq!(config.interface.newest_release, None);
    assert_eq!(config.interface.announced_update, None);
    let saved = serde_json::to_value(&config).unwrap();
    assert!(
        saved["interface"].get("newest_release").is_none()
            && saved["interface"].get("announced_update").is_none(),
        "an empty record is left out"
    );
}

#[test]
fn a_format_seven_interface_without_recent_servers_has_none() {
    let mut input = value(V7);
    input["interface"]
        .as_object_mut()
        .unwrap()
        .remove("recent_servers");

    let (config, migrated_from) = from_json(&serde_json::to_vec(&input).unwrap())
        .expect("format seven without recent servers");
    assert_eq!(migrated_from, Some(7));
    assert!(config.interface.recent_servers.is_empty());
    assert!(
        serde_json::to_value(&config).unwrap()["interface"]
            .get("recent_servers")
            .is_none(),
        "an empty list is left out"
    );
}

#[test]
fn every_accent_keeps_its_stored_name() {
    for (accent, name) in [
        (AccentPreset::Rose, "rose"),
        (AccentPreset::RoseGarden, "rose_garden"),
        (AccentPreset::RosePine, "rose_pine"),
        (AccentPreset::CatppuccinMocha, "catppuccin_mocha"),
        (AccentPreset::TokyoNight, "tokyo_night"),
        (AccentPreset::Kanagawa, "kanagawa"),
        (AccentPreset::Everforest, "everforest"),
        (AccentPreset::PureBlack, "pure_black"),
        (AccentPreset::OneLight, "one_light"),
    ] {
        assert_eq!(serde_json::to_value(accent).unwrap(), json!(name));
    }
}

#[test]
fn an_unknown_accent_reads_as_rose_instead_of_failing() {
    for unknown in [json!("violet"), json!(3), json!(null)] {
        let mut input = value(V7);
        input["interface"]["accent"] = unknown;

        let (config, _) =
            from_json(&serde_json::to_vec(&input).unwrap()).expect("an unknown accent loads");
        assert_eq!(config.interface.accent, AccentPreset::Rose);
    }
}

#[test]
fn every_quit_action_keeps_its_stored_name() {
    for (action, name) in [
        (QuitAction::Ask, "ask"),
        (QuitAction::Disconnect, "disconnect"),
        (QuitAction::KeepConnected, "keep_connected"),
    ] {
        assert_eq!(serde_json::to_value(action).unwrap(), json!(name));
    }
}

#[test]
fn a_format_seven_interface_without_a_quit_action_asks() {
    let mut input = value(V7);
    input["interface"]
        .as_object_mut()
        .unwrap()
        .remove("quit_action");

    let (config, migrated_from) = from_json(&serde_json::to_vec(&input).unwrap())
        .expect("format seven without a quit action");
    assert_eq!(migrated_from, Some(7));
    assert_eq!(config.interface.quit_action, QuitAction::Ask);
}

#[test]
fn an_unknown_quit_action_reads_as_ask_instead_of_failing() {
    for unknown in [json!("hibernate"), json!(3), json!(null)] {
        let mut input = value(V7);
        input["interface"]["quit_action"] = unknown;

        let (config, _) =
            from_json(&serde_json::to_vec(&input).unwrap()).expect("an unknown quit action loads");
        assert_eq!(config.interface.quit_action, QuitAction::Ask);
    }
}

#[test]
fn xhttp_without_extra_omits_it_and_reads_defaults() {
    let mut input = value(V6);
    let nodes = &mut input["subscriptions"][1]["nodes"];
    let last = nodes.as_array().unwrap().len() - 1;
    nodes[last]["stream"]["transport"] = json!({ "xhttp": { "path": "/example-xhttp" } });

    let (config, _) = from_json(&serde_json::to_vec(&input).unwrap()).expect("minimal XHTTP");
    let node = config.subscriptions[1].nodes.last().unwrap();
    assert_eq!(
        node.stream.transport,
        Transport::Xhttp {
            path: "/example-xhttp".to_owned(),
            host: None,
            mode: XhttpMode::Auto,
            extra: XhttpExtra::default(),
        }
    );
    assert_eq!(
        serde_json::to_value(&node.stream.transport).unwrap(),
        json!({ "xhttp": { "path": "/example-xhttp", "mode": "auto" } })
    );
}

#[test]
fn version_four_adds_empty_exits() {
    let (config, migrated_from) = from_json(V4).expect("version four should migrate");
    assert_eq!(migrated_from, Some(4));
    assert_eq!(config, current_config());
    assert!(config.exits.is_empty());
}

#[test]
fn version_three_migrates_the_unavailable_xray_engine() {
    let (config, migrated_from) = from_json(V3).expect("version three should migrate");
    assert_eq!(migrated_from, Some(3));
    assert_eq!(config, current_config());
    assert_eq!(config.settings.engine, EngineKind::SingBox);
}

#[test]
fn version_two_configuration_adds_empty_lists() {
    let (config, migrated_from) = from_json(V2).expect("version two should migrate");
    let mut expected = current_config();
    expected.lists.clear();
    expected.rule_sets[0].rules.pop();
    assert_eq!(migrated_from, Some(2));
    assert_eq!(config, expected);
}

#[test]
fn absent_version_is_reported_as_a_version_one_migration() {
    let mut old = value(ALPHA_1);
    old.as_object_mut()
        .expect("fixture root is an object")
        .remove("version");

    let (config, migrated_from) =
        from_json(&serde_json::to_vec(&old).expect("serialize old configuration"))
            .expect("missing version should mean version one");

    assert_eq!(migrated_from, Some(1));
    assert_eq!(config, expected_migrated_legacy_config());
}

#[test]
fn unknown_fields_do_not_prevent_loading() {
    let (config, migrated_from) =
        from_json(br#"{"version":2,"unknown_root":"ignored","settings":{"unknown_setting":true}}"#)
            .expect("unknown fields remain accepted");
    assert_eq!(migrated_from, Some(2));
    assert_eq!(config, AppConfig::default());
}

#[test]
fn invalid_and_future_versions_are_rejected_without_echoing_sensitive_values() {
    assert!(matches!(
        from_json(b"[]"),
        Err(FormatError::UnexpectedValue)
    ));

    for input in [
        json!({ "version": 0 }),
        json!({ "version": -1 }),
        json!({ "version": "one" }),
        json!({ "version": 1.0 }),
        json!({ "version": 4_294_967_296_u64 }),
        json!({ "version": null }),
    ] {
        assert!(
            matches!(
                from_json(&serde_json::to_vec(&input).expect("serialize invalid version")),
                Err(FormatError::UnexpectedValue)
            ),
            "{input} must be rejected as an invalid version"
        );
    }

    let future_version = CONFIG_VERSION + 1;
    assert!(matches!(
        from_json(&serde_json::to_vec(&json!({ "version": future_version }))
            .expect("serialize future version")),
        Err(FormatError::Config(ConfigError::UnsupportedVersion { found, expected }))
            if found == future_version && expected == CONFIG_VERSION
    ));

    let secret = "https://sub.example.com/private?token=test-secret";
    let error =
        from_json(format!(r#"{{"version":1,"subscriptions":[{{"url":"{secret}"}}"#).as_bytes())
            .expect_err("invalid JSON must fail");
    assert!(
        !error.to_string().contains(secret),
        "configuration errors must not echo subscription URLs"
    );
    assert!(
        !error.to_string().contains("test-secret"),
        "configuration errors must not echo secrets"
    );

    let malformed_value = format!(r#"{{"version":1,"subscriptions":"{secret}"}}"#);
    let error = from_json(malformed_value.as_bytes()).expect_err("wrong field type must fail");
    assert!(matches!(error, FormatError::UnexpectedValue));
    assert!(!error.to_string().contains(secret));
    assert!(!error.to_string().contains("test-secret"));
}

#[test]
fn exit_references_and_country_codes_are_validated() {
    let mut config = current_config();
    let id = ExitId::new("1");
    config.exits.push(Exit {
        via: None,
        id: id.clone(),
        name: "Example exit".into(),
        target: ExitTarget::Country(CountryCode::parse("GB").unwrap()),
    });
    let rule = &mut config.rule_sets[0].rules[0];
    rule.target = RuleTarget::Exit;
    rule.exit = Some(id.clone());
    assert!(config.validate().is_ok());
    let encoded = serde_json::to_vec(&config).unwrap();
    assert_eq!(from_json(&encoded).unwrap().0, config);

    config.exits.clear();
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidRuleExit)
    ));
    config.exits.push(Exit {
        via: None,
        id: id.clone(),
        name: "Example exit".into(),
        target: ExitTarget::Country(CountryCode::parse("GB").unwrap()),
    });
    config.rule_sets[0].rules[0].exit = None;
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidRuleExit)
    ));
    config.rule_sets[0].rules[0].target = RuleTarget::Direct;
    config.rule_sets[0].rules[0].exit = Some(id.clone());
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidRuleExit)
    ));
    config.exits.push(config.exits[0].clone());
    assert!(matches!(config.validate(), Err(ConfigError::InvalidExitId)));

    for code in ["uk", "UK", "ZZ", "U1"] {
        let mut input = value(V5);
        input["exits"] = json!([{"id":"1","name":"Example exit","target":{"country":code}}]);
        assert!(matches!(
            from_json(&serde_json::to_vec(&input).unwrap()),
            Err(FormatError::UnexpectedValue)
        ));
    }
}

#[test]
fn list_references_and_metadata_are_validated() {
    let mut config = current_config();
    assert!(config.validate().is_ok());

    config.lists.pop();
    assert!(matches!(config.validate(), Err(ConfigError::MissingList)));
    config.rule_sets[0].rules.last_mut().unwrap().enabled = false;
    assert!(matches!(config.validate(), Err(ConfigError::MissingList)));

    let mut config = current_config();
    config.lists[1].id = ListId::new("../example.invalid");
    assert!(matches!(config.validate(), Err(ConfigError::InvalidListId)));

    let mut config = current_config();
    config.lists[1].categories.push("example".to_owned());
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidListMetadata)
    ));

    let mut config = current_config();
    config.lists[1].categories = vec!["other".to_owned()];
    assert!(
        config.validate().is_ok(),
        "a vanished category must remain loadable"
    );
    assert!(from_json(&serde_json::to_vec(&config).unwrap()).is_ok());

    let mut config = current_config();
    config.lists[1].format = ListFormat::GeoIp;
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidListCategory)
    ));
}

#[test]
fn a_file_of_a_newer_format_is_still_refused_with_fragmentation_in_it() {
    let input = json!({
        "version": CONFIG_VERSION + 2,
        "settings": { "tls_fragment": { "enabled": true } },
    });
    assert!(matches!(
        from_json(&serde_json::to_vec(&input).unwrap()),
        Err(FormatError::Config(ConfigError::UnsupportedVersion { found, .. }))
            if found == CONFIG_VERSION + 2
    ));
}

#[test]
fn a_format_eight_file_without_fragmentation_loads_with_it_off() {
    let mut input = value(V8);
    input["settings"]
        .as_object_mut()
        .unwrap()
        .remove("tls_fragment");
    let (config, migrated_from) = from_json(&serde_json::to_vec(&input).unwrap()).unwrap();
    assert_eq!(migrated_from, Some(8));
    assert_eq!(config.settings.tls_fragment, TlsFragment::default());
    assert!(!config.settings.tls_fragment.enabled);
}

#[test]
fn out_of_range_fragmentation_in_a_file_is_refused() {
    for (field, text) in [
        ("length", "100-1501"),
        ("interval", "1-1001"),
        ("packets", "1-101"),
    ] {
        let mut input = value(V8);
        input["settings"]["tls_fragment"][field] = json!(text);
        assert!(
            matches!(
                from_json(&serde_json::to_vec(&input).unwrap()),
                Err(FormatError::Config(ConfigError::InvalidFragment))
            ),
            "{field} {text} must be refused"
        );
    }
    for (field, text) in [("length", "0-5"), ("interval", "20-10"), ("packets", "x")] {
        let mut input = value(V8);
        input["settings"]["tls_fragment"][field] = json!(text);
        assert!(
            from_json(&serde_json::to_vec(&input).unwrap()).is_err(),
            "{field} {text} must be refused"
        );
    }
}

#[test]
fn every_delay_mode_keeps_its_stored_name() {
    for (mode, name) in [(DelayMode::Full, "full"), (DelayMode::Repeated, "repeated")] {
        assert_eq!(serde_json::to_value(mode).unwrap(), json!(name));
        assert_eq!(name.parse::<DelayMode>(), Ok(mode));
    }
    assert!("both".parse::<DelayMode>().is_err());
}

#[test]
fn the_delay_mode_defaults_to_repeated() {
    assert_eq!(DelayMode::default(), DelayMode::Repeated);
    assert_eq!(
        AppConfig::default().interface.delay_mode,
        DelayMode::Repeated
    );
}

#[test]
fn a_format_eight_file_migrates_with_the_repeated_delay_mode() {
    let (config, migrated) = from_json(V8).unwrap();
    assert_eq!(migrated, Some(8));
    assert_eq!(config.interface.delay_mode, DelayMode::Repeated);
    let saved = serde_json::to_value(&config).unwrap();
    assert_eq!(saved["interface"]["delay_mode"], json!("repeated"));
}

#[test]
fn an_unknown_delay_mode_reads_as_repeated_instead_of_failing() {
    for unknown in [json!("instant"), json!(3), json!(null)] {
        let mut input = value(V9);
        input["interface"]["delay_mode"] = unknown;

        let (config, _) =
            from_json(&serde_json::to_vec(&input).unwrap()).expect("an unknown mode loads");
        assert_eq!(config.interface.delay_mode, DelayMode::Repeated);
    }
}

#[test]
fn version_eight_migrates_without_adding_dependencies() {
    let (config, migrated) = from_json(V8).unwrap();
    assert_eq!(migrated, Some(8));
    assert!(config.exits.iter().all(|exit| exit.via.is_none()));
}

#[test]
fn dependencies_require_a_distinct_standalone_parent() {
    let (mut config, _) = from_json(V9).unwrap();
    let parent = config.exits[0].id.clone();
    config.exits[1].via = Some(parent.clone());
    config.validate().unwrap();
    for invalid in [config.exits[1].id.clone(), ExitId::new("missing")] {
        config.exits[1].via = Some(invalid);
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidExitDependency)
        ));
    }
    config.exits[1].via = Some(parent);
    config.exits[0].via = Some(config.exits[1].id.clone());
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidExitDependency)
    ));
    let mut third = config.exits[0].clone();
    third.id = ExitId::new("third");
    third.via = None;
    config.exits[0].via = Some(third.id.clone());
    config.exits.push(third);
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidExitDependency)
    ));
}

#[test]
fn invalid_rule_groups_are_refused() {
    let cases = [
        RuleMatcher::Group {
            name: "   ".into(),
            items: vec![RuleMatcher::IpCidr("192.0.2.0/24".into())],
        },
        RuleMatcher::Group {
            name: "Empty".into(),
            items: Vec::new(),
        },
        RuleMatcher::Group {
            name: "Nested".into(),
            items: vec![RuleMatcher::Group {
                name: "Inner".into(),
                items: vec![RuleMatcher::IpCidr("192.0.2.0/24".into())],
            }],
        },
    ];
    for matcher in cases {
        let (mut config, _) = from_json(V12).unwrap();
        config.rule_sets[0].rules.push(Rule {
            id: RuleId::new("bad-group"),
            enabled: true,
            matcher,
            target: RuleTarget::Proxy,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        });
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidRuleGroup)
        ));
    }
}

#[test]
fn subscription_via_validation_guards_two_hop_chains() {
    let (mut config, migrated_from) = from_json(V15).unwrap();
    assert_eq!(migrated_from, Some(15));
    assert_eq!(config.version, CONFIG_VERSION);

    let first_sub_id = config.subscriptions[0].id.clone();
    let first_node_id = config.subscriptions[0].nodes[0].id.clone();
    let second_sub_id = config.subscriptions[1].id.clone();
    let second_node_id = config.subscriptions[1].nodes[0].id.clone();

    // Valid two-hop via another subscription's node.
    config.subscriptions[1].via = Some(Selection {
        subscription: first_sub_id.clone(),
        node: first_node_id.clone(),
    });
    assert!(config.validate().is_ok());

    // Self-reference is refused.
    config.subscriptions[1].via = Some(Selection {
        subscription: second_sub_id.clone(),
        node: second_node_id.clone(),
    });
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidExitDependency)
    ));

    // Missing parent node is refused.
    config.subscriptions[1].via = Some(Selection {
        subscription: first_sub_id.clone(),
        node: NodeId::new("missing"),
    });
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidExitDependency)
    ));

    // Chaining through a subscription that already has `via` (>2 hops) is refused.
    config.subscriptions[1].via = Some(Selection {
        subscription: first_sub_id,
        node: first_node_id,
    });
    config.subscriptions[0].via = Some(Selection {
        subscription: second_sub_id,
        node: second_node_id,
    });
    assert!(matches!(
        config.validate(),
        Err(ConfigError::InvalidExitDependency)
    ));
}

use rosetun_config::{
    AnyTlsParams, ExitId, Hysteria2Params, NodeId, RealityParams, StreamSettings, TlsParams,
    TuicCongestionControl, TuicParams, TuicUdpRelayMode,
};

use super::*;

fn extra_worker(extra: &[ExtraOutbound<'_>]) -> Result<Value, EngineError> {
    let worker = render_outbound_worker(None, None, extra, &[], false, LogLevel::Info)?;
    Ok(serde_json::from_slice(&worker.body).unwrap())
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

#[test]
fn native_http_and_https_chain_keep_tls_identity_and_verify_certificates() {
    let first = shadowsocks_node("a", "203.0.113.1");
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
        let value = extra_worker(&extra).unwrap();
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
fn a_two_hop_exit_dials_through_its_first_hop_over_tcp_only() {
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
    let value = extra_worker(&extra).unwrap();
    assert_eq!(
        value["outbounds"][0],
        json!({
            "tag": "exit-2",
            "type": "socks",
            "version": "5",
            "server": "198.51.100.2",
            "server_port": 443,
            "detour": "hop-exit-5",
            "network": "tcp",
        })
    );
    assert!(matches!(
        extra_worker(&extra[..1]),
        Err(EngineError::Unsupported(_))
    ));
}

#[test]
fn first_hop_through_xray_is_reached_by_a_hop_copy_of_its_socks_outbound() {
    let first = shadowsocks_node("first", "192.0.2.1");
    let a = ExitId::new("a");
    let b = ExitId::new("b");
    let socks = SocksProxy {
        address: "127.0.0.1:10802".parse().unwrap(),
        username: "fixture-user",
        password: "fixture-password",
    };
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
        let value = extra_worker(&extra).unwrap();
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
fn listeners_reach_only_their_own_outbound_and_the_rest_is_rejected() {
    let node = shadowsocks_node("main", "203.0.113.1");
    let socks = |port: u16| SocksProxy {
        address: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        username: "fixture-user",
        password: "fixture-password",
    };
    let worker = render_outbound_worker(
        Some(&node),
        None,
        &[],
        &[("proxy", socks(10801)), ("exit-0", socks(10802))],
        false,
        LogLevel::Info,
    )
    .unwrap();
    let value: Value = serde_json::from_slice(&worker.body).unwrap();
    assert_eq!(
        value["inbounds"][1],
        json!({
            "type": "socks",
            "tag": "exit-0-in",
            "listen": "127.0.0.1",
            "listen_port": 10802,
            "users": [{ "username": "fixture-user", "password": "fixture-password" }],
        })
    );
    let rule = |tag: &str| {
        json!({
            "inbound": [format!("{tag}-in")],
            "auth_user": ["fixture-user"],
            "action": "route",
            "outbound": tag,
        })
    };
    assert_eq!(
        value["route"],
        json!({ "rules": [rule("proxy"), rule("exit-0"), { "action": "reject" }] })
    );
}

#[test]
fn outbound_debug_hides_node_addresses() {
    let work = shadowsocks_node("work", "198.51.100.20");
    let exit = ExitId::new("work-exit");
    let socks = Some(SocksProxy {
        address: "127.0.0.1:10802".parse().unwrap(),
        username: "fixture-user",
        password: "fixture-password",
    });
    let extra = ExtraOutbound {
        index: 0,
        via: None,
        exit: &exit,
        node: &work,
        socks,
    };
    let via = PrimaryViaOutbound { node: &work, socks };
    let debug = format!("{extra:?} {via:?}");
    assert!(debug.contains("work-exit"));
    for secret in [
        "198.51.100.20",
        "10802",
        "fixture-user",
        "fixture-password",
        "test-secret",
    ] {
        assert!(!debug.contains(secret), "Debug leaked {secret}");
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
                ..Default::default()
            }),
            ..Default::default()
        },
        raw: None,
    };
    let outbound = proxy_outbound(&node, "proxy").unwrap();
    let golden: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/singbox/tuic-outbound.json"
    ))
    .unwrap();
    assert_eq!(outbound, golden);
    assert!(outbound["tls"].get("utls").is_none());

    let rendered = RenderedConfig {
        file_name: "config.json".into(),
        body: serde_json::to_vec(&outbound).unwrap(),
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
        mldsa65_verify: None,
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
                ..Default::default()
            }),
            ..Default::default()
        },
        raw: None,
    };
    let outbound = proxy_outbound(&node, "proxy").unwrap();
    let golden: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/singbox/anytls-outbound.json"
    ))
    .unwrap();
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
        mldsa65_verify: None,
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
    let control = crate::ControlEndpoint {
        address: "127.0.0.1:9090".parse().unwrap(),
        secret: "fixture-secret".into(),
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

    let mut exit_b = shadowsocks_node("exit-b", "198.51.100.2");
    exit_b.outbound = Outbound::Socks5(Default::default());
    let (a, b) = (ExitId::new("a"), ExitId::new("b"));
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
        let value = extra_worker(&extra).unwrap();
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
    let golden: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/singbox/wireguard-endpoint.json"
    ))
    .unwrap();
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
    let rendered =
        render_outbound_worker(Some(&wg), None, &extra, &[], false, LogLevel::Info).unwrap();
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
    let control = crate::ControlEndpoint::local().unwrap();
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

    let control = crate::ControlEndpoint::local().unwrap();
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

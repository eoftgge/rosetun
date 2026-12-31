use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use rosetun_config::{ExitId, LogLevel, Node, NodeId, Outbound, ShadowsocksParams, StreamSettings};
use rosetun_engines::singbox::{
    PrimaryViaOutbound, SUPPORTED_SING_BOX_VERSION, SingBoxBackend, render_outbound_worker,
};
use rosetun_engines::{ControlEndpoint, EngineBackend, ExtraOutbound, SocksProxy, exit_tag};

static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "rosetun-sing-box-check-{}-{}",
            std::process::id(),
            NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir(&directory).unwrap();
        Self(directory)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn pinned_binary() -> Option<PathBuf> {
    let binary = std::env::var_os("ROSETUN_TEST_SING_BOX").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/installer/sing-box")
                .join(if cfg!(windows) {
                    "sing-box.exe"
                } else {
                    "sing-box"
                })
        },
        PathBuf::from,
    );
    if !binary.exists() {
        eprintln!("pinned sing-box binary is absent; syntax check skipped");
        return None;
    }
    let version = Command::new(&binary).arg("version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains(SUPPORTED_SING_BOX_VERSION));
    Some(binary)
}

fn example_node() -> Node {
    Node {
        id: NodeId::new("example-node"),
        name: "Example".into(),
        server: "203.0.113.10".into(),
        port: 8388,
        outbound: Outbound::Shadowsocks(ShadowsocksParams {
            method: "aes-128-gcm".into(),
            password: "test-secret".into(),
        }),
        stream: StreamSettings::default(),
        raw: None,
    }
}

fn check(binary: &Path, directory: &Path, name: &str, body: &[u8]) {
    let path = directory.join(format!("{name}.json"));
    std::fs::write(&path, body).unwrap();
    let output = Command::new(binary)
        .arg("check")
        .arg("-c")
        .arg(&path)
        .current_dir(directory)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "sing-box check rejected {name}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn listener(port: u16) -> SocksProxy<'static> {
    SocksProxy {
        address: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        username: "fixture-user",
        password: "fixture-password",
    }
}

#[test]
#[ignore = "requires the pinned sing-box binary"]
fn sing_box_check_accepts_worker_and_probe_configs() {
    let Some(binary) = pinned_binary() else {
        return;
    };
    let directory = TestDirectory::new();
    let node = example_node();
    let credentials = || rosetun_config::ProxyCredentials {
        username: "fixture-user".into(),
        password: "fixture-password:@/%".into(),
    };
    let mut http = node.clone();
    http.outbound = Outbound::Http(credentials());
    let mut https = http.clone();
    https.stream.tls = rosetun_config::TlsMode::Tls(rosetun_config::TlsParams {
        sni: Some("proxy.example.com".into()),
        ..Default::default()
    });
    let mut socks5 = node.clone();
    socks5.outbound = Outbound::Socks5(credentials());
    let mut tuic = node.clone();
    tuic.port = 8444;
    tuic.outbound = Outbound::Tuic(rosetun_config::TuicParams {
        uuid: "00000000-0000-4000-8000-000000000001".into(),
        password: "fixture-password".into(),
        congestion_control: Some(rosetun_config::TuicCongestionControl::Bbr),
        udp_relay_mode: Some(rosetun_config::TuicUdpRelayMode::Quic),
        zero_rtt_handshake: true,
        heartbeat: Some("10s".into()),
        disable_sni: true,
    });
    tuic.stream.tls = rosetun_config::TlsMode::Tls(rosetun_config::TlsParams {
        sni: Some("tuic.example.com".into()),
        alpn: vec!["h3".into()],
        allow_insecure: true,
        fingerprint: None,
        enable_session_resumption: None,
        ..Default::default()
    });
    let mut anytls = node.clone();
    anytls.port = 8445;
    anytls.outbound = Outbound::AnyTls(rosetun_config::AnyTlsParams {
        password: "fixture-password".into(),
        idle_session_check_interval: Some("30s".into()),
        idle_session_timeout: Some("60s".into()),
        min_idle_session: Some(2),
    });
    anytls.stream.tls = rosetun_config::TlsMode::Tls(rosetun_config::TlsParams {
        sni: Some("anytls.example.com".into()),
        alpn: vec!["h2".into()],
        allow_insecure: false,
        fingerprint: Some("firefox".into()),
        enable_session_resumption: None,
        ..Default::default()
    });
    let checks = rosetun_config::TlsParams {
        sni: Some("example.com".into()),
        allow_insecure: true,
        pinned_public_keys: vec!["AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into()],
        ech: Some("AAT+DQAA".into()),
        hello_split: Some(rosetun_config::HelloSplit {
            segments: true,
            records: true,
            fallback_delay: Some("300ms".into()),
        }),
        ..Default::default()
    };
    let mut checked = node.clone();
    checked.outbound = Outbound::Trojan(rosetun_config::TrojanParams {
        password: "fixture-password".into(),
    });
    checked.stream.tls = rosetun_config::TlsMode::Tls(checks.clone());
    let mut checked_quic = tuic.clone();
    checked_quic.stream.tls = rosetun_config::TlsMode::Tls(rosetun_config::TlsParams {
        hello_split: None,
        ..checks
    });
    let mut anytls_reality = anytls.clone();
    anytls_reality.stream.tls = rosetun_config::TlsMode::Reality(rosetun_config::RealityParams {
        sni: Some("anytls.example.com".into()),
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        short_id: Some("01234567".into()),
        fingerprint: Some("chrome".into()),
        mldsa65_verify: None,
    });
    let mut wireguard = node.clone();
    wireguard.port = 51820;
    wireguard.outbound = Outbound::WireGuard(rosetun_config::WireGuardParams {
        private_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
        public_key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into(),
        pre_shared_key: Some("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=".into()),
        address: vec!["10.0.0.2/32".into(), "fd00::2/128".into()],
        reserved: Some([1, 2, 3]),
        mtu: Some(1280),
        persistent_keepalive: Some(25),
    });
    wireguard.stream = StreamSettings::default();
    let main_listener = [("proxy", listener(10801))];
    for (name, main) in [
        ("shadowsocks", &node),
        ("http", &http),
        ("https", &https),
        ("socks5", &socks5),
        ("tuic", &tuic),
        ("anytls", &anytls),
        ("anytls-reality", &anytls_reality),
        ("checked", &checked),
        ("checked-quic", &checked_quic),
        ("wireguard", &wireguard),
    ] {
        for verbose in [false, true] {
            let worker = render_outbound_worker(
                Some(main),
                None,
                &[],
                &main_listener,
                verbose,
                LogLevel::Trace,
            )
            .unwrap();
            check(&binary, &directory.0, name, &worker.body);
        }
    }

    let mut second_hop = node.clone();
    second_hop.server = "198.51.100.2".into();
    second_hop.port = 1080;
    second_hop.outbound = Outbound::Socks5(rosetun_config::ProxyCredentials::default());
    let (first, last) = (ExitId::new("first"), ExitId::new("last"));
    let (first_tag, last_tag) = (exit_tag(0), exit_tag(1));
    for (name, hop, socks) in [
        ("shadowsocks", &node, None),
        ("wireguard", &wireguard, None),
        ("xray", &node, Some(listener(10900))),
    ] {
        let worker = render_outbound_worker(
            Some(&second_hop),
            Some(PrimaryViaOutbound { node: hop, socks }),
            &[],
            &main_listener,
            false,
            LogLevel::Info,
        )
        .unwrap();
        check(
            &binary,
            &directory.0,
            &format!("primary-via-{name}"),
            &worker.body,
        );
        let extra = [
            ExtraOutbound {
                index: 0,
                via: None,
                exit: &first,
                node: hop,
                socks,
            },
            ExtraOutbound {
                index: 1,
                via: Some(&first),
                exit: &last,
                node: &second_hop,
                socks: None,
            },
        ];
        let worker = render_outbound_worker(
            Some(&wireguard),
            None,
            &extra,
            &[
                main_listener[0],
                (&first_tag, listener(10802)),
                (&last_tag, listener(10803)),
            ],
            false,
            LogLevel::Info,
        )
        .unwrap();
        check(
            &binary,
            &directory.0,
            &format!("exit-via-{name}"),
            &worker.body,
        );
    }

    let probe = SingBoxBackend::new(&directory.0)
        .render_probe(&rosetun_engines::ProbeRenderRequest {
            nodes: &[("probe-0".to_owned(), wireguard.clone())],
            socks: &[],
            detours: &[],
            interface: None,
            control: &ControlEndpoint::local().unwrap(),
        })
        .unwrap();
    check(&binary, &directory.0, "wireguard-probe", &probe.body);
}

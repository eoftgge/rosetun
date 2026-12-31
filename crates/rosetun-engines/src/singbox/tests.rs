#[test]
fn proxy_credentials_are_hidden_with_detailed_logging_on_or_off() {
    let deadline = AtomicU64::new(100);
    let line = "WARN username=fixture-user password=fixture-password https://fixture-user:fixture-password@proxy.example.com:443";
    for now in [99, 100] {
        let safe = safe_output_line(line, &deadline, now).unwrap();
        assert!(!safe.contains("fixture-user"));
        assert!(!safe.contains("fixture-password"));
    }
}
use super::*;
use crate::{PROBE_TIMEOUT, PROBE_URLS};
use rosetun_config::{
    LogLevel, Node, NodeId, Outbound, RealityParams, StreamSettings, TlsMode, VlessParams,
};
use serde_json::Value;

fn node() -> Node {
    Node {
        id: NodeId::new("n1"),
        name: "Sakura-02".to_owned(),
        server: "203.0.113.10".to_owned(),
        port: 443,
        outbound: Outbound::Vless(VlessParams {
            uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            flow: Some("xtls-rprx-vision".to_owned()),
        }),
        stream: StreamSettings {
            transport: rosetun_config::Transport::Tcp,
            tls: TlsMode::Reality(RealityParams {
                sni: Some("www.example.com".to_owned()),
                public_key: "PUBKEY".to_owned(),
                short_id: Some("ab".to_owned()),
                fingerprint: None,
                mldsa65_verify: None,
            }),
            finalmask: None,
        },
        raw: None,
    }
}

fn worker(node: &Node, verbose: bool, log_level: LogLevel) -> Result<RenderedConfig, EngineError> {
    render_outbound_worker(Some(node), None, &[], &[], verbose, log_level)
}

#[test]
fn engine_output_masks_destinations_after_verbose_log_expires() {
    let line = "ERROR connection: connection download closed: close tcp 172.19.0.1:54626->198.51.100.7:443: endpoint not connected";
    let deadline = AtomicU64::new(100);
    assert_eq!(safe_output_line(line, &deadline, 99).unwrap(), line);
    assert!(
        !safe_output_line(line, &deadline, 100)
            .unwrap()
            .contains("198.51.100.7")
    );
    deadline.store(0, Ordering::Release);
    let hidden = safe_output_line(line, &deadline, 99).unwrap();
    assert!(!hidden.contains("198.51.100.7"));
    assert!(hidden.contains("172.19.0.1:54626->[hidden]:443: endpoint not connected"));
}

#[test]
fn connection_lines_are_counted_but_kept_for_the_verbose_log() {
    let closed = "+0300 2026-10-21 20:05:11 ERROR [3021546114 2.62s] connection: connection download closed: close tcp 172.19.0.1:50112->198.51.100.7:25565: endpoint not connected";
    let timeout = "+0300 2026-10-21 20:05:12 ERROR [2202218134 5.01s] connection: open connection to 198.51.100.20:5222 using outbound/vless[proxy]: dial tcp 203.0.113.10:443: i/o timeout";
    let started = "+0300 2026-10-21 20:05:10 INFO sing-box started (0.62s)";
    let failures = output::FailureCounters::default();
    for line in [closed, timeout, started] {
        failures.observe(line);
    }
    assert_eq!(failures.snapshot().unreachable, 1);

    let deadline = AtomicU64::new(100);
    assert_eq!(safe_output_line(closed, &deadline, 100), None);
    assert_eq!(safe_output_line(timeout, &deadline, 100), None);
    assert_eq!(safe_output_line(started, &deadline, 100).unwrap(), started);
    for line in [closed, timeout, started] {
        assert_eq!(safe_output_line(line, &deadline, 99).unwrap(), line);
    }
}

#[test]
fn outbound_failure_is_counted_before_its_destination_is_hidden() {
    let line = "ERROR connection: open connection to 198.51.100.20:443 using outbound/vless[proxy]: dial tcp 203.0.113.10:443: i/o timeout";
    let failures = output::FailureCounters::default();
    failures.observe(line);
    let deadline = AtomicU64::new(0);
    let safe = safe_output_line(line, &deadline, 100).unwrap();
    assert_eq!(failures.snapshot().unreachable, 1);
    assert!(!safe.contains("198.51.100.20"));
    assert!(!safe.contains("203.0.113.10"));
    assert!(safe.contains("dial tcp [hidden]:443: i/o timeout"));
}

#[test]
fn render_debug_omits_node_credentials_and_config_body() {
    let node = node();
    let control = ControlEndpoint {
        address: "127.0.0.1:12345".parse().unwrap(),
        secret: "private-secret".to_owned(),
    };
    let config = worker(&node, false, LogLevel::Info).unwrap();
    let nodes = vec![("probe-0".to_owned(), node.clone())];
    let probe = ProbeRenderRequest {
        nodes: &nodes,
        socks: &[],
        detours: &[],
        control: &control,
        interface: None,
    };
    let probe_config = render::render_probe(&probe).unwrap();
    for printed in [
        format!("{probe:?}"),
        format!("{config:?}"),
        format!("{probe_config:?}"),
    ] {
        for secret in [
            "11111111-2222-3333-4444-555555555555",
            "PUBKEY",
            "203.0.113.10",
            "Sakura-02",
            "private-secret",
        ] {
            assert!(!printed.contains(secret), "Debug leaked {secret}");
        }
    }
    assert!(format!("{config:?}").contains("body_len"));
    assert!(format!("{probe_config:?}").contains("body_len"));
}

#[test]
fn log_level_depends_on_verbose_log() {
    let node = node();
    for (verbose_log, log_level, expected) in [
        (false, LogLevel::Trace, "info"),
        (true, LogLevel::Error, "debug"),
        (true, LogLevel::Warn, "debug"),
        (true, LogLevel::Info, "debug"),
        (true, LogLevel::Debug, "debug"),
        (true, LogLevel::Trace, "trace"),
    ] {
        let config = worker(&node, verbose_log, log_level).expect("config rendered");
        let config: Value = serde_json::from_slice(&config.body).expect("valid JSON");
        assert_eq!(config["log"]["level"], expected);
    }
}

#[test]
fn probe_config_contains_only_outbounds_route_and_control() {
    let control = ControlEndpoint {
        address: "127.0.0.1:12345".parse().unwrap(),
        secret: "private-secret".to_owned(),
    };
    let mut unsupported = node();
    unsupported.outbound = Outbound::Unknown {
        scheme: "unsupported".to_owned(),
        params: Default::default(),
    };
    let nodes = vec![
        ("probe-0".to_owned(), node()),
        ("probe-1".to_owned(), node()),
        ("probe-2".to_owned(), unsupported),
    ];
    for interface in [Some("Ethernet 2"), None] {
        let config = render::render_probe(&ProbeRenderRequest {
            nodes: &nodes,
            socks: &[],
            detours: &[],
            control: &control,
            interface,
        })
        .unwrap();
        assert_eq!(config.file_name, "probe.json");
        assert_eq!(config.unsupported_probes, ["probe-2"]);
        let value: Value = serde_json::from_slice(&config.body).unwrap();
        assert!(value.get("dns").is_none());
        assert!(value.get("inbounds").is_none());
        assert_eq!(value["log"]["level"], "info");
        assert_eq!(value["route"]["final"], "direct");
        assert_eq!(value["route"]["default_interface"].as_str(), interface);
        assert_eq!(
            value["route"].get("auto_detect_interface").is_some(),
            interface.is_none()
        );
        assert_eq!(
            value["experimental"]["clash_api"],
            serde_json::json!({
                "external_controller": "127.0.0.1:12345",
                "secret": "private-secret"
            })
        );
        let outbounds = value["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 3);
        assert_eq!(outbounds[0]["tag"], "probe-0");
        assert_eq!(outbounds[1]["tag"], "probe-1");
        assert_eq!(
            outbounds[2],
            serde_json::json!({ "type": "direct", "tag": "direct" })
        );
    }
}

fn delay_against_server(
    status: u16,
    target: UrlTestTarget<'_>,
    timeout: Duration,
    response_delay: Duration,
) -> Result<Duration, EngineError> {
    use std::io::Write;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let control = ControlEndpoint {
        address: listener.local_addr()?,
        secret: "test-secret".to_owned(),
    };
    let expected_tag = match target {
        UrlTestTarget::Session => "proxy",
        UrlTestTarget::SessionExit(tag) | UrlTestTarget::Probe(tag) => tag,
    }
    .to_owned();
    let expected_timeout = format!("timeout={}", timeout.as_millis());
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with(&format!("GET /proxies/{expected_tag}/delay?")));
        assert!(line.contains("/delay?"));
        assert!(line.contains("url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204"));
        assert!(line.contains(&expected_timeout));
        let mut authorized = false;
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("authorization")
            {
                authorized = value.trim() == "Bearer test-secret";
            }
        }
        assert!(authorized);
        thread::sleep(response_delay);
        let body = r#"{"delay":42}"#;
        write!(
            reader.get_mut(),
            "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    let result = SingBoxBackend::new("unused").url_test(&control, target, PROBE_URLS[0], timeout);
    server.join().unwrap();
    result
}

#[test]
fn url_test_reads_delay_and_reports_failure() {
    assert_eq!(
        delay_against_server(200, UrlTestTarget::Session, PROBE_TIMEOUT, Duration::ZERO).unwrap(),
        Duration::from_millis(42)
    );
    assert!(matches!(
        delay_against_server(
            504,
            UrlTestTarget::Probe("probe-1"),
            PROBE_TIMEOUT,
            Duration::ZERO,
        ),
        Err(EngineError::Stats(_))
    ));
}

#[test]
fn url_test_waits_for_the_local_response_after_the_probe_deadline() {
    assert_eq!(
        delay_against_server(
            200,
            UrlTestTarget::Session,
            Duration::from_millis(80),
            Duration::from_millis(250),
        )
        .unwrap(),
        Duration::from_millis(42)
    );
}

#[test]
fn url_test_any_falls_back_through_the_clash_api() {
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = ControlEndpoint {
        address: listener.local_addr().unwrap(),
        secret: "test-secret".to_owned(),
    };
    let server = thread::spawn(move || {
        let mut seen = [false; 2];
        for _ in PROBE_URLS {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("GET /proxies/probe-0/delay?"));
            assert!(line.contains("timeout=5000"));
            let google = line.contains("url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204");
            if !google {
                assert!(line.contains("url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204"));
            }
            seen[usize::from(google)] = true;
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            let (status, body) = if google {
                (200, r#"{"delay":73}"#)
            } else {
                (503, "")
            };
            write!(
                reader.get_mut(),
                "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        assert!(seen.into_iter().all(|seen| seen));
    });
    let delay = crate::url_test_any_of(
        Arc::new(SingBoxBackend::new("unused")),
        &control,
        UrlTestTarget::Probe("probe-0"),
        &PROBE_URLS,
        PROBE_TIMEOUT,
    )
    .unwrap();
    assert_eq!(delay, Duration::from_millis(73));
    server.join().unwrap();
}

#[test]
fn an_unavailable_backend_never_falls_back_to_a_neighbour_binary() {
    assert!(matches!(
        SingBoxBackend::unavailable("unused", "copy failed").locate_binary(),
        Err(EngineError::BinaryUnavailable(reason)) if reason == "copy failed"
    ));
}

#[test]
fn reality_lands_inside_tls() {
    let config = worker(&node(), false, LogLevel::Info).unwrap();
    let config: Value = serde_json::from_slice(&config.body).unwrap();
    let tls = &config["outbounds"][0]["tls"];
    assert_eq!(tls["server_name"], "www.example.com");
    assert_eq!(tls["reality"]["enabled"], true);
    assert_eq!(tls["reality"]["public_key"], "PUBKEY");
    assert_eq!(tls["utls"]["fingerprint"], "chrome");
}

#[test]
fn unknown_protocol_is_rejected() {
    let mut node = node();
    node.outbound = Outbound::Unknown {
        scheme: "hysteria2".to_owned(),
        params: Default::default(),
    };
    assert!(matches!(
        worker(&node, false, LogLevel::Info),
        Err(EngineError::Unsupported(_))
    ));
}

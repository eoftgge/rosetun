use rosetun_config::{
    ExitId, LogLevel, Node, NodeId, Outbound, ProxyCredentials, StreamSettings, TlsMode, TlsParams,
};
use rosetun_engines::singbox::{SingBoxBackend, render_outbound_worker};
use rosetun_engines::{
    ControlEndpoint, EngineBackend, ExtraOutbound, ProbeRenderRequest, RenderedConfig,
    errors::EngineError,
};
use serde_json::{Value, json};

fn worker(node: &Node, extra: &[ExtraOutbound<'_>]) -> Result<RenderedConfig, EngineError> {
    render_outbound_worker(Some(node), None, extra, &[], false, LogLevel::Info)
}

fn proxy(socks: bool, tls: bool) -> Node {
    let credentials = ProxyCredentials {
        username: "fixture-user".into(),
        password: "пароль:@/\"%".into(),
    };
    Node {
        id: NodeId::new("fixture"),
        name: "Example".into(),
        server: "2001:db8::1".into(),
        port: 443,
        outbound: if socks {
            Outbound::Socks5(credentials)
        } else {
            Outbound::Http(credentials)
        },
        stream: StreamSettings {
            tls: if tls {
                TlsMode::Tls(TlsParams {
                    sni: Some("proxy.example.com".into()),
                    ..Default::default()
                })
            } else {
                TlsMode::Plain
            },
            ..Default::default()
        },
        raw: None,
    }
}

#[test]
fn proxy_rendering_keeps_credentials_structured() {
    for (socks, tls) in [(false, false), (false, true), (true, false)] {
        let node = proxy(socks, tls);
        let rendered = worker(&node, &[]).unwrap();
        let body: Value = serde_json::from_slice(&rendered.body).unwrap();
        let outbound = &body["outbounds"][0];
        assert_eq!(outbound["type"], if socks { "socks" } else { "http" });
        assert_eq!(outbound["username"], "fixture-user");
        assert_eq!(outbound["password"], "пароль:@/\"%");
        assert_eq!(outbound["server"], "2001:db8::1");
        assert_eq!(
            outbound["tls"]["enabled"],
            if tls { json!(true) } else { Value::Null }
        );
        assert!(outbound["tls"]["insecure"].is_null());
        assert!(outbound["tls"]["utls"].is_null());
        assert!(!format!("{rendered:?}").contains("fixture-user"));
    }
}

#[test]
fn an_extra_socks_proxy_keeps_udp_native() {
    let main = proxy(false, false);
    let extra_node = proxy(true, false);
    let exit = ExitId::new("fixture");
    let extra = [ExtraOutbound {
        index: 0,
        via: None,
        exit: &exit,
        node: &extra_node,
        socks: None,
    }];
    let rendered = worker(&main, &extra).unwrap();
    let body: Value = serde_json::from_slice(&rendered.body).unwrap();
    assert_eq!(body["outbounds"][1]["tag"], "exit-0");
    assert_eq!(body["outbounds"][1]["type"], "socks");
    assert!(body["outbounds"][1].get("network").is_none());
    assert!(body["outbounds"][1].get("udp_over_tcp").is_none());
}

#[test]
fn probes_render_all_proxy_protocols_and_reject_unsupported_tls() {
    let backend = SingBoxBackend::new(std::env::temp_dir());
    let nodes = [
        ("probe-0".into(), proxy(false, false)),
        ("probe-1".into(), proxy(false, true)),
        ("probe-2".into(), proxy(true, false)),
    ];
    let control = ControlEndpoint {
        address: "127.0.0.1:10800".parse().unwrap(),
        secret: "fixture-secret".into(),
    };
    let rendered = backend
        .render_probe(&ProbeRenderRequest {
            nodes: &nodes,
            socks: &[],
            detours: &[],
            control: &control,
            interface: None,
        })
        .unwrap();
    assert!(rendered.unsupported_probes.is_empty());
    let mut invalid = proxy(true, true);
    assert!(worker(&invalid, &[]).is_err());
    invalid = proxy(false, true);
    if let TlsMode::Tls(tls) = &mut invalid.stream.tls {
        tls.allow_insecure = true;
    }
    assert!(worker(&invalid, &[]).is_err());
}

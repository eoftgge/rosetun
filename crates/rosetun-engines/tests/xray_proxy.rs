use rosetun_config::{
    LogLevel, Node, NodeId, Outbound, ProxyCredentials, StreamSettings, TlsFragment,
};
use rosetun_engines::errors::EngineError;
use rosetun_engines::xray::{SocksEndpoint, render_outbound_worker};

#[test]
fn external_proxies_are_not_silently_rendered_by_the_xray_chain() {
    let socks = SocksEndpoint::local().unwrap();
    for outbound in [
        Outbound::Http(ProxyCredentials::default()),
        Outbound::Socks5(ProxyCredentials::default()),
    ] {
        let node = Node {
            id: NodeId::new("fixture"),
            name: "Example".into(),
            server: "192.0.2.1".into(),
            port: 1080,
            outbound,
            stream: StreamSettings::default(),
            raw: None,
        };
        assert!(matches!(
            render_outbound_worker(
                &[("proxy", &node, &socks)],
                &TlsFragment::default(),
                false,
                LogLevel::Info
            ),
            Err(EngineError::Unsupported(_))
        ));
    }
}

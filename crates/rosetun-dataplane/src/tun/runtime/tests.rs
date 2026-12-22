use std::collections::HashMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Mutex;
use std::sync::mpsc::Receiver;

use rosetun_config::{
    DnsSettings, ProcessMatch, Rule, RuleId, RuleMatcher, RuleSet, RuleSetId, RuleTarget,
};
use rustls::pki_types::CertificateDer;

use super::*;
use crate::dns::{DnsOptions, testcerts};
use crate::net::DirectDialer;
use crate::net::{Dialer, UdpPath};
use crate::proxy::Outbounds;
use crate::rules::RuleEngine;
use crate::rules::RulePlan;
use crate::tun::udp_reply;

#[derive(Default)]
struct MockTun(Mutex<Vec<Vec<u8>>>);

impl PacketDevice for MockTun {
    fn receive(&self, _: &mut [u8], _: Duration) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.0.lock().unwrap().push(packet.to_vec());
        Ok(())
    }

    fn interrupt(&self) -> io::Result<()> {
        Ok(())
    }
}

fn outbounds() -> Outbounds {
    Outbounds {
        direct: Arc::new(DirectDialer::default()),
        proxy: None,
        exits: HashMap::new(),
    }
}

fn policy(with_process: bool) -> Arc<TunnelPolicy> {
    let mut rules = RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Block);
    if with_process {
        rules.rules.push(Rule {
            id: RuleId::new("permit"),
            enabled: true,
            matcher: RuleMatcher::Process(ProcessMatch::Name("example.exe".into())),
            target: RuleTarget::Direct,
            exit: None,
            priority: rosetun_config::FlowPriority::Normal,
        });
    }
    let rules = RuleEngine::compile(&RulePlan {
        rules,
        temporary_count: 0,
        allow_lan: false,
        lan_segment: Vec::new(),
        lan_servers: Vec::new(),
        private_networks: false,
        exits: Vec::new(),
        lists: Vec::new(),
    })
    .unwrap();
    let root = testcerts::CA_CERT_HEX.join("");
    let bytes: Vec<_> = (0..root.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&root[i..i + 2], 16).unwrap())
        .collect();
    let dns = DnsService::with_roots(
        &DnsSettings {
            server: "192.0.2.53".parse().unwrap(),
            server_name: "doh.example.com".into(),
            port: None,
            path: None,
        },
        Arc::new(DirectDialer::default()),
        DnsOptions::default(),
        vec![CertificateDer::from(bytes)],
    )
    .unwrap();
    Arc::new(TunnelPolicy::new(
        rules,
        outbounds(),
        Arc::new(dns),
        Arc::new(|_: &TcpFlow, _: ConnectionNetwork| Some("example.exe".into())),
    ))
}

#[test]
fn a_tunnel_udp_packet_uses_process_policy_and_replies_through_the_virtual_device() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let target = upstream.local_addr().unwrap();
    let client: SocketAddr = "192.0.2.1:49151".parse().unwrap();
    let tun = Arc::new(MockTun::default());
    let stopped = Arc::new(AtomicBool::new(false));
    let mut pump = UdpPump::new(
        tun.clone(),
        policy(true),
        ConnectionTable::new(),
        8,
        Arc::new(UdpFastPath::default()),
        Arc::new(BufferPool::default()),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();
    let datagram = Datagram {
        flow: TcpFlow {
            source: client,
            destination: target,
        },
        payload: b"data".to_vec(),
    };
    pump.send_settled(&datagram, Instant::now());
    let mut buffer = [0; 16];
    let (length, mapped_peer) = upstream.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"data");
    upstream.send_to(b"reply", mapped_peer).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while tun.0.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
    let frames = tun.0.lock().unwrap();
    let response = Packet::parse(&frames[0]).unwrap();
    assert_eq!(response.source(), target);
    assert_eq!(response.destination(), client);
    assert_eq!(response.udp_payload(), Some(&b"reply"[..]));
    let entries = pump.table.active();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].process.as_deref(), Some("example.exe"));
    stopped.store(true, Ordering::Release);
    pump.shutdown_readers();
}

#[test]
fn repeated_udp_datagrams_reuse_cached_policy_until_policy_changes() {
    use std::sync::atomic::AtomicUsize;

    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let target = upstream.local_addr().unwrap();
    let client: SocketAddr = "192.0.2.1:49152".parse().unwrap();
    let lookups = Arc::new(AtomicUsize::new(0));
    let lookups_for_policy = Arc::clone(&lookups);
    let rules = RuleEngine::compile(&RulePlan {
        rules: RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Direct),
        temporary_count: 0,
        allow_lan: false,
        lan_segment: Vec::new(),
        lan_servers: Vec::new(),
        private_networks: false,
        exits: Vec::new(),
        lists: Vec::new(),
    })
    .unwrap();
    let base_policy = policy(false);
    let test_policy = Arc::new(TunnelPolicy::new(
        rules,
        outbounds(),
        Arc::clone(&base_policy.dns),
        Arc::new(move |_: &TcpFlow, _: ConnectionNetwork| {
            lookups_for_policy.fetch_add(1, Ordering::Relaxed);
            Some("game.exe".into())
        }),
    ));
    let stopped = Arc::new(AtomicBool::new(false));
    let mut pump = UdpPump::new(
        Arc::new(MockTun::default()),
        Arc::clone(&test_policy),
        ConnectionTable::new(),
        8,
        Arc::new(UdpFastPath::default()),
        Arc::new(BufferPool::default()),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();
    let datagram = Datagram {
        flow: TcpFlow {
            source: client,
            destination: target,
        },
        payload: b"tick".to_vec(),
    };
    let now = Instant::now();
    for _ in 0..5 {
        pump.send_settled(&datagram, now);
    }
    assert_eq!(
        lookups.load(Ordering::Relaxed),
        1,
        "policy lookup should run once per cached UDP flow"
    );
    let new_rules = RuleEngine::compile(&RulePlan {
        rules: RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Direct),
        temporary_count: 0,
        allow_lan: false,
        lan_segment: Vec::new(),
        lan_servers: Vec::new(),
        private_networks: false,
        exits: Vec::new(),
        lists: Vec::new(),
    })
    .unwrap();
    test_policy.replace_rules(new_rules);
    pump.send_settled(&datagram, now);
    assert_eq!(
        lookups.load(Ordering::Relaxed),
        2,
        "policy generation bump must invalidate cached UDP flow"
    );
    stopped.store(true, Ordering::Release);
    pump.shutdown_readers();
}

#[test]
fn a_slow_udp_association_does_not_hold_up_the_tcp_device_reader() {
    #[derive(Debug)]
    struct SlowUdp {
        entered: SyncSender<()>,
        release: Mutex<Receiver<()>>,
    }

    impl Dialer for SlowUdp {
        fn connect(&self, _: &Target, _: Duration) -> io::Result<TcpStream> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn udp(&self, timeout: Duration) -> io::Result<UdpPath> {
            let _ = self.entered.send(());
            let _ = self.release.lock().unwrap().recv_timeout(timeout);
            Err(io::ErrorKind::TimedOut.into())
        }
    }

    let (entered, opening) = mpsc::sync_channel(1);
    let (release, blocked) = mpsc::sync_channel(1);
    let policy = policy(true);
    policy.policy.write().unwrap().outbounds = Arc::new(Outbounds {
        direct: Arc::new(SlowUdp {
            entered,
            release: Mutex::new(blocked),
        }),
        ..outbounds()
    });
    let client: SocketAddr = "192.0.2.1:55100".parse().unwrap();
    let destination: SocketAddr = "198.51.100.2:443".parse().unwrap();
    let device = Arc::new(MockTun::default());
    let stopped = Arc::new(AtomicBool::new(false));
    let udp_queue = Arc::new(PriorityQueue::new_udp());
    let table = ConnectionTable::new();
    let udp_pool = Arc::new(BufferPool::default());
    let udp_fast = Arc::new(UdpFastPath::default());
    let mut udp = UdpPump::new(
        device.clone(),
        Arc::clone(&policy),
        table.clone(),
        8,
        Arc::clone(&udp_fast),
        Arc::clone(&udp_pool),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();
    let mut pump = packet_pump(
        device.clone(),
        policy,
        table,
        client.ip(),
        (Arc::clone(&udp_queue), udp_fast, udp_pool),
        &stopped,
    );
    let mut datagram = udp_reply(client, destination, b"first datagram", 1500).unwrap();
    for _ in 0..256 {
        pump.dispatch(&mut datagram, Instant::now());
    }
    assert_eq!(pump.counters.udp_queue_full, 0);
    pump.dispatch(&mut datagram, Instant::now());
    assert_eq!(pump.counters.udp_queue_full, 1);
    assert_eq!(pump.counters.udp_queue_disconnected, 0);
    let mut query = udp_reply(client, "198.51.100.2:53".parse().unwrap(), b"dns", 1500).unwrap();
    for _ in 0..=DNS_QUEUE_CAPACITY {
        pump.dispatch(&mut query, Instant::now());
    }
    assert_eq!(pump.counters.dns_queue_full, 1);
    let worker_queue = Arc::clone(&udp_queue);
    let worker = thread::spawn(move || udp.run(&worker_queue));
    opening.recv_timeout(Duration::from_secs(2)).unwrap();
    let mut syn = crate::tun::packet::tcp_test_packet(client, destination, 0x02);
    pump.dispatch(&mut syn, Instant::now());
    let written = device.0.lock().unwrap().len();
    stopped.store(true, Ordering::Release);
    udp_queue.close();
    release.send(()).unwrap();
    worker.join().unwrap();
    pump.dispatch(&mut datagram, Instant::now());
    assert_eq!(pump.counters.udp_queue_disconnected, 1);
    assert_eq!(pump.counters.udp_queue_full, 1);
    assert_eq!(written, 1, "the SYN was redirected before UDP was released");
}

#[test]
fn tunnel_tcp_dns_answers_through_the_builtin_resolver_under_a_block_policy() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let (stream, _) = listener.accept().unwrap();
    let flow = TcpFlow {
        source: "192.0.2.1:5000".parse().unwrap(),
        destination: "198.51.100.53:53".parse().unwrap(),
    };
    let worker = thread::spawn(move || {
        tunnel_tcp(
            stream,
            flow,
            &policy(false),
            &ConnectionTable::new(),
            &AtomicBool::new(false),
            (),
        )
    });
    let query = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03doh\x07example\x03com\x00\x00\x01\x00\x01";
    client
        .write_all(&(query.len() as u16).to_be_bytes())
        .unwrap();
    client.write_all(query).unwrap();
    let mut size = [0; 2];
    client.read_exact(&mut size).unwrap();
    let mut reply = vec![0; usize::from(u16::from_be_bytes(size))];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..2], &[0, 1]);
    assert_eq!(&reply[6..8], &[0, 1]);
    assert!(reply.ends_with(&[192, 0, 2, 53]));
    drop(client);
    assert_eq!(
        worker.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn udp_flow_cache_reclassifies_when_later_datagram_carries_quic_sni() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let destination = server.local_addr().unwrap();
    let client: SocketAddr = "192.0.2.1:50000".parse().unwrap();

    // Default is Direct, but `blocked.example.com` is explicitly Blocked.
    let mut rules = RuleSet::new(RuleSetId::new("reclass"), "Reclass", RuleTarget::Direct);
    rules.rules.push(Rule {
        id: RuleId::new("block-quic"),
        enabled: true,
        matcher: RuleMatcher::Domain(rosetun_config::DomainMatch::Exact(
            "blocked.example.com".into(),
        )),
        target: RuleTarget::Block,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    let compiled = RuleEngine::compile(&RulePlan {
        rules,
        temporary_count: 0,
        allow_lan: false,
        lan_segment: Vec::new(),
        lan_servers: Vec::new(),
        private_networks: false,
        exits: Vec::new(),
        lists: Vec::new(),
    })
    .unwrap();
    let base_policy = policy(false);
    let test_policy = Arc::new(TunnelPolicy::new(
        compiled,
        outbounds(),
        Arc::clone(&base_policy.dns),
        Arc::new(|_: &TcpFlow, _| None),
    ));

    let device: Arc<dyn PacketDevice> = Arc::new(MockTun::default());
    let table = ConnectionTable::new();
    let stopped = Arc::new(AtomicBool::new(false));
    let mut udp = UdpPump::new(
        device,
        test_policy,
        table.clone(),
        UDP_MAPPINGS,
        Arc::new(UdpFastPath::default()),
        Arc::new(BufferPool::default()),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();

    let flow = TcpFlow {
        source: client,
        destination,
    };
    let now = Instant::now();

    // 1st packet has no SNI -> cached as Direct and delivered to `server`.
    udp.send_settled(
        &Datagram {
            flow,
            payload: b"stun-probe".to_vec(),
        },
        now,
    );
    let mut buf = [0u8; 64];
    assert_eq!(server.recv(&mut buf).unwrap(), 10);
    assert_eq!(table.active_count(), 1);

    // 2nd packet on the SAME cached flow carries QUIC Initial SNI for
    // `blocked.example.com` -> flow cache reclassifies to Block, drops the
    // packet, and closes the active connection!
    let quic = crate::sniff::testing::quic_v1_initial_datagram("blocked.example.com");
    udp.send_settled(
        &Datagram {
            flow,
            payload: quic,
        },
        now,
    );
    assert!(server.recv(&mut buf).is_err());
    assert_eq!(table.active_count(), 0);

    // The flow stays blocked for datagrams that no longer carry the name.
    udp.send_settled(
        &Datagram {
            flow,
            payload: b"short-header".to_vec(),
        },
        now,
    );
    assert!(server.recv(&mut buf).is_err());
    assert_eq!(table.active_count(), 0);

    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

#[test]
fn a_blocked_name_split_over_two_quic_datagrams_sends_nothing() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut rules = RuleSet::new(RuleSetId::new("split"), "Split", RuleTarget::Direct);
    rules.rules.push(Rule {
        id: RuleId::new("block-quic"),
        enabled: true,
        matcher: RuleMatcher::Domain(rosetun_config::DomainMatch::Exact(
            "blocked.example.com".into(),
        )),
        target: RuleTarget::Block,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    let test_policy = policy(false);
    test_policy.replace_rules(
        RuleEngine::compile(&RulePlan {
            rules,
            temporary_count: 0,
            allow_lan: false,
            lan_segment: Vec::new(),
            lan_servers: Vec::new(),
            private_networks: false,
            exits: Vec::new(),
            lists: Vec::new(),
        })
        .unwrap(),
    );
    let table = ConnectionTable::new();
    let stopped = Arc::new(AtomicBool::new(false));
    let mut udp = UdpPump::new(
        Arc::new(MockTun::default()),
        test_policy,
        table.clone(),
        UDP_MAPPINGS,
        Arc::new(UdpFastPath::default()),
        Arc::new(BufferPool::default()),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();
    let flow = TcpFlow {
        source: "192.0.2.1:50001".parse().unwrap(),
        destination: server.local_addr().unwrap(),
    };
    let now = Instant::now();
    for payload in crate::sniff::testing::quic_v1_split_initial_datagrams("blocked.example.com") {
        udp.send_settled(&Datagram { flow, payload }, now);
    }
    udp.send_settled(
        &Datagram {
            flow,
            payload: b"short-header".to_vec(),
        },
        now,
    );
    assert!(server.recv(&mut [0; 2048]).is_err());
    assert_eq!(table.active_count(), 0);

    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

#[test]
fn an_allowed_name_split_over_two_quic_datagrams_is_sent_whole_and_in_order() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let test_policy = policy(false);
    test_policy.replace_rules(
        RuleEngine::compile(&RulePlan {
            rules: RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Direct),
            temporary_count: 0,
            allow_lan: false,
            lan_segment: Vec::new(),
            lan_servers: Vec::new(),
            private_networks: false,
            exits: Vec::new(),
            lists: Vec::new(),
        })
        .unwrap(),
    );
    let table = ConnectionTable::new();
    let stopped = Arc::new(AtomicBool::new(false));
    let mut udp = UdpPump::new(
        Arc::new(MockTun::default()),
        test_policy,
        table.clone(),
        UDP_MAPPINGS,
        Arc::new(UdpFastPath::default()),
        Arc::new(BufferPool::default()),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();
    let flow = TcpFlow {
        source: "192.0.2.1:50002".parse().unwrap(),
        destination: server.local_addr().unwrap(),
    };
    let now = Instant::now();
    let parts = crate::sniff::testing::quic_v1_split_initial_datagrams("allowed.example.com");
    let mut buffer = [0; 2048];
    for payload in parts.clone() {
        udp.send_settled(&Datagram { flow, payload }, now);
    }
    for part in &parts {
        let length = server.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], part.as_slice());
    }
    assert_eq!(table.active()[0].host, "allowed.example.com");

    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

#[test]
fn outbound_target_passes_known_domain_for_proxy_and_exit_only() {
    let destination: SocketAddr = "198.51.100.42:443".parse().unwrap();
    let make_selected = |route, domain_known, host: &str| policy::Selected {
        generation: 0,
        dialer: Arc::new(DirectDialer::default()),
        domain_known,
        priority: rosetun_config::FlowPriority::Normal,
        meta: crate::conntable::ConnectionMeta {
            process: None,
            host: host.to_owned(),
            ip: Some(destination.ip()),
            port: destination.port(),
            network: ConnectionNetwork::Tcp,
            route,
        },
    };

    // Proxy with known domain -> passes Host::Domain for optimal remote CDN resolution.
    let proxy_named = make_selected(FlowRoute::Proxy, true, "cdn.example.com");
    assert_eq!(
        outbound_target(destination, &proxy_named),
        Target {
            host: Host::Domain("cdn.example.com".to_owned()),
            port: 443,
        }
    );

    // Extra exit with known domain -> passes Host::Domain.
    let exit_named = make_selected(
        FlowRoute::Exit("exit-1".to_owned()),
        true,
        "cdn.example.com",
    );
    assert_eq!(
        outbound_target(destination, &exit_named),
        Target {
            host: Host::Domain("cdn.example.com".to_owned()),
            port: 443,
        }
    );

    // Direct with known domain -> keeps Host::Ip (avoid redundant local re-resolution).
    let direct_named = make_selected(FlowRoute::Direct, true, "cdn.example.com");
    assert_eq!(
        outbound_target(destination, &direct_named),
        Target {
            host: Host::Ip(destination.ip()),
            port: 443,
        }
    );

    // Proxy without known domain -> keeps Host::Ip.
    let proxy_ip = make_selected(FlowRoute::Proxy, false, "198.51.100.42");
    assert_eq!(
        outbound_target(destination, &proxy_ip),
        Target {
            host: Host::Ip(destination.ip()),
            port: 443,
        }
    );
}

#[test]
#[ignore = "release-mode UDP cache benchmark"]
fn udp_cache_pressure() {
    use super::udp::{UDP_FLOW_CACHE_LIMIT, UDP_RECLASSIFY_PACKETS};
    let sockets: Vec<_> = (0..32)
        .map(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    let datagram = |i: usize| Datagram {
        flow: TcpFlow {
            source: SocketAddr::from(([192, 0, 2, 1], 10000 + (i / 32) as u16)),
            destination: sockets[i % 32].local_addr().unwrap(),
        },
        payload: b"warm".to_vec(),
    };
    let fast = Arc::new(UdpFastPath::default());
    let stopped = Arc::new(AtomicBool::new(false));
    let table = ConnectionTable::new();
    let test_policy = policy(true);
    let mut udp = UdpPump::new(
        Arc::new(MockTun::default()),
        Arc::clone(&test_policy),
        table.clone(),
        256,
        Arc::clone(&fast),
        Arc::new(BufferPool::default()),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();
    let now = Instant::now();
    for i in 0..UDP_FLOW_CACHE_LIMIT {
        let packet = datagram(i);
        for _ in 0..=UDP_RECLASSIFY_PACKETS {
            udp.send_settled(&packet, now);
        }
    }
    assert_eq!(table.active_count(), UDP_FLOW_CACHE_LIMIT);
    let evict = table.active()[0].id.clone();
    for i in [0, UDP_FLOW_CACHE_LIMIT] {
        let packet = datagram(i);
        let mut times = Vec::new();
        for round in 0..12 {
            let before = table.totals().direct_up;
            let start = Instant::now();
            for _ in 0..1000 {
                udp.send_settled(&packet, now);
            }
            let elapsed = start.elapsed();
            assert_eq!(table.totals().direct_up - before, 4000);
            if round > 0 {
                times.push(elapsed.as_nanos() / 1000);
            }
        }
        times.sort_unstable();
        println!("flow {i} ns/op {times:?}");
    }
    let overflow = datagram(UDP_FLOW_CACHE_LIMIT);
    let generation = test_policy.generation();
    let mut frame = Vec::new();
    assert!(!matches!(
        fast.try_send(overflow.flow, b"full", generation, &mut frame),
        FastSend::Sent
    ));
    assert!(table.close_connection(&evict));
    let later = now + Duration::from_secs(2);
    udp.sweep(later);
    for _ in 0..=UDP_RECLASSIFY_PACKETS {
        udp.send_settled(&overflow, later);
    }
    assert!(matches!(
        fast.try_send(overflow.flow, b"ok", generation, &mut frame),
        FastSend::Sent
    ));
    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

#[test]
fn udp_fast_path_sends_steady_state_datagrams_directly() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let target = upstream.local_addr().unwrap();
    let client: SocketAddr = "192.0.2.1:49200".parse().unwrap();
    let flow = TcpFlow {
        source: client,
        destination: target,
    };
    let test_policy = policy(true);
    let fast = Arc::new(UdpFastPath::default());
    let stopped = Arc::new(AtomicBool::new(false));
    let table = ConnectionTable::new();
    let mut udp = UdpPump::new(
        Arc::new(MockTun::default()),
        Arc::clone(&test_policy),
        table.clone(),
        8,
        Arc::clone(&fast),
        Arc::new(BufferPool::default()),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();
    let now = Instant::now();
    let generation = test_policy.generation();
    // Before reclassification budget is spent, fast path has not published the flow yet.
    let mut frame = Vec::new();
    assert!(!matches!(
        fast.try_send(flow, b"early", generation, &mut frame),
        FastSend::Sent
    ));
    let mut recv_buf = [0u8; 64];
    for _ in 0..9 {
        udp.send_settled(
            &Datagram {
                flow,
                payload: b"warm".to_vec(),
            },
            now,
        );
        let (len, _) = upstream.recv_from(&mut recv_buf).unwrap();
        assert_eq!(&recv_buf[..len], b"warm");
    }
    // Now the steady-state flow is published and sends directly through `UdpFastPath`.
    assert!(matches!(
        fast.try_send(flow, b"fast-tick", generation, &mut frame),
        FastSend::Sent
    ));
    let (len, _) = upstream.recv_from(&mut recv_buf).unwrap();
    assert_eq!(&recv_buf[..len], b"fast-tick");
    assert_eq!(table.totals().direct_up, 9 * 4 + 9);
    // Stale generation is rejected by fast path.
    assert!(!matches!(
        fast.try_send(flow, b"stale", generation + 1, &mut frame),
        FastSend::Sent
    ));
    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

#[test]
fn multi_queue_runtime_spawns_and_interrupts_every_queue_on_shutdown() {
    use std::sync::atomic::AtomicUsize;

    struct MultiQueueMock {
        remaining_clones: Arc<AtomicUsize>,
        interrupts: Arc<AtomicUsize>,
    }

    impl PacketDevice for MultiQueueMock {
        fn receive(&self, _packet: &mut [u8], wait: Duration) -> io::Result<usize> {
            if !wait.is_zero() {
                thread::sleep(Duration::from_millis(1));
            }
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }

        fn send(&self, _packet: &[u8]) -> io::Result<()> {
            Ok(())
        }

        fn interrupt(&self) -> io::Result<()> {
            self.interrupts.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }

        fn try_clone_queue(&self) -> io::Result<Option<Arc<dyn PacketDevice>>> {
            let mut current = self.remaining_clones.load(Ordering::Acquire);
            while current > 0 {
                match self.remaining_clones.compare_exchange(
                    current,
                    current - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        return Ok(Some(Arc::new(Self {
                            remaining_clones: Arc::clone(&self.remaining_clones),
                            interrupts: Arc::clone(&self.interrupts),
                        })));
                    }
                    Err(next) => current = next,
                }
            }
            Ok(None)
        }
    }

    let interrupts = Arc::new(AtomicUsize::new(0));
    let mock: Arc<dyn PacketDevice> = Arc::new(MultiQueueMock {
        remaining_clones: Arc::new(AtomicUsize::new(2)),
        interrupts: Arc::clone(&interrupts),
    });
    let queues = open_queues(&mock, 4);
    assert_eq!(queues.len(), 3);

    let stopped = Arc::new(AtomicBool::new(false));
    let test_policy = policy(true);
    let table = ConnectionTable::new();
    let shared_tcp = Arc::new(Mutex::new(
        MixedTcp::new([TcpRedirect {
            listener: "192.0.2.1:45000".parse().unwrap(),
            peer: "192.0.2.2".parse().unwrap(),
        }])
        .unwrap(),
    ));
    let udp_queue = Arc::new(PriorityQueue::new_udp());
    let (tcp_spawner, _tcp_spawn_rx) = mpsc::sync_channel(MAX_TCP_HANDSHAKES);
    let udp_fast = Arc::new(UdpFastPath::default());
    let udp_pool = Arc::new(BufferPool::default());
    let dns = Arc::new(DnsQueue::new(DNS_QUEUE_CAPACITY));
    let clients = Arc::new(Clients::default());

    let mut threads = Vec::with_capacity(queues.len());
    for queue in &queues {
        let mut pump = Pump {
            device: Arc::clone(queue),
            policy: Arc::clone(&test_policy),
            table: table.clone(),
            listeners: Vec::new(),
            #[cfg(target_os = "linux")]
            active_tcp: None,
            local_ips: vec!["192.0.2.1".parse().unwrap()],
            ipv4_broadcast: Some(Ipv4Addr::new(192, 0, 2, 3)),
            tcp: Arc::clone(&shared_tcp),
            tcp_spawner: tcp_spawner.clone(),
            udp: Arc::clone(&udp_queue),
            udp_fast: Arc::clone(&udp_fast),
            udp_frame: Vec::new(),
            udp_pool: Arc::clone(&udp_pool),
            dns: Arc::clone(&dns),
            clients: Arc::clone(&clients),
            stopped: Arc::clone(&stopped),
            mtu: 1500,
            counters: PumpCounters::default(),
        };
        threads.push(thread::spawn(move || pump.run()));
    }
    stopped.store(true, Ordering::Release);
    for queue in &queues {
        queue.interrupt().unwrap();
    }
    for worker in threads {
        worker.join().unwrap().unwrap();
    }
    assert_eq!(interrupts.load(Ordering::Acquire), 3);
}

#[test]
fn non_routable_udp_destinations_are_dropped() {
    let tun_broadcast = ipv4_subnet_broadcast(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 65)), 30);
    assert_eq!(tun_broadcast, Some(Ipv4Addr::new(198, 51, 100, 67)));
    assert_eq!(
        ipv4_subnet_broadcast(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 65)), 31),
        None
    );

    assert!(is_non_routable_udp_destination(
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 252)),
        tun_broadcast
    ));
    assert!(is_non_routable_udp_destination(
        IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)),
        tun_broadcast
    ));
    assert!(is_non_routable_udp_destination(
        IpAddr::V4(Ipv4Addr::BROADCAST),
        tun_broadcast
    ));
    assert!(is_non_routable_udp_destination(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        tun_broadcast
    ));
    assert!(is_non_routable_udp_destination(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 67)),
        tun_broadcast
    ));
    assert!(is_non_routable_udp_destination(
        "ff02::1:3".parse().unwrap(),
        tun_broadcast
    ));
    assert!(!is_non_routable_udp_destination(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66)),
        tun_broadcast
    ));
    assert!(!is_non_routable_udp_destination(
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        tun_broadcast
    ));
    assert!(!is_non_routable_udp_destination(
        "2001:db8::1".parse().unwrap(),
        tun_broadcast
    ));
}

#[test]
fn a_handshake_slot_returns_when_it_drops_and_stopping_ends_the_wait() {
    let slots = HandshakeSlots::new(1);
    let stopped = Arc::new(AtomicBool::new(false));
    let first = slots.acquire(&stopped).unwrap();
    let waiter = {
        let slots = Arc::clone(&slots);
        let stopped = Arc::clone(&stopped);
        thread::spawn(move || slots.acquire(&stopped).is_some())
    };
    drop(first);
    assert!(waiter.join().unwrap());

    let _held = slots.acquire(&stopped).unwrap();
    let waiter = {
        let slots = Arc::clone(&slots);
        let stopped = Arc::clone(&stopped);
        thread::spawn(move || slots.acquire(&stopped).is_some())
    };
    stopped.store(true, Ordering::Release);
    assert!(!waiter.join().unwrap());
}

fn direct_udp_pump(table: ConnectionTable, stopped: &Arc<AtomicBool>) -> UdpPump {
    let test_policy = policy(false);
    test_policy.replace_rules(
        RuleEngine::compile(&RulePlan {
            rules: RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Direct),
            temporary_count: 0,
            allow_lan: false,
            lan_segment: Vec::new(),
            lan_servers: Vec::new(),
            private_networks: false,
            exits: Vec::new(),
            lists: Vec::new(),
        })
        .unwrap(),
    );
    UdpPump::new(
        Arc::new(MockTun::default()),
        test_policy,
        table,
        UDP_MAPPINGS,
        Arc::new(UdpFastPath::default()),
        Arc::new(BufferPool::default()),
        Arc::clone(stopped),
        1500,
    )
    .unwrap()
}

fn udp_server() -> UdpSocket {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    server
}

#[test]
fn a_udp_mapping_keeps_many_destinations_while_the_table_has_room() {
    let table = ConnectionTable::new();
    let stopped = Arc::new(AtomicBool::new(false));
    let mut udp = direct_udp_pump(table.clone(), &stopped);
    let now = Instant::now();
    let mut send = |destination: SocketAddr| {
        udp.send_settled(
            &Datagram {
                flow: TcpFlow {
                    source: "192.0.2.1:50005".parse().unwrap(),
                    destination,
                },
                payload: b"data".to_vec(),
            },
            now,
        );
    };
    // The discard port, so no socket of a parallel test receives these.
    let destinations = (0..300u16)
        .map(|n| SocketAddr::from(([127, 0, 1 + (n / 250) as u8, 1 + (n % 250) as u8], 9)));
    for (index, destination) in destinations.enumerate() {
        send(destination);
        assert_eq!(table.active_count(), (index + 1).min(256));
    }

    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

#[test]
fn a_full_udp_mapping_drops_its_longest_silent_destination() {
    // Half full at 32 connections, which leaves each mapping its minimum.
    let table = ConnectionTable::with_limits(64, 8);
    let stopped = Arc::new(AtomicBool::new(false));
    let mut udp = direct_udp_pump(table.clone(), &stopped);
    let source: SocketAddr = "192.0.2.1:50003".parse().unwrap();
    let servers: Vec<UdpSocket> = (0..33).map(|_| udp_server()).collect();
    let start = Instant::now();
    let mut buffer = [0; 16];
    let send = |udp: &mut UdpPump, index: usize, seconds: u64| {
        let flow = TcpFlow {
            source,
            destination: servers[index].local_addr().unwrap(),
        };
        udp.send_settled(
            &Datagram {
                flow,
                payload: b"data".to_vec(),
            },
            start + Duration::from_secs(seconds),
        );
    };
    for index in 0..32 {
        send(&mut udp, index, 0);
    }
    udp.sweep(start + Duration::from_secs(2));
    // Everyone but the second destination speaks again.
    for index in (0..32).filter(|index| *index != 1) {
        send(&mut udp, index, 2);
    }
    udp.sweep(start + Duration::from_secs(4));
    send(&mut udp, 32, 4);
    servers[32].recv(&mut buffer).unwrap();

    let listed = |index: usize| {
        let port = servers[index].local_addr().unwrap().port();
        table.active().iter().any(|entry| entry.port == port)
    };
    assert_eq!(table.active_count(), 32);
    assert!(!listed(1));
    assert!(listed(0) && listed(32));

    // The dropped destination is listed again as soon as it sends.
    servers[1].recv(&mut buffer).unwrap();
    send(&mut udp, 1, 5);
    servers[1].recv(&mut buffer).unwrap();
    assert!(listed(1));
    assert_eq!(table.active_count(), 32);

    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

#[test]
fn a_failed_udp_socket_is_replaced_instead_of_staying_listed() {
    let table = ConnectionTable::new();
    let stopped = Arc::new(AtomicBool::new(false));
    let mut udp = direct_udp_pump(table.clone(), &stopped);
    let server = udp_server();
    let datagram = Datagram {
        flow: TcpFlow {
            source: "192.0.2.1:50004".parse().unwrap(),
            destination: server.local_addr().unwrap(),
        },
        payload: b"data".to_vec(),
    };
    let now = Instant::now();
    let mut buffer = [0; 16];
    // The reader lets go of a closed socket on its own thread.
    let wait_for_active = |count: usize| {
        let deadline = Instant::now() + Duration::from_secs(2);
        while table.active_count() != count {
            assert!(
                Instant::now() < deadline,
                "{} active, expected {count}",
                table.active_count()
            );
            thread::sleep(Duration::from_millis(1));
        }
    };
    udp.send_settled(&datagram, now);
    server.recv(&mut buffer).unwrap();
    let first = udp.mapping_ids();

    udp.fail_mappings();
    udp.send_settled(&datagram, now);
    server.recv(&mut buffer).unwrap();
    let second = udp.mapping_ids();
    assert_eq!((first.len(), second.len()), (1, 1));
    assert_ne!(first, second);
    wait_for_active(1);

    udp.fail_mappings();
    udp.sweep(now + Duration::from_secs(2));
    wait_for_active(0);

    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

/// Opens direct sockets, but only when the test lets it, one per permit.
#[derive(Debug)]
struct GatedUdp {
    entered: SyncSender<()>,
    permits: Mutex<Receiver<()>>,
}

impl Dialer for GatedUdp {
    fn connect(&self, _: &Target, _: Duration) -> io::Result<TcpStream> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn udp(&self, timeout: Duration) -> io::Result<UdpPath> {
        self.entered.send(()).unwrap();
        self.permits
            .lock()
            .unwrap()
            .recv_timeout(timeout)
            .map_err(io::Error::other)?;
        DirectDialer::default().udp(timeout)
    }
}

/// A pump whose proxy waits for permits while `direct_port` goes direct.
struct GatedPump {
    policy: Arc<TunnelPolicy>,
    table: ConnectionTable,
    queue: Arc<PriorityQueue<Datagram>>,
    fast: Arc<UdpFastPath>,
    entered: Receiver<()>,
    permit: SyncSender<()>,
    stopped: Arc<AtomicBool>,
    worker: JoinHandle<()>,
}

fn proxy_except_port(direct_port: u16) -> RuleEngine {
    let mut rules = RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Proxy);
    rules.rules.push(Rule {
        id: RuleId::new("direct-port"),
        enabled: true,
        matcher: RuleMatcher::Port {
            network: rosetun_config::PortNetwork::Udp,
            start: direct_port,
            end: direct_port,
        },
        target: RuleTarget::Direct,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    compile(rules)
}

fn compile(rules: RuleSet) -> RuleEngine {
    RuleEngine::compile(&RulePlan {
        rules,
        temporary_count: 0,
        allow_lan: false,
        lan_segment: Vec::new(),
        lan_servers: Vec::new(),
        private_networks: false,
        exits: Vec::new(),
        lists: Vec::new(),
    })
    .unwrap()
}

impl GatedPump {
    fn start(direct_port: u16) -> Self {
        Self::with_rules(proxy_except_port(direct_port))
    }

    fn with_rules(rules: RuleEngine) -> Self {
        let (enter, entered) = mpsc::sync_channel(16);
        let (permit, permits) = mpsc::sync_channel(16);
        let policy = policy(false);
        policy.replace_shared(
            Arc::new(rules),
            Arc::new(Outbounds {
                proxy: Some(Arc::new(GatedUdp {
                    entered: enter,
                    permits: Mutex::new(permits),
                })),
                ..outbounds()
            }),
        );
        let table = ConnectionTable::new();
        let stopped = Arc::new(AtomicBool::new(false));
        let fast = Arc::new(UdpFastPath::default());
        let mut udp = UdpPump::new(
            Arc::new(MockTun::default()),
            Arc::clone(&policy),
            table.clone(),
            UDP_MAPPINGS,
            Arc::clone(&fast),
            Arc::new(BufferPool::default()),
            Arc::clone(&stopped),
            1500,
        )
        .unwrap();
        let queue = Arc::new(PriorityQueue::new_udp());
        let worker_queue = Arc::clone(&queue);
        Self {
            policy,
            table,
            queue,
            fast,
            entered,
            permit,
            stopped,
            worker: thread::spawn(move || udp.run(&worker_queue)),
        }
    }

    fn send(&self, source: &str, server: &UdpSocket, payload: &[u8]) {
        self.send_as(
            rosetun_config::FlowPriority::Normal,
            source,
            server,
            payload,
        );
    }

    fn send_as(
        &self,
        priority: rosetun_config::FlowPriority,
        source: &str,
        server: &UdpSocket,
        payload: &[u8],
    ) {
        let datagram = Datagram {
            flow: TcpFlow {
                source: source.parse().unwrap(),
                destination: server.local_addr().unwrap(),
            },
            payload: payload.to_vec(),
        };
        assert!(self.fast.enqueue(&self.queue, priority, datagram).is_ok());
    }

    fn wait_for_dial(&self) {
        self.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    }

    fn finish(self) {
        self.stopped.store(true, Ordering::Release);
        self.queue.close();
        self.worker.join().unwrap();
    }
}

#[test]
fn an_exit_that_does_not_answer_delays_only_its_own_udp_flows() {
    let direct = udp_server();
    let proxied = udp_server();
    let sibling = udp_server();
    let pump = GatedPump::start(direct.local_addr().unwrap().port());
    let source = "192.0.2.1:50010";
    // More unanswered associations than there are workers for them.
    for port in 50010..50016 {
        pump.send(&format!("192.0.2.1:{port}"), &proxied, b"0");
    }
    pump.wait_for_dial();
    for payload in [b"1", b"2", b"3"] {
        pump.send(source, &proxied, payload);
    }
    // The same source uses one socket for every destination.
    pump.send(source, &sibling, b"sibling");
    pump.send(source, &direct, b"direct");
    let mut buffer = [0; 16];
    let length = direct.recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"direct");
    assert_eq!(pump.table.active_count(), 1);

    for _ in 0..6 {
        pump.permit.send(()).unwrap();
    }
    let (_, sibling_from) = sibling.recv_from(&mut buffer).unwrap();
    let mut from_source = Vec::new();
    for _ in 0..9 {
        let (_, from) = proxied.recv_from(&mut buffer).unwrap();
        if from == sibling_from {
            from_source.push(buffer[0]);
        }
    }
    assert_eq!(from_source, b"0123");
    // One dial was awaited above; the sibling caused no seventh.
    for _ in 0..5 {
        pump.wait_for_dial();
    }
    assert!(pump.entered.try_recv().is_err());
    pump.finish();
}

#[test]
fn a_udp_flow_opened_under_replaced_rules_is_decided_again() {
    let server = udp_server();
    server
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let pump = GatedPump::start(1);
    pump.send("192.0.2.1:50020", &server, b"secret");
    pump.wait_for_dial();
    pump.policy.replace_rules(compile(RuleSet::new(
        RuleSetId::new("block"),
        "Block",
        RuleTarget::Block,
    )));
    pump.permit.send(()).unwrap();
    assert!(server.recv(&mut [0; 16]).is_err());
    assert_eq!(pump.table.active_count(), 0);

    // Rules that allow the flow again deliver what it sends from then on.
    let port = server.local_addr().unwrap().port();
    pump.policy.replace_rules(proxy_except_port(port));
    pump.send("192.0.2.1:50020", &server, b"allowed");
    let mut buffer = [0; 16];
    let length = server.recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"allowed");
    pump.finish();
}

fn packet_pump(
    device: Arc<dyn PacketDevice>,
    policy: Arc<TunnelPolicy>,
    table: ConnectionTable,
    local: IpAddr,
    (udp, udp_fast, udp_pool): (
        Arc<PriorityQueue<Datagram>>,
        Arc<UdpFastPath>,
        Arc<BufferPool>,
    ),
    stopped: &Arc<AtomicBool>,
) -> Pump {
    Pump {
        device,
        policy,
        table,
        listeners: Vec::new(),
        #[cfg(target_os = "linux")]
        active_tcp: None,
        local_ips: vec![local],
        ipv4_broadcast: None,
        tcp: Arc::new(Mutex::new(
            MixedTcp::new([TcpRedirect {
                listener: "192.0.2.1:45000".parse().unwrap(),
                peer: "192.0.2.2".parse().unwrap(),
            }])
            .unwrap(),
        )),
        tcp_spawner: mpsc::sync_channel(1).0,
        udp,
        udp_fast,
        udp_frame: Vec::new(),
        udp_pool,
        dns: Arc::new(DnsQueue::new(DNS_QUEUE_CAPACITY)),
        clients: Arc::new(Clients::default()),
        stopped: Arc::clone(stopped),
        mtu: 1500,
        counters: PumpCounters::default(),
    }
}

#[test]
fn a_published_udp_flow_does_not_overtake_its_queued_datagrams() {
    use super::udp::UDP_RECLASSIFY_PACKETS;
    let server = udp_server();
    let client: SocketAddr = "192.0.2.1:50030".parse().unwrap();
    let destination = server.local_addr().unwrap();
    let device: Arc<dyn PacketDevice> = Arc::new(MockTun::default());
    let policy = policy(true);
    let table = ConnectionTable::new();
    let stopped = Arc::new(AtomicBool::new(false));
    let queue = Arc::new(PriorityQueue::new_udp());
    let fast = Arc::new(UdpFastPath::default());
    let pool = Arc::new(BufferPool::default());
    let mut udp = UdpPump::new(
        Arc::clone(&device),
        Arc::clone(&policy),
        table.clone(),
        UDP_MAPPINGS,
        Arc::clone(&fast),
        Arc::clone(&pool),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();
    let mut pump = packet_pump(
        device,
        Arc::clone(&policy),
        table,
        client.ip(),
        (Arc::clone(&queue), Arc::clone(&fast), pool),
        &stopped,
    );
    let mut dispatch = |index: u8| {
        let mut packet = udp_reply(client, destination, &[index], 1500).unwrap();
        pump.dispatch(&mut packet, Instant::now());
    };
    // Does the work of the pump thread for one datagram.
    let mut forward = || {
        let datagram = queue.try_recv().unwrap();
        udp.send_settled(&datagram, Instant::now());
        fast.backlog.leave(&datagram.flow);
    };

    // Enough to publish the flow, and two that wait behind.
    let publishing = UDP_RECLASSIFY_PACKETS + 1;
    let queued = publishing + 2;
    for index in 0..queued {
        dispatch(index);
    }
    for _ in 0..publishing {
        forward();
    }
    dispatch(queued);
    for _ in publishing..=queued {
        forward();
    }
    // The queue is empty again, so this one goes straight to the socket.
    dispatch(queued + 1);
    assert!(queue.try_recv().is_none());

    let mut buffer = [0; 16];
    for index in 0..=queued + 1 {
        assert_eq!(server.recv(&mut buffer).unwrap(), 1);
        assert_eq!(buffer[0], index);
    }
    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

/// Sends `www.example.com` to `target` and everything else to `fallback`.
fn example_com_rules(target: RuleTarget, fallback: RuleTarget) -> RuleEngine {
    let mut rules = RuleSet::new(RuleSetId::new("test"), "Test", fallback);
    rules.rules.push(Rule {
        id: RuleId::new("example"),
        enabled: true,
        matcher: RuleMatcher::Domain(rosetun_config::DomainMatch::Exact("www.example.com".into())),
        target,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    compile(rules)
}

#[test]
fn a_udp_flow_keeps_the_rule_of_its_name_after_it_is_dropped_from_the_list() {
    let test_policy = policy(false);
    test_policy.replace_rules(example_com_rules(RuleTarget::Direct, RuleTarget::Block));
    // Half full at 32 connections, which leaves each mapping its minimum.
    let table = ConnectionTable::with_limits(64, 8);
    let stopped = Arc::new(AtomicBool::new(false));
    let mut udp = UdpPump::new(
        Arc::new(MockTun::default()),
        Arc::clone(&test_policy),
        table.clone(),
        UDP_MAPPINGS,
        Arc::new(UdpFastPath::default()),
        Arc::new(BufferPool::default()),
        Arc::clone(&stopped),
        1500,
    )
    .unwrap();
    let servers: Vec<UdpSocket> = (0..33).map(|_| udp_server()).collect();
    let start = Instant::now();
    let send = |udp: &mut UdpPump, index: usize, payload: &[u8], seconds: u64| {
        let flow = TcpFlow {
            source: "192.0.2.1:50040".parse().unwrap(),
            destination: servers[index].local_addr().unwrap(),
        };
        udp.send_settled(
            &Datagram {
                flow,
                payload: payload.to_vec(),
            },
            start + Duration::from_secs(seconds),
        );
    };
    let listed = |index: usize| {
        let port = servers[index].local_addr().unwrap().port();
        table.active().iter().any(|entry| entry.port == port)
    };
    let hello = crate::sniff::testing::quic_v1_initial_datagram("www.example.com");
    let mut buffer = [0; 2048];
    send(&mut udp, 0, &hello, 0);
    let (_, mapped) = servers[0].recv_from(&mut buffer).unwrap();
    for index in 1..32 {
        send(&mut udp, index, &hello, 0);
    }
    udp.sweep(start + Duration::from_secs(2));
    // Everyone but the first destination speaks again.
    for index in 1..32 {
        send(&mut udp, index, b"more", 2);
    }
    udp.sweep(start + Duration::from_secs(4));
    send(&mut udp, 32, &hello, 4);
    assert!(!listed(0) && listed(32));

    // A reply does not carry the name, but still belongs to the allowed flow.
    servers[0].send_to(b"reply", mapped).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !listed(0) {
        assert!(Instant::now() < deadline, "the reply was dropped");
        thread::sleep(Duration::from_millis(1));
    }

    // Neither do later datagrams of the client, whatever dropped the flow.
    test_policy.replace_rules(example_com_rules(RuleTarget::Direct, RuleTarget::Block));
    udp.sweep(start + Duration::from_secs(5));
    send(&mut udp, 0, b"short-header", 5);
    let length = servers[0].recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"short-header");

    // New rules that refuse the name apply to the flow as well.
    test_policy.replace_rules(example_com_rules(RuleTarget::Block, RuleTarget::Direct));
    udp.sweep(start + Duration::from_secs(6));
    send(&mut udp, 0, b"short-header", 6);
    servers[0]
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    assert!(servers[0].recv(&mut buffer).is_err());

    stopped.store(true, Ordering::Release);
    udp.shutdown_readers();
}

#[test]
fn low_udp_flows_slow_down_while_a_high_one_is_active() {
    use rosetun_config::FlowPriority::{High, Low};
    const DATAGRAMS: usize = 100;
    let bulk = udp_server();
    let game = udp_server();
    let mut rules = RuleSet::new(RuleSetId::new("test"), "Test", RuleTarget::Direct);
    for (server, priority) in [(&bulk, Low), (&game, High)] {
        let port = server.local_addr().unwrap().port();
        rules.rules.push(Rule {
            id: RuleId::new(format!("port-{port}")),
            enabled: true,
            matcher: RuleMatcher::Port {
                network: rosetun_config::PortNetwork::Udp,
                start: port,
                end: port,
            },
            target: RuleTarget::Direct,
            exit: None,
            priority,
        });
    }
    let pump = GatedPump::with_rules(compile(rules));
    let mut buffer = [0; 2048];
    pump.send_as(Low, "192.0.2.1:50050", &bulk, b"open");
    bulk.recv(&mut buffer).unwrap();
    pump.send_as(High, "192.0.2.1:50051", &game, b"tick");
    game.recv(&mut buffer).unwrap();

    let start = Instant::now();
    for index in 0..DATAGRAMS {
        let mut payload = [0; 1400];
        payload[0] = index as u8;
        pump.send_as(Low, "192.0.2.1:50050", &bulk, &payload);
    }
    pump.send_as(High, "192.0.2.1:50051", &game, b"tick");
    game.recv(&mut buffer).unwrap();
    let game_took = start.elapsed();
    for index in 0..DATAGRAMS {
        assert_eq!(bulk.recv(&mut buffer).unwrap(), 1400);
        assert_eq!(usize::from(buffer[0]), index);
    }
    // 100 datagrams of 1428 bytes at 1 MiB/s take 136 ms, less a 20 ms burst.
    let bulk_took = start.elapsed();
    assert!(bulk_took > Duration::from_millis(100), "{bulk_took:?}");
    assert!(game_took < bulk_took / 2, "{game_took:?} of {bulk_took:?}");
    pump.finish();
}

use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use rosetun_config::{EngineKind, ExitId, NodeId, ShadowsocksParams, StreamSettings, VlessParams};

use super::*;
use crate::{EngineBackend, ProbeRenderRequest};

#[derive(Debug, Default)]
struct Log {
    events: Mutex<Vec<String>>,
    never_ready: AtomicBool,
    spawned: AtomicUsize,
}

impl Log {
    fn push(&self, event: String) {
        self.events.lock().unwrap().push(event);
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }

    fn spawn(self: &Arc<Self>, name: &str, config: &RenderedConfig) -> Box<dyn EngineProcess> {
        let name = format!("{name}:{}", config.file_name);
        self.push(format!("start {name}"));
        self.spawned.fetch_add(1, Ordering::AcqRel);
        Box::new(FakeProcess {
            log: Arc::clone(self),
            name,
        })
    }
}

#[derive(Debug)]
struct FakeProcess {
    log: Arc<Log>,
    name: String,
}

impl EngineProcess for FakeProcess {
    fn is_running(&mut self) -> Result<bool, EngineError> {
        Ok(!self.log.never_ready.load(Ordering::Acquire))
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        self.log.push(format!("stop {}", self.name));
        Ok(())
    }

    fn outbound_failures(&self) -> OutboundFailures {
        OutboundFailures {
            unreachable: u64::MAX,
            rejected: 1,
            closed: 0,
        }
    }
}

#[derive(Debug)]
struct FakeSingBox(Arc<Log>);

impl EngineBackend for FakeSingBox {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        Ok("sing-box".into())
    }

    fn render_probe(
        &self,
        request: &ProbeRenderRequest<'_>,
    ) -> Result<RenderedConfig, EngineError> {
        assert!(
            request
                .socks
                .iter()
                .all(|(tag, _)| request.nodes.iter().any(|(name, _)| name == tag))
        );
        Ok(RenderedConfig {
            file_name: "probe.json".into(),
            body: Vec::new(),
            unsupported_probes: request
                .nodes
                .iter()
                .filter(|(_, node)| matches!(node.outbound, Outbound::Unknown { .. }))
                .map(|(tag, _)| tag.clone())
                .collect(),
        })
    }

    fn probe_config_path(&self, _: &RenderedConfig) -> Option<PathBuf> {
        Some(std::env::temp_dir().join("rosetun-no-such-probe.json"))
    }

    fn spawn(
        &self,
        _: &Path,
        config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        Ok(self.0.spawn("sing-box", config))
    }

    fn spawn_with_log_gate(
        &self,
        binary: &Path,
        config: &RenderedConfig,
        _: Arc<AtomicU64>,
        rights: EngineRights,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        assert_eq!(rights, EngineRights::OutboundWorker);
        self.spawn(binary, config)
    }
}

#[derive(Debug)]
struct FakeXray {
    log: Arc<Log>,
    installed: bool,
}

impl XrayRunner for FakeXray {
    fn binary_path(&self) -> Result<PathBuf, EngineError> {
        Ok("xray".into())
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        if self.installed {
            self.binary_path()
        } else {
            Err(EngineError::BinaryNotFound("xray".into()))
        }
    }

    fn probe_config_path(&self) -> PathBuf {
        std::env::temp_dir().join("rosetun-no-such-xray-probe.json")
    }

    fn spawn(
        &self,
        _: &Path,
        config: &RenderedConfig,
        endpoints: &[&SocksEndpoint],
        _: Arc<AtomicU64>,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        assert!(!endpoints.is_empty());
        Ok(self.log.spawn("xray", config))
    }
}

struct Fixture {
    log: Arc<Log>,
    engines: EngineRegistry,
    xray: FakeXray,
    settings: Settings,
    workers: Workers,
}

impl Fixture {
    fn new(xray_installed: bool) -> Self {
        let log = Arc::new(Log::default());
        let mut engines = EngineRegistry::new();
        engines.register(Box::new(FakeSingBox(Arc::clone(&log))));
        Self {
            engines,
            xray: FakeXray {
                log: Arc::clone(&log),
                installed: xray_installed,
            },
            log,
            settings: Settings::default(),
            workers: Workers::default(),
        }
    }

    fn launcher(&self) -> WorkerLauncher<'_> {
        WorkerLauncher {
            engines: &self.engines,
            xray: Some(&self.xray),
        }
    }

    fn prepare(
        &self,
        main: &Node,
        extra: &[ExtraOutbound<'_>],
        force_restart: bool,
    ) -> Result<WorkerUpdate, WorkerError> {
        self.launcher().prepare(
            &self.workers,
            &WorkerPlan {
                main,
                primary_via: None,
                extra,
                settings: &self.settings,
                verbose: false,
                force_restart,
            },
        )
    }

    fn start(&self, update: &mut WorkerUpdate, cancelled: bool) -> (Result<(), WorkerError>, bool) {
        let mut cold_start = true;
        let result = self.launcher().start(
            &self.settings,
            update,
            &Arc::new(AtomicU64::new(0)),
            &mut cold_start,
            &AtomicBool::new(cancelled),
        );
        (result, cold_start)
    }

    fn apply(&mut self, main: &Node, extra: &[ExtraOutbound<'_>], force_restart: bool) {
        let mut update = self.prepare(main, extra, force_restart).unwrap();
        self.start(&mut update, false).0.unwrap();
        update.commit(&mut self.workers);
    }
}

fn node(id: &str, outbound: Outbound) -> Node {
    Node {
        id: NodeId::new(id),
        name: id.to_owned(),
        server: "203.0.113.1".into(),
        port: 443,
        outbound,
        stream: StreamSettings::default(),
        raw: None,
    }
}

fn shadowsocks(id: &str) -> Node {
    node(
        id,
        Outbound::Shadowsocks(ShadowsocksParams {
            method: "aes-128-gcm".into(),
            password: "test-secret".into(),
        }),
    )
}

fn vless(id: &str) -> Node {
    node(
        id,
        Outbound::Vless(VlessParams {
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            flow: None,
        }),
    )
}

fn socks5(id: &str) -> Node {
    node(
        id,
        Outbound::Socks5(rosetun_config::ProxyCredentials {
            username: "user".into(),
            password: "pass".into(),
        }),
    )
}

fn extra<'a>(exit: &'a ExitId, node: &'a Node) -> ExtraOutbound<'a> {
    ExtraOutbound {
        index: 0,
        via: None,
        exit,
        node,
        socks: None,
    }
}

#[test]
fn preparing_starts_nothing_and_names_the_binaries_to_permit() {
    let mut fixture = Fixture::new(true);
    fixture.settings.xray = XrayUse::Off;
    let update = fixture.prepare(&shadowsocks("main"), &[], false).unwrap();
    assert!(fixture.log.take().is_empty());
    assert!(fixture.workers.binaries().is_empty());
    assert_eq!(update.binaries(&fixture.workers), [Path::new("sing-box")]);
    assert!(update.endpoint(&fixture.workers, PROXY_TAG).is_some());
    assert!(update.endpoint(&fixture.workers, "exit-0").is_none());
}

#[test]
fn an_unchanged_worker_keeps_running_with_its_endpoint() {
    let mut fixture = Fixture::new(true);
    fixture.settings.xray = XrayUse::Off;
    let main = shadowsocks("main");
    fixture.apply(&main, &[], false);
    assert_eq!(fixture.log.take(), ["start sing-box:worker-a.json"]);

    let mut update = fixture.prepare(&main, &[], false).unwrap();
    fixture.start(&mut update, false).0.unwrap();
    let kept = update.endpoint(&fixture.workers, PROXY_TAG).unwrap();
    assert_eq!(
        kept,
        &fixture.workers.singbox.as_ref().unwrap().sockets[PROXY_TAG]
    );
    update.commit(&mut fixture.workers);
    assert!(fixture.log.take().is_empty());

    fixture.apply(&main, &[], true);
    assert_eq!(
        fixture.log.take(),
        [
            "start sing-box:worker-b.json",
            "stop sing-box:worker-a.json"
        ]
    );
}

#[test]
fn the_old_worker_runs_until_commit_and_survives_a_dropped_update() {
    let mut fixture = Fixture::new(true);
    fixture.settings.xray = XrayUse::Off;
    fixture.apply(&shadowsocks("main"), &[], false);
    fixture.log.take();
    let mut next = shadowsocks("next");
    next.port = 8443;

    let mut update = fixture.prepare(&next, &[], false).unwrap();
    fixture.start(&mut update, false).0.unwrap();
    drop(update);
    assert_eq!(
        fixture.log.take(),
        [
            "start sing-box:worker-b.json",
            "stop sing-box:worker-b.json"
        ]
    );
    assert!(!fixture.workers.singbox_stopped());

    fixture.apply(&next, &[], false);
    assert_eq!(
        fixture.log.take(),
        [
            "start sing-box:worker-b.json",
            "stop sing-box:worker-a.json"
        ]
    );
}

#[test]
fn both_engines_share_a_session_and_xray_starts_first() {
    let mut fixture = Fixture::new(true);
    let (main, exit, other) = (vless("main"), ExitId::new("exit"), socks5("exit"));
    fixture.apply(&main, &[extra(&exit, &other)], false);
    assert_eq!(
        fixture.log.take(),
        ["start xray:worker-a.json", "start sing-box:worker-a.json"]
    );
    assert!(fixture.workers.main_uses_xray());
    assert_eq!(
        fixture.workers.binaries(),
        [Path::new("sing-box"), Path::new("xray")]
    );
    let failures = fixture.workers.outbound_failures();
    assert_eq!((failures.unreachable, failures.rejected), (u64::MAX, 2));

    fixture.apply(&main, &[], false);
    assert_eq!(fixture.log.take(), ["stop sing-box:worker-a.json"]);
    assert_eq!(fixture.workers.binaries(), [Path::new("xray")]);
    fixture.workers.stop().unwrap();
    assert!(fixture.workers.xray_stopped());
}

#[test]
fn only_nodes_that_can_do_without_xray_fall_back_to_singbox() {
    let fixture = Fixture::new(false);
    let update = fixture.prepare(&shadowsocks("main"), &[], false).unwrap();
    assert_eq!(update.binaries(&fixture.workers), [Path::new("sing-box")]);
    assert!(matches!(
        fixture.prepare(&vless("main"), &[], false),
        Err(WorkerError::Xray(_))
    ));

    let mut always = Fixture::new(false);
    always.settings.xray = XrayUse::Always;
    assert!(matches!(
        always.prepare(&shadowsocks("main"), &[], false),
        Err(WorkerError::Xray(_))
    ));
}

#[test]
fn a_cancelled_start_runs_nothing_and_a_failed_one_names_the_engine() {
    let fixture = Fixture::new(true);
    let mut update = fixture.prepare(&vless("main"), &[], false).unwrap();
    let (result, cold_start) = fixture.start(&mut update, true);
    assert!(matches!(result, Err(WorkerError::Cancelled)));
    assert!(cold_start);
    assert_eq!(fixture.log.spawned.load(Ordering::Acquire), 0);

    fixture.log.never_ready.store(true, Ordering::Release);
    let (result, cold_start) = fixture.start(&mut update, false);
    assert!(matches!(
        result,
        Err(WorkerError::Xray(message)) if message == "engine exited before startup readiness"
    ));
    assert!(!cold_start);
    drop(update);
    assert_eq!(
        fixture.log.take(),
        ["start xray:worker-a.json", "stop xray:worker-a.json"]
    );
}

#[test]
fn a_forced_restart_retires_an_engine_the_new_nodes_do_not_need() {
    let mut fixture = Fixture::new(true);
    let exit = ExitId::new("exit");
    let (first, second) = (vless("first"), socks5("second"));
    fixture.apply(&vless("main"), &[extra(&exit, &first)], false);
    fixture.log.take();

    let main = socks5("main");
    let update = fixture
        .prepare(&main, &[extra(&exit, &second)], true)
        .unwrap();
    assert_eq!(update.binaries(&fixture.workers), [Path::new("sing-box")]);
    let old = fixture.workers.xray.as_ref().unwrap().sockets["exit-0"].address();
    let new = update.endpoint(&fixture.workers, "exit-0").unwrap();
    assert_ne!(
        new.address(),
        old,
        "the exit must not stay on the old server"
    );
}

#[test]
fn a_forced_restart_does_not_overwrite_the_running_configuration() {
    let mut fixture = Fixture::new(true);
    let main = socks5("main");
    fixture.apply(&main, &[], false);
    fixture.log.take();
    fixture.apply(&main, &[], true);
    assert_eq!(
        fixture.log.take(),
        [
            "start sing-box:worker-b.json",
            "stop sing-box:worker-a.json"
        ]
    );
}

fn probe(
    fixture: &Fixture,
    nodes: Vec<Node>,
    via: Option<&Node>,
) -> Result<PreparedProbe, WorkerError> {
    let nodes = nodes
        .into_iter()
        .enumerate()
        .map(|(index, node)| ProbeNode {
            tag: format!("probe-{index}"),
            node,
            force_xray: false,
        })
        .collect::<Vec<_>>();
    PreparedProbe::new(
        Arc::new(FakeSingBox(Arc::clone(&fixture.log))),
        Some(Arc::new(FakeXray {
            log: Arc::clone(&fixture.log),
            installed: fixture.xray.installed,
        })),
        &ProbePlan {
            nodes: &nodes,
            via,
            settings: &fixture.settings,
            interface: Some("Ethernet"),
        },
    )
}

fn unknown(id: &str) -> Node {
    node(
        id,
        Outbound::Unknown {
            scheme: "other".into(),
            params: Default::default(),
        },
    )
}

#[test]
fn a_check_starts_xray_first_and_stops_it_last() {
    let fixture = Fixture::new(true);
    let prepared = probe(&fixture, vec![vless("a"), socks5("b"), unknown("c")], None).unwrap();
    assert!(
        fixture.log.take().is_empty(),
        "nothing runs before the permits"
    );
    assert_eq!(prepared.engine_binary(), Path::new("sing-box"));
    assert_eq!(prepared.xray_binary(), Some(Path::new("xray")));
    assert!(prepared.supports("probe-0") && prepared.supports("probe-1"));
    assert!(!prepared.supports("probe-2"));

    let running = prepared.start().unwrap();
    drop(running);
    assert_eq!(
        fixture.log.take(),
        [
            "start xray:probe.json",
            "start sing-box:probe.json",
            "stop sing-box:probe.json",
            "stop xray:probe.json"
        ]
    );
}

#[test]
fn a_check_without_supported_nodes_does_not_look_for_xray() {
    let fixture = Fixture::new(false);
    let prepared = probe(&fixture, vec![unknown("a")], None).unwrap();
    assert!(prepared.xray_binary().is_none());
    assert!(matches!(
        probe(&fixture, vec![vless("a")], None),
        Err(WorkerError::Xray(_))
    ));
    let prepared = probe(&fixture, vec![socks5("a")], Some(&unknown("hop"))).unwrap();
    assert!(
        !prepared.supports("probe-0"),
        "no check goes around its first hop"
    );
}

#[test]
fn a_check_that_does_not_become_ready_stops_what_it_started() {
    let fixture = Fixture::new(true);
    let prepared = probe(&fixture, vec![vless("a")], None).unwrap();
    fixture.log.never_ready.store(true, Ordering::Release);
    assert!(matches!(prepared.start(), Err(WorkerError::Xray(_))));
    assert_eq!(
        fixture.log.take(),
        ["start xray:probe.json", "stop xray:probe.json"]
    );
}

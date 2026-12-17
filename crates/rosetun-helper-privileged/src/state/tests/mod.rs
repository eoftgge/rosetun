mod apply_cases;
mod lists_exits;
mod lockdown_cases;
mod protection_cases;
mod proxy;
mod reconnect;
mod session;

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};

use rosetun_config::{
    ConnectionMode, DelayMode, DomainMatch, EngineKind, ExitId, InstalledProtection, NodeId,
    Outbound, ProtectionShortfallCode, ProtectionState, RequestedProtection, Rule, RuleId,
    RuleMatcher, RuleSet, RuleSetId, RuleTarget, RuleTemplate, Selection, Settings, SubscriptionId,
    Traffic, VlessParams,
};
use rosetun_engine::errors::EngineError;
use rosetun_engine::{
    ControlEndpoint, EngineBackend, EngineCapabilities, EngineConnection, EngineIntegration,
    EngineRoute, RenderRequest, RenderedConfig, RuleCapabilities, TrafficSample,
};
use rosetun_ipc::ExtraNode;
use rosetun_routing::errors::RoutingError;
use rosetun_routing::{RoutingBackend, RoutingGuard, TunnelInterface};

use super::*;

static DNS_SLOTS: Mutex<()> = Mutex::new(());
static ROUTE_TEST_LOCK: Mutex<()> = Mutex::new(());
static ROUTE_SCRIPT: Mutex<VecDeque<bool>> = Mutex::new(VecDeque::new());
static NETWORK_PRESENT: AtomicBool = AtomicBool::new(true);

/// What a backend with a working kill switch and Lockdown reports.
const FULL_PROTECTION: ProtectionCapabilities = ProtectionCapabilities {
    kill_switch: true,
    lockdown: true,
};

fn changing_route(_: &str) -> Option<String> {
    NETWORK_PRESENT
        .load(Ordering::Acquire)
        .then(|| "Ethernet".to_owned())
}

fn scripted_route(_: &str) -> Option<String> {
    ROUTE_SCRIPT
        .lock()
        .unwrap()
        .pop_front()
        .expect("unexpected physical route lookup")
        .then(|| "Ethernet".to_owned())
}

fn set_route_script(down_ticks: usize) {
    let mut script = ROUTE_SCRIPT.lock().unwrap();
    *script = std::iter::once(true)
        .chain(std::iter::repeat_n(false, down_ticks))
        .chain(std::iter::repeat_n(true, 20))
        .collect();
}

fn reserve_apply_worker() -> probe::ApplyDnsWorkerSlot {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(slot) = probe::ApplyDnsWorkerSlot::acquire() {
            return slot;
        }
        assert!(Instant::now() < deadline, "apply DNS worker remained busy");
        thread::sleep(Duration::from_millis(25));
    }
}

#[derive(Debug)]
struct BlockingRouting {
    entered: Sender<()>,
    release: Receiver<()>,
    received_plan: Arc<Mutex<Option<RoutingPlan>>>,
}

impl RoutingBackend for BlockingRouting {
    fn name(&self) -> &'static str {
        "test-blocking"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        *self
            .received_plan
            .lock()
            .expect("test routing plan mutex is not poisoned") = Some(plan.clone());
        self.entered
            .send(())
            .expect("test observes protection setup");
        self.release.recv().expect("test releases protection setup");
        Ok(RoutingGuard::noop())
    }
}

#[derive(Debug)]
struct UnusedRouting;

impl RoutingBackend for UnusedRouting {
    fn name(&self) -> &'static str {
        "test-unused"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        panic!("routing must not run without the kill switch or a tunnel DNS server");
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        panic!("routing must not run without the kill switch or a tunnel DNS server");
    }
}

/// A system without a kill switch, like a platform with a stub backend: any
/// use of routing is a bug in the caller.
#[derive(Debug)]
struct NoProtectionRouting;

impl RoutingBackend for NoProtectionRouting {
    fn name(&self) -> &'static str {
        "test-no-protection"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        ProtectionCapabilities::default()
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        panic!("a backend without a kill switch must not be asked for one");
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        panic!("a backend without a kill switch must not be asked for one");
    }
}

#[derive(Debug)]
struct AuthorizingRouting {
    spawned: Option<Receiver<()>>,
    authorized: Sender<TunnelInterface>,
}

impl RoutingBackend for AuthorizingRouting {
    fn name(&self) -> &'static str {
        "test-authorizing"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        let spawned = self
            .spawned
            .take()
            .expect("bootstrap protection is created only once");
        let authorized = self.authorized.clone();

        Ok(RoutingGuard::new_with_authorizer(
            move |tunnel| {
                assert!(matches!(
                    spawned.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                ));
                authorized
                    .send(tunnel.clone())
                    .expect("test observes tunnel authorization");
                Ok(())
            },
            || Ok(()),
        ))
    }
}

#[derive(Debug)]
struct StubEngine;

#[derive(Debug)]
struct UnsupportedRuleEngine;

impl EngineBackend for UnsupportedRuleEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: RuleCapabilities::ALL,
        }
    }

    fn tunnel_dns_server(&self, _tun: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        None
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        panic!("the helper must reject unsupported rules before locating the engine binary");
    }

    fn render(&self, _request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        Ok(RenderedConfig {
            file_name: "config.json".to_owned(),
            body: Vec::new(),
            unsupported: vec![RuleId::new("unsupported-rule")],
            unsupported_probes: Vec::new(),
        })
    }

    fn spawn(
        &self,
        _binary: &Path,
        _config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        panic!("the helper must reject unsupported rules before spawning the engine");
    }
}

impl EngineBackend for StubEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: RuleCapabilities::ALL,
        }
    }

    fn tunnel_dns_server(&self, _tun: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        None
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        Ok(PathBuf::from("sing-box"))
    }

    fn render(&self, _request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        Ok(RenderedConfig {
            file_name: "config.json".to_owned(),
            body: Vec::new(),
            unsupported: Vec::new(),
            unsupported_probes: Vec::new(),
        })
    }

    fn spawn(
        &self,
        _binary: &Path,
        _config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        Ok(Box::new(StubProcess))
    }
}

#[derive(Debug)]
struct StubProcess;

impl EngineProcess for StubProcess {
    fn is_running(&mut self) -> Result<bool, EngineError> {
        Ok(true)
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        Ok(())
    }
}

#[derive(Debug)]
struct SpawnSignalingEngine {
    spawned: Sender<()>,
}

impl EngineBackend for SpawnSignalingEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: RuleCapabilities::ALL,
        }
    }

    fn tunnel_dns_server(&self, _tun: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        None
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        Ok(PathBuf::from("sing-box"))
    }

    fn render(&self, _request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        Ok(RenderedConfig {
            file_name: "config.json".to_owned(),
            body: Vec::new(),
            unsupported: Vec::new(),
            unsupported_probes: Vec::new(),
        })
    }

    fn spawn(
        &self,
        _binary: &Path,
        _config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        self.spawned
            .send(())
            .expect("routing authorization observes engine spawn");
        Ok(Box::new(StubProcess))
    }
}

#[derive(Debug)]
struct ExitedProcess;

impl EngineProcess for ExitedProcess {
    fn is_running(&mut self) -> Result<bool, EngineError> {
        Ok(false)
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        Ok(())
    }
}

#[derive(Debug)]
struct ExitedEngine;

impl EngineBackend for ExitedEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: RuleCapabilities::ALL,
        }
    }

    fn tunnel_dns_server(&self, _tun: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        None
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        Ok(PathBuf::from("sing-box"))
    }

    fn render(&self, _request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        Ok(RenderedConfig {
            file_name: "config.json".to_owned(),
            body: Vec::new(),
            unsupported: Vec::new(),
            unsupported_probes: Vec::new(),
        })
    }

    fn spawn(
        &self,
        _binary: &Path,
        _config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        Ok(Box::new(ExitedProcess))
    }
}

#[derive(Debug)]
struct RunningThenExitedProcess {
    running: Arc<AtomicBool>,
}

impl EngineProcess for RunningThenExitedProcess {
    fn is_running(&mut self) -> Result<bool, EngineError> {
        Ok(self.running.load(Ordering::Acquire))
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        Ok(())
    }
}

#[derive(Debug)]
struct RunningThenExitedEngine {
    running: Arc<AtomicBool>,
}

impl EngineBackend for RunningThenExitedEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: RuleCapabilities::ALL,
        }
    }

    fn tunnel_dns_server(&self, _tun: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        None
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        Ok(PathBuf::from("sing-box"))
    }

    fn render(&self, _request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        Ok(RenderedConfig {
            file_name: "config.json".to_owned(),
            body: Vec::new(),
            unsupported: Vec::new(),
            unsupported_probes: Vec::new(),
        })
    }

    fn spawn(
        &self,
        _binary: &Path,
        _config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        Ok(Box::new(RunningThenExitedProcess {
            running: Arc::clone(&self.running),
        }))
    }
}

#[derive(Debug, Default)]
struct EngineControls {
    spawns: AtomicUsize,
    rights: Mutex<Vec<EngineRights>>,
    events: Mutex<Vec<&'static str>>,
    running: Mutex<Option<Arc<AtomicBool>>>,
    outcomes: Mutex<VecDeque<bool>>,
    readiness: Mutex<VecDeque<bool>>,

    rendered_rules: Mutex<Vec<RuleSet>>,
    /// Server addresses of the extra nodes in each render.
    rendered_extra: Mutex<Vec<Vec<String>>>,
    render_block: Mutex<Option<(Sender<()>, Receiver<()>)>>,
}

impl EngineControls {
    fn fail_next(&self, count: usize) {
        self.outcomes
            .lock()
            .expect("test outcomes mutex")
            .extend(std::iter::repeat_n(false, count));
    }

    fn fail_readiness_next(&self, count: usize) {
        self.readiness
            .lock()
            .expect("test readiness mutex")
            .extend(std::iter::repeat_n(false, count));
    }

    fn kill(&self) {
        self.running
            .lock()
            .expect("test process mutex")
            .as_ref()
            .expect("engine is running")
            .store(false, Ordering::Release);
    }

    fn spawns(&self) -> usize {
        self.spawns.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
struct ControlledEngine {
    controls: Arc<EngineControls>,
    dns_server: Option<SocketAddr>,
}

impl EngineBackend for ControlledEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: RuleCapabilities::ALL,
        }
    }

    fn tunnel_dns_server(&self, _tun: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        self.dns_server
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        Ok(PathBuf::from("sing-box"))
    }

    fn render(&self, request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        if let Some((entered, release)) = self.controls.render_block.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv().unwrap();
        }
        self.controls
            .rendered_rules
            .lock()
            .expect("test rendered rules mutex")
            .push(request.rules.clone());
        self.controls.rendered_extra.lock().unwrap().push(
            request
                .extra
                .iter()
                .map(|extra| extra.node.server.clone())
                .collect(),
        );
        Ok(RenderedConfig {
            file_name: "config.json".to_owned(),
            body: Vec::new(),
            unsupported: request
                .rules
                .rules
                .iter()
                .filter(|rule| rule.id == RuleId::new("unsupported-rule"))
                .map(|rule| rule.id.clone())
                .collect(),
            unsupported_probes: Vec::new(),
        })
    }

    fn spawn(
        &self,
        _binary: &Path,
        _config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        self.controls.events.lock().unwrap().push("sing-box");
        self.controls.spawns.fetch_add(1, Ordering::AcqRel);
        if self
            .controls
            .outcomes
            .lock()
            .expect("test outcomes mutex")
            .pop_front()
            == Some(false)
        {
            return Err(EngineError::BinaryNotFound("test engine".to_owned()));
        }
        let running = Arc::new(AtomicBool::new(true));
        *self.controls.running.lock().expect("test process mutex") = Some(Arc::clone(&running));
        let ready = self
            .controls
            .readiness
            .lock()
            .expect("test readiness mutex")
            .pop_front()
            .unwrap_or(true);
        Ok(Box::new(ControlledProcess { running, ready }))
    }

    fn spawn_with_log_gate(
        &self,
        binary: &Path,
        config: &RenderedConfig,
        _verbose_until_unix: Arc<AtomicU64>,
        rights: EngineRights,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        self.controls.rights.lock().unwrap().push(rights);
        self.spawn(binary, config)
    }
}

#[derive(Debug)]
struct ControlledProcess {
    running: Arc<AtomicBool>,
    ready: bool,
}

impl EngineProcess for ControlledProcess {
    fn is_running(&mut self) -> Result<bool, EngineError> {
        Ok(self.running.load(Ordering::Acquire))
    }

    fn is_ready(&mut self) -> Result<bool, EngineError> {
        if !self.ready {
            self.running.store(false, Ordering::Release);
        }
        Ok(self.ready)
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        self.running.store(false, Ordering::Release);
        Ok(())
    }
}

#[derive(Debug)]
struct ReconnectRouting {
    prepared: Arc<AtomicUsize>,
    reverted: Arc<AtomicUsize>,
}

impl RoutingBackend for ReconnectRouting {
    fn name(&self) -> &'static str {
        "test-reconnect"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        let prepared = Arc::clone(&self.prepared);
        let reverted = Arc::clone(&self.reverted);
        Ok(RoutingGuard::new_with_reconnector(
            move |_, _| {
                prepared.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            |_| Ok(()),
            move || {
                reverted.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        ))
    }
}

fn supervised_helper(
    protected: bool,
) -> (
    Helper,
    Arc<EngineControls>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
) {
    supervised_helper_with_dns(protected, None)
}

fn supervised_helper_with_dns(
    protected: bool,
    dns_server: Option<SocketAddr>,
) -> (
    Helper,
    Arc<EngineControls>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
) {
    let controls = Arc::new(EngineControls::default());
    let prepared = Arc::new(AtomicUsize::new(0));
    let reverted = Arc::new(AtomicUsize::new(0));
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
        dns_server,
    }));
    let routing: Box<dyn RoutingBackend> = if protected || dns_server.is_some() {
        Box::new(ReconnectRouting {
            prepared: Arc::clone(&prepared),
            reverted: Arc::clone(&reverted),
        })
    } else {
        Box::new(UnusedRouting)
    };
    (
        Helper::new(engines, routing, VerboseGate::default()),
        controls,
        prepared,
        reverted,
    )
}

fn unprotected_helper() -> (Helper, Arc<EngineControls>) {
    let controls = Arc::new(EngineControls::default());
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
        dns_server: None,
    }));
    let helper = Helper::new(
        engines,
        Box::new(NoProtectionRouting),
        VerboseGate::default(),
    );
    (helper, controls)
}

#[derive(Debug)]
struct CountingRouting {
    reverted: Arc<AtomicUsize>,
}

impl RoutingBackend for CountingRouting {
    fn name(&self) -> &'static str {
        "test-counting"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        let reverted = Arc::clone(&self.reverted);

        Ok(RoutingGuard::new_with_authorizer(
            |_tunnel| Ok(()),
            move || {
                reverted.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        ))
    }
}

#[derive(Debug)]
struct RejectingTunnelRouting {
    reverted: Arc<AtomicUsize>,
}

impl RoutingBackend for RejectingTunnelRouting {
    fn name(&self) -> &'static str {
        "test-rejecting-tunnel"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        let reverted = Arc::clone(&self.reverted);
        Ok(RoutingGuard::new_with_authorizer(
            |_tunnel| Err(RoutingError::Route("test rejection".to_owned())),
            move || {
                reverted.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        ))
    }
}

#[derive(Debug)]
struct FailingRouting;

impl RoutingBackend for FailingRouting {
    fn name(&self) -> &'static str {
        "test-failing"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Err(RoutingError::Unsupported)
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        panic!("preflight failure must prevent installation");
    }
}

#[derive(Debug)]
struct DnsEngine {
    server: Option<SocketAddr>,
    stopped: Arc<AtomicUsize>,
}

impl EngineBackend for DnsEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: RuleCapabilities::ALL,
        }
    }

    fn tunnel_dns_server(&self, _tun: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        self.server
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        Ok(PathBuf::from("sing-box"))
    }

    fn render(&self, _request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        Ok(RenderedConfig {
            file_name: "config.json".to_owned(),
            body: Vec::new(),
            unsupported: Vec::new(),
            unsupported_probes: Vec::new(),
        })
    }

    fn spawn(
        &self,
        _binary: &Path,
        _config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        Ok(Box::new(DnsProcess {
            stopped: Arc::clone(&self.stopped),
        }))
    }
}

#[derive(Debug)]
struct DnsProcess {
    stopped: Arc<AtomicUsize>,
}

impl EngineProcess for DnsProcess {
    fn is_running(&mut self) -> Result<bool, EngineError> {
        Ok(true)
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        self.stopped.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

#[derive(Debug)]
struct TrafficEngine {
    totals: TrafficTotals,
    dropped: Arc<AtomicUsize>,
    /// Polls that asked for the connection list.
    asked: Arc<AtomicUsize>,
    controls: Arc<Mutex<Vec<ControlEndpoint>>>,
    verbose_logs: Arc<Mutex<Vec<bool>>>,
    /// Ids the helper asked the engine to close.
    closed: Arc<Mutex<Vec<String>>>,
}

impl EngineBackend for TrafficEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: RuleCapabilities::ALL,
        }
    }

    fn tunnel_dns_server(&self, _tun: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        None
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        Ok(PathBuf::from("sing-box"))
    }

    fn render(&self, request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        self.controls
            .lock()
            .expect("test controls mutex")
            .push(request.control.expect("session control endpoint").clone());
        self.verbose_logs
            .lock()
            .expect("test verbose logs mutex")
            .push(request.verbose_log);
        Ok(RenderedConfig {
            file_name: "config.json".to_owned(),
            body: Vec::new(),
            unsupported: Vec::new(),
            unsupported_probes: Vec::new(),
        })
    }

    fn traffic_probe(&self, _control: &ControlEndpoint) -> Option<Box<dyn TrafficProbe>> {
        Some(Box::new(StubTrafficProbe {
            totals: self.totals,
            dropped: Arc::clone(&self.dropped),
            asked: Arc::clone(&self.asked),
        }))
    }

    fn close_connection(&self, _control: &ControlEndpoint, id: &str) -> Result<(), EngineError> {
        self.closed
            .lock()
            .expect("test closed mutex")
            .push(id.to_owned());
        Ok(())
    }

    fn spawn(
        &self,
        _binary: &Path,
        _config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        Ok(Box::new(StubProcess))
    }
}

#[derive(Debug)]
struct StubTrafficProbe {
    totals: TrafficTotals,
    dropped: Arc<AtomicUsize>,
    asked: Arc<AtomicUsize>,
}

impl TrafficProbe for StubTrafficProbe {
    fn sample(&mut self, connections: bool) -> Result<TrafficSample, EngineError> {
        if connections {
            self.asked.fetch_add(1, Ordering::AcqRel);
        }
        Ok(TrafficSample {
            totals: self.totals,
            connections: connections.then(|| {
                vec![EngineConnection {
                    id: "connection".to_owned(),
                    start_unix_ms: 1,
                    process: Some(r"C:\Program Files\Example\app.exe".to_owned()),
                    host: "example.com".to_owned(),
                    ip: None,
                    port: 443,
                    network: rosetun_config::ConnectionNetwork::Tcp,
                    route: EngineRoute::Proxy,
                    upload: 1,
                    download: 2,
                }]
            }),
        })
    }
}

impl Drop for StubTrafficProbe {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::AcqRel);
    }
}

/// Records when it was asked and whether for connections; the first poll
/// that asks sees one connection, every later one sees none.
#[derive(Debug, Default)]
struct PollRecorder {
    polls: Arc<Polls>,
}

type Polls = Mutex<Vec<(Instant, bool)>>;

impl TrafficProbe for PollRecorder {
    fn sample(&mut self, connections: bool) -> Result<TrafficSample, EngineError> {
        let mut polls = self.polls.lock().expect("test polls mutex");
        polls.push((Instant::now(), connections));
        let first = polls.iter().filter(|(_, connections)| *connections).count() == 1;
        Ok(TrafficSample {
            totals: TrafficTotals::default(),
            connections: connections.then(|| {
                first
                    .then(|| EngineConnection {
                        id: "short".to_owned(),
                        start_unix_ms: 1,
                        process: None,
                        host: "example.com".to_owned(),
                        ip: None,
                        port: 443,
                        network: rosetun_config::ConnectionNetwork::Tcp,
                        route: EngineRoute::Proxy,
                        upload: 1,
                        download: 2,
                    })
                    .into_iter()
                    .collect()
            }),
        })
    }
}

fn start_recorded_monitor(
    book: ConnectionBook,
) -> (TrafficMonitor, Arc<Polls>, Arc<Mutex<ConnectionBook>>) {
    let probe = PollRecorder::default();
    let polls = Arc::clone(&probe.polls);
    let book = Arc::new(Mutex::new(book));
    let monitor = TrafficMonitor::start(
        Box::new(probe),
        Arc::new(Mutex::new(Status::default())),
        Arc::clone(&book),
        Translation::default(),
    )
    .expect("monitor thread starts");
    (monitor, polls, book)
}

fn wait_for_polls(polls: &Polls, count: usize) -> Vec<(Instant, bool)> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let seen = polls.lock().expect("test polls mutex").clone();
        if seen.len() >= count {
            return seen;
        }
        assert!(Instant::now() < deadline, "the engine was not polled");
        thread::sleep(Duration::from_millis(10));
    }
}

fn connections_helper(asked: &Arc<AtomicUsize>) -> Helper {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(TrafficEngine {
        totals: TrafficTotals {
            up: 1,
            down: 2,
            ..TrafficTotals::default()
        },
        dropped: Arc::default(),
        asked: Arc::clone(asked),
        controls: Arc::default(),
        verbose_logs: Arc::default(),
        closed: Arc::default(),
    }));
    Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default())
}

fn closing_helper() -> (Helper, Arc<Mutex<Vec<String>>>) {
    let closed = Arc::new(Mutex::new(Vec::new()));
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(TrafficEngine {
        totals: TrafficTotals::default(),
        dropped: Arc::default(),
        asked: Arc::default(),
        controls: Arc::default(),
        verbose_logs: Arc::default(),
        closed: Arc::clone(&closed),
    }));
    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());
    (helper, closed)
}

fn shorten_dns_timeouts(helper: &Helper) {
    let mut session = helper.session().expect("session");
    session.dns_timeout = Duration::from_millis(80);
    session.dns_attempt_timeout = Duration::from_millis(20);
}

fn owned_helper() -> Helper {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(StubEngine));
    Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default())
}

fn assert_waiting_for_network(
    helper: &Helper,
    controls: &EngineControls,
    reverted: &AtomicUsize,
    expected_spawns: usize,
) {
    let status = helper.status();
    assert_eq!(status.state, ConnectionState::Reconnecting);
    assert_eq!(
        status.reconnect_failure_kind,
        Some(rosetun_config::FailureKind::NoNetwork)
    );
    assert_eq!(controls.spawns(), expected_spawns);
    assert_eq!(reverted.load(Ordering::Acquire), 0);
}

fn signal_dns_stall(helper: &Helper) {
    let mut session = helper.session().expect("session");
    if let Some(watchdog) = session.watchdog.take() {
        watchdog.stop();
    }
    session.watchdog = Some(DnsWatchdog::stalled_for_test());
}

fn protected_helper(
    engine: Box<dyn EngineBackend>,
) -> (Helper, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let prepared = Arc::new(AtomicUsize::new(0));
    let authorized = Arc::new(AtomicUsize::new(0));
    let reverted = Arc::new(AtomicUsize::new(0));
    let mut engines = EngineRegistry::new();
    engines.register(engine);
    let helper = Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default());

    {
        let mut session = helper.session().expect("session");
        let prepare_count = Arc::clone(&prepared);
        let authorize_count = Arc::clone(&authorized);
        let revert_count = Arc::clone(&reverted);
        session.protection.install_for_test(
            RoutingGuard::new_with_reconnector(
                move |plan, _| {
                    assert!(plan.allow_lan);
                    prepare_count.fetch_add(1, Ordering::AcqRel);
                    Ok(())
                },
                move |_| {
                    authorize_count.fetch_add(1, Ordering::AcqRel);
                    Ok(())
                },
                move || {
                    revert_count.fetch_add(1, Ordering::AcqRel);
                    Ok(())
                },
            ),
            ProtectionScope::AllTraffic,
        );
        session.last_endpoint = Some(SuccessfulEndpoint {
            // This domain must never be resolved during reconnect.
            server: "cached.invalid".to_owned(),
            address: "203.0.113.10".parse().expect("IP"),
            members: HashMap::new(),
        });
    }
    helper.with_status(|status| {
        status.state = ConnectionState::FailedProtected {
            failure_kind: None,
            reason: "old failure".into(),
        };
    });
    (helper, prepared, authorized, reverted)
}

fn protected_request() -> ConnectRequest {
    let mut request = connect_request();
    request.node.server = "CACHED.INVALID.".to_owned();
    request.settings.kill_switch = true;
    request.settings.allow_lan = true;
    request
}

#[derive(Debug)]
struct RecordingRouting {
    controls: Arc<EngineControls>,
    binaries: Arc<Mutex<Vec<Vec<PathBuf>>>>,
    prepared: Arc<AtomicUsize>,
    reverted: Arc<AtomicUsize>,
}

impl RoutingBackend for RecordingRouting {
    fn name(&self) -> &'static str {
        "test-chain"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        self.binaries
            .lock()
            .unwrap()
            .push(binaries.iter().map(|path| (*path).to_owned()).collect());
        self.controls.events.lock().unwrap().push("protect");
        let controls = Arc::clone(&self.controls);
        let binaries = Arc::clone(&self.binaries);
        let prepared = Arc::clone(&self.prepared);
        let reverted = Arc::clone(&self.reverted);
        Ok(RoutingGuard::new_with_reconnector(
            move |_, paths| {
                binaries
                    .lock()
                    .unwrap()
                    .push(paths.iter().map(|path| (*path).to_owned()).collect());
                prepared.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            move |_| {
                controls.events.lock().unwrap().push("tunnel");
                Ok(())
            },
            move || {
                reverted.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        ))
    }
}

#[derive(Debug)]
struct FakeXrayRunner {
    controls: Arc<EngineControls>,
    running: Mutex<Option<Arc<AtomicBool>>>,
    starts: AtomicUsize,
    endpoint_count: AtomicUsize,
    fail_next: AtomicBool,
    probe_path: PathBuf,
    binary: Option<PathBuf>,
    last_config: Mutex<Vec<u8>>,
}

impl FakeXrayRunner {
    fn last_config(&self) -> String {
        String::from_utf8(self.last_config.lock().unwrap().clone()).unwrap()
    }

    fn kill(&self) {
        self.running
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .store(false, Ordering::Release);
    }
}

impl Drop for FakeXrayRunner {
    fn drop(&mut self) {
        if let Some(binary) = &self.binary {
            std::fs::remove_file(binary).unwrap();
            std::fs::remove_dir(binary.parent().unwrap()).unwrap();
        }
    }
}

impl XrayRunner for FakeXrayRunner {
    fn binary_path(&self) -> Result<PathBuf, EngineError> {
        self.binary
            .clone()
            .map_or_else(|| std::env::current_exe().map_err(Into::into), Ok)
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        self.binary_path()
    }

    fn probe_config_path(&self) -> PathBuf {
        self.probe_path.clone()
    }

    fn spawn(
        &self,
        _binary: &Path,
        config: &RenderedConfig,
        endpoints: &[&SocksEndpoint],
        _verbose_until_unix: Arc<AtomicU64>,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        assert!(!endpoints.is_empty());
        assert!(!config.body.is_empty());
        self.last_config.lock().unwrap().clone_from(&config.body);
        if config.file_name == "probe.json" {
            std::fs::write(&self.probe_path, &config.body)?;
        }
        self.controls.events.lock().unwrap().push("xray");
        self.endpoint_count
            .store(endpoints.len(), Ordering::Release);
        self.starts.fetch_add(1, Ordering::AcqRel);
        if self.fail_next.swap(false, Ordering::AcqRel) {
            return Err(EngineError::BinaryNotFound("test Xray".into()));
        }
        let running = Arc::new(AtomicBool::new(true));
        *self.running.lock().unwrap() = Some(Arc::clone(&running));
        Ok(Box::new(ControlledProcess {
            running,
            ready: true,
        }))
    }
}

/// Helper, engine controls, Xray runner, binaries passed to routing, and the
/// prepare and revert counters of the routing guard.
type XrayChainHelper = (
    Helper,
    Arc<EngineControls>,
    Arc<FakeXrayRunner>,
    Arc<Mutex<Vec<Vec<PathBuf>>>>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
);

fn xray_chain_helper() -> XrayChainHelper {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let controls = Arc::new(EngineControls::default());
    let binaries = Arc::new(Mutex::new(Vec::new()));
    let prepared = Arc::new(AtomicUsize::new(0));
    let reverted = Arc::new(AtomicUsize::new(0));
    let dir = std::env::temp_dir().join(format!(
        "rosetun-xray-chain-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).unwrap();
    let binary = dir.join("xray.exe");
    std::fs::write(&binary, []).unwrap();
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
        dns_server: None,
    }));
    let runner = Arc::new(FakeXrayRunner {
        controls: Arc::clone(&controls),
        running: Mutex::new(None),
        starts: AtomicUsize::new(0),
        endpoint_count: AtomicUsize::new(0),
        fail_next: AtomicBool::new(false),
        probe_path: dir.join("probe.json"),
        binary: Some(binary),
        last_config: Mutex::new(Vec::new()),
    });
    let helper = Helper::new(
        engines,
        Box::new(RecordingRouting {
            controls: Arc::clone(&controls),
            binaries: Arc::clone(&binaries),
            prepared: Arc::clone(&prepared),
            reverted: Arc::clone(&reverted),
        }),
        VerboseGate::default(),
    )
    .with_xray_runner(Arc::clone(&runner) as Arc<dyn XrayRunner>)
    .with_test_physical_interface(|_| Some("Ethernet".into()));
    (helper, controls, runner, binaries, prepared, reverted)
}

fn reality_request() -> ConnectRequest {
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.node.outbound = Outbound::Vless(VlessParams {
        uuid: "00000000-0000-0000-0000-000000000000".to_owned(),
        flow: None,
    });
    request.node.stream.tls = rosetun_config::TlsMode::Reality(rosetun_config::RealityParams {
        sni: Some("example.com".into()),
        public_key: "test-public-key".into(),
        short_id: None,
        fingerprint: None,
    });
    request
}

fn fragmenting(mut request: ConnectRequest) -> ConnectRequest {
    request.settings.tls_fragment.enabled = true;
    request
}

fn tls_request() -> ConnectRequest {
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.node.stream.tls = rosetun_config::TlsMode::Tls(rosetun_config::TlsParams::default());
    request
}

fn hysteria_request() -> ConnectRequest {
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.node.outbound = Outbound::Hysteria2(rosetun_config::Hysteria2Params {
        password: "test".into(),
        obfs_password: None,
        port_ranges: Vec::new(),
        up_mbps: None,
        down_mbps: None,
    });
    request.node.stream.tls = rosetun_config::TlsMode::Tls(Default::default());
    request
}

fn connect_request() -> ConnectRequest {
    ConnectRequest {
        selection: Selection {
            subscription: SubscriptionId::new("sub"),
            node: NodeId::new("node"),
        },
        node: Node {
            id: NodeId::new("node"),
            name: "test".to_owned(),
            server: "127.0.0.1".to_owned(),
            port: 443,
            outbound: Outbound::Trojan(rosetun_config::TrojanParams {
                password: "test-password".to_owned(),
            }),
            stream: Default::default(),
            raw: None,
        },
        primary_via: None,
        rule_set: RuleSet::new(RuleSetId::new("base"), "base", RuleTarget::Proxy),
        extra_nodes: Vec::new(),
        temporary_rules: Vec::new(),
        lists: Vec::new(),
        settings: Settings::default(),
        rule_groups: Vec::new(),
    }
}

fn request_with_new_rules(request: &ConnectRequest) -> ConnectRequest {
    let mut updated = request.clone();
    updated.rule_set.rules.push(Rule {
        id: RuleId::new("block-example"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("192.0.2.0/24".to_owned()),
        target: RuleTarget::Block,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    updated
}

fn temporary_rule() -> Rule {
    Rule {
        id: RuleId::new("temporary-domain"),
        enabled: true,
        matcher: RuleMatcher::Domain(DomainMatch::Exact("example.com".to_owned())),
        target: RuleTarget::Direct,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    }
}

/// Writes every call the guard gets next to the engine's starts, in one list.
#[derive(Debug)]
struct OrderedRouting {
    controls: Arc<EngineControls>,
}

impl RoutingBackend for OrderedRouting {
    fn name(&self) -> &'static str {
        "test-ordered"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        self.controls.events.lock().unwrap().push("protect");
        let prepare = Arc::clone(&self.controls);
        let tunnel = Arc::clone(&self.controls);
        let revert = Arc::clone(&self.controls);
        Ok(RoutingGuard::new_with_reconnector(
            move |_, _| {
                prepare.events.lock().unwrap().push("prepare");
                Ok(())
            },
            move |_| {
                tunnel.events.lock().unwrap().push("tunnel");
                Ok(())
            },
            move || {
                revert.events.lock().unwrap().push("revert");
                Ok(())
            },
        ))
    }
}

fn ordered_helper() -> (Helper, Arc<EngineControls>) {
    let controls = Arc::new(EngineControls::default());
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(&controls),
        dns_server: None,
    }));
    let routing = Box::new(OrderedRouting {
        controls: Arc::clone(&controls),
    });
    (
        Helper::new(engines, routing, VerboseGate::default()),
        controls,
    )
}

fn killswitch_request(auto_reconnect: bool) -> ConnectRequest {
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.settings.auto_reconnect = auto_reconnect;
    request
}

fn request_with_a_rule_by_program(request: &ConnectRequest) -> ConnectRequest {
    let mut updated = request.clone();
    updated.rule_set.rules.push(Rule {
        id: RuleId::new("program-direct"),
        enabled: true,
        matcher: RuleMatcher::Process(rosetun_config::ProcessMatch::Name("example-app".to_owned())),
        target: RuleTarget::Direct,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    updated
}

#[derive(Debug)]
struct ProbeEngine {
    dir: PathBuf,
    stopped: Arc<AtomicUsize>,
    completed: Arc<AtomicUsize>,
    ready: bool,
    fail_spawn: bool,
    panic_url: bool,
    outcomes: HashMap<String, Option<u32>>,
    blocked: Mutex<Option<(Sender<()>, Receiver<()>)>>,
}

impl EngineBackend for ProbeEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: RuleCapabilities::ALL,
        }
    }

    fn tunnel_dns_server(&self, _: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        None
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        Ok(PathBuf::from("sing-box"))
    }

    fn render(&self, _request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        Ok(RenderedConfig {
            file_name: "config.json".to_owned(),
            body: Vec::new(),
            unsupported: Vec::new(),
            unsupported_probes: Vec::new(),
        })
    }

    fn render_probe(
        &self,
        request: &rosetun_engine::ProbeRenderRequest<'_>,
    ) -> Result<RenderedConfig, EngineError> {
        for (tag, socks) in request.socks {
            assert!(request.nodes.iter().any(|(name, _)| name == tag));
            assert!(socks.address.ip().is_loopback());
        }
        Ok(RenderedConfig {
            file_name: "probe.json".to_owned(),
            body: Vec::new(),
            unsupported: Vec::new(),
            unsupported_probes: request
                .nodes
                .iter()
                .filter(|(_, node)| matches!(node.outbound, Outbound::Unknown { .. }))
                .map(|(tag, _)| tag.clone())
                .collect(),
        })
    }

    fn probe_config_path(&self, config: &RenderedConfig) -> Option<PathBuf> {
        Some(self.dir.join(&config.file_name))
    }

    fn url_test(
        &self,
        _: &ControlEndpoint,
        target: rosetun_engine::UrlTestTarget<'_>,
        _: &str,
        _: Duration,
    ) -> Result<Duration, EngineError> {
        assert!(!self.panic_url, "test URL worker panicked");
        let tag = match target {
            rosetun_engine::UrlTestTarget::Session => "proxy",
            rosetun_engine::UrlTestTarget::SessionExit(tag)
            | rosetun_engine::UrlTestTarget::Probe(tag) => tag,
        };
        let blocked = (tag == "probe-0")
            .then(|| self.blocked.lock().unwrap().take())
            .flatten();
        if let Some((entered, release)) = blocked {
            entered.send(()).unwrap();
            release.recv().unwrap();
        }
        self.completed.fetch_add(1, Ordering::AcqRel);
        self.outcomes
            .get(tag)
            .copied()
            .flatten()
            .map(|millis| Duration::from_millis(u64::from(millis)))
            .ok_or_else(|| EngineError::Stats("test URL request failed".to_owned()))
    }

    fn spawn(
        &self,
        _: &Path,
        config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        std::fs::write(self.dir.join(&config.file_name), &config.body)?;
        if self.fail_spawn {
            return Err(EngineError::Stats("test spawn failed".to_owned()));
        }
        Ok(Box::new(ProbeEngineProcess {
            stopped: Arc::clone(&self.stopped),
            ready: self.ready,
        }))
    }
}

#[derive(Debug)]
struct ProbeEngineProcess {
    stopped: Arc<AtomicUsize>,
    ready: bool,
}

impl EngineProcess for ProbeEngineProcess {
    fn is_running(&mut self) -> Result<bool, EngineError> {
        Ok(true)
    }

    fn is_ready(&mut self) -> Result<bool, EngineError> {
        if self.ready {
            Ok(true)
        } else {
            Err(EngineError::Stats("not ready".to_owned()))
        }
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        self.stopped.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

fn probe_fixture(
    ready: bool,
    blocked: Option<(Sender<()>, Receiver<()>)>,
) -> (Helper, Arc<AtomicUsize>, PathBuf) {
    probe_fixture_with_failures(ready, blocked, false, false)
}

fn probe_fixture_with_failures(
    ready: bool,
    blocked: Option<(Sender<()>, Receiver<()>)>,
    fail_spawn: bool,
    panic_url: bool,
) -> (Helper, Arc<AtomicUsize>, PathBuf) {
    probe_fixture_with_counter(
        ready,
        blocked,
        fail_spawn,
        panic_url,
        Arc::new(AtomicUsize::new(0)),
    )
}

fn probe_fixture_with_counter(
    ready: bool,
    blocked: Option<(Sender<()>, Receiver<()>)>,
    fail_spawn: bool,
    panic_url: bool,
    completed: Arc<AtomicUsize>,
) -> (Helper, Arc<AtomicUsize>, PathBuf) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "rosetun-probe-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).unwrap();
    let stopped = Arc::new(AtomicUsize::new(0));
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ProbeEngine {
        dir: dir.clone(),
        stopped: Arc::clone(&stopped),
        completed,
        ready,
        fail_spawn,
        panic_url,
        outcomes: [
            ("probe-0".to_owned(), Some(17)),
            ("probe-4".to_owned(), Some(45)),
            ("proxy".to_owned(), Some(23)),
            ("exit-0".to_owned(), Some(61)),
        ]
        .into(),
        blocked: Mutex::new(blocked),
    }));
    (
        Helper::new(engines, Box::new(UnusedRouting), VerboseGate::default()),
        stopped,
        dir,
    )
}

fn probe_request() -> rosetun_ipc::ProbeRequest {
    let settings = Settings {
        kill_switch: false,
        xray: rosetun_config::XrayUse::Off,
        ..Settings::default()
    };
    let node = connect_request().node;
    rosetun_ipc::ProbeRequest {
        nodes: vec![node],
        via: None,
        settings,
        url: None,
    }
}

fn accounts_of(entry: &rosetun_engine::DelayInbound) -> Vec<(String, String)> {
    entry
        .accounts
        .iter()
        .map(|account| (account.tag.clone(), account.password.clone()))
        .collect()
}

fn session_with_one_exit(
    completed: Arc<AtomicUsize>,
) -> (Helper, PathBuf, rosetun_engine::DelayInbound) {
    let (helper, _, dir) = probe_fixture_with_counter(true, None, false, false, completed);
    let mut request = connect_request();
    request.extra_nodes = vec![extra_node("first", "192.0.2.20")];
    request.rule_set.rules.push(Rule {
        id: RuleId::new("through-first"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("198.51.100.0/24".into()),
        target: RuleTarget::Exit,
        exit: Some(ExitId::new("first")),
        priority: rosetun_config::FlowPriority::Normal,
    });
    helper.connect(&request).unwrap();
    let entry = helper.session().unwrap().delay_entry().unwrap().clone();
    (helper, dir, entry)
}

fn finish_probe_fixture(helper: &Helper, dir: PathBuf) {
    helper.disconnect().unwrap();
    std::fs::remove_file(dir.join("worker-a.json")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[derive(Debug)]
struct CancellableEngine {
    spawned: Option<Sender<()>>,
    ready: Arc<AtomicBool>,
    stopped: Arc<AtomicUsize>,
    dns: Option<SocketAddr>,
}

impl EngineBackend for CancellableEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }
    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }
    fn capabilities(&self) -> EngineCapabilities {
        StubEngine.capabilities()
    }
    fn tunnel_dns_server(&self, _: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        self.dns
    }
    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        StubEngine.locate_binary()
    }
    fn render(&self, request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        StubEngine.render(request)
    }
    fn spawn(&self, _: &Path, _: &RenderedConfig) -> Result<Box<dyn EngineProcess>, EngineError> {
        if let Some(spawned) = &self.spawned {
            let _ = spawned.send(());
        }
        Ok(Box::new(CancellableProcess {
            ready: Arc::clone(&self.ready),
            stopped: Arc::clone(&self.stopped),
        }))
    }
}

#[derive(Debug)]
struct CancellableProcess {
    ready: Arc<AtomicBool>,
    stopped: Arc<AtomicUsize>,
}

impl EngineProcess for CancellableProcess {
    fn is_running(&mut self) -> Result<bool, EngineError> {
        Ok(true)
    }
    fn is_ready(&mut self) -> Result<bool, EngineError> {
        Ok(self.ready.load(Ordering::Acquire))
    }
    fn stop(&mut self) -> Result<(), EngineError> {
        self.stopped.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

fn wait_for_stage(helper: &Helper, expected: rosetun_config::ConnectStage) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while helper.status().connect_stage != Some(expected) {
        assert!(
            Instant::now() < deadline,
            "startup never reached {expected:?}"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

static NEXT_LIST_SESSION: AtomicUsize = AtomicUsize::new(0);

struct ListSessionDirectory(PathBuf);

impl ListSessionDirectory {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "rosetun-list-session-{}-{}",
            std::process::id(),
            NEXT_LIST_SESSION.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(directory.join("lists")).unwrap();
        Self(directory)
    }

    fn reference(&self, id: &rosetun_config::ListId, domain: &str) -> ListRef {
        use sha2::Digest;
        let source = format!(r#"{{"version":3,"rules":[{{"domain":["{domain}"]}}]}}"#);
        let bytes = rosetun_config::normalize_source(source.as_bytes()).unwrap();
        let hash = rosetun_config::digest_hex(&sha2::Sha256::digest(&bytes));
        std::fs::write(self.0.join("lists").join(format!("{hash}.json")), bytes).unwrap();
        ListRef {
            tag: list_tag(id, None),
            sha256: hash,
            format: rosetun_config::UploadedListFormat::Source,
        }
    }

    fn helper(&self) -> (Helper, Arc<EngineControls>) {
        let (helper, controls, _, _) = supervised_helper(true);
        let lists = ListStore::open_for_test(self.0.join("lists")).unwrap();
        (helper.with_list_store(lists, self.0.join("run")), controls)
    }
}

impl Drop for ListSessionDirectory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn with_list_rule(
    mut request: ConnectRequest,
    list: rosetun_config::ListId,
    reference: ListRef,
) -> ConnectRequest {
    request.rule_set.rules.push(Rule {
        id: RuleId::new("list-rule"),
        enabled: true,
        matcher: RuleMatcher::List {
            list,
            category: None,
        },
        target: RuleTarget::Direct,
        exit: None,
        priority: rosetun_config::FlowPriority::Normal,
    });
    request.lists = vec![reference];
    request
}

fn extra_node(exit: &str, server: &str) -> ExtraNode {
    let mut node = connect_request().node;
    node.id = NodeId::new(exit);
    node.server = server.into();
    ExtraNode {
        via: None,
        exit: ExitId::new(exit),
        selection: Selection {
            subscription: SubscriptionId::new("sub"),
            node: node.id.clone(),
        },
        node,
    }
}

/// A protected request whose `198.51.100.0/24` rule leaves through `exit`.
fn exit_request(exit: &str, server: &str) -> ConnectRequest {
    let mut request = connect_request();
    request.settings.kill_switch = true;
    request.node.server = "203.0.113.10".into();
    request.extra_nodes = vec![extra_node(exit, server)];
    request.rule_set.rules.push(Rule {
        id: RuleId::new("through-exit"),
        enabled: true,
        matcher: RuleMatcher::IpCidr("198.51.100.0/24".into()),
        target: RuleTarget::Exit,
        exit: Some(ExitId::new(exit)),
        priority: rosetun_config::FlowPriority::Normal,
    });
    request
}

fn last_extra_servers(helper: &Helper) -> Vec<String> {
    let session = helper.session().unwrap();
    session
        .request
        .as_ref()
        .unwrap()
        .extra_nodes
        .iter()
        .filter_map(|extra| {
            if extra.via.is_some() {
                extra.node.server.parse::<IpAddr>().ok()
            } else {
                session
                    .last_extra_endpoints
                    .get(&extra.exit)
                    .map(|endpoint| endpoint.address)
            }
        })
        .map(|address| address.to_string())
        .collect()
}

fn offline() -> Unresolved {
    Unresolved {
        error: HelperError::new(ErrorCode::ServerNameUnresolved, "offline"),
        offline: true,
    }
}

fn network_wait_helper(
    wait: Duration,
    lookup: fn(&str, u16, NameLookup) -> Result<Vec<IpAddr>, Unresolved>,
) -> Arc<Helper> {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(CancellableEngine {
        spawned: None,
        ready: Arc::new(AtomicBool::new(true)),
        stopped: Arc::new(AtomicUsize::new(0)),
        dns: None,
    }));
    let helper = Helper::new(
        engines,
        Box::new(CountingRouting {
            reverted: Arc::new(AtomicUsize::new(0)),
        }),
        VerboseGate::default(),
    );
    {
        let mut session = helper.session().unwrap();
        session.network_wait = wait;
        session.name_lookup = lookup;
    }
    Arc::new(helper)
}

#[derive(Debug)]
struct SlowCheckEngine {
    checked: Arc<AtomicBool>,
}

impl EngineBackend for SlowCheckEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }
    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }
    fn capabilities(&self) -> EngineCapabilities {
        StubEngine.capabilities()
    }
    fn tunnel_dns_server(&self, _: &rosetun_config::TunSettings) -> Option<SocketAddr> {
        None
    }
    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        while !self.checked.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        StubEngine.locate_binary()
    }
    fn render(&self, request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        StubEngine.render(request)
    }
    fn spawn(
        &self,
        binary: &Path,
        config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        StubEngine.spawn(binary, config)
    }
}

/// Lockdown is installed; records each `begin_protection`'s Lockdown flag
/// and the programs of each `enable_lockdown`.
#[derive(Debug)]
struct LockdownSessionRouting {
    plans: Arc<Mutex<Vec<bool>>>,
    enabled: Arc<Mutex<Vec<LockdownApps>>>,
}

impl RoutingBackend for LockdownSessionRouting {
    fn name(&self) -> &'static str {
        "test-lockdown-session"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        self.plans.lock().unwrap().push(plan.lockdown);
        Ok(RoutingGuard::noop())
    }

    fn lockdown_status(&self) -> Result<rosetun_routing::LockdownStatus, RoutingError> {
        Ok(rosetun_routing::LockdownStatus {
            enabled: true,
            complete: true,
            allow_lan: false,
            private_networks: false,
            sublayer_weight: Some(0xD000),
            upgrade_hold: false,
            hold_after_crash: false,
        })
    }

    fn enable_lockdown(
        &self,
        lan: Option<&rosetun_routing::lan::LanAccess>,
        apps: &LockdownApps,
    ) -> Result<rosetun_routing::LockdownStatus, RoutingError> {
        let allow_lan = lan.is_some();
        self.enabled.lock().unwrap().push(apps.clone());
        Ok(rosetun_routing::LockdownStatus {
            allow_lan,
            private_networks: false,
            ..self.lockdown_status()?
        })
    }
}

/// An upgrade hold is installed; records every routing step in order.
#[derive(Debug)]
struct HoldRouting {
    events: Arc<Mutex<Vec<String>>>,
    held: Arc<AtomicBool>,
}

impl HoldRouting {
    fn status(&self) -> rosetun_routing::LockdownStatus {
        let held = self.held.load(Ordering::Acquire);
        rosetun_routing::LockdownStatus {
            enabled: held,
            complete: held,
            allow_lan: false,
            private_networks: false,
            sublayer_weight: held.then_some(0xD000),
            upgrade_hold: held,
            hold_after_crash: false,
        }
    }
}

impl RoutingBackend for HoldRouting {
    fn name(&self) -> &'static str {
        "test-upgrade-hold"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        self.events.lock().unwrap().push(format!(
            "session begins, Lockdown sublayer {}",
            plan.lockdown
        ));
        let events = Arc::clone(&self.events);
        Ok(RoutingGuard::new_with_lockdown(move |lockdown| {
            events
                .lock()
                .unwrap()
                .push(format!("session moves, Lockdown sublayer {lockdown}"));
            Ok(())
        }))
    }

    fn lockdown_status(&self) -> Result<rosetun_routing::LockdownStatus, RoutingError> {
        Ok(self.status())
    }

    fn enable_lockdown(
        &self,
        lan: Option<&rosetun_routing::lan::LanAccess>,
        _apps: &LockdownApps,
    ) -> Result<rosetun_routing::LockdownStatus, RoutingError> {
        let allow_lan = lan.is_some();
        self.events.lock().unwrap().push("block written".to_owned());
        Ok(rosetun_routing::LockdownStatus {
            allow_lan,
            private_networks: false,
            ..self.status()
        })
    }

    fn disable_lockdown(&self) -> Result<bool, RoutingError> {
        self.events.lock().unwrap().push("block removed".to_owned());
        Ok(self.held.swap(false, Ordering::AcqRel))
    }
}

fn held_dns_helper(server: SocketAddr) -> (Helper, Arc<Mutex<Vec<String>>>) {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(DnsEngine {
        server: Some(server),
        stopped: Arc::new(AtomicUsize::new(0)),
    }));
    let events = Arc::new(Mutex::new(Vec::new()));
    let helper = Helper::new(
        engines,
        Box::new(HoldRouting {
            events: Arc::clone(&events),
            held: Arc::new(AtomicBool::new(true)),
        }),
        VerboseGate::default(),
    );
    shorten_dns_timeouts(&helper);
    helper.restore_lockdown();
    assert!(helper.status().upgrade_hold);
    events.lock().unwrap().clear();
    (helper, events)
}

/// Collects what `tracing` writes, for a test that reads the log.
#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// The debug log of the whole test process. A global subscriber, because a
/// per-thread one loses lines when parallel tests hit the same call site
/// first and tracing caches that no subscriber is interested. Lines of other
/// tests land here too, so a test looks for its own line.
fn debug_log() -> &'static LogBuffer {
    static LOG: std::sync::OnceLock<LogBuffer> = std::sync::OnceLock::new();
    LOG.get_or_init(|| {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer({
                let buffer = buffer.clone();
                move || buffer.clone()
            })
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other test installs a global subscriber");
        buffer
    })
}

/// Takes the session on another thread, holds it for `hold`, and returns once
/// it is held.
fn hold_session_elsewhere(
    helper: &Arc<Helper>,
    holder: SessionHolder,
    hold: Duration,
) -> JoinHandle<()> {
    let (held_tx, held_rx) = channel();
    let helper = Arc::clone(helper);
    let worker = thread::spawn(move || {
        let _session = helper.try_session(holder).expect("session is free");
        held_tx.send(()).expect("test waits for the hold");
        thread::sleep(hold);
    });
    held_rx.recv().expect("session is held");
    worker
}

fn connected_helper_with_a_metadata_change() -> (Arc<Helper>, ConnectRequest) {
    let (helper, _, _, _) = supervised_helper(true);
    let mut request = connect_request();
    request.settings.kill_switch = true;
    helper.connect(&request).expect("connect");
    let mut changed = request;
    changed.settings.autostart = !changed.settings.autostart;
    (Arc::new(helper), changed)
}

/// Which segment `switching_scan` reports: 0 for 192.0.2.0/24, else
/// 198.51.100.0/24. Only `a_new_local_network_is_followed_by_a_protected_reconnect` uses it.
static LAN_VARIANT: AtomicUsize = AtomicUsize::new(0);

fn switching_scan(
    _: &rosetun_routing::lan::SegmentQuery<'_>,
) -> std::io::Result<rosetun_routing::lan::SegmentScan> {
    let network = if LAN_VARIANT.load(Ordering::Acquire) == 0 {
        "192.0.2.0"
    } else {
        "198.51.100.0"
    };
    let prefix = rosetun_config::IpPrefix::new(network.parse().unwrap(), 24).unwrap();
    Ok(rosetun_routing::lan::SegmentScan {
        segment: rosetun_routing::lan::LanSegment::for_tests(&[prefix]),
        skipped: Vec::new(),
    })
}

/// Records what reaches the routing layer, in order.
#[derive(Debug)]
struct LanRouting {
    events: Arc<Mutex<Vec<String>>>,
}

impl RoutingBackend for LanRouting {
    fn name(&self) -> &'static str {
        "test-lan"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        let segment = |plan: &RoutingPlan| {
            let networks = plan
                .lan
                .segment
                .prefixes()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            match plan.lan.segment.left_out() {
                [] => networks,
                left_out => format!("{networks} without {left_out:?}"),
            }
        };
        self.events
            .lock()
            .unwrap()
            .push(format!("begin {}", segment(plan)));
        let (prepare, authorize, revert) = (
            Arc::clone(&self.events),
            Arc::clone(&self.events),
            Arc::clone(&self.events),
        );
        Ok(RoutingGuard::new_with_reconnector(
            move |plan, _| {
                prepare
                    .lock()
                    .unwrap()
                    .push(format!("prepare {}", segment(plan)));
                Ok(())
            },
            move |_| {
                authorize.lock().unwrap().push("authorize".to_owned());
                Ok(())
            },
            move || {
                revert.lock().unwrap().push("revert".to_owned());
                Ok(())
            },
        ))
    }
}

/// The segment 192.0.2.0/24, without the session's servers, as `select`
/// leaves them out.
fn segment_around_servers(
    query: &rosetun_routing::lan::SegmentQuery<'_>,
) -> std::io::Result<rosetun_routing::lan::SegmentScan> {
    let prefix = rosetun_config::IpPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap();
    Ok(rosetun_routing::lan::SegmentScan {
        segment: rosetun_routing::lan::LanSegment::for_tests(&[prefix]).leaving_out(query.servers),
        skipped: Vec::new(),
    })
}

fn lan_helper(events: &Arc<Mutex<Vec<String>>>, controls: &Arc<EngineControls>) -> Helper {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(ControlledEngine {
        controls: Arc::clone(controls),
        dns_server: None,
    }));
    Helper::new(
        engines,
        Box::new(LanRouting {
            events: Arc::clone(events),
        }),
        VerboseGate::default(),
    )
    .with_lan_scan(segment_around_servers)
}

fn free_local_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn local_proxy_request(kill_switch: bool) -> ConnectRequest {
    let mut request = connect_request();
    request.settings.kill_switch = kill_switch;
    request.settings.auto_reconnect = false;
    request.settings.connection_mode = ConnectionMode::SystemProxy;
    request.settings.local_proxy.port = free_local_port();
    request.settings.xray = rosetun_config::XrayUse::Off;
    request
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
))]
#[test]
fn native_tun_accepts_configs_with_manually_managed_routes() {
    let mut request = connect_request();
    request.settings.tun.auto_route = false;
    assert!(validate_request(&request).is_ok());
}

fn dns_lock_request() -> ConnectRequest {
    let mut request = connect_request();
    request.settings.kill_switch = false;
    request
}

fn dns_engine_helper(
    routing: Box<dyn RoutingBackend>,
    server: &dns::test_support::Server,
) -> Helper {
    let mut engines = EngineRegistry::new();
    engines.register(Box::new(DnsEngine {
        server: Some(server.address()),
        stopped: Arc::new(AtomicUsize::new(0)),
    }));
    let helper = Helper::new(engines, routing, VerboseGate::default());
    shorten_dns_timeouts(&helper);
    helper
}

/// Installs a lock that does nothing.
#[derive(Debug)]
struct UnusedLockBackend;

impl RoutingBackend for UnusedLockBackend {
    fn name(&self) -> &'static str {
        "lock"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        Ok(RoutingGuard::noop())
    }
}

/// A backend whose `verify_protection` answers from a script.
#[derive(Debug)]
struct CheckedRouting {
    checks: Arc<AtomicUsize>,
    answers: Arc<Mutex<VecDeque<Option<rosetun_routing::ProtectionCheck>>>>,
}

impl RoutingBackend for CheckedRouting {
    fn name(&self) -> &'static str {
        "checked"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn verify_protection(&self) -> Result<rosetun_routing::ProtectionCheck, RoutingError> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        match self.answers.lock().unwrap().pop_front().flatten() {
            Some(answer) => Ok(answer),
            None => Err(RoutingError::Unavailable("no nft".to_owned())),
        }
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        Ok(RoutingGuard::noop())
    }
}

fn checked_helper(
    answers: &[Option<rosetun_routing::ProtectionCheck>],
) -> (Helper, Arc<AtomicUsize>) {
    let checks = Arc::new(AtomicUsize::new(0));
    let helper = Helper::new(
        EngineRegistry::new(),
        Box::new(CheckedRouting {
            checks: Arc::clone(&checks),
            answers: Arc::new(Mutex::new(answers.iter().copied().collect())),
        }),
        VerboseGate::default(),
    );
    (helper, checks)
}

/// A backend where turning Lockdown on and off both work.
#[derive(Debug)]
struct WholeLockdownRouting;

impl RoutingBackend for WholeLockdownRouting {
    fn name(&self) -> &'static str {
        "whole-lockdown"
    }

    fn capabilities(&self) -> ProtectionCapabilities {
        FULL_PROTECTION
    }

    fn preflight(&self) -> Result<(), RoutingError> {
        Ok(())
    }

    fn begin_protection(
        &mut self,
        _plan: &RoutingPlan,
        _engine_binaries: &[&Path],
    ) -> Result<RoutingGuard, RoutingError> {
        Ok(RoutingGuard::noop())
    }

    fn lockdown_status(&self) -> Result<rosetun_routing::LockdownStatus, RoutingError> {
        Ok(rosetun_routing::LockdownStatus::default())
    }

    fn enable_lockdown(
        &self,
        _lan: Option<&rosetun_routing::lan::LanAccess>,
        _apps: &LockdownApps,
    ) -> Result<rosetun_routing::LockdownStatus, RoutingError> {
        Ok(rosetun_routing::LockdownStatus {
            enabled: true,
            complete: true,
            ..Default::default()
        })
    }

    fn disable_lockdown(&self) -> Result<bool, RoutingError> {
        Ok(true)
    }
}

/// Says a client has ended, however it ended.
struct Finished(Sender<()>);

impl Drop for Finished {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

/// One client's requests, over and over. Only what the service answers when
/// clients are in each other's way may fail: an internal error, or a failure of
/// the engine or the firewall, would mean they got into each other's state.
fn run_client(attempts: usize, mut request: impl FnMut() -> Result<(), HelperError>) {
    for _ in 0..attempts {
        if let Err(error) = request() {
            assert!(
                matches!(
                    error.code,
                    ErrorCode::Busy
                        | ErrorCode::AccessDenied
                        | ErrorCode::InvalidState
                        | ErrorCode::Cancelled
                ),
                "{:?}: {}",
                error.code,
                error.message
            );
        }
    }
}

fn native_exit_chain_request() -> ConnectRequest {
    let mut request = exit_request("child", "198.51.100.2");
    request.extra_nodes[0].node.outbound = Outbound::Socks5(Default::default());
    request.extra_nodes[0].node.stream = Default::default();
    request.extra_nodes[0].via = Some(ExitId::new("parent"));
    request.extra_nodes.push(extra_node("parent", "192.0.2.1"));
    request
}

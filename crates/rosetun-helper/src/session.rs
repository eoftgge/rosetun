mod apply;
mod bypass;
mod connections;
mod dns;
mod dns_cache;
mod endpoints;
mod env;
mod exits;
mod lan;
mod lifecycle;
mod local_proxy;
mod lock;
mod lockdown;
#[cfg(target_os = "linux")]
#[path = "session/native_tun_linux.rs"]
mod native_tun;
#[cfg(target_os = "macos")]
#[path = "session/native_tun_macos.rs"]
mod native_tun;
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[path = "session/native_tun_windows.rs"]
mod native_tun;
mod probe;
mod protection;
mod proxy_session;
mod queries;
mod repeated;
mod startup;
mod supervise;
#[cfg(target_os = "linux")]
mod system_dns_linux;
#[cfg(target_os = "macos")]
mod system_dns_macos;
#[cfg(test)]
mod tests;
mod traffic;
mod validate;
mod watchdog;

#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8};
use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::thread::{self, JoinHandle};
#[cfg(test)]
use std::time::SystemTime;
use std::time::{Duration, Instant};

use rosetun_config::ProtectionCapabilities;
#[cfg(test)]
use rosetun_config::{ConnectionState, ListRef, Node, Status, list_tag};
#[cfg(test)]
use rosetun_dataplane::{TrafficProbe, TrafficTotals};
use rosetun_engines::EngineRegistry;
use rosetun_engines::workers::XrayRunner;
use rosetun_engines::xray::XrayHelper;
use rosetun_ipc::transport::AccountIdentity;
#[cfg(test)]
use rosetun_ipc::{ConnectRequest, ErrorCode, HelperError, MAX_EXTRA_NODES, MAX_TEMPORARY_RULES};
use rosetun_policy::RoutingBackend;
#[cfg(test)]
use rosetun_policy::{LockdownApps, ProtectionScope, RoutingPlan};

use crate::host::log_gate::VerboseGate;
use crate::list_store::ListStore;
#[cfg(test)]
use connections::{ConnectionBook, Translation};
use endpoints::{
    NameLookup, ResolvedNodeEndpoints, SuccessfulEndpoint, node_with_endpoint, node_with_endpoints,
    normalize_server, protected_endpoints, resolve_quiet, select_endpoint,
};
#[cfg(test)]
use endpoints::{Unresolved, protected_endpoint};
use env::{
    EndpointMemory, RecoveryWatch, RunningState, SessionHooks, SessionTiming, SharedHandles,
};
use lifecycle::{StartMode, StartOptions, now_unix};
use lock::{Acquired, SESSION_WAIT, SessionHolder};
#[cfg(test)]
use queries::test_caller;
pub(crate) use queries::{Caller, access_denied};
#[cfg(test)]
use startup::wait_for_previous_adapter;
use startup::{
    TUNNEL_READY_POLL_INTERVAL, TUNNEL_READY_TIMEOUT, check_cancelled, failure_kind,
    sleep_cancellable,
};
use supervise::RECONNECT_BACKOFF;
#[cfg(test)]
use supervise::{RECONNECT_ATTEMPTS, SUPERVISOR_TICK, slept};
pub use supervise::{spawn_list_reaper, spawn_supervisor};
#[cfg(test)]
use traffic::{MONITOR_TICK, TRAFFIC_POLL_INTERVAL, TrafficMonitor, rates};
use validate::{native_tun_requested, validate_request, validate_tun_name};
#[cfg(test)]
use watchdog::DnsWatchdog;
use watchdog::WatchdogTiming;

const TUNNEL_DNS_TIMEOUT: Duration = Duration::from_secs(60);
const TUNNEL_DNS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);
/// Starts repeated when the engine reports that Windows is still removing the
/// previous tunnel adapter; the next start one or two seconds later succeeds.
const WATCHDOG_TIMING: WatchdogTiming = WatchdogTiming {
    interval: Duration::from_secs(30),
    retry: Duration::from_secs(5),
    dns_timeout: Duration::from_secs(5),
    path_timeout: Duration::from_secs(5),
    failures: 3,
};
/// Right after power-on the adapter is up before the network carries
/// anything, and a connect at startup fails at once without this wait.
#[cfg(not(test))]
const NETWORK_WAIT: Duration = Duration::from_secs(30);

#[cfg(test)]
fn test_physical_interface(_: &str) -> Option<String> {
    Some("Ethernet".to_owned())
}

#[cfg(target_os = "linux")]
pub(crate) fn recover_linux_dns() {
    system_dns_linux::recover_orphaned_resolv_conf();
}

pub struct Helper {
    shared: SharedHandles,
    session: Mutex<Session>,
    /// Who took `session`, for the log line of a request that waited in vain.
    session_holder: AtomicU8,
    last_owner: Mutex<Option<AccountIdentity>>,
    physical_interface: fn(&str) -> Option<String>,
    probe: Mutex<()>,
    shutting_down: AtomicBool,
    /// Present when the package's upgrade stops the service. Its folder is
    /// writable by root alone.
    upgrade_marker: Option<PathBuf>,
    resumed: AtomicBool,
    protection_report: protection::SharedReport,
    /// What the routing backend implements, read once when the helper is built.
    protection: ProtectionCapabilities,
    /// Why the kill switch is missing, for the refusal of a connect.
    protection_unavailable: Option<String>,
}

/// A pending automatic reconnect.
#[derive(Debug)]
struct Reconnect {
    failures: u32,
    next_at: Instant,
    cause: &'static str,
}

struct Session {
    shared: SharedHandles,
    routing: Box<dyn RoutingBackend>,
    gate: VerboseGate,
    list_run_dir: Option<PathBuf>,
    timing: SessionTiming,
    hooks: SessionHooks,
    protection: protection::ProtectionRuntime,
    lan: lan::LanRuntime,
    permits: lockdown::SessionPermits,
    running: RunningState,
    endpoints: EndpointMemory,
    recovery: RecoveryWatch,
    /// No engine has been started since the service started. After a power
    /// cut an antivirus may scan the engine again on its first run, so that
    /// start gets the slow-start deadline. Cleared by the first start,
    /// whether it succeeds or not.
    cold_start: bool,
}

impl std::fmt::Debug for Helper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Helper").finish_non_exhaustive()
    }
}

impl Helper {
    pub fn new(
        engines: EngineRegistry,
        routing: Box<dyn RoutingBackend>,
        gate: VerboseGate,
    ) -> Self {
        let shared = SharedHandles::new(Arc::new(engines));
        let protection_report = protection::SharedReport::default();
        let protection = routing.capabilities();
        let protection_unavailable = if protection.kill_switch {
            None
        } else {
            routing.unavailable_reason()
        };
        if let Some(reason) = protection_unavailable.as_deref() {
            tracing::warn!(reason, "the kill switch is not available");
        }
        let hooks = SessionHooks::default();
        Self {
            protection,
            protection_unavailable,
            protection_report: Arc::clone(&protection_report),
            shared: shared.clone(),
            last_owner: Mutex::new(None),
            physical_interface: hooks.physical_interface,
            probe: Mutex::new(()),
            shutting_down: AtomicBool::new(false),
            upgrade_marker: None,
            resumed: AtomicBool::new(false),
            session_holder: AtomicU8::new(SessionHolder::Nobody as u8),
            session: Mutex::new(Session {
                shared,
                routing,
                gate,
                list_run_dir: None,
                timing: SessionTiming::default(),
                hooks,
                protection: protection::ProtectionRuntime::new(protection_report),
                lan: lan::LanRuntime::default(),
                permits: lockdown::SessionPermits::default(),
                running: RunningState::default(),
                endpoints: EndpointMemory::default(),
                recovery: RecoveryWatch::default(),
                cold_start: true,
            }),
        }
    }

    pub(crate) fn with_xray(self, xray: XrayHelper) -> Self {
        self.with_xray_runner(Arc::new(xray))
    }

    fn with_xray_runner(mut self, xray: Arc<dyn XrayRunner>) -> Self {
        self.session
            .get_mut()
            .expect("new session is not poisoned")
            .shared
            .xray = Some(Arc::clone(&xray));
        self.shared.xray = Some(xray);
        self
    }

    #[cfg(test)]
    fn with_lan_scan(mut self, scan: lan::LanScan) -> Self {
        self.session
            .get_mut()
            .expect("new session is not poisoned")
            .lan
            .scan = scan;
        self
    }

    #[cfg(test)]
    fn with_broadcast_route_release(mut self, release: lan::BroadcastRouteRelease) -> Self {
        self.session
            .get_mut()
            .expect("new session is not poisoned")
            .lan
            .broadcast_route_release = release;
        self
    }

    #[cfg(test)]
    fn with_test_physical_interface(mut self, lookup: fn(&str) -> Option<String>) -> Self {
        self.physical_interface = lookup;
        self.session
            .get_mut()
            .expect("new session is not poisoned")
            .hooks
            .physical_interface = lookup;
        self
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn with_upgrade_marker(mut self, marker: PathBuf) -> Self {
        self.upgrade_marker = Some(marker);
        self
    }

    pub(crate) fn with_list_store(mut self, store: ListStore, run_dir: PathBuf) -> Self {
        let lists = Arc::new(Mutex::new(store));
        let session = self.session.get_mut().expect("new session is not poisoned");
        session.shared.lists = Some(Arc::clone(&lists));
        session.list_run_dir = Some(run_dir);
        self.shared.lists = Some(lists);
        self
    }
}

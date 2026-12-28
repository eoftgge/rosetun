//! Grouped session state and host hooks split by lifetime.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rosetun_config::{ExitId, Status, TunSettings};
use rosetun_engines::EngineRegistry;
use rosetun_engines::workers::XrayRunner;
use rosetun_ipc::ConnectRequest;
use rosetun_ipc::transport::AccountIdentity;
use rosetun_policy::LockdownApps;

#[cfg(not(test))]
use super::NETWORK_WAIT;
use super::bypass::BypassWatch;
use super::connections::ConnectionBook;
#[cfg(not(test))]
use super::endpoints::network_down;
use super::endpoints::{NameLookup, SuccessfulEndpoint, Unresolved, lookup_name};
use super::lan::LanWatch;
use super::lockdown::SharedLockdown;
use super::proxy_session::ProxySession;
#[cfg(test)]
use super::test_physical_interface;
use super::traffic::TrafficMonitor;
use super::watchdog::{DnsWatchdog, WatchdogTiming};
use super::{Reconnect, TUNNEL_DNS_ATTEMPT_TIMEOUT, TUNNEL_DNS_TIMEOUT, WATCHDOG_TIMING};
use crate::list_store::ListStore;

/// Handles shared between `Helper` and `Session` across locks.
#[derive(Clone)]
pub(super) struct SharedHandles {
    pub(super) status: Arc<Mutex<Status>>,
    pub(super) connections: Arc<Mutex<ConnectionBook>>,
    pub(super) owner: Arc<Mutex<Option<AccountIdentity>>>,
    pub(super) engines: Arc<EngineRegistry>,
    pub(super) xray: Option<Arc<dyn XrayRunner>>,
    pub(super) lists: Option<Arc<Mutex<ListStore>>>,
    pub(super) cancelled: Arc<AtomicBool>,
    pub(super) lockdown: SharedLockdown,
    /// Actual kernel tunnel interface name (for example `utun6` on macOS
    /// when the configured name is `rosetun0`), shared with concurrent probes.
    active_tun: Arc<Mutex<Option<String>>>,
}

impl SharedHandles {
    pub(super) fn new(engines: Arc<EngineRegistry>) -> Self {
        Self {
            status: Arc::new(Mutex::new(Status::default())),
            connections: Arc::new(Mutex::new(ConnectionBook::default())),
            owner: Arc::new(Mutex::new(None)),
            engines,
            xray: None,
            lists: None,
            cancelled: Arc::new(AtomicBool::new(false)),
            lockdown: SharedLockdown::default(),
            active_tun: Arc::new(Mutex::new(None)),
        }
    }

    pub(super) fn effective_tun_name(&self, tun: &TunSettings) -> String {
        self.active_tun
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| tun.name.clone())
    }

    pub(super) fn set_active_tun(&self, name: Option<String>) {
        *self
            .active_tun
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = name;
        self.active_tun.clear_poison();
    }
}

/// Timeouts for connect, DNS checks and the DNS watchdog.
pub(super) struct SessionTiming {
    pub(super) dns_timeout: Duration,
    pub(super) dns_attempt_timeout: Duration,
    pub(super) watchdog: WatchdogTiming,
    /// How long a connect waits for the network to look the server name up.
    pub(super) network_wait: Duration,
}

impl Default for SessionTiming {
    fn default() -> Self {
        Self {
            dns_timeout: TUNNEL_DNS_TIMEOUT,
            dns_attempt_timeout: TUNNEL_DNS_ATTEMPT_TIMEOUT,
            watchdog: WATCHDOG_TIMING,
            #[cfg(not(test))]
            network_wait: NETWORK_WAIT,
            #[cfg(test)]
            network_wait: Duration::ZERO,
        }
    }
}

/// Host lookup callbacks and test hooks for a session.
pub(super) struct SessionHooks {
    pub(super) physical_interface: fn(&str) -> Option<String>,
    pub(super) adapter_lookup: fn(&str) -> io::Result<bool>,
    pub(super) name_lookup: fn(&str, u16, NameLookup) -> Result<Vec<IpAddr>, Unresolved>,
    /// Whether the network is not up yet, asked after the system resolver
    /// failed on connect.
    pub(super) network_down: fn(&str) -> bool,
    /// The programs Lockdown permits; a hook for tests.
    pub(super) lockdown_apps: fn() -> LockdownApps,
    /// Reads where a shared proxy may listen; a hook for tests.
    pub(super) shared_proxy_addresses: fn() -> Vec<IpAddr>,
    /// Stands in for the engine's loopback DNS in the proxy mode.
    #[cfg(test)]
    pub(super) test_local_dns: Option<SocketAddr>,
    #[cfg(test)]
    pub(super) test_tun_name: Option<String>,
}

impl Default for SessionHooks {
    fn default() -> Self {
        Self {
            #[cfg(not(test))]
            physical_interface: rosetun_policy::physical_default_interface,
            #[cfg(test)]
            physical_interface: test_physical_interface,
            #[cfg(not(test))]
            adapter_lookup: rosetun_policy::tunnel_adapter_present,
            #[cfg(test)]
            adapter_lookup: |_| Ok(false),
            name_lookup: lookup_name,
            #[cfg(not(test))]
            network_down,
            #[cfg(test)]
            network_down: |_| false,
            #[cfg(not(test))]
            lockdown_apps: super::lockdown::lockdown_apps,
            #[cfg(test)]
            lockdown_apps: super::lockdown::test_apps,
            #[cfg(not(test))]
            shared_proxy_addresses: rosetun_policy::shared_proxy_addresses,
            #[cfg(test)]
            shared_proxy_addresses: Vec::new,
            #[cfg(test)]
            test_local_dns: None,
            #[cfg(test)]
            test_tun_name: None,
        }
    }
}

/// Live handles and runtime observations owned by one started engine.
/// Cleared together in `Session::stop_engine`.
#[derive(Default)]
pub(super) struct RunningState {
    pub(super) proxy: Option<ProxySession>,
    pub(super) monitor: Option<TrafficMonitor>,
    pub(super) watchdog: Option<DnsWatchdog>,
    pub(super) tunnel_dns: Option<SocketAddr>,
    pub(super) tunnel_egress: Option<String>,
    /// What the running session's proxy was given.
    pub(super) shared_addresses: Vec<IpAddr>,
    pub(super) shared_address_watch: LanWatch<Vec<IpAddr>>,
    #[cfg(target_os = "linux")]
    pub(super) last_dns_check: Option<Instant>,
}

/// Request and resolved endpoint cache that survive `stop_engine` across
/// protected reconnects until a fresh disconnect or teardown clears them.
#[derive(Default)]
pub(super) struct EndpointMemory {
    pub(super) request: Option<ConnectRequest>,
    pub(super) last: Option<SuccessfulEndpoint>,
    /// Last addresses of extra nodes by exit, for reconnects that cannot resolve.
    pub(super) last_extra: HashMap<ExitId, SuccessfulEndpoint>,
    /// Each exit's outbound tag in the running config, `None` without an address.
    pub(super) exit_tags: Vec<(ExitId, Option<String>)>,
}

/// Supervisor recovery and route-loss state.
#[derive(Default)]
pub(super) struct RecoveryWatch {
    pub(super) reconnect: Option<Reconnect>,
    pub(super) missing_route_ticks: u8,
    pub(super) missing_route_since: Option<Instant>,
    pub(super) bypass: BypassWatch,
    pub(super) stopping: bool,
}

impl RecoveryWatch {
    pub(super) fn clear_missing_route(&mut self) {
        self.missing_route_ticks = 0;
        self.missing_route_since = None;
    }
}

//! Grouped session state and host hooks split by lifetime.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rosetun_config::{ExitId, Status, Traffic, TunSettings};
use rosetun_engines::EngineRegistry;
use rosetun_ipc::ConnectRequest;
use rosetun_ipc::transport::AccountIdentity;
use rosetun_policy::LockdownApps;

#[cfg(not(test))]
use super::NETWORK_WAIT;
use super::bypass::BypassWatch;
use super::connections::ConnectionBook;
use super::dataplane_session::DataplaneSession;
#[cfg(not(test))]
use super::endpoints::network_down;
use super::endpoints::{
    NameLookup, ResolvedNodeEndpoints, SuccessfulEndpoint, Unresolved, lookup_name,
};
use super::exits;
use super::lan::LanWatch;
use super::lockdown::SharedLockdown;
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

    pub(super) fn clear_traffic(&self) {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .traffic = Traffic::default();
        self.connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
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
    /// Stands in for the dataplane's loopback DNS in tests.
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
/// Held as `Option<RunningEngine>` on `Session` so `stop_engine` discards all
/// runtime state together rather than clearing fields one by one.
pub(super) struct RunningEngine {
    pub(super) dataplane: DataplaneSession,
    monitor: Option<TrafficMonitor>,
    watchdog: Option<DnsWatchdog>,
    tunnel_dns: Option<SocketAddr>,
    tunnel_egress: Option<String>,
    /// Addresses the running session's shared local proxy was given.
    shared_addresses: Vec<IpAddr>,
    shared_address_watch: LanWatch<Vec<IpAddr>>,
    #[cfg(target_os = "linux")]
    last_dns_check: Option<Instant>,
}

impl RunningEngine {
    pub(super) fn new(
        dataplane: DataplaneSession,
        tunnel_dns: Option<SocketAddr>,
        tunnel_egress: Option<String>,
        shared_addresses: Vec<IpAddr>,
    ) -> Self {
        Self {
            dataplane,
            monitor: None,
            watchdog: None,
            tunnel_dns,
            tunnel_egress,
            shared_addresses,
            shared_address_watch: LanWatch::default(),
            #[cfg(target_os = "linux")]
            last_dns_check: None,
        }
    }

    pub(super) fn tunnel_dns(&self) -> Option<SocketAddr> {
        self.tunnel_dns
    }

    pub(super) fn tunnel_egress(&self) -> Option<&str> {
        self.tunnel_egress.as_deref()
    }

    pub(super) fn has_monitor(&self) -> bool {
        self.monitor.is_some()
    }

    pub(super) fn set_monitor(&mut self, monitor: TrafficMonitor) {
        self.stop_monitor();
        self.monitor = Some(monitor);
    }

    pub(super) fn stop_monitor(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            monitor.stop();
        }
    }

    pub(super) fn set_watchdog(&mut self, watchdog: DnsWatchdog) {
        self.stop_watchdog();
        self.watchdog = Some(watchdog);
    }

    pub(super) fn stop_watchdog(&mut self) {
        if let Some(watchdog) = self.watchdog.take() {
            watchdog.stop();
        }
    }

    pub(super) fn take_dns_stalled(&self) -> bool {
        self.watchdog
            .as_ref()
            .is_some_and(DnsWatchdog::take_stalled)
    }

    pub(super) fn is_alive(&mut self) -> bool {
        self.dataplane.exited().1.is_none()
    }

    pub(super) fn shared_addresses_changed(&mut self, current: Vec<IpAddr>) -> bool {
        self.shared_address_watch
            .observe(&self.shared_addresses, current)
            .is_some()
    }

    /// Stops background threads belonging to this engine and clears published
    /// traffic/connections.
    pub(super) fn stop_auxiliary(&mut self, shared: &SharedHandles) {
        self.stop_watchdog();
        if let Some(monitor) = self.monitor.take() {
            monitor.stop();
        } else {
            shared.clear_traffic();
        }
    }

    /// Clears runtime observations when `dataplane.stop()` fails and the
    /// handle must be retained to prevent a second engine from starting.
    pub(super) fn clear_observations(&mut self) {
        self.tunnel_egress = None;
        self.tunnel_dns = None;
        self.shared_addresses.clear();
        self.shared_address_watch = LanWatch::default();
        #[cfg(target_os = "linux")]
        {
            self.last_dns_check = None;
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn should_check_linux_dns(&mut self, now: Instant, interval: Duration) -> bool {
        if self
            .last_dns_check
            .is_some_and(|last| now.saturating_duration_since(last) < interval)
        {
            return false;
        }
        self.last_dns_check = Some(now);
        true
    }

    #[cfg(target_os = "linux")]
    pub(super) fn reset_linux_dns_check(&mut self) {
        self.last_dns_check = None;
    }

    #[cfg(test)]
    pub(super) fn has_watchdog(&self) -> bool {
        self.watchdog.is_some()
    }

    #[cfg(test)]
    pub(super) fn watchdog(&self) -> Option<&DnsWatchdog> {
        self.watchdog.as_ref()
    }

    #[cfg(test)]
    pub(super) fn replace_watchdog(&mut self, watchdog: DnsWatchdog) {
        self.set_watchdog(watchdog);
    }
}

/// Request and resolved endpoint cache that survive `stop_engine` across
/// protected reconnects until a fresh disconnect or teardown clears them.
#[derive(Default)]
pub(super) struct EndpointMemory {
    request: Option<ConnectRequest>,
    last: Option<SuccessfulEndpoint>,
    /// Last addresses of extra nodes by exit, for reconnects that cannot resolve.
    last_extra: HashMap<ExitId, SuccessfulEndpoint>,
    /// Each exit's outbound tag in the running config, `None` without an address.
    exit_tags: Vec<(ExitId, Option<String>)>,
}

impl EndpointMemory {
    pub(super) fn request(&self) -> Option<&ConnectRequest> {
        self.request.as_ref()
    }

    pub(super) fn has_request(&self) -> bool {
        self.request.is_some()
    }

    pub(super) fn set_request(&mut self, request: ConnectRequest) {
        self.request = Some(request);
    }

    pub(super) fn clear_request(&mut self) {
        self.request = None;
    }

    pub(super) fn last(&self) -> Option<&SuccessfulEndpoint> {
        self.last.as_ref()
    }

    pub(super) fn last_extra(&self) -> &HashMap<ExitId, SuccessfulEndpoint> {
        &self.last_extra
    }

    pub(super) fn exit_tags(&self) -> &[(ExitId, Option<String>)] {
        &self.exit_tags
    }

    pub(super) fn remember(
        &mut self,
        request: &ConnectRequest,
        endpoint: ResolvedNodeEndpoints,
        extra: &[Option<ResolvedNodeEndpoints>],
        tags: Vec<(ExitId, Option<String>)>,
    ) {
        let outer = request.primary_via.as_ref().unwrap_or(&request.node);
        self.last = Some(endpoint.into_successful(&outer.server));
        exits::remember(&mut self.last_extra, &request.extra_nodes, extra);
        self.exit_tags = tags;
    }

    pub(super) fn contains_address(&self, address: IpAddr) -> bool {
        self.last
            .as_ref()
            .is_some_and(|server| server.contains_address(address))
            || self
                .last_extra
                .values()
                .any(|server| server.contains_address(address))
    }

    #[cfg(test)]
    pub(super) fn request_mut(&mut self) -> Option<&mut ConnectRequest> {
        self.request.as_mut()
    }

    #[cfg(test)]
    pub(super) fn set_last(&mut self, endpoint: SuccessfulEndpoint) {
        self.last = Some(endpoint);
    }

    #[cfg(test)]
    pub(super) fn last_mut(&mut self) -> Option<&mut SuccessfulEndpoint> {
        self.last.as_mut()
    }

    #[cfg(test)]
    pub(super) fn last_extra_mut(&mut self) -> &mut HashMap<ExitId, SuccessfulEndpoint> {
        &mut self.last_extra
    }
}

/// Supervisor recovery and route-loss state.
#[derive(Default)]
pub(super) struct RecoveryWatch {
    reconnect: Option<Reconnect>,
    missing_route_ticks: u8,
    missing_route_since: Option<Instant>,
    pub(super) bypass: BypassWatch,
    stopping: bool,
}

impl RecoveryWatch {
    pub(super) fn is_stopping(&self) -> bool {
        self.stopping
    }

    pub(super) fn mark_stopping(&mut self) {
        self.stopping = true;
        self.reconnect = None;
    }

    pub(super) fn reconnect(&self) -> Option<&Reconnect> {
        self.reconnect.as_ref()
    }

    pub(super) fn has_reconnect(&self) -> bool {
        self.reconnect.is_some()
    }

    pub(super) fn schedule_reconnect(
        &mut self,
        failures: u32,
        next_at: Instant,
        cause: &'static str,
    ) {
        self.reconnect = Some(Reconnect {
            failures,
            next_at,
            cause,
        });
    }

    pub(super) fn expedite_reconnect(&mut self, now: Instant) {
        if let Some(reconnect) = self.reconnect.as_mut() {
            reconnect.next_at = now;
        }
    }

    pub(super) fn clear_reconnect(&mut self) {
        self.reconnect = None;
    }

    pub(super) fn take_reconnect(&mut self) -> Option<Reconnect> {
        self.reconnect.take()
    }

    pub(super) fn missing_route_duration(&self, now: Instant) -> Option<Duration> {
        self.missing_route_since
            .map(|since| now.saturating_duration_since(since))
    }

    pub(super) fn clear_missing_route(&mut self) {
        self.missing_route_ticks = 0;
        self.missing_route_since = None;
    }

    /// Returns `false` on the first unconfirmed missing-route tick so brief
    /// interface transitions do not trigger a reconnect.
    pub(super) fn observe_physical_network(
        &mut self,
        now: Instant,
        available: bool,
        loss_duration: Option<Duration>,
    ) -> bool {
        if available {
            if self.missing_route_ticks >= 2
                && let Some(duration) = loss_duration
            {
                tracing::info!(
                    elapsed_ms = duration.as_millis() as u64,
                    "physical network returned"
                );
            }
            self.clear_missing_route();
            true
        } else {
            self.missing_route_since.get_or_insert(now);
            let first_confirmed = self.missing_route_ticks == 1;
            self.missing_route_ticks = (self.missing_route_ticks + 1).min(2);
            if self.missing_route_ticks < 2 {
                return false;
            }
            if first_confirmed {
                tracing::info!("physical network lost");
            }
            true
        }
    }
}

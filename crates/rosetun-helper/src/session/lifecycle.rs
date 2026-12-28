//! Session connect, disconnect, shutdown, engine start/stop and teardown
//! lifecycle.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use rosetun_config::{ConnectionState, ListRef, Node, Status, Traffic};
use rosetun_ipc::transport::AccountIdentity;
use rosetun_ipc::{ConnectRequest, ErrorCode, HelperError};
use rosetun_policy::{ProtectionScope, RoutingPlan};

use super::connections::Translation;
use super::dns_cache;
use super::endpoints::{
    NameLookup, ResolvedNodeEndpoints, Unresolved, normalize_server, select_endpoint,
};
use super::env::RunningState;
use super::lan;
use super::lock::{Acquired, SESSION_POLL, SESSION_WAIT, SessionGuard, SessionHolder};
use super::lockdown;
use super::proxy_session::ProxySession;
use super::startup::{
    check_cancelled, failure_kind, sleep_cancellable, wait_for_previous_adapter_cancellable,
};
#[cfg(test)]
use super::test_caller;
use super::traffic::TrafficMonitor;
use super::validate::{native_tun_requested, validate_request};
use super::watchdog::DnsWatchdog;
use super::{Caller, Helper, Session, access_denied};
use crate::list_store::valid_tag;

#[cfg(not(test))]
const NETWORK_WAIT_INTERVAL: Duration = Duration::from_secs(2);
#[cfg(test)]
const NETWORK_WAIT_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartMode {
    Fresh,
    ProtectedReconnect,
}

pub(super) struct StartOptions {
    pub(super) mode: StartMode,
    pub(super) endpoint: Option<ResolvedNodeEndpoints>,
    /// Extra node addresses in request order; `None` resolves them for `mode`.
    pub(super) extra_endpoints: Option<Vec<Option<ResolvedNodeEndpoints>>>,
    pub(super) dns_timeout: Duration,
}

impl Helper {
    pub(crate) fn connect_as(
        &self,
        caller: &Caller,
        request: &ConnectRequest,
    ) -> Result<(), HelperError> {
        self.check_owner(caller)?;
        let mut session = self.session_for(SessionHolder::Connect)?;
        self.check_owner(caller)?;
        validate_request(request)?;
        self.require_protection(request)?;
        self.require_program_lookup(request)?;
        let state = self.with_status(|status| status.state.clone());

        let mode = match state {
            ConnectionState::Disconnected | ConnectionState::Failed { .. } => StartMode::Fresh,
            ConnectionState::FailedProtected { .. } => StartMode::ProtectedReconnect,
            _ => {
                return Err(HelperError::new(
                    ErrorCode::InvalidState,
                    format!("tunnel is already {state:?}"),
                ));
            }
        };
        session.reserve_lists(request, None)?;

        tracing::info!(
            node = %request.node.id,
            engine = %request.settings.engine.as_str(),
            kill_switch = request.settings.kill_switch,
            allow_lan = request.settings.allow_lan,
            dns_server = %request.settings.dns.server,
            dns_server_name = %request.settings.dns.server_name,
            verbose_log = request.settings.verbose_log_active(now_unix()),
            extra_nodes = request.extra_nodes.len(),
            ?mode,
            "starting tunnel connection"
        );

        let lockdown_lan = session.lockdown_lan(
            request.settings.allow_lan,
            request.settings.private_networks,
        );
        if lockdown::sync_lan(
            session.routing.as_ref(),
            &session.shared.lockdown,
            &session.lockdown_programs(),
            caller,
            lockdown_lan.as_ref(),
        )? {
            session.lan.record_lockdown_segment(lockdown_lan.as_ref());
        }
        let previous_owner = self.begin_connect(caller)?;
        session.close_lockdown_permits();
        session.endpoints.request = None;
        session.recovery.reconnect = None;
        session.recovery.clear_missing_route();

        match session.start(request, mode, None, None).and_then(|()| {
            self.publish_terminal(|status| {
                status.state = ConnectionState::Connected;
                status.node = Some(request.node.id.clone());
                status.engine = Some(request.settings.engine);
                session.record_chain(status, request);
                status.since_unix = Some(now_unix());
            })
        }) {
            Ok(()) => {
                session.endpoints.request = Some(request.clone());
                self.resumed.store(false, Ordering::Release);
                // The tunnel is up under the hold's block; the hold is
                // lifted only now. A failure keeps the network closed and
                // the session connected through its permits above the block.
                if let Err(error) = session.release_upgrade_hold("connected") {
                    tracing::error!(%error, "could not lift the upgrade hold after connecting");
                }
                session.start_monitor();
                session.start_watchdog();
                if caller.administrator
                    && previous_owner
                        .as_ref()
                        .is_some_and(|previous| previous != &caller.account)
                {
                    tracing::info!("session owner changed by an administrator");
                }
                Ok(())
            }
            Err(error) => {
                if error.code == ErrorCode::Cancelled {
                    self.finish_cancelled(&mut session);
                    return Err(error);
                }
                let protected = session.protection.keeps_protection()
                    && (mode == StartMode::ProtectedReconnect
                        || native_tun_requested(request)
                        || error.code == ErrorCode::XrayStartFailed);
                if protected {
                    if let Err(cleanup_error) = session.stop_engine() {
                        tracing::error!(
                            %cleanup_error,
                            "failed to stop engine after protected reconnect failure"
                        );
                    }
                    session.pin_lists(&[]);
                } else {
                    session.teardown();
                }

                let reason = error.message.clone();
                if let Err(cancelled) = self.publish_terminal(|status| {
                    status.state = if protected {
                        ConnectionState::FailedProtected {
                            reason,
                            failure_kind: failure_kind(&error),
                        }
                    } else {
                        ConnectionState::Failed {
                            reason,
                            failure_kind: failure_kind(&error),
                        }
                    };
                    status.since_unix = None;
                    status.connect_stage = None;
                    status.stage_since_unix = None;
                    if protected {
                        *self
                            .shared
                            .owner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            previous_owner.clone();
                        self.shared.owner.clear_poison();
                    }
                }) {
                    self.finish_cancelled(&mut session);
                    return Err(cancelled);
                }
                Err(error)
            }
        }
    }

    #[cfg(test)]
    pub fn connect(&self, request: &ConnectRequest) -> Result<(), HelperError> {
        self.connect_as(&test_caller(), request)
    }

    pub(crate) fn disconnect_as(&self, caller: &Caller) -> Result<(), HelperError> {
        // Cancelling a connect in progress never waits. Anything else gets
        // the same short wait for the session as every client request.
        let deadline = Instant::now() + SESSION_WAIT;
        let (mut session, poisoned) = loop {
            match self.try_session(SessionHolder::Disconnect) {
                Some(Acquired::Locked(session)) => break (session, false),
                Some(Acquired::Poisoned(session)) => break (session, true),
                None => {}
            }
            if self.cancel_transitional(caller)? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(self.session_busy(
                    SessionHolder::Disconnect,
                    "another tunnel operation is in progress",
                ));
            }
            thread::sleep(SESSION_POLL);
        };
        self.check_owner(caller)?;
        if session.recovery.stopping {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "helper is shutting down",
            ));
        }
        session.endpoints.request = None;
        session.recovery.reconnect = None;
        session.teardown();
        self.with_status(|status| *status = Status::default());
        if poisoned {
            self.session.clear_poison();
        }
        // The user chose to be disconnected, so nothing is left to hold for.
        if let Err(error) = session.release_upgrade_hold("disconnected") {
            tracing::error!(%error, "could not lift the upgrade hold after disconnecting");
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn disconnect(&self) -> Result<(), HelperError> {
        self.disconnect_as(&test_caller())
    }

    pub fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        self.shared.cancelled.store(true, Ordering::Release);
        tracing::info!("starting helper session teardown");
        let mut session = SessionGuard::new(
            self.session
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            &self.session_holder,
            SessionHolder::Teardown,
        );
        session.recovery.stopping = true;
        session.endpoints.request = None;
        session.recovery.reconnect = None;
        if self
            .upgrade_marker
            .as_deref()
            .is_some_and(|marker| marker.try_exists().unwrap_or(true))
        {
            tracing::info!("stopping for an upgrade: the firewall stays as it is");
            session.routing.keep_protection_on_stop();
        }
        session.teardown();
        // A normal stop leaves nothing behind; only a crash keeps the
        // network closed.
        if let Err(error) = session.routing.release_on_stop() {
            tracing::error!(%error, "could not remove protection left from before");
        }
        self.with_status(|status| *status = Status::default());
        drop(session);
        // The service must not exit with a live probe process or its secret config.
        let _probe = self
            .probe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tracing::info!("helper session teardown completed");
    }

    /// For a disconnect that finds the session busy: checks the caller's
    /// right to cancel and, when a connect or reconnect is in progress, sets
    /// the cancel flag and says so (`true`). Nothing else is touched, so the
    /// caller may go on waiting.
    fn cancel_transitional(&self, caller: &Caller) -> Result<bool, HelperError> {
        self.with_status(|status| {
            let owner = self.shared.owner.lock().map_err(|_| access_denied())?;
            if owner
                .as_ref()
                .is_some_and(|account| account != &caller.account && !caller.administrator)
                || (owner.is_none() && status.state.is_transitional())
            {
                return Err(access_denied());
            }
            if status.state.is_transitional() {
                self.shared.cancelled.store(true, Ordering::Release);
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    pub(super) fn with_status<T>(&self, apply: impl FnOnce(&mut Status) -> T) -> T {
        let mut status = self
            .shared
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous_state = status.state.clone();
        let result = apply(&mut status);
        if status.state != ConnectionState::Connected {
            status.bypass_detected = false;
            status.tunnel_dns_unregistered = false;
        }
        let previous = connection_state_name(&previous_state);
        let current = connection_state_name(&status.state);
        if previous != current {
            tracing::debug!(previous, current, "connection state changed");
        }
        let flush = dns_cache::flushes_dns_cache(&previous_state, &status.state);
        // Outside the fast status lock: a client reading status must not wait
        // for the DNS client service.
        drop(status);
        if flush {
            dns_cache::flush();
        }
        result
    }

    pub(super) fn begin_connect(
        &self,
        caller: &Caller,
    ) -> Result<Option<AccountIdentity>, HelperError> {
        self.with_status(|status| {
            let mut owner = self.shared.owner.lock().map_err(|_| access_denied())?;
            let previous = owner.replace(caller.account.clone());
            *self.last_owner.lock().map_err(|_| access_denied())? = Some(caller.account.clone());
            self.shared.cancelled.store(false, Ordering::Release);
            if self.shutting_down.load(Ordering::Acquire) {
                self.shared.cancelled.store(true, Ordering::Release);
            }
            status.state = ConnectionState::Connecting;
            status.reconnect_failure_kind = None;
            status.connect_stage = None;
            status.stage_since_unix = None;
            Ok(previous)
        })
    }

    pub(super) fn begin_attempt(&self, state: ConnectionState) {
        self.with_status(|status| {
            self.shared.cancelled.store(false, Ordering::Release);
            if self.shutting_down.load(Ordering::Acquire) {
                self.shared.cancelled.store(true, Ordering::Release);
            }
            status.state = state;
            status.reconnect_failure_kind = None;
            status.connect_stage = None;
            status.stage_since_unix = None;
        });
    }

    pub(super) fn publish_terminal(
        &self,
        publish: impl FnOnce(&mut Status),
    ) -> Result<(), HelperError> {
        self.with_status(|status| {
            check_cancelled(&self.shared.cancelled)?;
            publish(status);
            status.connect_stage = None;
            status.stage_since_unix = None;
            Ok(())
        })
    }

    pub(super) fn finish_cancelled(&self, session: &mut Session) {
        session.endpoints.request = None;
        session.recovery.reconnect = None;
        session.teardown();
        self.with_status(|status| *status = Status::default());
    }
}

impl Session {
    pub(super) fn effective_tun_name(&self, tun: &rosetun_config::TunSettings) -> String {
        self.shared.effective_tun_name(tun)
    }

    fn wait_for_previous_adapter(&self, alias: &str) -> Result<(), HelperError> {
        self.stage(rosetun_config::ConnectStage::WaitingForAdapter)?;
        wait_for_previous_adapter_cancellable(
            alias,
            Duration::from_secs(20),
            Duration::from_millis(250),
            self.hooks.adapter_lookup,
            &self.shared.cancelled,
        )?;
        self.stage(rosetun_config::ConnectStage::StartingEngine)
    }

    /// The addresses of the main node's server. While the network is not up
    /// yet it tries again every `NETWORK_WAIT_INTERVAL` up to `network_wait`;
    /// a name that does not exist fails at once.
    fn resolve_server(
        &self,
        server: &str,
        port: u16,
        lookup: NameLookup,
    ) -> Result<Vec<IpAddr>, HelperError> {
        let started = Instant::now();
        let mut waiting = false;
        loop {
            let failure = match (self.hooks.name_lookup)(server, port, lookup) {
                Ok(addresses) => {
                    if waiting {
                        let elapsed_ms = started.elapsed().as_millis();
                        tracing::info!(elapsed_ms, "the network is up");
                        self.stage(rosetun_config::ConnectStage::StartingEngine)?;
                    }
                    return Ok(addresses);
                }
                Err(failure) => failure,
            };
            let left = self.timing.network_wait.saturating_sub(started.elapsed());
            if left.is_zero() || !self.network_is_down(&failure, server, lookup) {
                if waiting {
                    let elapsed_ms = started.elapsed().as_millis();
                    tracing::info!(elapsed_ms, "stopped waiting for the network");
                }
                let error = &failure.error;
                tracing::warn!(%server, %error, ?lookup, "failed to resolve the VPN endpoint");
                return Err(failure.error);
            }
            if !waiting {
                tracing::info!(
                    ?lookup,
                    "waiting for the network to look up the server name"
                );
                self.stage(rosetun_config::ConnectStage::WaitingForNetwork)?;
                waiting = true;
            }
            sleep_cancellable(left.min(NETWORK_WAIT_INTERVAL), &self.shared.cancelled)?;
        }
    }

    /// Whether a failed lookup means the network is not up yet. Windows
    /// answers alike for a name that does not exist and a network that is not
    /// up, so a failure of the system resolver is checked with the network's
    /// own DNS servers. A connect asks before any protection is installed,
    /// so that question leaves the way the system resolver's did.
    fn network_is_down(&self, failure: &Unresolved, server: &str, lookup: NameLookup) -> bool {
        failure.offline || (lookup == NameLookup::System && (self.hooks.network_down)(server))
    }

    pub(super) fn stage(&self, stage: rosetun_config::ConnectStage) -> Result<(), HelperError> {
        let mut status = self
            .shared
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        check_cancelled(&self.shared.cancelled)?;
        status.connect_stage = Some(stage);
        status.stage_since_unix = Some(now_unix());
        Ok(())
    }

    pub(super) fn reserve_lists(
        &self,
        request: &ConnectRequest,
        previous: Option<&ConnectRequest>,
    ) -> Result<(), HelperError> {
        let Some(lists) = &self.shared.lists else {
            return if request.lists.is_empty() {
                Ok(())
            } else {
                Err(HelperError::new(
                    ErrorCode::ListMissing,
                    "list storage is unavailable",
                ))
            };
        };
        let mut store = lists
            .lock()
            .map_err(|_| HelperError::new(ErrorCode::Internal, "list storage is unavailable"))?;
        for reference in &request.lists {
            store.verified_path(reference)?;
        }
        let mut pinned = request.lists.clone();
        if let Some(previous) = previous {
            pinned.extend(previous.lists.iter().cloned());
        }
        store.pin(&pinned);
        Ok(())
    }

    pub(super) fn pin_lists(&self, references: &[ListRef]) {
        if let Some(lists) = &self.shared.lists
            && let Ok(mut store) = lists.lock()
        {
            store.pin(references);
        }
    }

    fn clear_staged_lists(&self) -> Result<(), HelperError> {
        let Some(directory) = &self.list_run_dir else {
            return Ok(());
        };
        if !directory.exists() {
            return Ok(());
        }
        for entry in std::fs::read_dir(directory)
            .map_err(|_| HelperError::new(ErrorCode::Internal, "cannot inspect staged lists"))?
        {
            let entry = entry.map_err(|_| {
                HelperError::new(ErrorCode::Internal, "cannot inspect staged lists")
            })?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let file_name = name
                .strip_prefix('.')
                .and_then(|name| name.strip_suffix(".part"))
                .unwrap_or(&name);
            let Some((tag, extension)) = file_name.rsplit_once('.') else {
                continue;
            };
            if tag.starts_with("list-") && valid_tag(tag) && matches!(extension, "srs" | "json") {
                std::fs::remove_file(entry.path()).map_err(|_| {
                    HelperError::new(ErrorCode::Internal, "cannot remove a staged list")
                })?;
            }
        }
        Ok(())
    }

    pub(super) fn resolve_node_endpoints(
        &self,
        node: &Node,
        lookup: NameLookup,
    ) -> Result<ResolvedNodeEndpoints, HelperError> {
        let rosetun_config::Outbound::XrayBalancer(balancer) = &node.outbound else {
            let ip = select_endpoint(&self.resolve_server(&node.server, node.port, lookup)?)?;
            return Ok(ResolvedNodeEndpoints::single(&node.server, ip));
        };
        let mut members = HashMap::new();
        let mut primary = None;
        let mut first_error = None;
        for member in &balancer.members {
            let key = normalize_server(&member.server);
            if let Some(&existing) = members.get(&key) {
                primary.get_or_insert(existing);
                continue;
            }
            if let Ok(ip) = member.server.parse::<IpAddr>() {
                members.insert(key, ip);
                primary.get_or_insert(ip);
                continue;
            }
            match (self.hooks.name_lookup)(&member.server, member.port, lookup)
                .map_err(|failure| failure.error)
                .and_then(|addresses| select_endpoint(&addresses))
            {
                Ok(ip) => {
                    members.insert(key, ip);
                    primary.get_or_insert(ip);
                }
                Err(error) => {
                    tracing::warn!(
                        server = %member.server,
                        %error,
                        ?lookup,
                        "failed to resolve an Xray balancer member endpoint"
                    );
                    first_error.get_or_insert(error);
                }
            }
        }
        if let Some(primary) = primary {
            return Ok(ResolvedNodeEndpoints::from_members(primary, members));
        }
        // Zero members resolved: if network_wait is active, wait on the first
        // member so offline startup still retries until the network comes up.
        if !self.timing.network_wait.is_zero()
            && let Some(first) = balancer.members.first()
        {
            let ip = select_endpoint(&self.resolve_server(&first.server, first.port, lookup)?)?;
            members.insert(normalize_server(&first.server), ip);
            for member in balancer.members.iter().skip(1) {
                let key = normalize_server(&member.server);
                if members.contains_key(&key) {
                    continue;
                }
                if let Ok(addr) = member.server.parse::<IpAddr>() {
                    members.insert(key, addr);
                } else if let Ok(addr) =
                    (self.hooks.name_lookup)(&member.server, member.port, lookup)
                        .map_err(|failure| failure.error)
                        .and_then(|addresses| select_endpoint(&addresses))
                {
                    members.insert(key, addr);
                }
            }
            return Ok(ResolvedNodeEndpoints::from_members(ip, members));
        }
        Err(first_error.unwrap_or_else(|| {
            HelperError::new(
                ErrorCode::ServerNameUnresolved,
                "failed to resolve any Xray balancer member endpoint",
            )
        }))
    }

    pub(super) fn start(
        &mut self,
        request: &ConnectRequest,
        mode: StartMode,
        endpoint: Option<ResolvedNodeEndpoints>,
        extra_endpoints: Option<Vec<Option<ResolvedNodeEndpoints>>>,
    ) -> Result<(), HelperError> {
        self.start_with_options(
            request,
            StartOptions {
                mode,
                endpoint,
                extra_endpoints,
                dns_timeout: self.timing.dns_timeout,
            },
        )
    }

    pub(super) fn start_with_options(
        &mut self,
        request: &ConnectRequest,
        options: StartOptions,
    ) -> Result<(), HelperError> {
        validate_request(request)?;
        let StartOptions {
            mode,
            endpoint,
            extra_endpoints,
            dns_timeout,
        } = options;
        let settings = &request.settings;
        // Dispose of the old process before borrowing the backend or spawning another.
        // A stop failure retains its handle and prevents a second engine from starting.
        self.stop_engine()?;
        self.protection.begin_attempt(settings);
        let physical = (self.hooks.physical_interface)(&settings.tun.name).ok_or_else(|| {
            HelperError::new(ErrorCode::NoNetwork, "physical network is unavailable")
        })?;

        if settings.connection_mode == rosetun_config::ConnectionMode::Tun {
            self.wait_for_previous_adapter(&settings.tun.name)?;
            self.running.tunnel_egress = Some(physical);
        }

        if mode == StartMode::Fresh {
            self.protection
                .release("failed to roll back stale routing protection");
        }

        if mode == StartMode::ProtectedReconnect {
            if !self.protection.is_active() {
                return Err(HelperError::new(
                    ErrorCode::RoutingFailed,
                    "protected reconnect is impossible: the routing guard is missing",
                ));
            }
            if !settings.kill_switch
                && self.protection.keeps_protection()
                && !lockdown::read(&self.shared.lockdown).enabled
            {
                return Err(HelperError::new(
                    ErrorCode::InvalidState,
                    "disconnect first to turn protection off",
                ));
            }
        }

        self.start_proxy(
            request,
            StartOptions {
                mode,
                endpoint,
                extra_endpoints,
                dns_timeout,
            },
        )?;
        self.restore_lockdown_permits(request);
        Ok(())
    }

    /// Who looks a new server's name up during this session.
    pub(super) fn engine_lookup(&self) -> NameLookup {
        self.running
            .tunnel_dns
            .map_or(NameLookup::System, NameLookup::Engine)
    }

    pub(super) fn record_chain(&self, status: &mut Status, request: &ConnectRequest) {
        status.record_chain(&request.node, &request.settings);
        status.xray = self
            .running
            .proxy
            .as_ref()
            .is_some_and(ProxySession::main_uses_xray);
        status.fragmented &= status.xray;
    }

    pub(super) fn start_monitor(&mut self) {
        if let Some(proxy) = &self.running.proxy {
            let probe = proxy.dataplane.traffic_probe();
            let mut hidden: Vec<PathBuf> = std::env::current_exe().into_iter().collect();
            if let Some(xray) = self.shared.engines.xray()
                && let Ok(binary) = xray.binary_path()
            {
                hidden.push(binary);
            }
            let translation = Translation {
                exit_tags: self.endpoints.exit_tags.clone(),
                hidden,
            };
            match TrafficMonitor::start(
                probe,
                Arc::clone(&self.shared.status),
                Arc::clone(&self.shared.connections),
                translation,
            ) {
                Ok(monitor) => self.running.monitor = Some(monitor),
                Err(error) => tracing::warn!(%error, "traffic monitor is unavailable"),
            }
        }
    }

    pub(super) fn start_watchdog(&mut self) {
        let Some(server) = self.running.tunnel_dns else {
            return;
        };
        #[cfg(target_os = "linux")]
        self.check_linux_system_dns();
        let Some(proxy) = &self.running.proxy else {
            return;
        };
        let watchdog = DnsWatchdog::start_proxy(
            Arc::clone(&self.shared.status),
            server,
            proxy.entry.clone(),
            self.timing.watchdog,
        );
        match watchdog {
            Ok(watchdog) => self.running.watchdog = Some(watchdog),
            Err(error) => tracing::warn!(%error, "DNS watchdog is unavailable"),
        }
    }

    pub(super) fn live_engine_running(&mut self) -> bool {
        self.running
            .proxy
            .as_mut()
            .is_some_and(|proxy| proxy.exited().1.is_none())
    }

    pub(super) fn check_live_tunnel(&mut self, timeout: Duration) -> Result<(), HelperError> {
        self.check_proxy_dns(timeout)
    }

    pub(super) fn stop_engine(&mut self) -> Result<(), HelperError> {
        self.suspend_lockdown_permits();
        self.recovery.bypass.reset();
        self.shared.set_active_tun(None);
        self.shared
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .bypass_detected = false;
        self.gate.close();
        let RunningState {
            proxy,
            monitor,
            watchdog,
            tunnel_dns,
            tunnel_egress,
            shared_addresses,
            shared_address_watch,
            #[cfg(target_os = "linux")]
            last_dns_check,
        } = &mut self.running;
        *tunnel_egress = None;
        *tunnel_dns = None;
        shared_addresses.clear();
        *shared_address_watch = lan::LanWatch::default();
        #[cfg(target_os = "linux")]
        {
            *last_dns_check = None;
        }
        if let Some(watchdog) = watchdog.take() {
            watchdog.stop();
        }
        if let Some(monitor) = monitor.take() {
            monitor.stop();
        } else {
            self.shared
                .status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .traffic = Traffic::default();
            self.shared
                .connections
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        let mut reconnect_plan = None;
        if let Some(running) = proxy.as_mut() {
            running.stop()?;
            if let Some(scope) = self
                .protection
                .scope()
                .filter(|scope| *scope == ProtectionScope::AllTraffic)
            {
                let plan = RoutingPlan {
                    proxy_application: None,
                    shared_proxy: None,
                    scope,
                    lockdown: lockdown::read(&self.shared.lockdown).enabled,
                    ..running.plan.clone()
                };
                reconnect_plan = Some(plan);
            }
        }
        proxy.take();
        if let Some(plan) = reconnect_plan {
            self.protection.prepare_reconnect(&plan)?;
        }
        Ok(())
    }

    pub(super) fn teardown(&mut self) {
        self.close_lockdown_permits();
        match self.stop_engine() {
            Ok(()) => {
                if let Err(error) = self.clear_staged_lists() {
                    tracing::warn!(code = ?error.code, "could not clean staged lists");
                }
            }
            Err(error) => tracing::error!(%error, "failed to stop the engine"),
        }
        self.pin_lists(&[]);
        self.protection.release("failed to roll back routes");
        self.protection.session_over();
        // Without a session no server is special: Lockdown's segment opens whole.
        if self.protection.programs_withdrawn() {
            self.lan.forget_servers();
            self.restore_lockdown_programs();
        } else if let Err(error) = self.follow_servers_in_lockdown(&[]) {
            tracing::error!(%error, "Lockdown's local network keeps a VPN server's address closed");
        }
        *self
            .shared
            .owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.shared.owner.clear_poison();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.teardown();
    }
}

pub(super) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

fn connection_state_name(state: &ConnectionState) -> &'static str {
    match state {
        ConnectionState::Disconnected => "disconnected",
        ConnectionState::Connecting => "connecting",
        ConnectionState::Connected => "connected",
        ConnectionState::Reconnecting => "reconnecting",
        ConnectionState::Failed { .. } => "failed",
        ConnectionState::FailedProtected { .. } => "failed_protected",
    }
}

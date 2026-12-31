//! The dataplane session (TUN or local proxy) and its outbound-only engine processes.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Instant;

use rosetun_config::{ConnectStage, ExitId, Settings};
use rosetun_dataplane::rules::{RuleEngine, RulePlan};
use rosetun_dataplane::{
    Dataplane, DataplaneConfig, DelayInbound, ExitUpstream, LocalProxyListen, OutboundEndpoints,
    SUBSCRIPTION_PROXY_USER, UpstreamProxy, load_list_files,
};
use rosetun_engines::PROXY_TAG;
use rosetun_engines::workers::{WorkerError, WorkerLauncher, WorkerPlan, WorkerUpdate, Workers};
use rosetun_ipc::{ConnectRequest, ErrorCode, HelperError};
use rosetun_policy::lan::LanAccess;
use rosetun_policy::{ProtectionScope, RoutingPlan};

use super::lockdown::LockdownState;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
))]
use super::native_tun::NativeTun;
use super::{
    NameLookup, ResolvedNodeEndpoints, RunningEngine, Session, StartMode, StartOptions,
    check_cancelled, dns,
    exits::{self, ExtraNodes},
    local_proxy, lockdown, node_with_endpoints, now_unix, protected_endpoints, protection,
};

type ExitTags = Vec<(ExitId, Option<String>)>;
/// Addresses of the extra nodes in request order, `None` for a name without one.
type ExtraEndpoints = Vec<Option<ResolvedNodeEndpoints>>;

pub(super) struct DataplaneSession {
    pub(super) dataplane: Dataplane,
    pub(super) entry: DelayInbound,
    workers: Workers,
    outbounds: OutboundEndpoints,
    pub(super) plan: RoutingPlan,
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    native: Option<NativeTun>,
}

/// How a running session takes a new request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LiveChange {
    /// Only the workers that differ are replaced, and the protection keeps its scope.
    Apply,
    /// Every worker starts anew, and the protection follows the request.
    SoftReconnect,
}

/// What a live change moves the running session to.
struct LiveTarget<'a> {
    kind: LiveChange,
    current: &'a ConnectRequest,
    request: &'a ConnectRequest,
    endpoint: ResolvedNodeEndpoints,
    extra_endpoints: &'a [Option<ResolvedNodeEndpoints>],
    tags: ExitTags,
    lan: LanAccess,
    servers: Vec<IpAddr>,
}

/// What a live change does to the protection, with what its rollback needs.
struct ProtectionChange {
    plan: RoutingPlan,
    scope: Option<ProtectionScope>,
    previous_scope: Option<ProtectionScope>,
    replace_guard: bool,
    replace_lockdown_lan: bool,
    previous_binaries: Vec<PathBuf>,
    next_binaries: Vec<PathBuf>,
}

impl ProtectionChange {
    fn previous_binaries(&self) -> Vec<&Path> {
        self.previous_binaries
            .iter()
            .map(PathBuf::as_path)
            .collect()
    }

    fn next_binaries(&self) -> Vec<&Path> {
        self.next_binaries.iter().map(PathBuf::as_path).collect()
    }

    fn binaries_changed(&self) -> bool {
        self.previous_binaries != self.next_binaries
    }
}

impl DataplaneSession {
    pub(super) fn main_uses_xray(&self) -> bool {
        self.workers.main_uses_xray()
    }

    pub(super) fn exited(&mut self) -> (bool, Option<String>) {
        let xray = self.workers.xray_stopped();
        let singbox = self.workers.singbox_stopped();
        (
            xray,
            if xray {
                Some("Xray stopped".to_owned())
            } else {
                if self.dataplane.running() {
                    singbox.then(|| "sing-box outbound worker stopped".to_owned())
                } else {
                    Some("native tunnel packet worker stopped".to_owned())
                }
            },
        )
    }

    #[cfg(target_os = "linux")]
    pub(super) fn reconcile_dns(&mut self) {
        if let Some(native) = self.native.as_mut() {
            native.reconcile_dns();
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn tunnel_dns_servers(&self) -> Option<Vec<IpAddr>> {
        self.native.as_ref().map(NativeTun::dns_servers)
    }

    pub(super) fn stop(&mut self) -> Result<(), HelperError> {
        self.dataplane.shutdown();
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        if let Some(native) = self.native.as_mut() {
            native.close()?;
        }
        self.workers
            .stop()
            .map_err(|error| HelperError::new(ErrorCode::EngineFailed, error.to_string()))
    }
}

impl Session {
    /// Starts the session in the order that keeps it closed: protection for the prepared
    /// workers' files first, then the adapter and the data plane, the workers, and the
    /// capture of traffic last.
    pub(super) fn start_dataplane(
        &mut self,
        request: &ConnectRequest,
        options: StartOptions,
        tunnel_egress: Option<String>,
    ) -> Result<(), HelperError> {
        let settings = &request.settings;
        let (mode, dns_timeout) = (options.mode, options.dns_timeout);
        let state = lockdown::read(&self.shared.lockdown);
        let tun_mode = super::uses_tun(request);
        let shared_addresses = (self.hooks.shared_proxy_addresses)();
        let listen = self.proxy_listen(settings, &state, &shared_addresses)?;
        let (endpoint, extra_endpoints) =
            self.start_endpoints(request, options, NameLookup::new(state.enabled, false))?;
        let (lan, servers) = self.dataplane_lan(settings, &endpoint, &extra_endpoints);
        self.follow_servers_in_lockdown(&servers)?;
        let shared_proxy = local_proxy::shared_port(settings, &state);
        let scope = self.requested_scope(request, mode, &state, shared_proxy.is_some());
        let plan = RoutingPlan {
            proxy_application: Some(local_proxy::application()?),
            scope: scope.unwrap_or(ProtectionScope::SharedProxy),
            allow_lan: settings.allow_lan,
            lan: lan.clone(),
            lockdown: state.enabled,
            shared_proxy,
        };
        let mut workers = Workers::default();
        let tags = exits::exit_tags(&request.extra_nodes, &extra_endpoints);
        let entry = delay_entry(None, &[], &tags)?;
        let rules = self.dataplane_rules(request, &extra_endpoints, &lan)?;
        let engine = RuleEngine::compile(&rules).map_err(rule_error)?;
        let verbose = verbose_until(settings);
        self.stage(ConnectStage::CheckingEngine)?;
        let mut update = self.prepare_workers(
            request,
            &endpoint,
            &extra_endpoints,
            &workers,
            verbose.is_some(),
            false,
        )?;
        self.protection.permit_binaries(&update.binaries(&workers));
        self.protect_start(scope, mode, tun_mode, &plan)?;
        if let Some(until) = verbose {
            self.gate.open_until(until);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        let mut native = self.open_native_tunnel(request, mode)?;
        let outbounds = outbound_endpoints(&update, &workers, &tags);
        let dataplane = self.launch_dataplane(
            settings.local_proxy.port,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
            ))]
            native.as_ref(),
            engine,
            || DataplaneConfig {
                listen: listen.clone(),
                dns: settings.dns.clone(),
                dns_options: Default::default(),
                rules: rules.clone(),
                outbounds: outbounds.clone(),
                delay: Some(entry.clone()),
                router: Default::default(),
                sniff: Default::default(),
                direct_resolver: None,
            },
        )?;
        self.stage(ConnectStage::StartingEngine)?;
        self.start_workers(settings, &mut update)?;
        update.commit(&mut workers);
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        if let Some(native) = &mut native {
            capture_traffic(
                native,
                settings,
                &lan,
                &servers,
                #[cfg(windows)]
                &workers,
                #[cfg(windows)]
                &plan,
            )?;
        }
        let addr = dataplane.dns_addr();
        let entry = DelayInbound {
            address: dataplane.delay_addr().unwrap_or(entry.address),
            ..entry
        };
        #[cfg(not(test))]
        let server = Some(addr);
        #[cfg(test)]
        let server = self
            .hooks
            .test_local_dns
            .or_else(|| (!tun_mode).then_some(addr));
        self.running = Some(RunningEngine::new(
            DataplaneSession {
                dataplane,
                entry,
                workers,
                outbounds,
                plan,
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
                ))]
                native,
            },
            server,
            tunnel_egress,
            shared_addresses,
        ));
        if server.is_some() {
            self.stage(ConnectStage::CheckingServer)?;
            self.check_live_tunnel(dns_timeout)?;
        }
        self.lan.begin_session(lan, servers);
        if tun_mode && settings.allow_lan {
            self.lan.release_broadcast_route(&settings.tun);
        }
        self.endpoints
            .remember(request, endpoint, &extra_endpoints, tags);
        check_cancelled(&self.shared.cancelled)
    }

    /// Where the local proxy listens; nowhere in a TUN session.
    fn proxy_listen(
        &self,
        settings: &Settings,
        state: &LockdownState,
        shared_addresses: &[IpAddr],
    ) -> Result<LocalProxyListen, HelperError> {
        let listen = local_proxy::listen_for(
            settings,
            local_proxy::sharing_allowed(state),
            shared_addresses,
            &self.shared.cancelled,
        )?;
        Ok(listen.unwrap_or_else(|| LocalProxyListen {
            addresses: if cfg!(test) {
                vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]
            } else {
                Vec::new()
            },
            dns: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        }))
    }

    /// The addresses of the outer server and of the extra nodes: those `options` brings,
    /// else looked up.
    fn start_endpoints(
        &self,
        request: &ConnectRequest,
        options: StartOptions,
        lookup: NameLookup,
    ) -> Result<(ResolvedNodeEndpoints, ExtraEndpoints), HelperError> {
        let outer = request.primary_via.as_ref().unwrap_or(&request.node);
        let endpoint = match options.endpoint {
            Some(endpoint) => endpoint,
            None if options.mode == StartMode::ProtectedReconnect => {
                protected_endpoints(outer, self.endpoints.last())?
            }
            None => self.resolve_node_endpoints(outer, lookup)?,
        };
        let extra_endpoints = options.extra_endpoints.unwrap_or_else(|| {
            exits::start_endpoints(
                &request.extra_nodes,
                options.mode,
                self.endpoints.last_extra(),
                lookup,
            )
        });
        Ok((endpoint, extra_endpoints))
    }

    /// The protection `request` asks for.
    fn requested_scope(
        &self,
        request: &ConnectRequest,
        mode: StartMode,
        state: &LockdownState,
        shares_proxy: bool,
    ) -> Option<ProtectionScope> {
        let tun_mode = super::uses_tun(request);
        #[cfg(test)]
        let tunnel_dns = !tun_mode || self.hooks.test_local_dns.is_some();
        #[cfg(not(test))]
        let tunnel_dns = true;
        protection::protection_scope(
            mode,
            request.settings.kill_switch,
            tunnel_dns,
            state.enabled,
            !tun_mode,
            shares_proxy,
        )
    }

    /// Puts the protection of a new session in place. Only the DNS lock of a fresh TUN
    /// session may be missing: the session then goes on without it and reports the shortfall.
    fn protect_start(
        &mut self,
        scope: Option<ProtectionScope>,
        mode: StartMode,
        tun_mode: bool,
        plan: &RoutingPlan,
    ) -> Result<(), HelperError> {
        let Some(scope) = scope else {
            self.protection.release("failed to remove the DNS lock");
            return Ok(());
        };
        if mode == StartMode::ProtectedReconnect {
            return self.protection.prepare_reconnect(plan);
        }
        match self.protection.install(self.routing.as_mut(), plan) {
            Ok(()) => Ok(()),
            Err(error) if tun_mode && scope == ProtectionScope::DnsOnly => {
                tracing::warn!(
                    %error,
                    "DNS lock is unavailable for native TUN; connecting without it"
                );
                self.protection
                    .record_shortfall(protection::shortfall_of(&error));
                Ok(())
            }
            Err(error) => Err(HelperError::new(
                ErrorCode::RoutingFailed,
                error.to_string(),
            )),
        }
    }

    /// Opens the adapter of a TUN session, publishes its name and permits it in the
    /// protection. Tests have no adapter.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    fn open_native_tunnel(
        &mut self,
        request: &ConnectRequest,
        mode: StartMode,
    ) -> Result<Option<NativeTun>, HelperError> {
        if !super::uses_tun(request) {
            return Ok(None);
        }
        let settings = &request.settings.tun;
        let native = if cfg!(test) {
            None
        } else {
            Some(NativeTun::open(settings)?)
        };
        let actual_name = native
            .as_ref()
            .map_or_else(|| Ok(settings.name.clone()), NativeTun::name)?;
        #[cfg(test)]
        let actual_name = self.hooks.test_tun_name.clone().unwrap_or(actual_name);
        self.shared.set_active_tun(Some(actual_name));
        self.authorize_native_tunnel(settings, mode)?;
        Ok(native)
    }

    /// Starts the data plane on the native adapter when there is one, else on the local
    /// listeners alone.
    fn launch_dataplane(
        &self,
        port: u16,
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        native: Option<&NativeTun>,
        engine: RuleEngine,
        config: impl Fn() -> DataplaneConfig,
    ) -> Result<Dataplane, HelperError> {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        if let Some(native) = native {
            let tunnel = native.tunnel()?;
            let dataplane = Dataplane::start_prepared(config(), Some(tunnel), engine)
                .map_err(super::native_tun::route_error)?;
            #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
            if self.protection.is_active() {
                self.authorize_native_listeners(&dataplane)?;
            }
            return Ok(dataplane);
        }
        // A retry after a busy port compiles the rules again: the first try took the engine.
        let mut engine = Some(engine);
        local_proxy::start(port, &self.shared.cancelled, || match engine.take() {
            Some(engine) => Dataplane::start_prepared(config(), None, engine),
            None => Dataplane::start(config()),
        })
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    fn authorize_native_tunnel(
        &mut self,
        settings: &rosetun_config::TunSettings,
        mode: StartMode,
    ) -> Result<(), HelperError> {
        if !self.protection.is_active() {
            return Ok(());
        }
        let deadline = Instant::now() + super::TUNNEL_READY_TIMEOUT;
        let tun = rosetun_policy::TunnelInterface::try_from(settings)
            .map_err(super::native_tun::route_error)?;
        loop {
            match self.protection.authorize_tunnel(&tun) {
                Ok(()) => return Ok(()),
                Err(error) if error.is_tunnel_not_ready() && Instant::now() < deadline => {
                    super::sleep_cancellable(
                        super::TUNNEL_READY_POLL_INTERVAL,
                        &self.shared.cancelled,
                    )?;
                }
                Err(error)
                    if mode == StartMode::Fresh
                        && self.protection.scope() == Some(ProtectionScope::DnsOnly) =>
                {
                    tracing::warn!(%error, "DNS lock cannot authorize native TUN; connecting without it");
                    self.protection.release("failed to roll back DNS lock");
                    self.protection.record_shortfall(
                        rosetun_config::ProtectionShortfallCode::TunnelNotPermitted,
                    );
                    return Ok(());
                }
                Err(error) => return Err(super::native_tun::route_error(error)),
            }
        }
    }

    pub(super) fn apply_dataplane(
        &mut self,
        current: &ConnectRequest,
        request: &ConnectRequest,
        endpoint: ResolvedNodeEndpoints,
        extra_endpoints: &[Option<ResolvedNodeEndpoints>],
    ) -> Result<(), HelperError> {
        self.change_dataplane(
            LiveChange::Apply,
            current,
            request,
            endpoint,
            extra_endpoints,
        )
    }

    pub(super) fn soft_reconnect_dataplane(
        &mut self,
        current: &ConnectRequest,
        request: &ConnectRequest,
        endpoint: ResolvedNodeEndpoints,
        extra_endpoints: &[Option<ResolvedNodeEndpoints>],
    ) -> Result<(), HelperError> {
        self.change_dataplane(
            LiveChange::SoftReconnect,
            current,
            request,
            endpoint,
            extra_endpoints,
        )
    }

    fn change_dataplane(
        &mut self,
        kind: LiveChange,
        current: &ConnectRequest,
        request: &ConnectRequest,
        endpoint: ResolvedNodeEndpoints,
        extra_endpoints: &[Option<ResolvedNodeEndpoints>],
    ) -> Result<(), HelperError> {
        let tags = exits::exit_tags(&request.extra_nodes, extra_endpoints);
        let (lan, servers) = self.dataplane_lan(&request.settings, &endpoint, extra_endpoints);
        let engine = RuleEngine::compile(&self.dataplane_rules(request, extra_endpoints, &lan)?)
            .map_err(rule_error)?;
        let mut running = self.running.take().ok_or_else(|| {
            HelperError::new(
                ErrorCode::InvalidState,
                "the dataplane session is unavailable",
            )
        })?;
        let result = self.change_running(
            &mut running.session,
            engine,
            LiveTarget {
                kind,
                current,
                request,
                endpoint,
                extra_endpoints,
                tags,
                lan,
                servers,
            },
        );
        self.running = Some(running);
        result
    }

    /// Moves the running session to `target`. The old workers serve until the data plane
    /// has switched; a failure before that puts the protection back and keeps the session.
    fn change_running(
        &mut self,
        live: &mut DataplaneSession,
        engine: RuleEngine,
        target: LiveTarget<'_>,
    ) -> Result<(), HelperError> {
        let settings = &target.request.settings;
        let restart = target.kind == LiveChange::SoftReconnect;
        let entry = delay_entry(Some(&live.entry), self.endpoints.exit_tags(), &target.tags)?;
        let verbose = verbose_until(settings);
        let mut update = self.prepare_workers(
            target.request,
            &target.endpoint,
            target.extra_endpoints,
            &live.workers,
            verbose.is_some(),
            restart,
        )?;
        let change = self.protection_change(live, &update, &target);
        if change.replace_lockdown_lan {
            self.follow_servers_in_lockdown(&target.servers)?;
        }
        self.protection.permit_binaries(&change.next_binaries());
        let outbounds = outbound_endpoints(&update, &live.workers, &target.tags);
        let dns = (restart
            || settings.dns != target.current.settings.dns
            || outbounds.proxy != live.outbounds.proxy)
            .then_some(&settings.dns);
        let switched = self
            .switch_protection(live, &target, &change)
            .and_then(|()| self.start_workers(settings, &mut update))
            .and_then(|()| check_cancelled(&self.shared.cancelled))
            .and_then(|()| {
                live.dataplane
                    .update_session(engine, outbounds.clone(), dns, &entry)
                    .map_err(|error| HelperError::new(ErrorCode::EngineFailed, error.to_string()))
            });
        if let Err(error) = switched {
            // The replacement workers stop before their permits go.
            drop(update);
            self.restore_protection(live, &target, &change);
            return Err(error);
        }
        update.commit(&mut live.workers);
        if restart {
            let closed = live.dataplane.close_proxied_connections();
            tracing::debug!(
                closed,
                "soft reconnect restarted proxy workers and closed proxied flows"
            );
        }
        #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
        if change.binaries_changed()
            && let Some(native) = live.native.as_mut()
        {
            let mut binaries = live.workers.binaries();
            binaries.extend(change.plan.proxy_application.as_deref());
            if let Err(error) = native.permit_workers(&binaries) {
                tracing::error!(code = ?error.code, "failed to retire old native TUN worker permits");
            }
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        if let Some(native) = live.native.as_mut() {
            native.retain_endpoints(&target.servers);
        }
        if let Some(until) = verbose {
            self.gate.open_until(until);
        } else {
            self.gate.close();
        }
        live.entry = entry;
        live.outbounds = outbounds;
        live.plan = change.plan;
        self.lan.begin_session(target.lan, target.servers);
        self.endpoints.remember(
            target.request,
            target.endpoint,
            target.extra_endpoints,
            target.tags,
        );
        Ok(())
    }

    /// What has to change around the running session, before anything does.
    fn protection_change(
        &self,
        live: &DataplaneSession,
        update: &WorkerUpdate,
        target: &LiveTarget<'_>,
    ) -> ProtectionChange {
        let settings = &target.request.settings;
        let state = lockdown::read(&self.shared.lockdown);
        let shared_proxy = local_proxy::shared_port(settings, &state);
        let previous_scope = self.protection.scope();
        let scope = match target.kind {
            LiveChange::Apply => previous_scope,
            LiveChange::SoftReconnect => self.requested_scope(
                target.request,
                StartMode::Fresh,
                &state,
                shared_proxy.is_some(),
            ),
        };
        let plan = RoutingPlan {
            lan: target.lan.clone(),
            lockdown: state.enabled,
            allow_lan: settings.allow_lan,
            scope: scope.unwrap_or(live.plan.scope),
            shared_proxy,
            ..live.plan.clone()
        };
        let owned = |binaries: Vec<&Path>| binaries.into_iter().map(Path::to_path_buf).collect();
        let mut change = ProtectionChange {
            replace_guard: false,
            replace_lockdown_lan: target.servers != self.lan.servers(),
            previous_binaries: owned(live.workers.binaries()),
            next_binaries: owned(update.binaries(&live.workers)),
            previous_scope,
            scope,
            plan,
        };
        change.replace_guard = previous_scope != scope
            || (self.protection.is_active()
                && (change.binaries_changed() || live.plan != change.plan));
        change
    }

    /// Lets the new workers and servers through, next to the old ones, before the workers start.
    fn switch_protection(
        &mut self,
        live: &mut DataplaneSession,
        target: &LiveTarget<'_>,
        change: &ProtectionChange,
    ) -> Result<(), HelperError> {
        if change.replace_guard {
            self.move_guard(
                target.kind,
                change.scope,
                &change.plan,
                target.request,
                live,
            )?;
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        if let Some(native) = live.native.as_mut() {
            native.ensure_endpoints(&target.servers)?;
        }
        #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
        if change.binaries_changed()
            && let Some(native) = live.native.as_mut()
        {
            let mut binaries = change.previous_binaries();
            binaries.extend(
                change
                    .next_binaries()
                    .into_iter()
                    .filter(|path| !change.previous_binaries.iter().any(|old| old == path)),
            );
            binaries.extend(change.plan.proxy_application.as_deref());
            native.permit_workers(&binaries)?;
        }
        Ok(())
    }

    /// Moves the guard of a running session to `plan` and permits the tunnel of `request` in
    /// it. A soft reconnect may also raise a guard or, with no `scope`, take it off; an apply
    /// only changes the one there is.
    fn move_guard(
        &mut self,
        kind: LiveChange,
        scope: Option<ProtectionScope>,
        plan: &RoutingPlan,
        request: &ConnectRequest,
        live: &DataplaneSession,
    ) -> Result<(), HelperError> {
        let active = match kind {
            LiveChange::Apply => {
                self.protection.prepare_reconnect(plan)?;
                true
            }
            LiveChange::SoftReconnect => self
                .protection
                .sync_live_protection(self.routing.as_mut(), scope.map(|_| plan))?,
        };
        if active {
            self.authorize_native_after_apply(request, &live.dataplane)?;
        }
        Ok(())
    }

    /// Puts back what a failed change did to the protection. A step that fails is logged and
    /// the rest still run.
    fn restore_protection(
        &mut self,
        live: &mut DataplaneSession,
        target: &LiveTarget<'_>,
        change: &ProtectionChange,
    ) {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        if let Some(native) = live.native.as_mut() {
            native.retain_endpoints(self.lan.servers());
        }
        let previous_binaries = change.previous_binaries();
        #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
        if change.binaries_changed()
            && let Some(native) = live.native.as_mut()
        {
            let mut binaries = previous_binaries.clone();
            binaries.extend(change.plan.proxy_application.as_deref());
            if let Err(error) = native.permit_workers(&binaries) {
                tracing::error!(code = ?error.code, "failed to restore the native TUN worker permits");
            }
        }
        self.protection.permit_binaries(&previous_binaries);
        if change.replace_guard {
            let plan = RoutingPlan {
                lan: self.lan.access().clone(),
                allow_lan: target.current.settings.allow_lan,
                scope: change.previous_scope.unwrap_or(live.plan.scope),
                ..live.plan.clone()
            };
            let scope = change.previous_scope;
            if let Err(error) = self.move_guard(target.kind, scope, &plan, target.current, live) {
                tracing::error!(code = ?error.code, "failed to restore the previous session protection");
            }
        }
        if change.replace_lockdown_lan {
            let previous_servers = self.lan.servers().to_vec();
            if let Err(error) = self.follow_servers_in_lockdown(&previous_servers) {
                tracing::error!(code = ?error.code, "failed to restore the previous Lockdown network");
            }
        }
    }

    fn authorize_native_after_apply(
        &self,
        request: &ConnectRequest,
        _dataplane: &Dataplane,
    ) -> Result<(), HelperError> {
        if super::uses_tun(request) {
            let error = |error: rosetun_policy::RoutingError| {
                HelperError::new(ErrorCode::RoutingFailed, error.to_string())
            };
            let tunnel =
                rosetun_policy::TunnelInterface::try_from(&request.settings.tun).map_err(error)?;
            self.protection.authorize_tunnel(&tunnel).map_err(error)?;
            #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
            if !cfg!(test) {
                self.authorize_native_listeners(_dataplane)?;
            }
        }
        Ok(())
    }

    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) fn authorize_native_listeners(
        &self,
        dataplane: &Dataplane,
    ) -> Result<(), HelperError> {
        let guard = self.protection.routing().ok_or_else(|| {
            super::native_tun::route_error("missing routing guard for native listeners")
        })?;
        let listeners = dataplane
            .native_redirects()
            .iter()
            .map(|redirect| (redirect.peer, redirect.listener.port()))
            .collect::<Vec<_>>();
        let application = local_proxy::application()?;
        guard
            .lock()
            .map_err(|_| super::native_tun::route_error("routing guard is poisoned"))?
            .authorize_native_listeners(&application, &listeners)
            .map_err(super::native_tun::route_error)
    }

    fn dataplane_rules(
        &self,
        request: &ConnectRequest,
        endpoints: &[Option<ResolvedNodeEndpoints>],
        lan: &LanAccess,
    ) -> Result<RulePlan, HelperError> {
        let effective = request.effective_rule_set();
        let extra = ExtraNodes::new(&request.extra_nodes, endpoints, &effective);
        let lists = if request.lists.is_empty() {
            Vec::new()
        } else {
            let store = self.shared.lists.as_ref().ok_or_else(|| {
                HelperError::new(ErrorCode::ListMissing, "list storage is unavailable")
            })?;
            let paths = {
                let mut store = store.lock().map_err(|_| {
                    HelperError::new(ErrorCode::Internal, "list storage is unavailable")
                })?;
                request
                    .lists
                    .iter()
                    .map(|reference| store.reverify_path(reference))
                    .collect::<Result<Vec<_>, _>>()?
            };
            let files = request
                .lists
                .iter()
                .cloned()
                .zip(paths.iter().map(PathBuf::as_path))
                .collect::<Vec<_>>();
            load_list_files(&files)
                .map_err(|error| HelperError::new(ErrorCode::UnsupportedRules, error.to_string()))?
        };
        Ok(RulePlan {
            rules: extra.rules(&effective).clone(),
            temporary_count: request.temporary_rules.len(),
            allow_lan: request.settings.allow_lan,
            lan_segment: lan.segment.route_networks(),
            lan_servers: lan.servers.clone(),
            private_networks: request.settings.private_networks,
            exits: request
                .extra_nodes
                .iter()
                .map(|entry| entry.exit.clone())
                .collect(),
            lists,
        })
    }

    fn prepare_workers(
        &self,
        request: &ConnectRequest,
        endpoint: &ResolvedNodeEndpoints,
        endpoints: &[Option<ResolvedNodeEndpoints>],
        previous: &Workers,
        verbose: bool,
        force_restart: bool,
    ) -> Result<WorkerUpdate, HelperError> {
        let settings = &request.settings;
        let (main, primary_via) = match &request.primary_via {
            Some(via) => (
                request.node.clone(),
                Some(node_with_endpoints(via, endpoint)),
            ),
            None => (node_with_endpoints(&request.node, endpoint), None),
        };
        let rules = request.effective_rule_set();
        let extra = ExtraNodes::new(&request.extra_nodes, endpoints, &rules);
        let extra = extra.slots();
        self.worker_launcher()
            .prepare(
                previous,
                &WorkerPlan {
                    main: &main,
                    primary_via: primary_via.as_ref(),
                    extra: &extra,
                    settings,
                    verbose,
                    force_restart,
                },
            )
            .map_err(worker_error)
    }

    /// Runs the prepared workers. Their binaries are permitted by now.
    fn start_workers(
        &mut self,
        settings: &Settings,
        update: &mut WorkerUpdate,
    ) -> Result<(), HelperError> {
        let mut cold_start = self.cold_start;
        let result = self.worker_launcher().start(
            settings,
            update,
            &self.gate.deadline(),
            &mut cold_start,
            &self.shared.cancelled,
        );
        self.cold_start = cold_start;
        result.map_err(worker_error)
    }

    fn worker_launcher(&self) -> WorkerLauncher<'_> {
        WorkerLauncher {
            engines: &self.shared.engines,
        }
    }

    fn dataplane_lan(
        &self,
        settings: &Settings,
        endpoint: &ResolvedNodeEndpoints,
        extra: &[Option<ResolvedNodeEndpoints>],
    ) -> (LanAccess, Vec<IpAddr>) {
        let mut servers = Vec::new();
        endpoint.push_unique_ips(&mut servers);
        for resolved in extra.iter().flatten() {
            resolved.push_unique_ips(&mut servers);
        }
        (self.lan.access_for(settings, &servers), servers)
    }

    pub(super) fn delay_entry(&self) -> Option<&DelayInbound> {
        self.running.as_ref().map(|running| &running.session.entry)
    }

    pub(super) fn check_dataplane_dns(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<(), HelperError> {
        let server = self
            .tunnel_dns()
            .ok_or_else(|| HelperError::new(ErrorCode::DnsTimeout, "tunnel DNS is unavailable"))?;
        let running = self.running.as_mut().ok_or_else(|| {
            HelperError::new(
                ErrorCode::EngineFailed,
                "the dataplane session is unavailable",
            )
        })?;
        dns::check_cancellable(
            server,
            self.timing.dns_timeout.min(timeout),
            self.timing.dns_attempt_timeout.min(timeout),
            || {
                Ok((
                    running.is_alive(),
                    running.session.workers.outbound_failures(),
                ))
            },
            || {
                self.shared
                    .cancelled
                    .load(std::sync::atomic::Ordering::Acquire)
            },
        )
    }
}

/// Sends the system's traffic into the adapter. The servers and, on Windows, the workers
/// stay outside it.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn capture_traffic(
    native: &mut NativeTun,
    settings: &Settings,
    lan: &LanAccess,
    servers: &[IpAddr],
    #[cfg(windows)] workers: &Workers,
    #[cfg(windows)] plan: &RoutingPlan,
) -> Result<(), HelperError> {
    let bypass = if settings.allow_lan {
        lan.segment.route_networks()
    } else {
        Vec::new()
    };
    #[cfg(windows)]
    {
        let mut binaries = workers.binaries();
        binaries.extend(plan.proxy_application.as_deref());
        native.capture(&bypass, servers, settings.tun.auto_route, &binaries)
    }
    #[cfg(not(windows))]
    native.capture(&bypass, servers, settings.tun.auto_route)
}

/// The end of the detailed log the user asked for, if it is still ahead.
fn verbose_until(settings: &Settings) -> Option<u64> {
    settings
        .verbose_log_until
        .filter(|until| now_unix() < *until)
}

fn delay_entry(
    old: Option<&DelayInbound>,
    previous: &[(ExitId, Option<String>)],
    tags: &ExitTags,
) -> Result<DelayInbound, HelperError> {
    let mut entry = DelayInbound::local(
        std::iter::once(PROXY_TAG.to_owned())
            .chain(tags.iter().filter_map(|(_, tag)| tag.clone()))
            .chain([SUBSCRIPTION_PROXY_USER.to_owned()]),
    )
    .map_err(|_| {
        HelperError::new(
            ErrorCode::EngineFailed,
            "cannot create proxy entry credentials",
        )
    })?;
    if let Some(old) = old {
        entry.address = old.address;
        for account in &mut entry.accounts {
            let same_exit = tags.iter().any(|(exit, tag)| {
                tag.as_ref() == Some(&account.tag)
                    && previous
                        .iter()
                        .any(|(old_exit, old_tag)| exit == old_exit && tag == old_tag)
            });
            if (same_exit || matches!(account.tag.as_str(), PROXY_TAG | SUBSCRIPTION_PROXY_USER))
                && let Some(old) = old.accounts.iter().find(|old| old.tag == account.tag)
            {
                account.password.clone_from(&old.password);
            }
        }
    } else {
        entry.address.set_port(0);
    }
    Ok(entry)
}

fn outbound_endpoints(
    update: &WorkerUpdate,
    previous: &Workers,
    tags: &ExitTags,
) -> OutboundEndpoints {
    let upstream = |tag: &str| {
        update
            .endpoint(previous, tag)
            .map(|endpoint| UpstreamProxy {
                address: endpoint.address(),
                username: endpoint.username().to_owned(),
                password: endpoint.password().to_owned(),
            })
    };
    OutboundEndpoints {
        proxy: upstream(PROXY_TAG),
        exits: tags
            .iter()
            .filter_map(|(exit, tag)| {
                let tag = tag.as_ref()?;
                Some(ExitUpstream {
                    exit: exit.clone(),
                    tag: tag.clone(),
                    upstream: upstream(tag)?,
                })
            })
            .collect(),
    }
}

pub(super) fn worker_error(error: WorkerError) -> HelperError {
    let code = match &error {
        WorkerError::Cancelled => ErrorCode::Cancelled,
        WorkerError::Engine(_) => ErrorCode::EngineFailed,
        WorkerError::Xray(_) => ErrorCode::XrayStartFailed,
    };
    HelperError::new(code, error.to_string())
}

fn rule_error(error: rosetun_dataplane::rules::RulesError) -> HelperError {
    HelperError::new(ErrorCode::UnsupportedRules, error.to_string())
}

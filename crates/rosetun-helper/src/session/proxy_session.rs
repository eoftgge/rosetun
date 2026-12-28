//! The local proxy and its outbound-only engine processes.

use std::path::PathBuf;
use std::time::Instant;

use rosetun_config::{ConnectStage, ExitId, Settings};
use rosetun_dataplane::rules::{RuleEngine, RulePlan};
use rosetun_dataplane::{
    Dataplane, DataplaneConfig, DelayInbound, ExitUpstream, OutboundEndpoints,
    SUBSCRIPTION_PROXY_USER, UpstreamProxy, load_list_files,
};
use rosetun_engines::PROXY_TAG;
use rosetun_engines::workers::{WorkerError, WorkerLauncher, WorkerPlan, WorkerUpdate, Workers};
use rosetun_ipc::{ConnectRequest, ErrorCode, HelperError};
use rosetun_policy::RoutingPlan;
use rosetun_policy::lan::LanAccess;

use super::{
    NameLookup, ResolvedNodeEndpoints, Session, StartMode, StartOptions, check_cancelled, dns,
    exits::{self, ExtraNodes},
    lan, local_proxy, lockdown, node_with_endpoints, now_unix, protected_endpoints, protection,
};

type ExitTags = Vec<(ExitId, Option<String>)>;

pub(super) struct ProxySession {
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
    native: Option<super::native_tun::NativeTun>,
}

impl ProxySession {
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
    pub(super) fn tunnel_dns_servers(&self) -> Option<Vec<std::net::IpAddr>> {
        self.native
            .as_ref()
            .map(super::native_tun::NativeTun::dns_servers)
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
    pub(super) fn start_proxy(
        &mut self,
        request: &ConnectRequest,
        options: StartOptions,
    ) -> Result<(), HelperError> {
        let settings = &request.settings;
        let state = lockdown::read(&self.shared.lockdown);
        let native_requested = super::native_tun_requested(request);
        let shared_addresses = (self.hooks.shared_proxy_addresses)();
        let listener = local_proxy::listen_for(
            settings,
            local_proxy::sharing_allowed(&state),
            &shared_addresses,
            &self.shared.cancelled,
        )?;
        let listen = match listener {
            Some(listen) => listen,
            None if native_requested => rosetun_dataplane::LocalProxyListen {
                addresses: if cfg!(test) {
                    vec![std::net::SocketAddr::from((
                        std::net::Ipv4Addr::LOCALHOST,
                        0,
                    ))]
                } else {
                    Vec::new()
                },
                dns: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            },
            None => {
                return Err(HelperError::new(
                    ErrorCode::InvalidState,
                    "local proxy listener is unavailable",
                ));
            }
        };
        let lookup = NameLookup::new(state.enabled, false);
        let outer = request.primary_via.as_ref().unwrap_or(&request.node);
        let endpoint = match options.endpoint {
            Some(endpoint) => endpoint,
            None if options.mode == StartMode::ProtectedReconnect => {
                protected_endpoints(outer, self.endpoints.last.as_ref())?
            }
            None => self.resolve_node_endpoints(outer, lookup)?,
        };
        let extra_endpoints = options.extra_endpoints.unwrap_or_else(|| {
            exits::start_endpoints(
                &request.extra_nodes,
                options.mode,
                &self.endpoints.last_extra,
                lookup,
            )
        });
        let (lan, servers) = self.proxy_lan(settings, &endpoint, &extra_endpoints);
        self.follow_servers_in_lockdown(&servers)?;
        let shared_proxy = local_proxy::shared_port(settings, &state);
        #[cfg(test)]
        let test_dns = self.hooks.test_local_dns;
        #[cfg(test)]
        let tunnel_dns = !native_requested || test_dns.is_some();
        #[cfg(not(test))]
        let tunnel_dns = true;
        let scope = protection::protection_scope(
            options.mode,
            settings.kill_switch,
            tunnel_dns,
            state.enabled,
            !native_requested,
            shared_proxy.is_some(),
        );
        let plan = RoutingPlan {
            proxy_application: Some(local_proxy::application()?),
            scope: scope.unwrap_or(rosetun_policy::ProtectionScope::SharedProxy),
            allow_lan: settings.allow_lan,
            lan: lan.clone(),
            lockdown: state.enabled,
            shared_proxy,
        };
        let mut workers = Workers::default();
        let tags = exits::exit_tags(&request.extra_nodes, &extra_endpoints);
        let entry = delay_entry(None, &[], &tags)?;
        let rules = self.proxy_rules(request, &extra_endpoints, &lan)?;
        let mut engine = Some(RuleEngine::compile(&rules).map_err(rule_error)?);
        let verbose = settings
            .verbose_log_until
            .filter(|until| now_unix() < *until);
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
        match (scope, options.mode) {
            (Some(_), StartMode::ProtectedReconnect) => self.protection.prepare_reconnect(&plan)?,
            (Some(requested_scope), StartMode::Fresh) => {
                match self.protection.install(self.routing.as_mut(), &plan) {
                    Ok(()) => {}
                    Err(error)
                        if native_requested
                            && requested_scope == rosetun_policy::ProtectionScope::DnsOnly =>
                    {
                        tracing::warn!(
                            %error,
                            "DNS lock is unavailable for native TUN; connecting without it"
                        );
                        self.protection
                            .record_shortfall(protection::shortfall_of(&error));
                    }
                    Err(error) => {
                        return Err(HelperError::new(
                            ErrorCode::RoutingFailed,
                            error.to_string(),
                        ));
                    }
                }
            }
            (None, _) => self.protection.release("failed to remove the DNS lock"),
        }
        if let Some(until) = verbose {
            self.gate.open_until(until);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        let mut native = if native_requested && !cfg!(test) {
            Some(super::native_tun::NativeTun::open(&settings.tun)?)
        } else {
            None
        };
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        if native_requested {
            let actual_name = native.as_ref().map_or_else(
                || Ok(settings.tun.name.clone()),
                super::native_tun::NativeTun::name,
            )?;
            #[cfg(test)]
            let actual_name = self.hooks.test_tun_name.clone().unwrap_or(actual_name);
            self.shared.set_active_tun(Some(actual_name));
            self.authorize_native_tunnel(&settings.tun, options.mode)?;
        }
        let outbounds = outbound_endpoints(&update, &workers, &tags);
        let config = || DataplaneConfig {
            listen: listen.clone(),
            dns: settings.dns.clone(),
            dns_options: Default::default(),
            rules: rules.clone(),
            outbounds: outbounds.clone(),
            delay: Some(entry.clone()),
            router: Default::default(),
            sniff: Default::default(),
            direct_resolver: None,
        };
        let mut start = |tunnel| match engine.take() {
            Some(engine) => Dataplane::start_prepared(config(), tunnel, engine),
            None => Dataplane::start(config()),
        };
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        let dataplane = if let Some(native) = &native {
            let dataplane =
                start(Some(native.tunnel()?)).map_err(super::native_tun::route_error)?;
            #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
            if self.protection.is_active() {
                self.authorize_native_listeners(&dataplane)?;
            }
            dataplane
        } else {
            local_proxy::start(settings.local_proxy.port, &self.shared.cancelled, || {
                start(None)
            })?
        };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        )))]
        let dataplane =
            local_proxy::start(settings.local_proxy.port, &self.shared.cancelled, || {
                start(None)
            })?;
        self.stage(ConnectStage::StartingEngine)?;
        self.start_workers(settings, &mut update)?;
        update.commit(&mut workers);
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
        ))]
        if let Some(native) = &mut native {
            let bypass = if settings.allow_lan {
                lan.segment.route_networks()
            } else {
                Vec::new()
            };
            #[cfg(windows)]
            {
                let mut binaries = workers.binaries();
                binaries.extend(plan.proxy_application.as_deref());
                native.capture(&bypass, &servers, settings.tun.auto_route, &binaries)?;
            }
            #[cfg(not(windows))]
            native.capture(&bypass, &servers, settings.tun.auto_route)?;
        }
        let addr = dataplane.dns_addr();
        let entry = DelayInbound {
            address: dataplane.delay_addr().unwrap_or(entry.address),
            ..entry
        };
        self.running.proxy = Some(ProxySession {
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
        });
        #[cfg(not(test))]
        let server = Some(addr);
        #[cfg(test)]
        let server = test_dns.or_else(|| (!native_requested).then_some(addr));
        self.running.tunnel_dns = server;
        if server.is_some() {
            self.stage(ConnectStage::CheckingServer)?;
            self.check_live_tunnel(options.dns_timeout)?;
        }
        self.lan.begin_session(lan, servers);
        if native_requested && settings.allow_lan {
            self.lan.release_broadcast_route(&settings.tun);
        }
        self.running.shared_addresses = shared_addresses;
        self.running.shared_address_watch = lan::LanWatch::default();
        self.remember_proxy_endpoints(request, endpoint, &extra_endpoints, tags);
        check_cancelled(&self.shared.cancelled)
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
                        && self.protection.scope()
                            == Some(rosetun_policy::ProtectionScope::DnsOnly) =>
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

    pub(super) fn has_proxy_session(&self) -> bool {
        self.running.proxy.is_some()
    }

    pub(super) fn apply_proxy(
        &mut self,
        current: &ConnectRequest,
        request: &ConnectRequest,
        endpoint: ResolvedNodeEndpoints,
        extra_endpoints: &[Option<ResolvedNodeEndpoints>],
    ) -> Result<(), HelperError> {
        self.apply_proxy_inner(current, request, endpoint, extra_endpoints, false, false)
    }

    pub(super) fn soft_reconnect_proxy(
        &mut self,
        current: &ConnectRequest,
        request: &ConnectRequest,
        endpoint: ResolvedNodeEndpoints,
        extra_endpoints: &[Option<ResolvedNodeEndpoints>],
    ) -> Result<(), HelperError> {
        self.apply_proxy_inner(current, request, endpoint, extra_endpoints, true, true)
    }

    fn apply_proxy_inner(
        &mut self,
        current: &ConnectRequest,
        request: &ConnectRequest,
        endpoint: ResolvedNodeEndpoints,
        extra_endpoints: &[Option<ResolvedNodeEndpoints>],
        force_restart_workers: bool,
        sync_protection: bool,
    ) -> Result<(), HelperError> {
        let tags = exits::exit_tags(&request.extra_nodes, extra_endpoints);
        let (lan, servers) = self.proxy_lan(&request.settings, &endpoint, extra_endpoints);
        let engine = RuleEngine::compile(&self.proxy_rules(request, extra_endpoints, &lan)?)
            .map_err(rule_error)?;
        let mut proxy = self.running.proxy.take().ok_or_else(|| {
            HelperError::new(ErrorCode::InvalidState, "the local proxy is unavailable")
        })?;
        let result = (|| {
            let entry = delay_entry(Some(&proxy.entry), &self.endpoints.exit_tags, &tags)?;
            let verbose = request
                .settings
                .verbose_log_until
                .filter(|until| now_unix() < *until);
            let mut update = self.prepare_workers(
                request,
                &endpoint,
                extra_endpoints,
                &proxy.workers,
                verbose.is_some(),
                force_restart_workers,
            )?;
            let state = lockdown::read(&self.shared.lockdown);
            let shared_proxy = local_proxy::shared_port(&request.settings, &state);
            let native_requested = super::native_tun_requested(request);
            let previous_scope = self.protection.scope();
            let desired_scope = if sync_protection {
                #[cfg(test)]
                let tunnel_dns = !native_requested || self.hooks.test_local_dns.is_some();
                #[cfg(not(test))]
                let tunnel_dns = true;
                protection::protection_scope(
                    StartMode::Fresh,
                    request.settings.kill_switch,
                    tunnel_dns,
                    state.enabled,
                    !native_requested,
                    shared_proxy.is_some(),
                )
            } else {
                previous_scope
            };
            let plan = RoutingPlan {
                lan: lan.clone(),
                lockdown: state.enabled,
                allow_lan: request.settings.allow_lan,
                scope: desired_scope.unwrap_or(proxy.plan.scope),
                shared_proxy,
                ..proxy.plan.clone()
            };
            let previous_binaries = proxy.workers.binaries();
            let next_binaries = update.binaries(&proxy.workers);
            let binaries_changed = previous_binaries != next_binaries;
            let scope_changed = sync_protection && previous_scope != desired_scope;
            let replace_guard = scope_changed
                || (self.protection.is_active() && (binaries_changed || proxy.plan != plan));
            let replace_lockdown_lan = servers != self.lan.servers();
            if replace_lockdown_lan {
                self.follow_servers_in_lockdown(&servers)?;
            }
            self.protection.permit_binaries(&next_binaries);
            let outbounds = outbound_endpoints(&update, &proxy.workers, &tags);
            let result = (|| {
                if replace_guard {
                    if sync_protection {
                        let target_plan = desired_scope.map(|_| &plan);
                        if self
                            .protection
                            .sync_live_protection(self.routing.as_mut(), target_plan)?
                        {
                            self.authorize_native_after_apply(request, &proxy.dataplane)?;
                        }
                    } else {
                        self.protection.prepare_reconnect(&plan)?;
                        self.authorize_native_after_apply(request, &proxy.dataplane)?;
                    }
                }
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
                ))]
                if let Some(native) = proxy.native.as_mut() {
                    native.ensure_endpoints(&servers)?;
                }
                #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
                if binaries_changed && let Some(native) = proxy.native.as_mut() {
                    let mut binaries = previous_binaries.clone();
                    binaries.extend(
                        update
                            .binaries(&proxy.workers)
                            .iter()
                            .copied()
                            .filter(|path| !previous_binaries.contains(path)),
                    );
                    binaries.extend(plan.proxy_application.as_deref());
                    native.permit_workers(&binaries)?;
                }
                self.start_workers(&request.settings, &mut update)?;
                check_cancelled(&self.shared.cancelled)?;
                let dns = (force_restart_workers
                    || request.settings.dns != current.settings.dns
                    || outbounds.proxy != proxy.outbounds.proxy)
                    .then_some(&request.settings.dns);
                proxy
                    .dataplane
                    .update_session(engine, outbounds.clone(), dns, &entry)
                    .map_err(|error| {
                        HelperError::new(ErrorCode::EngineFailed, error.to_string())
                    })?;
                Ok(())
            })();
            if let Err(error) = result {
                drop(update);
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
                ))]
                if let Some(native) = proxy.native.as_mut() {
                    native.retain_endpoints(self.lan.servers());
                }
                #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
                if binaries_changed && let Some(native) = proxy.native.as_mut() {
                    let mut binaries = previous_binaries.clone();
                    binaries.extend(plan.proxy_application.as_deref());
                    if let Err(error) = native.permit_workers(&binaries) {
                        tracing::error!(code = ?error.code, "failed to restore the native TUN worker permits");
                    }
                }
                self.protection.permit_binaries(&previous_binaries);
                if replace_guard {
                    let restore_plan = RoutingPlan {
                        lan: self.lan.access().clone(),
                        allow_lan: current.settings.allow_lan,
                        scope: previous_scope.unwrap_or(proxy.plan.scope),
                        ..proxy.plan.clone()
                    };
                    let restore = if sync_protection {
                        self.protection
                            .sync_live_protection(
                                self.routing.as_mut(),
                                previous_scope.map(|_| &restore_plan),
                            )
                            .and_then(|active| {
                                if active {
                                    self.authorize_native_after_apply(current, &proxy.dataplane)
                                } else {
                                    Ok(())
                                }
                            })
                    } else {
                        self.protection
                            .prepare_reconnect(&restore_plan)
                            .and_then(|()| {
                                self.authorize_native_after_apply(current, &proxy.dataplane)
                            })
                    };
                    if let Err(restore) = restore {
                        tracing::error!(code = ?restore.code, "failed to restore the previous proxy protection");
                    }
                }
                if replace_lockdown_lan {
                    let previous_servers = self.lan.servers().to_vec();
                    if let Err(restore) = self.follow_servers_in_lockdown(&previous_servers) {
                        tracing::error!(code = ?restore.code, "failed to restore the previous Lockdown network");
                    }
                }
                return Err(error);
            }
            update.commit(&mut proxy.workers);
            if force_restart_workers {
                let closed = proxy.dataplane.close_proxied_connections();
                tracing::debug!(
                    closed,
                    "soft reconnect restarted proxy workers and closed proxied flows"
                );
            }
            #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
            if binaries_changed && let Some(native) = proxy.native.as_mut() {
                let mut binaries = proxy.workers.binaries();
                binaries.extend(plan.proxy_application.as_deref());
                if let Err(error) = native.permit_workers(&binaries) {
                    tracing::error!(code = ?error.code, "failed to retire old native TUN worker permits");
                }
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))
            ))]
            if let Some(native) = proxy.native.as_mut() {
                native.retain_endpoints(&servers);
            }
            if let Some(until) = verbose {
                self.gate.open_until(until);
            } else {
                self.gate.close();
            }
            proxy.entry = entry;
            proxy.outbounds = outbounds;
            proxy.plan = plan;
            self.lan.begin_session(lan, servers);
            self.remember_proxy_endpoints(request, endpoint, extra_endpoints, tags);
            Ok(())
        })();
        self.running.proxy = Some(proxy);
        result
    }

    fn authorize_native_after_apply(
        &self,
        request: &ConnectRequest,
        _dataplane: &Dataplane,
    ) -> Result<(), HelperError> {
        if super::native_tun_requested(request) {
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

    fn proxy_rules(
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
                    .map(|reference| store.verified_path_for_staging(reference))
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
            xray: self.shared.xray.as_deref(),
        }
    }

    fn proxy_lan(
        &self,
        settings: &Settings,
        endpoint: &ResolvedNodeEndpoints,
        extra: &[Option<ResolvedNodeEndpoints>],
    ) -> (LanAccess, Vec<std::net::IpAddr>) {
        let mut servers = Vec::new();
        endpoint.push_unique_ips(&mut servers);
        for resolved in extra.iter().flatten() {
            resolved.push_unique_ips(&mut servers);
        }
        (self.lan.access_for(settings, &servers), servers)
    }

    fn remember_proxy_endpoints(
        &mut self,
        request: &ConnectRequest,
        endpoint: ResolvedNodeEndpoints,
        extra: &[Option<ResolvedNodeEndpoints>],
        tags: ExitTags,
    ) {
        let outer = request.primary_via.as_ref().unwrap_or(&request.node);
        self.endpoints.last = Some(endpoint.into_successful(&outer.server));
        exits::remember(&mut self.endpoints.last_extra, &request.extra_nodes, extra);
        self.endpoints.exit_tags = tags;
    }

    pub(super) fn delay_entry(&self) -> Option<&DelayInbound> {
        self.running.proxy.as_ref().map(|proxy| &proxy.entry)
    }

    pub(super) fn check_proxy_dns(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<(), HelperError> {
        let server = self.running.tunnel_dns.ok_or_else(|| {
            HelperError::new(ErrorCode::DnsTimeout, "local proxy DNS is unavailable")
        })?;
        let proxy = self.running.proxy.as_mut().ok_or_else(|| {
            HelperError::new(ErrorCode::EngineFailed, "local proxy is unavailable")
        })?;
        dns::check_cancellable(
            server,
            self.timing.dns_timeout.min(timeout),
            self.timing.dns_attempt_timeout.min(timeout),
            None,
            || {
                Ok((
                    proxy.exited().1.is_none(),
                    proxy.workers.outbound_failures(),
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

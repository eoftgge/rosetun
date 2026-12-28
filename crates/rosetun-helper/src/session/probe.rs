use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use rosetun_config::{ConnectionState, DelayMode, EngineKind, Node, Outbound, uses_xray};
use rosetun_dataplane::DelayInbound;
use rosetun_engines::workers::{PreparedProbe, ProbeNode, ProbePlan};
use rosetun_engines::{EngineBackend, PROBE_TIMEOUT, PROBE_URLS, UrlTestTarget};
use rosetun_ipc::{
    ErrorCode, ExitDelay, ExitOutcome, HelperError, MAX_PROBE_NODES, ProbeOutcome, ProbeRequest,
    ProbeResult, TunnelDelays,
};
use rosetun_policy::RoutingGuard;

use super::proxy_session::worker_error;
use super::repeated::repeated_delay_any;
use super::{
    Acquired, Caller, Helper, NameLookup, ResolvedNodeEndpoints, SESSION_WAIT, SessionHolder,
    SuccessfulEndpoint, lockdown, node_with_endpoint, normalize_server, resolve_quiet,
    select_endpoint, validate_tun_name,
};

struct ProbeItem {
    result_index: usize,
    is_primary: bool,
    force_xray: bool,
    tag: String,
    node: Node,
}

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
const APPLY_DNS_SLOT_POLL: Duration = Duration::from_millis(25);
pub(super) const RESOLVE_WORKERS: usize = 8;
const URL_TEST_WORKERS: usize = 16;
static DNS_WORKERS: AtomicUsize = AtomicUsize::new(0);
static APPLY_DNS_WORKER: AtomicBool = AtomicBool::new(false);

pub(super) struct DnsWorkerSlot;

impl DnsWorkerSlot {
    pub(super) fn acquire() -> Option<Self> {
        DNS_WORKERS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < RESOLVE_WORKERS).then_some(count + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for DnsWorkerSlot {
    fn drop(&mut self) {
        DNS_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) struct ApplyDnsWorkerSlot;

impl ApplyDnsWorkerSlot {
    pub(super) fn acquire() -> Option<Self> {
        APPLY_DNS_WORKER
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for ApplyDnsWorkerSlot {
    fn drop(&mut self) {
        APPLY_DNS_WORKER.store(false, Ordering::Release);
    }
}

struct ProbeBinaryPermit {
    routing: Arc<std::sync::Mutex<RoutingGuard>>,
    binary: PathBuf,
}

impl ProbeBinaryPermit {
    fn new(
        routing: Arc<std::sync::Mutex<RoutingGuard>>,
        binary: &Path,
    ) -> Result<Self, HelperError> {
        routing
            .lock()
            .map_err(|_| HelperError::new(ErrorCode::RoutingFailed, "routing guard is poisoned"))?
            .permit_probe_binary(binary)
            .map_err(|error| HelperError::new(ErrorCode::RoutingFailed, error.to_string()))?;
        Ok(Self {
            routing,
            binary: binary.to_owned(),
        })
    }
}

impl Drop for ProbeBinaryPermit {
    fn drop(&mut self) {
        let mut guard = self
            .routing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(error) = guard.remove_probe_binary(&self.binary) {
            tracing::error!(%error, "failed to remove temporary Xray probe authorization");
        }
    }
}

impl Helper {
    pub(crate) fn subscription_proxy_as(
        &self,
        caller: &Caller,
    ) -> Result<Option<rosetun_ipc::SubscriptionProxy>, HelperError> {
        let session = self.session_for(SessionHolder::Probe)?;
        let state = self.with_status(|status| status.state.clone());
        if matches!(
            state,
            ConnectionState::Disconnected | ConnectionState::Failed { .. }
        ) {
            return Ok(None);
        }
        let owner = self.shared.owner.lock().map_err(|_| {
            HelperError::new(ErrorCode::AccessDenied, "session ownership is unavailable")
        })?;
        if owner.as_ref() != Some(&caller.account) {
            return Err(HelperError::new(
                ErrorCode::AccessDenied,
                "only the session owner may read the subscription proxy",
            ));
        }
        if state != ConnectionState::Connected {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "the subscription proxy is not connected",
            ));
        }
        let entry = session.delay_entry();
        let proxy = entry.and_then(|entry| {
            entry
                .accounts
                .iter()
                .find(|account| account.tag == rosetun_dataplane::SUBSCRIPTION_PROXY_USER)
                .map(|account| rosetun_ipc::SubscriptionProxy {
                    port: entry.address.port(),
                    username: account.tag.clone(),
                    password: account.password.clone(),
                })
        });
        proxy.map(Some).ok_or_else(|| {
            HelperError::new(
                ErrorCode::EngineFailed,
                "the subscription proxy is unavailable",
            )
        })
    }

    pub fn probe_nodes(&self, request: &ProbeRequest) -> Result<Vec<ProbeResult>, HelperError> {
        let _guard = match self.probe.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => {
                return Err(HelperError::new(
                    ErrorCode::Busy,
                    "another server check is in progress",
                ));
            }
            Err(TryLockError::Poisoned(_)) => {
                return Err(HelperError::new(
                    ErrorCode::Internal,
                    "server check state poisoned by an earlier panic",
                ));
            }
        };
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "helper is shutting down",
            ));
        }
        if request.nodes.is_empty() || request.nodes.len() > MAX_PROBE_NODES {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "server check requires between 1 and 256 nodes",
            ));
        }
        validate_tun_name(&request.settings.tun.name)?;
        let backend = self
            .shared
            .engines
            .get_shared(request.settings.engine)
            .ok_or_else(|| {
                HelperError::new(
                    ErrorCode::EngineFailed,
                    "server check engine is not registered",
                )
            })?;
        let started = Instant::now();
        let results = self.check_nodes(request, backend)?;
        let count = |outcome| {
            results
                .iter()
                .filter(|result| result.outcome == outcome)
                .count()
        };
        tracing::info!(
            nodes = results.len(),
            works = results
                .iter()
                .filter(|result| matches!(result.outcome, ProbeOutcome::Works { .. }))
                .count(),
            fails = count(ProbeOutcome::Fails),
            unresolved = count(ProbeOutcome::Unresolved),
            unsupported = count(ProbeOutcome::Unsupported),
            elapsed_ms = started.elapsed().as_millis(),
            "server check completed"
        );
        Ok(results)
    }

    fn check_nodes(
        &self,
        request: &ProbeRequest,
        backend: Arc<dyn EngineBackend>,
    ) -> Result<Vec<ProbeResult>, HelperError> {
        let mut results = request
            .nodes
            .iter()
            .map(|node| ProbeResult {
                node: node.id.clone(),
                outcome: ProbeOutcome::Unresolved,
            })
            .collect::<Vec<_>>();

        let via_supported = request.via.as_ref().is_none_or(|via| {
            request.settings.engine == EngineKind::SingBox
                && !request.settings.tls_fragment.enabled
                && !matches!(via.outbound, Outbound::Unknown { .. })
        });
        if !via_supported {
            for result in &mut results {
                result.outcome = ProbeOutcome::Unsupported;
            }
            return Ok(results);
        }

        let mut items = Vec::with_capacity(request.nodes.len());
        for (index, node) in request.nodes.iter().enumerate() {
            if request.via.is_some() {
                let chainable = matches!(node.outbound, Outbound::Http(_) | Outbound::Socks5(_))
                    && node.server.parse::<IpAddr>().is_ok()
                    && !uses_xray(node, &request.settings);
                if !chainable {
                    results[index].outcome = ProbeOutcome::Unsupported;
                    continue;
                }
            }
            if let Outbound::XrayBalancer(balancer) = &node.outbound {
                if request.settings.xray == rosetun_config::XrayUse::Off {
                    results[index].outcome = ProbeOutcome::Unsupported;
                    continue;
                }
                for (member_index, member) in balancer.members.iter().enumerate() {
                    let is_primary = balancer
                        .selector
                        .iter()
                        .any(|prefix| member.tag.starts_with(prefix.as_str()));
                    items.push(ProbeItem {
                        result_index: index,
                        is_primary,
                        force_xray: true,
                        tag: format!("probe-{index}-{member_index}"),
                        node: Node {
                            id: node.id.clone(),
                            name: node.name.clone(),
                            server: member.server.clone(),
                            port: member.port,
                            outbound: member.outbound.clone(),
                            stream: member.stream.clone(),
                            raw: None,
                        },
                    });
                }
            } else {
                items.push(ProbeItem {
                    result_index: index,
                    is_primary: true,
                    force_xray: false,
                    tag: format!("probe-{index}"),
                    node: node.clone(),
                });
            }
        }
        if items.is_empty() {
            return Ok(results);
        }

        let lookup = NameLookup::new(
            lockdown::read(&self.shared.lockdown).enabled,
            self.with_status(|status| status.state == ConnectionState::Connected),
        );
        let resolved_via = match &request.via {
            Some(via) => {
                let Some(address) = resolve_nodes(std::slice::from_ref(via), lookup)[0] else {
                    return Ok(results);
                };
                Some(node_with_endpoint(via, address))
            }
            None => None,
        };
        let item_nodes = items
            .iter()
            .map(|item| item.node.clone())
            .collect::<Vec<_>>();
        let endpoints = resolve_nodes(&item_nodes, lookup);
        let mut item_outcomes = vec![ProbeOutcome::Unresolved; items.len()];
        let (item_indexes, nodes) = items
            .iter()
            .enumerate()
            .filter_map(|(item_index, item)| {
                endpoints[item_index].map(|address| {
                    (
                        item_index,
                        ProbeNode {
                            tag: item.tag.clone(),
                            node: node_with_endpoint(&item.node, address),
                            force_xray: item.force_xray,
                        },
                    )
                })
            })
            .unzip::<_, _, Vec<_>, Vec<_>>();
        if nodes.is_empty() {
            return Ok(results);
        }
        let active_tun = self.effective_tun_name(&request.settings.tun);
        let interface = (self.physical_interface)(&active_tun);
        // A concurrent connect could raise its TUN after this lookup, so on Windows
        // and macOS never fall back to auto-detect without a known physical interface.
        if cfg!(any(windows, target_os = "macos")) && interface.is_none() {
            return Err(HelperError::new(
                ErrorCode::EngineFailed,
                "physical interface is unavailable for server checks",
            ));
        }
        let probe = PreparedProbe::new(
            backend,
            self.shared.engines.xray_shared(),
            &ProbePlan {
                nodes: &nodes,
                via: resolved_via.as_ref(),
                settings: &request.settings,
                interface: interface.as_deref(),
            },
        )
        .map_err(worker_error)?;
        // Without a session nothing permits the check under Lockdown's block.
        let lockdown_routing = self.lockdown_probe_routing(probe.engine_binary())?;
        let mut supported = Vec::with_capacity(nodes.len());
        for (&item_index, entry) in item_indexes.iter().zip(&nodes) {
            if probe.supports(&entry.tag) {
                supported.push((item_index, entry.tag.as_str()));
            } else {
                item_outcomes[item_index] = ProbeOutcome::Unsupported;
            }
        }
        if supported.is_empty() {
            aggregate_probe_outcomes(&items, &item_outcomes, &mut results);
            return Ok(results);
        }
        let mut _permit: Option<ProbeBinaryPermit> = None;
        if let Some(binary) = probe.xray_binary() {
            let routing = match &lockdown_routing {
                Some(routing) => Some(Arc::clone(routing)),
                None => match self.acquire_session(SessionHolder::Probe, SESSION_WAIT) {
                    Some(Acquired::Locked(session)) => session.protection.routing(),
                    None => {
                        return Err(self.session_busy(
                            SessionHolder::Probe,
                            "tunnel changes are in progress during server checks",
                        ));
                    }
                    Some(Acquired::Poisoned(_)) => {
                        return Err(HelperError::new(
                            ErrorCode::Internal,
                            "helper state is unavailable during server checks",
                        ));
                    }
                },
            };
            _permit = routing
                .map(|routing| ProbeBinaryPermit::new(routing, binary))
                .transpose()?;
        }
        // Declared after the permits, so the engines stop before they go.
        let running = probe.start().map_err(worker_error)?;
        let tester = running.tester();

        let custom_url = resolve_custom_delay_url(request.url.as_deref())?;
        let probe_urls: Vec<&str> = match custom_url.as_deref() {
            Some(url) => vec![url],
            None => PROBE_URLS.to_vec(),
        };
        for &(item_index, _) in &supported {
            item_outcomes[item_index] = ProbeOutcome::Fails;
        }
        let next = AtomicUsize::new(0);
        thread::scope(|scope| {
            let workers = (0..supported.len().min(URL_TEST_WORKERS))
                .map(|_| {
                    let next = &next;
                    let supported = &supported;
                    let probe_urls = &probe_urls;
                    scope.spawn(move || {
                        let mut outcomes = Vec::new();
                        while let Some(&(item_index, tag)) =
                            supported.get(next.fetch_add(1, Ordering::Relaxed))
                        {
                            let outcome =
                                probe_outcome(tester.url_test(tag, probe_urls, PROBE_TIMEOUT));
                            outcomes.push((item_index, outcome));
                        }
                        outcomes
                    })
                })
                .collect::<Vec<_>>();
            for worker in workers {
                match worker.join() {
                    Ok(outcomes) => {
                        for (item_index, outcome) in outcomes {
                            item_outcomes[item_index] = outcome;
                        }
                    }
                    Err(_) => tracing::warn!("URL test worker panicked"),
                }
            }
        });
        aggregate_probe_outcomes(&items, &item_outcomes, &mut results);
        Ok(results)
    }

    /// Times the tunnel and every exit as `mode` says. A repeated check that
    /// gets no answer is a failure like any other: the full check is never
    /// tried instead, or the number under the repeated label would be the other
    /// one.
    pub(crate) fn tunnel_delay_as(
        &self,
        caller: &Caller,
        mode: DelayMode,
        url: Option<&str>,
    ) -> Result<TunnelDelays, HelperError> {
        self.check_owner(caller)?;
        let custom_url = resolve_custom_delay_url(url)?;
        let probe_urls: Vec<&str> = match custom_url.as_deref() {
            Some(url) => vec![url],
            None => PROBE_URLS.to_vec(),
        };
        let session = self.session_for(SessionHolder::Probe)?;
        self.check_owner(caller)?;
        if self.with_status(|status| status.state != ConnectionState::Connected) {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "the tunnel is not connected",
            ));
        }
        let entry = session.delay_entry().cloned().ok_or_else(|| {
            HelperError::new(
                ErrorCode::EngineFailed,
                "the session probe entry is unavailable",
            )
        })?;
        let exit_tags = session.endpoints.exit_tags.clone();
        drop(session);
        let measure = |target: UrlTestTarget<'_>| {
            let Some(account) = entry.account(target.tag()) else {
                return repeated_outcome(Some(&entry), target);
            };
            probe_outcome(match mode {
                DelayMode::Full => super::repeated::full_delay_any(
                    entry.address,
                    account,
                    &probe_urls,
                    PROBE_TIMEOUT,
                ),
                DelayMode::Repeated => {
                    repeated_delay_any(entry.address, account, &probe_urls, PROBE_TIMEOUT)
                }
            })
        };
        // The main node and every exit are checked at once.
        let delays = thread::scope(|scope| {
            let exits = exit_tags
                .iter()
                .map(|(exit, tag)| {
                    let measure = &measure;
                    let check = tag
                        .as_deref()
                        .map(|tag| scope.spawn(move || measure(UrlTestTarget::SessionExit(tag))));
                    (exit, check)
                })
                .collect::<Vec<_>>();
            let proxy = measure(UrlTestTarget::Session);
            let exits = exits
                .into_iter()
                .map(|(exit, check)| ExitDelay {
                    exit: exit.clone(),
                    outcome: match check {
                        Some(check) => {
                            ExitOutcome::Probed(check.join().unwrap_or(ProbeOutcome::Fails))
                        }
                        None => ExitOutcome::NoAddress,
                    },
                })
                .collect();
            TunnelDelays { proxy, exits }
        });
        if !delays.exits.is_empty() {
            let count = |works: bool| {
                delays
                    .exits
                    .iter()
                    .filter(|delay| {
                        matches!(
                            delay.outcome,
                            ExitOutcome::Probed(ProbeOutcome::Works { .. })
                        ) == works
                    })
                    .count()
            };
            tracing::debug!(
                exits = delays.exits.len(),
                works = count(true),
                other = count(false),
                "exit delays checked"
            );
        }
        Ok(delays)
    }

    #[cfg(test)]
    pub fn tunnel_delay(&self, mode: DelayMode) -> Result<TunnelDelays, HelperError> {
        self.tunnel_delay_as(&super::test_caller(), mode, None)
    }
}

/// A repeated check of `target` through the session's entry. A session with no
/// entry, or an entry with no account for `target`, has nothing to time.
fn repeated_outcome(entry: Option<&DelayInbound>, target: UrlTestTarget<'_>) -> ProbeOutcome {
    let Some((entry, account)) =
        entry.and_then(|entry| Some((entry, entry.account(target.tag())?)))
    else {
        tracing::debug!("repeated delay: no entry for the target");
        return ProbeOutcome::Fails;
    };
    match repeated_delay_any(entry.address, account, &PROBE_URLS, PROBE_TIMEOUT) {
        Ok(delay) => probe_outcome::<()>(Ok(delay)),
        Err(reason) => {
            tracing::debug!(%reason, "repeated delay gave no answer");
            ProbeOutcome::Fails
        }
    }
}

fn probe_outcome<E>(result: Result<Duration, E>) -> ProbeOutcome {
    match result {
        Ok(delay) => ProbeOutcome::Works {
            millis: u32::try_from(delay.as_millis()).unwrap_or(u32::MAX),
        },
        Err(_) => ProbeOutcome::Fails,
    }
}

fn aggregate_probe_outcomes(
    items: &[ProbeItem],
    item_outcomes: &[ProbeOutcome],
    results: &mut [ProbeResult],
) {
    let mut best_primary: Vec<Option<u32>> = vec![None; results.len()];
    let mut best_fallback: Vec<Option<u32>> = vec![None; results.len()];
    let mut has_fail = vec![false; results.len()];
    let mut has_unsupported = vec![false; results.len()];
    let mut has_item = vec![false; results.len()];

    for (item, &outcome) in items.iter().zip(item_outcomes) {
        let idx = item.result_index;
        has_item[idx] = true;
        match outcome {
            ProbeOutcome::Works { millis } => {
                let slot = if item.is_primary {
                    &mut best_primary[idx]
                } else {
                    &mut best_fallback[idx]
                };
                *slot = Some(slot.map_or(millis, |best| best.min(millis)));
            }
            ProbeOutcome::Fails => has_fail[idx] = true,
            ProbeOutcome::Unsupported => has_unsupported[idx] = true,
            ProbeOutcome::Unresolved => {}
        }
    }

    for idx in 0..results.len() {
        if !has_item[idx] {
            continue;
        }
        results[idx].outcome = if let Some(millis) = best_primary[idx].or(best_fallback[idx]) {
            ProbeOutcome::Works { millis }
        } else if has_fail[idx] {
            ProbeOutcome::Fails
        } else if has_unsupported[idx] {
            ProbeOutcome::Unsupported
        } else {
            ProbeOutcome::Unresolved
        };
    }
}

pub(super) fn resolve_nodes(nodes: &[Node], lookup: NameLookup) -> Vec<Option<IpAddr>> {
    resolve_with_workers(
        nodes,
        lookup,
        RESOLVE_WORKERS,
        Instant::now() + RESOLVE_TIMEOUT,
        DnsWorkerSlot::acquire,
    )
}

pub(super) fn resolve_node_for_apply(
    node: &Node,
    cached: Option<&SuccessfulEndpoint>,
    lookup: NameLookup,
) -> Option<ResolvedNodeEndpoints> {
    let Outbound::XrayBalancer(balancer) = &node.outbound else {
        let ip = node
            .server
            .parse::<IpAddr>()
            .ok()
            .or_else(|| cached.and_then(|endpoint| endpoint.lookup(&node.server)))
            .or_else(|| resolve_for_apply(node, lookup))?;
        return Some(ResolvedNodeEndpoints::single(&node.server, ip));
    };
    let mut members = std::collections::HashMap::new();
    let mut primary = None;
    for member in &balancer.members {
        let key = normalize_server(&member.server);
        if let Some(&existing) = members.get(&key) {
            primary.get_or_insert(existing);
            continue;
        }
        let ip = member
            .server
            .parse::<IpAddr>()
            .ok()
            .or_else(|| cached.and_then(|endpoint| endpoint.lookup(&member.server)))
            .or_else(|| resolve_host_for_apply(&member.server, member.port, lookup));
        if let Some(ip) = ip {
            members.insert(key, ip);
            primary.get_or_insert(ip);
        }
    }
    primary.map(|primary| ResolvedNodeEndpoints::from_members(primary, members))
}

fn resolve_host_for_apply(server: &str, port: u16, lookup: NameLookup) -> Option<IpAddr> {
    let node = Node {
        id: rosetun_config::NodeId::new(""),
        name: String::new(),
        server: server.to_owned(),
        port,
        outbound: Outbound::Unknown {
            scheme: String::new(),
            params: std::collections::BTreeMap::new(),
        },
        stream: rosetun_config::StreamSettings::default(),
        raw: None,
    };
    resolve_for_apply(&node, lookup)
}

pub(super) fn resolve_for_apply(node: &Node, lookup: NameLookup) -> Option<IpAddr> {
    resolve_for_apply_with_timeout(node, lookup, RESOLVE_TIMEOUT)
}

pub(super) fn resolve_for_apply_with_timeout(
    node: &Node,
    lookup: NameLookup,
    timeout: Duration,
) -> Option<IpAddr> {
    let deadline = Instant::now() + timeout;
    resolve_with_workers(std::slice::from_ref(node), lookup, 1, deadline, || {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            if let Some(slot) = ApplyDnsWorkerSlot::acquire() {
                return Some(slot);
            }
            thread::sleep(remaining.min(APPLY_DNS_SLOT_POLL));
        }
    })[0]
}

fn resolve_with_workers<S: Send + 'static>(
    nodes: &[Node],
    lookup: NameLookup,
    limit: usize,
    deadline: Instant,
    acquire: impl Fn() -> Option<S>,
) -> Vec<Option<IpAddr>> {
    let mut endpoints = vec![None; nodes.len()];
    let mut jobs = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        if let Ok(address) = node.server.parse::<IpAddr>() {
            endpoints[index] = Some(address);
        } else {
            jobs.push((index, node.server.clone(), node.port));
        }
    }
    if jobs.is_empty() {
        return endpoints;
    }
    let count = jobs.len();
    let jobs = Arc::new(jobs);
    let next = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel();
    // DNS has no portable cancellation API; bounded slots also limit workers
    // left blocked inside the OS resolver after the deadline.
    for _ in 0..count.min(limit) {
        let Some(slot) = acquire() else {
            break;
        };
        let jobs = Arc::clone(&jobs);
        let next = Arc::clone(&next);
        let tx = tx.clone();
        thread::spawn(move || {
            let _slot = slot;
            while let Some((index, server, port)) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) {
                let address = resolve_quiet(server, *port, lookup)
                    .and_then(|addresses| select_endpoint(&addresses))
                    .ok();
                if tx.send((*index, address)).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    for _ in 0..count {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok((index, address)) => endpoints[index] = address,
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
        }
    }
    endpoints
}

fn resolve_custom_delay_url(raw: Option<&str>) -> Result<Option<String>, HelperError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    rosetun_config::validate_delay_url(raw).map_err(|reason| {
        HelperError::new(
            ErrorCode::InvalidRequest,
            format!("invalid delay check URL: {reason}"),
        )
    })
}

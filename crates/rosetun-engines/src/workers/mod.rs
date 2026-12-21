//! The outbound-only engine processes of a session.
//!
//! A start has three steps, and the caller owns the one in the middle:
//! 1. [`WorkerLauncher::prepare`] picks the engines, takes loopback endpoints
//!    and renders the configurations. Nothing runs yet.
//! 2. The caller permits [`WorkerUpdate::binaries`] and puts protection up.
//! 3. [`WorkerLauncher::start`] runs the new processes and waits for them.
//!
//! The previous workers keep running until [`WorkerUpdate::commit`], so dropping
//! an update that failed leaves the session as it was.

mod probe;
mod readiness;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use rosetun_config::{Node, Outbound, Settings, Transport, XrayUse, uses_xray};

use crate::errors::EngineError;
use crate::singbox::{self, PrimaryViaOutbound};
use crate::xray::{self, SocksEndpoint, XrayHelper};
use crate::{
    EngineProcess, EngineRegistry, EngineRights, ExtraOutbound, OutboundFailures, PROXY_TAG,
    RenderedConfig, exit_tag,
};
pub use probe::{PreparedProbe, ProbeNode, ProbePlan, ProbeTester, RunningProbe};
use readiness::{ReadinessError, wait_until_ready};

/// Xray's own outbound for the first hop of the main node.
const HOP_TAG: &str = "hop-proxy";

/// Why workers could not be prepared or started.
#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error("connection cancelled")]
    Cancelled,
    #[error("{0}")]
    Engine(String),
    #[error("{0}")]
    Xray(String),
}

impl WorkerError {
    fn engine(error: impl std::fmt::Display) -> Self {
        Self::Engine(error.to_string())
    }

    fn xray(error: impl std::fmt::Display) -> Self {
        Self::Xray(error.to_string())
    }
}

pub trait XrayRunner: Send + Sync + std::fmt::Debug {
    fn binary_path(&self) -> Result<PathBuf, EngineError>;
    fn locate_binary(&self) -> Result<PathBuf, EngineError>;
    fn locate_outbound_worker(&self) -> Result<PathBuf, EngineError> {
        self.locate_binary()
    }
    fn probe_config_path(&self) -> PathBuf;
    fn spawn_outbound_worker(
        &self,
        binary: &Path,
        config: &RenderedConfig,
        endpoints: &[&SocksEndpoint],
        verbose_until_unix: Arc<AtomicU64>,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        self.spawn(binary, config, endpoints, verbose_until_unix)
    }
    fn spawn(
        &self,
        binary: &Path,
        config: &RenderedConfig,
        endpoints: &[&SocksEndpoint],
        verbose_until_unix: Arc<AtomicU64>,
    ) -> Result<Box<dyn EngineProcess>, EngineError>;
}

impl XrayRunner for XrayHelper {
    fn binary_path(&self) -> Result<PathBuf, EngineError> {
        XrayHelper::binary_path(self)
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        XrayHelper::locate_binary(self)
    }

    fn locate_outbound_worker(&self) -> Result<PathBuf, EngineError> {
        XrayHelper::locate_outbound_worker(self)
    }

    fn probe_config_path(&self) -> PathBuf {
        XrayHelper::probe_config_path(self)
    }

    fn spawn_outbound_worker(
        &self,
        binary: &Path,
        config: &RenderedConfig,
        endpoints: &[&SocksEndpoint],
        verbose_until_unix: Arc<AtomicU64>,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        XrayHelper::spawn_outbound_worker(self, binary, config, endpoints, verbose_until_unix)
    }

    fn spawn(
        &self,
        binary: &Path,
        config: &RenderedConfig,
        endpoints: &[&SocksEndpoint],
        verbose_until_unix: Arc<AtomicU64>,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        XrayHelper::spawn(self, binary, config, endpoints, verbose_until_unix)
    }
}

/// The running workers of a session. Dropping them stops the processes.
#[derive(Debug, Default)]
pub struct Workers {
    singbox: Option<Worker>,
    xray: Option<Worker>,
}

impl Workers {
    pub fn main_uses_xray(&self) -> bool {
        self.xray
            .as_ref()
            .is_some_and(|worker| worker.sockets.contains_key(PROXY_TAG))
    }

    pub fn binaries(&self) -> Vec<&Path> {
        self.singbox
            .iter()
            .chain(&self.xray)
            .map(|worker| worker.binary.as_path())
            .collect()
    }

    pub fn outbound_failures(&self) -> OutboundFailures {
        let mut totals = OutboundFailures::default();
        for process in self
            .singbox
            .iter()
            .chain(&self.xray)
            .filter_map(|worker| worker.process.as_deref())
        {
            let failures = process.outbound_failures();
            totals.unreachable = totals.unreachable.saturating_add(failures.unreachable);
            totals.rejected = totals.rejected.saturating_add(failures.rejected);
            totals.closed = totals.closed.saturating_add(failures.closed);
        }
        totals
    }

    /// Whether the session has an Xray worker that no longer runs.
    pub fn xray_stopped(&mut self) -> bool {
        self.xray.as_mut().is_some_and(Worker::stopped)
    }

    /// Whether the session has a sing-box worker that no longer runs.
    pub fn singbox_stopped(&mut self) -> bool {
        self.singbox.as_mut().is_some_and(Worker::stopped)
    }

    pub fn stop(&mut self) -> Result<(), EngineError> {
        for worker in [&mut self.singbox, &mut self.xray].into_iter().flatten() {
            worker.stop()?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Worker {
    process: Option<Box<dyn EngineProcess>>,
    binary: PathBuf,
    config: RenderedConfig,
    sockets: HashMap<String, SocksEndpoint>,
}

impl Worker {
    fn prepare(
        running: Option<&Self>,
        force_restart: bool,
        tags: &[String],
        binary: impl FnOnce() -> Result<PathBuf, WorkerError>,
        render: impl Fn(&HashMap<String, SocksEndpoint>) -> Result<RenderedConfig, WorkerError>,
    ) -> Result<WorkerChange, WorkerError> {
        if tags.is_empty() {
            return Ok(if running.is_some() {
                WorkerChange::Replace(None)
            } else {
                WorkerChange::Keep
            });
        }
        let previous = running.filter(|_| !force_restart);
        if let Some(previous) = previous
            && tags.len() == previous.sockets.len()
            && tags.iter().all(|tag| previous.sockets.contains_key(tag))
            && render(&previous.sockets)?.body == previous.config.body
        {
            return Ok(WorkerChange::Keep);
        }
        let sockets = tags
            .iter()
            .map(|tag| {
                SocksEndpoint::local()
                    .map(|endpoint| (tag.clone(), endpoint))
                    .map_err(|_| WorkerError::engine("cannot allocate a worker endpoint"))
            })
            .collect::<Result<HashMap<_, _>, _>>()?;
        let mut config = render(&sockets)?;
        config.file_name =
            if running.is_some_and(|worker| worker.config.file_name == "worker-a.json") {
                "worker-b.json"
            } else {
                "worker-a.json"
            }
            .to_owned();
        Ok(WorkerChange::Replace(Some(Self {
            process: None,
            binary: previous.map_or_else(binary, |worker| Ok(worker.binary.clone()))?,
            config,
            sockets,
        })))
    }

    fn stopped(&mut self) -> bool {
        !self
            .process
            .as_mut()
            .is_some_and(|process| matches!(process.is_running(), Ok(true)))
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        if let Some(process) = &mut self.process {
            process.stop()?;
        }
        self.process = None;
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Err(error) = self.stop() {
            tracing::error!(%error, "failed to stop an outbound worker");
        }
    }
}

#[derive(Debug)]
enum WorkerChange {
    Keep,
    Replace(Option<Worker>),
}

impl WorkerChange {
    fn candidate<'a>(&'a self, previous: &'a Option<Worker>) -> Option<&'a Worker> {
        match self {
            Self::Keep => previous.as_ref(),
            Self::Replace(worker) => worker.as_ref(),
        }
    }

    fn commit(self, current: &mut Option<Worker>) {
        if let Self::Replace(worker) = self {
            *current = worker;
        }
    }
}

/// Prepared changes to a session's [`Workers`]. The methods that take
/// `previous` expect the workers the update was prepared from.
#[must_use]
#[derive(Debug)]
pub struct WorkerUpdate {
    singbox: WorkerChange,
    xray: WorkerChange,
}

impl WorkerUpdate {
    /// The programs that need the network once the update is committed.
    pub fn binaries<'a>(&'a self, previous: &'a Workers) -> Vec<&'a Path> {
        self.singbox
            .candidate(&previous.singbox)
            .into_iter()
            .chain(self.xray.candidate(&previous.xray))
            .map(|worker| worker.binary.as_path())
            .collect()
    }

    /// Where the outbound named `tag` listens once the update is committed.
    pub fn endpoint<'a>(&'a self, previous: &'a Workers, tag: &str) -> Option<&'a SocksEndpoint> {
        [
            self.singbox.candidate(&previous.singbox),
            self.xray.candidate(&previous.xray),
        ]
        .into_iter()
        .flatten()
        .find_map(|worker| worker.sockets.get(tag))
    }

    /// Replaces the changed workers and stops the ones they replace.
    pub fn commit(self, workers: &mut Workers) {
        self.singbox.commit(&mut workers.singbox);
        self.xray.commit(&mut workers.xray);
    }
}

/// What the workers have to serve. Server addresses are already resolved.
#[derive(Clone, Copy)]
pub struct WorkerPlan<'a> {
    pub main: &'a Node,
    /// First hop of the main node.
    pub primary_via: Option<&'a Node>,
    pub extra: &'a [ExtraOutbound<'a>],
    pub settings: &'a Settings,
    pub verbose: bool,
    /// Replaces every worker, also one whose configuration is the same.
    pub force_restart: bool,
}

impl std::fmt::Debug for WorkerPlan<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerPlan")
            .field("primary_via", &self.primary_via.is_some())
            .field("extra", &self.extra.len())
            .field("verbose", &self.verbose)
            .field("force_restart", &self.force_restart)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct WorkerLauncher<'a> {
    pub engines: &'a EngineRegistry,
    pub xray: Option<&'a dyn XrayRunner>,
}

impl WorkerLauncher<'_> {
    fn xray(&self) -> Result<&dyn XrayRunner, WorkerError> {
        self.xray
            .ok_or_else(|| WorkerError::xray("Xray helper is unavailable"))
    }

    fn locate_xray(&self) -> Result<PathBuf, WorkerError> {
        self.xray()?
            .locate_outbound_worker()
            .map_err(WorkerError::xray)
    }

    pub fn prepare(
        &self,
        previous: &Workers,
        plan: &WorkerPlan<'_>,
    ) -> Result<WorkerUpdate, WorkerError> {
        let &WorkerPlan {
            main,
            primary_via,
            extra,
            settings,
            verbose,
            force_restart,
        } = plan;
        let primary_xray = match primary_via {
            Some(via) => (HOP_TAG.to_owned(), via),
            None => (PROXY_TAG.to_owned(), main),
        };
        let mut xray_nodes = std::iter::once(primary_xray)
            .chain(
                extra
                    .iter()
                    .map(|entry| (exit_tag(entry.index), entry.node)),
            )
            .filter(|(_, node)| uses_xray(node, settings))
            .collect::<Vec<_>>();
        let mut located_xray = None;
        if !xray_nodes.is_empty() && (force_restart || previous.xray.is_none()) {
            match self.locate_xray() {
                Ok(binary) => located_xray = Some(binary),
                Err(error)
                    if xray_nodes
                        .iter()
                        .any(|(_, node)| xray_required(node, settings)) =>
                {
                    return Err(error);
                }
                // Optional native-dataplane Xray preference in `auto` mode
                // (Shadowsocks, Trojan, VMess): fall back to sing-box when
                // no Xray binary is installed.
                Err(_) => xray_nodes.clear(),
            }
        }
        let xray_tags = xray_nodes
            .iter()
            .map(|(tag, _)| tag.clone())
            .collect::<Vec<_>>();
        let xray = Worker::prepare(
            previous.xray.as_ref(),
            force_restart,
            &xray_tags,
            || located_xray.map_or_else(|| self.locate_xray(), Ok),
            |sockets| {
                let nodes = xray_nodes
                    .iter()
                    .map(|(tag, node)| (tag.as_str(), *node, &sockets[tag]))
                    .collect::<Vec<_>>();
                xray::render_outbound_worker(
                    &nodes,
                    &settings.tls_fragment,
                    verbose,
                    settings.log_level,
                )
                .map_err(WorkerError::xray)
            },
        )?;
        let xray_sockets = xray.candidate(&previous.xray).map(|worker| &worker.sockets);
        let xray_main = xray_nodes.iter().any(|(tag, _)| tag == PROXY_TAG);
        let singbox_main = (!xray_main).then_some(main);
        let primary_via = primary_via.map(|node| PrimaryViaOutbound {
            node,
            socks: xray_sockets
                .and_then(|sockets| sockets.get(HOP_TAG))
                .map(SocksEndpoint::proxy),
        });
        let singbox_extra = extra
            .iter()
            .filter_map(|entry| {
                let socks = xray_sockets.and_then(|sockets| sockets.get(&exit_tag(entry.index)));
                let needed_for_chain = extra.iter().any(|child| child.via == Some(entry.exit));
                (socks.is_none() || needed_for_chain).then(|| ExtraOutbound {
                    socks: socks.map(SocksEndpoint::proxy),
                    ..*entry
                })
            })
            .collect::<Vec<_>>();
        let singbox_tags = singbox_main
            .iter()
            .map(|_| PROXY_TAG.to_owned())
            .chain(
                singbox_extra
                    .iter()
                    .filter(|entry| entry.socks.is_none())
                    .map(|entry| exit_tag(entry.index)),
            )
            .collect::<Vec<_>>();
        let singbox = Worker::prepare(
            previous.singbox.as_ref(),
            force_restart,
            &singbox_tags,
            || {
                self.engines
                    .get(settings.engine)
                    .ok_or_else(|| WorkerError::engine("sing-box backend is unavailable"))?
                    .locate_outbound_worker()
                    .map_err(WorkerError::engine)
            },
            |sockets| {
                let listeners = singbox_tags
                    .iter()
                    .map(|tag| (tag.as_str(), sockets[tag].proxy()))
                    .collect::<Vec<_>>();
                singbox::render_outbound_worker(
                    singbox_main,
                    primary_via,
                    &singbox_extra,
                    &listeners,
                    verbose,
                    settings.log_level,
                )
                .map_err(WorkerError::engine)
            },
        )?;
        Ok(WorkerUpdate { singbox, xray })
    }

    /// Starts the processes `update` adds and waits until they serve. The caller
    /// has already permitted [`WorkerUpdate::binaries`]. `cold_start` gives them
    /// the slow-start deadline and is cleared by the first attempt.
    pub fn start(
        &self,
        settings: &Settings,
        update: &mut WorkerUpdate,
        verbose_until_unix: &Arc<AtomicU64>,
        cold_start: &mut bool,
        cancelled: &AtomicBool,
    ) -> Result<(), WorkerError> {
        let cold = *cold_start;
        if let WorkerChange::Replace(Some(worker)) = &mut update.xray {
            start_worker(
                worker,
                cold,
                cold_start,
                cancelled,
                WorkerError::Xray,
                |worker| {
                    let sockets = worker.sockets.values().collect::<Vec<_>>();
                    self.xray()?
                        .spawn_outbound_worker(
                            &worker.binary,
                            &worker.config,
                            &sockets,
                            Arc::clone(verbose_until_unix),
                        )
                        .map_err(WorkerError::xray)
                },
            )?;
        }
        if let WorkerChange::Replace(Some(worker)) = &mut update.singbox {
            start_worker(
                worker,
                cold,
                cold_start,
                cancelled,
                WorkerError::Engine,
                |worker| {
                    self.engines
                        .get(settings.engine)
                        .ok_or_else(|| WorkerError::engine("sing-box backend is unavailable"))?
                        .spawn_with_log_gate(
                            &worker.binary,
                            &worker.config,
                            Arc::clone(verbose_until_unix),
                            EngineRights::OutboundWorker,
                        )
                        .map_err(WorkerError::engine)
                },
            )?;
        }
        Ok(())
    }
}

fn start_worker(
    worker: &mut Worker,
    cold: bool,
    cold_start: &mut bool,
    cancelled: &AtomicBool,
    failed: fn(String) -> WorkerError,
    spawn: impl FnOnce(&Worker) -> Result<Box<dyn EngineProcess>, WorkerError>,
) -> Result<(), WorkerError> {
    if cancelled.load(Ordering::Acquire) {
        return Err(WorkerError::Cancelled);
    }
    let started = Instant::now();
    *cold_start = false;
    let process = spawn(worker)?;
    let process = worker.process.insert(process);
    wait_until_ready(process.as_mut(), started, cold, cancelled).map_err(|error| match error {
        ReadinessError::Cancelled => WorkerError::Cancelled,
        error => failed(error.to_string()),
    })
}

/// Whether the node cannot fall back to sing-box when Xray is not installed.
fn xray_required(node: &Node, settings: &Settings) -> bool {
    settings.xray == XrayUse::Always
        || node.requires_xray()
        || settings.tls_fragment.applies_to(node)
        || matches!(node.stream.transport, Transport::Xhttp { .. })
        || matches!(&node.outbound, Outbound::Vless(_))
}

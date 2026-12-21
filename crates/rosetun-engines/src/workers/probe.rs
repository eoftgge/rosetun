//! Server checks: one short-lived engine, and Xray behind it for the nodes that
//! need it. The steps are those of a session's workers: [`PreparedProbe::new`],
//! then the caller permits the binaries, then [`PreparedProbe::start`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::{Duration, Instant};

use rosetun_config::{Node, Settings, uses_xray};

use super::readiness::{ReadinessError, wait_until_ready};
use super::{WorkerError, XrayRunner};
use crate::errors::EngineError;
use crate::xray::{self, SocksEndpoint};
use crate::{
    ControlEndpoint, EngineBackend, EngineProcess, ProbeRenderRequest, RenderedConfig,
    UrlTestTarget, url_test_any_of,
};

const HOP_TAG: &str = "hop-probe";

/// A node to check, with its address already resolved.
#[derive(Debug)]
pub struct ProbeNode {
    pub tag: String,
    pub node: Node,
    /// Checks the node through Xray whatever the settings say.
    pub force_xray: bool,
}

pub struct ProbePlan<'a> {
    pub nodes: &'a [ProbeNode],
    /// First hop of every node.
    pub via: Option<&'a Node>,
    pub settings: &'a Settings,
    /// The physical interface to dial through.
    pub interface: Option<&'a str>,
}

impl std::fmt::Debug for ProbePlan<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbePlan")
            .field("nodes", &self.nodes.len())
            .field("via", &self.via.is_some())
            .field("interface", &self.interface)
            .finish_non_exhaustive()
    }
}

/// A check process and the configuration with its secrets. Dropping it stops the
/// process and removes the file.
#[derive(Debug)]
struct ProbeProcess {
    process: Option<Box<dyn EngineProcess>>,
    config_path: PathBuf,
}

impl ProbeProcess {
    fn new(config_path: PathBuf) -> Self {
        Self {
            process: None,
            config_path,
        }
    }

    fn run(&mut self, process: Box<dyn EngineProcess>) -> Result<(), ReadinessError> {
        let process = self.process.insert(process);
        wait_until_ready(
            process.as_mut(),
            Instant::now(),
            false,
            &AtomicBool::new(false),
        )
    }
}

impl Drop for ProbeProcess {
    fn drop(&mut self) {
        if let Some(process) = self.process.as_mut()
            && process.stop().is_err()
        {
            tracing::warn!("failed to stop server check engine");
        }
        if let Err(error) = std::fs::remove_file(&self.config_path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("failed to remove server check configuration");
        }
    }
}

#[derive(Debug)]
struct XrayProbe {
    runner: Arc<dyn XrayRunner>,
    binary: PathBuf,
    config: RenderedConfig,
    sockets: Vec<SocksEndpoint>,
    process: ProbeProcess,
}

/// A rendered check that has started nothing yet.
#[derive(Debug)]
#[must_use]
pub struct PreparedProbe {
    tester: ProbeTester,
    binary: PathBuf,
    config: RenderedConfig,
    process: ProbeProcess,
    xray: Option<XrayProbe>,
}

impl PreparedProbe {
    pub fn new(
        backend: Arc<dyn EngineBackend>,
        runner: Option<Arc<dyn XrayRunner>>,
        plan: &ProbePlan<'_>,
    ) -> Result<Self, WorkerError> {
        let control = ControlEndpoint::local()
            .map_err(|_| WorkerError::engine("server check control API is unavailable"))?;
        let mut nodes = plan
            .nodes
            .iter()
            .map(|entry| (entry.tag.clone(), entry.node.clone()))
            .collect::<Vec<_>>();
        let mut detours = Vec::new();
        if let Some(via) = plan.via {
            nodes.push((HOP_TAG.to_owned(), via.clone()));
            detours.extend(
                plan.nodes
                    .iter()
                    .map(|entry| (entry.tag.clone(), HOP_TAG.to_owned())),
            );
        }
        let xray = render_xray(plan)?;
        let socks = xray
            .iter()
            .flat_map(|xray| &xray.endpoints)
            .map(|(tag, endpoint)| (tag.clone(), endpoint.proxy()))
            .collect::<Vec<_>>();
        let mut config = backend
            .render_probe(&ProbeRenderRequest {
                nodes: &nodes,
                socks: &socks,
                detours: &detours,
                control: &control,
                interface: plan.interface,
            })
            .map_err(|_| WorkerError::engine("failed to render server check"))?;
        if let Some(xray) = &xray {
            config
                .unsupported_probes
                .extend(xray.config.unsupported_probes.iter().cloned());
        }
        if config.unsupported_probes.iter().any(|tag| tag == HOP_TAG) {
            config
                .unsupported_probes
                .extend(plan.nodes.iter().map(|entry| entry.tag.clone()));
        }
        let process = ProbeProcess::new(backend.probe_config_path(&config).ok_or_else(|| {
            WorkerError::engine("server check configuration cleanup is unavailable")
        })?);
        let binary = backend
            .locate_binary()
            .map_err(|_| WorkerError::engine("server check engine is unavailable"))?;
        let any_supported = plan
            .nodes
            .iter()
            .any(|entry| !config.unsupported_probes.contains(&entry.tag));
        let xray = match xray {
            Some(xray) if any_supported && !xray.endpoints.is_empty() => {
                let runner = runner.ok_or_else(|| {
                    WorkerError::xray("Xray helper is unavailable for server checks")
                })?;
                let process = ProbeProcess::new(runner.probe_config_path());
                let binary = runner
                    .locate_binary()
                    .map_err(|_| WorkerError::xray("Xray is unavailable for server checks"))?;
                Some(XrayProbe {
                    runner,
                    binary,
                    config: xray.config,
                    sockets: xray
                        .endpoints
                        .into_iter()
                        .map(|(_, endpoint)| endpoint)
                        .collect(),
                    process,
                })
            }
            _ => None,
        };
        Ok(Self {
            tester: ProbeTester { backend, control },
            binary,
            config,
            process,
            xray,
        })
    }

    /// Whether the engines can represent the node named `tag`.
    pub fn supports(&self, tag: &str) -> bool {
        !self
            .config
            .unsupported_probes
            .iter()
            .any(|unsupported| unsupported == tag)
    }

    pub fn engine_binary(&self) -> &Path {
        &self.binary
    }

    /// Xray's program when the check runs it.
    pub fn xray_binary(&self) -> Option<&Path> {
        self.xray.as_ref().map(|xray| xray.binary.as_path())
    }

    /// Starts the engines. The caller has already permitted
    /// [`Self::engine_binary`] and [`Self::xray_binary`], and keeps the permits
    /// until the returned value is dropped.
    pub fn start(self) -> Result<RunningProbe, WorkerError> {
        let Self {
            tester,
            binary,
            config,
            process,
            xray,
        } = self;
        let mut running = RunningProbe {
            tester,
            engine: process,
            _xray: None,
        };
        if let Some(mut xray) = xray {
            let endpoints = xray.sockets.iter().collect::<Vec<_>>();
            let process = xray
                .runner
                .spawn(
                    &xray.binary,
                    &xray.config,
                    &endpoints,
                    Arc::new(AtomicU64::new(0)),
                )
                .map_err(|_| WorkerError::xray("failed to start Xray server check"))?;
            xray.process
                .run(process)
                .map_err(|_| WorkerError::xray("Xray server check did not become ready"))?;
            running._xray = Some(xray.process);
        }
        let process = running
            .tester
            .backend
            .spawn(&binary, &config)
            .map_err(|_| WorkerError::engine("failed to start server check engine"))?;
        running
            .engine
            .run(process)
            .map_err(|_| WorkerError::engine("server check engine did not become ready"))?;
        Ok(running)
    }
}

/// The engines of a check. Dropping it stops them, sing-box before the Xray it
/// dials through.
#[derive(Debug)]
pub struct RunningProbe {
    tester: ProbeTester,
    // Fields drop in this order.
    engine: ProbeProcess,
    _xray: Option<ProbeProcess>,
}

impl RunningProbe {
    pub fn tester(&self) -> &ProbeTester {
        &self.tester
    }
}

/// Runs URL tests against a check, from any thread.
#[derive(Debug)]
pub struct ProbeTester {
    backend: Arc<dyn EngineBackend>,
    control: ControlEndpoint,
}

impl ProbeTester {
    pub fn url_test(
        &self,
        tag: &str,
        urls: &[&str],
        timeout: Duration,
    ) -> Result<Duration, EngineError> {
        url_test_any_of(
            Arc::clone(&self.backend),
            &self.control,
            UrlTestTarget::Probe(tag),
            urls,
            timeout,
        )
    }
}

/// Xray's part of a check.
struct XrayRender {
    config: RenderedConfig,
    /// Endpoints by tag of the nodes that Xray can represent.
    endpoints: Vec<(String, SocksEndpoint)>,
}

/// `None` when no node needs Xray.
fn render_xray(plan: &ProbePlan<'_>) -> Result<Option<XrayRender>, WorkerError> {
    let nodes = plan
        .nodes
        .iter()
        .filter(|entry| entry.force_xray || uses_xray(&entry.node, plan.settings))
        .map(|entry| (entry.tag.as_str(), &entry.node))
        .chain(
            plan.via
                .filter(|via| uses_xray(via, plan.settings))
                .map(|via| (HOP_TAG, via)),
        )
        .map(|(tag, node)| {
            SocksEndpoint::local()
                .map(|endpoint| (tag.to_owned(), node.clone(), endpoint))
                .map_err(|_| WorkerError::xray("Xray SOCKS endpoint is unavailable"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if nodes.is_empty() {
        return Ok(None);
    }
    let interface = plan
        .interface
        .ok_or_else(|| WorkerError::xray("physical interface is unavailable for Xray checks"))?;
    let config = xray::render_probe(&nodes, interface, &plan.settings.tls_fragment)
        .map_err(|_| WorkerError::xray("failed to render Xray server check"))?;
    let endpoints = nodes
        .into_iter()
        .filter(|(tag, _, _)| !config.unsupported_probes.contains(tag))
        .map(|(tag, _, endpoint)| (tag, endpoint))
        .collect();
    Ok(Some(XrayRender { config, endpoints }))
}

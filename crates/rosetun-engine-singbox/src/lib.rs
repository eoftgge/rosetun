#![deny(unsafe_code)]

mod connections;
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "Win32 FFI; every unsafe block carries a SAFETY comment"
)]
mod console;
mod output;
mod readiness;
mod render;
mod stop;
mod version;

use std::borrow::Cow;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Sender;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::thread;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use output::LineLevel;
use readiness::Readiness;
use rosetun_config::EngineKind;
use rosetun_engine::{
    ControlEndpoint, EngineBackend, EngineCapabilities, EngineIntegration, EngineProcess,
    EngineRights, ProbeRenderRequest, RenderRequest, RenderedConfig, TrafficProbe, TrafficSample,
    UrlTestTarget, errors::EngineError,
};

pub use render::{PrimaryViaOutbound, render, render_outbound_worker};
pub use version::SUPPORTED_SING_BOX_VERSION;

const BINARY: &str = if cfg!(windows) {
    "sing-box.exe"
} else {
    "sing-box"
};

#[derive(Debug, Clone)]
pub struct SingBoxBackend {
    work_dir: PathBuf,
    binary: Binary,
}

#[derive(Debug, Clone)]
enum Binary {
    Neighbour,
    Path(PathBuf),
    Unavailable(String),
}

impl SingBoxBackend {
    pub fn new(work_dir: impl Into<PathBuf>) -> Self {
        Self {
            work_dir: work_dir.into(),
            binary: Binary::Neighbour,
        }
    }

    pub fn with_binary(work_dir: impl Into<PathBuf>, binary: impl Into<PathBuf>) -> Self {
        Self {
            work_dir: work_dir.into(),
            binary: Binary::Path(binary.into()),
        }
    }

    /// A backend that refuses to start: the binary it may run could not be
    /// prepared, and the copy next to the executable must not stand in.
    pub fn unavailable(work_dir: impl Into<PathBuf>, reason: impl Into<String>) -> Self {
        Self {
            work_dir: work_dir.into(),
            binary: Binary::Unavailable(reason.into()),
        }
    }
}

impl SingBoxBackend {
    fn locate_with_rights(&self, rights: EngineRights) -> Result<PathBuf, EngineError> {
        let binary = match &self.binary {
            Binary::Path(binary) if binary.is_file() => binary.clone(),
            Binary::Path(binary) => {
                return Err(EngineError::BinaryNotFound(binary.display().to_string()));
            }
            Binary::Neighbour => find_in_neighbours()
                .ok_or_else(|| EngineError::BinaryNotFound(BINARY.to_owned()))?,
            Binary::Unavailable(reason) => {
                return Err(EngineError::BinaryUnavailable(reason.clone()));
            }
        };
        let binary = std::fs::canonicalize(binary)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        rosetun_engine::installed::verify(&binary)?;

        version::check(&binary, rights)?;
        Ok(binary)
    }
}

impl EngineBackend for SingBoxBackend {
    fn kind(&self) -> EngineKind {
        EngineKind::SingBox
    }

    fn integration(&self) -> EngineIntegration {
        EngineIntegration::OutboundOnly
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            rules: render::RULE_CAPABILITIES,
        }
    }

    fn locate_binary(&self) -> Result<PathBuf, EngineError> {
        self.locate_with_rights(EngineRights::OutboundWorker)
    }
    fn locate_outbound_worker(&self) -> Result<PathBuf, EngineError> {
        self.locate_with_rights(EngineRights::OutboundWorker)
    }

    fn render(&self, request: &RenderRequest<'_>) -> Result<RenderedConfig, EngineError> {
        render(request)
    }

    fn render_probe(
        &self,
        request: &ProbeRenderRequest<'_>,
    ) -> Result<RenderedConfig, EngineError> {
        render::render_probe(request)
    }

    fn probe_config_path(&self, config: &RenderedConfig) -> Option<PathBuf> {
        Some(self.work_dir.join(&config.file_name))
    }

    fn url_test(
        &self,
        control: &ControlEndpoint,
        target: UrlTestTarget<'_>,
        url: &str,
        timeout: Duration,
    ) -> Result<Duration, EngineError> {
        #[derive(Deserialize)]
        struct Delay {
            delay: u64,
        }

        let tag = match target {
            UrlTestTarget::Session => render::TAG_PROXY,
            UrlTestTarget::SessionExit(tag) | UrlTestTarget::Probe(tag) => tag,
        };
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(timeout.saturating_add(Duration::from_secs(2))))
                .http_status_as_error(false)
                .proxy(None)
                .build(),
        );
        let mut response = agent
            .get(&format!("http://{}/proxies/{tag}/delay", control.address))
            .query("url", url)
            .query("timeout", timeout.as_millis().to_string())
            .header("Authorization", &format!("Bearer {}", control.secret))
            .call()
            .map_err(|_| EngineError::Stats("local URL test request failed".to_owned()))?;
        if response.status() != 200 {
            return Err(EngineError::Stats(format!(
                "URL test HTTP status {}",
                response.status().as_u16()
            )));
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(1024)
            .read_to_vec()
            .map_err(|_| EngineError::Stats("failed to read URL test response".to_owned()))?;
        let delay: Delay = serde_json::from_slice(&body)
            .map_err(|_| EngineError::Stats("invalid URL test response".to_owned()))?;
        Ok(Duration::from_millis(delay.delay))
    }

    fn traffic_probe(&self, control: &ControlEndpoint) -> Option<Box<dyn TrafficProbe>> {
        Some(Box::new(ClashTrafficProbe::new(control)))
    }

    fn close_connection(&self, control: &ControlEndpoint, id: &str) -> Result<(), EngineError> {
        if !rosetun_engine::valid_connection_id(id) {
            return Err(EngineError::Stats("invalid connection id".to_owned()));
        }
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(2)))
                .http_status_as_error(false)
                .proxy(None)
                .build(),
        );
        // sing-box answers 204 whether or not it knew the id.
        let response = agent
            .delete(&format!(
                "http://{}/connections/{}",
                control.address,
                path_segment(id)
            ))
            .header("Authorization", &format!("Bearer {}", control.secret))
            .call()
            .map_err(|_| EngineError::Stats("local close request failed".to_owned()))?;
        match response.status().as_u16() {
            200 | 204 => Ok(()),
            status => Err(EngineError::Stats(format!("close HTTP status {status}"))),
        }
    }

    fn spawn(
        &self,
        binary: &Path,
        config: &RenderedConfig,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        self.spawn_with_log_gate(
            binary,
            config,
            Arc::new(AtomicU64::new(0)),
            EngineRights::OutboundWorker,
        )
    }

    fn spawn_with_log_gate(
        &self,
        binary: &Path,
        config: &RenderedConfig,
        verbose_until_unix: Arc<AtomicU64>,
        rights: EngineRights,
    ) -> Result<Box<dyn EngineProcess>, EngineError> {
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = rights;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        rosetun_engine::installed::verify(binary)?;
        std::fs::create_dir_all(&self.work_dir)?;
        let config_path = self.work_dir.join(&config.file_name);
        std::fs::write(&config_path, &config.body)?;

        let probe = config.file_name == "probe.json";
        if !probe {
            tracing::info!(binary = %binary.display(), config = %config_path.display(), "starting sing-box");
        }
        let mut command = Command::new(binary);
        command
            .arg("run")
            .arg("--disable-color")
            .arg("-c")
            .arg(&config_path)
            .current_dir(&self.work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        let mut child = console::spawn(&mut command)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let mut child = rosetun_engine::process::spawn_with_rights(command, rights)?;
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        let mut child = command.spawn()?;

        let (ready_sender, readiness) = Readiness::new();
        let failures = Arc::new(output::FailureCounters::default());

        if let Some(stdout) = child.stdout.take()
            && let Err(error) = spawn_output_drain(
                stdout,
                "stdout",
                None,
                probe,
                Arc::clone(&failures),
                Arc::clone(&verbose_until_unix),
            )
        {
            stop_failed_spawn(&mut child);
            return Err(error.into());
        }

        let Some(stderr) = child.stderr.take() else {
            stop_failed_spawn(&mut child);
            return Err(std::io::Error::other("sing-box stderr pipe is unavailable").into());
        };

        let stderr_drain = match spawn_output_drain(
            stderr,
            "stderr",
            Some(ready_sender),
            probe,
            Arc::clone(&failures),
            verbose_until_unix,
        ) {
            Ok(drain) => drain,
            Err(error) => {
                stop_failed_spawn(&mut child);
                return Err(error.into());
            }
        };

        Ok(Box::new(SingBoxProcess {
            child,
            readiness,
            stderr_drain: Some(stderr_drain),
            failures,
            probe,
        }))
    }
}

/// Percent-encodes everything but RFC 3986 unreserved characters, so an id
/// cannot change the request path.
fn path_segment(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Polls `GET /connections` on the sing-box Clash API.
struct ClashTrafficProbe {
    agent: ureq::Agent,
    url: String,
    authorization: String,
}

impl ClashTrafficProbe {
    fn new(control: &ControlEndpoint) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(1)))
            .http_status_as_error(false)
            // Environment proxy settings must not intercept the local control request.
            .proxy(None)
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
            url: format!("http://{}/connections", control.address),
            authorization: format!("Bearer {}", control.secret),
        }
    }
}

impl std::fmt::Debug for ClashTrafficProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClashTrafficProbe")
            .field("url", &self.url)
            .field("authorization", &"<redacted>")
            .finish()
    }
}

impl TrafficProbe for ClashTrafficProbe {
    fn sample(&mut self, connections: bool) -> Result<TrafficSample, EngineError> {
        let mut response = self
            .agent
            .get(&self.url)
            .header("Authorization", &self.authorization)
            .call()
            .map_err(|error| {
                EngineError::Stats(format!("local control request failed: {error}"))
            })?;
        if response.status() != 200 {
            return Err(EngineError::Stats(format!(
                "HTTP status {}",
                response.status().as_u16()
            )));
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(16 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| EngineError::Stats("failed to read traffic response".to_owned()))?;
        let invalid = |_| EngineError::Stats("invalid traffic response".to_owned());
        if !connections {
            let totals: connections::Totals = serde_json::from_slice(&body).map_err(invalid)?;
            return Ok(TrafficSample {
                totals: totals.totals(),
                connections: None,
            });
        }
        let snapshot: connections::WithConnections =
            serde_json::from_slice(&body).map_err(invalid)?;
        Ok(TrafficSample {
            totals: snapshot.totals.totals(),
            connections: Some(snapshot.connections()),
        })
    }
}

fn stop_failed_spawn(child: &mut Child) {
    match stop::stop(&mut stop::ChildStop(child), stop::FAILED_SPAWN_GRACE) {
        Ok(outcome) => outcome.log(false),
        Err(error) => tracing::error!(%error, "failed to stop sing-box after startup setup failed"),
    }
}

fn spawn_output_drain<R>(
    reader: R,
    stream: &'static str,
    mut ready_sender: Option<Sender<()>>,
    probe: bool,
    failures: Arc<output::FailureCounters>,
    verbose_until_unix: Arc<AtomicU64>,
) -> std::io::Result<thread::JoinHandle<()>>
where
    R: Read + Send + 'static,
{
    thread::Builder::new()
        .name(format!("sing-box-{stream}"))
        .spawn(move || {
            for line in BufReader::new(reader).lines() {
                match line {
                    Ok(line) => {
                        failures.observe(&line);
                        if ready_sender.is_some()
                            && readiness::is_startup_message(&line)
                            && let Some(sender) = ready_sender.take()
                        {
                            let _ = sender.send(());
                        }
                        if !probe {
                            log_output_line(stream, &line, &verbose_until_unix);
                        }
                    }
                    Err(error) => {
                        tracing::debug!(
                            stream,
                            %error,
                            "sing-box output stream closed with a read error"
                        );
                        break;
                    }
                }
            }
            // Dropping the sender reports EOF if no readiness signal was sent.
            tracing::debug!(stream, "sing-box output stream closed");
        })
}

fn log_output_line(stream: &'static str, line: &str, verbose_until_unix: &AtomicU64) {
    use rosetun_engine::ENGINE_OUTPUT_TARGET as TARGET;
    let Some(line) = safe_output_line(line, verbose_until_unix, now_unix()) else {
        return;
    };
    match output::line_level(&line) {
        Some(LineLevel::Trace) => tracing::trace!(target: TARGET, stream, "{line}"),
        Some(LineLevel::Debug) => tracing::debug!(target: TARGET, stream, "{line}"),
        Some(LineLevel::Info) | None => tracing::info!(target: TARGET, stream, "{line}"),
        Some(LineLevel::Warn) => tracing::warn!(target: TARGET, stream, "{line}"),
        Some(LineLevel::Error) => tracing::error!(target: TARGET, stream, "{line}"),
    }
}

/// The line as the service journal records it: whole while the verbose log
/// is on; otherwise without destinations, and not at all when it is about
/// one connection, whose port and age are the user's activity.
fn safe_output_line<'a>(
    line: &'a str,
    until_unix: &AtomicU64,
    now_unix: u64,
) -> Option<Cow<'a, str>> {
    if now_unix < until_unix.load(Ordering::Acquire) {
        let redacted = rosetun_config::redact_log_credentials(line);
        Some(if redacted == line {
            Cow::Borrowed(line)
        } else {
            Cow::Owned(redacted)
        })
    } else if output::is_connection_line(line) {
        None
    } else {
        Some(Cow::Owned(output::hide_destinations(
            &rosetun_config::redact_log_credentials(line),
        )))
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

fn find_in_neighbours() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.join(BINARY);
    candidate.is_file().then_some(candidate)
}

#[derive(Debug)]
struct SingBoxProcess {
    child: Child,
    readiness: Readiness,
    stderr_drain: Option<thread::JoinHandle<()>>,
    failures: Arc<output::FailureCounters>,
    probe: bool,
}

impl SingBoxProcess {
    /// The exit can be seen before the drain has read the last lines, and the
    /// FATAL that explains it is one of them.
    fn settle_stderr(&mut self) {
        let Some(drain) = self.stderr_drain.take() else {
            return;
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while !drain.is_finished() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        if drain.is_finished() {
            let _ = drain.join();
        }
    }
}

impl EngineProcess for SingBoxProcess {
    fn is_running(&mut self) -> Result<bool, EngineError> {
        match self.child.try_wait()? {
            Some(status) => {
                self.settle_stderr();
                Err(EngineError::Exited {
                    code: status.code(),
                })
            }
            None => Ok(true),
        }
    }
    fn is_ready(&mut self) -> Result<bool, EngineError> {
        self.readiness.poll().map_err(EngineError::from)
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        stop::stop(&mut stop::ChildStop(&mut self.child), stop::STOP_GRACE)?.log(self.probe);
        Ok(())
    }

    fn outbound_failures(&self) -> rosetun_engine::OutboundFailures {
        self.failures.snapshot()
    }
}

impl Drop for SingBoxProcess {
    fn drop(&mut self) {
        #[cfg(windows)]
        console::forget(self.child.id());
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;

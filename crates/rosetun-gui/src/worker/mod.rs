use std::fs;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Command;
use std::sync::{Arc, Mutex, mpsc::Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rosetun_config::{
    AccentPreset, AppConfig, DelayMode, DnsSettings, Exit, ExitId, ExitTarget, LanguageSetting,
    List, ListId, LiveConnection, Node, NodeId, ProtectionCapabilities, Rule, RuleId, RuleMatcher,
    RuleSet, RuleSetId, RuleTarget, Status, Subscription, SubscriptionId,
};
use rosetun_core::{
    AddFromUrlError, AddOptions, AddedRules, AppliedSnapshot, ExitError, ExitInfo, ExitInfoError,
    HappImportError, HappImportReport, HappRouting, ListError, ListOperation, ListPreparationError,
    ListUpdateResult, MissingListCategory, MoveSubscriptionError, NewExit, PING_PARALLEL,
    PING_TIMEOUT, Ping, Release, RemoveSubscriptionError, RenameSubscriptionError,
    RestoredRuleSets, RuleDestination, RuleSetError, RuleSetsSnapshot, SelectNodeError,
    SelectRuleSetError, SettingChange, SettingsError, Store, StoreError, SubscriptionUpdateResult,
    Timeouts, UpdateCheckError, UpdateReport, UpdateSubscriptionError, add_prepared_subscription,
    add_rule, add_rules, add_rules_to_group, create_exit, create_rule_set, delete_exit,
    delete_rule_set, group_rules, import_happ_routing, move_rule, move_rules, move_subscription,
    ping_all, prepare_subscription, reconcile_lists, remove_group_item, remove_rule, remove_rules,
    remove_subscription, rename_exit, rename_rule_set, reset_settings, restore_rule_sets,
    restore_rules_and_dns, save_exit, select_node, select_rule_set, set_accent, set_default_target,
    set_dns, set_interface_scale, set_kill_switch, set_language, set_rule_enabled, set_rule_target,
    set_verbose_log, ungroup_rule, update_all, update_all_lists, update_list, update_list_settings,
    update_rule, update_subscription, update_subscription_settings,
};
use rosetun_ipc::{
    ClientError, ConnectRequest, ConnectRequestError, HelperClient, MAX_PROBE_NODES, ProbeRequest,
    ProbeResult, TunnelDelays,
};
use rosetun_processes::{ProcessListError, RunningProcess, running_processes};

use crate::qr::QrError;
use crate::repaint::Repaint;
use crate::rules::ProcessGroup;
use crate::state::{ExitRoute, RequestInputs};

const CLIENT_NAME: &str = concat!("rosetun-gui/", env!("CARGO_PKG_VERSION"));

/// What a helper with a kill switch and Lockdown reports, for tests that
/// are not about protection.
#[cfg(test)]
pub(crate) const FULL_PROTECTION: ProtectionCapabilities = ProtectionCapabilities {
    kill_switch: true,
    lockdown: true,
};

#[derive(Debug, thiserror::Error)]
pub(crate) enum HelperCommandError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Request(#[from] ConnectRequestError),
    #[error(transparent)]
    ListPreparation(#[from] ListPreparationError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("could not start the Lockdown command: {0}")]
    LockdownLaunch(std::io::Error),
    #[cfg(any(windows, target_os = "linux", test))]
    #[error("the Lockdown command exited with code {0}")]
    LockdownCommand(u32),
}

/// How adding this account to the service's group ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(
        dead_code,
        reason = "only Linux guards the service's socket with a group"
    )
)]
pub(crate) enum ServiceGroupResult {
    Joined,
    /// The user declined the polkit prompt.
    Declined,
    Failed,
}

/// How an elevated Lockdown command ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockdownChange {
    Done,
    /// The user declined the UAC or polkit prompt.
    #[cfg(any(windows, target_os = "linux", test))]
    Declined,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigWorkerError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("could not inspect the configuration file: {0}")]
    Metadata(std::io::Error),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct FailureInterference {
    pub(crate) other_vpns: Vec<String>,
    pub(crate) traffic_tools: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RulesExportOutcome {
    Copied,
    Saved,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RulesTransferError {
    FileDialogUnavailable,
    Io,
}

pub(crate) enum WorkerEvent {
    /// The system refused a thread, so the task's own result will never come.
    TaskNotStarted,
    ConfigFilePicked(Result<Option<(String, String)>, RulesTransferError>),
    Config {
        generation: u64,
        config: AppConfig,
    },
    ConfigError(ConfigWorkerError),
    SystemChecks {
        request: u64,
        results: Vec<rosetun_core::CheckResult>,
    },
    #[cfg(any(windows, target_os = "linux"))]
    ReportSaved {
        result: std::io::Result<Option<PathBuf>>,
        new_checks: Option<Vec<rosetun_core::CheckResult>>,
    },
    HelperAvailable {
        version: String,
        protection: ProtectionCapabilities,
    },
    HelperUnavailable(ClientError),
    #[cfg(test)]
    Status(Status),
    StatusAt(Status, u64),
    FailureInterference {
        request: u64,
        hints: FailureInterference,
    },
    Exit {
        generation: u64,
        route: ExitRoute,
        result: Result<ExitInfo, ExitInfoError>,
    },
    ConnectSnapshot(AppliedSnapshot),
    Connect(Result<ConnectRequest, HelperCommandError>),
    Apply(Result<ConnectRequest, HelperCommandError>),
    RestoreApplied(Result<AppliedSnapshot, RuleSetError>),
    RestoreEdits(Result<AppliedSnapshot, RuleSetError>),
    TemporaryRules {
        request: u64,
        result: Result<Vec<Rule>, HelperCommandError>,
    },
    Disconnect(Result<(), HelperCommandError>),
    #[cfg(any(windows, target_os = "linux", test))]
    Reconnect(Result<(), HelperCommandError>),
    OpenNetwork(Result<(), HelperCommandError>),
    SystemProxy {
        wish: SystemProxyWish,
        outcome: SystemProxyOutcome,
    },
    LanAddress(Option<std::net::IpAddr>),
    JoinServiceGroup(ServiceGroupResult),
    SetInterfaceScale(Result<(), SettingsError>),
    SetLanguage(Result<(), SettingsError>),
    SetAccent(Result<(), SettingsError>),
    Setting(SettingChange, Result<(), SettingsError>),
    #[cfg(any(windows, target_os = "linux"))]
    AutostartLoaded(std::io::Result<bool>),
    #[cfg(any(windows, target_os = "linux"))]
    SetAutostart(std::io::Result<bool>),
    SkipVersion(Result<(), SettingsError>),
    #[cfg(any(windows, target_os = "linux", test))]
    AnnounceUpdate,
    UpdateCheck {
        checked_at: u64,
        result: Result<Option<Release>, UpdateCheckError>,
    },
    UpdateProgress {
        version: String,
        received: u64,
        total: Option<u64>,
    },
    UpdateDownloaded {
        version: String,
        result: Result<rosetun_core::DownloadedUpdate, rosetun_core::UpdateDownloadError>,
    },
    /// Setup answered: `None` when it installed without closing this window.
    UpdateInstall(Option<crate::state::UpdateFailure>),
    SetDns(Result<(), SettingsError>),
    ResetSettings(Result<(), SettingsError>),
    SetVerboseLog(Result<(), SettingsError>),
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    OpenFolder(Result<(), std::io::Error>),
    SelectNode(Result<String, SelectNodeError>),
    SelectRuleSet(Result<(), SelectRuleSetError>),
    CreateRuleSet(Result<RuleSet, RuleSetError>),
    RenameRuleSet(Result<(), RuleSetError>),
    DeleteRuleSet(Result<(), RuleSetError>),
    SetDefaultTarget(Result<(), RuleSetError>),
    Processes {
        request: u64,
        result: Result<Vec<ProcessGroup>, ProcessListError>,
    },
    #[cfg(windows)]
    BrowsedExecutable(Option<PathBuf>),
    RulesRead(Result<Option<String>, RulesTransferError>),
    RulesWritten(Result<RulesExportOutcome, RulesTransferError>),
    ImportRules(Result<(), RuleSetError>),
    AddRule(Result<Rule, RuleSetError>),
    AddRules(Result<AddedRules, RuleSetError>),
    UpdateRule(Result<(), RuleSetError>),
    SetRuleTarget(Result<(), RuleSetError>),
    CreateExit(Result<Exit, ExitError>),
    SaveExit(Result<(), ExitError>),
    RenameExit(Result<(), ExitError>),
    DeleteExit {
        id: ExitId,
        result: Result<usize, ExitError>,
    },
    SetRuleEnabled(Result<(), RuleSetError>),
    MoveRule(Result<(), RuleSetError>),
    MoveRules(Result<(), RuleSetError>),
    RemoveRule(Result<(), RuleSetError>),
    RemoveRules(Result<(), RuleSetError>),
    GroupRules(Result<Rule, RuleSetError>),
    AddRulesToGroup(Result<Rule, RuleSetError>),
    UngroupRule(Result<Vec<Rule>, RuleSetError>),
    RemoveGroupItem(Result<(), RuleSetError>),
    RestoreRuleSets(Result<RestoredRuleSets, RuleSetError>),
    SetKillSwitch(Result<(), StoreError>),
    SetLockdown {
        enabled: bool,
        result: Result<LockdownChange, HelperCommandError>,
    },
    Add(Result<(Subscription, UpdateReport), AddFromUrlError>),
    /// `None` when the file dialog was closed without a choice.
    Qr {
        request: u64,
        result: Option<Result<Vec<String>, QrError>>,
    },
    /// The screen clip has not reached the clipboard yet; `sequence` is the number to wait past.
    QrScreenClip {
        request: u64,
        sequence: u32,
    },
    BrowsedListFile(Option<PathBuf>),
    /// The system has no file dialog (Linux without a portal).
    FileDialogUnavailable,
    AddList(Result<(List, Option<usize>), ListError>),
    ListAvailability {
        revision: u64,
        result: Result<Vec<MissingListCategory>, ListError>,
    },
    RenameList(Result<List, ListError>),
    RemoveList(Result<(), ListError>),
    ImportHappRouting(Result<HappImportReport, HappImportError>),
    FileListUpdateCancelled(ListId),
    Update {
        id: SubscriptionId,
        result: Result<(Subscription, UpdateReport), UpdateSubscriptionError>,
    },
    UpdateList {
        id: ListId,
        result: Result<List, ListError>,
        manual: bool,
    },
    Ping {
        subscription: SubscriptionId,
        node: NodeId,
        result: Ping,
    },
    PingDone(SubscriptionId),
    FullCheck {
        subscription: SubscriptionId,
        result: Result<Vec<ProbeResult>, HelperCommandError>,
    },
    TunnelDelay(DelayMode, Result<TunnelDelays, HelperCommandError>),
    Connections {
        result: Result<(Vec<LiveConnection>, Vec<LiveConnection>), HelperCommandError>,
        /// When the answer arrived, by `display::monotonic_ms`.
        received_ms: u64,
    },
    /// Program path and its name.
    ProgramNames(Vec<(String, String)>),
    SessionLists {
        request: u64,
        result: Result<rosetun_core::SessionLists, StoreError>,
    },
    CheckLists {
        request: u64,
        result: Result<rosetun_core::SessionLists, StoreError>,
    },
    CloseConnection(Result<(), HelperCommandError>),
    UpdateAll {
        subscriptions: Result<Vec<SubscriptionUpdateResult>, StoreError>,
        lists: Result<Vec<ListUpdateResult>, StoreError>,
    },
    Remove {
        id: SubscriptionId,
        result: Result<(), RemoveSubscriptionError>,
    },
    RenameSubscription(Result<(), RenameSubscriptionError>),
    MoveSubscription(Result<(), MoveSubscriptionError>),
}

#[derive(Clone)]
pub(crate) struct WorkerDispatcher {
    publisher: ConfigPublisher,
    /// Linux serves clipboard content while this owner remains alive.
    clipboard: Arc<Mutex<Option<arboard::Clipboard>>>,
    /// The desktop's proxy settings; one change at a time.
    desktop_proxy: Arc<DesktopProxyKeeper>,
    /// Requests for the connection list, served over one kept pipe connection.
    connections: Arc<Mutex<Option<Sender<()>>>>,
}

#[derive(Clone)]
struct ConfigPublisher {
    store: Store,
    tx: Sender<WorkerEvent>,
    repaint: Repaint,
    generation: Arc<Mutex<u64>>,
}

mod helper;
mod lists;
mod programs;
mod qr;
#[cfg(any(windows, target_os = "linux"))]
mod report;
mod rules;
mod settings;
mod subscriptions;
mod system_checks;
mod system_proxy;
mod updates;

use system_proxy::DesktopProxyKeeper;
pub(crate) use system_proxy::{SystemProxyOutcome, SystemProxyWish};

impl WorkerDispatcher {
    fn spawn_task(&self, name: &'static str, task: impl FnOnce(ConfigPublisher) + Send + 'static) {
        start_task(spawn_thread, self.publisher.clone(), name, task);
    }

    fn spawn_complete(
        &self,
        name: &'static str,
        task: impl FnOnce(&Store) -> WorkerEvent + Send + 'static,
    ) {
        self.spawn_task(name, move |publisher| {
            publisher.complete(task(&publisher.store));
        });
    }

    fn spawn_helper<T: Send + 'static>(
        &self,
        name: &'static str,
        command: impl FnOnce(&mut HelperClient) -> Result<T, ClientError> + Send + 'static,
        finish: impl FnOnce(ConfigPublisher, Result<T, HelperCommandError>) + Send + 'static,
    ) {
        self.spawn_task(name, move |publisher| {
            finish(publisher, with_helper(command));
        });
    }
}

/// Starts a thread; a parameter of `start_task` so a test can refuse it.
type SpawnThread = fn(&'static str, Box<dyn FnOnce() + Send>) -> std::io::Result<()>;

fn spawn_thread(name: &'static str, job: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    thread::Builder::new()
        .name(name.into())
        .spawn(job)
        .map(drop)
}

/// A refused thread goes down the channel the task's result would have taken:
/// the window keeps running and stops waiting for it.
fn start_task(
    spawn: SpawnThread,
    publisher: ConfigPublisher,
    name: &'static str,
    task: impl FnOnce(ConfigPublisher) + Send + 'static,
) {
    let tx = publisher.tx.clone();
    let repaint = publisher.repaint.clone();
    if let Err(error) = spawn(name, Box::new(move || task(publisher))) {
        tracing::error!(%error, task = name, "could not start a worker thread");
        emit(&tx, &repaint, WorkerEvent::TaskNotStarted);
    }
}

impl ConfigPublisher {
    fn publish_initial(&self) -> bool {
        self.publish_with_reconciliation(true)
    }

    fn publish(&self) -> bool {
        self.publish_with_reconciliation(false)
    }

    fn publish_with_reconciliation(&self, reconcile_on_start: bool) -> bool {
        // Loading and publication share one lock: a delayed reader must not
        // number an old snapshot after a newer mutation has been published.
        let mut generation = self
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let event = match self.store.load() {
            Ok(config) => {
                if reconcile_on_start && let Err(error) = reconcile_lists(&self.store) {
                    subscriptions::log_list_error("reconcile", &error);
                }
                *generation += 1;
                WorkerEvent::Config {
                    generation: *generation,
                    config,
                }
            }
            Err(error) => WorkerEvent::ConfigError(ConfigWorkerError::Store(error)),
        };
        emit(&self.tx, &self.repaint, event)
    }

    fn complete(&self, event: WorkerEvent) {
        self.publish();
        emit(&self.tx, &self.repaint, event);
    }
}

pub(crate) fn start(store: Store, tx: Sender<WorkerEvent>, repaint: Repaint) -> WorkerDispatcher {
    let desktop_proxy = DesktopProxyKeeper::new(&store);
    let publisher = ConfigPublisher {
        store,
        tx: tx.clone(),
        repaint: repaint.clone(),
        generation: Arc::new(Mutex::new(0)),
    };
    let watcher = publisher.clone();
    thread::Builder::new()
        .name("rosetun-config-watch".into())
        .spawn(move || {
            let mut previous = file_stamp(watcher.store.path()).ok();
            if !watcher.publish_initial() {
                return;
            }
            loop {
                thread::sleep(Duration::from_secs(2));
                match file_stamp(watcher.store.path()) {
                    Ok(stamp) if previous.as_ref() != Some(&stamp) => {
                        previous = Some(stamp);
                        if !watcher.publish() {
                            return;
                        }
                    }
                    Ok(_) => {}
                    Err(error) => {
                        previous = None;
                        if !emit(
                            &watcher.tx,
                            &watcher.repaint,
                            WorkerEvent::ConfigError(ConfigWorkerError::Metadata(error)),
                        ) {
                            return;
                        }
                    }
                }
            }
        })
        .expect("could not spawn config watcher");

    thread::Builder::new()
        .name("rosetun-helper-watch".into())
        .spawn(move || {
            let endpoint = rosetun_ipc::default_endpoint();
            let started = Instant::now();
            let mut available = None;
            let mut reached = false;
            loop {
                match HelperClient::connect(&endpoint, CLIENT_NAME) {
                    Ok(mut client) => {
                        reached = true;
                        log_helper_availability(&mut available, true);
                        if !emit(
                            &tx,
                            &repaint,
                            WorkerEvent::HelperAvailable {
                                version: client.helper_version().to_owned(),
                                protection: client.protection(),
                            },
                        ) {
                            return;
                        }
                        let mut last_status = None;
                        let mut quiet = 0;
                        loop {
                            match client.status() {
                                Ok(status) => {
                                    rosetun_core::follow_service_status(Some(&status));
                                    let wake = quiet >= QUIET_STATUS_LIMIT
                                        || status_changed(last_status.as_ref(), &status);
                                    quiet = if wake { 0 } else { quiet + 1 };
                                    last_status = Some(status.clone());
                                    let event = WorkerEvent::StatusAt(
                                        status,
                                        crate::display::monotonic_ms(),
                                    );
                                    let sent = if wake {
                                        emit(&tx, &repaint, event)
                                    } else {
                                        tx.send(event).is_ok()
                                    };
                                    if !sent {
                                        return;
                                    }
                                }
                                Err(error) => {
                                    rosetun_core::follow_service_status(None);
                                    log_helper_availability(&mut available, false);
                                    if !emit(&tx, &repaint, WorkerEvent::HelperUnavailable(error)) {
                                        return;
                                    }
                                    break;
                                }
                            }
                            thread::sleep(Duration::from_secs(1));
                        }
                    }
                    Err(error) => {
                        rosetun_core::follow_service_status(None);
                        log_helper_availability(&mut available, false);
                        if !emit(&tx, &repaint, WorkerEvent::HelperUnavailable(error)) {
                            return;
                        }
                    }
                }
                thread::sleep(helper_retry_delay(started.elapsed(), reached));
            }
        })
        .expect("could not spawn helper watcher");
    WorkerDispatcher {
        clipboard: Arc::new(Mutex::new(None)),
        desktop_proxy,
        publisher,
        connections: Arc::default(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FileStamp {
    Missing,
    Present { modified: SystemTime, length: u64 },
}

fn file_stamp(path: &Path) -> Result<FileStamp, std::io::Error> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(FileStamp::Present {
            modified: metadata.modified()?,
            length: metadata.len(),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(FileStamp::Missing),
        Err(error) => Err(error),
    }
}

fn with_helper<T>(
    operation: impl FnOnce(&mut HelperClient) -> Result<T, ClientError>,
) -> Result<T, HelperCommandError> {
    let mut client = HelperClient::connect(&rosetun_ipc::default_endpoint(), CLIENT_NAME)?;
    operation(&mut client).map_err(Into::into)
}

fn log_helper_availability(previous: &mut Option<bool>, available: bool) {
    if previous.replace(available) == Some(available) {
        return;
    }
    if available {
        tracing::info!("helper available");
    } else {
        tracing::warn!("helper unavailable");
    }
}

/// After sign-in the GUI often starts before the service answers; until it
/// has answered once, the first seconds retry quickly so the tray shows the
/// real state sooner.
const HELPER_STARTUP_WINDOW: Duration = Duration::from_secs(10);
const HELPER_STARTUP_RETRY: Duration = Duration::from_millis(250);
const HELPER_RETRY: Duration = Duration::from_secs(2);

/// The pause before the next attempt to reach the service. A connection lost
/// after the service answered keeps the ordinary pause.
fn helper_retry_delay(since_start: Duration, reached: bool) -> Duration {
    if !reached && since_start < HELPER_STARTUP_WINDOW {
        HELPER_STARTUP_RETRY
    } else {
        HELPER_RETRY
    }
}

/// Traffic-only status updates queue without waking the window; this many of them in a row
/// wake it anyway, so a hidden window drains the queue about once a minute.
const QUIET_STATUS_LIMIT: u32 = 60;

fn status_changed(last: Option<&Status>, next: &Status) -> bool {
    last.is_none_or(|last| {
        Status {
            traffic: next.traffic,
            ..last.clone()
        } != *next
    })
}

fn emit(tx: &Sender<WorkerEvent>, repaint: &Repaint, event: WorkerEvent) -> bool {
    if tx.send(event).is_err() {
        return false;
    }
    repaint.request();
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn test_publisher(test: &str) -> (ConfigPublisher, mpsc::Receiver<WorkerEvent>) {
        let path =
            std::env::temp_dir().join(format!("rosetun-gui-task-{test}-{}", std::process::id()));
        let (tx, rx) = mpsc::channel();
        let publisher = ConfigPublisher {
            store: Store::at(&path),
            tx,
            repaint: Repaint::of(eframe::egui::Context::default()),
            generation: Arc::new(Mutex::new(0)),
        };
        (publisher, rx)
    }

    #[test]
    fn a_refused_thread_is_reported_down_the_tasks_channel_and_the_task_does_not_run() {
        let (publisher, rx) = test_publisher("refused");
        start_task(
            |_, _| Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
            publisher,
            "rosetun-test",
            |_| panic!("the task has no thread to run on"),
        );
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(WorkerEvent::TaskNotStarted)
        ));
    }

    #[test]
    fn a_started_thread_runs_the_task_and_reports_nothing_more() {
        let (publisher, rx) = test_publisher("started");
        let (ran, done) = mpsc::channel();
        start_task(spawn_thread, publisher, "rosetun-test", move |_| {
            ran.send(()).unwrap();
        });
        done.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!matches!(rx.try_recv(), Ok(WorkerEvent::TaskNotStarted)));
    }

    #[test]
    fn the_service_is_retried_quickly_only_in_the_first_seconds_before_it_answers() {
        let fast = Duration::from_millis(250);
        let slow = Duration::from_secs(2);
        assert_eq!(helper_retry_delay(Duration::ZERO, false), fast);
        assert_eq!(
            helper_retry_delay(Duration::from_millis(9_999), false),
            fast
        );
        assert_eq!(helper_retry_delay(Duration::from_secs(10), false), slow);
        assert_eq!(helper_retry_delay(Duration::from_secs(60), false), slow);
    }

    #[test]
    fn a_connection_lost_after_the_service_answered_keeps_the_ordinary_pause() {
        let slow = Duration::from_secs(2);
        assert_eq!(helper_retry_delay(Duration::ZERO, true), slow);
        assert_eq!(helper_retry_delay(Duration::from_secs(3), true), slow);
        assert_eq!(helper_retry_delay(Duration::from_secs(60), true), slow);
    }

    #[test]
    fn missing_and_present_files_have_distinct_stamps() {
        let path = std::env::temp_dir().join(format!("rosetun-gui-stamp-{}", std::process::id()));
        assert_eq!(file_stamp(&path).unwrap(), FileStamp::Missing);
        fs::write(&path, b"{}").unwrap();
        assert!(matches!(
            file_stamp(&path).unwrap(),
            FileStamp::Present { length: 2, .. }
        ));
        fs::remove_file(&path).unwrap();
        assert_eq!(file_stamp(&path).unwrap(), FileStamp::Missing);
    }

    #[test]
    fn reload_and_publication_are_ordered_across_threads() {
        let path = std::env::temp_dir().join(format!("rosetun-gui-publish-{}", std::process::id()));
        let (tx, rx) = mpsc::channel();
        let publisher = ConfigPublisher {
            store: Store::at(&path),
            tx,
            repaint: Repaint::of(eframe::egui::Context::default()),
            generation: Arc::new(Mutex::new(0)),
        };
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let publisher = publisher.clone();
                thread::spawn(move || {
                    publisher
                        .store
                        .modify::<_, StoreError>(|config| {
                            config.rule_sets.push(rosetun_config::RuleSet::new(
                                RuleSetId::new(config.rule_sets.len().to_string()),
                                "Test",
                                rosetun_config::RuleTarget::Proxy,
                            ));
                            Ok(())
                        })
                        .unwrap();
                    assert!(publisher.publish());
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let mut last_count = 0;
        for generation in 1..=8 {
            let WorkerEvent::Config {
                generation: received,
                config,
            } = rx.recv().unwrap()
            else {
                panic!("expected a configuration");
            };
            assert_eq!(received, generation);
            assert!(config.rule_sets.len() >= last_count);
            last_count = config.rule_sets.len();
        }
        assert_eq!(last_count, 8);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn only_non_traffic_status_changes_wake_the_window() {
        let connected = Status {
            state: rosetun_config::ConnectionState::Connected,
            since_unix: Some(1_000),
            ..Status::default()
        };
        assert!(status_changed(None, &connected));
        let busier = Status {
            traffic: rosetun_config::Traffic {
                down_bps: 1_000,
                ..Default::default()
            },
            ..connected.clone()
        };
        assert!(!status_changed(Some(&connected), &busier));
        assert!(status_changed(Some(&busier), &Status::default()));
    }
}

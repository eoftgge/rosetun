use std::path::PathBuf;

use rosetun_config::{
    AppConfig, DelayMode, Exit, ExitId, List, ListId, LiveConnection, NodeId,
    ProtectionCapabilities, Rule, RuleSet, Status, Subscription, SubscriptionId,
};
use rosetun_core::{
    AddFromUrlError, AddedRules, AppliedSnapshot, ExitError, ExitInfo, ExitInfoError,
    HappImportError, HappImportReport, ListError, ListUpdateResult, MissingListCategory, Ping,
    Release, RemoveSubscriptionError, RenameSubscriptionError, RestoredRuleSets, RuleSetError,
    SelectNodeError, SelectRuleSetError, SettingChange, SettingsError, StoreError,
    SubscriptionUpdateResult, UpdateCheckError, UpdateReport, UpdateSubscriptionError,
};
use rosetun_ipc::{ClientError, ConnectRequest, ProbeResult, TunnelDelays};
use rosetun_processes::ProcessListError;

use super::{
    ConfigWorkerError, ExitRoute, FailureInterference, HelperCommandError, LockdownChange,
    RulesExportOutcome, RulesTransferError, ServiceGroupResult, SystemProxyOutcome,
    SystemProxyWish,
};
use crate::qr::QrError;
use crate::rules::ProcessGroup;

pub(crate) enum WorkerEvent {
    /// The system refused a thread, so the task's own result will never come.
    TaskNotStarted,
    Config {
        generation: u64,
        config: AppConfig,
    },
    ConfigError(ConfigWorkerError),
    SystemChecks {
        request: u64,
        results: Vec<rosetun_core::CheckResult>,
    },
    Connection(ConnectionEvent),
    Session(SessionEvent),
    Traffic(TrafficEvent),
    Rules(RulesEvent),
    Exits(ExitsEvent),
    Settings(SettingsEvent),
    Updates(UpdatesEvent),
    Subscriptions(SubscriptionsEvent),
    Lists(ListsEvent),
}

#[expect(
    clippy::large_enum_variant,
    reason = "only Connect carries ConnectRequest"
)]
pub(crate) enum ConnectionEvent {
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
    Disconnect(Result<(), HelperCommandError>),
    Reconnect(Result<Option<Box<ConnectRequest>>, HelperCommandError>),
    OpenNetwork(Result<(), HelperCommandError>),
    SystemProxy {
        wish: SystemProxyWish,
        outcome: SystemProxyOutcome,
    },
    LanAddress(Option<std::net::IpAddr>),
    JoinServiceGroup(ServiceGroupResult),
    SelectNode(Result<String, SelectNodeError>),
    SelectRuleSet(Result<(), SelectRuleSetError>),
    SetKillSwitch(Result<(), StoreError>),
    #[cfg(windows)]
    ServerPorts(Result<LockdownChange, HelperCommandError>),
    #[cfg(windows)]
    VirtualNetworks(Result<LockdownChange, HelperCommandError>),
    SetLockdown {
        enabled: bool,
        result: Result<LockdownChange, HelperCommandError>,
    },
    TunnelDelay(DelayMode, Result<TunnelDelays, HelperCommandError>),
}

#[expect(
    clippy::large_enum_variant,
    reason = "only Apply carries ConnectRequest"
)]
pub(crate) enum SessionEvent {
    Apply(Result<ConnectRequest, HelperCommandError>),
    RestoreApplied(Result<AppliedSnapshot, RuleSetError>),
    RestoreEdits(Result<AppliedSnapshot, RuleSetError>),
    TemporaryRules {
        request: u64,
        result: Result<Vec<Rule>, HelperCommandError>,
    },
}

pub(crate) enum TrafficEvent {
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
}

pub(crate) enum RulesEvent {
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
}

pub(crate) enum ExitsEvent {
    Save(Result<(), ExitError>),
    Rename(Result<(), ExitError>),
    Delete {
        id: ExitId,
        result: Result<usize, ExitError>,
    },
}

pub(crate) enum SettingsEvent {
    SetInterfaceScale(Result<(), SettingsError>),
    SetLanguage(Result<(), SettingsError>),
    SetAccent(Result<(), SettingsError>),
    Setting(SettingChange, Result<(), SettingsError>),
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    AutostartLoaded(std::io::Result<rosetun_shell::AutostartState>),
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    SetAutostart(std::io::Result<rosetun_shell::AutostartState>),
    SkipVersion(Result<(), SettingsError>),
    #[cfg(any(windows, target_os = "linux", test))]
    AnnounceUpdate,
    SetDns(Result<(), SettingsError>),
    ResetSettings(Result<(), SettingsError>),
    SetVerboseLog(Result<(), SettingsError>),
    #[cfg(any(windows, target_os = "linux"))]
    ReportSaved {
        result: std::io::Result<Option<PathBuf>>,
        new_checks: Option<Vec<rosetun_core::CheckResult>>,
    },
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    OpenFolder(Result<(), std::io::Error>),
}

pub(crate) enum UpdatesEvent {
    Check {
        checked_at: u64,
        result: Result<Option<Release>, UpdateCheckError>,
    },
    Progress {
        version: String,
        received: u64,
        total: Option<u64>,
    },
    Downloaded {
        version: String,
        result: Result<rosetun_core::DownloadedUpdate, rosetun_core::UpdateDownloadError>,
    },
    /// Setup answered: `None` when it installed without closing this window.
    Install(Option<crate::state::UpdateFailure>),
    Sponsors(Vec<rosetun_core::Sponsor>),
}

pub(crate) enum SubscriptionsEvent {
    FavoritesSaved(Option<rosetun_core::Favorites>),
    ConfigFilePicked(Result<Option<(String, String)>, RulesTransferError>),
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
    Update {
        id: SubscriptionId,
        result: Result<(Subscription, UpdateReport), UpdateSubscriptionError>,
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
    UpdateAll {
        subscriptions: Result<Vec<SubscriptionUpdateResult>, StoreError>,
        lists: Result<Vec<ListUpdateResult>, StoreError>,
    },
    Remove {
        id: SubscriptionId,
        result: Result<(), RemoveSubscriptionError>,
    },
    RenameSubscription(Result<(), RenameSubscriptionError>),
    MoveSubscription(Result<(), rosetun_core::MoveSubscriptionError>),
    AnswerOptions(Result<(), rosetun_core::AnswerOptionsError>),
}

pub(crate) enum ListsEvent {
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
    UpdateList {
        id: ListId,
        result: Result<List, ListError>,
        manual: bool,
    },
}

macro_rules! impl_from_event {
    ($sub:ident => $variant:ident) => {
        impl From<$sub> for WorkerEvent {
            fn from(event: $sub) -> Self {
                Self::$variant(event)
            }
        }
    };
}

impl_from_event!(ConnectionEvent => Connection);
impl_from_event!(SessionEvent => Session);
impl_from_event!(TrafficEvent => Traffic);
impl_from_event!(RulesEvent => Rules);
impl_from_event!(ExitsEvent => Exits);
impl_from_event!(SettingsEvent => Settings);
impl_from_event!(UpdatesEvent => Updates);
impl_from_event!(SubscriptionsEvent => Subscriptions);
impl_from_event!(ListsEvent => Lists);

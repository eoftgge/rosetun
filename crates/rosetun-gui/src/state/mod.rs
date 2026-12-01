use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rosetun_config::{
    AccentPreset, AppConfig, ConnectionMode, DelayMode, DnsSettings, ExitId, ExitTarget,
    LanguageSetting, ListId, ListSource, NodeId, ProtectionCapabilities, RuleId, RuleMatcher,
    RuleSetId, RuleTarget, RuleTemplate, Status, SubscriptionId, XrayUse,
};
use rosetun_core::{
    AddOptions, AppliedSnapshot, DnsPreset, NewExit, RuleDestination, RuleSetsSnapshot,
    SettingChange,
};
use rosetun_ipc::{ClientError, ConnectRequest};

use crate::display;
use crate::rules::TypeFilter;
use crate::worker::{ConfigWorkerError, FailureInterference, SystemProxyWish, WorkerEvent};

mod connection;
mod exits;
mod lists;
#[cfg(any(windows, target_os = "linux"))]
mod quit;
mod route_reason;
mod rules;
mod session;
mod settings;
mod subscriptions;
mod system_checks;
mod system_proxy;
mod traffic;
mod updates;

pub(crate) use connection::{ExitLookup, ExitRoute, SessionExitRow, TunnelDelay, primary_label};
use exits::ExitsState;
#[cfg(test)]
pub(crate) use exits::{DeleteExitDialog, RenameExitDialog};
pub(crate) use exits::{ExitDialog, ExitKind};
use lists::ListsState;
pub(crate) use lists::{
    AddListDialog, ListOutcome, RulesTab, matcher_uses_list, source_file_name, used_by,
};
#[cfg(test)]
pub(crate) use lists::{RemoveListDialog, RenameListDialog};
#[cfg(any(windows, target_os = "linux"))]
pub(crate) use quit::QuitDecision;
#[cfg(any(windows, target_os = "linux"))]
use quit::QuitState;
#[cfg(test)]
pub(crate) use rules::NameDialog;
#[cfg(test)]
pub(crate) use rules::PROCESS_LIST_STALE_MS;
use rules::RulesState;
pub(crate) use rules::{
    AddRuleDialog, AddressError, CheckLine, ChosenProgram, GroupItemKind, MAX_ADDRESSES,
    MAX_PROGRAMS, NameDialogKind, RecentSite, RuleInputKind, UndoNotice,
};
use session::SessionState;
pub(crate) use session::{RequestInputs, SessionPart};
use settings::SettingsState;
pub(crate) use settings::{AboutFolder, SettingsSection};
#[cfg(any(windows, target_os = "linux", test))]
pub(crate) use subscriptions::OpenedLink;
use subscriptions::SubscriptionsState;
pub(crate) use subscriptions::{
    AddDialog, ImportTab, PingResult, QrSource, QrStage, UpdateOutcome, UserAgentChoice,
    UserAgentDraft, shared_auto_update_hours,
};
#[cfg(test)]
pub(crate) use subscriptions::{RemoveDialog, RenameDialog};
use system_checks::SystemChecksState;
use traffic::TrafficState;
pub(crate) use traffic::{
    ConnectionRow, ConnectionsNotice, ConnectionsTab, ConnectionsView, ProgramGroup, RouteFilter,
    TrafficRange, program_rule, site_rule,
};
use updates::UpdatesState;
pub(crate) use updates::{UpdateDownload, UpdateFailure};

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

#[derive(Default)]
pub(crate) struct Operations {
    pub(crate) helper: bool,
    pub(crate) selection: bool,
    pub(crate) rules: bool,
    pub(crate) rules_edit: bool,
    pub(crate) kill_switch: bool,
    pub(crate) lockdown: bool,
    /// When the running settings save started, by `display::monotonic_ms`.
    pub(crate) settings: Option<u64>,
    pub(crate) updating: BTreeSet<SubscriptionId>,
    pub(crate) updating_lists: BTreeSet<ListId>,
    pub(crate) pinging: BTreeSet<SubscriptionId>,
    pub(crate) update_all: bool,
    pub(crate) removing: bool,
    pub(crate) renaming: bool,
    pub(crate) moving_subscription: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub(crate) enum Screen {
    #[default]
    Connection,
    Traffic,
    Rules,
    Settings,
}

/// Adding this account to the service's group, when the socket refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ServiceGroup {
    #[default]
    Offered,
    Joining,
    Failed,
    /// Takes effect after a restart.
    Joined,
}

pub(crate) struct State {
    pub(crate) config: AppConfig,
    pub(crate) config_ready: bool,
    auto_connect_pending: bool,
    /// Started by the installer after an upgrade that held the network
    /// closed: connect at start whatever "Connect at startup" says.
    after_upgrade: bool,
    /// The connect in flight is that start's.
    #[cfg(any(windows, target_os = "linux", test))]
    after_upgrade_connect: bool,
    /// This run took over from one an upgrade replaced: a hold on the first
    /// status means it should connect.
    #[cfg(any(target_os = "linux", test))]
    relaunched: bool,
    /// The service answered since the last look, even if only to refuse this
    /// program's protocol.
    #[cfg(any(target_os = "linux", test))]
    helper_answered: bool,
    pub(crate) service_group: ServiceGroup,
    /// That start found nothing to connect to, or its connect failed: the
    /// window should show why the network is closed.
    #[cfg(any(windows, target_os = "linux", test))]
    upgrade_attention: bool,
    /// A server picked in the tray while disconnected connects once it is saved.
    connect_after_choice: bool,
    pub(crate) subscriptions: SubscriptionsState,
    pub(crate) updates: UpdatesState,
    status_received: bool,
    pub(crate) config_generation: u64,
    pub(crate) config_error: Option<ConfigWorkerError>,
    pub(crate) status: Status,
    pub(crate) tunnel_delay: TunnelDelay,
    /// The mode `tunnel_delay` was asked in. A number never outlives the mode
    /// it was measured in: a new mode starts the check again.
    tunnel_delay_mode: DelayMode,
    delay_last_auto: Option<u64>,
    pub(crate) session: SessionState,
    pub(crate) exit: ExitLookup,
    exit_route: Option<ExitRoute>,
    exit_generation: u64,
    pub(crate) exit_revealed: bool,
    /// The technical reason under a failure is expanded; window state only.
    pub(crate) failure_details_open: bool,
    pub(crate) traffic: TrafficState,
    pub(crate) helper_available: bool,
    /// What the helper can give, kept across a lost connection: it describes
    /// the system, not the link. `None` until the first answer, and then
    /// nothing is shown as unavailable.
    pub(crate) protection: Option<ProtectionCapabilities>,
    pub(crate) helper_version: Option<String>,
    pub(crate) helper_error: Option<ClientError>,
    pub(crate) operation_error: Option<String>,
    pub(crate) failure_interference: Option<FailureInterference>,
    pub(crate) system_checks: SystemChecksState,
    failure_interference_checked: bool,
    failure_interference_request: u64,
    pub(crate) cancel_in_flight: bool,
    connect_in_flight: bool,
    cancelled_connect: bool,
    deferred_connect: Option<ConnectRequest>,
    pub(crate) screen: Screen,
    pub(crate) rules: RulesState,
    pub(crate) lists: ListsState,
    pub(crate) exits: ExitsState,
    pub(crate) settings: SettingsState,
    pub(crate) operations: Operations,
    pub(crate) protection_confirmation: bool,
    pub(crate) proxy_kill_switch_confirmation: bool,
    /// The Lockdown value waiting for the user's confirmation.
    pub(crate) lockdown_confirmation: Option<bool>,
    lockdown_lan_pending: bool,
    pub(crate) system_proxy: system_proxy::SystemProxySync,
    /// The Lockdown command in flight only brings its LAN access in line
    /// with the saved "Local network" value.
    lockdown_lan_sync: bool,
    /// The administrator prompt for a "Local network" change was declined:
    /// the setting is saved, but Lockdown keeps its previous LAN access.
    pub(crate) lockdown_lan_kept: bool,
    /// The GUI runs outside the scope Lockdown permits (Linux): under Lockdown
    /// it has no network without a session.
    pub(crate) outside_scope: bool,
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) quit: QuitState,
}

impl Default for State {
    fn default() -> Self {
        Self {
            config: AppConfig::default(),
            config_ready: false,
            auto_connect_pending: true,
            after_upgrade: false,
            #[cfg(any(windows, target_os = "linux", test))]
            after_upgrade_connect: false,
            #[cfg(any(target_os = "linux", test))]
            relaunched: false,
            #[cfg(any(target_os = "linux", test))]
            helper_answered: false,
            service_group: ServiceGroup::default(),
            #[cfg(any(windows, target_os = "linux", test))]
            upgrade_attention: false,
            connect_after_choice: false,
            subscriptions: SubscriptionsState::default(),
            updates: UpdatesState::default(),
            status_received: false,
            config_generation: 0,
            config_error: None,
            status: Status::default(),
            tunnel_delay: TunnelDelay::Idle,
            tunnel_delay_mode: DelayMode::default(),
            delay_last_auto: None,
            session: SessionState::default(),
            exit: ExitLookup::None,
            exit_route: None,
            exit_generation: 0,
            exit_revealed: false,
            failure_details_open: false,
            traffic: TrafficState::default(),
            helper_available: false,
            protection: None,
            helper_version: None,
            helper_error: None,
            operation_error: None,
            failure_interference: None,
            system_checks: SystemChecksState::default(),
            failure_interference_checked: false,
            failure_interference_request: 0,
            cancel_in_flight: false,
            connect_in_flight: false,
            cancelled_connect: false,
            deferred_connect: None,
            screen: Screen::default(),
            rules: RulesState::default(),
            lists: ListsState::default(),
            exits: ExitsState::default(),
            settings: SettingsState::default(),
            operations: Operations::default(),
            protection_confirmation: false,
            proxy_kill_switch_confirmation: false,
            lockdown_confirmation: None,
            lockdown_lan_pending: false,
            system_proxy: system_proxy::SystemProxySync::default(),
            lockdown_lan_sync: false,
            lockdown_lan_kept: false,
            outside_scope: false,
            #[cfg(any(windows, target_os = "linux"))]
            quit: QuitState::default(),
        }
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "some actions are kept for upcoming flows")
)]
pub(crate) enum Action {
    ShowConnection,
    OpenTraffic,
    SetTrafficRange(TrafficRange),
    SetConnectionsTab(ConnectionsTab),
    SetConnectionsFilter(String),
    SetConnectionsView(ConnectionsView),
    SetConnectionsRoute(RouteFilter),
    /// Show or hide a program's connections under it, by path.
    ToggleProgramGroup(Option<String>),
    /// Keep the programs where they stand while the user works with the list.
    HoldConnectionOrder(bool),
    /// By the engine's connection id; `None` closes the details.
    SelectConnection(Option<String>),
    CloseConnection(String),
    OpenSettings,
    #[cfg(windows)]
    WindowMinimized,
    OpenSettingsSection(SettingsSection),
    CheckSystem,
    ShowSystemChecks,
    OpenLanSettings,
    SetInterfaceScale(u16),
    SetLanguage(LanguageSetting),
    SetAccent(AccentPreset),
    SetReduceMotion(bool),
    SetShowCountryFlags(bool),
    /// How the main screen measures the delay.
    SetDelayMode(DelayMode),
    #[cfg(any(windows, target_os = "linux"))]
    SetAutostart(bool),
    #[cfg(any(windows, target_os = "linux"))]
    SetCloseToTray(bool),
    #[cfg(any(windows, target_os = "linux"))]
    SetOnQuit(rosetun_config::QuitAction),
    #[cfg(any(windows, target_os = "linux"))]
    SetRememberQuit(bool),
    #[cfg(any(windows, target_os = "linux"))]
    CancelQuit,
    /// The quit question's answer; `disconnect` turns the VPN off first.
    #[cfg(any(windows, target_os = "linux"))]
    Quit {
        disconnect: bool,
    },
    #[cfg(any(windows, target_os = "linux"))]
    SetNotifications(bool),
    SetConnectOnStart(bool),
    SetAutoReconnect(bool),
    SetAllowLan(bool),
    SetConnectionMode(ConnectionMode),
    ApplyConnectionMode,
    SetLocalProxyPort(u16),
    SetShareOnLan(bool),
    SetPrivateNetworks(bool),
    SetXray(XrayUse),
    SetTlsFragment(bool),
    SaveTlsFragment,
    EnableXrayAutoAndConnect,
    SetAutoUpdateSubscriptions(bool),
    SetAutoUpdateLists(bool),
    SetSubscriptionsViaVpn(bool),
    SetCheckUpdates(bool),
    CheckUpdatesNow,
    SkipVersion,
    /// Download and check the installer of the offered version.
    DownloadUpdate,
    CancelUpdateDownload,
    /// Run the checked installer; asks first while a session is up.
    InstallUpdate,
    ConfirmInstallUpdate(bool),
    /// The tray announced this version; saved so it is announced once.
    #[cfg(any(windows, target_os = "linux", test))]
    AnnounceUpdate(String),
    SaveDns,
    SelectCustomDns,
    SetDnsPreset(DnsPreset),
    RequestResetSettings,
    CancelResetSettings,
    ConfirmResetSettings,
    SetVerboseLog(bool),
    #[cfg(any(windows, target_os = "linux"))]
    SaveReport,
    #[cfg(any(windows, target_os = "linux"))]
    ShowReportFolder,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    OpenFolder(AboutFolder),
    OpenRules,
    OpenActiveRules,
    ShowLists,
    ShowRuleSets,
    OpenAddList,
    CancelAddList,
    BrowseListFile,
    SubmitAddList,
    UpdateListManual(ListId),
    UpdateListFile(ListId),
    RequestListPreset(&'static str),
    CancelListPreset,
    ConfirmListPreset,
    ImportHappRouting,
    DismissHappRouting,
    OpenRenameList(ListId),
    CancelRenameList,
    SubmitRenameList,
    OpenRemoveList(ListId),
    CancelRemoveList,
    ConfirmRemoveList,
    DismissListsError,
    ShowExits,
    ShowExitRules(ExitId),
    OpenNewExit,
    OpenEditExit(ExitId),
    CancelExitDialog,
    SubmitExitDialog,
    OpenRenameExit(ExitId),
    CancelRenameExit,
    SubmitRenameExit,
    RequestDeleteExit(ExitId),
    CancelDeleteExit,
    ConfirmDeleteExit,
    ChooseRuleSet(RuleSetId),
    SetRuleTypeFilter(TypeFilter),
    SetRuleTargetFilter(Option<RuleTarget>),
    SetRuleExitFilter(ExitId),
    SelectRule {
        rule: RuleId,
        additive: bool,
        range: bool,
    },
    SelectVisibleRules,
    ClearRuleSelection,
    /// From the answer of "Check an address or program": the table shows the rule.
    ShowCheckedRule(RuleId),
    OpenCreateSet,
    OpenRenameSet,
    CancelSetName,
    SubmitSetName,
    /// Arrow keys: the rule above or below the selected one becomes the selection.
    StepRuleSelection {
        down: bool,
    },
    RequestDeleteSet,
    CancelDeleteSet,
    ConfirmDeleteSet,
    /// Deleted at once: the notice and Ctrl+Z bring it back.
    DeleteRule(RuleId),
    DeleteSelectedRules,
    UndoRules,
    RedoRules,
    /// The active set goes back to the rules the running session uses.
    RevertRules,
    SetDefaultTarget(RuleTarget),
    OpenTemplatesCatalog,
    CloseTemplatesCatalog,
    AddPresetGroup(RuleTemplate, RuleDestination),
    ToggleGroupExpanded(RuleId),
    OpenGroupSelection,
    CancelGroupSelection,
    SubmitGroupSelection,
    AddRulesToGroup(Vec<RuleId>, RuleId),
    UngroupRule(RuleId),
    RemoveGroupItem(RuleId, usize),
    OpenNewGroup,
    CancelGroupEditor,
    SubmitGroupEditor,
    OpenRulesExport(bool),
    ConfirmRulesExport(bool),
    ReadRulesImport(bool),
    ConfirmRulesImport(bool),
    CancelRulesExchange,
    OpenAddRule,
    /// From the Traffic tab: the add-rule dialog of the active set with this condition.
    OpenAddRuleFor(RuleMatcher),
    OpenEditRule(RuleId),
    CancelAddRule,
    SelectRuleInput(RuleInputKind),
    CorrectRuleIps,
    RefreshProcesses,
    #[cfg(windows)]
    BrowseExecutable,
    SubmitAddRule,
    AddTemporary(Vec<RuleMatcher>, RuleDestination),
    RemoveTemporary(RuleId),
    KeepTemporary(RuleId),
    SetRuleTarget(RuleId, RuleDestination),
    SetRuleEnabled(RuleId, bool),
    DropRule(RuleId, usize),
    DropRules(Vec<RuleId>, usize),
    MoveRuleToTop(RuleId),
    MoveSelectedRulesToTop,
    MoveSelectedRulesToEnd,
    Primary,
    CancelConnection,
    /// Lifts the hold an upgrade left on the network.
    OpenNetwork,
    /// Adds this account to the group that may reach the service.
    JoinServiceGroup,
    Apply,
    RestoreMyEdits,
    RequestProtectionOff,
    KeepBlocked,
    ConfirmProtectionOff,
    SelectNode(SubscriptionId, NodeId),
    /// The tray's item: the same session again, without dropping its protection.
    #[cfg(any(windows, target_os = "linux", test))]
    Reconnect,
    /// The tray's server list: as `SelectNode`, and a disconnected tunnel connects.
    #[cfg(any(windows, target_os = "linux", test))]
    SelectNodeFromTray(SubscriptionId, NodeId),
    RevealServer,
    RevealDone,
    ToggleExitReveal,
    ToggleFailureDetails,
    MeasureDelay,
    SelectRuleSet(Option<RuleSetId>),
    SetKillSwitch(bool),
    ConfirmProxyKillSwitch,
    CancelProxyKillSwitch,
    RequestLockdown(bool),
    CancelLockdown,
    ConfirmLockdown,
    ToggleExpanded(SubscriptionId),
    DropSubscription(SubscriptionId, usize),
    OpenAdd,
    #[cfg(any(windows, target_os = "linux", test))]
    OpenLink(OpenedLink),
    CancelAdd,
    SubmitAdd,
    PickConfigFile,
    ReadQr(QrSource),
    CancelQr,
    ChooseQrLink(usize),
    Update(SubscriptionId),
    Ping(SubscriptionId),
    PingNode(SubscriptionId, NodeId),
    FullCheck(SubscriptionId),
    FullCheckNode(SubscriptionId, NodeId),
    UpdateAll,
    RequestRemove(SubscriptionId),
    CancelRemove,
    ConfirmRemove,
    RequestRename(SubscriptionId),
    CancelRename,
    SubmitRename,
    DismissOperationError,
    DismissApplyFailure,
    DismissConfigError,
    DismissOutcome(SubscriptionId),
}

pub(crate) enum Job {
    SyncSystemProxy(SystemProxyWish),
    ReadLanAddress,
    Connect(RequestInputs),
    CheckSystem {
        request: u64,
        own_alias: String,
        /// A tunnel or its protection carries the traffic: no DNS check.
        guarded: bool,
    },
    CheckFailureInterference {
        request: u64,
        own_alias: String,
    },
    Apply(Box<ConnectRequest>),
    RestoreApplied(AppliedSnapshot),
    RestoreEdits(AppliedSnapshot),
    LoadTemporaryRules(u64),
    Disconnect,
    #[cfg(any(windows, target_os = "linux", test))]
    Reconnect,
    OpenNetwork,
    JoinServiceGroup,
    SetInterfaceScale(u16),
    SetLanguage(LanguageSetting),
    SetAccent(AccentPreset),
    Setting(SettingChange),
    #[cfg(any(windows, target_os = "linux"))]
    LoadAutostart,
    #[cfg(any(windows, target_os = "linux"))]
    SetAutostart(bool),
    SkipVersion(String),
    #[cfg(any(windows, target_os = "linux", test))]
    AnnounceUpdate(String),
    CheckUpdates,
    DownloadUpdate {
        version: String,
        via_vpn: bool,
        cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    },
    InstallUpdate(rosetun_core::DownloadedUpdate),
    SetDns(DnsSettings),
    ResetSettings,
    SetVerboseLog(bool),
    #[cfg(any(windows, target_os = "linux"))]
    SaveReport {
        snapshot: Box<crate::report::ReportSnapshot>,
        own_alias: String,
    },
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    OpenFolder(PathBuf),
    SelectNode(SubscriptionId, NodeId),
    SelectRuleSet(Option<RuleSetId>),
    CreateRuleSet(String),
    RenameRuleSet(RuleSetId, String),
    DeleteRuleSet(RuleSetId),
    SetDefaultTarget(RuleSetId, RuleTarget),
    WriteRules(String, bool),
    ReadRules(bool),
    ImportRules(
        RuleSetId,
        rosetun_config::rules_exchange::Preview,
        bool,
        bool,
    ),
    LoadProcesses(u64),
    #[cfg(windows)]
    BrowseExecutable,
    AddRule(RuleSetId, RuleMatcher, RuleDestination),
    AddRules(RuleSetId, Vec<RuleMatcher>, RuleDestination),
    UpdateRule(RuleSetId, RuleId, RuleMatcher, RuleDestination),
    SetRuleTarget(RuleSetId, RuleId, RuleDestination),
    CreateExit(NewExit),
    SaveExit {
        id: Option<ExitId>,
        name: String,
        target: ExitTarget,
        via: Option<ExitId>,
    },
    RenameExit(ExitId, String),
    DeleteExit(ExitId),
    SetRuleEnabled(RuleSetId, RuleId, bool),
    MoveRule(RuleSetId, RuleId, usize),
    MoveRules(RuleSetId, Vec<RuleId>, usize),
    RemoveRule(RuleSetId, RuleId),
    RemoveRules(RuleSetId, Vec<RuleId>),
    GroupRules(RuleSetId, Vec<RuleId>, String, RuleDestination),
    AddRulesToGroup(RuleSetId, Vec<RuleId>, RuleId),
    UngroupRule(RuleSetId, RuleId),
    RemoveGroupItem(RuleSetId, RuleId, usize),
    RestoreRuleSets(RuleSetsSnapshot),
    SetKillSwitch(bool),
    SetLockdown(bool),
    Add {
        input: String,
        options: AddOptions,
    },
    SaveProxy(Option<SubscriptionId>, Box<rosetun_config::Node>),
    ImportConfig {
        body: String,
        name: Option<String>,
        default_name: String,
    },
    PickConfigFile,
    ReadQr {
        request: u64,
        source: QrSource,
    },
    PollScreenClip {
        request: u64,
        sequence: u32,
    },
    Update(SubscriptionId),
    UpdateList(ListId),
    UpdateListManual(ListId),
    UpdateListFile(ListId),
    AddListUrl(String, String),
    AddListFile(PathBuf, String),
    BrowseListFile,
    InspectListCategories {
        revision: u64,
        temporary: Vec<rosetun_config::Rule>,
    },
    RenameList(ListId, String, bool),
    RemoveList(ListId),
    ImportHappRouting {
        routing: Box<rosetun_core::HappRouting>,
        fallback_name: String,
        activate: bool,
    },
    Ping(SubscriptionId),
    PingNode(SubscriptionId, NodeId),
    FullCheck(SubscriptionId),
    FullCheckNode(SubscriptionId, NodeId),
    TunnelDelay(DelayMode),
    Connections,
    ProgramNames(Vec<String>),
    SessionLists {
        request: u64,
        session: Box<ConnectRequest>,
    },
    /// The lists of the rules "Check an address or program" goes through.
    CheckLists {
        request: u64,
        session: Box<ConnectRequest>,
    },
    CloseConnection(String),
    LookupExit {
        generation: u64,
        route: ExitRoute,
    },
    UpdateAll,
    Remove(SubscriptionId),
    RenameSubscription(SubscriptionId, String, Option<String>),
    MoveSubscription(SubscriptionId, usize),
}

impl State {
    pub(crate) fn text(&self, value: &str) -> String {
        redact(&self.config, value)
    }

    /// How long until the earliest scheduled `take_*` becomes due; `None` when nothing is scheduled.
    pub(crate) fn next_wake(&self, now: u64) -> Option<Duration> {
        [
            self.temporary_load_due(),
            self.auto_update_due(),
            self.update_check_due(now),
            self.tunnel_delay_due(),
            self.connections_due(),
            self.screen_clip_due(),
        ]
        .into_iter()
        .flatten()
        .min()
        .map(|due| Duration::from_secs(due.saturating_sub(now)))
    }

    /// No result will come for what was just asked, and which task it was does
    /// not matter here: a button left waiting would stay disabled for good. A
    /// task still running elsewhere reports as usual.
    fn task_not_started(&mut self) {
        self.rules.exchange.busy = false;
        self.operations = Operations::default();
        self.connect_in_flight = false;
        self.cancel_in_flight = false;
        self.operation_error = Some(self.text(&tr!("error-task-not-started")));
    }

    pub(crate) fn reduce(&mut self, event: WorkerEvent) {
        self.finish_rule_step(&event);
        match event {
            WorkerEvent::RulesRead(result) => self.reduce_rules_read(result),
            WorkerEvent::RulesWritten(result) => self.reduce_rules_written(result),
            WorkerEvent::ImportRules(result) => self.finish_import_rules(result),
            WorkerEvent::TaskNotStarted => self.task_not_started(),
            WorkerEvent::Config { generation, config } => {
                if generation <= self.config_generation {
                    return;
                }
                self.config_generation = generation;
                self.config = config;
                self.restart_delay_after_mode_change();
                self.cache_config_request();
                if !self.config_ready {
                    self.restore_found_update();
                }
                self.config_ready = true;
                self.config_error = None;
                if self.settings.screen.opened && !self.settings.screen.dirty {
                    self.settings.screen.sync_dns(&self.config.settings.dns);
                }
                if self.settings.screen.opened && !self.settings.screen.fragment_dirty {
                    self.settings
                        .screen
                        .sync_fragment(&self.config.settings.tls_fragment);
                }
                self.reconcile_subscriptions();
                self.reconcile_lists();
                self.reconcile_exits();
                self.reconcile_selected_set();
                self.request_list_inspection();
                self.apply_pending_link();
            }
            WorkerEvent::ConfigError(error) => self.config_error = Some(error),
            WorkerEvent::SystemChecks { request, results } => {
                self.reduce_system_checks(request, results);
            }
            #[cfg(test)]
            event @ WorkerEvent::Status(_) => self.reduce_connection(event),
            event @ (WorkerEvent::HelperAvailable { .. }
            | WorkerEvent::HelperUnavailable(_)
            | WorkerEvent::StatusAt(_, _)
            | WorkerEvent::FailureInterference { .. }
            | WorkerEvent::Exit { .. }
            | WorkerEvent::ConnectSnapshot(_)
            | WorkerEvent::Connect(_)
            | WorkerEvent::Disconnect(_)
            | WorkerEvent::OpenNetwork(_)
            | WorkerEvent::SystemProxy { .. }
            | WorkerEvent::LanAddress(_)
            | WorkerEvent::JoinServiceGroup(_)
            | WorkerEvent::SelectNode(_)
            | WorkerEvent::SelectRuleSet(_)
            | WorkerEvent::SetKillSwitch(_)
            | WorkerEvent::SetLockdown { .. }
            | WorkerEvent::TunnelDelay(..)) => self.reduce_connection(event),
            #[cfg(any(windows, target_os = "linux", test))]
            event @ WorkerEvent::Reconnect(_) => self.reduce_connection(event),
            event @ WorkerEvent::TemporaryRules { .. } => self.reduce_session(event),
            WorkerEvent::Connections {
                result,
                received_ms,
            } => self.reduce_connections(result, received_ms),
            WorkerEvent::ProgramNames(names) => self.reduce_program_names(names),
            WorkerEvent::SessionLists { request, result } => {
                self.reduce_session_lists(request, result);
            }
            WorkerEvent::CheckLists { request, result } => {
                self.reduce_check_lists(request, result);
            }
            WorkerEvent::CloseConnection(result) => self.reduce_close_connection(result),
            event @ (WorkerEvent::Apply(_)
            | WorkerEvent::RestoreApplied(_)
            | WorkerEvent::RestoreEdits(_)) => self.reduce_session(event),
            event @ (WorkerEvent::CreateRuleSet(_)
            | WorkerEvent::RenameRuleSet(_)
            | WorkerEvent::DeleteRuleSet(_)
            | WorkerEvent::SetDefaultTarget(_)
            | WorkerEvent::Processes { .. }
            | WorkerEvent::AddRule(_)
            | WorkerEvent::AddRules(_)
            | WorkerEvent::UpdateRule(_)
            | WorkerEvent::SetRuleTarget(_)
            | WorkerEvent::CreateExit(_)
            | WorkerEvent::SetRuleEnabled(_)
            | WorkerEvent::MoveRule(_)
            | WorkerEvent::MoveRules(_)
            | WorkerEvent::RemoveRule(_)
            | WorkerEvent::RemoveRules(_)
            | WorkerEvent::GroupRules(_)
            | WorkerEvent::AddRulesToGroup(_)
            | WorkerEvent::UngroupRule(_)
            | WorkerEvent::RemoveGroupItem(_)
            | WorkerEvent::RestoreRuleSets(_)) => self.reduce_rules(event),
            #[cfg(windows)]
            event @ WorkerEvent::BrowsedExecutable(_) => self.reduce_rules(event),
            event @ (WorkerEvent::SaveExit(_)
            | WorkerEvent::RenameExit(_)
            | WorkerEvent::DeleteExit { .. }) => self.reduce_exits(event),
            event @ (WorkerEvent::SetInterfaceScale(_)
            | WorkerEvent::SetLanguage(_)
            | WorkerEvent::SetAccent(_)
            | WorkerEvent::Setting(_, _)
            | WorkerEvent::SkipVersion(_)
            | WorkerEvent::SetDns(_)
            | WorkerEvent::ResetSettings(_)
            | WorkerEvent::SetVerboseLog(_)) => self.reduce_settings(event),
            #[cfg(any(windows, target_os = "linux", test))]
            WorkerEvent::AnnounceUpdate => self.reduce_settings(event),
            #[cfg(any(windows, target_os = "linux"))]
            event @ (WorkerEvent::AutostartLoaded(_) | WorkerEvent::SetAutostart(_)) => {
                self.reduce_settings(event);
            }
            #[cfg(any(windows, target_os = "linux"))]
            event @ WorkerEvent::ReportSaved { .. } => {
                self.reduce_settings(event);
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            event @ WorkerEvent::OpenFolder(_) => {
                self.reduce_settings(event);
            }
            WorkerEvent::UpdateCheck { checked_at, result } => {
                self.reduce_updates(result, checked_at);
            }
            event @ (WorkerEvent::UpdateProgress { .. }
            | WorkerEvent::UpdateDownloaded { .. }
            | WorkerEvent::UpdateInstall(_)) => self.reduce_update_download(event),
            event @ (WorkerEvent::Qr { .. } | WorkerEvent::QrScreenClip { .. }) => {
                self.reduce_qr(event);
            }
            event @ (WorkerEvent::Add(_)
            | WorkerEvent::ConfigFilePicked(_)
            | WorkerEvent::Update { .. }
            | WorkerEvent::Ping { .. }
            | WorkerEvent::PingDone(_)
            | WorkerEvent::FullCheck { .. }) => self.reduce_subscriptions(event),
            event @ (WorkerEvent::UpdateAll { .. }
            | WorkerEvent::Remove { .. }
            | WorkerEvent::RenameSubscription(_)
            | WorkerEvent::MoveSubscription(_)) => self.reduce_subscriptions(event),
            event @ (WorkerEvent::BrowsedListFile(_)
            | WorkerEvent::FileDialogUnavailable
            | WorkerEvent::AddList(_)
            | WorkerEvent::ListAvailability { .. }
            | WorkerEvent::UpdateList { .. }
            | WorkerEvent::FileListUpdateCancelled(_)
            | WorkerEvent::RenameList(_)
            | WorkerEvent::RemoveList(_)
            | WorkerEvent::ImportHappRouting(_)) => self.reduce_lists(event),
        }
    }

    pub(crate) fn act(&mut self, action: Action) -> Option<Job> {
        let job = self.act_area(action);
        if let Some(job) = &job {
            self.begin_rule_step(job);
        }
        job
    }

    fn act_area(&mut self, action: Action) -> Option<Job> {
        match action {
            action @ (Action::CheckSystem | Action::ShowSystemChecks) => {
                return self.act_system_checks(action);
            }
            action @ (Action::ShowConnection
            | Action::Primary
            | Action::CancelConnection
            | Action::OpenNetwork
            | Action::JoinServiceGroup
            | Action::RequestProtectionOff
            | Action::KeepBlocked
            | Action::ConfirmProtectionOff
            | Action::SelectNode(_, _)
            | Action::ToggleExitReveal
            | Action::ToggleFailureDetails
            | Action::MeasureDelay
            | Action::SelectRuleSet(_)
            | Action::SetKillSwitch(_)
            | Action::ConfirmProxyKillSwitch
            | Action::CancelProxyKillSwitch
            | Action::RequestLockdown(_)
            | Action::CancelLockdown
            | Action::ConfirmLockdown) => return self.act_connection(action),
            #[cfg(any(windows, target_os = "linux", test))]
            action @ (Action::Reconnect | Action::SelectNodeFromTray(_, _)) => {
                return self.act_connection(action);
            }
            action @ (Action::OpenTraffic
            | Action::SetTrafficRange(_)
            | Action::SetConnectionsTab(_)
            | Action::SetConnectionsFilter(_)
            | Action::SetConnectionsView(_)
            | Action::SetConnectionsRoute(_)
            | Action::ToggleProgramGroup(_)
            | Action::HoldConnectionOrder(_)
            | Action::SelectConnection(_)
            | Action::CloseConnection(_)) => {
                return self.act_traffic(action);
            }
            #[cfg(windows)]
            action @ Action::WindowMinimized => return self.act_session(action),
            #[cfg(any(windows, target_os = "linux"))]
            action @ (Action::SetRememberQuit(_) | Action::CancelQuit | Action::Quit { .. }) => {
                return self.act_quit(action);
            }
            action @ (Action::OpenSettings
            | Action::OpenSettingsSection(_)
            | Action::OpenLanSettings
            | Action::SetInterfaceScale(_)
            | Action::SetLanguage(_)
            | Action::SetAccent(_)
            | Action::SetReduceMotion(_)
            | Action::SetShowCountryFlags(_)
            | Action::SetDelayMode(_)
            | Action::SetConnectOnStart(_)
            | Action::SetAutoReconnect(_)
            | Action::SetAllowLan(_)
            | Action::SetConnectionMode(_)
            | Action::SetLocalProxyPort(_)
            | Action::SetShareOnLan(_)
            | Action::SetPrivateNetworks(_)
            | Action::SetXray(_)
            | Action::SetTlsFragment(_)
            | Action::SaveTlsFragment
            | Action::EnableXrayAutoAndConnect
            | Action::SetSubscriptionsViaVpn(_)
            | Action::SetAutoUpdateSubscriptions(_)
            | Action::SetAutoUpdateLists(_)
            | Action::SetCheckUpdates(_)
            | Action::SaveDns
            | Action::SelectCustomDns
            | Action::SetDnsPreset(_)
            | Action::RequestResetSettings
            | Action::CancelResetSettings
            | Action::ConfirmResetSettings
            | Action::SetVerboseLog(_)) => return self.act_settings(action),
            #[cfg(any(windows, target_os = "linux"))]
            action @ (Action::SetAutostart(_)
            | Action::SetCloseToTray(_)
            | Action::SetOnQuit(_)
            | Action::SetNotifications(_)) => {
                return self.act_settings(action);
            }
            #[cfg(any(windows, target_os = "linux"))]
            action @ (Action::SaveReport | Action::ShowReportFolder) => {
                return self.act_settings(action);
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            action @ Action::OpenFolder(_) => {
                return self.act_settings(action);
            }
            #[cfg(any(windows, target_os = "linux", test))]
            action @ Action::AnnounceUpdate(_) => return self.act_updates(action),
            action @ (Action::CheckUpdatesNow
            | Action::SkipVersion
            | Action::DownloadUpdate
            | Action::CancelUpdateDownload
            | Action::InstallUpdate
            | Action::ConfirmInstallUpdate(_)) => {
                return self.act_updates(action);
            }
            action @ (Action::ShowLists
            | Action::ShowRuleSets
            | Action::OpenAddList
            | Action::CancelAddList
            | Action::BrowseListFile
            | Action::SubmitAddList
            | Action::UpdateListManual(_)
            | Action::UpdateListFile(_)
            | Action::RequestListPreset(_)
            | Action::CancelListPreset
            | Action::ConfirmListPreset
            | Action::ImportHappRouting
            | Action::DismissHappRouting
            | Action::OpenRenameList(_)
            | Action::CancelRenameList
            | Action::SubmitRenameList
            | Action::OpenRemoveList(_)
            | Action::CancelRemoveList
            | Action::ConfirmRemoveList
            | Action::DismissListsError) => return self.act_lists(action),
            action @ (Action::ShowExits
            | Action::ShowExitRules(_)
            | Action::OpenNewExit
            | Action::OpenEditExit(_)
            | Action::CancelExitDialog
            | Action::SubmitExitDialog
            | Action::OpenRenameExit(_)
            | Action::CancelRenameExit
            | Action::SubmitRenameExit
            | Action::RequestDeleteExit(_)
            | Action::CancelDeleteExit
            | Action::ConfirmDeleteExit) => return self.act_exits(action),
            action @ (Action::OpenRulesExport(_)
            | Action::ConfirmRulesExport(_)
            | Action::ReadRulesImport(_)
            | Action::ConfirmRulesImport(_)
            | Action::CancelRulesExchange) => return self.act_rules_exchange(action),
            action @ (Action::OpenRules
            | Action::OpenActiveRules
            | Action::ChooseRuleSet(_)
            | Action::SetRuleTypeFilter(_)
            | Action::SetRuleTargetFilter(_)
            | Action::SetRuleExitFilter(_)
            | Action::SelectRule { .. }
            | Action::SelectVisibleRules
            | Action::ClearRuleSelection
            | Action::ShowCheckedRule(_)
            | Action::StepRuleSelection { .. }
            | Action::OpenCreateSet
            | Action::OpenRenameSet
            | Action::CancelSetName
            | Action::SubmitSetName
            | Action::RequestDeleteSet
            | Action::CancelDeleteSet
            | Action::ConfirmDeleteSet
            | Action::DeleteRule(_)
            | Action::DeleteSelectedRules
            | Action::SetDefaultTarget(_)
            | Action::OpenTemplatesCatalog
            | Action::CloseTemplatesCatalog
            | Action::AddPresetGroup(_, _)
            | Action::ToggleGroupExpanded(_)
            | Action::OpenGroupSelection
            | Action::CancelGroupSelection
            | Action::SubmitGroupSelection
            | Action::AddRulesToGroup(_, _)
            | Action::UngroupRule(_)
            | Action::RemoveGroupItem(_, _)
            | Action::OpenNewGroup
            | Action::CancelGroupEditor
            | Action::SubmitGroupEditor
            | Action::OpenAddRule
            | Action::OpenAddRuleFor(_)
            | Action::OpenEditRule(_)
            | Action::CancelAddRule
            | Action::SelectRuleInput(_)
            | Action::CorrectRuleIps
            | Action::RefreshProcesses
            | Action::SubmitAddRule) => return self.act_rules(action),
            #[cfg(windows)]
            action @ Action::BrowseExecutable => return self.act_rules(action),
            action @ (Action::AddTemporary(_, _)
            | Action::RemoveTemporary(_)
            | Action::KeepTemporary(_)) => return self.act_session(action),
            action @ (Action::SetRuleTarget(_, _)
            | Action::SetRuleEnabled(_, _)
            | Action::DropRule(_, _)
            | Action::DropRules(_, _)
            | Action::MoveRuleToTop(_)
            | Action::MoveSelectedRulesToTop
            | Action::MoveSelectedRulesToEnd) => return self.act_rules(action),
            action @ (Action::Apply | Action::ApplyConnectionMode | Action::RestoreMyEdits) => {
                return self.act_session(action);
            }
            action @ (Action::UndoRules | Action::RedoRules | Action::RevertRules) => {
                return self.act_rule_history(action);
            }
            action @ (Action::ReadQr(_) | Action::CancelQr | Action::ChooseQrLink(_)) => {
                return self.act_qr(action);
            }
            #[cfg(any(windows, target_os = "linux", test))]
            action @ Action::OpenLink(_) => return self.act_subscriptions(action),
            action @ (Action::RevealServer | Action::RevealDone) => {
                return self.act_subscriptions(action);
            }
            action @ (Action::ToggleExpanded(_)
            | Action::DropSubscription(_, _)
            | Action::OpenAdd
            | Action::CancelAdd
            | Action::SubmitAdd
            | Action::PickConfigFile
            | Action::Update(_)
            | Action::Ping(_)
            | Action::PingNode(_, _)
            | Action::FullCheck(_)
            | Action::FullCheckNode(_, _)
            | Action::UpdateAll
            | Action::RequestRemove(_)
            | Action::CancelRemove
            | Action::ConfirmRemove
            | Action::RequestRename(_)
            | Action::CancelRename
            | Action::SubmitRename
            | Action::DismissOutcome(_)) => return self.act_subscriptions(action),
            Action::DismissOperationError => self.operation_error = None,
            Action::DismissApplyFailure => return self.act_session(Action::DismissApplyFailure),
            Action::DismissConfigError => {
                if !self.config_unreadable() {
                    self.config_error = None;
                }
            }
        }
        None
    }
}

pub(crate) fn redact(config: &AppConfig, value: &str) -> String {
    let text = config
        .subscriptions
        .iter()
        .fold(display::safe_multiline(value), |text, subscription| {
            display::provider_multiline(&text, &subscription.url)
        });
    config.lists.iter().fold(text, |text, list| {
        let ListSource::Url(url) = &list.source else {
            return text;
        };
        if url.is_empty() {
            return text;
        }
        let host = url::Url::parse(url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| "[URL]".to_owned());
        text.replace(url, &host)
    })
}

#[cfg(test)]
mod tests;

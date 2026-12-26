use rosetun_config::{
    AccentPreset, ConnectionMode, DelayMode, ExitId, LanguageSetting, ListId, NodeId, RuleId,
    RuleMatcher, RuleSetId, RuleTarget, RuleTemplate, SubscriptionId, XrayUse,
};
use rosetun_core::{DnsPreset, RuleDestination};

use crate::rules::TypeFilter;
#[cfg(any(windows, target_os = "linux", test))]
use crate::state::OpenedLink;
use crate::state::{
    AboutFolder, ConnectionsTab, ConnectionsView, QrSource, RouteFilter, RuleInputKind,
    SettingsSection, TrafficRange,
};

pub(crate) enum Action {
    Connection(ConnectionAction),
    Session(SessionAction),
    Traffic(TrafficAction),
    Rules(RulesAction),
    Exits(ExitsAction),
    Lists(ListsAction),
    Subscriptions(SubscriptionsAction),
    Settings(SettingsAction),
    Updates(UpdatesAction),
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    Quit(QuitUiAction),
    CheckSystem,
    ShowSystemChecks,
    DismissOperationError,
    DismissConfigError,
}

pub(crate) enum ConnectionAction {
    ShowConnection,
    Primary,
    CancelConnection,
    /// Lifts the hold an upgrade left on the network.
    OpenNetwork,
    /// Adds this account to the group that may reach the service.
    JoinServiceGroup,
    RequestProtectionOff,
    KeepBlocked,
    ConfirmProtectionOff,
    SelectNode(SubscriptionId, NodeId),
    /// Restarts the active tunnel (and applies pending settings) without dropping direct flows when possible.
    Reconnect,
    /// The tray's server list: as `SelectNode`, and a disconnected tunnel connects.
    #[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
    SelectNodeFromTray(SubscriptionId, NodeId),
    ToggleExitReveal,
    ToggleFailureDetails,
    MeasureDelay,
    SelectRuleSet(Option<RuleSetId>),
    SetKillSwitch(bool),
    ConfirmProxyKillSwitch,
    CancelProxyKillSwitch,
    #[cfg(windows)]
    EditServerPorts(String),
    #[cfg(windows)]
    SetServerPorts(Vec<u16>),
    #[cfg(windows)]
    SetVirtualNetworks(bool),
    RequestLockdown(bool),
    CancelLockdown,
    ConfirmLockdown,
}

pub(crate) enum SessionAction {
    #[cfg(windows)]
    WindowMinimized,
    AddTemporary(
        Vec<RuleMatcher>,
        RuleDestination,
        rosetun_config::FlowPriority,
    ),
    RemoveTemporary(RuleId),
    KeepTemporary(RuleId),
    Apply,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "kept for upcoming connection-mode apply flow")
    )]
    ApplyConnectionMode,
    RestoreMyEdits,
    DismissApplyFailure,
}

pub(crate) enum TrafficAction {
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
}

pub(crate) enum RulesAction {
    OpenRules,
    OpenActiveRules,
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
    SetRuleTarget(RuleId, RuleDestination),
    SetRuleEnabled(RuleId, bool),
    DropRule(RuleId, usize),
    DropRules(Vec<RuleId>, usize),
    MoveRuleToTop(RuleId),
    MoveSelectedRulesToTop,
    MoveSelectedRulesToEnd,
}

pub(crate) enum ExitsAction {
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
}

pub(crate) enum ListsAction {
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
}

pub(crate) enum SubscriptionsAction {
    RevealServer,
    RevealDone,
    ToggleExpanded(SubscriptionId),
    ToggleFavorite(SubscriptionId, NodeId),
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
    DismissOutcome(SubscriptionId),
    /// The user's decision about the named options Rosetun does not know.
    AnswerOptions(SubscriptionId, Vec<String>, rosetun_config::OptionChoice),
    /// Accepts the refused options and fetches the servers left out because of them.
    ReturnServers(SubscriptionId, Vec<String>),
}

pub(crate) enum SettingsAction {
    OpenSettings,
    OpenSettingsSection(SettingsSection),
    OpenLanSettings,
    SetInterfaceScale(u16),
    SetLanguage(LanguageSetting),
    SetAccent(AccentPreset),
    SetReduceMotion(bool),
    SetShowCountryFlags(bool),
    /// How the main screen measures the delay.
    SetDelayMode(DelayMode),
    SetDelayUrl(Option<String>),
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    SetAutostart(bool),
    /// Start with the system and connect, so Lockdown does not leave the computer offline.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    ConnectAtSignIn,
    /// The check box in the Lockdown dialog.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    WantConnectAtSignIn(bool),
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    HideStartupReminder,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    SetCloseToTray(bool),
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    SetOnQuit(rosetun_config::QuitAction),
    #[cfg(any(windows, target_os = "linux"))]
    SetNotifications(bool),
    SetConnectOnStart(bool),
    SetAutoReconnect(bool),
    SetAllowLan(bool),
    SetConnectionMode(ConnectionMode),
    SetLocalProxyPort(u16),
    SetShareOnLan(bool),
    SetPrivateNetworks(bool),
    SetXray(XrayUse),
    SetTlsFragment(bool),
    SaveTlsFragment,
    EnableXrayAutoAndConnect,
    SetAutoUpdateSubscriptions(bool),
    SetAutoUpdateLists(bool),
    SetListAutoUpdateHours(u32),
    SetSubscriptionsViaVpn(bool),
    SetCheckUpdates(bool),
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
}

pub(crate) enum UpdatesAction {
    CheckNow,
    /// About is on screen and the sponsors have not been asked for yet.
    LoadSponsors,
    SkipVersion,
    /// Download and check the installer of the offered version.
    Download,
    CancelDownload,
    /// Run the checked installer; asks first while a session is up.
    Install,
    ConfirmInstall(bool),
    /// The tray announced this version; saved so it is announced once.
    #[cfg(any(windows, target_os = "linux", test))]
    Announce(String),
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) enum QuitUiAction {
    SetRemember(bool),
    Cancel,
    /// The quit question's answer; `disconnect` turns the VPN off first.
    Confirm {
        disconnect: bool,
    },
}

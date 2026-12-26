use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rosetun_config::{
    AccentPreset, DelayMode, DnsSettings, ExitId, ExitTarget, LanguageSetting, ListId, Node,
    NodeId, Rule, RuleId, RuleMatcher, RuleSetId, RuleTarget, SubscriptionId,
};
use rosetun_core::{
    AddOptions, AppliedSnapshot, DownloadedUpdate, HappRouting, NewExit, RuleDestination,
    RuleSetsSnapshot, SettingChange,
};
use rosetun_ipc::ConnectRequest;

use super::{ExitRoute, QrSource, RequestInputs};
use crate::worker::SystemProxyWish;

pub(crate) enum Job {
    CheckSystem {
        request: u64,
        own_alias: String,
        /// A tunnel or its protection carries the traffic: no DNS check.
        guarded: bool,
    },
    Connection(ConnectionJob),
    Session(SessionJob),
    Traffic(TrafficJob),
    Rules(RulesJob),
    Exits(ExitsJob),
    Lists(ListsJob),
    Subscriptions(SubscriptionsJob),
    Settings(SettingsJob),
    Updates(UpdatesJob),
}

pub(crate) enum ConnectionJob {
    SyncSystemProxy(SystemProxyWish),
    ReadLanAddress,
    Connect(RequestInputs),
    CheckFailureInterference {
        request: u64,
        own_alias: String,
    },
    Disconnect,
    Reconnect(Option<Box<ConnectRequest>>),
    OpenNetwork,
    JoinServiceGroup,
    SelectNode(SubscriptionId, NodeId),
    SelectRuleSet(Option<RuleSetId>),
    SetKillSwitch(bool),
    SetLockdown(bool),
    #[cfg(windows)]
    SetServerPorts(Vec<u16>),
    #[cfg(windows)]
    SetVirtualNetworks(bool),
    TunnelDelay(DelayMode),
    LookupExit {
        generation: u64,
        route: ExitRoute,
    },
}

pub(crate) enum SessionJob {
    Apply(Box<ConnectRequest>),
    RestoreApplied(AppliedSnapshot),
    RestoreEdits(AppliedSnapshot),
    LoadTemporaryRules(u64),
}

pub(crate) enum TrafficJob {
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
}

pub(crate) enum RulesJob {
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
    AddRule(
        RuleSetId,
        RuleMatcher,
        RuleDestination,
        rosetun_config::FlowPriority,
    ),
    AddRules(
        RuleSetId,
        Vec<RuleMatcher>,
        RuleDestination,
        rosetun_config::FlowPriority,
    ),
    UpdateRule(
        RuleSetId,
        RuleId,
        RuleMatcher,
        RuleDestination,
        rosetun_config::FlowPriority,
    ),
    SetRuleTarget(RuleSetId, RuleId, RuleDestination),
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
}

pub(crate) enum ExitsJob {
    Create(NewExit),
    Save {
        id: Option<ExitId>,
        name: String,
        target: ExitTarget,
        via: Option<ExitId>,
    },
    Rename(ExitId, String),
    Delete(ExitId),
}

pub(crate) enum ListsJob {
    UpdateList(ListId),
    UpdateListManual(ListId),
    UpdateListFile(ListId),
    AddListUrl(String, String),
    AddListFile(PathBuf, String),
    BrowseListFile,
    InspectListCategories {
        revision: u64,
        temporary: Vec<Rule>,
    },
    RenameList(ListId, String, bool),
    RemoveList(ListId),
    ImportHappRouting {
        routing: Box<HappRouting>,
        fallback_name: String,
        activate: bool,
    },
}

pub(crate) enum SubscriptionsJob {
    SaveFavorites(crate::favorites::Favorites),
    Add {
        input: String,
        options: AddOptions,
    },
    SaveProxy(
        Option<SubscriptionId>,
        Box<Node>,
        Option<rosetun_config::Selection>,
    ),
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
    Ping(SubscriptionId),
    PingNode(SubscriptionId, NodeId),
    FullCheck(SubscriptionId),
    FullCheckNode(SubscriptionId, NodeId),
    UpdateAll,
    Remove(SubscriptionId),
    RenameSubscription(SubscriptionId, String, Option<String>),
    MoveSubscription(SubscriptionId, usize),
    AnswerOptions(SubscriptionId, Vec<String>, rosetun_config::OptionChoice),
    ReturnServers(SubscriptionId, Vec<String>),
}

pub(crate) enum SettingsJob {
    SetInterfaceScale(u16),
    SetLanguage(LanguageSetting),
    SetAccent(AccentPreset),
    Setting(SettingChange),
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    LoadAutostart,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    SetAutostart(bool),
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
}

pub(crate) enum UpdatesJob {
    SkipVersion(String),
    #[cfg(any(windows, target_os = "linux", test))]
    Announce(String),
    Check,
    LoadSponsors,
    Download {
        version: String,
        via_vpn: bool,
        cancel: Arc<AtomicBool>,
    },
    Install(DownloadedUpdate),
}

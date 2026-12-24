use std::collections::BTreeSet;
#[cfg(test)]
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rosetun_config::{
    AppConfig, DelayMode, ListId, ListSource, ProtectionCapabilities, Status, SubscriptionId,
};
#[cfg(test)]
use rosetun_config::{
    ConnectionMode, DnsSettings, ExitId, ExitTarget, LanguageSetting, RuleId, RuleSetId,
    RuleTarget, RuleTemplate, XrayUse,
};
#[cfg(test)]
use rosetun_core::{AppliedSnapshot, DnsPreset, NewExit, RuleDestination, SettingChange};
use rosetun_ipc::{ClientError, ConnectRequest};

use crate::display;
#[cfg(test)]
use crate::rules::TypeFilter;
use crate::worker::{ConfigWorkerError, FailureInterference, WorkerEvent};

mod actions;
mod connection;
mod exits;
mod jobs;
mod lists;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod quit;
mod route_reason;
mod rules;
mod session;
mod settings;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod startup;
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
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) use quit::QuitDecision;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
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
    apply_after_tray_choice: bool,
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
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) quit: QuitState,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) startup: startup::StartupState,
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
            apply_after_tray_choice: false,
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
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            quit: QuitState::default(),
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            startup: startup::StartupState::default(),
        }
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) use actions::QuitUiAction;
pub(crate) use actions::{
    Action, ConnectionAction, ExitsAction, ListsAction, RulesAction, SessionAction, SettingsAction,
    SubscriptionsAction, TrafficAction, UpdatesAction,
};
pub(crate) use jobs::{
    ConnectionJob, ExitsJob, Job, ListsJob, RulesJob, SessionJob, SettingsJob, SubscriptionsJob,
    TrafficJob, UpdatesJob,
};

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
            WorkerEvent::TaskNotStarted => self.task_not_started(),
            WorkerEvent::Config { generation, config } => {
                if generation <= self.config_generation {
                    return;
                }
                let dns_changed =
                    !self.config_ready || self.config.settings.dns != config.settings.dns;
                let fragment_changed = !self.config_ready
                    || self.config.settings.tls_fragment != config.settings.tls_fragment;
                self.config_generation = generation;
                self.config = config;
                self.restart_delay_after_mode_change();
                self.cache_config_request();
                if !self.config_ready {
                    self.restore_found_update();
                }
                self.config_ready = true;
                self.config_error = None;
                if self.settings.screen.opened && !self.settings.screen.dirty && dns_changed {
                    self.settings.screen.sync_dns(&self.config.settings.dns);
                }
                if self.settings.screen.opened
                    && !self.settings.screen.fragment_dirty
                    && fragment_changed
                {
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
            event @ WorkerEvent::Connection(_) => self.reduce_connection(event),
            event @ WorkerEvent::Session(_) => self.reduce_session(event),
            WorkerEvent::Traffic(event) => match event {
                crate::worker::TrafficEvent::Connections {
                    result,
                    received_ms,
                } => self.reduce_connections(result, received_ms),
                crate::worker::TrafficEvent::ProgramNames(names) => {
                    self.reduce_program_names(names);
                }
                crate::worker::TrafficEvent::SessionLists { request, result } => {
                    self.reduce_session_lists(request, result);
                }
                crate::worker::TrafficEvent::CheckLists { request, result } => {
                    self.reduce_check_lists(request, result);
                }
                crate::worker::TrafficEvent::CloseConnection(result) => {
                    self.reduce_close_connection(result);
                }
            },
            WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(result)) => {
                self.reduce_rules_read(result);
            }
            WorkerEvent::Rules(crate::worker::RulesEvent::RulesWritten(result)) => {
                self.reduce_rules_written(result);
            }
            WorkerEvent::Rules(crate::worker::RulesEvent::ImportRules(result)) => {
                self.finish_import_rules(result);
            }
            event @ WorkerEvent::Rules(_) => self.reduce_rules(event),
            event @ WorkerEvent::Exits(_) => self.reduce_exits(event),
            event @ WorkerEvent::Settings(_) => self.reduce_settings(event),
            WorkerEvent::Updates(crate::worker::UpdatesEvent::Check { checked_at, result }) => {
                self.reduce_updates(result, checked_at);
            }
            event @ WorkerEvent::Updates(_) => self.reduce_update_download(event),
            event @ WorkerEvent::Subscriptions(
                crate::worker::SubscriptionsEvent::Qr { .. }
                | crate::worker::SubscriptionsEvent::QrScreenClip { .. },
            ) => self.reduce_qr(event),
            event @ WorkerEvent::Subscriptions(_) => self.reduce_subscriptions(event),
            event @ WorkerEvent::Lists(_) => self.reduce_lists(event),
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
                self.act_system_checks(action)
            }
            action @ Action::Connection(_) => self.act_connection(action),
            action @ Action::Session(_) => self.act_session(action),
            action @ Action::Traffic(_) => self.act_traffic(action),
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            action @ Action::Quit(_) => self.act_quit(action),
            action @ Action::Settings(_) => self.act_settings(action),
            action @ Action::Updates(_) => self.act_updates(action),
            action @ Action::Lists(_) => self.act_lists(action),
            action @ Action::Exits(_) => self.act_exits(action),
            action @ Action::Rules(
                RulesAction::OpenRulesExport(_)
                | RulesAction::ConfirmRulesExport(_)
                | RulesAction::ReadRulesImport(_)
                | RulesAction::ConfirmRulesImport(_)
                | RulesAction::CancelRulesExchange,
            ) => self.act_rules_exchange(action),
            action @ Action::Rules(
                RulesAction::UndoRules | RulesAction::RedoRules | RulesAction::RevertRules,
            ) => self.act_rule_history(action),
            action @ Action::Rules(_) => self.act_rules(action),
            action @ Action::Subscriptions(
                SubscriptionsAction::ReadQr(_)
                | SubscriptionsAction::CancelQr
                | SubscriptionsAction::ChooseQrLink(_),
            ) => self.act_qr(action),
            action @ Action::Subscriptions(_) => self.act_subscriptions(action),
            Action::DismissOperationError => {
                self.operation_error = None;
                None
            }
            Action::DismissConfigError => {
                if !self.config_unreadable() {
                    self.config_error = None;
                }
                None
            }
        }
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

use std::mem::{Discriminant, discriminant};
use std::path::PathBuf;
use std::time::Duration;

use rosetun_config::{
    ConnectionMode, ConnectionState, DnsSettings, LocalProxySettings, Node, Outbound, Settings,
    TlsFragment, TlsMode, XrayUse,
};
use rosetun_core::{DnsPreset, SettingChange};

use super::{
    Action, ConnectionAction, Job, Screen, SessionAction, SessionPart, SettingsAction, State,
    UpdatesAction, now_unix,
};
use crate::errors;
use crate::worker::SettingsEvent;

/// A save shorter than this leaves the controls as they look; a click during it waits in
/// `SettingsState::queued`. Saves take tens of milliseconds, and greying the page for that
/// long reads as a flicker.
pub(crate) const SETTINGS_BUSY_SHOWN_AFTER_MS: u64 = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub(crate) enum SettingsSection {
    #[default]
    General,
    Connection,
    Network,
    Advanced,
    Service,
    About,
}

#[derive(Default)]
pub(crate) struct SettingsScreen {
    pub(crate) section: SettingsSection,
    pub(crate) custom_dns: bool,
    pub(crate) reset_open: bool,
    pub(crate) server: String,
    pub(crate) server_name: String,
    pub(crate) port: String,
    pub(crate) path: String,
    pub(crate) dirty: bool,
    pub(crate) fragment_packets: String,
    pub(crate) fragment_length: String,
    pub(crate) fragment_interval: String,
    pub(crate) fragment_dirty: bool,
    /// The port field while it is being typed in.
    pub(crate) local_proxy_port: String,
    pub(crate) local_proxy_port_dirty: bool,
    pub(crate) delay_url: String,
    pub(crate) delay_url_dirty: bool,
    #[cfg(windows)]
    pub(crate) server_ports: Option<String>,
    pub(crate) connect_after_xray_change: bool,
    pub(crate) xray_connect_ready: bool,
    pub(crate) config_folder: Option<PathBuf>,
    pub(crate) licenses_folder: Option<PathBuf>,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    /// The last reading; kept while it is read again.
    pub(crate) autostart: Option<rosetun_shell::AutostartState>,
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) report_running: bool,
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) report_saved: Option<PathBuf>,
    pub(super) opened: bool,
}

impl SettingsScreen {
    pub(super) fn sync_dns(&mut self, dns: &DnsSettings) {
        self.custom_dns = DnsPreset::matching(dns).is_none();
        self.server = dns.server.to_string();
        self.server_name = dns.server_name.clone();
        self.port = dns.port.map_or_else(String::new, |port| port.to_string());
        self.path = dns.path.clone().unwrap_or_default();
    }

    pub(crate) fn sync_fragment(&mut self, fragment: &TlsFragment) {
        self.fragment_packets = fragment.packets.to_string();
        self.fragment_length = fragment.length.to_string();
        self.fragment_interval = fragment.interval.to_string();
    }

    pub(crate) fn parsed_fragment(
        &self,
        enabled: bool,
    ) -> Result<TlsFragment, rosetun_core::FragmentInputError> {
        rosetun_core::parse_fragment_input(
            enabled,
            &self.fragment_packets,
            &self.fragment_length,
            &self.fragment_interval,
        )
    }

    pub(crate) fn parsed_dns(&self) -> Result<DnsSettings, rosetun_core::DnsInputError> {
        rosetun_core::parse_dns_input(&self.server, &self.server_name, &self.port, &self.path)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum AboutFolder {
    Config,
    Licenses,
}

#[derive(Default)]
pub(crate) struct SettingsState {
    pub(crate) screen: SettingsScreen,
    /// Changes asked for while a save ran, sent one by one after it.
    pub(super) queued: Vec<Action>,
    /// Keeps a failed save's error on screen while the changes queued behind it go out.
    keep_error: bool,
    /// This frame's `display::monotonic_ms`, set by the app before anything else.
    now_ms: u64,
}

#[derive(PartialEq, Eq)]
enum QueueSlot {
    Settings(Discriminant<SettingsAction>),
    Updates(Discriminant<UpdatesAction>),
    Session(Discriminant<SessionAction>),
    Other(Discriminant<Action>),
}

/// Changes that replace each other's pending value share a slot.
fn queue_slot(action: &Action) -> QueueSlot {
    match action {
        Action::Settings(SettingsAction::SetDnsPreset(_)) => {
            QueueSlot::Settings(discriminant(&SettingsAction::SaveDns))
        }
        Action::Settings(SettingsAction::EnableXrayAutoAndConnect) => {
            QueueSlot::Settings(discriminant(&SettingsAction::SetXray(XrayUse::Auto)))
        }
        Action::Settings(inner) => QueueSlot::Settings(discriminant(inner)),
        Action::Updates(inner) => QueueSlot::Updates(discriminant(inner)),
        Action::Session(inner) => QueueSlot::Session(discriminant(inner)),
        other => QueueSlot::Other(discriminant(other)),
    }
}

fn waits_for_save(action: &Action) -> bool {
    match action {
        Action::Settings(
            SettingsAction::SetInterfaceScale(_)
            | SettingsAction::SetLanguage(_)
            | SettingsAction::SetAccent(_)
            | SettingsAction::SetReduceMotion(_)
            | SettingsAction::SetShowCountryFlags(_)
            | SettingsAction::SetDelayMode(_)
            | SettingsAction::SetDelayUrl(_)
            | SettingsAction::SetConnectOnStart(_)
            | SettingsAction::SetAutoReconnect(_)
            | SettingsAction::SetAllowLan(_)
            | SettingsAction::SetConnectionMode(_)
            | SettingsAction::SetLocalProxyPort(_)
            | SettingsAction::SetShareOnLan(_)
            | SettingsAction::SetPrivateNetworks(_)
            | SettingsAction::SetXray(_)
            | SettingsAction::SetTlsFragment(_)
            | SettingsAction::SaveTlsFragment
            | SettingsAction::EnableXrayAutoAndConnect
            | SettingsAction::SetSubscriptionsViaVpn(_)
            | SettingsAction::SetAutoUpdateSubscriptions(_)
            | SettingsAction::SetAutoUpdateLists(_)
            | SettingsAction::SetListAutoUpdateHours(_)
            | SettingsAction::SetCheckUpdates(_)
            | SettingsAction::SaveDns
            | SettingsAction::SetDnsPreset(_)
            | SettingsAction::RequestResetSettings
            | SettingsAction::ConfirmResetSettings
            | SettingsAction::SetVerboseLog(_),
        )
        | Action::Updates(UpdatesAction::SkipVersion)
        | Action::Session(SessionAction::Apply | SessionAction::RestoreMyEdits) => true,
        #[cfg(any(windows, target_os = "linux", test))]
        Action::Updates(UpdatesAction::Announce(_)) => true,
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        Action::Settings(
            SettingsAction::SetAutostart(_)
            | SettingsAction::HideStartupReminder
            | SettingsAction::SetCloseToTray(_)
            | SettingsAction::SetOnQuit(_),
        ) => true,
        #[cfg(any(windows, target_os = "linux"))]
        Action::Settings(SettingsAction::SetNotifications(_)) => true,
        #[cfg(any(windows, target_os = "linux"))]
        Action::Settings(SettingsAction::ShowReportFolder) => true,
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        Action::Settings(SettingsAction::OpenFolder(_)) => true,
        _ => false,
    }
}

impl State {
    pub(crate) fn running_node(&self) -> Option<&Node> {
        self.session
            .session_request
            .as_ref()
            .map(|request| &request.node)
            .or_else(|| {
                self.config
                    .subscriptions
                    .iter()
                    .flat_map(|subscription| &subscription.nodes)
                    .find(|node| self.status.node.as_ref() == Some(&node.id))
            })
    }

    /// A tunnel is up or on its way, so a saved change can differ from what it runs with.
    pub(crate) fn session_up(&self) -> bool {
        self.visible_status()
            .is_some_and(|status| status.state.is_active() || status.state.is_transitional())
    }

    fn differs_from_session(&self, differs: impl FnOnce(&Settings, &Settings) -> bool) -> bool {
        self.session_up()
            && self
                .session
                .session_request
                .as_ref()
                .is_some_and(|request| differs(&request.settings, &self.config.settings))
    }

    pub(crate) fn allow_lan_next_connect(&self) -> bool {
        self.differs_from_session(|running, saved| running.allow_lan != saved.allow_lan)
    }

    /// Without the local network this setting does nothing, so nothing waits for it.
    pub(crate) fn private_networks_next_connect(&self) -> bool {
        self.differs_from_session(|running, saved| {
            saved.allow_lan && running.private_networks != saved.private_networks
        })
    }

    pub(crate) fn auto_reconnect_next_connect(&self) -> bool {
        self.differs_from_session(|running, saved| running.auto_reconnect != saved.auto_reconnect)
    }

    pub(crate) fn connection_mode_next_connect(&self) -> bool {
        self.differs_from_session(|running, saved| running.connection_mode != saved.connection_mode)
    }

    /// The service restarts the session for a new port or sharing, so they wait for the user.
    /// In the TUN mode there is no proxy to change.
    pub(crate) fn local_proxy_next_connect(&self) -> bool {
        self.differs_from_session(|running, saved| {
            running.connection_mode == ConnectionMode::SystemProxy
                && saved.connection_mode == ConnectionMode::SystemProxy
                && running.local_proxy != saved.local_proxy
        })
    }

    pub(crate) fn settings_have_live_apply(&self) -> bool {
        self.session_up()
            && self.can_apply()
            && (self.pending_reconnect(SessionPart::Dns)
                || self.pending_reconnect(SessionPart::Fragment))
    }

    pub(crate) fn settings_need_reconnect(&self) -> bool {
        self.connection_mode_next_connect()
            || self.allow_lan_next_connect()
            || self.private_networks_next_connect()
            || self.auto_reconnect_next_connect()
            || self.xray_next_connect()
            || self.waits_for_next_connect(SessionPart::Protection)
            || self.waits_for_next_connect(SessionPart::Dns)
            || self.waits_for_next_connect(SessionPart::Fragment)
            || self.local_proxy_next_connect()
    }

    pub(crate) fn xray_next_connect(&self) -> bool {
        self.visible_status().is_some_and(|status| {
            matches!(
                status.state,
                ConnectionState::Connected | ConnectionState::Reconnecting
            ) && status
                .xray_use
                .is_some_and(|running| running != self.config.settings.xray)
        })
    }

    /// `part` differs from the running session and only a new connection picks it up: Apply
    /// never changes the protection, and takes the rest whenever it is available.
    pub(crate) fn waits_for_next_connect(&self, part: SessionPart) -> bool {
        let applies_later = matches!(part, SessionPart::Protection) || !self.can_apply();
        self.session_up() && self.pending_reconnect(part) && applies_later
    }

    pub(crate) fn running_session_protected(&self) -> bool {
        self.session
            .session_request
            .as_ref()
            .is_some_and(|request| request.settings.kill_switch)
    }

    pub(crate) fn xray_reality_count(&self) -> usize {
        self.config
            .subscriptions
            .iter()
            .flat_map(|subscription| &subscription.nodes)
            .filter(|node| {
                matches!(&node.outbound, Outbound::Vless(_))
                    && matches!(&node.stream.tls, TlsMode::Reality(_))
            })
            .count()
    }

    pub(crate) fn take_xray_connect(&mut self) -> Option<Job> {
        if !self.settings.screen.xray_connect_ready
            || self.config.settings.xray != XrayUse::Auto
            || !self.helper_available
            || !matches!(
                self.status.state,
                ConnectionState::Disconnected
                    | ConnectionState::Failed { .. }
                    | ConnectionState::FailedProtected { .. }
            )
        {
            return None;
        }
        self.settings.screen.xray_connect_ready = false;
        self.act_connection(ConnectionAction::Primary)
    }

    /// Reset is allowed only when the running tunnel cannot disagree with the
    /// kill switch value that will be written to the configuration.
    pub(crate) fn can_reset_settings(&self) -> bool {
        self.can_edit_settings()
            && !self.operations.helper
            && !self.operations.kill_switch
            && rosetun_core::check_settings_reset(
                self.helper_available.then_some(&self.status.state),
            )
            .is_ok()
    }

    /// Whether settings controls look available. A click on one while a save runs is queued.
    pub(crate) fn can_edit_settings(&self) -> bool {
        self.config_ready && !self.settings_busy_shown(self.settings.now_ms)
    }

    pub(crate) fn set_frame_time(&mut self, now_ms: u64) {
        self.settings.now_ms = now_ms;
    }

    pub(crate) fn frame_time(&self) -> u64 {
        self.settings.now_ms
    }

    /// Whether a settings save has run long enough to show it.
    pub(crate) fn settings_busy_shown(&self, now_ms: u64) -> bool {
        self.operations
            .settings
            .is_some_and(|started| now_ms.saturating_sub(started) >= SETTINGS_BUSY_SHOWN_AFTER_MS)
    }

    /// When a running save starts to show, so the controls grey out without a pointer move.
    pub(crate) fn settings_busy_wake(&self) -> Option<Duration> {
        let shown_at = self
            .operations
            .settings?
            .saturating_add(SETTINGS_BUSY_SHOWN_AFTER_MS);
        (shown_at > self.settings.now_ms)
            .then(|| Duration::from_millis(shown_at - self.settings.now_ms))
    }

    /// Queues an action that would start a save while another runs, or hands it back.
    pub(super) fn defer_setting(&mut self, action: Action) -> Option<Action> {
        if self.operations.settings.is_none() || !waits_for_save(&action) {
            return Some(action);
        }
        self.queue_setting(action);
        None
    }

    /// A save runs or waits, so the saved settings are about to change.
    pub(super) fn settings_pending(&self) -> bool {
        self.operations.settings.is_some() || !self.settings.queued.is_empty()
    }

    /// Runs `action` from the next `take_queued_setting`, in place of a queued one of its kind.
    pub(super) fn queue_setting(&mut self, action: Action) {
        let slot = queue_slot(&action);
        match self
            .settings
            .queued
            .iter_mut()
            .find(|queued| queue_slot(queued) == slot)
        {
            Some(queued) => *queued = action,
            None => self.settings.queued.push(action),
        }
    }

    /// The next queued change, once nothing saves. Each one is checked again against the
    /// saved settings, so a change the earlier saves made unnecessary is dropped.
    pub(crate) fn take_queued_setting(&mut self) -> Option<Job> {
        while self.operations.settings.is_none() && !self.settings.queued.is_empty() {
            let action = self.settings.queued.remove(0);
            if let Some(job) = self.act(action) {
                return Some(job);
            }
        }
        if self.operations.settings.is_none() {
            self.settings.keep_error = false;
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            {
                self.startup.answering = false;
            }
        }
        None
    }

    /// The settings file could not be read. Nothing is loaded and nothing may
    /// be written over it, but its folder and a report stay within reach.
    pub(crate) fn config_unreadable(&self) -> bool {
        !self.config_ready && self.config_error.is_some()
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
    pub(crate) fn can_open_folders(&self) -> bool {
        (self.config_ready || self.config_unreadable())
            && !self.settings_busy_shown(self.settings.now_ms)
    }

    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn can_save_report(&self) -> bool {
        #[cfg(any(windows, target_os = "linux"))]
        {
            (self.config_ready || self.config_unreadable()) && !self.settings.screen.report_running
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            false
        }
    }

    /// Whether closing the window hides it to the tray. With unreadable
    /// settings there is nothing to keep running, so closing quits.
    #[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
    pub(crate) fn close_hides_window(&self) -> bool {
        if self.config_ready {
            self.config.interface.close_to_tray
        } else {
            self.config_error.is_none()
        }
    }

    pub(super) fn start_settings(&mut self, job: Job) -> Option<Job> {
        self.operations.settings = Some(self.settings.now_ms);
        if !self.settings.keep_error {
            self.operation_error = None;
        }
        Some(job)
    }

    fn finish_settings(&mut self, result: Result<(), rosetun_core::SettingsError>) {
        let error = result
            .err()
            .map(|error| self.text(&errors::settings(crate::i18n::language(), &error)));
        self.end_settings(error);
    }

    fn end_settings(&mut self, error: Option<String>) {
        self.operations.settings = None;
        let failed = error.is_some();
        if failed || !self.settings.keep_error {
            self.operation_error = error;
        }
        self.settings.keep_error =
            (failed || self.settings.keep_error) && !self.settings.queued.is_empty();
    }

    pub(super) fn reduce_settings(&mut self, event: SettingsEvent) {
        match event {
            SettingsEvent::SetInterfaceScale(result) => {
                self.finish_settings(result);
            }
            SettingsEvent::SetLanguage(result) => {
                self.finish_settings(result);
            }
            SettingsEvent::SetAccent(result) => {
                self.finish_settings(result);
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsEvent::AutostartLoaded(result) => {
                match result {
                    Ok(autostart) => self.settings.screen.autostart = Some(autostart),
                    Err(error) => {
                        self.settings.screen.autostart = None;
                        // It is read at every start too, where nobody asked for it.
                        if self.screen == Screen::Settings {
                            let message = tr!("error-autostart-read", detail = error.to_string());
                            self.operation_error = Some(self.text(&message));
                        }
                    }
                }
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsEvent::SetAutostart(result) => {
                self.settings.screen.autostart = result.as_ref().ok().copied();
                let error = result.err().map(|error| {
                    let message = tr!("error-autostart-write", detail = error.to_string());
                    self.text(&message)
                });
                self.end_settings(error);
            }
            SettingsEvent::Setting(change, result) => {
                if change == SettingChange::Xray(XrayUse::Auto)
                    && self.settings.screen.connect_after_xray_change
                {
                    self.settings.screen.xray_connect_ready = result.is_ok();
                    self.settings.screen.connect_after_xray_change = false;
                }
                if matches!(
                    change,
                    SettingChange::AllowLan(_) | SettingChange::PrivateNetworks(_)
                ) && result.is_ok()
                {
                    self.queue_lockdown_lan();
                }
                if matches!(change, SettingChange::TlsFragment(_)) {
                    if result.is_ok() {
                        self.settings.screen.fragment_dirty = false;
                    }
                    if !self.settings.screen.fragment_dirty {
                        self.settings
                            .screen
                            .sync_fragment(&self.config.settings.tls_fragment);
                    }
                }
                self.finish_settings(result);
            }
            SettingsEvent::SkipVersion(result) => {
                self.finish_settings(result);
            }
            // A background record: its failure costs one more notice at most.
            #[cfg(any(windows, target_os = "linux", test))]
            SettingsEvent::AnnounceUpdate => {
                self.end_settings(None);
            }
            SettingsEvent::SetDns(result) => {
                if result.is_ok() {
                    self.settings.screen.dirty = false;
                    self.settings.screen.sync_dns(&self.config.settings.dns);
                } else if !self.settings.screen.dirty {
                    self.settings.screen.sync_dns(&self.config.settings.dns);
                }
                self.finish_settings(result);
            }
            SettingsEvent::ResetSettings(result) => {
                if result.is_ok() {
                    self.settings.screen.dirty = false;
                    self.settings.screen.fragment_dirty = false;
                    self.settings.screen.sync_dns(&self.config.settings.dns);
                    self.settings
                        .screen
                        .sync_fragment(&self.config.settings.tls_fragment);
                }
                self.settings.screen.reset_open = false;
                self.finish_settings(result);
            }
            SettingsEvent::SetVerboseLog(result) => {
                self.finish_settings(result);
            }
            #[cfg(any(windows, target_os = "linux"))]
            SettingsEvent::ReportSaved { result, new_checks } => {
                self.settings.screen.report_running = false;
                if let Some(checks) = new_checks
                    && self.system_checks.results.is_none()
                    && !self.system_checks.checking
                {
                    self.system_checks.results = Some(checks);
                    self.system_checks.checked_at = Some(now_unix());
                }
                match result {
                    Ok(Some(path)) => self.settings.screen.report_saved = Some(path),
                    Ok(None) => {}
                    Err(error) => {
                        let message = tr!("report-save-error", detail = error.to_string());
                        self.operation_error = Some(self.text(&message));
                    }
                }
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsEvent::OpenFolder(result) => {
                let error = result.err().map(|error| {
                    let message = tr!("error-open-folder", detail = error.to_string());
                    self.text(&message)
                });
                self.end_settings(error);
            }
        }
    }

    pub(super) fn act_settings(&mut self, action: SettingsAction) -> Option<Job> {
        match action {
            SettingsAction::OpenSettings => {
                if !self.settings.screen.opened {
                    self.settings.screen.opened = true;
                    if self.config_ready {
                        self.settings.screen.sync_dns(&self.config.settings.dns);
                        self.settings
                            .screen
                            .sync_fragment(&self.config.settings.tls_fragment);
                    }
                }
                let _ = self.show_screen(Screen::Settings);
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                return Some(Job::Settings(crate::state::SettingsJob::LoadAutostart));
                #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
                return None;
            }
            SettingsAction::OpenSettingsSection(section) => {
                self.settings.screen.section = section;
                if self.screen != Screen::Settings {
                    return self.act_settings(SettingsAction::OpenSettings);
                }
            }
            SettingsAction::OpenLanSettings => {
                if self
                    .rules
                    .screen
                    .add
                    .as_ref()
                    .is_some_and(|dialog| !dialog.busy)
                {
                    self.rules.screen.add = None;
                    self.settings.screen.section = SettingsSection::Connection;
                    return self.act_settings(SettingsAction::OpenSettings);
                }
            }
            SettingsAction::SetInterfaceScale(percent) => {
                if self.can_edit_settings()
                    && self.config.interface.scale_percent != percent
                    && rosetun_core::INTERFACE_SCALES.contains(&percent)
                {
                    return self.start_settings(Job::Settings(
                        crate::state::SettingsJob::SetInterfaceScale(percent),
                    ));
                }
            }
            SettingsAction::SetLanguage(language) => {
                if self.can_edit_settings() && self.config.interface.language != language {
                    return self.start_settings(Job::Settings(
                        crate::state::SettingsJob::SetLanguage(language),
                    ));
                }
            }
            SettingsAction::SetAccent(accent) => {
                if self.can_edit_settings() && self.config.interface.accent != accent {
                    return self.start_settings(Job::Settings(
                        crate::state::SettingsJob::SetAccent(accent),
                    ));
                }
            }
            SettingsAction::SetReduceMotion(enabled) => {
                if self.can_edit_settings() && self.config.interface.reduce_motion != enabled {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::ReduceMotion(enabled),
                    )));
                }
            }
            SettingsAction::SetShowCountryFlags(enabled) => {
                if self.can_edit_settings() && self.config.interface.show_country_flags != enabled {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::ShowCountryFlags(enabled),
                    )));
                }
            }
            SettingsAction::SetDelayMode(mode) => {
                if self.can_edit_settings() && self.config.interface.delay_mode != mode {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::DelayMode(mode),
                    )));
                }
            }
            SettingsAction::SetDelayUrl(url) => {
                if self.can_edit_settings() && self.config.interface.delay_url != url {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::DelayUrl(url),
                    )));
                }
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsAction::SetAutostart(enabled) => {
                if self.can_edit_settings()
                    && self.settings.screen.autostart.is_some_and(|autostart| {
                        (autostart == rosetun_shell::AutostartState::On) != enabled
                    })
                {
                    return self.start_settings(Job::Settings(
                        crate::state::SettingsJob::SetAutostart(enabled),
                    ));
                }
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsAction::ConnectAtSignIn => {
                self.queue_connect_at_sign_in();
                return self.take_queued_setting();
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsAction::WantConnectAtSignIn(wanted) => {
                self.startup.wanted = wanted;
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsAction::HideStartupReminder => {
                if self.can_edit_settings() && !self.config.interface.startup_reminder_hidden {
                    self.startup.answering = true;
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::StartupReminderHidden(true),
                    )));
                }
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsAction::SetCloseToTray(enabled) => {
                if self.can_edit_settings() && self.config.interface.close_to_tray != enabled {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::CloseToTray(enabled),
                    )));
                }
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsAction::SetOnQuit(action) => {
                if self.can_edit_settings() && self.config.interface.quit_action != action {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::QuitAction(action),
                    )));
                }
            }
            #[cfg(any(windows, target_os = "linux"))]
            SettingsAction::SetNotifications(enabled) => {
                if self.can_edit_settings() && self.config.interface.notifications != enabled {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::Notifications(enabled),
                    )));
                }
            }
            SettingsAction::SetConnectOnStart(enabled) => {
                if self.can_edit_settings() && self.config.interface.connect_on_start != enabled {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::ConnectOnStart(enabled),
                    )));
                }
            }
            SettingsAction::SetAutoReconnect(enabled) => {
                if self.can_edit_settings() && self.config.settings.auto_reconnect != enabled {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::AutoReconnect(enabled),
                    )));
                }
            }
            SettingsAction::SetAllowLan(enabled) => {
                if self.can_edit_settings() && self.config.settings.allow_lan != enabled {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::AllowLan(enabled),
                    )));
                }
            }
            SettingsAction::SetConnectionMode(mode) => {
                if self.can_edit_settings()
                    && self.config.settings.connection_mode != mode
                    && !(mode == ConnectionMode::SystemProxy
                        && self.system_proxy_blocked_by_rules())
                {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::ConnectionMode(mode),
                    )));
                }
            }
            SettingsAction::SetLocalProxyPort(port) => {
                if self.can_edit_settings()
                    && LocalProxySettings::port_is_valid(port)
                    && self.config.settings.local_proxy.port != port
                {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::LocalProxyPort(port),
                    )));
                }
            }
            SettingsAction::SetShareOnLan(enabled) => {
                if self.can_edit_settings()
                    && self.config.settings.local_proxy.share_on_lan != enabled
                {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::ShareOnLan(enabled),
                    )));
                }
            }
            SettingsAction::SetPrivateNetworks(enabled) => {
                if self.can_edit_settings()
                    && self.config.settings.allow_lan
                    && self.config.settings.private_networks != enabled
                {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::PrivateNetworks(enabled),
                    )));
                }
            }
            SettingsAction::SetXray(setting) => {
                if self.can_edit_settings() && self.config.settings.xray != setting {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::Xray(setting),
                    )));
                }
            }
            SettingsAction::SetTlsFragment(enabled) => {
                let current = self.config.settings.tls_fragment;
                if self.can_edit_settings()
                    && rosetun_core::check_tls_fragment(&self.config.settings).is_ok()
                    && current.enabled != enabled
                {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::TlsFragment(TlsFragment { enabled, ..current }),
                    )));
                }
            }
            SettingsAction::SaveTlsFragment => {
                if self.can_edit_settings()
                    && rosetun_core::check_tls_fragment(&self.config.settings).is_ok()
                    && let Ok(fragment) = self
                        .settings
                        .screen
                        .parsed_fragment(self.config.settings.tls_fragment.enabled)
                    && fragment != self.config.settings.tls_fragment
                {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::TlsFragment(fragment),
                    )));
                }
            }
            SettingsAction::EnableXrayAutoAndConnect => {
                let rejected = matches!(
                    self.status.state,
                    ConnectionState::Failed {
                        failure_kind: Some(rosetun_config::FailureKind::ServerRejected),
                        ..
                    } | ConnectionState::FailedProtected {
                        failure_kind: Some(rosetun_config::FailureKind::ServerRejected),
                        ..
                    }
                );
                let reality = self.config.active_node().is_some_and(|(_, node)| {
                    matches!(&node.outbound, Outbound::Vless(_))
                        && matches!(&node.stream.tls, TlsMode::Reality(_))
                });
                let xhttp = self.xhttp_without_xray()
                    && matches!(
                        self.status.state,
                        ConnectionState::Disconnected
                            | ConnectionState::Failed { .. }
                            | ConnectionState::FailedProtected { .. }
                    );
                if self.can_edit_settings()
                    && self.helper_available
                    && !self.operations.helper
                    && ((rejected && reality) || xhttp)
                    && self.config.settings.xray == XrayUse::Off
                {
                    self.settings.screen.connect_after_xray_change = true;
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::Xray(XrayUse::Auto),
                    )));
                }
            }
            SettingsAction::SetAutoUpdateSubscriptions(enabled) => {
                if self.can_edit_settings()
                    && self.config.interface.auto_update_subscriptions != enabled
                {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::AutoUpdateSubscriptions(enabled),
                    )));
                }
            }
            SettingsAction::SetAutoUpdateLists(enabled) => {
                if self.can_edit_settings() && self.config.interface.auto_update_lists != enabled {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::AutoUpdateLists(enabled),
                    )));
                }
            }
            SettingsAction::SetListAutoUpdateHours(hours) => {
                let clamped = hours.clamp(
                    rosetun_config::LIST_AUTO_UPDATE_HOURS_MIN,
                    rosetun_config::LIST_AUTO_UPDATE_HOURS_MAX,
                );
                if self.can_edit_settings()
                    && self.config.interface.auto_update_lists
                    && self.config.interface.list_auto_update_hours != clamped
                {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::ListAutoUpdateHours(clamped),
                    )));
                }
            }
            SettingsAction::SetSubscriptionsViaVpn(enabled) => {
                if self.can_edit_settings()
                    && self.config.interface.subscriptions_via_vpn != enabled
                {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::SubscriptionsViaVpn(enabled),
                    )));
                }
            }
            SettingsAction::SetCheckUpdates(enabled) => {
                if self.can_edit_settings() && self.config.interface.check_updates != enabled {
                    return self.start_settings(Job::Settings(crate::state::SettingsJob::Setting(
                        SettingChange::CheckUpdates(enabled),
                    )));
                }
            }
            SettingsAction::SaveDns => {
                if self.can_edit_settings()
                    && self.settings.screen.custom_dns
                    && let Ok(dns) = self.settings.screen.parsed_dns()
                    && dns != self.config.settings.dns
                {
                    return self
                        .start_settings(Job::Settings(crate::state::SettingsJob::SetDns(dns)));
                }
            }
            SettingsAction::SelectCustomDns => {
                if self.config_ready {
                    self.settings.screen.custom_dns = true;
                }
            }
            SettingsAction::SetDnsPreset(preset) => {
                if self.can_edit_settings() {
                    self.settings.screen.custom_dns = false;
                    self.settings.screen.dirty = false;
                    self.settings.screen.sync_dns(&preset.settings());
                    if self.config.settings.dns != preset.settings() {
                        return self.start_settings(Job::Settings(
                            crate::state::SettingsJob::SetDns(preset.settings()),
                        ));
                    }
                }
            }
            SettingsAction::RequestResetSettings => {
                if self.can_reset_settings() {
                    self.settings.screen.reset_open = true;
                }
            }
            SettingsAction::CancelResetSettings => {
                if self.operations.settings.is_none() {
                    self.settings.screen.reset_open = false;
                }
            }
            SettingsAction::ConfirmResetSettings => {
                if self.settings.screen.reset_open && self.can_reset_settings() {
                    return self
                        .start_settings(Job::Settings(crate::state::SettingsJob::ResetSettings));
                }
            }
            SettingsAction::SetVerboseLog(on) => {
                if self.can_edit_settings()
                    && self.config.settings.verbose_log_active(now_unix()) != on
                {
                    return self.start_settings(Job::Settings(
                        crate::state::SettingsJob::SetVerboseLog(on),
                    ));
                }
            }
            #[cfg(any(windows, target_os = "linux"))]
            SettingsAction::SaveReport => {
                if self.can_save_report() {
                    self.settings.screen.report_running = true;
                    self.settings.screen.report_saved = None;
                    self.operation_error = None;
                    return Some(Job::Settings(crate::state::SettingsJob::SaveReport {
                        snapshot: Box::new(
                            crate::report::ReportSnapshot::new(
                                &self.config,
                                &self.status,
                                self.helper_available,
                                self.system_checks.results.as_deref(),
                                self.helper_version.as_deref(),
                                crate::i18n::language(),
                                now_unix(),
                            )
                            .with_last_dns(self.system_checks.last_dns.as_ref()),
                        ),
                        own_alias: self.config.settings.tun.name.clone(),
                    }));
                }
            }
            #[cfg(any(windows, target_os = "linux"))]
            SettingsAction::ShowReportFolder => {
                if let Some(folder) = self
                    .settings
                    .screen
                    .report_saved
                    .as_ref()
                    .and_then(|path| path.parent())
                    .map(PathBuf::from)
                {
                    return self.start_settings(Job::Settings(
                        crate::state::SettingsJob::OpenFolder(folder),
                    ));
                }
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            SettingsAction::OpenFolder(folder) => {
                let path = match folder {
                    AboutFolder::Config => &self.settings.screen.config_folder,
                    AboutFolder::Licenses => &self.settings.screen.licenses_folder,
                };
                if self.can_open_folders()
                    && let Some(path) = path
                {
                    return self.start_settings(Job::Settings(
                        crate::state::SettingsJob::OpenFolder(path.clone()),
                    ));
                }
            }
        }
        None
    }
}

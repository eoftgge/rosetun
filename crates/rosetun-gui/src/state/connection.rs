use rosetun_config::{
    ConnectStage, ConnectionState, Exit, FailureKind, Node, ProtectionShortfallCode, Status,
    Subscription, Transport, XrayUse,
};
use rosetun_core::AppliedSnapshot;
use rosetun_ipc::{ClientError, ErrorCode, ExitOutcome, HelperError, ProbeOutcome, TunnelDelays};

use super::{Action, ConnectionAction, Job, Screen, ServiceGroup, State};
use crate::actions::{self, PrimaryAction};
use crate::errors;
use crate::worker::{ConnectionEvent, HelperCommandError, LockdownChange, ServiceGroupResult};

/// The engine check after a cold boot can wait for an antivirus; past this
/// the connection screen says why.
const ENGINE_CHECK_HINT_AFTER_SECS: u64 = 10;

/// The connect stage under the hero title, and a hint below it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StageLine {
    pub(crate) text: String,
    pub(crate) hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TunnelDelay {
    Idle,
    Measuring,
    Done(TunnelDelays),
}

impl TunnelDelay {
    pub(crate) fn proxy(&self) -> Option<ProbeOutcome> {
        match self {
            Self::Done(delays) => Some(delays.proxy),
            Self::Idle | Self::Measuring => None,
        }
    }
}

/// A row of "Other servers": an exit of the running session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionExitRow<'a> {
    /// `None` when the exit was deleted after the session started.
    pub(crate) exit: Option<&'a Exit>,
    pub(crate) node: &'a str,
    pub(crate) via_node: Option<&'a str>,
    /// `None` until the delay check answers for this exit.
    pub(crate) outcome: Option<ExitOutcome>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitRoute {
    /// Connected: the server's exit.
    Tunnel,
    /// Disconnected, failed, or the service is down: the user's own address.
    Direct,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExitLookup {
    /// Not meaningful in this state (connecting, reconnecting, blocked).
    None,
    Pending(ExitRoute),
    Known {
        route: ExitRoute,
        info: rosetun_core::ExitInfo,
    },
    Failed(ExitRoute),
}

fn diagnosable_failure(state: &ConnectionState) -> bool {
    matches!(
        state,
        ConnectionState::Failed {
            failure_kind: Some(
                FailureKind::EngineNotReady
                    | FailureKind::ServerUnreachable
                    | FailureKind::ServerRejected
                    | FailureKind::ServerClosed
            ),
            ..
        } | ConnectionState::FailedProtected {
            failure_kind: Some(
                FailureKind::EngineNotReady
                    | FailureKind::ServerUnreachable
                    | FailureKind::ServerRejected
                    | FailureKind::ServerClosed
            ),
            ..
        }
    )
}

/// The helper already put this failure into the status the card shows.
fn reported_by_status(error: &HelperCommandError) -> bool {
    matches!(
        error,
        HelperCommandError::Client(ClientError::Helper(HelperError {
            code: ErrorCode::EngineFailed
                | ErrorCode::NoNetwork
                | ErrorCode::XrayStartFailed
                | ErrorCode::XrayStopped
                | ErrorCode::RoutingFailed
                | ErrorCode::ServerNameUnresolved
                | ErrorCode::UnsupportedRules
                | ErrorCode::Cancelled,
            ..
        }))
    )
}

/// The server the main screen names.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ShownServer<'a> {
    None,
    Listed(&'a Subscription, &'a Node),
    /// The session runs through a server no subscription holds any more. The node is known only
    /// when this window started the session.
    Unlisted(Option<&'a Node>),
}

impl<'a> ShownServer<'a> {
    pub(crate) fn node(self) -> Option<&'a Node> {
        match self {
            Self::None => None,
            Self::Listed(_, node) => Some(node),
            Self::Unlisted(node) => node,
        }
    }
}

impl State {
    /// The last status is kept for when the helper comes back, but it is not
    /// shown while the helper is unreachable: a helper that died has already
    /// taken the engine and the kill-switch filters with it.
    pub(crate) fn visible_status(&self) -> Option<&Status> {
        self.helper_available.then_some(&self.status)
    }

    /// While a session is up this is the server it runs through, which the selection may no
    /// longer name.
    pub(crate) fn shown_server(&self) -> ShownServer<'_> {
        let selected = self.config.active_node();
        let running = self
            .visible_status()
            .filter(|status| status.state.is_active() || status.state.is_transitional())
            .and_then(|status| status.node.as_ref());
        // Two subscriptions can hold the same server under one id, so the selection goes first.
        let Some(running) = running.filter(|id| selected.is_none_or(|(_, node)| node.id != **id))
        else {
            return selected.map_or(ShownServer::None, |(subscription, node)| {
                ShownServer::Listed(subscription, node)
            });
        };
        self.config
            .subscriptions
            .iter()
            .find_map(|subscription| {
                let node = subscription.nodes.iter().find(|node| node.id == *running)?;
                Some(ShownServer::Listed(subscription, node))
            })
            .unwrap_or_else(|| {
                ShownServer::Unlisted(
                    self.session
                        .session_request
                        .as_ref()
                        .map(|request| &request.node)
                        .filter(|node| node.id == *running),
                )
            })
    }

    pub(crate) fn stage_line(&self, now_unix: u64) -> Option<StageLine> {
        let status = self
            .visible_status()
            .filter(|status| status.state.is_transitional())?;
        let stage = status.connect_stage?;
        let seconds = now_unix.saturating_sub(status.stage_since_unix.unwrap_or(now_unix));
        Some(StageLine {
            text: crate::i18n::connection_stage(stage, seconds),
            hint: (stage == ConnectStage::CheckingEngine && seconds > ENGINE_CHECK_HINT_AFTER_SECS)
                .then(|| tr!("stage-checking-engine-hint")),
        })
    }

    /// The tray says what a connect waits for only while it checks the
    /// engine, the one stage that can take a minute without a fault.
    #[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
    pub(crate) fn tray_stage_label(&self) -> Option<String> {
        let status = self
            .visible_status()
            .filter(|status| status.state.is_transitional())?;
        (status.connect_stage == Some(ConnectStage::CheckingEngine))
            .then(|| crate::i18n::stage_label(ConnectStage::CheckingEngine))
    }

    /// The failure's technical reason as shown and copied. Users paste it into
    /// public issues, so it is scrubbed like a report: it may name the node
    /// (`dial tcp <address>:443`).
    pub(crate) fn failure_details(&self) -> Option<String> {
        match &self.visible_status()?.state {
            ConnectionState::Failed { reason, .. }
            | ConnectionState::FailedProtected { reason, .. } => {
                Some(rosetun_config::redact_report_text(&self.text(reason)))
            }
            _ => None,
        }
    }

    /// Why the protection the session asks for is missing, while the
    /// session runs without it.
    pub(crate) fn missing_protection(&self) -> Option<ProtectionShortfallCode> {
        let status = self.visible_status()?;
        matches!(
            status.state,
            ConnectionState::Connected | ConnectionState::Reconnecting
        )
        .then(|| status.protection.unmet().map(|unmet| unmet.code))
        .flatten()
    }

    /// The service cannot read the firewall rules or put them back.
    pub(crate) fn protection_unverified(&self) -> bool {
        self.visible_status()
            .is_some_and(|status| status.protection.check_failed)
    }

    /// The installer's hold keeps the network closed and nothing is
    /// connected: the main screen says why and offers both ways out.
    pub(crate) fn upgrade_hold_shown(&self) -> bool {
        self.visible_status().is_some_and(|status| {
            status.upgrade_hold
                && matches!(
                    status.state,
                    ConnectionState::Disconnected
                        | ConnectionState::Failed { .. }
                        | ConnectionState::FailedProtected { .. }
                )
        })
    }

    pub(crate) fn can_open_network(&self) -> bool {
        self.upgrade_hold_shown() && !self.operations.helper
    }

    /// Started by the installer after an upgrade that held the network, or
    /// a later run was. A running GUI has made its start-up connection, so it is due again.
    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn start_after_upgrade(&mut self) {
        self.after_upgrade = true;
        self.auto_connect_pending = true;
    }

    /// This run took over from one an upgrade replaced.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn start_relaunched(&mut self) {
        self.relaunched = true;
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn take_helper_answered(&mut self) -> bool {
        std::mem::take(&mut self.helper_answered)
    }

    /// The socket refused this account, which a group membership fixes.
    pub(crate) fn service_socket_denied(&self) -> bool {
        matches!(self.helper_error, Some(ClientError::SocketDenied))
    }

    /// Whether the window should come up to explain the closed network.
    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn take_upgrade_attention(&mut self) -> bool {
        std::mem::take(&mut self.upgrade_attention)
    }

    /// Lockdown is per machine, so only the service knows whether it is on.
    pub(crate) fn lockdown_active(&self) -> bool {
        self.visible_status().is_some_and(|status| status.lockdown)
    }

    /// The helper said its system has no kill switch.
    pub(crate) fn kill_switch_unavailable(&self) -> bool {
        self.protection
            .is_some_and(|protection| !protection.kill_switch)
    }

    /// The helper said its system has no Lockdown.
    pub(crate) fn lockdown_unavailable(&self) -> bool {
        self.protection
            .is_some_and(|protection| !protection.lockdown)
    }

    #[cfg(windows)]
    pub(crate) fn virtual_networks(&self) -> Option<bool> {
        self.visible_status()
            .filter(|s| {
                s.lockdown
                    && s.state == ConnectionState::Connected
                    && s.protection.connection_mode == Some(rosetun_config::ConnectionMode::Tun)
            })
            .map(|s| s.virtual_networks)
    }

    #[cfg(windows)]
    pub(crate) fn server_ports(&self) -> Option<&[u16]> {
        self.visible_status()
            .filter(|status| status.lockdown && status.state == ConnectionState::Connected)
            .map(|status| status.server_ports.as_slice())
    }

    pub(crate) fn can_change_lockdown(&self) -> bool {
        self.can_set_lockdown(!self.lockdown_active())
    }

    fn can_set_lockdown(&self, enabled: bool) -> bool {
        (!enabled || (self.config_ready && !self.lockdown_unavailable()))
            && self.helper_available
            && self.status_received
            && !self.operations.helper
            && !self.operations.lockdown
    }

    /// Lockdown keeps its own LAN permits, so a saved "Local network" change
    /// is sent to it at once.
    pub(crate) fn take_lockdown_lan(&mut self) -> Option<Job> {
        if !self.lockdown_lan_pending {
            return None;
        }
        if !self.lockdown_active() {
            self.lockdown_lan_pending = false;
            return None;
        }
        if !self.can_set_lockdown(true) {
            return None;
        }
        self.lockdown_lan_pending = false;
        self.lockdown_lan_sync = true;
        self.operations.lockdown = true;
        Some(Job::Connection(crate::state::ConnectionJob::SetLockdown(
            true,
        )))
    }

    pub(super) fn queue_lockdown_lan(&mut self) {
        self.lockdown_lan_pending = self.lockdown_active();
    }

    pub(crate) fn primary_action(&self) -> PrimaryAction {
        let action = actions::primary_action(
            self.helper_available,
            &self.status,
            self.config.active_node().is_some(),
            self.operations.helper,
        );
        match action {
            PrimaryAction::Connect | PrimaryAction::Retry | PrimaryAction::Reconnect
                if self.xhttp_without_xray() =>
            {
                PrimaryAction::Disabled
            }
            action => action,
        }
    }

    /// sing-box has no XHTTP, so with Xray turned off such a server cannot connect.
    pub(crate) fn xhttp_without_xray(&self) -> bool {
        self.config.settings.xray == XrayUse::Off
            && self
                .config
                .active_node()
                .is_some_and(|(_, node)| matches!(node.stream.transport, Transport::Xhttp { .. }))
    }

    /// Connects once after start when the user asked for it.
    pub(crate) fn take_auto_connect(&mut self) -> Option<Job> {
        if !self.auto_connect_pending
            || !self.config_ready
            || !self.helper_available
            || !self.status_received
        {
            return None;
        }
        self.auto_connect_pending = false;
        // After an upgrade the user was connected; connecting again lifts
        // the hold the installer left.
        if (self.config.interface.connect_on_start || self.after_upgrade)
            && matches!(self.status.state, ConnectionState::Disconnected)
            && !self.operations.helper
            && self.primary_action() == PrimaryAction::Connect
        {
            self.operations.helper = true;
            self.connect_in_flight = true;
            #[cfg(any(windows, target_os = "linux", test))]
            {
                self.after_upgrade_connect = self.after_upgrade;
            }
            self.reset_failure_interference();
            self.cancelled_connect = false;
            self.deferred_connect = None;
            self.operation_error = None;
            return Some(Job::Connection(crate::state::ConnectionJob::Connect(
                self.request_inputs(),
            )));
        }
        #[cfg(any(windows, target_os = "linux", test))]
        if self.after_upgrade && !self.status.state.is_transitional() {
            self.upgrade_attention = !matches!(self.status.state, ConnectionState::Connected);
        }
        None
    }

    /// Connects to a server picked in the tray once its choice is saved.
    pub(crate) fn take_choice_connect(&mut self) -> Option<Job> {
        if !self.connect_after_choice || self.operations.selection {
            return None;
        }
        self.connect_after_choice = false;
        match self.primary_action() {
            PrimaryAction::Connect | PrimaryAction::Retry => {
                self.act(Action::Connection(ConnectionAction::Primary))
            }
            _ => None,
        }
    }

    /// Starts one lookup after the route changes.
    pub(crate) fn take_exit_lookup(&mut self) -> Option<Job> {
        let route = if !self.helper_available {
            self.helper_error.as_ref().map(|_| ExitRoute::Direct)
        } else if !self.status_received {
            None
        } else {
            match self.status.state {
                ConnectionState::Disconnected | ConnectionState::Failed { .. } => {
                    Some(ExitRoute::Direct)
                }
                ConnectionState::Connected => Some(ExitRoute::Tunnel),
                ConnectionState::Connecting
                | ConnectionState::Reconnecting
                | ConnectionState::FailedProtected { .. } => None,
            }
        };
        let Some(route) = route else {
            self.exit = ExitLookup::None;
            self.exit_route = None;
            self.exit_revealed = false;
            return None;
        };
        if self.exit_route == Some(route) {
            return None;
        }
        self.exit_route = Some(route);
        self.exit_generation += 1;
        self.exit = ExitLookup::Pending(route);
        self.exit_revealed = false;
        Some(Job::Connection(crate::state::ConnectionJob::LookupExit {
            generation: self.exit_generation,
            route,
        }))
    }

    fn reset_failure_interference(&mut self) {
        self.failure_interference = None;
        self.failure_interference_checked = false;
        self.failure_interference_request = self.failure_interference_request.wrapping_add(1);
    }

    pub(crate) fn take_failure_interference(&mut self) -> Option<Job> {
        if !self.helper_available
            || !self.config_ready
            || !self.status_received
            || self.failure_interference_checked
            || !diagnosable_failure(&self.status.state)
        {
            return None;
        }
        self.failure_interference_checked = true;
        self.failure_interference_request = self.failure_interference_request.wrapping_add(1);
        Some(Job::Connection(
            crate::state::ConnectionJob::CheckFailureInterference {
                request: self.failure_interference_request,
                own_alias: self.config.settings.tun.name.clone(),
            },
        ))
    }

    /// The exits of the running session with their last delay, in request order.
    pub(crate) fn session_exit_rows(&self) -> Vec<SessionExitRow<'_>> {
        if !matches!(
            self.visible_status().map(|status| &status.state),
            Some(ConnectionState::Connected | ConnectionState::Reconnecting)
        ) {
            return Vec::new();
        }
        let Some(request) = self.session.session_request.as_ref() else {
            return Vec::new();
        };
        let delays = match &self.tunnel_delay {
            TunnelDelay::Done(delays) => delays.exits.as_slice(),
            TunnelDelay::Idle | TunnelDelay::Measuring => &[],
        };
        request
            .extra_nodes
            .iter()
            .filter(|extra| {
                self.config.exits.iter().any(|exit| exit.id == extra.exit)
                    || !request
                        .extra_nodes
                        .iter()
                        .any(|child| child.via.as_ref() == Some(&extra.exit))
            })
            .map(|extra| SessionExitRow {
                exit: self.config.exits.iter().find(|exit| exit.id == extra.exit),
                node: &extra.node.name,
                via_node: extra
                    .via
                    .as_ref()
                    .and_then(|via| {
                        request
                            .extra_nodes
                            .iter()
                            .find(|parent| &parent.exit == via)
                    })
                    .map(|parent| parent.node.name.as_str()),
                outcome: delays
                    .iter()
                    .find(|delay| delay.exit == extra.exit)
                    .map(|delay| delay.outcome),
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn set_session_request_for_test(&mut self, request: rosetun_ipc::ConnectRequest) {
        self.session.session_request = Some(request);
    }

    pub(super) fn tunnel_delay_due(&self) -> Option<u64> {
        if !self.status_received
            || !matches!(
                self.visible_status().map(|status| &status.state),
                Some(ConnectionState::Connected)
            )
            || !matches!(self.tunnel_delay, TunnelDelay::Idle)
        {
            return None;
        }
        let since = self.status.since_unix?;
        let retry = self
            .delay_last_auto
            .map_or(0, |last| last.saturating_add(10));
        Some(since.saturating_add(3).max(retry))
    }

    pub(crate) fn take_tunnel_delay(&mut self, now: u64) -> Option<Job> {
        if now < self.tunnel_delay_due()? {
            return None;
        }
        self.delay_last_auto = Some(now);
        Some(self.start_tunnel_delay())
    }

    fn start_tunnel_delay(&mut self) -> Job {
        self.tunnel_delay = TunnelDelay::Measuring;
        self.tunnel_delay_mode = self.config.interface.delay_mode;
        Job::Connection(crate::state::ConnectionJob::TunnelDelay(
            self.tunnel_delay_mode,
        ))
    }

    /// A number measured one way is never shown under the other way's name:
    /// when the saved mode differs from the one asked, the check starts over,
    /// at once if the tunnel is up.
    pub(super) fn restart_delay_after_mode_change(&mut self) {
        if self.tunnel_delay_mode != self.config.interface.delay_mode {
            self.tunnel_delay = TunnelDelay::Idle;
            self.tunnel_delay_mode = self.config.interface.delay_mode;
            self.delay_last_auto = None;
        }
    }

    pub(super) fn helper_result(&mut self, result: Result<(), HelperCommandError>) {
        self.operation_error = result
            .err()
            .map(|error| self.text(&errors::helper_command(crate::i18n::language(), &error)));
    }

    pub(super) fn reduce_connection(&mut self, event: ConnectionEvent) {
        match event {
            ConnectionEvent::HelperAvailable {
                version,
                protection,
            } => {
                #[cfg(any(target_os = "linux", test))]
                {
                    self.helper_answered = true;
                }
                self.helper_available = true;
                self.protection = Some(protection);
                self.helper_version = Some(version);
                self.helper_error = None;
                self.status_received = false;
                self.clear_temporary();
                self.tunnel_delay = TunnelDelay::Idle;
                self.delay_last_auto = None;
                self.refresh_cached_request();
            }
            ConnectionEvent::HelperUnavailable(error) => {
                #[cfg(any(target_os = "linux", test))]
                if matches!(
                    &error,
                    ClientError::Helper(helper) if helper.code == ErrorCode::ProtocolMismatch
                ) {
                    self.helper_answered = true;
                }
                self.helper_available = false;
                self.clear_temporary();
                self.tunnel_delay = TunnelDelay::Idle;
                self.delay_last_auto = None;
                self.session.session_request = None;
                self.refresh_cached_request();
                self.clear_applied_state();
                self.session.session_snapshot_checked = false;
                self.session.helper_lost();
                self.operations.helper = false;
                self.clear_traffic_history();
                self.helper_error = Some(error);
                self.protection_confirmation = false;
                self.lockdown_confirmation = None;
                self.lockdown_lan_pending = false;
                self.lockdown_lan_sync = false;
                self.reset_failure_interference();
                self.reset_system_failure();
                self.cancel_in_flight = false;
                self.connect_in_flight = false;
                self.cancelled_connect = true;
                self.deferred_connect = None;
            }
            #[cfg(test)]
            ConnectionEvent::Status(status) => {
                self.reduce_status_event(status, None);
            }
            ConnectionEvent::StatusAt(status, at_ms) => {
                self.reduce_status_event(status, Some(at_ms));
            }
            ConnectionEvent::FailureInterference { request, hints } => {
                if self.failure_interference_checked
                    && request == self.failure_interference_request
                    && self.helper_available
                    && diagnosable_failure(&self.status.state)
                {
                    self.failure_interference = Some(hints);
                }
            }
            ConnectionEvent::Exit {
                generation,
                route,
                result,
            } => {
                if generation != self.exit_generation
                    || !matches!(&self.exit, ExitLookup::Pending(pending) if *pending == route)
                {
                    return;
                }
                self.exit = match result {
                    Ok(info) => ExitLookup::Known { route, info },
                    Err(_) => ExitLookup::Failed(route),
                };
                self.exit_revealed = false;
            }
            ConnectionEvent::ConnectSnapshot(snapshot) => {
                if self.connect_in_flight {
                    self.session.connect_snapshot = Some(snapshot);
                }
            }
            ConnectionEvent::Connect(result) => {
                self.connect_in_flight = false;
                #[cfg(any(windows, target_os = "linux", test))]
                if std::mem::take(&mut self.after_upgrade_connect)
                    && result.is_err()
                    && !self.cancelled_connect
                {
                    self.upgrade_attention = true;
                }
                let snapshot = self.session.connect_snapshot.take();
                if self.cancelled_connect {
                    if self.cancel_in_flight {
                        self.session.deferred_snapshot = snapshot;
                        self.deferred_connect = result.ok();
                    }
                    self.operations.helper = self.cancel_in_flight;
                    return;
                }
                self.operations.helper = false;
                match result {
                    Ok(request) => {
                        self.session.temporary_rules = request.temporary_rules.clone();
                        self.refresh_cached_request();
                        self.session.temporary_rules_loaded = true;
                        self.session.temporary_load = None;
                        self.session.session_request = Some(request);
                        self.refresh_cached_request();
                        self.session.lists_changed_since_apply = false;
                        self.traffic.lists.forget();
                        self.clear_delayed_list_updates();
                        self.session.applied_snapshot = snapshot.or_else(|| {
                            self.config_ready
                                .then(|| AppliedSnapshot::from_config(&self.config))
                        });
                        self.session.session_snapshot_checked = true;
                        self.operation_error = None;
                    }
                    Err(error) if reported_by_status(&error) => self.operation_error = None,
                    Err(error) => self.helper_result(Err(error)),
                }
            }
            ConnectionEvent::Disconnect(result) => {
                let cancelling = std::mem::take(&mut self.cancel_in_flight);
                self.operations.helper = cancelling && self.connect_in_flight;
                if result.is_ok() {
                    self.protection_confirmation = false;
                    self.deferred_connect = None;
                    self.session.session_request = None;
                    self.refresh_cached_request();
                    self.clear_temporary();
                    self.clear_applied_state();
                } else if cancelling {
                    self.cancelled_connect = false;
                    if let Some(request) = self.deferred_connect.take() {
                        self.session.temporary_rules = request.temporary_rules.clone();
                        self.refresh_cached_request();
                        self.session.temporary_rules_loaded = true;
                        self.session.session_request = Some(request);
                        self.refresh_cached_request();
                        self.session.lists_changed_since_apply = false;
                        self.traffic.lists.forget();
                        self.session.applied_snapshot =
                            self.session.deferred_snapshot.take().or_else(|| {
                                self.config_ready
                                    .then(|| AppliedSnapshot::from_config(&self.config))
                            });
                        self.session.session_snapshot_checked = true;
                    }
                }
                self.helper_result(result);
            }
            ConnectionEvent::SelectNode(result) => {
                self.operations.selection = false;
                self.connect_after_choice &= result.is_ok();
                let apply_from_tray = std::mem::take(&mut self.apply_after_tray_choice);
                self.session.set_apply_after_choice(
                    result.is_ok()
                        && apply_from_tray
                        && matches!(
                            self.visible_status().map(|status| &status.state),
                            Some(ConnectionState::Connected)
                        ),
                );
                self.operation_error = result
                    .err()
                    .map(|error| self.text(&errors::select_node(crate::i18n::language(), &error)));
            }
            ConnectionEvent::SelectRuleSet(result) => {
                self.operations.rules = false;
                self.operation_error = result.err().map(|error| {
                    self.text(&errors::select_rule_set(crate::i18n::language(), &error))
                });
            }
            ConnectionEvent::SetKillSwitch(result) => {
                self.operations.kill_switch = false;
                self.operation_error = result
                    .err()
                    .map(|error| self.text(&errors::store(crate::i18n::language(), &error)));
            }
            #[cfg(windows)]
            ConnectionEvent::VirtualNetworks(result) => {
                self.operations.lockdown = false;
                self.operation_error = result.err().map(|error| {
                    tracing::warn!(%error, "could not change virtual network access");
                    tr!("virtual-networks-failed")
                });
            }
            #[cfg(windows)]
            ConnectionEvent::ServerPorts(result) => {
                self.operations.lockdown = false;
                match result {
                    Ok(_) => self.operation_error = None,
                    Err(error) => {
                        tracing::warn!(%error, "could not change server ports");
                        self.operation_error = Some(tr!("server-ports-failed"));
                    }
                }
            }
            ConnectionEvent::SetLockdown { enabled, result } => {
                self.operations.lockdown = false;
                let lan_sync = std::mem::take(&mut self.lockdown_lan_sync);
                #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                self.apply_startup_choice(enabled && matches!(result, Ok(LockdownChange::Done)));
                match result {
                    Ok(change) => {
                        if change == LockdownChange::Done {
                            self.status.lockdown = enabled;
                            self.lockdown_lan_kept = false;
                        } else if lan_sync {
                            self.lockdown_lan_kept = true;
                        }
                        self.lockdown_confirmation = None;
                        self.operation_error = None;
                    }
                    Err(error) => self.helper_result(Err(error)),
                }
            }
            ConnectionEvent::Reconnect(result) => {
                self.operations.helper = self.cancel_in_flight;
                match result {
                    Ok(applied) => {
                        self.operation_error = None;
                        if let Some(request) = applied {
                            self.session.session_request = Some(*request);
                            self.session.applied_snapshot =
                                Some(AppliedSnapshot::from_config(&self.config));
                            self.session.lists_changed_since_apply = false;
                            self.cache_config_request();
                        }
                    }
                    Err(error) if reported_by_status(&error) => self.operation_error = None,
                    Err(error) => self.helper_result(Err(error)),
                }
            }
            ConnectionEvent::SystemProxy { wish, outcome } => {
                self.reduce_system_proxy(wish, outcome);
            }
            ConnectionEvent::LanAddress(address) => {
                self.reduce_lan_address(address);
            }
            ConnectionEvent::OpenNetwork(result) => {
                self.operations.helper = false;
                match result {
                    Ok(()) => {
                        self.status.upgrade_hold = false;
                        self.operation_error = None;
                    }
                    Err(error) => self.helper_result(Err(error)),
                }
            }
            ConnectionEvent::JoinServiceGroup(result) => {
                self.service_group = match result {
                    ServiceGroupResult::Joined => ServiceGroup::Joined,
                    ServiceGroupResult::Declined => ServiceGroup::Offered,
                    ServiceGroupResult::Failed => ServiceGroup::Failed,
                };
            }
            ConnectionEvent::TunnelDelay(mode, result) => {
                // An answer to a question the user has since changed.
                if mode != self.tunnel_delay_mode
                    || !self.status_received
                    || !matches!(
                        self.visible_status().map(|status| &status.state),
                        Some(ConnectionState::Connected)
                    )
                    || !matches!(self.tunnel_delay, TunnelDelay::Measuring)
                {
                    return;
                }
                self.tunnel_delay = match result {
                    Ok(delays) => TunnelDelay::Done(delays),
                    Err(HelperCommandError::Client(ClientError::Helper(HelperError {
                        code: ErrorCode::InvalidState | ErrorCode::Busy,
                        ..
                    }))) => TunnelDelay::Idle,
                    Err(_) => TunnelDelay::Done(TunnelDelays {
                        proxy: ProbeOutcome::Fails,
                        exits: Vec::new(),
                    }),
                };
            }
        }
    }

    fn reduce_status_event(&mut self, status: Status, at_ms: Option<u64>) {
        if status.state.is_transitional() && !self.status.state.is_transitional() {
            self.reset_system_failure();
        }
        if (status.state.is_transitional() && !self.status.state.is_transitional())
            || (matches!(
                status.state,
                ConnectionState::Connected
                    | ConnectionState::Disconnected
                    | ConnectionState::Failed { .. }
                    | ConnectionState::FailedProtected { .. }
            ) && self.status.state != status.state)
        {
            self.reset_failure_interference();
        }
        if (!self.helper_available || !matches!(status.state, ConnectionState::Connected))
            && let Some(dialog) = &mut self.rules.screen.add
        {
            dialog.temporary_only = false;
        }
        if !self.helper_available
            || !matches!(status.state, ConnectionState::Connected)
            || status.since_unix != self.status.since_unix
        {
            self.tunnel_delay = TunnelDelay::Idle;
            self.delay_last_auto = None;
        }
        #[cfg(any(target_os = "linux", test))]
        if std::mem::take(&mut self.relaunched) && status.upgrade_hold {
            self.start_after_upgrade();
        }
        self.status_received = true;
        self.reduce_session_status(&status);
        self.reduce_traffic_status(&status, at_ms);
        if !matches!(status.state, ConnectionState::FailedProtected { .. })
            && !self.operations.helper
        {
            self.protection_confirmation = false;
        }
        if self.status.state != status.state {
            self.failure_details_open = false;
        }
        if !status.lockdown
            || (status.allow_lan == self.config.settings.allow_lan
                && (!status.allow_lan
                    || status.private_networks == self.config.settings.private_networks))
        {
            self.lockdown_lan_kept = false;
        }
        self.status = status;
    }

    pub(super) fn act_connection(&mut self, action: ConnectionAction) -> Option<Job> {
        match action {
            ConnectionAction::ShowConnection => {
                return self.show_screen(Screen::Connection);
            }
            ConnectionAction::Primary => {
                let job = match self.primary_action() {
                    PrimaryAction::Connect | PrimaryAction::Retry | PrimaryAction::Reconnect => {
                        Job::Connection(crate::state::ConnectionJob::Connect(self.request_inputs()))
                    }
                    PrimaryAction::Disconnect => {
                        Job::Connection(crate::state::ConnectionJob::Disconnect)
                    }
                    PrimaryAction::Disabled => return None,
                };
                self.connect_in_flight = matches!(
                    job,
                    Job::Connection(crate::state::ConnectionJob::Connect(_))
                );
                if self.connect_in_flight {
                    self.reset_failure_interference();
                    self.reset_system_failure();
                    self.cancelled_connect = false;
                    self.deferred_connect = None;
                }
                self.operations.helper = true;
                self.operation_error = None;
                return Some(job);
            }
            ConnectionAction::OpenNetwork => {
                if self.can_open_network() {
                    self.operations.helper = true;
                    self.operation_error = None;
                    return Some(Job::Connection(crate::state::ConnectionJob::OpenNetwork));
                }
            }
            ConnectionAction::JoinServiceGroup => {
                if self.service_socket_denied()
                    && matches!(
                        self.service_group,
                        ServiceGroup::Offered | ServiceGroup::Failed
                    )
                {
                    self.service_group = ServiceGroup::Joining;
                    return Some(Job::Connection(
                        crate::state::ConnectionJob::JoinServiceGroup,
                    ));
                }
            }
            ConnectionAction::CancelConnection => {
                if self.helper_available
                    && self.status.state.is_transitional()
                    && !self.cancel_in_flight
                {
                    self.cancel_in_flight = true;
                    self.cancelled_connect = true;
                    self.operations.helper = true;
                    self.operation_error = None;
                    return Some(Job::Connection(crate::state::ConnectionJob::Disconnect));
                }
            }
            ConnectionAction::RequestProtectionOff => {
                if self.helper_available
                    && !self.operations.helper
                    && matches!(self.status.state, ConnectionState::FailedProtected { .. })
                {
                    self.protection_confirmation = true;
                }
            }
            ConnectionAction::KeepBlocked => {
                if !self.operations.helper {
                    self.protection_confirmation = false;
                }
            }
            ConnectionAction::ConfirmProtectionOff => {
                if self.protection_confirmation
                    && self.helper_available
                    && !self.operations.helper
                    && matches!(self.status.state, ConnectionState::FailedProtected { .. })
                {
                    self.operations.helper = true;
                    self.operation_error = None;
                    return Some(Job::Connection(crate::state::ConnectionJob::Disconnect));
                }
            }
            ConnectionAction::SelectNode(subscription, node) => {
                if self.config_ready && !self.operations.selection && !self.operations.helper {
                    self.operations.selection = true;
                    self.operation_error = None;
                    return Some(Job::Connection(crate::state::ConnectionJob::SelectNode(
                        subscription,
                        node,
                    )));
                }
            }
            ConnectionAction::Reconnect => {
                if self.can_reconnect() {
                    self.operations.helper = true;
                    self.operation_error = None;
                    let request = self.reconnect_request().map(Box::new);
                    return Some(Job::Connection(crate::state::ConnectionJob::Reconnect(
                        request,
                    )));
                }
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos", test))]
            ConnectionAction::SelectNodeFromTray(subscription, node) => {
                let disconnected = matches!(
                    self.visible_status().map(|status| &status.state),
                    Some(ConnectionState::Disconnected | ConnectionState::Failed { .. })
                );
                let connected = matches!(
                    self.visible_status().map(|status| &status.state),
                    Some(ConnectionState::Connected)
                );
                let job = self.act_connection(ConnectionAction::SelectNode(subscription, node));
                if job.is_some() {
                    self.connect_after_choice = disconnected;
                    self.apply_after_tray_choice = connected;
                }
                return job;
            }
            ConnectionAction::ToggleExitReveal => {
                if matches!(self.exit, ExitLookup::Known { .. }) {
                    self.exit_revealed = !self.exit_revealed;
                }
            }
            ConnectionAction::ToggleFailureDetails => {
                if self.failure_details().is_some() {
                    self.failure_details_open = !self.failure_details_open;
                }
            }
            ConnectionAction::MeasureDelay => {
                if self.status_received
                    && matches!(
                        self.visible_status().map(|status| &status.state),
                        Some(ConnectionState::Connected)
                    )
                    && !matches!(self.tunnel_delay, TunnelDelay::Measuring)
                {
                    return Some(self.start_tunnel_delay());
                }
            }
            ConnectionAction::SelectRuleSet(id) => {
                if self.config_ready
                    && !self.operations.rules
                    && !self.operations.rules_edit
                    && !self.operations.helper
                {
                    self.operations.rules = true;
                    self.operation_error = None;
                    return Some(Job::Connection(crate::state::ConnectionJob::SelectRuleSet(
                        id,
                    )));
                }
            }
            ConnectionAction::SetKillSwitch(enabled) => {
                if self.config_ready
                    && !self.operations.kill_switch
                    && !self.operations.helper
                    && rosetun_core::check_kill_switch(self.protection, self.lockdown_active())
                        .is_ok()
                {
                    if rosetun_core::kill_switch_needs_confirmation(&self.config.settings, enabled)
                    {
                        self.proxy_kill_switch_confirmation = true;
                        return None;
                    }
                    self.operations.kill_switch = true;
                    self.operation_error = None;
                    return Some(Job::Connection(crate::state::ConnectionJob::SetKillSwitch(
                        enabled,
                    )));
                }
            }
            ConnectionAction::ConfirmProxyKillSwitch => {
                self.proxy_kill_switch_confirmation = false;
                if self.config_ready
                    && !self.operations.kill_switch
                    && !self.operations.helper
                    && rosetun_core::check_kill_switch(self.protection, self.lockdown_active())
                        .is_ok()
                {
                    self.operations.kill_switch = true;
                    self.operation_error = None;
                    return Some(Job::Connection(crate::state::ConnectionJob::SetKillSwitch(
                        true,
                    )));
                }
            }
            ConnectionAction::CancelProxyKillSwitch => {
                self.proxy_kill_switch_confirmation = false;
            }
            #[cfg(windows)]
            ConnectionAction::EditServerPorts(value) => {
                self.settings.screen.server_ports = Some(value);
            }
            #[cfg(windows)]
            ConnectionAction::SetVirtualNetworks(enabled) => {
                if self.can_change_lockdown() && self.virtual_networks() == Some(!enabled) {
                    self.operations.lockdown = true;
                    self.operation_error = None;
                    return Some(Job::Connection(
                        crate::state::ConnectionJob::SetVirtualNetworks(enabled),
                    ));
                }
            }
            #[cfg(windows)]
            ConnectionAction::SetServerPorts(ports) => {
                if self.can_change_lockdown()
                    && rosetun_ipc::valid_server_ports(&ports)
                    && self
                        .server_ports()
                        .is_some_and(|active| active.is_empty() != ports.is_empty())
                {
                    self.operations.lockdown = true;
                    self.operation_error = None;
                    return Some(Job::Connection(
                        crate::state::ConnectionJob::SetServerPorts(ports),
                    ));
                }
            }
            ConnectionAction::RequestLockdown(enabled) => {
                if self.can_set_lockdown(enabled) && enabled != self.lockdown_active() {
                    self.operation_error = None;
                    self.lockdown_confirmation = Some(enabled);
                    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                    {
                        self.startup.wanted = true;
                    }
                }
            }
            ConnectionAction::CancelLockdown => {
                if !self.operations.lockdown {
                    self.lockdown_confirmation = None;
                }
            }
            ConnectionAction::ConfirmLockdown => {
                if let Some(enabled) = self.lockdown_confirmation
                    && self.can_set_lockdown(enabled)
                {
                    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
                    self.remember_startup_choice();
                    self.operations.lockdown = true;
                    self.lockdown_lan_sync = false;
                    self.operation_error = None;
                    return Some(Job::Connection(crate::state::ConnectionJob::SetLockdown(
                        enabled,
                    )));
                }
            }
        }
        None
    }
}

pub(crate) fn primary_label(state: &State) -> String {
    if !state.helper_available {
        return tr!("connect");
    }
    if state.operations.helper || state.status.state.is_transitional() {
        match state.status.state {
            ConnectionState::Reconnecting if state.operations.helper => tr!("working"),
            ConnectionState::Reconnecting => tr!("disconnect"),
            ConnectionState::Connected | ConnectionState::FailedProtected { .. }
                if state.operations.helper =>
            {
                tr!("working")
            }
            _ => tr!("connecting-action"),
        }
    } else if state.primary_action() == PrimaryAction::Disabled {
        tr!("connect")
    } else {
        state.primary_action().label()
    }
}

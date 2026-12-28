use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rosetun_config::{ConnectionMode, ConnectionState, ExitId, RuleMatcher, RuleTarget, list_tag};
use rosetun_ipc::{ConnectRequest, ErrorCode, HelperError, TemporaryUpdate};

use super::{
    Caller, Helper, NameLookup, RECONNECT_BACKOFF, Reconnect, Session, SessionHolder, StartMode,
    exits, probe::resolve_node_for_apply, protected_endpoints, validate_request,
};

/// The running request with the update's temporary rules. The nodes and lists it already has
/// stay as they are, and those no rule uses any more go.
fn with_temporary_rules(
    running: &ConnectRequest,
    update: &TemporaryUpdate,
) -> Result<ConnectRequest, HelperError> {
    let mut request = running.clone();
    request.temporary_rules.clone_from(&update.rules);
    if let Some(kept) = &update.kept {
        let set = &mut request.rule_set;
        if set.id != kept.rule_set || set.rules.iter().any(|rule| rule.id == kept.rule.id) {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "the session runs other saved rules",
            ));
        }
        set.rules.insert(0, kept.rule.clone());
    }
    for extra in &update.extra_nodes {
        if !request.extra_nodes.iter().any(|had| had.exit == extra.exit) {
            request.extra_nodes.push(extra.clone());
        }
    }
    for reference in &update.lists {
        if !request.lists.iter().any(|had| had.tag == reference.tag) {
            request.lists.push(reference.clone());
        }
    }

    let rules = request.effective_rule_set();
    let mut exits: HashSet<ExitId> = rules
        .enabled()
        .filter(|rule| rule.target == RuleTarget::Exit)
        .filter_map(|rule| rule.exit.clone())
        .collect();
    let through: Vec<_> = request
        .extra_nodes
        .iter()
        .filter(|extra| exits.contains(&extra.exit))
        .filter_map(|extra| extra.via.clone())
        .collect();
    exits.extend(through);
    request
        .extra_nodes
        .retain(|extra| exits.contains(&extra.exit));
    let tags: HashSet<_> = rules
        .enabled()
        .filter_map(|rule| match &rule.matcher {
            RuleMatcher::List { list, category } => Some(list_tag(list, category.as_deref())),
            _ => None,
        })
        .collect();
    request
        .lists
        .retain(|reference| tags.contains(&reference.tag));
    Ok(request)
}

impl Helper {
    pub(crate) fn apply_as(
        &self,
        caller: &Caller,
        request: &ConnectRequest,
    ) -> Result<(), HelperError> {
        self.check_owner(caller)?;
        let mut session = self.session_for(SessionHolder::Apply)?;
        self.check_owner(caller)?;
        self.apply_to(&mut session, request)
    }

    /// Puts new temporary rules into the running request. A client that changes only these
    /// neither needs the session's nodes nor brings in its other saved changes.
    pub(crate) fn set_temporary_rules_as(
        &self,
        caller: &Caller,
        update: &TemporaryUpdate,
    ) -> Result<(), HelperError> {
        self.check_owner(caller)?;
        let mut session = self.session_for(SessionHolder::Apply)?;
        self.check_owner(caller)?;
        let request = session
            .endpoints
            .request
            .as_ref()
            .ok_or_else(|| HelperError::new(ErrorCode::InvalidState, "the tunnel is not connected"))
            .and_then(|running| with_temporary_rules(running, update))?;
        self.apply_to(&mut session, &request)
    }

    fn apply_to(&self, session: &mut Session, request: &ConnectRequest) -> Result<(), HelperError> {
        validate_request(request)?;
        self.require_protection(request)?;
        self.require_program_lookup(request)?;
        if !matches!(
            self.with_status(|status| status.state.clone()),
            ConnectionState::Connected
        ) {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "the tunnel is not connected",
            ));
        }
        let current = session.endpoints.request.clone().ok_or_else(|| {
            HelperError::new(ErrorCode::InvalidState, "the tunnel is not connected")
        })?;
        if current == *request {
            return Ok(());
        }
        if needs_reconnect(&current, request) {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "reconnect to change protection settings",
            ));
        }

        let mut metadata_only = current.clone();
        metadata_only.settings.auto_reconnect = request.settings.auto_reconnect;
        metadata_only.settings.autostart = request.settings.autostart;
        if metadata_only == *request {
            session.endpoints.request = Some(request.clone());
            return Ok(());
        }

        let outer = request.primary_via.as_ref().unwrap_or(&request.node);
        let endpoint = resolve_node_for_apply(
            outer,
            session.endpoints.last.as_ref(),
            session.engine_lookup(),
        )
        .ok_or_else(|| {
            HelperError::new(
                ErrorCode::RoutingFailed,
                "cannot resolve the new server through the tunnel",
            )
        })?;

        let extra_endpoints = exits::apply_endpoints(
            &request.extra_nodes,
            &session.endpoints.last_extra,
            session.engine_lookup(),
        );
        if (current.settings.connection_mode == ConnectionMode::SystemProxy
            && request.settings.connection_mode == ConnectionMode::SystemProxy
            && current.settings.local_proxy == request.settings.local_proxy)
            || (super::native_tun_requested(&current) && super::native_tun_requested(request))
        {
            session.reserve_lists(request, Some(&current))?;
            let previous_exit_tags = session.endpoints.exit_tags.clone();
            if let Err(error) = session.apply_proxy(&current, request, endpoint, &extra_endpoints) {
                if error.code == ErrorCode::Cancelled {
                    self.finish_cancelled(session);
                } else {
                    session.pin_lists(&current.lists);
                }
                return Err(error);
            }
            session.endpoints.request = Some(request.clone());
            session.pin_lists(&request.lists);
            let published = self.publish_terminal(|status| {
                status.state = ConnectionState::Connected;
                status.node = Some(request.node.id.clone());
                session.record_chain(status, request);
            });
            if published.is_err() {
                self.finish_cancelled(session);
            } else if previous_exit_tags != session.endpoints.exit_tags {
                if let Some(monitor) = session.running.monitor.take() {
                    monitor.stop();
                }
                session.start_monitor();
            }
            return published;
        }

        let previous_outer = current.primary_via.as_ref().unwrap_or(&current.node);
        let previous_endpoint =
            protected_endpoints(previous_outer, session.endpoints.last.as_ref()).map_err(|_| {
                HelperError::new(
                    ErrorCode::RoutingFailed,
                    "previous server address is unavailable",
                )
            })?;
        let previous_extra_endpoints = exits::start_endpoints(
            &current.extra_nodes,
            StartMode::ProtectedReconnect,
            &session.endpoints.last_extra,
            // Never used: a protected reconnect does not resolve.
            NameLookup::System,
        );
        session.reserve_lists(request, Some(&current))?;
        tracing::info!(
            server = current.node != request.node
                || current.primary_via != request.primary_via
                || current.selection != request.selection,
            rules =
                current.rule_set != request.rule_set || current.extra_nodes != request.extra_nodes,
            temporary = current.temporary_rules != request.temporary_rules,
            temporary_rules = request.temporary_rules.len(),
            extra_nodes = request.extra_nodes.len(),
            dns = current.settings.dns != request.settings.dns,
            "applying session changes"
        );
        self.begin_attempt(ConnectionState::Reconnecting);
        let mode = session.protection.restart_mode();
        // The proxy mode without a kill switch drops the DNS lock; the
        // previous session has to bring it back, so its start cannot rely on it.
        match session
            .start(request, mode, Some(endpoint), Some(extra_endpoints))
            .and_then(|()| {
                self.publish_terminal(|status| {
                    status.state = ConnectionState::Connected;
                    status.node = Some(request.node.id.clone());
                    session.record_chain(status, request);
                })
            }) {
            Ok(()) => {
                session.endpoints.request = Some(request.clone());
                session.pin_lists(&request.lists);
                self.resumed.store(false, Ordering::Release);
                session.start_monitor();
                session.start_watchdog();
                tracing::info!("session changes applied");
                Ok(())
            }
            Err(error) => {
                if error.code == ErrorCode::Cancelled {
                    self.finish_cancelled(session);
                    return Err(error);
                }
                tracing::warn!(code = ?error.code, "session changes failed; restoring previous session");
                let mode = session.protection.restart_mode();
                let rollback = session
                    .start(
                        &current,
                        mode,
                        Some(previous_endpoint),
                        Some(previous_extra_endpoints),
                    )
                    .and_then(|()| {
                        self.publish_terminal(|status| {
                            status.state = ConnectionState::Connected;
                            status.node = Some(current.node.id.clone());
                            session.record_chain(status, &current);
                        })
                    });
                match rollback {
                    Ok(()) => {
                        session.pin_lists(&current.lists);
                        self.resumed.store(false, Ordering::Release);
                        session.start_monitor();
                        session.start_watchdog();
                        Err(HelperError::new(
                            error.code,
                            format!("changes were not applied: {}", error.message),
                        ))
                    }
                    Err(rollback_error) => {
                        session.pin_lists(&current.lists);
                        if rollback_error.code == ErrorCode::Cancelled {
                            self.finish_cancelled(session);
                            return Err(rollback_error);
                        }
                        tracing::warn!(code = ?rollback_error.code, "session changes rollback failed");
                        self.restart_failed(
                            session,
                            current.settings.auto_reconnect,
                            "apply failed",
                            rollback_error,
                        );
                        Err(error)
                    }
                }
            }
        }
    }

    /// Restarts the running session as it is: same server, rules and settings.
    /// In native TUN mode this performs a soft reconnect (restarting only proxy
    /// workers and closing proxied flows) so direct connections stay intact.
    pub(crate) fn reconnect_as(&self, caller: &Caller) -> Result<(), HelperError> {
        self.reconnect_session(caller, None)
    }

    /// Restarts the running session with updated settings and rules. Uses soft
    /// reconnect (updating Kill Switch / workers in place without tearing down
    /// the native TUN adapter or direct flows) whenever the TUN parameters and
    /// LAN routes did not change.
    pub(crate) fn reconnect_with_as(
        &self,
        caller: &Caller,
        request: &ConnectRequest,
    ) -> Result<(), HelperError> {
        self.reconnect_session(caller, Some(request))
    }

    fn reconnect_session(
        &self,
        caller: &Caller,
        next: Option<&ConnectRequest>,
    ) -> Result<(), HelperError> {
        self.check_owner(caller)?;
        let mut session = self.session_for(SessionHolder::Reconnect)?;
        self.check_owner(caller)?;
        if let Some(request) = next {
            validate_request(request)?;
            self.require_protection(request)?;
            self.require_program_lookup(request)?;
        }
        if !matches!(
            self.with_status(|status| status.state.clone()),
            ConnectionState::Connected
        ) {
            return Err(HelperError::new(
                ErrorCode::InvalidState,
                "the tunnel is not connected",
            ));
        }
        let current = session.endpoints.request.clone().ok_or_else(|| {
            HelperError::new(ErrorCode::InvalidState, "the tunnel is not connected")
        })?;
        let target = next.unwrap_or(&current);

        if can_soft_reconnect(&current, target)
            && session.has_proxy_session()
            && let Some(endpoint) = resolve_node_for_apply(
                &target.node,
                session.endpoints.last.as_ref(),
                session.engine_lookup(),
            )
        {
            let extra_endpoints = exits::apply_endpoints(
                &target.extra_nodes,
                &session.endpoints.last_extra,
                session.engine_lookup(),
            );
            session.reserve_lists(target, Some(&current))?;
            tracing::info!(
                kill_switch = target.settings.kill_switch,
                "soft-reconnecting native TUN session without tearing down the adapter"
            );
            self.begin_attempt(ConnectionState::Reconnecting);
            let previous_exit_tags = session.endpoints.exit_tags.clone();
            match session
                .soft_reconnect_proxy(&current, target, endpoint, &extra_endpoints)
                .and_then(|()| {
                    session.endpoints.request = Some(target.clone());
                    session.pin_lists(&target.lists);
                    self.publish_terminal(|status| {
                        status.state = ConnectionState::Connected;
                        status.node = Some(target.node.id.clone());
                        session.record_chain(status, target);
                    })
                }) {
                Ok(()) => {
                    self.resumed.store(false, Ordering::Release);
                    if previous_exit_tags != session.endpoints.exit_tags {
                        if let Some(monitor) = session.running.monitor.take() {
                            monitor.stop();
                        }
                        session.start_monitor();
                    }
                    tracing::info!("tunnel soft-reconnected at the client's request");
                    return Ok(());
                }
                Err(error) => {
                    if error.code == ErrorCode::Cancelled {
                        self.finish_cancelled(&mut session);
                        return Err(error);
                    }
                    if next.is_some() {
                        session.pin_lists(&current.lists);
                    }
                    tracing::warn!(
                        code = ?error.code,
                        "soft reconnect at the client's request failed"
                    );
                    self.restart_failed(
                        &mut session,
                        target.settings.auto_reconnect,
                        "reconnect failed",
                        error.clone(),
                    );
                    return Err(error);
                }
            }
        }

        if next.is_some() {
            session.reserve_lists(target, Some(&current))?;
        }
        let mode = session.protection.restart_mode();
        tracing::info!(?mode, "reconnecting at the client's request");
        self.begin_attempt(ConnectionState::Reconnecting);
        match session.start(target, mode, None, None).and_then(|()| {
            session.endpoints.request = Some(target.clone());
            session.pin_lists(&target.lists);
            self.publish_terminal(|status| {
                status.state = ConnectionState::Connected;
                status.node = Some(target.node.id.clone());
                session.record_chain(status, target);
            })
        }) {
            Ok(()) => {
                self.resumed.store(false, Ordering::Release);
                session.start_monitor();
                session.start_watchdog();
                tracing::info!("tunnel reconnected at the client's request");
                Ok(())
            }
            Err(error) => {
                if error.code == ErrorCode::Cancelled {
                    self.finish_cancelled(&mut session);
                    return Err(error);
                }
                if next.is_some() {
                    session.pin_lists(&current.lists);
                }
                tracing::warn!(code = ?error.code, "reconnect at the client's request failed");
                self.restart_failed(
                    &mut session,
                    target.settings.auto_reconnect,
                    "reconnect failed",
                    error.clone(),
                );
                Err(error)
            }
        }
    }

    /// The engine did not come back: retry later if the session asks for that, otherwise end it.
    /// Protection that must outlive the session stays either way.
    fn restart_failed(
        &self,
        session: &mut Session,
        auto_reconnect: bool,
        cause: &'static str,
        error: HelperError,
    ) {
        self.with_status(|status| {
            status.connect_stage = None;
            status.stage_since_unix = None;
        });
        if auto_reconnect {
            if let Err(cleanup_error) = session.stop_engine() {
                tracing::error!(code = ?cleanup_error.code, cause, "failed to stop engine after a failed restart");
            }
            session.recovery.reconnect = Some(Reconnect {
                failures: 1,
                next_at: Instant::now() + RECONNECT_BACKOFF[0],
                cause,
            });
            return;
        }
        let protected = session.protection.keeps_protection();
        if protected {
            if let Err(cleanup_error) = session.stop_engine() {
                tracing::error!(code = ?cleanup_error.code, cause, "failed to stop engine after a failed protected restart");
            }
        } else {
            session.teardown();
        }
        session.close_lockdown_permits();
        session.endpoints.request = None;
        session.pin_lists(&[]);
        self.with_status(|status| {
            status.state = if protected {
                ConnectionState::FailedProtected {
                    failure_kind: super::failure_kind(&error),
                    reason: error.message,
                }
            } else {
                ConnectionState::Failed {
                    failure_kind: super::failure_kind(&error),
                    reason: error.message,
                }
            };
            status.since_unix = None;
        });
    }

    #[cfg(test)]
    pub fn apply(&self, request: &ConnectRequest) -> Result<(), HelperError> {
        self.apply_as(&super::test_caller(), request)
    }

    #[cfg(test)]
    pub fn reconnect(&self) -> Result<(), HelperError> {
        self.reconnect_as(&super::test_caller())
    }

    #[cfg(test)]
    pub fn reconnect_with(&self, request: &ConnectRequest) -> Result<(), HelperError> {
        self.reconnect_with_as(&super::test_caller(), request)
    }
}

pub(super) fn can_soft_reconnect(current: &ConnectRequest, next: &ConnectRequest) -> bool {
    super::native_tun_requested(current)
        && super::native_tun_requested(next)
        && current.settings.engine == next.settings.engine
        && current.settings.tun == next.settings.tun
        && current.settings.allow_lan == next.settings.allow_lan
        && current.settings.private_networks == next.settings.private_networks
}

pub(super) fn needs_reconnect(current: &ConnectRequest, next: &ConnectRequest) -> bool {
    current.settings.engine != next.settings.engine
        || current.settings.tun != next.settings.tun
        || current.settings.kill_switch != next.settings.kill_switch
        || current.settings.allow_lan != next.settings.allow_lan
        || current.settings.private_networks != next.settings.private_networks
}

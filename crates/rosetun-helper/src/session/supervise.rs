//! Background supervisor loop, automatic reconnect policy and Linux DNS
//! reconciliation.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use rosetun_config::ConnectionState;
use rosetun_ipc::ErrorCode;

use super::dataplane_session::DataplaneSession;
use super::lock::{Acquired, SessionHolder};
use super::startup::failure_kind;
#[cfg(target_os = "linux")]
use super::system_dns_linux;
use super::watchdog::DnsWatchdog;
use super::{Helper, Reconnect, Session, StartOptions, now_unix};

/// Failed automatic attempts before the helper gives up.
pub(super) const RECONNECT_ATTEMPTS: u32 = 5;
/// Waits before the second to fifth attempt.
pub(super) const RECONNECT_BACKOFF: [Duration; 4] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(20),
];
/// The network needs a moment after a resume.
const RESUME_DELAY: Duration = Duration::from_secs(2);
pub(super) const SUPERVISOR_TICK: Duration = Duration::from_millis(500);
const NETWORK_GRACE: Duration = Duration::from_secs(15);
const NETWORK_DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// A wall-clock jump this large between two ticks means the machine slept.
const SLEEP_GAP: Duration = Duration::from_secs(30);
#[cfg(target_os = "linux")]
const LINUX_DNS_RECONCILE_INTERVAL: Duration = Duration::from_secs(2);

impl Helper {
    /// The machine woke from sleep; the supervisor restarts a live tunnel.
    pub fn notify_resume(&self) {
        self.resumed.store(true, Ordering::Release);
    }

    pub fn supervise(&self, now: Instant) {
        let Some(Acquired::Locked(mut session)) = self.try_session(SessionHolder::Supervisor)
        else {
            return;
        };
        if session.recovery.stopping {
            return;
        }
        session.observe_bypass(now);
        #[cfg(target_os = "linux")]
        session.reconcile_linux_dns(now);
        {
            let session = &mut *session;
            session
                .protection
                .check_rules(session.routing.as_ref(), now);
        }
        let Some(auto_reconnect) = session
            .endpoints
            .request
            .as_ref()
            .map(|request| request.settings.auto_reconnect)
        else {
            session.recovery.clear_missing_route();
            self.resumed.store(false, Ordering::Release);
            session.follow_lan_in_lockdown();
            return;
        };

        let active_tun = session.effective_tun_name(
            &session
                .endpoints
                .request
                .as_ref()
                .expect("active request")
                .settings
                .tun,
        );
        let current_physical = (session.hooks.physical_interface)(&active_tun);
        let network_available = current_physical.is_some();
        let loss_duration = session
            .recovery
            .missing_route_since
            .map(|since| now.saturating_duration_since(since));
        if !track_physical_network(&mut session, now, network_available, loss_duration) {
            return;
        }
        if !network_available && auto_reconnect {
            self.handle_network_loss(&mut session, now);
            return;
        }
        let ready_to_reconnect = if session.recovery.reconnect.is_some() {
            self.tick_pending_reconnect(&mut session, now, loss_duration, current_physical.as_ref())
        } else {
            self.detect_reconnect_trigger(
                &mut session,
                now,
                auto_reconnect,
                current_physical.as_ref(),
            )
        };
        if ready_to_reconnect {
            self.attempt_reconnect(&mut session);
        }
    }

    fn handle_network_loss(&self, session: &mut Session, now: Instant) {
        if session.recovery.reconnect.is_none() {
            self.begin_attempt(ConnectionState::Reconnecting);
            session.recovery.reconnect = Some(Reconnect {
                failures: 0,
                next_at: now,
                cause: "network lost",
            });
        }
        self.with_status(|status| {
            status.reconnect_failure_kind = Some(rosetun_config::FailureKind::NoNetwork);
            status.connect_stage = None;
            status.stage_since_unix = None;
        });
        let expired = session
            .recovery
            .missing_route_since
            .is_some_and(|since| now.saturating_duration_since(since) >= NETWORK_GRACE);
        let has_engine = session.running.dataplane.is_some();
        let exited = has_engine && !session.live_engine_running();
        if has_engine && (expired || exited) {
            tracing::info!(
                expired,
                exited,
                "stopping engine while waiting for physical network"
            );
            if let Err(error) = session.stop_engine() {
                tracing::error!(%error, "failed to stop engine after network loss");
            }
        }
    }

    fn tick_pending_reconnect(
        &self,
        session: &mut Session,
        now: Instant,
        loss_duration: Option<Duration>,
        current_physical: Option<&String>,
    ) -> bool {
        let from_network_loss = session
            .recovery
            .reconnect
            .as_ref()
            .is_some_and(|reconnect| reconnect.cause == "network lost");
        if from_network_loss
            && loss_duration.is_some_and(|duration| duration < NETWORK_GRACE)
            && session.running.dataplane.is_some()
            && session
                .running
                .tunnel_egress
                .as_ref()
                .is_none_or(|interface| Some(interface) == current_physical)
            && session.live_engine_running()
        {
            tracing::info!("checking live tunnel after physical network returned");
            let remaining = NETWORK_GRACE
                .saturating_sub(loss_duration.expect("short network loss has a start time"));
            match session.check_live_tunnel(remaining.min(NETWORK_DNS_TIMEOUT)) {
                Ok(()) => {
                    if let Err(error) = self.publish_terminal(|status| {
                        status.state = ConnectionState::Connected;
                        status.reconnect_failure_kind = None;
                    }) {
                        if error.code == ErrorCode::Cancelled {
                            self.finish_cancelled(session);
                            return false;
                        }
                        tracing::warn!(code = ?error.code, "could not confirm tunnel recovery; restarting");
                    } else {
                        session.recovery.reconnect = None;
                        if let Some(watchdog) = session.running.watchdog.take() {
                            watchdog.stop();
                        }
                        session.start_watchdog();
                        tracing::info!("tunnel recovered without an engine restart");
                        return false;
                    }
                }
                Err(error) if error.code == ErrorCode::Cancelled => {
                    self.finish_cancelled(session);
                    return false;
                }
                Err(error) => {
                    tracing::warn!(code = ?error.code, "live tunnel did not recover; restarting");
                }
            }
        }
        let had_no_network = self.with_status(|status| {
            status.reconnect_failure_kind == Some(rosetun_config::FailureKind::NoNetwork)
        });
        if had_no_network {
            session
                .recovery
                .reconnect
                .as_mut()
                .expect("pending reconnect")
                .next_at = now;
        }
        now >= session
            .recovery
            .reconnect
            .as_ref()
            .expect("pending reconnect")
            .next_at
    }

    fn detect_reconnect_trigger(
        &self,
        session: &mut Session,
        now: Instant,
        auto_reconnect: bool,
        current_physical: Option<&String>,
    ) -> bool {
        let (xray_exited, exited) = session.running.dataplane.as_mut().map_or_else(
            || (false, Some("the dataplane is missing".to_owned())),
            DataplaneSession::exited,
        );
        if let Some(reason) = exited {
            if xray_exited {
                self.with_status(|status| status.xray_stopped = true);
            }
            let protected = session.protection.keeps_protection();
            if !auto_reconnect {
                tracing::warn!(%reason, protected, "the engine terminated itself");
                if !protected {
                    session.teardown();
                } else if let Err(error) = session.stop_engine() {
                    tracing::error!(%error, "failed to stop the remaining engine processes");
                }
                self.with_status(|status| {
                    let failure_kind =
                        xray_exited.then_some(rosetun_config::FailureKind::XrayStopped);
                    status.state = if protected {
                        ConnectionState::FailedProtected {
                            reason,
                            failure_kind,
                        }
                    } else {
                        ConnectionState::Failed {
                            reason,
                            failure_kind,
                        }
                    };
                    status.since_unix = None;
                    status.connect_stage = None;
                    status.stage_since_unix = None;
                });
                session.close_lockdown_permits();
                session.endpoints.request = None;
                session.pin_lists(&[]);
                return false;
            }
            tracing::warn!(%reason, protected, "the engine terminated; reconnecting");
            self.begin_attempt(ConnectionState::Reconnecting);
            session.recovery.reconnect = Some(Reconnect {
                failures: 0,
                next_at: now,
                cause: if xray_exited {
                    "xray stopped"
                } else {
                    "engine exited"
                },
            });
            return true;
        }
        if self.resumed.swap(false, Ordering::AcqRel) {
            if !auto_reconnect {
                return false;
            }
            tracing::info!("resumed from sleep; reconnecting tunnel");
            self.begin_attempt(ConnectionState::Reconnecting);
            session.recovery.reconnect = Some(Reconnect {
                failures: 0,
                next_at: now + RESUME_DELAY,
                cause: "resume",
            });
            return false;
        }
        if session
            .running
            .watchdog
            .as_ref()
            .is_some_and(DnsWatchdog::take_stalled)
        {
            if !auto_reconnect {
                tracing::warn!("DNS through the tunnel stalled; auto-reconnect is disabled");
                return false;
            }
            tracing::warn!("DNS through the tunnel stalled; reconnecting");
            self.begin_attempt(ConnectionState::Reconnecting);
            session.recovery.reconnect = Some(Reconnect {
                failures: 0,
                next_at: now,
                cause: "dns stalled",
            });
            return true;
        }
        if session
            .running
            .tunnel_egress
            .as_ref()
            .is_some_and(|interface| Some(interface) != current_physical)
        {
            if !auto_reconnect {
                tracing::warn!("the physical TUN egress changed; auto-reconnect is disabled");
                return false;
            }
            self.begin_attempt(ConnectionState::Reconnecting);
            session.recovery.reconnect = Some(Reconnect {
                failures: 0,
                next_at: now,
                cause: "physical interface changed",
            });
            return true;
        }
        if session.local_network_changed() {
            if !auto_reconnect {
                tracing::warn!(
                    "the new local network stays closed until the next connect: auto-reconnect is off"
                );
                return false;
            }
            // The new segment's filters and the engine's routes come
            // with the restart; the protection stays up meanwhile.
            self.begin_attempt(ConnectionState::Reconnecting);
            session.recovery.reconnect = Some(Reconnect {
                failures: 0,
                next_at: now,
                cause: "local network changed",
            });
            return true;
        }
        false
    }

    fn attempt_reconnect(&self, session: &mut Session) {
        self.resumed.store(false, Ordering::Release);
        let request = session
            .endpoints
            .request
            .clone()
            .expect("active request is present");
        let reconnect = session
            .recovery
            .reconnect
            .take()
            .expect("reconnect is scheduled");
        let attempt = reconnect.failures + 1;
        let mode = session.protection.restart_mode();
        tracing::info!(
            cause = reconnect.cause,
            attempt,
            ?mode,
            "attempting tunnel reconnect"
        );
        let dns_timeout = if reconnect.cause == "network lost" {
            session.timing.dns_timeout.min(NETWORK_DNS_TIMEOUT)
        } else {
            session.timing.dns_timeout
        };
        match session
            .start_with_options(
                &request,
                StartOptions {
                    mode,
                    endpoint: None,
                    extra_endpoints: None,
                    dns_timeout,
                },
            )
            .and_then(|()| {
                self.publish_terminal(|status| {
                    status.state = ConnectionState::Connected;
                    status.reconnect_failure_kind = None;
                    session.record_chain(status, &request);
                    status.since_unix.get_or_insert_with(now_unix);
                })
            }) {
            Ok(()) => {
                session.start_monitor();
                session.start_watchdog();
                tracing::info!(cause = reconnect.cause, attempt, "tunnel reconnected");
            }
            Err(error) => {
                if error.code == ErrorCode::Cancelled {
                    self.finish_cancelled(session);
                    return;
                }
                self.with_status(|status| {
                    status.connect_stage = None;
                    status.stage_since_unix = None;
                });
                if error.code == ErrorCode::NoNetwork {
                    tracing::warn!(cause = reconnect.cause, attempt, code = ?error.code, "tunnel reconnect deferred until network returns");
                    if let Err(cleanup_error) = session.stop_engine() {
                        tracing::error!(%cleanup_error, "failed to stop engine after network loss");
                    }
                    session.recovery.reconnect = Some(Reconnect {
                        failures: reconnect.failures,
                        next_at: Instant::now(),
                        cause: reconnect.cause,
                    });
                    self.with_status(|status| {
                        status.reconnect_failure_kind =
                            Some(rosetun_config::FailureKind::NoNetwork);
                    });
                    return;
                }
                self.with_status(|status| status.reconnect_failure_kind = None);
                let failures = attempt;
                if failures < RECONNECT_ATTEMPTS {
                    if let Err(cleanup_error) = session.stop_engine() {
                        tracing::error!(%cleanup_error, "failed to stop engine after reconnect failure");
                    }
                    session.recovery.reconnect = Some(Reconnect {
                        failures,
                        next_at: Instant::now() + RECONNECT_BACKOFF[(failures - 1) as usize],
                        cause: reconnect.cause,
                    });
                    tracing::warn!(cause = reconnect.cause, attempt, %error, "tunnel reconnect failed; retrying");
                } else {
                    let protected = session.protection.keeps_protection();
                    if protected {
                        if let Err(cleanup_error) = session.stop_engine() {
                            tracing::error!(%cleanup_error, "failed to stop engine after protected reconnect failure");
                        }
                    } else {
                        session.teardown();
                    }
                    tracing::warn!(cause = reconnect.cause, attempt, %error, "tunnel reconnect attempts exhausted");
                    let reason = error.message.clone();
                    self.with_status(|status| {
                        status.state = if protected {
                            ConnectionState::FailedProtected {
                                reason,
                                failure_kind: if reconnect.cause == "xray stopped" {
                                    Some(rosetun_config::FailureKind::XrayStopped)
                                } else {
                                    failure_kind(&error)
                                },
                            }
                        } else {
                            ConnectionState::Failed {
                                reason,
                                failure_kind: if reconnect.cause == "xray stopped" {
                                    Some(rosetun_config::FailureKind::XrayStopped)
                                } else {
                                    failure_kind(&error)
                                },
                            }
                        };
                        status.since_unix = None;
                        status.connect_stage = None;
                        status.stage_since_unix = None;
                    });
                    session.close_lockdown_permits();
                    session.endpoints.request = None;
                    session.pin_lists(&[]);
                }
                if self.shared.cancelled.load(Ordering::Acquire) {
                    self.finish_cancelled(session);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Session {
    pub(super) fn check_linux_system_dns(&self) {
        if cfg!(test) {
            return;
        }
        let Some(request) = &self.endpoints.request else {
            return;
        };
        if request.settings.connection_mode != rosetun_config::ConnectionMode::Tun {
            return;
        }
        let Some(servers) = self
            .running
            .dataplane
            .as_ref()
            .and_then(DataplaneSession::tunnel_dns_servers)
        else {
            return;
        };
        let tun_name = self.effective_tun_name(&request.settings.tun);
        match system_dns_linux::verify_system_dns(&tun_name, &servers) {
            system_dns_linux::SystemDnsHealth::Healthy => {
                self.shared
                    .status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .tunnel_dns_unregistered = false;
            }
            system_dns_linux::SystemDnsHealth::Unregistered(reason) => {
                let mut status = self
                    .shared
                    .status
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !status.tunnel_dns_unregistered {
                    tracing::warn!(
                        reason,
                        "Linux system DNS check failed for active TUN session"
                    );
                    status.tunnel_dns_unregistered = true;
                }
            }
            system_dns_linux::SystemDnsHealth::Unknown => {}
        }
    }

    pub(super) fn reconcile_linux_dns(&mut self, now: Instant) {
        if cfg!(test) {
            return;
        }
        let connected = self
            .shared
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state
            == ConnectionState::Connected;
        if !connected {
            self.running.last_dns_check = None;
            return;
        }
        if self
            .running
            .last_dns_check
            .is_some_and(|last| now.saturating_duration_since(last) < LINUX_DNS_RECONCILE_INTERVAL)
        {
            return;
        }
        self.running.last_dns_check = Some(now);
        if let Some(running) = self.running.dataplane.as_mut() {
            running.reconcile_dns();
        }
        self.check_linux_system_dns();
    }
}

/// Returns `false` on the first unconfirmed missing-route tick so brief
/// interface transitions do not trigger a reconnect.
fn track_physical_network(
    session: &mut Session,
    now: Instant,
    network_available: bool,
    loss_duration: Option<Duration>,
) -> bool {
    if network_available {
        if session.recovery.missing_route_ticks >= 2
            && let Some(duration) = loss_duration
        {
            tracing::info!(
                elapsed_ms = duration.as_millis() as u64,
                "physical network returned"
            );
        }
        session.recovery.clear_missing_route();
        true
    } else {
        session.recovery.missing_route_since.get_or_insert(now);
        let first_confirmed = session.recovery.missing_route_ticks == 1;
        session.recovery.missing_route_ticks = (session.recovery.missing_route_ticks + 1).min(2);
        if session.recovery.missing_route_ticks < 2 {
            return false;
        }
        if first_confirmed {
            tracing::info!("physical network lost");
        }
        true
    }
}

/// Runs `supervise` every tick and reports a resume when the wall clock jumps.
pub fn spawn_supervisor(helper: Arc<Helper>) -> std::io::Result<()> {
    thread::Builder::new()
        .name("engine-supervisor".to_owned())
        .spawn(move || {
            loop {
                let before = SystemTime::now();
                thread::sleep(SUPERVISOR_TICK);
                // Only the pause counts: a long reconnect attempt inside `supervise` is not sleep.
                if slept(before, SystemTime::now()) {
                    helper.notify_resume();
                }
                helper.supervise(Instant::now());
            }
        })?;
    Ok(())
}

pub fn spawn_list_reaper(helper: Arc<Helper>) -> std::io::Result<()> {
    thread::Builder::new()
        .name("list-upload-reaper".to_owned())
        .spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(5));
                helper.expire_list_uploads(Instant::now());
            }
        })?;
    Ok(())
}

/// The machine slept between two ticks: the wall clock moved much further than the tick.
pub(super) fn slept(previous: SystemTime, now: SystemTime) -> bool {
    now.duration_since(previous)
        .is_ok_and(|gap| gap > SLEEP_GAP)
}

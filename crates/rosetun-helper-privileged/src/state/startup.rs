use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rosetun_config::FailureKind;
use rosetun_engines::{EngineProcess, StartupHints};
use rosetun_ipc::{ErrorCode, HelperError};

pub(super) const TUNNEL_READY_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const SLOW_START_READY_TIMEOUT: Duration = Duration::from_secs(45);
pub(super) const TUNNEL_READY_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[cfg(test)]
pub(super) fn wait_for_previous_adapter(
    alias: &str,
    timeout: Duration,
    interval: Duration,
    lookup: impl FnMut(&str) -> std::io::Result<bool>,
) -> Result<(), HelperError> {
    wait_for_previous_adapter_cancellable(alias, timeout, interval, lookup, &AtomicBool::new(false))
}

pub(super) fn failure_kind(error: &HelperError) -> Option<FailureKind> {
    match error.code {
        ErrorCode::EngineNotReady => Some(FailureKind::EngineNotReady),
        ErrorCode::XrayStartFailed => Some(FailureKind::XrayStartFailed),
        ErrorCode::XrayStopped => Some(FailureKind::XrayStopped),
        ErrorCode::NoNetwork => Some(FailureKind::NoNetwork),
        ErrorCode::ServerUnreachable => Some(FailureKind::ServerUnreachable),
        ErrorCode::ServerRejected => Some(FailureKind::ServerRejected),
        ErrorCode::ServerClosed => Some(FailureKind::ServerClosed),
        ErrorCode::DnsTimeout => Some(FailureKind::DnsTimeout),
        ErrorCode::ServerNameUnresolved => Some(FailureKind::ServerNameUnresolved),
        ErrorCode::LocalProxyPortBusy => error
            .local_proxy_port()
            .map(|port| FailureKind::LocalProxyPortBusy { port }),
        _ => None,
    }
}

pub(super) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), HelperError> {
    if cancelled.load(Ordering::Acquire) {
        Err(HelperError::new(
            ErrorCode::Cancelled,
            "connection cancelled",
        ))
    } else {
        Ok(())
    }
}

pub(super) fn sleep_cancellable(
    duration: Duration,
    cancelled: &AtomicBool,
) -> Result<(), HelperError> {
    let deadline = Instant::now() + duration;
    loop {
        check_cancelled(cancelled)?;
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        thread::sleep(left.min(TUNNEL_READY_POLL_INTERVAL));
    }
}

pub(super) fn wait_for_previous_adapter_cancellable(
    alias: &str,
    timeout: Duration,
    interval: Duration,
    mut lookup: impl FnMut(&str) -> std::io::Result<bool>,
    cancelled: &AtomicBool,
) -> Result<(), HelperError> {
    let started = Instant::now();
    let mut waiting = false;
    loop {
        check_cancelled(cancelled)?;
        match lookup(alias) {
            Ok(false) => {
                if waiting {
                    tracing::info!(
                        elapsed_ms = started.elapsed().as_millis(),
                        "previous tunnel adapter removed"
                    );
                }
                return Ok(());
            }
            Err(error) => {
                if waiting {
                    tracing::info!(
                        elapsed_ms = started.elapsed().as_millis(),
                        "previous tunnel adapter wait finished"
                    );
                }
                tracing::warn!(%error, "could not look up previous tunnel adapter; continuing startup");
                return Ok(());
            }
            Ok(true) => {}
        }
        if !waiting {
            tracing::info!("waiting for Windows to remove the previous tunnel adapter");
            waiting = true;
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            tracing::info!(
                elapsed_ms = elapsed.as_millis(),
                "previous tunnel adapter wait finished"
            );
            tracing::warn!(
                elapsed_ms = elapsed.as_millis(),
                "previous tunnel adapter removal timed out"
            );
            return Ok(());
        }
        thread::sleep(interval.min(timeout.saturating_sub(elapsed)));
    }
}

pub(super) fn startup_timeout(hints: StartupHints, cold_start: bool) -> Duration {
    // Windows can stall in post-start after creating the TUN without emitting
    // the open-interface warning. Only observed progress gets that extra time.
    if hints.slow_tunnel_creation || cold_start || (cfg!(windows) && hints.tunnel_created) {
        SLOW_START_READY_TIMEOUT
    } else {
        TUNNEL_READY_TIMEOUT
    }
}

pub(super) fn wait_for_engine_ready(process: &mut dyn EngineProcess) -> Result<(), HelperError> {
    wait_for_engine_ready_from(process, Instant::now(), false, &AtomicBool::new(false))
}

pub(super) fn wait_for_engine_ready_from(
    process: &mut dyn EngineProcess,
    spawned_at: Instant,
    cold_start: bool,
    cancelled: &AtomicBool,
) -> Result<(), HelperError> {
    let mut progress_grace_logged = false;
    loop {
        check_cancelled(cancelled)?;
        let running = process
            .is_running()
            .map_err(|error| HelperError::new(ErrorCode::EngineFailed, error.to_string()))?;
        if !running {
            return Err(HelperError::new(
                ErrorCode::EngineFailed,
                "engine exited before startup readiness",
            ));
        }
        let ready = process
            .is_ready()
            .map_err(|error| HelperError::new(ErrorCode::EngineFailed, error.to_string()))?;
        if ready {
            let running = process
                .is_running()
                .map_err(|error| HelperError::new(ErrorCode::EngineFailed, error.to_string()))?;
            if !running {
                return Err(HelperError::new(
                    ErrorCode::EngineFailed,
                    "engine exited during startup readiness",
                ));
            }
            return Ok(());
        }
        let hints = process.startup_hints();
        let timeout = startup_timeout(hints, cold_start);
        if !progress_grace_logged
            && !cold_start
            && hints.tunnel_created
            && spawned_at.elapsed() >= TUNNEL_READY_TIMEOUT
            && timeout > TUNNEL_READY_TIMEOUT
        {
            progress_grace_logged = true;
            tracing::warn!(
                elapsed_ms = spawned_at.elapsed().as_millis(),
                timeout_seconds = timeout.as_secs(),
                "TUN created; still waiting for final engine readiness"
            );
        }
        if Instant::now() >= spawned_at + timeout {
            tracing::warn!(
                elapsed_ms = spawned_at.elapsed().as_millis(),
                timeout_seconds = timeout.as_secs(),
                cold_start,
                tunnel_created = hints.tunnel_created,
                slow_tunnel_creation = hints.slow_tunnel_creation,
                adapter_still_removing = hints.adapter_still_removing,
                "engine startup readiness timed out"
            );
            return Err(HelperError::new(
                ErrorCode::EngineNotReady,
                format!(
                    "engine startup readiness was not confirmed within {} seconds",
                    timeout.as_secs()
                ),
            ));
        }
        thread::sleep(TUNNEL_READY_POLL_INTERVAL);
    }
}

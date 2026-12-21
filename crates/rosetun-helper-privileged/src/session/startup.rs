use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rosetun_config::FailureKind;
use rosetun_ipc::{ErrorCode, HelperError};

pub(super) const TUNNEL_READY_TIMEOUT: Duration = Duration::from_secs(15);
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

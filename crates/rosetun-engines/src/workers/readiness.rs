use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::errors::EngineError;
use crate::{EngineProcess, StartupHints};

const READY_TIMEOUT: Duration = Duration::from_secs(15);
const SLOW_START_READY_TIMEOUT: Duration = Duration::from_secs(45);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, thiserror::Error)]
pub(super) enum ReadinessError {
    #[error("connection cancelled")]
    Cancelled,
    #[error(transparent)]
    Engine(#[from] EngineError),
    #[error("engine exited before startup readiness")]
    ExitedBefore,
    #[error("engine exited during startup readiness")]
    ExitedDuring,
    #[error("engine startup readiness was not confirmed within {0} seconds")]
    TimedOut(u64),
}

fn startup_timeout(hints: StartupHints, cold_start: bool) -> Duration {
    // Windows can stall in post-start after creating the TUN without emitting
    // the open-interface warning. Only observed progress gets that extra time.
    if hints.slow_tunnel_creation || cold_start || (cfg!(windows) && hints.tunnel_created) {
        SLOW_START_READY_TIMEOUT
    } else {
        READY_TIMEOUT
    }
}

pub(super) fn wait_until_ready(
    process: &mut dyn EngineProcess,
    spawned_at: Instant,
    cold_start: bool,
    cancelled: &AtomicBool,
) -> Result<(), ReadinessError> {
    let mut progress_grace_logged = false;
    loop {
        if cancelled.load(Ordering::Acquire) {
            return Err(ReadinessError::Cancelled);
        }
        if !process.is_running()? {
            return Err(ReadinessError::ExitedBefore);
        }
        if process.is_ready()? {
            if !process.is_running()? {
                return Err(ReadinessError::ExitedDuring);
            }
            return Ok(());
        }
        let hints = process.startup_hints();
        let timeout = startup_timeout(hints, cold_start);
        if !progress_grace_logged
            && !cold_start
            && hints.tunnel_created
            && spawned_at.elapsed() >= READY_TIMEOUT
            && timeout > READY_TIMEOUT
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
            return Err(ReadinessError::TimedOut(timeout.as_secs()));
        }
        thread::sleep(READY_POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_hint_extends_only_slow_tunnel_deadline() {
        assert_eq!(
            startup_timeout(StartupHints::default(), false),
            Duration::from_secs(15)
        );
        assert_eq!(
            startup_timeout(
                StartupHints {
                    slow_tunnel_creation: true,
                    ..Default::default()
                },
                false
            ),
            Duration::from_secs(45)
        );
    }

    #[test]
    fn a_cold_start_gets_the_slow_start_deadline() {
        assert_eq!(
            startup_timeout(StartupHints::default(), true),
            Duration::from_secs(45)
        );
    }

    #[test]
    fn only_windows_tun_post_start_progress_extends_a_warm_start() {
        let hints = StartupHints {
            tunnel_created: true,
            ..Default::default()
        };
        assert_eq!(
            startup_timeout(hints, false),
            Duration::from_secs(if cfg!(windows) { 45 } else { 15 })
        );
    }

    #[test]
    fn tunnel_creation_alone_never_completes_readiness_and_can_be_cancelled() {
        #[derive(Debug)]
        struct PostStartProcess;

        impl EngineProcess for PostStartProcess {
            fn is_running(&mut self) -> Result<bool, EngineError> {
                Ok(true)
            }

            fn is_ready(&mut self) -> Result<bool, EngineError> {
                Ok(false)
            }

            fn stop(&mut self) -> Result<(), EngineError> {
                Ok(())
            }

            fn startup_hints(&self) -> StartupHints {
                StartupHints {
                    tunnel_created: true,
                    ..Default::default()
                }
            }
        }

        let error = wait_until_ready(
            &mut PostStartProcess,
            Instant::now() - Duration::from_secs(46),
            false,
            &AtomicBool::new(false),
        )
        .unwrap_err();
        let seconds = if cfg!(windows) { 45 } else { 15 };
        assert!(matches!(error, ReadinessError::TimedOut(value) if value == seconds));
        let error = wait_until_ready(
            &mut PostStartProcess,
            Instant::now(),
            false,
            &AtomicBool::new(true),
        )
        .unwrap_err();
        assert!(matches!(error, ReadinessError::Cancelled));
    }
}

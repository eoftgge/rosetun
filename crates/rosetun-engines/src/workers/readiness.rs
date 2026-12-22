use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::EngineProcess;
use crate::errors::EngineError;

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

fn startup_timeout(cold_start: bool) -> Duration {
    if cold_start {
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
    let timeout = startup_timeout(cold_start);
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
        if Instant::now() >= spawned_at + timeout {
            tracing::warn!(
                elapsed_ms = spawned_at.elapsed().as_millis(),
                timeout_seconds = timeout.as_secs(),
                cold_start,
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
    fn only_a_cold_start_gets_the_slow_start_deadline() {
        assert_eq!(startup_timeout(false), Duration::from_secs(15));
        assert_eq!(startup_timeout(true), Duration::from_secs(45));
    }

    #[test]
    fn an_engine_that_never_gets_ready_times_out_and_can_be_cancelled() {
        #[derive(Debug)]
        struct NeverReady;

        impl EngineProcess for NeverReady {
            fn is_running(&mut self) -> Result<bool, EngineError> {
                Ok(true)
            }

            fn is_ready(&mut self) -> Result<bool, EngineError> {
                Ok(false)
            }

            fn stop(&mut self) -> Result<(), EngineError> {
                Ok(())
            }
        }

        for (cold_start, seconds) in [(false, 15), (true, 45)] {
            let error = wait_until_ready(
                &mut NeverReady,
                Instant::now() - Duration::from_secs(seconds + 1),
                cold_start,
                &AtomicBool::new(false),
            )
            .unwrap_err();
            assert!(matches!(error, ReadinessError::TimedOut(value) if value == seconds));
        }
        let error = wait_until_ready(
            &mut NeverReady,
            Instant::now(),
            false,
            &AtomicBool::new(true),
        )
        .unwrap_err();
        assert!(matches!(error, ReadinessError::Cancelled));
    }
}

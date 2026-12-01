use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rosetun_config::{Status, Traffic};
use rosetun_engine::{TrafficProbe, TrafficTotals};

use super::connections::{self, ConnectionBook, Translation};

pub(super) const TRAFFIC_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// A connection that opens and closes between two polls is never seen, so
/// the list is polled more often while someone reads it.
pub(super) const WATCHED_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Rates span about a second whatever the poll interval, so a quicker poll
/// does not make them jump; a little under the idle interval so that the idle
/// poll's jitter does not skip a window.
const RATE_WINDOW: Duration = Duration::from_millis(900);
pub(super) const MONITOR_TICK: Duration = Duration::from_millis(50);

/// Polls the engine and publishes traffic into the status.
pub(super) struct TrafficMonitor {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    status: Arc<Mutex<Status>>,
    connections: Arc<Mutex<ConnectionBook>>,
}

impl TrafficMonitor {
    /// Also collects the session's connections while someone reads them.
    pub(super) fn start(
        mut probe: Box<dyn TrafficProbe>,
        status: Arc<Mutex<Status>>,
        connections: Arc<Mutex<ConnectionBook>>,
        translation: Translation,
    ) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker_status = Arc::clone(&status);
        let worker_connections = Arc::clone(&connections);
        let thread = thread::Builder::new()
            .name("engine-traffic".to_owned())
            .spawn(move || {
                let mut previous: Option<(TrafficTotals, Instant)> = None;
                let mut failed = false;
                let mut polled = Instant::now();
                loop {
                    let watched = loop {
                        if worker_stop.load(Ordering::Acquire) {
                            return;
                        }
                        let now = Instant::now();
                        let watched = worker_connections
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .watched(now);
                        if now.saturating_duration_since(polled) >= poll_interval(watched) {
                            break watched;
                        }
                        thread::sleep(MONITOR_TICK);
                    };
                    polled = Instant::now();

                    match probe.sample(watched) {
                        Ok(sample) => {
                            let totals = sample.totals;
                            let mut book = worker_connections
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            match sample.connections {
                                Some(list) if book.watched(Instant::now()) => book.record(
                                    translation.translate(list),
                                    connections::now_unix_ms(),
                                ),
                                _ if !book.is_empty() => book.forget(),
                                _ => {}
                            }
                            drop(book);
                            if failed {
                                tracing::info!("engine traffic polling recovered");
                                failed = false;
                            }
                            let current = (totals, Instant::now());
                            let mut status = worker_status
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            match previous {
                                Some(start)
                                    if current.1.saturating_duration_since(start.1)
                                        < RATE_WINDOW => {}
                                _ => {
                                    (status.traffic.up_bps, status.traffic.down_bps) = previous
                                        .map(|previous| rates(previous, current))
                                        .unwrap_or_default();
                                    previous = Some(current);
                                }
                            }
                            status.traffic.up_total = totals.up;
                            status.traffic.down_total = totals.down;
                        }
                        Err(error) => {
                            if !failed {
                                tracing::warn!(%error, "engine traffic polling failed");
                                failed = true;
                            }
                            let mut status = worker_status
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            status.traffic.up_bps = 0;
                            status.traffic.down_bps = 0;
                        }
                    }
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
            status,
            connections,
        })
    }

    /// Stops the thread, waits for it and clears the published traffic.
    pub(super) fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::warn!("engine traffic monitor thread panicked");
        }
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .traffic = Traffic::default();
        self.connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl Drop for TrafficMonitor {
    fn drop(&mut self) {
        // A forgotten stop must not leave the worker polling the engine forever.
        self.stop.store(true, Ordering::Release);
    }
}

pub(super) fn poll_interval(watched: bool) -> Duration {
    if watched {
        WATCHED_POLL_INTERVAL
    } else {
        TRAFFIC_POLL_INTERVAL
    }
}

/// Bytes per second between two samples. A smaller total means the engine
/// restarted, which reads as zero rather than a huge number.
pub(super) fn rates(
    previous: (TrafficTotals, Instant),
    current: (TrafficTotals, Instant),
) -> (u64, u64) {
    let elapsed = current
        .1
        .checked_duration_since(previous.1)
        .unwrap_or_default()
        .as_nanos();
    if elapsed == 0 {
        return (0, 0);
    }
    let rate = |before: u64, after: u64| {
        let bytes = u128::from(after.saturating_sub(before));
        u64::try_from(bytes * 1_000_000_000 / elapsed).unwrap_or(u64::MAX)
    };
    (
        rate(previous.0.up, current.0.up),
        rate(previous.0.down, current.0.down),
    )
}

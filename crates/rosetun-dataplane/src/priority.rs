//! Cross-protocol traffic priority tracking and bounded priority queues.
//!
//! `High` flows (e.g. games, voice) record recent activity in a shared lock-free
//! timestamp so both TCP relays and UDP paths can yield bandwidth from `Low`
//! flows (e.g. background downloads, torrents) only while `High` traffic is
//! actively competing for the link.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use rosetun_config::FlowPriority;

/// Duration after the last `High`-priority packet/transfer during which `Low`
/// flows yield bandwidth.
pub(crate) const HIGH_ACTIVITY_WINDOW_MS: u64 = 200;

/// Pause applied to `Low`-priority TCP socket reads while `High` traffic is
/// active so TCP flow control backpressures bulk transfers without stalling.
pub(crate) const LOW_THROTTLE_DELAY: Duration = Duration::from_millis(8);

/// What all `Low` UDP flows together may send per second while `High` traffic
/// is active. UDP has no backpressure: the queue overflows and the senders'
/// own congestion control slows them down.
const LOW_UDP_BYTES_PER_SEC: u64 = 1024 * 1024;

/// Unused time the `Low` rate may catch up on, since timers can fire late.
const LOW_UDP_BURST: Duration = Duration::from_millis(20);

/// IPv4 and UDP headers, so that small datagrams are not nearly free.
const UDP_OVERHEAD: u64 = 28;

/// Per-class capacities for the outbound UDP priority queue.
const UDP_QUEUE_CAPS: [usize; 3] = [256, 256, 128];

/// Weighted round-robin drain quotas (`High` : `Normal` : `Low`) so `High`
/// always gets first service without starving `Low`.
const WRR_QUOTAS: [u8; 3] = [8, 4, 1];

static EPOCH: OnceLock<Instant> = OnceLock::new();
static LAST_HIGH_MS: AtomicU64 = AtomicU64::new(0);

fn now_ms() -> u64 {
    let epoch = EPOCH.get_or_init(Instant::now);
    // Offset by 1 so 0 remains the "never recorded" sentinel.
    u64::try_from(epoch.elapsed().as_millis())
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1)
}

/// Marks that a `High`-priority TCP or UDP flow just transferred data.
pub(crate) fn record_high_activity() {
    LAST_HIGH_MS.store(now_ms(), Ordering::Relaxed);
}

/// Returns `true` when any `High`-priority flow was active within
/// [`HIGH_ACTIVITY_WINDOW_MS`].
pub(crate) fn is_high_active() -> bool {
    let last = LAST_HIGH_MS.load(Ordering::Relaxed);
    if last == 0 {
        return false;
    }
    now_ms().saturating_sub(last) <= HIGH_ACTIVITY_WINDOW_MS
}

struct PriorityQueueState<T> {
    queues: [VecDeque<T>; 3],
    caps: [usize; 3],
    credits: [u8; 3],
    low_until: Option<Instant>,
    woken: bool,
    closed: bool,
}

impl<T> PriorityQueueState<T> {
    fn is_empty(&self) -> bool {
        self.queues.iter().all(VecDeque::is_empty)
    }

    /// How long the queued `Low` items still have to wait.
    fn low_wait(&self) -> Option<Duration> {
        let until = self.low_until.filter(|_| !self.closed)?;
        until
            .checked_duration_since(Instant::now())
            .filter(|wait| !wait.is_zero())
    }

    fn pop_next(&mut self) -> Option<T> {
        let low = FlowPriority::Low.index();
        let classes = if self.queues[low].is_empty() || self.low_wait().is_some() {
            0..low
        } else {
            0..low + 1
        };
        for class in classes.clone() {
            if self.credits[class] > 0
                && let Some(item) = self.queues[class].pop_front()
            {
                self.credits[class] -= 1;
                return Some(item);
            }
        }
        // Reset WRR credits and try again in priority order.
        self.credits = WRR_QUOTAS;
        for class in classes {
            if let Some(item) = self.queues[class].pop_front() {
                self.credits[class] = self.credits[class].saturating_sub(1);
                return Some(item);
            }
        }
        None
    }
}

/// Bounded 3-class priority queue with per-class isolation and WRR draining.
///
/// Overflow in a lower priority class drops only from that class and never
/// displaces higher-priority traffic.
pub(crate) struct PriorityQueue<T> {
    state: Mutex<PriorityQueueState<T>>,
    ready: Condvar,
}

impl<T> PriorityQueue<T> {
    pub(crate) fn new_udp() -> Self {
        Self::with_caps(UDP_QUEUE_CAPS)
    }

    pub(crate) fn with_caps(caps: [usize; 3]) -> Self {
        Self {
            state: Mutex::new(PriorityQueueState {
                queues: [
                    VecDeque::with_capacity(caps[0].min(64)),
                    VecDeque::with_capacity(caps[1].min(64)),
                    VecDeque::with_capacity(caps[2].min(64)),
                ],
                caps,
                credits: WRR_QUOTAS,
                low_until: None,
                woken: false,
                closed: false,
            }),
            ready: Condvar::new(),
        }
    }

    /// Enqueues `item` in `priority`'s bounded bucket.
    pub(crate) fn try_push(&self, priority: FlowPriority, item: T) -> Result<(), PushError<T>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(PushError::Disconnected(item));
        }
        let idx = priority.index();
        if state.queues[idx].len() >= state.caps[idx] {
            return Err(PushError::Full(item));
        }
        // The receiver may be asleep behind `Low` items that have to wait.
        let low = FlowPriority::Low.index();
        let idle =
            state.is_empty() || idx < low && state.queues[..low].iter().all(VecDeque::is_empty);
        state.queues[idx].push_back(item);
        if idle {
            self.ready.notify_one();
        }
        Ok(())
    }

    /// Pops the next item according to WRR priority order without blocking.
    pub(crate) fn try_recv(&self) -> Option<T> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.pop_next()
    }

    /// Waits up to `timeout` for an item. Returns `Ok(item)` on delivery,
    /// `Err(RecvError::Timeout)` when `timeout` elapses,
    /// `Err(RecvError::Woken)` after [`Self::wake`], or
    /// `Err(RecvError::Disconnected)` once closed and empty.
    pub(crate) fn recv_timeout(&self, timeout: Duration) -> Result<T, RecvError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(item) = state.pop_next() {
                return Ok(item);
            }
            if state.closed {
                return Err(RecvError::Disconnected);
            }
            if std::mem::take(&mut state.woken) {
                return Err(RecvError::Woken);
            }
            let Some(mut wait) = deadline
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
            else {
                return Err(RecvError::Timeout);
            };
            if !state.is_empty()
                && let Some(low) = state.low_wait()
            {
                wait = wait.min(low);
            }
            state = self
                .ready
                .wait_timeout(state, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Keeps `Low` items queued until `until`. Other classes are unaffected.
    pub(crate) fn hold_low_until(&self, until: Instant) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .low_until = Some(until);
    }

    /// Ends the current or next wait of an empty queue without an item.
    pub(crate) fn wake(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.woken = true;
        self.ready.notify_one();
    }

    /// Marks the queue closed and wakes any blocked receiver.
    pub(crate) fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        self.ready.notify_all();
    }
}

/// Spreads the datagrams of `Low` flows over time.
#[derive(Default)]
pub(crate) struct LowPacer {
    next: Option<Instant>,
}

impl LowPacer {
    /// Accounts for a sent payload; returns when the next one may follow.
    pub(crate) fn sent(&mut self, bytes: usize, now: Instant) -> Instant {
        let bytes = bytes as u64 + UDP_OVERHEAD;
        let cost = Duration::from_micros(bytes * 1_000_000 / LOW_UDP_BYTES_PER_SEC);
        let earliest = now.checked_sub(LOW_UDP_BURST).unwrap_or(now);
        let next = self.next.map_or(earliest, |next| next.max(earliest)) + cost;
        self.next = Some(next);
        next
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushError<T> {
    Full(T),
    Disconnected(T),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecvError {
    Timeout,
    Woken,
    Disconnected,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn high_drains_before_normal_and_low_without_starving_low() {
        let queue = PriorityQueue::with_caps([16, 16, 16]);
        for i in 0..2 {
            queue.try_push(FlowPriority::Low, ("low", i)).unwrap();
        }
        for i in 0..5 {
            queue.try_push(FlowPriority::Normal, ("normal", i)).unwrap();
        }
        for i in 0..10 {
            queue.try_push(FlowPriority::High, ("high", i)).unwrap();
        }

        // First WRR round: 8 high, 4 normal, 1 low.
        let mut round1 = Vec::new();
        for _ in 0..13 {
            round1.push(queue.try_recv().unwrap());
        }
        assert_eq!(round1.iter().filter(|(k, _)| *k == "high").count(), 8);
        assert_eq!(round1.iter().filter(|(k, _)| *k == "normal").count(), 4);
        assert_eq!(round1.iter().filter(|(k, _)| *k == "low").count(), 1);
        assert_eq!(round1[0], ("high", 0));
        assert_eq!(round1[12], ("low", 0));

        // Second round drains the remaining 2 high, 1 normal, 1 low.
        let mut round2 = Vec::new();
        while let Some(item) = queue.try_recv() {
            round2.push(item);
        }
        assert_eq!(
            round2,
            vec![("high", 8), ("high", 9), ("normal", 4), ("low", 1)]
        );
    }

    #[test]
    fn low_overflow_does_not_drop_high_or_normal() {
        let queue = PriorityQueue::with_caps([2, 2, 1]);
        assert!(queue.try_push(FlowPriority::Low, 1).is_ok());
        assert_eq!(
            queue.try_push(FlowPriority::Low, 2),
            Err(PushError::Full(2))
        );
        assert!(queue.try_push(FlowPriority::High, 10).is_ok());
        assert!(queue.try_push(FlowPriority::Normal, 20).is_ok());
        assert_eq!(queue.try_recv(), Some(10));
        assert_eq!(queue.try_recv(), Some(20));
        assert_eq!(queue.try_recv(), Some(1));
    }

    #[test]
    fn a_wake_before_the_wait_is_not_lost_and_items_come_first() {
        let queue: PriorityQueue<u32> = PriorityQueue::with_caps([4, 4, 4]);
        queue.wake();
        queue.try_push(FlowPriority::Normal, 7).unwrap();
        let wait = Duration::from_secs(5);
        assert_eq!(queue.recv_timeout(wait), Ok(7));
        assert_eq!(queue.recv_timeout(wait), Err(RecvError::Woken));
        assert_eq!(
            queue.recv_timeout(Duration::from_millis(1)),
            Err(RecvError::Timeout)
        );
    }

    #[test]
    fn held_low_items_wait_without_delaying_the_others() {
        let queue = PriorityQueue::with_caps([4, 4, 4]);
        let start = Instant::now();
        let hold = Duration::from_millis(400);
        queue.hold_low_until(start + hold);
        queue.try_push(FlowPriority::Low, "low").unwrap();
        assert_eq!(queue.try_recv(), None);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                queue.try_push(FlowPriority::High, "high").unwrap();
            });
            assert_eq!(queue.recv_timeout(Duration::from_secs(5)), Ok("high"));
            assert!(start.elapsed() < hold);
        });
        assert_eq!(queue.recv_timeout(Duration::from_secs(5)), Ok("low"));
        assert!(start.elapsed() >= hold);

        queue.hold_low_until(Instant::now() + Duration::from_secs(60));
        queue.try_push(FlowPriority::Low, "last").unwrap();
        queue.close();
        assert_eq!(queue.recv_timeout(Duration::from_secs(5)), Ok("last"));
    }

    #[test]
    fn the_low_pace_catches_up_on_no_more_than_a_burst() {
        let mut pacer = LowPacer::default();
        let start = Instant::now() + Duration::from_secs(1);
        let payload = 1024 - UDP_OVERHEAD as usize;
        let mut next = start;
        for _ in 0..1024 {
            next = pacer.sent(payload, start);
        }
        let spent = next + LOW_UDP_BURST - start;
        assert!(spent > Duration::from_millis(990) && spent <= Duration::from_secs(1));
        let later = start + Duration::from_secs(60);
        assert!(pacer.sent(payload, later) < later);
    }

    #[test]
    fn closed_queue_rejects_pushes_and_signals_disconnected() {
        let queue: PriorityQueue<u32> = PriorityQueue::with_caps([4, 4, 4]);
        queue.try_push(FlowPriority::Normal, 7).unwrap();
        queue.close();
        assert_eq!(
            queue.try_push(FlowPriority::High, 8),
            Err(PushError::Disconnected(8))
        );
        assert_eq!(queue.recv_timeout(Duration::from_millis(5)), Ok(7));
        assert_eq!(
            queue.recv_timeout(Duration::from_millis(5)),
            Err(RecvError::Disconnected)
        );
    }
}

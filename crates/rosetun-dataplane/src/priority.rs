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
    woken: bool,
    closed: bool,
}

impl<T> PriorityQueueState<T> {
    fn is_empty(&self) -> bool {
        self.queues.iter().all(VecDeque::is_empty)
    }

    fn pop_next(&mut self) -> Option<T> {
        for class in 0..3 {
            if self.credits[class] > 0
                && let Some(item) = self.queues[class].pop_front()
            {
                self.credits[class] -= 1;
                return Some(item);
            }
        }
        // Reset WRR credits and try again in priority order.
        self.credits = WRR_QUOTAS;
        for class in 0..3 {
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
        let was_empty = state.is_empty();
        state.queues[idx].push_back(item);
        if was_empty {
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
        if let Some(item) = state.pop_next() {
            return Ok(item);
        }
        if state.closed {
            return Err(RecvError::Disconnected);
        }
        if std::mem::take(&mut state.woken) {
            return Err(RecvError::Woken);
        }
        let deadline = Instant::now() + timeout;
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(RecvError::Timeout);
            };
            let (guard, wait) = self
                .ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            state = guard;
            if let Some(item) = state.pop_next() {
                return Ok(item);
            }
            if state.closed {
                return Err(RecvError::Disconnected);
            }
            if std::mem::take(&mut state.woken) {
                return Err(RecvError::Woken);
            }
            if wait.timed_out() {
                return Err(RecvError::Timeout);
            }
        }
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

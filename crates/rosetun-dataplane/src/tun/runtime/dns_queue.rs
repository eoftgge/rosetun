use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};

use super::udp::Datagram;

pub(super) struct DnsQueue {
    queries: Mutex<VecDeque<Datagram>>,
    ready: Condvar,
    capacity: usize,
}

impl DnsQueue {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            queries: Mutex::new(VecDeque::with_capacity(capacity)),
            ready: Condvar::new(),
            capacity,
        }
    }

    pub(super) fn try_push(&self, query: Datagram) -> bool {
        let mut queries = self.queries.lock().unwrap_or_else(PoisonError::into_inner);
        if queries.len() >= self.capacity {
            return false;
        }
        queries.push_back(query);
        self.ready.notify_one();
        true
    }

    pub(super) fn pop(&self, stopped: &AtomicBool) -> Option<Datagram> {
        let mut queries = self.queries.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if stopped.load(Ordering::Acquire) {
                return None;
            }
            if let Some(query) = queries.pop_front() {
                return Some(query);
            }
            queries = self
                .ready
                .wait(queries)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub(super) fn shutdown(&self) {
        let mut queries = self.queries.lock().unwrap_or_else(PoisonError::into_inner);
        queries.clear();
        self.ready.notify_all();
    }
}

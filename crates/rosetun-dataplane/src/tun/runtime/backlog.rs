//! Keeps the datagrams of a UDP flow in order between the device readers,
//! which may send directly, and the queue to the UDP pump.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use rosetun_config::FlowPriority;

use super::super::TcpFlow;

const SLOT_BITS: u32 = 12;

struct Queued {
    datagrams: usize,
    class: FlowPriority,
}

/// Counts the datagrams on their way through the pump. While a flow has any,
/// its next datagrams must follow through the same class of the queue.
pub(super) struct Backlog {
    flows: Mutex<HashMap<TcpFlow, Queued>>,
    /// The same counts by hash of the flow. An empty slot answers for a flow
    /// without the lock, which is the usual case.
    slots: Box<[AtomicU32]>,
}

impl Default for Backlog {
    fn default() -> Self {
        Self {
            flows: Mutex::default(),
            slots: (0..1 << SLOT_BITS).map(|_| AtomicU32::new(0)).collect(),
        }
    }
}

impl Backlog {
    fn flows(&self) -> MutexGuard<'_, HashMap<TcpFlow, Queued>> {
        self.flows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn slot(&self, flow: &TcpFlow) -> &AtomicU32 {
        let address = match flow.destination.ip() {
            IpAddr::V4(ip) => u64::from(ip.to_bits()),
            IpAddr::V6(ip) => {
                let bits = ip.to_bits();
                (bits >> 64) as u64 ^ bits as u64
            }
        };
        let ports = u64::from(flow.source.port()) << 48 | u64::from(flow.destination.port()) << 32;
        let mixed = (address ^ ports).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        &self.slots[(mixed >> (u64::BITS - SLOT_BITS)) as usize]
    }

    pub(super) fn is_empty(&self, flow: &TcpFlow) -> bool {
        self.slot(flow).load(Ordering::Acquire) == 0 || !self.flows().contains_key(flow)
    }

    /// Announces one datagram and returns the class it has to be queued in:
    /// `priority`, or the class of the datagrams it follows.
    pub(super) fn enter(&self, flow: &TcpFlow, priority: FlowPriority) -> FlowPriority {
        let mut flows = self.flows();
        self.slot(flow).fetch_add(1, Ordering::AcqRel);
        let queued = flows.entry(*flow).or_insert(Queued {
            datagrams: 0,
            class: priority,
        });
        queued.datagrams += 1;
        queued.class
    }

    /// Ends one [`Self::enter`], once its datagram is sent, kept or dropped.
    pub(super) fn leave(&self, flow: &TcpFlow) {
        let mut flows = self.flows();
        let Some(queued) = flows.get_mut(flow) else {
            return;
        };
        queued.datagrams -= 1;
        if queued.datagrams == 0 {
            flows.remove(flow);
        }
        self.slot(flow).fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    #[test]
    fn a_flow_keeps_the_class_of_its_queued_datagrams() {
        let backlog = Backlog::default();
        let flow = TcpFlow {
            source: "192.0.2.1:50000".parse().unwrap(),
            destination: "[2001:db8::1]:443".parse().unwrap(),
        };
        assert!(backlog.is_empty(&flow));
        for class in [FlowPriority::Low, FlowPriority::Normal, FlowPriority::High] {
            assert_eq!(backlog.enter(&flow, class), class);
            assert_eq!(backlog.enter(&flow, FlowPriority::Normal), class);
            backlog.leave(&flow);
            assert!(!backlog.is_empty(&flow));
            assert_eq!(backlog.enter(&flow, FlowPriority::High), class);
            backlog.leave(&flow);
            backlog.leave(&flow);
            assert!(backlog.is_empty(&flow));
        }
    }

    #[test]
    fn a_flow_is_not_held_back_by_another_one_in_its_slot() {
        let backlog = Backlog::default();
        let flow = |port| TcpFlow {
            source: SocketAddr::from(([192, 0, 2, 1], port)),
            destination: SocketAddr::from(([198, 51, 100, 1], 443)),
        };
        let bulk = flow(1);
        let other = (2..u16::MAX)
            .map(flow)
            .find(|other| std::ptr::eq(backlog.slot(other), backlog.slot(&bulk)))
            .unwrap();
        backlog.enter(&bulk, FlowPriority::Low);
        assert!(backlog.is_empty(&other));
        assert_eq!(
            backlog.enter(&other, FlowPriority::High),
            FlowPriority::High
        );
        backlog.leave(&other);
        assert!(!backlog.is_empty(&bulk));
    }
}

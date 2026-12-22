//! Keeps the datagrams of a UDP flow in order between the device readers,
//! which may send directly, and the queue to the UDP pump.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};

use rosetun_config::FlowPriority;

use super::super::TcpFlow;

const SLOT_BITS: u32 = 12;
const CLASS_BITS: u32 = 2;
const CLASS_MASK: u32 = (1 << CLASS_BITS) - 1;
const ONE: u32 = 1 << CLASS_BITS;

/// Counts the datagrams on their way through the pump. While a flow has any,
/// its next datagrams must follow through the same class of the queue.
///
/// Flows share slots by hash. A collision only sends a flow through the queue
/// for a while, so the table needs no lock and no cleanup.
pub(super) struct Backlog(Box<[AtomicU32]>);

impl Default for Backlog {
    fn default() -> Self {
        Self((0..1 << SLOT_BITS).map(|_| AtomicU32::new(0)).collect())
    }
}

impl Backlog {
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
        &self.0[(mixed >> (u64::BITS - SLOT_BITS)) as usize]
    }

    pub(super) fn is_empty(&self, flow: &TcpFlow) -> bool {
        self.slot(flow).load(Ordering::Acquire) < ONE
    }

    /// Announces one datagram and returns the class it has to be queued in:
    /// `priority`, or the class of the datagrams it follows.
    pub(super) fn enter(&self, flow: &TcpFlow, priority: FlowPriority) -> FlowPriority {
        let next = |state: u32| {
            if state < ONE {
                ONE | priority.index() as u32
            } else {
                state + ONE
            }
        };
        let slot = self.slot(flow);
        let mut state = slot.load(Ordering::Relaxed);
        while let Err(current) =
            slot.compare_exchange_weak(state, next(state), Ordering::AcqRel, Ordering::Relaxed)
        {
            state = current;
        }
        let class = (next(state) & CLASS_MASK) as usize;
        [FlowPriority::High, FlowPriority::Normal, FlowPriority::Low]
            .into_iter()
            .find(|priority| priority.index() == class)
            .unwrap_or(priority)
    }

    /// Ends one [`Self::enter`], once its datagram is sent, kept or dropped.
    pub(super) fn leave(&self, flow: &TcpFlow) {
        self.slot(flow).fetch_sub(ONE, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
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
}

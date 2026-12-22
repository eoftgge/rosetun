//! Opens UDP flows away from the thread that sends datagrams. Looking up a
//! process and opening a SOCKS association can block for seconds, and one
//! such flow must not hold up the others. The pump keeps all flow state; the
//! workers here only answer its requests.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rosetun_config::{ConnectionNetwork, FlowPriority};

use super::super::{MappingKey, TcpFlow};
use super::policy::{Selected, TunnelPolicy};
use super::udp::{Datagram, UdpEgress};
use super::{FLOW_TIMEOUT, WORKER_STACK_BYTES};
use crate::FlowRoute;
use crate::net::{Dialer, Target, UdpPath};
use crate::priority::{PriorityQueue, RecvError};

/// Process lookups and direct sockets, which no unresponsive exit can delay.
const LOCAL_WORKERS: usize = 2;
/// SOCKS associations.
const RELAY_WORKERS: usize = 4;
const MAX_OPENING_FLOWS: usize = 512;
const MAX_WAITING_DATAGRAMS: usize = 64;
const MAX_WAITING_BYTES: usize = 4 * 1024 * 1024;
const WORKER_WAIT: Duration = Duration::from_secs(60);

pub(super) enum Request {
    Route {
        flow: TcpFlow,
        domain: Option<String>,
    },
    Socket {
        key: MappingKey<UdpEgress>,
        dialer: Arc<dyn Dialer>,
        remote: Target,
        priority: FlowPriority,
    },
}

pub(super) enum Answer {
    /// `selected` is `None` when the rules of `generation` refuse the flow.
    Route {
        flow: TcpFlow,
        generation: u64,
        selected: Option<Selected>,
    },
    Socket {
        key: MappingKey<UdpEgress>,
        path: io::Result<UdpPath>,
    },
}

struct Shared {
    policy: Arc<TunnelPolicy>,
    local: PriorityQueue<Request>,
    relay: PriorityQueue<Request>,
    answers: Mutex<Vec<Answer>>,
    /// The queue the pump sleeps on, known once it runs.
    pump: OnceLock<Arc<PriorityQueue<Datagram>>>,
    stopped: AtomicBool,
}

impl Shared {
    fn work(&self, queue: &PriorityQueue<Request>) {
        loop {
            let request = match queue.recv_timeout(WORKER_WAIT) {
                Ok(request) => request,
                Err(RecvError::Disconnected) => return,
                Err(RecvError::Timeout | RecvError::Woken) => continue,
            };
            if self.stopped.load(Ordering::Acquire) {
                return;
            }
            let answer = self.answer(request);
            self.answers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(answer);
            if let Some(pump) = self.pump.get() {
                pump.wake();
            }
        }
    }

    fn answer(&self, request: Request) -> Answer {
        match request {
            Request::Route { flow, domain } => {
                // Read first: a refusal by newer rules is then only asked again.
                let generation = self.policy.generation();
                Answer::Route {
                    flow,
                    generation,
                    selected: self.policy.select(&flow, ConnectionNetwork::Udp, domain),
                }
            }
            Request::Socket {
                key,
                dialer,
                remote,
                ..
            } => {
                // The pump routes the waiting flows again after a policy change,
                // so an exit of the old policy is not worth its timeout.
                let path = if key.egress.generation == self.policy.generation() {
                    dialer.udp_for(&remote, FLOW_TIMEOUT).and_then(|path| {
                        path.set_nonblocking(true)?;
                        Ok(path)
                    })
                } else {
                    Err(io::ErrorKind::Interrupted.into())
                };
                Answer::Socket { key, path }
            }
        }
    }
}

pub(super) struct Opener {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl Opener {
    pub(super) fn start(policy: Arc<TunnelPolicy>) -> io::Result<Self> {
        // A flow has one request at a time, so the queues cannot overflow.
        let caps = [MAX_OPENING_FLOWS; 3];
        let mut opener = Self {
            shared: Arc::new(Shared {
                policy,
                local: PriorityQueue::with_caps(caps),
                relay: PriorityQueue::with_caps(caps),
                answers: Mutex::new(Vec::new()),
                pump: OnceLock::new(),
                stopped: AtomicBool::new(false),
            }),
            threads: Vec::with_capacity(LOCAL_WORKERS + RELAY_WORKERS),
        };
        for index in 0..LOCAL_WORKERS + RELAY_WORKERS {
            let shared = Arc::clone(&opener.shared);
            opener.threads.push(
                thread::Builder::new()
                    .name("rosetun-tun-udp-open".into())
                    .stack_size(WORKER_STACK_BYTES)
                    .spawn(move || {
                        shared.work(if index < LOCAL_WORKERS {
                            &shared.local
                        } else {
                            &shared.relay
                        });
                    })?,
            );
        }
        Ok(opener)
    }

    /// Every later answer wakes the receiver of `queue`.
    pub(super) fn wake_through(&self, queue: &Arc<PriorityQueue<Datagram>>) {
        let _ = self.shared.pump.set(Arc::clone(queue));
    }

    /// Returns `false` when nothing will answer the request.
    pub(super) fn request(&self, request: Request) -> bool {
        let (queue, priority) = match &request {
            Request::Route { .. } => (&self.shared.local, FlowPriority::Normal),
            Request::Socket { key, priority, .. } if key.egress.route == FlowRoute::Direct => {
                (&self.shared.local, *priority)
            }
            Request::Socket { priority, .. } => (&self.shared.relay, *priority),
        };
        queue.try_push(priority, request).is_ok()
    }

    pub(super) fn answers(&self) -> Vec<Answer> {
        std::mem::take(
            &mut *self
                .shared
                .answers
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Abandons queued requests and waits for the ones being answered.
    pub(super) fn shutdown(&mut self) {
        self.shared.stopped.store(true, Ordering::Release);
        self.shared.local.close();
        self.shared.relay.close();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Drop for Opener {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Datagrams of a flow that has no socket yet, in the order they came.
pub(super) struct Waiting {
    /// The name that decides the route, if one is known.
    pub(super) domain: Option<String>,
    /// How many leading datagrams were already searched for a name.
    pub(super) sniffed: usize,
    pub(super) datagrams: Vec<Vec<u8>>,
}

/// The flows being opened. Nothing here is sent before the rules decide.
#[derive(Default)]
pub(super) struct OpeningFlows {
    flows: HashMap<TcpFlow, Waiting>,
    bytes: usize,
    dropped: u64,
}

impl OpeningFlows {
    pub(super) fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Datagrams dropped because too many were waiting.
    pub(super) fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Returns `false`, dropping the datagrams, when too many flows wait.
    pub(super) fn begin(
        &mut self,
        flow: TcpFlow,
        domain: Option<String>,
        datagrams: &[&[u8]],
    ) -> bool {
        if self.flows.len() >= MAX_OPENING_FLOWS {
            self.dropped += datagrams.len() as u64;
            return false;
        }
        self.flows.insert(
            flow,
            Waiting {
                domain,
                sniffed: 0,
                datagrams: Vec::with_capacity(datagrams.len()),
            },
        );
        for datagram in datagrams {
            self.append(&flow, datagram);
        }
        if let Some(waiting) = self.flows.get_mut(&flow) {
            waiting.sniffed = waiting.datagrams.len();
        }
        true
    }

    /// Takes a datagram of a flow that is being opened; `false` for any other.
    pub(super) fn append(&mut self, flow: &TcpFlow, datagram: &[u8]) -> bool {
        let Some(waiting) = self.flows.get_mut(flow) else {
            return false;
        };
        if waiting.datagrams.len() >= MAX_WAITING_DATAGRAMS
            || self.bytes + datagram.len() > MAX_WAITING_BYTES
        {
            self.dropped += 1;
        } else {
            self.bytes += datagram.len();
            waiting.datagrams.push(datagram.to_vec());
        }
        true
    }

    /// The name to route a waiting flow by; `None` when the flow is not waiting.
    pub(super) fn domain(&self, flow: &TcpFlow) -> Option<Option<String>> {
        self.flows.get(flow).map(|waiting| waiting.domain.clone())
    }

    pub(super) fn finish(&mut self, flow: &TcpFlow) -> Option<Waiting> {
        let waiting = self.flows.remove(flow)?;
        self.bytes -= waiting.datagrams.iter().map(Vec::len).sum::<usize>();
        Some(waiting)
    }

    pub(super) fn clear(&mut self) {
        self.flows.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(port: u16) -> TcpFlow {
        TcpFlow {
            source: ([192, 0, 2, 1], port).into(),
            destination: ([198, 51, 100, 1], 443).into(),
        }
    }

    #[test]
    fn waiting_datagrams_are_bounded_per_flow_and_in_total() {
        let mut opening = OpeningFlows::default();
        assert!(!opening.append(&flow(1), b"unknown"));
        assert!(opening.begin(flow(1), None, &[b"first"]));
        for _ in 0..MAX_WAITING_DATAGRAMS {
            assert!(opening.append(&flow(1), b"next"));
        }
        assert_eq!(opening.dropped(), 1);

        let large = vec![0; MAX_WAITING_BYTES];
        assert!(opening.begin(flow(2), None, &[&large]));
        assert_eq!(opening.dropped(), 2);
        let waiting = opening.finish(&flow(1)).unwrap();
        assert_eq!(waiting.sniffed, 1);
        assert_eq!(waiting.datagrams.len(), MAX_WAITING_DATAGRAMS);
        assert!(opening.append(&flow(2), &large));
        assert_eq!(opening.dropped(), 2);

        for port in 3..=MAX_OPENING_FLOWS as u16 + 1 {
            assert!(opening.begin(flow(port), None, &[]));
        }
        assert!(!opening.begin(flow(1), None, &[b"late"]));
        assert_eq!(opening.dropped(), 3);
    }
}

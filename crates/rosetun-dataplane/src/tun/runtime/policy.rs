use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use rosetun_config::{ConnectionNetwork, FlowPriority};

use super::super::TcpFlow;
use crate::conntable::ConnectionMeta;
use crate::dns::DnsService;
use crate::net::Dialer;
use crate::proxy::{Outbounds, Verdict};
use crate::rules::{Flow, Route, RuleEngine};

/// Determines the owner of the original, untranslated local connection.
pub trait ProcessLookup: Send + Sync {
    fn image(&self, flow: &TcpFlow, network: ConnectionNetwork) -> Option<String>;
}

impl<F> ProcessLookup for F
where
    F: Fn(&TcpFlow, ConnectionNetwork) -> Option<String> + Send + Sync,
{
    fn image(&self, flow: &TcpFlow, network: ConnectionNetwork) -> Option<String> {
        self(flow, network)
    }
}

pub(super) struct Policy {
    pub(super) generation: u64,
    pub(super) rules: Arc<RuleEngine>,
    pub(super) outbounds: Arc<Outbounds>,
}

/// Live rule table and outbound selection for original tunnel connections.
pub struct TunnelPolicy {
    pub(super) policy: RwLock<Policy>,
    pub(super) dns: Arc<DnsService>,
    process: Arc<dyn ProcessLookup>,
}

impl fmt::Debug for TunnelPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelPolicy").finish_non_exhaustive()
    }
}

impl TunnelPolicy {
    pub fn new(
        rules: RuleEngine,
        outbounds: Outbounds,
        dns: Arc<DnsService>,
        process: Arc<dyn ProcessLookup>,
    ) -> Self {
        Self {
            policy: RwLock::new(Policy {
                generation: 0,
                rules: Arc::new(rules),
                outbounds: Arc::new(outbounds),
            }),
            dns,
            process,
        }
    }

    /// Publishes rules and egresses together. The next UDP batch closes
    /// mappings from the previous policy, including their SOCKS associations.
    pub fn replace(&self, rules: RuleEngine, outbounds: Outbounds) {
        self.replace_shared(Arc::new(rules), Arc::new(outbounds));
    }

    pub(crate) fn replace_shared(&self, rules: Arc<RuleEngine>, outbounds: Arc<Outbounds>) {
        let mut policy = self.policy.write().unwrap_or_else(PoisonError::into_inner);
        *policy = Policy {
            generation: policy.generation.wrapping_add(1),
            rules,
            outbounds,
        };
    }

    pub fn replace_rules(&self, rules: RuleEngine) {
        let mut policy = self.policy.write().unwrap_or_else(PoisonError::into_inner);
        policy.generation = policy.generation.wrapping_add(1);
        policy.rules = Arc::new(rules);
    }

    pub fn replace_outbounds(&self, outbounds: Outbounds) {
        let mut policy = self.policy.write().unwrap_or_else(PoisonError::into_inner);
        policy.generation = policy.generation.wrapping_add(1);
        policy.outbounds = Arc::new(outbounds);
    }

    pub(super) fn generation(&self) -> u64 {
        self.policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
    }

    pub(super) fn select(
        &self,
        flow: &TcpFlow,
        network: ConnectionNetwork,
        domain: Option<String>,
    ) -> Option<Selected> {
        let (rules, outbounds, generation) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            (
                Arc::clone(&policy.rules),
                Arc::clone(&policy.outbounds),
                policy.generation,
            )
        };
        let ip = flow.destination.ip();
        let domain = domain.or_else(|| self.dns.domain_for(ip));
        let (decision, resolved_process) = rules.decide_lazy(
            &Flow {
                domain: domain.as_deref(),
                ip: Some(ip),
                process: None,
                dst_port: Some(flow.destination.port()),
                network: Some(network),
            },
            self.dns.as_ref(),
            &mut || self.process.image(flow, network),
        );
        let priority = decision.priority;
        let verdict = match decision.route {
            Route::Direct => Verdict::Direct,
            Route::Proxy => Verdict::Proxy,
            Route::Exit(exit) => Verdict::Exit(exit),
            Route::Block => return None,
        };
        let (dialer, route) = outbounds.select(&verdict)?;
        let process = resolved_process.unwrap_or_else(|| self.process.image(flow, network));
        let domain_known = domain.is_some();
        Some(Selected {
            generation,
            dialer,
            domain_known,
            priority,
            meta: ConnectionMeta {
                process,
                host: domain.unwrap_or_else(|| ip.to_string()),
                ip: Some(ip),
                port: flow.destination.port(),
                network,
                route,
            },
        })
    }

    pub(super) fn reclassify_udp(
        &self,
        flow: &TcpFlow,
        domain: String,
        known_process: Option<String>,
    ) -> Option<Selected> {
        let (rules, outbounds, generation) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            (
                Arc::clone(&policy.rules),
                Arc::clone(&policy.outbounds),
                policy.generation,
            )
        };
        let ip = flow.destination.ip();
        let decision = rules.decide(
            &Flow {
                domain: Some(&domain),
                ip: Some(ip),
                process: known_process.as_deref(),
                dst_port: Some(flow.destination.port()),
                network: Some(ConnectionNetwork::Udp),
            },
            self.dns.as_ref(),
        );
        let priority = decision.priority;
        let verdict = match decision.route {
            Route::Direct => Verdict::Direct,
            Route::Proxy => Verdict::Proxy,
            Route::Exit(exit) => Verdict::Exit(exit),
            Route::Block => return None,
        };
        let (dialer, route) = outbounds.select(&verdict)?;
        Some(Selected {
            generation,
            dialer,
            domain_known: true,
            priority,
            meta: ConnectionMeta {
                process: known_process,
                host: domain,
                ip: Some(ip),
                port: flow.destination.port(),
                network: ConnectionNetwork::Udp,
                route,
            },
        })
    }
}

pub(super) struct Selected {
    pub(super) generation: u64,
    pub(super) dialer: Arc<dyn Dialer>,
    pub(super) domain_known: bool,
    pub(super) priority: FlowPriority,
    pub(super) meta: ConnectionMeta,
}

//! Remembers the domain that decided the route of a UDP flow. Only its first
//! datagrams carry the name, so a flow that is routed again later, or a reply
//! to one no longer listed, would otherwise be judged without its rule.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::super::TcpFlow;

const MAX_NAMES: usize = 4096;
const FORGET_AFTER: Duration = Duration::from_secs(300);

struct Name {
    domain: String,
    used_at: Instant,
}

#[derive(Default)]
pub(super) struct FlowNames(Mutex<HashMap<TcpFlow, Name>>);

impl FlowNames {
    fn names(&self) -> MutexGuard<'_, HashMap<TcpFlow, Name>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn remember(&self, flow: TcpFlow, domain: String, now: Instant) {
        let mut names = self.names();
        if names.len() >= MAX_NAMES
            && !names.contains_key(&flow)
            && let Some(oldest) = names
                .iter()
                .min_by_key(|(_, name)| name.used_at)
                .map(|(flow, _)| *flow)
        {
            names.remove(&oldest);
        }
        names.insert(
            flow,
            Name {
                domain,
                used_at: now,
            },
        );
    }

    pub(super) fn get(&self, flow: &TcpFlow, now: Instant) -> Option<String> {
        let mut names = self.names();
        let name = names.get_mut(flow)?;
        name.used_at = name.used_at.max(now);
        Some(name.domain.clone())
    }

    /// Forgets names unused for a while, except those of flows in use.
    pub(super) fn expire(&self, now: Instant, in_use: impl Fn(&TcpFlow) -> bool) {
        self.names().retain(|flow, name| {
            if in_use(flow) {
                name.used_at = name.used_at.max(now);
            }
            now.saturating_duration_since(name.used_at) < FORGET_AFTER
        });
    }

    pub(super) fn clear(&self) {
        self.names().clear();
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
    fn names_expire_unless_their_flow_is_in_use() {
        let names = FlowNames::default();
        let start = Instant::now();
        names.remember(flow(1), "one.example.com".into(), start);
        names.remember(flow(2), "two.example.com".into(), start);
        let later = start + FORGET_AFTER;
        names.expire(later, |flow| flow.source.port() == 1);
        assert_eq!(names.get(&flow(1), later).unwrap(), "one.example.com");
        assert!(names.get(&flow(2), later).is_none());
    }

    #[test]
    fn a_full_table_forgets_the_name_unused_for_longest() {
        let names = FlowNames::default();
        let start = Instant::now();
        for port in 1..=MAX_NAMES as u16 {
            let at = start + Duration::from_millis(u64::from(port));
            names.remember(flow(port), "a.example.com".into(), at);
        }
        let now = start + Duration::from_secs(10);
        assert!(names.get(&flow(1), now).is_some());
        names.remember(flow(5000), "b.example.com".into(), now);
        assert!(names.get(&flow(1), now).is_some());
        assert!(names.get(&flow(2), now).is_none());
    }
}

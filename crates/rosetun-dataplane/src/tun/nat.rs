use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// A socket mapping is independent of the remote destination. Egress identity
/// remains in the key so a direct mapping cannot be used by proxy-only traffic.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MappingKey<E> {
    pub source: SocketAddr,
    pub egress: E,
}

impl<E> fmt::Debug for MappingKey<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MappingKey").finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MappingError<E> {
    #[error("UDP mapping table is full")]
    Capacity,
    #[error("cannot create UDP mapping: {0}")]
    Open(E),
}

struct Mapping<V> {
    active_at: Instant,
    path: V,
}

/// Bounded endpoint-independent UDP mapping table.
pub struct FullConeNat<E, V> {
    entries: HashMap<MappingKey<E>, Mapping<V>>,
    capacity: usize,
    idle: Duration,
    recycle_after: Option<Duration>,
    sweep_at: Option<Instant>,
    recycled: u64,
    refused: u64,
}

impl<E, V> fmt::Debug for FullConeNat<E, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FullConeNat")
            .field("mappings", &self.entries.len())
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl<E: Clone + Eq + Hash, V> FullConeNat<E, V> {
    pub fn new(capacity: usize, idle: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            idle,
            recycle_after: None,
            sweep_at: None,
            recycled: 0,
            refused: 0,
        }
    }

    /// Lets a full table replace its longest silent mapping once that mapping
    /// has been silent for `silence`.
    pub(super) fn recycling_after(mut self, silence: Duration) -> Self {
        self.recycle_after = Some(silence);
        self
    }

    /// Reuses the same bound socket for every destination on the selected egress.
    pub fn path<T>(
        &mut self,
        key: MappingKey<E>,
        now: Instant,
        open: impl FnOnce() -> Result<V, T>,
    ) -> Result<&mut V, MappingError<T>> {
        self.path_with_activity(key, now, |_| false, open)
    }

    pub(super) fn path_with_activity<T>(
        &mut self,
        key: MappingKey<E>,
        now: Instant,
        mut active: impl FnMut(&mut V) -> bool,
        open: impl FnOnce() -> Result<V, T>,
    ) -> Result<&mut V, MappingError<T>> {
        // Fast-path sends and reactor replies may precede the next periodic poll.
        if self.sweep_at.is_some_and(|deadline| now >= deadline) {
            self.receive(now, |_, path| active(path));
        }
        if let Some(mapping) = self.entries.get_mut(&key) {
            mapping.active_at = now;
        } else {
            let recycled = if self.entries.len() >= self.capacity {
                self.recyclable(now, active)?
            } else {
                None
            };
            let path = open().map_err(MappingError::Open)?;
            // Only a socket that did open may cost another mapping its place.
            if let Some(oldest) = recycled {
                self.entries.remove(&oldest);
                self.recycled += 1;
            }
            if let Some(deadline) = now.checked_add(self.idle) {
                self.sweep_at = Some(self.sweep_at.map_or(deadline, |at| at.min(deadline)));
            }
            self.entries.insert(
                key.clone(),
                Mapping {
                    active_at: now,
                    path,
                },
            );
        }
        match self.entries.get_mut(&key) {
            Some(mapping) => Ok(&mut mapping.path),
            None => Err(MappingError::Capacity),
        }
    }

    /// Picks the mapping a full table gives up: the longest silent one, if it
    /// has been silent long enough. `None` means a place became free by itself.
    fn recyclable<T>(
        &mut self,
        now: Instant,
        mut active: impl FnMut(&mut V) -> bool,
    ) -> Result<Option<MappingKey<E>>, MappingError<T>> {
        if let Some(silence) = self.recycle_after {
            // Activity since the last periodic poll must count.
            self.receive(now, |_, path| active(path));
            if self.entries.len() < self.capacity {
                return Ok(None);
            }
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, mapping)| mapping.active_at)
                .filter(|(_, mapping)| now.saturating_duration_since(mapping.active_at) >= silence)
                .map(|(key, _)| key.clone());
            if oldest.is_some() {
                return Ok(oldest);
            }
        }
        self.refused += 1;
        Err(MappingError::Capacity)
    }

    /// Mappings given up for new ones, and new ones refused, by a full table.
    pub(super) fn pressure(&self) -> (u64, u64) {
        (self.recycled, self.refused)
    }

    /// Polls established sockets. Any accepted inbound datagram extends the mapping.
    pub fn receive(&mut self, now: Instant, mut poll: impl FnMut(&MappingKey<E>, &mut V) -> bool) {
        let mut next = None;
        self.entries.retain(|key, mapping| {
            if poll(key, &mut mapping.path) {
                mapping.active_at = now;
            } else if now.saturating_duration_since(mapping.active_at) >= self.idle {
                return false;
            }
            if let Some(deadline) = mapping.active_at.checked_add(self.idle) {
                next = Some(next.map_or(deadline, |at: Instant| at.min(deadline)));
            }
            true
        });
        self.sweep_at = next;
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&MappingKey<E>, &V) -> bool) {
        self.entries.retain(|key, mapping| keep(key, &mapping.path));
    }

    pub fn touch(&mut self, key: &MappingKey<E>, now: Instant) -> bool {
        if let Some(mapping) = self.entries.get_mut(key) {
            mapping.active_at = now;
            true
        } else {
            false
        }
    }

    pub fn drain(&mut self) -> impl Iterator<Item = V> + '_ {
        self.entries.drain().map(|(_, mapping)| mapping.path)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn destinations_share_one_mapping_but_another_egress_does_not() {
        let now = Instant::now();
        let mut nat = FullConeNat::new(2, Duration::from_secs(10));
        let source = "192.0.2.1:12345".parse().unwrap();
        let direct = MappingKey { source, egress: 1 };
        let proxy = MappingKey { source, egress: 2 };
        let mut sends = |egress, target: &str| {
            nat.path(egress, now, || Ok::<_, io::Error>(Vec::new()))
                .unwrap()
                .push(target.parse::<SocketAddr>().unwrap());
        };
        sends(direct, "198.51.100.1:443");
        sends(direct, "203.0.113.1:5001");
        sends(proxy, "198.51.100.1:443");
        nat.receive(now, |key, path| {
            assert_eq!(path.len(), if *key == direct { 2 } else { 1 });
            true
        });
    }

    #[test]
    fn full_table_checks_activity_at_the_deadline_before_recycling_a_mapping() {
        let start = Instant::now();
        let idle = Duration::from_secs(60);
        let mut nat = FullConeNat::new(1, idle);
        let key = MappingKey {
            source: "192.0.2.1:12345".parse().unwrap(),
            egress: 1,
        };
        let other = MappingKey { egress: 2, ..key };
        nat.path(key, start, || Ok::<_, ()>(1)).unwrap();
        let before = start + idle - Duration::from_millis(1);
        let result =
            nat.path_with_activity(other, before, |_| panic!("early sweep"), || Ok::<_, ()>(2));
        assert!(matches!(result, Err(MappingError::Capacity)));
        let result = nat.path_with_activity(other, start + idle, |_| true, || Ok::<_, ()>(2));
        assert!(matches!(result, Err(MappingError::Capacity)));
        nat.receive(start + idle * 2, |_, _| true);
        assert_eq!(
            *nat.path(key, start + idle * 2, || Ok::<_, ()>(3)).unwrap(),
            1
        );
        assert_eq!(
            *nat.path(other, start + idle * 3, || Ok::<_, ()>(2))
                .unwrap(),
            2
        );
    }

    #[test]
    fn a_full_table_recycles_only_the_longest_silent_mapping() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut nat =
            FullConeNat::new(2, Duration::from_secs(60)).recycling_after(Duration::from_secs(10));
        let key = |egress| MappingKey {
            source: "192.0.2.1:12345".parse().unwrap(),
            egress,
        };
        nat.path(key(1), at(0), || Ok::<_, ()>(1)).unwrap();
        nat.path(key(2), at(5), || Ok::<_, ()>(2)).unwrap();
        let refused = nat.path(key(3), at(9), || Ok::<_, ()>(3));
        assert!(matches!(refused, Err(MappingError::Capacity)));

        // A socket that fails to open leaves the table as it was.
        let failed = nat.path(key(3), at(12), || Err::<i32, _>(()));
        assert!(matches!(failed, Err(MappingError::Open(()))));
        assert!(nat.touch(&key(1), at(0)) && nat.touch(&key(2), at(5)));

        // Traffic not polled yet protects the mapping that looks oldest.
        nat.path_with_activity(key(3), at(16), |path| *path == 1, || Ok::<_, ()>(3))
            .unwrap();
        assert!(nat.touch(&key(1), at(16)));
        assert!(!nat.touch(&key(2), at(16)));
        assert!(nat.touch(&key(3), at(16)));
        assert_eq!(nat.pressure(), (1, 1));
    }

    #[test]
    fn capacity_does_not_evict_a_live_mapping_and_inbound_traffic_extends_it() {
        let now = Instant::now();
        let mut nat = FullConeNat::new(1, Duration::from_secs(5));
        let a = MappingKey {
            source: "[2001:db8::a]:3500".parse().unwrap(),
            egress: (),
        };
        let b = MappingKey {
            source: "[2001:db8::b]:3500".parse().unwrap(),
            egress: (),
        };
        assert_eq!(*nat.path(a, now, || Ok::<_, io::Error>(1)).unwrap(), 1);
        nat.receive(now + Duration::from_secs(4), |_, _| true);
        assert!(matches!(
            nat.path(b, now + Duration::from_secs(7), || Ok::<_, io::Error>(2)),
            Err(MappingError::Capacity)
        ));
        assert_eq!(
            *nat.path(b, now + Duration::from_secs(10), || Ok::<_, io::Error>(3))
                .unwrap(),
            3
        );
    }
}

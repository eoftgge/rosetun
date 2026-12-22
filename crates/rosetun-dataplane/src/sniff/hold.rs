//! Holds the first datagrams of a QUIC connection until its ClientHello is
//! complete. A large ClientHello spans several Initial packets, and a flow
//! forwarded before its name is known would ignore every rule by domain.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

use super::quic::is_non_initial_long_header;
use super::{QuicProgress, QuicSniffer};

/// An incomplete ClientHello stops waiting after this long.
const HOLD_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_HELD_FLOWS: usize = 256;
const MAX_HELD_DATAGRAMS: usize = 8;
const MAX_HELD_BYTES: usize = 32 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    /// The datagram was kept, or dropped because too many flows are waiting.
    Held,
    /// Route the flow now: send `earlier` and then the offered datagram.
    Release {
        domain: Option<String>,
        earlier: Vec<Vec<u8>>,
    },
}

struct Hold {
    sniffer: QuicSniffer,
    datagrams: Vec<Vec<u8>>,
    bytes: usize,
    since: Instant,
}

impl Hold {
    fn keep(&mut self, datagram: &[u8]) -> bool {
        if self.datagrams.len() >= MAX_HELD_DATAGRAMS
            || self.bytes.saturating_add(datagram.len()) > MAX_HELD_BYTES
        {
            return false;
        }
        self.bytes += datagram.len();
        self.datagrams.push(datagram.to_vec());
        true
    }
}

pub(crate) struct QuicHolds<K> {
    flows: HashMap<K, Hold>,
}

impl<K> Default for QuicHolds<K> {
    fn default() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }
}

impl<K: Clone + Eq + Hash> QuicHolds<K> {
    /// Takes the next datagram of a flow that has no route yet.
    pub(crate) fn offer(&mut self, key: &K, datagram: &[u8], now: Instant) -> Offer {
        let Some(hold) = self.flows.get_mut(key) else {
            return self.begin(key, datagram, now);
        };
        // 0-RTT data may travel between two parts of the ClientHello.
        let progress = if is_non_initial_long_header(datagram) {
            QuicProgress::NeedMore
        } else {
            hold.sniffer.feed(datagram)
        };
        let domain = match progress {
            QuicProgress::NeedMore if hold.keep(datagram) => return Offer::Held,
            QuicProgress::Found(sniffed) => sniffed.domain,
            QuicProgress::NeedMore | QuicProgress::Failed => None,
        };
        Offer::Release {
            domain,
            earlier: self
                .flows
                .remove(key)
                .map(|hold| hold.datagrams)
                .unwrap_or_default(),
        }
    }

    fn begin(&mut self, key: &K, datagram: &[u8], now: Instant) -> Offer {
        let mut sniffer = QuicSniffer::new();
        let domain = match sniffer.feed(datagram) {
            QuicProgress::Found(sniffed) => sniffed.domain,
            QuicProgress::Failed => None,
            QuicProgress::NeedMore => {
                let mut hold = Hold {
                    sniffer,
                    datagrams: Vec::new(),
                    bytes: 0,
                    since: now,
                };
                // QUIC retransmits a dropped Initial, so a full table delays
                // the connection instead of routing it without its name.
                if self.flows.len() < MAX_HELD_FLOWS && hold.keep(datagram) {
                    self.flows.insert(key.clone(), hold);
                }
                return Offer::Held;
            }
        };
        Offer::Release {
            domain,
            earlier: Vec::new(),
        }
    }

    /// Removes the flows that waited too long, with their datagrams.
    pub(crate) fn take_expired(&mut self, now: Instant) -> Vec<(K, Vec<Vec<u8>>)> {
        let expired: Vec<K> = self
            .flows
            .iter()
            .filter(|(_, hold)| now.saturating_duration_since(hold.since) >= HOLD_TIMEOUT)
            .map(|(key, _)| key.clone())
            .collect();
        expired
            .into_iter()
            .filter_map(|key| {
                let hold = self.flows.remove(&key)?;
                Some((key, hold.datagrams))
            })
            .collect()
    }

    pub(crate) fn clear(&mut self) {
        self.flows.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::quic_v1_split_initial_datagrams;
    use super::*;

    #[test]
    fn a_split_client_hello_releases_its_name_with_the_held_datagrams() {
        let [first, second] = quic_v1_split_initial_datagrams("split.example.com");
        let mut holds = QuicHolds::default();
        let now = Instant::now();
        assert_eq!(holds.offer(&1, &second, now), Offer::Held);
        assert_eq!(
            holds.offer(&1, &first, now),
            Offer::Release {
                domain: Some("split.example.com".to_owned()),
                earlier: vec![second],
            }
        );
        assert!(holds.take_expired(now + HOLD_TIMEOUT).is_empty());
    }

    #[test]
    fn other_datagrams_are_not_held() {
        let mut holds = QuicHolds::default();
        assert_eq!(
            holds.offer(&1, b"stun-probe", Instant::now()),
            Offer::Release {
                domain: None,
                earlier: Vec::new(),
            }
        );
    }

    #[test]
    fn an_incomplete_client_hello_expires_with_its_datagrams() {
        let [first, _] = quic_v1_split_initial_datagrams("split.example.com");
        let mut holds = QuicHolds::default();
        let now = Instant::now();
        assert_eq!(holds.offer(&1, &first, now), Offer::Held);
        assert!(holds.take_expired(now).is_empty());
        assert_eq!(holds.take_expired(now + HOLD_TIMEOUT), [(1, vec![first])]);
    }

    #[test]
    fn repeating_one_part_stops_waiting_at_the_limit() {
        let [first, _] = quic_v1_split_initial_datagrams("split.example.com");
        let mut holds = QuicHolds::default();
        let now = Instant::now();
        let mut held = 0;
        while holds.offer(&1, &first, now) == Offer::Held {
            held += 1;
            assert!(held <= MAX_HELD_DATAGRAMS);
        }
        assert!(holds.take_expired(now + HOLD_TIMEOUT).is_empty());
    }
}

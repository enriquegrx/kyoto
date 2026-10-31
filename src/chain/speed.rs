//! How fast each peer serves compact filters, to drop the slow ones.
//!
//! Every finished batch updates a moving average of the filters per second its peer served.
//! Once at least two peers have a few batches each, a peer serving at less than half the rate
//! of the fastest one is reported so the node can disconnect it and dial another.
use std::collections::HashMap;
use std::time::Duration;

use crate::network::PeerId;

/// Batches a peer must finish before its rate is compared.
pub(crate) const MIN_BATCHES: u32 = 3;
/// A peer slower than the fastest by this factor is dropped.
pub(crate) const SLOW_FACTOR: f64 = 2.0;
/// Batches with fewer filters are not timed.
pub(crate) const MIN_FILTERS: u32 = 500;
// Weight of the newest batch in the moving average.
const WEIGHT: f64 = 0.3;

#[derive(Debug, Clone, Copy)]
struct Speed {
    batches: u32,
    filters_per_second: f64,
}

#[derive(Debug, Default)]
pub(crate) struct PeerSpeeds {
    peers: HashMap<PeerId, Speed>,
}

impl PeerSpeeds {
    /// Record a batch of `filters` that `peer` served in `elapsed`, and return its average rate
    /// in filters per second. Short batches, such as the last one near the tip, are mostly
    /// round-trip time and are not recorded.
    pub(crate) fn record(&mut self, peer: PeerId, filters: u32, elapsed: Duration) -> Option<f64> {
        if filters < MIN_FILTERS {
            return None;
        }
        let rate = filters as f64 / elapsed.as_secs_f64().max(0.001);
        let speed = self
            .peers
            .entry(peer)
            .and_modify(|speed| {
                speed.batches += 1;
                speed.filters_per_second =
                    WEIGHT * rate + (1.0 - WEIGHT) * speed.filters_per_second;
            })
            .or_insert(Speed {
                batches: 1,
                filters_per_second: rate,
            });
        Some(speed.filters_per_second)
    }

    /// The slowest measured peer, if it serves at less than half the rate of the fastest.
    pub(crate) fn too_slow(&self) -> Option<PeerId> {
        let mut measured = self
            .peers
            .iter()
            .filter(|(_, speed)| speed.batches >= MIN_BATCHES);
        let first = measured.next()?;
        let (mut slowest, mut fastest) = (first, first);
        for peer in measured {
            if peer.1.filters_per_second < slowest.1.filters_per_second {
                slowest = peer;
            }
            if peer.1.filters_per_second > fastest.1.filters_per_second {
                fastest = peer;
            }
        }
        if slowest.1.filters_per_second * SLOW_FACTOR < fastest.1.filters_per_second {
            return Some(*slowest.0);
        }
        None
    }

    /// The average rate of `peer`, in filters per second.
    pub(crate) fn rate_of(&self, peer: PeerId) -> Option<f64> {
        self.peers.get(&peer).map(|speed| speed.filters_per_second)
    }

    /// Forget a peer that disconnected.
    pub(crate) fn forget(&mut self, peer: PeerId) {
        self.peers.remove(&peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batches(speeds: &mut PeerSpeeds, peer: u32, count: u32, secs: u64) {
        for _ in 0..count {
            speeds.record(peer.into(), 1000, Duration::from_secs(secs));
        }
    }

    #[test]
    fn the_rate_is_filters_per_second() {
        let mut speeds = PeerSpeeds::default();
        let rate = speeds.record(1.into(), 1000, Duration::from_secs(2));
        assert_eq!(rate, Some(500.0));
    }

    #[test]
    fn short_batches_are_not_timed() {
        let mut speeds = PeerSpeeds::default();
        assert_eq!(speeds.record(1.into(), MIN_FILTERS - 1, Duration::from_secs(60)), None);
        assert_eq!(speeds.rate_of(1.into()), None);
    }

    #[test]
    fn the_rate_follows_recent_batches() {
        let mut speeds = PeerSpeeds::default();
        speeds.record(1.into(), 1000, Duration::from_secs(1));
        let rate = speeds.record(1.into(), 1000, Duration::from_secs(10)).unwrap();
        // 0.3 * 100 + 0.7 * 1000
        assert!((rate - 730.0).abs() < 1e-9);
    }

    #[test]
    fn a_peer_half_as_fast_as_the_best_is_too_slow() {
        let mut speeds = PeerSpeeds::default();
        batches(&mut speeds, 1, MIN_BATCHES, 1);
        batches(&mut speeds, 2, MIN_BATCHES, 3);
        batches(&mut speeds, 3, MIN_BATCHES, 1);
        assert_eq!(speeds.too_slow(), Some(2.into()));
    }

    #[test]
    fn peers_within_the_factor_are_kept() {
        let mut speeds = PeerSpeeds::default();
        batches(&mut speeds, 1, MIN_BATCHES, 2);
        batches(&mut speeds, 2, MIN_BATCHES, 3);
        assert_eq!(speeds.too_slow(), None);
    }

    #[test]
    fn peers_need_a_few_batches_before_they_are_compared() {
        let mut speeds = PeerSpeeds::default();
        batches(&mut speeds, 1, MIN_BATCHES, 1);
        batches(&mut speeds, 2, MIN_BATCHES - 1, 10);
        assert_eq!(speeds.too_slow(), None);
        batches(&mut speeds, 2, 1, 10);
        assert_eq!(speeds.too_slow(), Some(2.into()));
    }

    #[test]
    fn a_single_peer_is_never_too_slow() {
        let mut speeds = PeerSpeeds::default();
        batches(&mut speeds, 1, 10, 100);
        assert_eq!(speeds.too_slow(), None);
    }

    #[test]
    fn a_forgotten_peer_is_not_compared() {
        let mut speeds = PeerSpeeds::default();
        batches(&mut speeds, 1, MIN_BATCHES, 1);
        batches(&mut speeds, 2, MIN_BATCHES, 10);
        speeds.forget(2.into());
        assert_eq!(speeds.too_slow(), None);
    }
}

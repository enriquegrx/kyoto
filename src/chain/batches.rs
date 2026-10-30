//! Compact filter batches spread over peers.
//!
//! Filters are requested in batches of at most [`FILTER_BATCH_SIZE`] + 1 heights. Every peer
//! works on its own batch, and the next unassigned batch goes to the first peer that
//! finishes. Filters that arrive ahead of the next height to deliver wait in a buffer, so
//! they are still delivered in height order.
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use bitcoin::{block::Header, BlockHash};

use super::Filter;
use crate::network::PeerId;

/// Heights past the first one in a batch.
pub(crate) const FILTER_BATCH_SIZE: u32 = 999;
/// Batches that may be assigned past the next height to deliver. Bounds the buffer.
pub(crate) const BATCHES_AHEAD: u32 = 8;
/// After this long, an idle peer also requests the lowest batch, in case its peer is slow.
pub(crate) const HELP_AFTER: Duration = Duration::from_secs(5);

/// A batch of filters requested of one or more peers.
#[derive(Debug, Clone)]
pub(crate) struct Batch {
    pub(crate) start: u32,
    pub(crate) stop: u32,
    pub(crate) stop_hash: BlockHash,
    // The next height each peer working on this batch should send.
    expected: HashMap<PeerId, u32>,
    requested_at: Instant,
}

/// What a filter received from a peer means for its batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Received {
    /// The peer is not working on a batch with this height: ignore the filter.
    Unrequested,
    /// The peer sent a height it had already sent: ignore the filter.
    Replayed,
    /// The peer skipped heights of its batch.
    OutOfOrder,
    /// The filter is the next one of the batch. `last` is set when it ends the batch.
    InOrder { last: bool },
}

#[derive(Debug)]
pub(crate) struct FilterBatches {
    // Heights past the first one in a batch.
    batch_size: u32,
    // Batches not finished yet, by their first height.
    in_flight: BTreeMap<u32, Batch>,
    // Filters received ahead of the next height to deliver.
    buffered: BTreeMap<u32, (Header, Filter)>,
    // The first height no batch has been created for.
    assigned_until: Option<u32>,
}

impl Default for FilterBatches {
    fn default() -> Self {
        Self {
            batch_size: FILTER_BATCH_SIZE,
            in_flight: BTreeMap::new(),
            buffered: BTreeMap::new(),
            assigned_until: None,
        }
    }
}

impl FilterBatches {
    /// Forget every batch and buffered filter, after a reorganization or a rescan.
    pub(crate) fn clear(&mut self) {
        *self = Self {
            batch_size: self.batch_size,
            ..Self::default()
        };
    }

    #[cfg(test)]
    pub(crate) fn with_batch_size(batch_size: u32) -> Self {
        Self {
            batch_size,
            ..Self::default()
        }
    }

    /// The batch `peer` is working on, if any.
    pub(crate) fn batch_of(&self, peer: PeerId) -> Option<&Batch> {
        self.in_flight
            .values()
            .find(|batch| batch.expected.contains_key(&peer))
    }

    /// Choose the batch `peer` should request next, given the next height to deliver and the
    /// chain tip. `hash_at` gives the block hash at a height. A peer that is already working
    /// on a batch gets the same batch again.
    pub(crate) fn assign(
        &mut self,
        peer: PeerId,
        next_deliver: u32,
        tip: u32,
        hash_at: impl Fn(u32) -> Option<BlockHash>,
    ) -> Option<Batch> {
        if let Some(batch) = self.batch_of(peer) {
            return Some(batch.clone());
        }
        let now = Instant::now();
        // A batch whose peers are all gone.
        if let Some(batch) = self
            .in_flight
            .values_mut()
            .find(|batch| batch.expected.is_empty())
        {
            batch.expected.insert(peer, batch.start);
            batch.requested_at = now;
            return Some(batch.clone());
        }
        let start = self.assigned_until.unwrap_or(next_deliver).max(next_deliver);
        if start <= tip && start < next_deliver + BATCHES_AHEAD * (self.batch_size + 1) {
            let stop = (start + self.batch_size).min(tip);
            let stop_hash = hash_at(stop)?;
            let batch = Batch {
                start,
                stop,
                stop_hash,
                expected: HashMap::from([(peer, start)]),
                requested_at: now,
            };
            self.assigned_until = Some(stop + 1);
            self.in_flight.insert(start, batch.clone());
            return Some(batch);
        }
        // Nothing new to request: help with the lowest batch if it is taking long.
        let lowest = self.in_flight.values_mut().next()?;
        if now.duration_since(lowest.requested_at) < HELP_AFTER {
            return None;
        }
        lowest.expected.insert(peer, lowest.start);
        lowest.requested_at = now;
        Some(lowest.clone())
    }

    /// Record a filter at `height` from `peer`.
    pub(crate) fn receive(&mut self, peer: PeerId, height: u32) -> Received {
        let Some((&start, batch)) = self
            .in_flight
            .range_mut(..=height)
            .rev()
            .find(|(_, batch)| batch.expected.contains_key(&peer))
        else {
            return Received::Unrequested;
        };
        if height > batch.stop {
            return Received::Unrequested;
        }
        let expected = batch.expected[&peer];
        if height < expected {
            return Received::Replayed;
        }
        if height > expected {
            return Received::OutOfOrder;
        }
        if height == batch.stop {
            self.in_flight.remove(&start);
            return Received::InOrder { last: true };
        }
        batch.expected.insert(peer, height + 1);
        Received::InOrder { last: false }
    }

    /// Keep a filter that arrived ahead of the next height to deliver.
    pub(crate) fn buffer(&mut self, height: u32, header: Header, filter: Filter) {
        self.buffered.entry(height).or_insert((header, filter));
    }

    /// Is a filter for `height` already waiting in the buffer?
    pub(crate) fn is_buffered(&self, height: u32) -> bool {
        self.buffered.contains_key(&height)
    }

    /// Take the buffered filter at `height`, to deliver it.
    pub(crate) fn take(&mut self, height: u32) -> Option<(Header, Filter)> {
        self.buffered.remove(&height)
    }

    /// Release every batch of a peer that disconnected, so another peer takes it.
    pub(crate) fn forget_peer(&mut self, peer: PeerId) {
        for batch in self.in_flight.values_mut() {
            batch.expected.remove(&peer);
        }
    }

    #[cfg(test)]
    fn age(&mut self, start: u32, by: Duration) {
        if let Some(batch) = self.in_flight.get_mut(&start) {
            batch.requested_at -= by;
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash;

    use super::*;

    fn hash(height: u32) -> Option<BlockHash> {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&height.to_le_bytes());
        Some(BlockHash::from_byte_array(bytes))
    }

    fn range(batch: &Batch) -> (u32, u32) {
        (batch.start, batch.stop)
    }

    #[test]
    fn each_peer_gets_the_next_batch() {
        let mut batches = FilterBatches::default();
        let a = batches.assign(1.into(), 100, 10_000, hash).unwrap();
        let b = batches.assign(2.into(), 100, 10_000, hash).unwrap();
        let c = batches.assign(3.into(), 100, 10_000, hash).unwrap();
        assert_eq!(range(&a), (100, 1099));
        assert_eq!(range(&b), (1100, 2099));
        assert_eq!(range(&c), (2100, 3099));
        assert_eq!(a.stop_hash, hash(1099).unwrap());
    }

    #[test]
    fn a_busy_peer_gets_its_batch_again() {
        let mut batches = FilterBatches::default();
        let first = batches.assign(1.into(), 0, 10_000, hash).unwrap();
        let again = batches.assign(1.into(), 0, 10_000, hash).unwrap();
        assert_eq!(range(&first), range(&again));
    }

    #[test]
    fn the_last_batch_stops_at_the_tip() {
        let mut batches = FilterBatches::default();
        let batch = batches.assign(1.into(), 500, 800, hash).unwrap();
        assert_eq!(range(&batch), (500, 800));
        assert!(batches.assign(2.into(), 500, 800, hash).is_none());
    }

    #[test]
    fn filters_are_checked_in_order_per_peer() {
        let mut batches = FilterBatches::default();
        batches.assign(1.into(), 0, 1, hash).unwrap();
        assert_eq!(batches.receive(1.into(), 1), Received::OutOfOrder);
        assert_eq!(batches.receive(1.into(), 0), Received::InOrder { last: false });
        assert_eq!(batches.receive(1.into(), 0), Received::Replayed);
        assert_eq!(batches.receive(2.into(), 1), Received::Unrequested);
        assert_eq!(batches.receive(1.into(), 1), Received::InOrder { last: true });
        assert!(batches.batch_of(1.into()).is_none());
    }

    #[test]
    fn a_finished_peer_takes_the_next_free_batch() {
        let mut batches = FilterBatches::default();
        batches.assign(1.into(), 0, 10_000, hash).unwrap();
        batches.assign(2.into(), 0, 10_000, hash).unwrap();
        for height in 1000..2000 {
            batches.receive(2.into(), height);
        }
        let next = batches.assign(2.into(), 0, 10_000, hash).unwrap();
        assert_eq!(range(&next), (2000, 2999));
    }

    #[test]
    fn requests_stop_a_bounded_distance_ahead() {
        let mut batches = FilterBatches::default();
        for peer in 0..BATCHES_AHEAD {
            assert!(batches.assign(peer.into(), 0, 1_000_000, hash).is_some());
        }
        assert!(batches.assign(BATCHES_AHEAD.into(), 0, 1_000_000, hash).is_none());
        // Delivering the lowest batch moves the window.
        let next = batches.assign(BATCHES_AHEAD.into(), 1000, 1_000_000, hash).unwrap();
        assert_eq!(next.start, BATCHES_AHEAD * 1000);
    }

    #[test]
    fn a_batch_of_a_gone_peer_goes_to_another_peer() {
        let mut batches = FilterBatches::default();
        batches.assign(1.into(), 0, 10_000, hash).unwrap();
        batches.assign(2.into(), 0, 10_000, hash).unwrap();
        batches.forget_peer(1.into());
        let taken = batches.assign(3.into(), 0, 10_000, hash).unwrap();
        assert_eq!(range(&taken), (0, 999));
    }

    #[test]
    fn an_idle_peer_helps_with_a_slow_lowest_batch() {
        let mut batches = FilterBatches::default();
        for peer in 0..BATCHES_AHEAD {
            batches.assign(peer.into(), 0, 1_000_000, hash).unwrap();
        }
        let idle = PeerId::from(BATCHES_AHEAD);
        assert!(batches.assign(idle, 0, 1_000_000, hash).is_none());
        batches.age(0, HELP_AFTER);
        let help = batches.assign(idle, 0, 1_000_000, hash).unwrap();
        assert_eq!(range(&help), (0, 999));
        // Whichever peer finishes first ends the batch; the other one's filters are ignored.
        for height in 0..1000 {
            batches.receive(idle, height);
        }
        assert_eq!(batches.receive(0.into(), 0), Received::Unrequested);
    }

    #[test]
    fn clear_starts_again_from_the_next_height_to_deliver() {
        let mut batches = FilterBatches::default();
        batches.assign(1.into(), 0, 10_000, hash).unwrap();
        batches.assign(2.into(), 0, 10_000, hash).unwrap();
        batches.clear();
        let batch = batches.assign(2.into(), 300, 10_000, hash).unwrap();
        assert_eq!(range(&batch), (300, 1299));
    }
}

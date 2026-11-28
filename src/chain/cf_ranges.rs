//! Compact filter headers by checkpoints (BIP-157 `getcfcheckpt`).
//!
//! Every peer is asked once for the filter header at every [`CHECKPOINT_INTERVAL`] blocks.
//! When enough peers send the same checkpoints, the filter headers between them are requested
//! in ranges of [`RANGE_CHECKPOINTS`] intervals, several ranges per peer at once, from every
//! peer. A range is accepted from a single peer when it links the checkpoint before it to the
//! checkpoint at its end, so no range needs every peer to agree on it.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use bitcoin::{bip158::FilterHeader, hashes::Hash};

use crate::network::{FilterVoter, PeerId};

/// Blocks between two checkpoints, as BIP-157 defines them.
pub(crate) const CHECKPOINT_INTERVAL: u32 = 1_000;
/// Checkpoint intervals in a range: 2,000 headers, the most a `getcfheaders` may ask for.
pub(crate) const RANGE_CHECKPOINTS: u32 = 2;
/// Ranges a peer may be downloading at once.
pub(crate) const RANGES_PER_PEER: usize = 4;
/// An idle peer also requests the oldest range after it waited this long.
pub(crate) const HELP_AFTER: Duration = Duration::from_secs(3);
/// Without enough peers agreeing on checkpoints by then, the headers are synced one batch at
/// a time, as before.
pub(crate) const CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(30);

/// The result of a vote on checkpoints.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Vote {
    /// Enough peers sent these checkpoints.
    Agreed(Vec<FilterHeader>),
    /// More peers must answer.
    Waiting,
    /// Two peers sent different checkpoints.
    Conflict,
}

/// Peers' answers to one `getcfcheckpt`.
#[derive(Debug)]
pub(crate) struct CheckpointVotes {
    required: usize,
    answer: Option<(Vec<FilterHeader>, Vec<FilterVoter>)>,
}

impl CheckpointVotes {
    pub(crate) fn new(required: usize) -> Self {
        Self {
            required,
            answer: None,
        }
    }

    pub(crate) fn vote(&mut self, peer: FilterVoter, checkpoints: Vec<FilterHeader>) -> Vote {
        let (expected, peers) = self
            .answer
            .get_or_insert_with(|| (checkpoints.clone(), Vec::new()));
        if *expected != checkpoints {
            return Vote::Conflict;
        }
        if !peers.contains(&peer) {
            peers.push(peer);
        }
        if peers.len() >= self.required {
            return Vote::Agreed(expected.clone());
        }
        Vote::Waiting
    }
}

/// What a range of filter headers received from a peer means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RangeCheck {
    /// The range links its checkpoints: keep its headers.
    Accepted,
    /// No peer is downloading a range like this: ignore it.
    Unrequested,
    /// The range does not link its checkpoints: the peer sent wrong headers.
    Invalid,
}

#[derive(Debug)]
struct InFlight {
    stop: u32,
    // When each peer working on the range asked for it.
    peers: HashMap<PeerId, Instant>,
}

/// Ranges of filter headers between agreed checkpoints.
#[derive(Debug)]
pub(crate) struct Ranges {
    // `checkpoints[i]` is the filter header at height `(i + 1) * CHECKPOINT_INTERVAL`.
    checkpoints: Vec<FilterHeader>,
    // First heights of the ranges no peer is downloading.
    pending: BTreeSet<u32>,
    // Ranges being downloaded, by their first height.
    in_flight: BTreeMap<u32, InFlight>,
}

impl Ranges {
    /// Ranges covering every height from `first` to the last checkpoint. `None` when `first` is
    /// past the last checkpoint.
    pub(crate) fn new(checkpoints: Vec<FilterHeader>, first: u32) -> Option<Self> {
        let last = checkpoints.len() as u32 * CHECKPOINT_INTERVAL;
        if first > last {
            return None;
        }
        // Start right after a checkpoint, so the first range has one to link to. Below the
        // first checkpoint, start at the genesis block, whose previous filter header is zero.
        let mut pending = BTreeSet::new();
        let mut start = match first.saturating_sub(1) / CHECKPOINT_INTERVAL {
            0 => {
                pending.insert(0);
                CHECKPOINT_INTERVAL + 1
            }
            below => below * CHECKPOINT_INTERVAL + 1,
        };
        while start <= last {
            pending.insert(start);
            start += RANGE_CHECKPOINTS * CHECKPOINT_INTERVAL;
        }
        Some(Self {
            checkpoints,
            pending,
            in_flight: BTreeMap::new(),
        })
    }

    /// The height of the last checkpoint.
    pub(crate) fn last(&self) -> u32 {
        self.checkpoints.len() as u32 * CHECKPOINT_INTERVAL
    }

    fn stop_of(&self, start: u32) -> u32 {
        if start == 0 {
            return CHECKPOINT_INTERVAL;
        }
        (start + RANGE_CHECKPOINTS * CHECKPOINT_INTERVAL - 1).min(self.last())
    }

    /// The next range `peer` should request, as its first and last heights.
    pub(crate) fn assign(&mut self, peer: PeerId, now: Instant) -> Option<(u32, u32)> {
        let busy = self
            .in_flight
            .values()
            .filter(|range| range.peers.contains_key(&peer))
            .count();
        if busy >= RANGES_PER_PEER {
            return None;
        }
        if let Some(start) = self.pending.pop_first() {
            let stop = self.stop_of(start);
            self.in_flight.insert(
                start,
                InFlight {
                    stop,
                    peers: HashMap::from([(peer, now)]),
                },
            );
            return Some((start, stop));
        }
        // Nothing left to assign: help with the range that has waited the longest.
        let (start, range) = self
            .in_flight
            .iter_mut()
            .filter(|(_, range)| !range.peers.contains_key(&peer))
            .filter(|(_, range)| {
                range
                    .peers
                    .values()
                    .all(|asked| now.duration_since(*asked) >= HELP_AFTER)
            })
            .min_by_key(|(_, range)| range.peers.values().max().copied())?;
        range.peers.insert(peer, now);
        Some((*start, range.stop))
    }

    /// Check a range of filter headers from `peer`: `prev` is the filter header before
    /// `start`, and `last` the one at `stop`.
    pub(crate) fn receive(
        &mut self,
        peer: PeerId,
        start: u32,
        stop: u32,
        prev: FilterHeader,
        last: FilterHeader,
    ) -> RangeCheck {
        let prev_expected = match start {
            0 => Some(FilterHeader::all_zeros()),
            _ => self.checkpoint_at(start - 1),
        };
        let links = prev_expected == Some(prev) && self.checkpoint_at(stop) == Some(last);
        let Some(range) = self.in_flight.get_mut(&start) else {
            return RangeCheck::Unrequested;
        };
        if range.stop != stop || !range.peers.contains_key(&peer) {
            return RangeCheck::Unrequested;
        }
        if links {
            self.in_flight.remove(&start);
            return RangeCheck::Accepted;
        }
        range.peers.remove(&peer);
        if range.peers.is_empty() {
            self.in_flight.remove(&start);
            self.pending.insert(start);
        }
        RangeCheck::Invalid
    }

    /// Release the ranges of a peer that disconnected, so other peers take them.
    pub(crate) fn forget_peer(&mut self, peer: PeerId) {
        let mut orphans = Vec::new();
        for (start, range) in self.in_flight.iter_mut() {
            range.peers.remove(&peer);
            if range.peers.is_empty() {
                orphans.push(*start);
            }
        }
        for start in orphans {
            self.in_flight.remove(&start);
            self.pending.insert(start);
        }
    }

    /// Every range was accepted.
    pub(crate) fn is_done(&self) -> bool {
        self.pending.is_empty() && self.in_flight.is_empty()
    }

    fn checkpoint_at(&self, height: u32) -> Option<FilterHeader> {
        if height == 0 || height % CHECKPOINT_INTERVAL != 0 {
            return None;
        }
        self.checkpoints
            .get((height / CHECKPOINT_INTERVAL - 1) as usize)
            .copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(n: u32) -> FilterHeader {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&n.to_le_bytes());
        FilterHeader::from_byte_array(bytes)
    }

    // Checkpoints at 1,000 .. count * 1,000, each standing for its height.
    fn checkpoints(count: u32) -> Vec<FilterHeader> {
        (1..=count)
            .map(|i| header(i * CHECKPOINT_INTERVAL))
            .collect()
    }

    #[test]
    fn checkpoints_need_enough_peers_to_agree() {
        let mut votes = CheckpointVotes::new(2);
        assert_eq!(votes.vote(1.into(), checkpoints(3)), Vote::Waiting);
        // The same peer twice does not count twice.
        assert_eq!(votes.vote(1.into(), checkpoints(3)), Vote::Waiting);
        assert_eq!(
            votes.vote(2.into(), checkpoints(3)),
            Vote::Agreed(checkpoints(3))
        );
    }

    #[test]
    fn different_checkpoints_are_a_conflict() {
        let mut votes = CheckpointVotes::new(2);
        votes.vote(1.into(), checkpoints(3));
        assert_eq!(votes.vote(2.into(), checkpoints(4)), Vote::Conflict);
    }

    #[test]
    fn different_connections_in_one_network_group_supply_one_checkpoint_vote() {
        use bitcoin::p2p::address::AddrV2;
        let group = |s: &str| FilterVoter::group(&AddrV2::Ipv6(s.parse().unwrap())).unwrap();
        let mut votes = CheckpointVotes::new(2);
        assert_eq!(
            votes.vote(group("2001:db8:1::1"), checkpoints(2)),
            Vote::Waiting
        );
        assert_eq!(
            votes.vote(group("2001:db8:ffff::2"), checkpoints(2)),
            Vote::Waiting
        );
        assert_eq!(
            votes.vote(group("2001:db9::3"), checkpoints(2)),
            Vote::Agreed(checkpoints(2))
        );
    }

    #[test]
    fn ranges_start_after_the_checkpoint_below_the_first_height() {
        let now = Instant::now();
        let mut ranges = Ranges::new(checkpoints(6), 1_500).unwrap();
        assert_eq!(ranges.assign(1.into(), now), Some((1_001, 3_000)));
        assert_eq!(ranges.assign(1.into(), now), Some((3_001, 5_000)));
        // The last range stops at the last checkpoint.
        assert_eq!(ranges.assign(1.into(), now), Some((5_001, 6_000)));
        assert_eq!(ranges.assign(2.into(), now), None);
    }

    #[test]
    fn from_the_genesis_block_the_first_range_ends_at_the_first_checkpoint() {
        let now = Instant::now();
        for first in [0, 1, 1_000] {
            let mut ranges = Ranges::new(checkpoints(4), first).unwrap();
            assert_eq!(ranges.assign(1.into(), now), Some((0, 1_000)));
            assert_eq!(ranges.assign(1.into(), now), Some((1_001, 3_000)));
            assert_eq!(ranges.assign(1.into(), now), Some((3_001, 4_000)));
        }
        let mut ranges = Ranges::new(checkpoints(4), 1_001).unwrap();
        assert_eq!(ranges.assign(1.into(), now), Some((1_001, 3_000)));
    }

    #[test]
    fn nothing_to_do_past_the_last_checkpoint() {
        assert!(Ranges::new(checkpoints(3), 3_001).is_none());
        assert!(Ranges::new(checkpoints(3), 3_000).is_some());
    }

    #[test]
    fn a_peer_downloads_a_few_ranges_at_once() {
        let now = Instant::now();
        let mut ranges = Ranges::new(checkpoints(40), 1).unwrap();
        for _ in 0..RANGES_PER_PEER {
            assert!(ranges.assign(1.into(), now).is_some());
        }
        assert_eq!(ranges.assign(1.into(), now), None);
        assert!(ranges.assign(2.into(), now).is_some());
    }

    #[test]
    fn a_range_that_links_its_checkpoints_is_accepted() {
        let now = Instant::now();
        let mut ranges = Ranges::new(checkpoints(3), 1).unwrap();
        let (start, stop) = ranges.assign(1.into(), now).unwrap();
        assert_eq!((start, stop), (0, 1_000));
        // The filter header before the genesis block is zero.
        let check = ranges.receive(
            1.into(),
            start,
            stop,
            FilterHeader::all_zeros(),
            header(1_000),
        );
        assert_eq!(check, RangeCheck::Accepted);
        let (start, stop) = ranges.assign(1.into(), now).unwrap();
        assert_eq!((start, stop), (1_001, 3_000));
        let check = ranges.receive(1.into(), start, stop, header(1_000), header(3_000));
        assert_eq!(check, RangeCheck::Accepted);
        assert!(ranges.is_done());
    }

    #[test]
    fn a_range_that_does_not_link_is_invalid_and_goes_back_to_the_pool() {
        let now = Instant::now();
        let mut ranges = Ranges::new(checkpoints(4), 2_001).unwrap();
        let (start, stop) = ranges.assign(1.into(), now).unwrap();
        assert_eq!(
            ranges.receive(1.into(), start, stop, header(2_000), header(9)),
            RangeCheck::Invalid
        );
        assert_eq!(
            ranges.receive(1.into(), start, stop, header(7), header(4_000)),
            RangeCheck::Unrequested
        );
        assert_eq!(ranges.assign(2.into(), now), Some((start, stop)));
        assert_eq!(
            ranges.receive(2.into(), start, stop, header(2_000), header(4_000)),
            RangeCheck::Accepted
        );
    }

    #[test]
    fn ranges_nobody_asked_for_are_ignored() {
        let now = Instant::now();
        let mut ranges = Ranges::new(checkpoints(6), 1_001).unwrap();
        let (start, stop) = ranges.assign(1.into(), now).unwrap();
        assert_eq!(
            ranges.receive(2.into(), start, stop, header(1_000), header(3_000)),
            RangeCheck::Unrequested
        );
        assert_eq!(
            ranges.receive(1.into(), 3_001, 5_000, header(3_000), header(5_000)),
            RangeCheck::Unrequested
        );
    }

    #[test]
    fn an_idle_peer_helps_with_a_slow_range() {
        let now = Instant::now();
        let mut ranges = Ranges::new(checkpoints(3), 1_001).unwrap();
        ranges.assign(1.into(), now).unwrap();
        assert_eq!(ranges.assign(2.into(), now + HELP_AFTER / 2), None);
        assert_eq!(
            ranges.assign(2.into(), now + HELP_AFTER),
            Some((1_001, 3_000))
        );
        // Whoever answers first wins; the other answer is ignored.
        assert_eq!(
            ranges.receive(2.into(), 1_001, 3_000, header(1_000), header(3_000)),
            RangeCheck::Accepted
        );
        assert_eq!(
            ranges.receive(1.into(), 1_001, 3_000, header(1_000), header(3_000)),
            RangeCheck::Unrequested
        );
    }

    #[test]
    fn the_ranges_of_a_gone_peer_go_to_another_one() {
        let now = Instant::now();
        let mut ranges = Ranges::new(checkpoints(4), 1).unwrap();
        let first = ranges.assign(1.into(), now).unwrap();
        ranges.forget_peer(1.into());
        assert_eq!(ranges.assign(2.into(), now), Some(first));
    }
}

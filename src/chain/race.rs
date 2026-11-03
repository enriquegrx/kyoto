//! A race between peers for the compact filters of a long sync.
//!
//! The first batches go to every connected peer as a trial: each peer is timed over
//! [`TRIAL_BATCHES`] batches, or until [`TRIAL_TIMEOUT`]. While fewer than [`RACE_PEERS`]
//! peers were tried, measured peers other than the fastest are disconnected to make room for
//! new ones. Once enough peers were tried, or after [`RACE_TIMEOUT`], the race settles: the
//! fastest connected peer downloads every remaining filter on its own, and the others are kept
//! as backups, ranked from fastest to slowest. A principal that slows to half the speed it was
//! chosen at, with no faster backup connected, reopens the race, at most once per
//! [`REOPEN_AFTER`]. A principal that disconnects leaves the ranking: the best backup takes over,
//! or is dialed again, and with no measured peer left the race starts over.
use std::collections::HashMap;
use std::time::{Duration, Instant};

use bitcoin::p2p::address::AddrV2;

use crate::network::PeerId;

/// Peers to try before settling.
pub(crate) const RACE_PEERS: usize = 6;
/// Batches a peer downloads in its trial.
pub(crate) const TRIAL_BATCHES: u32 = 2;
/// A trial ends after this long, finished or not.
pub(crate) const TRIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// The race settles after this long, even with fewer peers tried.
pub(crate) const RACE_TIMEOUT: Duration = Duration::from_secs(60);
/// The principal is replaced by a backup that was this many times faster in its trial.
pub(crate) const SWAP_FACTOR: f64 = 2.0;
/// A principal slower than this share of the speed it was chosen at reopens the race.
pub(crate) const REOPEN_BELOW: f64 = 0.5;
/// The race reopens at most once in this long.
pub(crate) const REOPEN_AFTER: Duration = Duration::from_secs(120);
// Weight of the newest batch in the principal's moving average.
const WEIGHT: f64 = 0.3;

/// A peer's address and port.
pub(crate) type Address = (AddrV2, u16);

/// A peer whose speed was measured.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Measured {
    pub(crate) peer: PeerId,
    pub(crate) address: Address,
    pub(crate) filters_per_second: f64,
    pub(crate) connected: bool,
}

/// What the node should do after a change in the race.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Outcome {
    /// Disconnect a measured peer to make room for a new one.
    Drop(Measured),
    /// The race is over.
    Settled {
        principal: Measured,
        backups: Vec<Measured>,
    },
    /// A backup takes over from the principal.
    Principal(Measured),
    /// The principal slowed down: new peers are tried next to it.
    Reopened(Measured),
    /// No ranked peer is connected: dial this one again.
    Redial(Address),
}

#[derive(Debug)]
struct Trial {
    address: Address,
    started: Instant,
    batches: u32,
    filters: u32,
}

#[derive(Debug, Default)]
pub(crate) struct Race {
    began: Option<Instant>,
    trials: HashMap<PeerId, Trial>,
    // Measured peers, fastest first.
    ranking: Vec<Measured>,
    tried: usize,
    settled: bool,
    principal: Option<PeerId>,
    // Speed of the principal when it was chosen.
    chosen_at: f64,
    reopened: Option<Instant>,
}

impl Race {
    /// May `peer`, which has no batch in flight, be given one?
    pub(crate) fn may_request(&self, peer: PeerId) -> bool {
        if self.settled {
            return self.principal.is_none_or(|principal| principal == peer);
        }
        if self.trials.contains_key(&peer) {
            return true;
        }
        match self.ranking.iter().position(|m| m.peer == peer) {
            // Until the race settles, the fastest measured peer keeps working.
            Some(_) => self.fastest_connected().map(|m| m.peer) == Some(peer),
            // A new peer starts its trial.
            None => true,
        }
    }

    /// `peer` was given a batch. Returns `true` when this starts its trial.
    pub(crate) fn requested(&mut self, peer: PeerId, address: Address, now: Instant) -> bool {
        if self.settled {
            if self.principal.is_none() {
                self.take_over(peer, address);
            }
            return false;
        }
        if self.trials.contains_key(&peer) || self.ranking.iter().any(|m| m.peer == peer) {
            return false;
        }
        self.began.get_or_insert(now);
        self.tried += 1;
        self.trials.insert(
            peer,
            Trial {
                address,
                started: now,
                batches: 0,
                filters: 0,
            },
        );
        true
    }

    /// `peer` finished a batch of `filters`. `elapsed` is how long the batch took.
    pub(crate) fn batch_done(
        &mut self,
        peer: PeerId,
        filters: u32,
        elapsed: Duration,
        now: Instant,
    ) -> Vec<Outcome> {
        if let Some(trial) = self.trials.get_mut(&peer) {
            trial.batches += 1;
            if trial.batches >= TRIAL_BATCHES {
                return self.measure(peer, now);
            }
            return Vec::new();
        }
        if !self.settled || self.principal != Some(peer) {
            return Vec::new();
        }
        let rate = filters as f64 / elapsed.as_secs_f64().max(0.001);
        let Some(entry) = self.ranking.iter_mut().find(|m| m.peer == peer) else {
            return Vec::new();
        };
        entry.filters_per_second = WEIGHT * rate + (1.0 - WEIGHT) * entry.filters_per_second;
        let current = entry.filters_per_second;
        let backup = self
            .ranking
            .iter()
            .filter(|m| m.connected && m.peer != peer)
            .max_by(|a, b| a.filters_per_second.total_cmp(&b.filters_per_second));
        match backup {
            Some(backup) if backup.filters_per_second > current * SWAP_FACTOR => {
                let backup = backup.clone();
                self.principal = Some(backup.peer);
                self.chosen_at = backup.filters_per_second;
                self.sort();
                vec![Outcome::Principal(backup)]
            }
            None if current < self.chosen_at * REOPEN_BELOW
                && self
                    .reopened
                    .is_none_or(|at| now.duration_since(at) >= REOPEN_AFTER) =>
            {
                self.reopen(peer, now)
            }
            _ => Vec::new(),
        }
    }

    /// `peer` delivered `count` filters. A trial counts filters as they arrive, so one that runs
    /// out of time is measured by what it served, not only by its finished batches.
    pub(crate) fn filters_received(&mut self, peer: PeerId, count: u32) {
        if let Some(trial) = self.trials.get_mut(&peer) {
            trial.filters += count;
        }
    }

    /// End trials that ran out of time and settle the race when it is over.
    pub(crate) fn tick(&mut self, now: Instant) -> Vec<Outcome> {
        let late: Vec<PeerId> = self
            .trials
            .iter()
            .filter(|(_, trial)| now.duration_since(trial.started) >= TRIAL_TIMEOUT)
            .map(|(peer, _)| *peer)
            .collect();
        let mut outcomes = Vec::new();
        for peer in late {
            outcomes.extend(self.measure(peer, now));
        }
        outcomes.extend(self.settle_if_over(now));
        outcomes
    }

    /// `peer` disconnected.
    pub(crate) fn forget(&mut self, peer: PeerId, now: Instant) -> Vec<Outcome> {
        self.trials.remove(&peer);
        if let Some(entry) = self.ranking.iter_mut().find(|m| m.peer == peer) {
            entry.connected = false;
        }
        if !self.settled || self.principal != Some(peer) {
            return Vec::new();
        }
        // A principal that left is not dialed again: one that keeps dropping the connection
        // would otherwise be dialed back after every drop.
        self.ranking.retain(|m| m.peer != peer);
        match self.fastest_connected().cloned() {
            Some(next) => {
                self.principal = Some(next.peer);
                vec![Outcome::Principal(next)]
            }
            None => {
                // The next peer that asks for filters takes over.
                self.principal = None;
                match self.ranking.first() {
                    Some(best) => vec![Outcome::Redial(best.address.clone())],
                    // Every measured peer is gone: try new ones.
                    None => self.reopen(peer, now),
                }
            }
        }
    }

    // `peer` asks for filters with no principal, and takes over. A ranked peer dialed again
    // comes back under a new id: its entry follows it, so its speed is still tracked.
    fn take_over(&mut self, peer: PeerId, address: Address) {
        self.principal = Some(peer);
        match self.ranking.iter_mut().find(|m| m.address == address) {
            Some(entry) => {
                entry.peer = peer;
                entry.connected = true;
                self.chosen_at = entry.filters_per_second;
            }
            None => {
                self.ranking.push(Measured {
                    peer,
                    address,
                    filters_per_second: self.chosen_at,
                    connected: true,
                });
                self.sort();
            }
        }
    }

    /// Does the race need another peer to try? With a single required connection the node keeps
    /// one more while this holds, so candidates are tried one at a time next to the fastest.
    pub(crate) fn wants_candidate(&self) -> bool {
        self.began.is_some() && !self.settled && self.tried < RACE_PEERS
    }

    /// The principal, once the race settled.
    pub(crate) fn principal(&self) -> Option<PeerId> {
        self.principal
    }

    // Race again from `principal`, which keeps downloading while new peers are tried.
    fn reopen(&mut self, principal: PeerId, now: Instant) -> Vec<Outcome> {
        self.settled = false;
        self.principal = None;
        self.began = Some(now);
        self.reopened = Some(now);
        self.tried = 0;
        self.trials.clear();
        self.ranking.retain(|m| m.connected);
        self.sort();
        match self.ranking.iter().find(|m| m.peer == principal) {
            Some(measured) => vec![Outcome::Reopened(measured.clone())],
            None => Vec::new(),
        }
    }

    fn measure(&mut self, peer: PeerId, now: Instant) -> Vec<Outcome> {
        let Some(trial) = self.trials.remove(&peer) else {
            return Vec::new();
        };
        let elapsed = now.duration_since(trial.started).as_secs_f64().max(0.001);
        self.ranking.push(Measured {
            peer,
            address: trial.address,
            filters_per_second: trial.filters as f64 / elapsed,
            connected: true,
        });
        self.sort();
        let mut outcomes = Vec::new();
        if self.tried < RACE_PEERS {
            // Make room for new peers: only the fastest measured peer stays.
            let fastest = self.fastest_connected().map(|m| m.peer);
            for entry in self.ranking.iter_mut() {
                if entry.connected && Some(entry.peer) != fastest {
                    entry.connected = false;
                    outcomes.push(Outcome::Drop(entry.clone()));
                }
            }
        }
        outcomes.extend(self.settle_if_over(now));
        outcomes
    }

    fn settle_if_over(&mut self, now: Instant) -> Vec<Outcome> {
        let Some(began) = self.began else {
            return Vec::new();
        };
        if self.settled || !self.trials.is_empty() {
            return Vec::new();
        }
        if self.tried < RACE_PEERS && now.duration_since(began) < RACE_TIMEOUT {
            return Vec::new();
        }
        let Some(principal) = self.fastest_connected().cloned() else {
            return Vec::new();
        };
        self.settled = true;
        self.principal = Some(principal.peer);
        self.chosen_at = principal.filters_per_second;
        let backups = self
            .ranking
            .iter()
            .filter(|m| m.peer != principal.peer)
            .cloned()
            .collect();
        vec![Outcome::Settled { principal, backups }]
    }

    fn fastest_connected(&self) -> Option<&Measured> {
        self.ranking.iter().find(|m| m.connected)
    }

    fn sort(&mut self) {
        self.ranking
            .sort_by(|a, b| b.filters_per_second.total_cmp(&a.filters_per_second));
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn address(n: u8) -> Address {
        (AddrV2::Ipv4(Ipv4Addr::new(10, 0, 0, n)), 8333)
    }

    // Start `peer`'s trial at `at` and finish it after `secs`, 1,000 filters per batch.
    fn trial(race: &mut Race, peer: u32, at: Instant, secs: u64) -> Vec<Outcome> {
        assert!(race.requested(peer.into(), address(peer as u8), at));
        let mut outcomes = Vec::new();
        for _ in 0..TRIAL_BATCHES {
            race.filters_received(peer.into(), 1000);
            outcomes = race.batch_done(
                peer.into(),
                1000,
                Duration::from_secs(secs),
                at + Duration::from_secs(secs),
            );
        }
        outcomes
    }

    fn dropped(outcomes: &[Outcome]) -> Vec<PeerId> {
        outcomes
            .iter()
            .filter_map(|o| match o {
                Outcome::Drop(m) => Some(m.peer),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_trial_measures_filters_per_second() {
        let mut race = Race::default();
        let now = Instant::now();
        trial(&mut race, 1, now, 4);
        // 2,000 filters in 4 seconds.
        assert_eq!(race.ranking[0].filters_per_second, 500.0);
    }

    #[test]
    fn slower_measured_peers_make_room_for_new_ones() {
        let mut race = Race::default();
        let now = Instant::now();
        trial(&mut race, 1, now, 2);
        let outcomes = trial(&mut race, 2, now, 8);
        assert_eq!(dropped(&outcomes), vec![PeerId::from(2)]);
        // The fastest keeps working, the dropped one gets nothing more.
        assert!(race.may_request(1.into()));
        assert!(!race.may_request(2.into()));
        // A faster newcomer pushes out the previous fastest.
        let outcomes = trial(&mut race, 3, now, 1);
        assert_eq!(dropped(&outcomes), vec![PeerId::from(1)]);
    }

    #[test]
    fn the_race_settles_after_six_peers_with_backups_ranked() {
        let mut race = Race::default();
        let now = Instant::now();
        let secs = [5, 3, 9, 1, 7, 2];
        let mut outcomes = Vec::new();
        for (i, s) in secs.iter().enumerate() {
            outcomes = trial(&mut race, i as u32 + 1, now, *s);
        }
        let Some(Outcome::Settled { principal, backups }) = outcomes.last() else {
            panic!("not settled: {outcomes:?}");
        };
        assert_eq!(principal.peer, PeerId::from(4));
        let order: Vec<PeerId> = backups.iter().map(|m| m.peer).collect();
        assert_eq!(order, [6, 2, 1, 5, 3].map(PeerId::from).to_vec());
        assert_eq!(race.principal(), Some(4.into()));
        assert!(race.may_request(4.into()));
        assert!(!race.may_request(6.into()));
    }

    #[test]
    fn a_trial_that_takes_too_long_ends_with_what_it_served() {
        let mut race = Race::default();
        let now = Instant::now();
        race.requested(1.into(), address(1), now);
        race.filters_received(1.into(), 1000);
        race.batch_done(1.into(), 1000, Duration::from_secs(14), now + Duration::from_secs(14));
        assert!(race.tick(now + TRIAL_TIMEOUT - Duration::from_secs(1)).is_empty());
        race.tick(now + TRIAL_TIMEOUT);
        assert!(race.trials.is_empty());
        assert_eq!(race.ranking[0].filters_per_second, 1000.0 / 15.0);
    }

    #[test]
    fn a_trial_without_a_finished_batch_counts_the_filters_it_served() {
        let mut race = Race::default();
        let now = Instant::now();
        race.requested(1.into(), address(1), now);
        race.filters_received(1.into(), 600);
        race.tick(now + TRIAL_TIMEOUT);
        assert_eq!(race.ranking[0].filters_per_second, 600.0 / 15.0);
    }

    #[test]
    fn the_race_settles_after_its_timeout_with_fewer_peers() {
        let mut race = Race::default();
        let now = Instant::now();
        trial(&mut race, 1, now, 2);
        assert!(race.tick(now + RACE_TIMEOUT - Duration::from_secs(1)).is_empty());
        let outcomes = race.tick(now + RACE_TIMEOUT);
        assert!(matches!(outcomes.as_slice(), [Outcome::Settled { principal, .. }] if principal.peer == 1.into()));
    }

    #[test]
    fn the_race_wants_one_new_candidate_until_enough_peers_were_tried() {
        let mut race = Race::default();
        let now = Instant::now();
        // Nothing to try before the first batch.
        assert!(!race.wants_candidate());
        trial(&mut race, 1, now, 2);
        assert!(race.wants_candidate());
        for peer in 2..RACE_PEERS as u32 {
            trial(&mut race, peer, now, 9);
            assert!(race.wants_candidate());
        }
        trial(&mut race, RACE_PEERS as u32, now, 9);
        assert!(!race.wants_candidate());
    }

    #[test]
    fn the_race_waits_for_running_trials() {
        let mut race = Race::default();
        let now = Instant::now();
        trial(&mut race, 1, now, 2);
        race.requested(2.into(), address(2), now + RACE_TIMEOUT);
        assert!(race.tick(now + RACE_TIMEOUT).is_empty());
    }

    fn settled_race() -> Race {
        let mut race = Race::default();
        let now = Instant::now();
        for (i, s) in [9, 9, 9].iter().enumerate() {
            trial(&mut race, i as u32 + 1, now, *s);
        }
        // Peers 4, 5 and 6 run their trials at once, as three connections do, so they are all
        // still connected when the sixth trial ends.
        for peer in 4..=6 {
            race.requested(peer.into(), address(peer as u8), now);
        }
        for (peer, s) in [(4, 1), (5, 2), (6, 4)] {
            for _ in 0..TRIAL_BATCHES {
                race.filters_received(peer.into(), 1000);
                race.batch_done(
                    peer.into(),
                    1000,
                    Duration::from_secs(s),
                    now + Duration::from_secs(s),
                );
            }
        }
        assert_eq!(race.principal(), Some(4.into()));
        race
    }

    #[test]
    fn the_next_backup_takes_over_when_the_principal_leaves() {
        let mut race = settled_race();
        let outcomes = race.forget(4.into(), Instant::now());
        assert!(matches!(outcomes.as_slice(), [Outcome::Principal(m)] if m.peer == 5.into()));
        assert!(race.may_request(5.into()));
    }

    #[test]
    fn a_backup_takes_over_from_a_principal_that_slowed_down() {
        let mut race = settled_race();
        let now = Instant::now();
        // Peer 4 measured 2,000/s and peer 5 1,000/s. A few slow batches bring 4 below 500/s.
        let mut outcomes = Vec::new();
        for _ in 0..10 {
            outcomes = race.batch_done(4.into(), 1000, Duration::from_secs(20), now);
            if !outcomes.is_empty() {
                break;
            }
        }
        assert!(matches!(outcomes.as_slice(), [Outcome::Principal(m)] if m.peer == 5.into()));
        assert_eq!(race.principal(), Some(5.into()));
    }

    // A race settled on peer 1 alone, as with a single required connection: the others were
    // dropped to make room, so no backup is connected.
    fn settled_alone() -> (Race, Instant) {
        let mut race = Race::default();
        let now = Instant::now();
        for (i, s) in [1, 2, 2, 2, 2, 2].iter().enumerate() {
            trial(&mut race, i as u32 + 1, now, *s);
        }
        // The last peer tried stays as a backup until it leaves.
        race.forget(6.into(), Instant::now());
        assert_eq!(race.principal(), Some(1.into()));
        assert!(!race.wants_candidate());
        (race, now)
    }

    #[test]
    fn a_principal_that_slows_to_half_its_speed_with_no_backup_reopens_the_race() {
        let (mut race, now) = settled_alone();
        // Peer 1 measured 2,000/s; batches at 100/s bring its average below 1,000/s.
        let mut outcomes = Vec::new();
        for _ in 0..10 {
            outcomes = race.batch_done(1.into(), 1000, Duration::from_secs(10), now);
            if !outcomes.is_empty() {
                break;
            }
        }
        assert!(matches!(outcomes.as_slice(), [Outcome::Reopened(m)] if m.peer == 1.into()));
        // New candidates are tried next to it, and it keeps downloading meanwhile.
        assert!(race.wants_candidate());
        assert!(race.may_request(1.into()));
        assert!(race.may_request(9.into()));
        // A faster candidate wins the new race.
        let outcomes = trial(&mut race, 9, now, 1);
        assert_eq!(dropped(&outcomes), vec![PeerId::from(1)]);
        for peer in 10..=14 {
            trial(&mut race, peer, now, 4);
        }
        assert_eq!(race.principal(), Some(9.into()));
    }

    #[test]
    fn a_reopened_race_waits_before_reopening_again() {
        let (mut race, now) = settled_alone();
        let slow = |race: &mut Race, at: Instant| {
            (0..10)
                .flat_map(|_| race.batch_done(1.into(), 1000, Duration::from_secs(10), at))
                .collect::<Vec<_>>()
        };
        assert_eq!(slow(&mut race, now).len(), 1);
        // Nothing beat peer 1: the race settles on it again after its timeout.
        assert!(matches!(
            race.tick(now + RACE_TIMEOUT).as_slice(),
            [Outcome::Settled { principal, .. }] if principal.peer == 1.into()
        ));
        assert!(slow(&mut race, now + RACE_TIMEOUT).is_empty());
        assert_eq!(slow(&mut race, now + REOPEN_AFTER).len(), 1);
    }

    #[test]
    fn with_no_backup_connected_the_best_one_is_dialed_again() {
        let mut race = settled_race();
        race.forget(1.into(), Instant::now());
        race.forget(5.into(), Instant::now());
        race.forget(6.into(), Instant::now());
        let outcomes = race.forget(4.into(), Instant::now());
        // Peer 4 itself just left; the best of the rest is peer 5.
        assert_eq!(outcomes, vec![Outcome::Redial(address(5))]);
        // Meanwhile any peer that asks becomes the principal.
        assert!(race.may_request(9.into()));
        race.requested(9.into(), address(9), Instant::now());
        assert_eq!(race.principal(), Some(9.into()));
    }

    // Settled on peer 4 with every backup disconnected; peer 4 then left and peer 5 was dialed
    // again. It connected as peer 9 and took over.
    fn redialed_principal() -> Race {
        let mut race = settled_race();
        let now = Instant::now();
        for peer in [1, 5, 6] {
            race.forget(peer.into(), now);
        }
        assert_eq!(race.forget(4.into(), now), vec![Outcome::Redial(address(5))]);
        race.requested(9.into(), address(5), now);
        assert_eq!(race.principal(), Some(9.into()));
        race
    }

    #[test]
    fn a_principal_that_leaves_is_not_dialed_again() {
        let mut race = redialed_principal();
        // Peer 5, back as peer 9, leaves too: neither it nor peer 4 is dialed again.
        let outcomes = race.forget(9.into(), Instant::now());
        assert_eq!(outcomes, vec![Outcome::Redial(address(6))]);
    }

    #[test]
    fn a_principal_dialed_again_is_measured() {
        let mut race = redialed_principal();
        let now = Instant::now();
        // Peer 5 measured 1,000/s; batches at 100/s bring its average below 500/s.
        let outcomes: Vec<Outcome> = (0..10)
            .flat_map(|_| race.batch_done(9.into(), 1000, Duration::from_secs(10), now))
            .collect();
        assert!(matches!(outcomes.as_slice(), [Outcome::Reopened(m)] if m.peer == 9.into()));
    }

    #[test]
    fn with_no_ranked_peer_left_the_race_reopens() {
        let mut race = Race::default();
        let now = Instant::now();
        trial(&mut race, 1, now, 2);
        race.tick(now + RACE_TIMEOUT);
        assert_eq!(race.principal(), Some(1.into()));
        assert!(race.forget(1.into(), now + RACE_TIMEOUT).is_empty());
        // New peers are tried, and the first that asks for filters starts its trial.
        assert!(race.wants_candidate());
        assert!(race.may_request(9.into()));
        assert!(race.requested(9.into(), address(9), now + RACE_TIMEOUT));
    }
}

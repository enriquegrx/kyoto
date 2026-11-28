extern crate alloc;
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
    time::Instant,
};

use bitcoin::{
    block::Header,
    p2p::message_filter::{CFCheckpt, CFHeaders, CFilter, GetCFCheckpt, GetCFHeaders, GetCFilters},
    BlockHash, Network,
};

use super::{
    batches::{FilterBatches, Received},
    cf_ranges::{
        CheckpointVotes, RangeCheck, Ranges, Vote, CHECKPOINT_INTERVAL, CHECKPOINT_TIMEOUT,
        RANGE_CHECKPOINTS,
    },
    error::{CFHeaderSyncError, CFilterSyncError, HeaderSyncError},
    graph::{AcceptHeaderChanges, BlockTree, HeaderRejection},
    CFHeaderBatch, CFHeaderChanges, ChainState, Filter, FilterCheck, FilterHeaderRequest,
    FilterRequestState, FilterVoter, HeaderSyncEffect, HeaderValidationExt, PeerId,
};
use crate::{chain::BlockHeaderChanges, messages::Event, Dialog, Info};
use crate::{FilterType, IndexedFilter};

const CF_HEADER_BATCH_SIZE: u32 = 1_999;

#[derive(Debug)]
pub(crate) struct Chain {
    pub(crate) header_chain: BlockTree,
    request_state: FilterRequestState,
    filter_batches: FilterBatches,
    cf_plan: CfPlan,
    network: Network,
    dialog: Arc<Dialog>,
    filter_type: FilterType,
}

impl Chain {
    pub(crate) fn new(
        network: Network,
        chain_state: ChainState,
        dialog: Arc<Dialog>,
        quorum_required: u8,
        filter_type: FilterType,
    ) -> Self {
        let header_chain = match chain_state {
            ChainState::Snapshot(headers) => {
                let mut header_iter = headers.into_iter();
                match header_iter.next() {
                    Some(header) => {
                        let mut block_tree = BlockTree::new(header, network);
                        for rest in header_iter {
                            let _ = block_tree.accept_header(rest.header);
                        }
                        block_tree
                    }
                    None => BlockTree::from_genesis(network),
                }
            }
            ChainState::Checkpoint(cp) => BlockTree::new(cp, network),
        };
        Chain {
            header_chain,
            request_state: FilterRequestState::new(quorum_required),
            filter_batches: FilterBatches::default(),
            cf_plan: CfPlan::NotStarted,
            network,
            dialog,
            filter_type,
        }
    }

    // The last ten heights and headers in the chain
    pub(crate) fn last_ten(&self) -> BTreeMap<u32, Header> {
        self.header_chain
            .iter_headers()
            .take(10)
            .map(|index| (index.height, index.header))
            .collect()
    }

    // Sync the chain with headers from a peer, adjusting to reorgs if needed
    pub(crate) fn sync_chain(
        &mut self,
        header_batch: Vec<Header>,
    ) -> Result<HeaderSyncEffect, HeaderSyncError> {
        if header_batch.is_empty() {
            return Ok(HeaderSyncEffect::Empty);
        }
        // If our chain already has the last header in the message there is no new information
        if self.header_chain.contains(
            header_batch
                .last()
                .expect("non-empty check above.")
                .block_hash(),
        ) {
            return Ok(HeaderSyncEffect::Empty);
        }
        // We check first if the peer is sending us nonsense
        self.sanity_check(&header_batch)?;
        let mut reorgs = Vec::new();
        for header in header_batch.into_iter() {
            let changes = self.header_chain.accept_header(header);
            match changes {
                AcceptHeaderChanges::Accepted { connected_at } => {
                    self.dialog
                        .send_event(Event::ChainUpdate(BlockHeaderChanges::Connected(
                            connected_at,
                        )));
                }
                AcceptHeaderChanges::Duplicate => (),
                AcceptHeaderChanges::ExtendedFork { connected_at } => {
                    crate::debug!(format!("Fork created or extended {}", connected_at.height));
                    self.dialog
                        .send_event(Event::ChainUpdate(BlockHeaderChanges::ForkAdded(
                            connected_at,
                        )));
                }
                AcceptHeaderChanges::Reorganization {
                    mut accepted,
                    mut disconnected,
                } => {
                    crate::debug!("Valid reorganization found");
                    accepted.sort();
                    disconnected.sort();
                    reorgs = disconnected
                        .clone()
                        .into_iter()
                        .map(|header| header.block_hash())
                        .collect::<Vec<BlockHash>>();
                    self.clear_compact_filter_queue();
                    // Requested and buffered filters may belong to the disconnected blocks.
                    self.filter_batches.clear();
                    // So may checkpoints and ranges of filter headers.
                    self.cf_plan = CfPlan::NotStarted;
                    let disconnected_event = Event::ChainUpdate(BlockHeaderChanges::Reorganized {
                        accepted,
                        reorganized: disconnected,
                    });
                    self.dialog.send_event(disconnected_event);
                }
                AcceptHeaderChanges::Rejected(rejected_header) => match rejected_header {
                    HeaderRejection::InvalidPow {
                        expected: _,
                        got: _,
                    } => return Err(HeaderSyncError::InvalidBits),
                    HeaderRejection::UnknownPrevHash(_) => {
                        crate::debug!("Unknown prevhash does not link to the current header chain");
                        return Err(HeaderSyncError::FloatingHeaders);
                    }
                },
            }
        }
        if !reorgs.is_empty() {
            return Ok(HeaderSyncEffect::Reorg(reorgs));
        }
        Ok(HeaderSyncEffect::Added)
    }

    // These are invariants in all batches of headers we receive
    fn sanity_check(&mut self, header_batch: &[Header]) -> Result<(), HeaderSyncError> {
        if !header_batch.connected() {
            return Err(HeaderSyncError::HeadersNotConnected);
        }
        if !header_batch.passes_own_pow() {
            return Err(HeaderSyncError::InvalidHeaderWork);
        }
        if !header_batch.bits_adhere_transition_threshold(self.network) {
            return Err(HeaderSyncError::InvalidBits);
        }
        Ok(())
    }

    // Sync the compact filter headers, possibly encountering conflicts
    pub(crate) fn sync_cf_headers(
        &mut self,
        voter: FilterVoter,
        cf_headers: CFHeaders,
    ) -> Result<CFHeaderChanges, CFHeaderSyncError> {
        let batch: CFHeaderBatch = cf_headers.into();
        let request = self
            .request_state
            .last_filter_header_request
            .ok_or(CFHeaderSyncError::UnexpectedCFHeaderMessage)?;
        if let Some(expected) = request.expected_prev_filter_header {
            if expected.ne(batch.prev_header()) {
                // This is an older message and we already have the headers corresponding to this
                // message
                if batch.stop_hash().ne(&request.stop_hash)
                    && self
                        .header_chain
                        .iter_data()
                        .filter_map(|node| node.filter_commitment)
                        .any(|commit| commit.header.eq(batch.prev_header()))
                {
                    return Ok(CFHeaderChanges::AddedToQueue);
                } else {
                    return Err(CFHeaderSyncError::PrevHeaderMismatch);
                }
            }
        }
        if request.stop_hash.ne(&batch.stop_hash()) {
            if self
                .request_state
                .was_recently_requested(&batch.stop_hash())
            {
                return Ok(CFHeaderChanges::AddedToQueue);
            }
            return Err(CFHeaderSyncError::UnrequestedStophash);
        }
        // Check that the start height we requested and the length of the batch are aligned.
        let height_of_stop_hash = self
            .header_chain
            .height_of_hash(batch.stop_hash())
            .ok_or(CFHeaderSyncError::UnknownStophash)?;
        let offset = batch
            .len()
            .checked_sub(1)
            .ok_or(CFHeaderSyncError::EmptyMessage)?;
        let expected_start_height = height_of_stop_hash
            .checked_sub(offset)
            .ok_or(CFHeaderSyncError::HeaderChainIndexOverflow)?;
        if expected_start_height.ne(&request.start_height) {
            return Err(CFHeaderSyncError::StartHeightMisalignment);
        }

        let mut agreeing_peers = match self.request_state.pending_batch.take() {
            Some((agreeing_peers, pending)) => {
                if agreeing_peers.contains(&voter) {
                    self.request_state.pending_batch = Some((agreeing_peers, pending));
                    return Ok(CFHeaderChanges::AddedToQueue);
                }
                if pending.ne(&batch) {
                    return Ok(CFHeaderChanges::Conflict);
                }
                agreeing_peers
            }
            None => Vec::new(),
        };
        agreeing_peers.push(voter);
        if self
            .request_state
            .agreement_state
            .enough_agree(&agreeing_peers)
        {
            self.push_cf_header_batch(batch, request.stop_hash);
            self.dialog
                .send_info(Info::CFHeadersAdded(height_of_stop_hash));
            Ok(CFHeaderChanges::Extended)
        } else {
            self.request_state.pending_batch = Some((agreeing_peers, batch));
            Ok(CFHeaderChanges::AddedToQueue)
        }
    }

    fn push_cf_header_batch(&mut self, mut batch: CFHeaderBatch, stop_hash: BlockHash) {
        // Start from the stop hash and work backwards
        let cf_header_iter = batch.take_inner().into_iter().rev();
        let mut curr = stop_hash;
        for commitment in cf_header_iter {
            self.header_chain.set_commitment(commitment, curr);
            match self.header_chain.header_at_hash(curr) {
                Some(header) => {
                    curr = header.prev_blockhash;
                }
                // This is not expected to happen, as to request this filter header in the first place,
                // this header had to exist in the header chain.
                None => break,
            }
        }
    }

    // We need to make this public for new peers that connect to us throughout syncing the filter headers
    pub(crate) fn next_cf_header_message(&mut self) -> GetCFHeaders {
        let tip = self.header_chain.height();
        let last_synced_block_node = self.header_chain.highest_block_node_where(|node| {
            node.filter_commitment.is_some() || node.cf_header_assumed
        });
        let start_height = match last_synced_block_node {
            Some(node) => (node.height + 1).min(tip),
            None => self.header_chain.lowest_stored_block_height(),
        };
        let prev_header = match last_synced_block_node {
            // There is nothing to check the next batch against after an assumed filter header.
            Some(node) if !node.cf_header_assumed => {
                node.filter_commitment.map(|commitment| commitment.header)
            }
            _ => None,
        };
        let stop_hash = self
            .header_chain
            .block_hash_at_height(start_height + CF_HEADER_BATCH_SIZE)
            .unwrap_or(self.header_chain.tip_hash());
        let request = Some(FilterHeaderRequest {
            expected_prev_filter_header: prev_header,
            start_height,
            stop_hash,
        });
        if self.request_state.last_filter_header_request.ne(&request) {
            self.request_state.pending_batch = None;
        }
        self.request_state.push_stop_hash(stop_hash);
        self.request_state.last_filter_header_request = request;
        GetCFHeaders {
            filter_type: self.filter_type.into(),
            start_height,
            stop_hash,
        }
    }

    // Are the compact filter headers caught up to the header chain
    pub(crate) fn is_cf_headers_synced(&self) -> bool {
        self.header_chain.filter_headers_synced()
    }

    // Handle a new filter from `peer`. Filters arriving ahead of the next height to deliver
    // wait in a buffer, so they are delivered in height order.
    pub(crate) fn sync_filter(
        &mut self,
        peer: PeerId,
        filter_message: CFilter,
    ) -> Result<FilterCheck, CFilterSyncError> {
        let filter = Filter::new(filter_message.filter, filter_message.block_hash);
        let expected_filter_hash = self
            .header_chain
            .filter_commitment(filter_message.block_hash);
        // Disallow any filter that we do not have a block hash for
        match expected_filter_hash {
            Some(ref_hash) => {
                if filter.filter_hash().ne(&ref_hash.filter_hash) {
                    return Err(CFilterSyncError::MisalignedFilterHash);
                }
            }
            None => {
                return Err(CFilterSyncError::UnknownFilterHash);
            }
        }
        let Some(height) = self
            .header_chain
            .height_of_hash_canonical_only(filter_message.block_hash)
        else {
            return Ok(FilterCheck {
                was_last_in_batch: false,
            });
        };
        let header = self
            .header_chain
            .header_at_hash(filter_message.block_hash)
            .ok_or(CFilterSyncError::UnknownFilterHash)?;
        let was_last_in_batch = match self.filter_batches.receive(peer, height) {
            Received::Unrequested | Received::Replayed => {
                return Ok(FilterCheck {
                    was_last_in_batch: false,
                })
            }
            Received::OutOfOrder => return Err(CFilterSyncError::OutOfOrderFilter),
            Received::InOrder { last } => last,
        };
        self.filter_batches.note_filter_size(filter.size());
        // Another peer may have sent this filter already.
        if self
            .header_chain
            .is_filter_checked(&filter_message.block_hash)
            || self.filter_batches.is_buffered(height)
        {
            return Ok(FilterCheck { was_last_in_batch });
        }
        if height != self.next_filter_to_deliver() {
            self.filter_batches.buffer(height, header, filter);
            return Ok(FilterCheck { was_last_in_batch });
        }
        self.deliver_filter(height, header, filter);
        let mut next = height + 1;
        while let Some((header, filter)) = self.filter_batches.take(next) {
            self.deliver_filter(next, header, filter);
            next += 1;
        }
        Ok(FilterCheck { was_last_in_batch })
    }

    fn deliver_filter(&mut self, height: u32, header: Header, filter: Filter) {
        let block_hash = filter.block_hash();
        let indexed_filter = IndexedFilter::new(height, header, filter);
        self.dialog.send_event(Event::IndexedFilter(indexed_filter));
        self.header_chain.check_filter(block_hash);
        self.dialog.send_info(Info::FilterAdded(height));
    }

    // The lowest height whose filter has not been delivered.
    fn next_filter_to_deliver(&self) -> u32 {
        match self
            .header_chain
            .highest_block_node_where(|node| node.filter_checked)
        {
            Some(node) => node.height + 1,
            None => self.header_chain.lowest_stored_block_height(),
        }
    }

    // The next filters `peer` should request, if any. A peer that is already working on a
    // batch gets the same batch again.
    pub(crate) fn next_filter_message(&mut self, peer: PeerId) -> Option<GetCFilters> {
        let next = self.next_filter_to_deliver();
        // Only filters with a known filter header can be checked: a new block waiting for its
        // filter header does not hold up the filters below it.
        let tip = self.last_contiguous_cf_header()?;
        let header_chain = &self.header_chain;
        let batch = self.filter_batches.assign(
            peer,
            next,
            tip,
            self.dialog.filter_event_slots(),
            |height| header_chain.block_hash_at_height(height),
        )?;
        Some(GetCFilters {
            filter_type: self.filter_type.into(),
            start_height: batch.start,
            stop_hash: batch.stop_hash,
        })
    }

    // Is `peer` downloading a batch of filters?
    pub(crate) fn is_requesting_filters(&self, peer: PeerId) -> bool {
        self.filter_batches.batch_of(peer).is_some()
    }

    // How many filters are in the batch `peer` is downloading.
    pub(crate) fn filter_batch_len(&self, peer: PeerId) -> Option<u32> {
        self.filter_batches
            .batch_of(peer)
            .map(|batch| batch.stop - batch.start + 1)
    }

    // Release the filters a disconnected peer was downloading.
    pub(crate) fn forget_filter_peer(&mut self, peer: PeerId) {
        self.filter_batches.forget_peer(peer);
    }

    // Are we synced with filters
    pub(crate) fn is_filters_synced(&self) -> bool {
        self.header_chain.filters_synced()
    }

    // Reset the compact filter queue because we received a new block
    pub(crate) fn clear_compact_filter_queue(&mut self) {
        self.request_state.last_filter_header_request = None;
        self.request_state.pending_batch = None;
    }

    // Clear the filter header cache to rescan the filters for new scripts.
    pub(crate) fn clear_filters(&mut self) {
        self.clear_compact_filter_queue();
        self.header_chain.reset_filter_state();
        self.filter_batches.clear();
        self.cf_plan = CfPlan::NotStarted;
    }

    // The requests `peer` should send next for filter headers, by checkpoints. Empty once the
    // headers are synced one batch at a time (see `next_cf_header_message`).
    pub(crate) fn cf_header_requests(
        &mut self,
        peer: PeerId,
        now: Instant,
    ) -> Vec<CfHeaderRequest> {
        if self.is_cf_headers_synced() {
            return Vec::new();
        }
        if matches!(self.cf_plan, CfPlan::NotStarted) {
            self.cf_plan = self.start_cf_plan(now);
        }
        let filter_type: u8 = self.filter_type.into();
        match &mut self.cf_plan {
            CfPlan::NotStarted | CfPlan::Sequential { .. } => Vec::new(),
            CfPlan::Checkpoints {
                stop_hash,
                asked,
                since,
                ..
            } => {
                if now.duration_since(*since) >= CHECKPOINT_TIMEOUT {
                    self.dialog
                        .send_warning(crate::Warning::UnexpectedSyncError {
                            warning: "Peers did not agree on filter checkpoints in time".into(),
                        });
                    self.cf_plan = CfPlan::Sequential { started: false };
                    return Vec::new();
                }
                if !asked.insert(peer) {
                    return Vec::new();
                }
                vec![CfHeaderRequest::Checkpoints(GetCFCheckpt {
                    filter_type,
                    stop_hash: *stop_hash,
                })]
            }
            CfPlan::Ranges(ranges) => {
                let mut requests = Vec::new();
                while let Some((start, stop)) = ranges.assign(peer, now) {
                    let Some(stop_hash) = self.header_chain.block_hash_at_height(stop) else {
                        break;
                    };
                    requests.push(CfHeaderRequest::Headers(GetCFHeaders {
                        filter_type,
                        start_height: start,
                        stop_hash,
                    }));
                }
                requests
            }
        }
    }

    // Whether the batch-at-a-time sync of filter headers should start now. True once.
    pub(crate) fn take_sequential_start(&mut self) -> bool {
        match &mut self.cf_plan {
            CfPlan::Sequential { started } if !*started => {
                *started = true;
                !self.is_cf_headers_synced()
            }
            _ => false,
        }
    }

    // Filter headers are being synced one batch at a time.
    pub(crate) fn cf_sequential_running(&self) -> bool {
        matches!(self.cf_plan, CfPlan::Sequential { started: true })
    }

    // Filter headers come by checkpoints and ranges rather than one batch at a time.
    pub(crate) fn uses_cf_ranges(&self) -> bool {
        matches!(self.cf_plan, CfPlan::Checkpoints { .. } | CfPlan::Ranges(_))
    }

    fn start_cf_plan(&self, now: Instant) -> CfPlan {
        let Some(first) = self.lowest_height_missing_cf_header() else {
            return CfPlan::Sequential { started: false };
        };
        let stop = self.header_chain.height() / CHECKPOINT_INTERVAL * CHECKPOINT_INTERVAL;
        // Too few headers to need ranges.
        if stop < first + RANGE_CHECKPOINTS * CHECKPOINT_INTERVAL {
            return CfPlan::Sequential { started: false };
        }
        match self.header_chain.block_hash_at_height(stop) {
            Some(stop_hash) => CfPlan::Checkpoints {
                stop,
                stop_hash,
                first,
                asked: HashSet::new(),
                votes: CheckpointVotes::new(self.request_state.agreement_state.required()),
                since: now,
            },
            None => CfPlan::Sequential { started: false },
        }
    }

    // The lowest height whose filter header is neither known nor assumed.
    // The highest height with every filter header up to it known. Ranges of filter headers
    // arrive out of order, so there is none while they download; afterwards the headers are
    // contiguous and a binary search finds it without walking the chain.
    fn last_contiguous_cf_header(&self) -> Option<u32> {
        if matches!(self.cf_plan, CfPlan::Checkpoints { .. } | CfPlan::Ranges(_)) {
            return None;
        }
        self.header_chain
            .highest_block_node_where(|node| {
                node.filter_commitment.is_some() || node.cf_header_assumed
            })
            .map(|node| node.height)
    }

    fn lowest_height_missing_cf_header(&self) -> Option<u32> {
        self.header_chain
            .iter_data()
            .filter(|node| node.filter_commitment.is_none() && !node.cf_header_assumed)
            .map(|node| node.height)
            .min()
    }

    // Handle the filter checkpoints of `peer`.
    pub(crate) fn sync_cf_checkpoints(
        &mut self,
        peer: PeerId,
        voter: FilterVoter,
        checkpoints: CFCheckpt,
    ) {
        let CfPlan::Checkpoints {
            stop,
            stop_hash,
            first,
            votes,
            asked,
            ..
        } = &mut self.cf_plan
        else {
            return;
        };
        if !asked.contains(&peer)
            || checkpoints.filter_type != u8::from(self.filter_type)
            || checkpoints.stop_hash != *stop_hash
            || checkpoints.filter_headers.len() as u32 != *stop / CHECKPOINT_INTERVAL
        {
            return;
        }
        match votes.vote(voter, checkpoints.filter_headers) {
            Vote::Waiting => (),
            Vote::Agreed(agreed) => {
                self.cf_plan = match Ranges::new(agreed, *first) {
                    Some(ranges) => CfPlan::Ranges(ranges),
                    None => CfPlan::Sequential { started: false },
                };
            }
            Vote::Conflict => {
                self.dialog
                    .send_warning(crate::Warning::UnexpectedSyncError {
                        warning: "Peers sent different filter checkpoints".into(),
                    });
                self.cf_plan = CfPlan::Sequential { started: false };
            }
        }
    }

    // Handle a range of filter headers from `peer`, requested by checkpoints.
    pub(crate) fn sync_cf_header_range(
        &mut self,
        peer: PeerId,
        cf_headers: CFHeaders,
    ) -> RangeCheck {
        let CfPlan::Ranges(ranges) = &mut self.cf_plan else {
            return RangeCheck::Unrequested;
        };
        let stop_hash = cf_headers.stop_hash;
        let Some(stop) = self.header_chain.height_of_hash(stop_hash) else {
            return RangeCheck::Unrequested;
        };
        let mut batch = CFHeaderBatch::new(cf_headers);
        let (Some(last), Some(start)) = (batch.last_header(), (stop + 1).checked_sub(batch.len()))
        else {
            return RangeCheck::Unrequested;
        };
        let check = ranges.receive(peer, start, stop, *batch.prev_header(), last);
        if check == RangeCheck::Accepted {
            let commitments = batch.take_inner();
            let done = ranges.is_done();
            self.push_cf_header_batch(CFHeaderBatch::from_commitments(commitments), stop_hash);
            self.dialog.send_info(Info::CFHeadersAdded(stop));
            if done {
                // The headers past the last checkpoint are synced one batch at a time.
                self.cf_plan = CfPlan::Sequential { started: false };
            }
        }
        check
    }

    // Release the ranges of filter headers a disconnected peer was downloading.
    pub(crate) fn forget_cf_peer(&mut self, peer: PeerId) {
        if let CfPlan::Ranges(ranges) = &mut self.cf_plan {
            ranges.forget_peer(peer);
        }
    }
}

// How the filter headers are synced.
#[derive(Debug)]
enum CfPlan {
    NotStarted,
    // Asking every peer for checkpoints up to `stop`.
    Checkpoints {
        stop: u32,
        stop_hash: BlockHash,
        // The lowest height that needs a filter header.
        first: u32,
        asked: HashSet<PeerId>,
        votes: CheckpointVotes,
        since: Instant,
    },
    // Downloading ranges between agreed checkpoints.
    Ranges(Ranges),
    // One batch at a time, agreed by every required peer.
    Sequential {
        started: bool,
    },
}

/// A request for filter headers, by checkpoints.
#[derive(Debug, Clone)]
pub(crate) enum CfHeaderRequest {
    Checkpoints(GetCFCheckpt),
    Headers(GetCFHeaders),
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::{fs::File, str::FromStr};

    use bitcoin::hashes::sha256d;
    use bitcoin::hashes::Hash;
    use bitcoin::{
        block::Header,
        consensus::deserialize,
        p2p::message_filter::{CFHeaders, CFilter},
        BlockHash, FilterHash, FilterHeader,
    };
    use bitcoind::serde_json;

    use crate::chain::error::CFilterSyncError;
    use crate::chain::ChainState;
    use crate::FilterType;
    use crate::{
        chain::checkpoints::HashCheckpoint,
        messages::{Event, Info, Warning},
        Dialog,
    };

    use super::{CFHeaderChanges, Chain};

    fn new_regtest(anchor: HashCheckpoint, peers: u8) -> Chain {
        let (info_tx, _) = tokio::sync::mpsc::channel::<Info>(1);
        let (warn_tx, _) = tokio::sync::mpsc::channel::<Warning>(1);
        let (event_tx, _) = tokio::sync::mpsc::unbounded_channel::<Event>();
        Chain::new(
            bitcoin::Network::Regtest,
            ChainState::Checkpoint(anchor),
            Arc::new(Dialog::new(info_tx, warn_tx, event_tx)),
            peers,
            FilterType::Basic,
        )
    }

    fn base_block() -> HashCheckpoint {
        HashCheckpoint::new(
            2496,
            BlockHash::from_str("4b4f478800538b3301b681358f84d870da0f9c4cde63ebd85fa0f273dfb07c6a")
                .unwrap(),
        )
    }

    #[derive(Debug, Clone)]
    struct HexHeader(Header);
    crate::impl_deserialize!(HexHeader, Header);

    #[derive(Debug, Clone)]
    struct HexFilter(Vec<u8>);

    impl<'de> serde::Deserialize<'de> for HexFilter {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = String::deserialize(deserializer)?;
            let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
            Ok(HexFilter(bytes))
        }
    }

    #[derive(Debug, Clone)]
    struct HexPrevHeader(FilterHeader);
    crate::impl_deserialize!(HexPrevHeader, FilterHeader);

    #[derive(Debug, Clone, serde::Deserialize)]
    struct BlockData {
        header: HexHeader,
        filter: HexFilter,
    }

    impl BlockData {
        fn filter_hash(&self) -> FilterHash {
            let hash = sha256d::Hash::hash(&self.filter.0);
            FilterHash::from_raw_hash(hash)
        }
    }

    #[derive(Debug, Clone, serde::Deserialize)]
    struct ChainScenario {
        most_work: Vec<BlockData>,
        stale_chain: Vec<BlockData>,
        prev_header: HexPrevHeader,
    }

    impl ChainScenario {
        fn most_work_headers(&self) -> Vec<Header> {
            self.most_work.iter().map(|data| data.header.0).collect()
        }

        fn n_most_work_headers(&self, n: usize) -> Vec<Header> {
            self.most_work
                .iter()
                .map(|data| data.header.0)
                .take(n)
                .collect()
        }

        fn filters(&self) -> Vec<CFilter> {
            self.most_work
                .iter()
                .map(|data| CFilter {
                    filter_type: 0x00,
                    block_hash: data.header.0.block_hash(),
                    filter: data.filter.0.clone(),
                })
                .collect()
        }

        fn n_most_work_filter_hashes(&self, n: usize) -> Vec<FilterHash> {
            self.most_work
                .iter()
                .take(n)
                .map(|data| data.filter_hash())
                .collect()
        }

        fn last_block_hash(&self) -> BlockHash {
            self.most_work
                .last()
                .map(|data| data.header.0.block_hash())
                .unwrap()
        }

        fn last_block_header(&self) -> Header {
            self.most_work.last().map(|data| data.header.0).unwrap()
        }

        fn prev_header(&self) -> FilterHeader {
            self.prev_header.0
        }
    }

    fn load_scenario() -> ChainScenario {
        let file = File::open("./tests/data/chain_scenario_one.json").unwrap();
        serde_json::from_reader(&file).unwrap()
    }

    #[test]
    fn changing_cfheader_range_discards_votes_for_the_old_request() {
        let scenario = load_scenario();
        let mut chain = new_regtest(base_block(), 2);
        chain.sync_chain(scenario.n_most_work_headers(4)).unwrap();
        let old_request = chain.next_cf_header_message();
        let old_response = CFHeaders {
            filter_type: 0,
            stop_hash: old_request.stop_hash,
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(4),
        };
        assert_eq!(
            chain.sync_cf_headers(1.into(), old_response).unwrap(),
            CFHeaderChanges::AddedToQueue
        );
        chain
            .sync_chain(vec![scenario.last_block_header()])
            .unwrap();
        let request = chain.next_cf_header_message();
        assert_ne!(request.stop_hash, old_request.stop_hash);
        let response = CFHeaders {
            filter_type: 0,
            stop_hash: request.stop_hash,
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        assert_eq!(
            chain.sync_cf_headers(1.into(), response.clone()).unwrap(),
            CFHeaderChanges::AddedToQueue
        );
        assert_eq!(
            chain.sync_cf_headers(2.into(), response).unwrap(),
            CFHeaderChanges::Extended
        );
        assert!(chain.is_cf_headers_synced());
    }

    #[test]
    fn receiving_stop_filter_first_must_not_skip_unreceived_filters() {
        let scenario = load_scenario();
        let mut chain = new_regtest(base_block(), 2);
        chain.sync_chain(scenario.most_work_headers()).unwrap();
        let request = chain.next_cf_header_message();
        let headers = CFHeaders {
            filter_type: 0,
            stop_hash: request.stop_hash,
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        chain.sync_cf_headers(1.into(), headers.clone()).unwrap();
        chain.sync_cf_headers(2.into(), headers).unwrap();
        assert!(chain.is_cf_headers_synced());
        let original = chain.next_filter_message(0.into()).unwrap();

        let stop_filter = scenario.filters().last().unwrap().clone();
        let _ = chain.sync_filter(0.into(), stop_filter);
        assert!(!chain.is_filters_synced());

        let retry = chain.next_filter_message(0.into()).unwrap();
        assert_eq!(
            retry.start_height, original.start_height,
            "a stop-hash response permanently advanced past missing filters"
        );
    }

    #[test]
    fn filters_wait_for_agreement_from_distinct_network_groups() {
        use crate::network::FilterVoter;
        use bitcoin::p2p::address::AddrV2;
        let group = |ip: &str| FilterVoter::group(&AddrV2::Ipv4(ip.parse().unwrap())).unwrap();
        let first = group("192.0.2.1");
        let neighbor = group("192.0.2.2");
        let independent = group("198.51.100.1");
        let mapped =
            FilterVoter::group(&AddrV2::Ipv6("::ffff:192.0.2.9".parse().unwrap())).unwrap();
        let scenario = load_scenario();
        let mut chain = new_regtest(base_block(), 2);
        chain.sync_chain(scenario.most_work_headers()).unwrap();
        let req = chain.next_cf_header_message();
        let headers = CFHeaders {
            filter_type: 0,
            stop_hash: req.stop_hash,
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        for voter in [first, neighbor, mapped] {
            assert_eq!(
                chain.sync_cf_headers(voter, headers.clone()).unwrap(),
                CFHeaderChanges::AddedToQueue
            );
            assert!(!chain.is_cf_headers_synced());
            assert!(chain.next_filter_message(1.into()).is_none());
        }
        assert_eq!(
            chain.sync_cf_headers(independent, headers).unwrap(),
            CFHeaderChanges::Extended
        );
        assert!(chain.next_filter_message(1.into()).is_some());
    }

    #[test]
    fn filters_are_requested_up_to_the_last_filter_header_while_a_new_block_waits_for_its_own() {
        let scenario = load_scenario();
        let mut chain = new_regtest(base_block(), 1);
        let headers = scenario.most_work_headers();
        let (known, new_block) = headers.split_at(headers.len() - 1);
        chain.sync_chain(known.to_vec()).unwrap();
        let request = chain.next_cf_header_message();
        chain
            .sync_cf_headers(
                1.into(),
                CFHeaders {
                    filter_type: 0,
                    stop_hash: request.stop_hash,
                    previous_filter_header: scenario.prev_header(),
                    filter_hashes: scenario.n_most_work_filter_hashes(known.len()),
                },
            )
            .unwrap();
        chain.sync_chain(new_block.to_vec()).unwrap();
        assert!(!chain.is_cf_headers_synced());
        let batch = chain.next_filter_message(0.into()).unwrap();
        assert_eq!(batch.stop_hash, known.last().unwrap().block_hash());
    }

    #[test]
    fn filters_from_a_later_batch_wait_for_the_earlier_one() {
        let scenario = load_scenario();
        let mut chain = new_regtest(base_block(), 1);
        chain.filter_batches = super::FilterBatches::with_batch_size(1);
        let (info_tx, _) = tokio::sync::mpsc::channel::<Info>(10);
        let (warn_tx, _) = tokio::sync::mpsc::channel::<Warning>(10);
        let (event_tx, mut events) = tokio::sync::mpsc::unbounded_channel::<Event>();
        chain.dialog = Arc::new(Dialog::new(info_tx, warn_tx, event_tx));
        chain.sync_chain(scenario.most_work_headers()).unwrap();
        let request = chain.next_cf_header_message();
        chain
            .sync_cf_headers(
                1.into(),
                CFHeaders {
                    filter_type: 0,
                    stop_hash: request.stop_hash,
                    previous_filter_header: scenario.prev_header(),
                    filter_hashes: scenario.n_most_work_filter_hashes(5),
                },
            )
            .unwrap();
        while events.try_recv().is_ok() {}
        let first = chain.next_filter_message(1.into()).unwrap();
        let second = chain.next_filter_message(2.into()).unwrap();
        assert_eq!(second.start_height, first.start_height + 2);
        let filters = scenario.filters();

        // The second peer answers first: nothing is delivered yet.
        assert!(
            !chain
                .sync_filter(2.into(), filters[2].clone())
                .unwrap()
                .was_last_in_batch
        );
        assert!(
            chain
                .sync_filter(2.into(), filters[3].clone())
                .unwrap()
                .was_last_in_batch
        );
        assert!(events.try_recv().is_err());

        chain.sync_filter(1.into(), filters[0].clone()).unwrap();
        assert!(
            chain
                .sync_filter(1.into(), filters[1].clone())
                .unwrap()
                .was_last_in_batch
        );
        let third = chain.next_filter_message(1.into()).unwrap();
        assert_eq!(third.start_height, first.start_height + 4);
        chain.sync_filter(1.into(), filters[4].clone()).unwrap();

        let mut delivered = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let Event::IndexedFilter(filter) = event {
                delivered.push(filter.block_hash());
            }
        }
        let expected: Vec<BlockHash> = scenario
            .most_work_headers()
            .iter()
            .map(|header| header.block_hash())
            .collect();
        assert_eq!(delivered, expected);
        assert!(chain.is_filters_synced());
    }

    #[test]
    fn reissued_filter_request_keeps_in_flight_stop() {
        let scenario = load_scenario();
        let mut chain = new_regtest(base_block(), 1);
        let first_headers = scenario.n_most_work_headers(3);
        chain.sync_chain(first_headers.clone()).unwrap();
        let request = chain.next_cf_header_message();
        chain
            .sync_cf_headers(
                1.into(),
                CFHeaders {
                    filter_type: 0,
                    stop_hash: request.stop_hash,
                    previous_filter_header: scenario.prev_header(),
                    filter_hashes: scenario.n_most_work_filter_hashes(3),
                },
            )
            .unwrap();
        let original = chain.next_filter_message(0.into()).unwrap();
        let mut filters = scenario.filters().into_iter();
        chain
            .sync_filter(0.into(), filters.next().unwrap())
            .unwrap();

        chain.sync_chain(scenario.most_work_headers()).unwrap();
        let previous_filter_header = chain
            .header_chain
            .filter_commitment(first_headers[2].block_hash())
            .unwrap()
            .header;
        let request = chain.next_cf_header_message();
        chain
            .sync_cf_headers(
                1.into(),
                CFHeaders {
                    filter_type: 0,
                    stop_hash: request.stop_hash,
                    previous_filter_header,
                    filter_hashes: scenario.n_most_work_filter_hashes(5)[3..].to_vec(),
                },
            )
            .unwrap();
        let reissued = chain.next_filter_message(0.into()).unwrap();
        assert_eq!(reissued.stop_hash, original.stop_hash);

        assert!(
            !chain
                .sync_filter(0.into(), filters.next().unwrap())
                .unwrap()
                .was_last_in_batch
        );
        assert!(
            chain
                .sync_filter(0.into(), filters.next().unwrap())
                .unwrap()
                .was_last_in_batch
        );
    }

    #[test]
    fn test_stale_filter_replay_ignored() {
        let scenario = load_scenario();
        let mut chain = new_regtest(base_block(), 1);
        let (info_tx, _) = tokio::sync::mpsc::channel::<Info>(1);
        let (warn_tx, _) = tokio::sync::mpsc::channel::<Warning>(1);
        let (event_tx, mut events) = tokio::sync::mpsc::unbounded_channel::<Event>();
        chain.dialog = Arc::new(Dialog::new(info_tx, warn_tx, event_tx));

        let stale = scenario.stale_chain.first().unwrap();
        let stale_hash = stale.header.0.block_hash();
        let mut old_headers = scenario.n_most_work_headers(3);
        old_headers.push(stale.header.0);
        chain.sync_chain(old_headers).unwrap();
        let old_request = chain.next_cf_header_message();
        let mut old_hashes = scenario.n_most_work_filter_hashes(3);
        old_hashes.push(stale.filter_hash());
        chain
            .sync_cf_headers(
                1.into(),
                CFHeaders {
                    filter_type: 0,
                    stop_hash: old_request.stop_hash,
                    previous_filter_header: scenario.prev_header(),
                    filter_hashes: old_hashes,
                },
            )
            .unwrap();

        chain.sync_chain(scenario.most_work_headers()).unwrap();
        let shared_hash = scenario.most_work_headers()[2].block_hash();
        let previous_filter_header = chain
            .header_chain
            .filter_commitment(shared_hash)
            .unwrap()
            .header;
        let new_request = chain.next_cf_header_message();
        chain
            .sync_cf_headers(
                1.into(),
                CFHeaders {
                    filter_type: 0,
                    stop_hash: new_request.stop_hash,
                    previous_filter_header,
                    filter_hashes: scenario.n_most_work_filter_hashes(5)[3..].to_vec(),
                },
            )
            .unwrap();
        chain.next_filter_message(0.into()).unwrap();
        while events.try_recv().is_ok() {}

        let mut filters = scenario.filters().into_iter();
        for filter in filters.by_ref().take(3) {
            chain.sync_filter(0.into(), filter).unwrap();
        }
        let stale_filter = CFilter {
            filter_type: 0,
            block_hash: stale_hash,
            filter: stale.filter.0.clone(),
        };
        assert!(
            !chain
                .sync_filter(0.into(), stale_filter)
                .unwrap()
                .was_last_in_batch
        );
        for filter in filters {
            chain.sync_filter(0.into(), filter).unwrap();
        }

        let mut emitted = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let Event::IndexedFilter(filter) = event {
                emitted.push(filter.block_hash());
            }
        }
        let expected: Vec<BlockHash> = scenario
            .most_work_headers()
            .iter()
            .map(|header| header.block_hash())
            .collect();
        assert_eq!(emitted, expected);
        assert!(chain.is_filters_synced());
    }

    #[test]
    fn compact_filter_quorum_counts_each_peer_only_once() {
        for peer_ids in [[1_u32, 1, 1, 1, 1], [1_u32, 2, 2, 2, 2]] {
            let scenario = load_scenario();
            let mut chain = new_regtest(base_block(), 3);
            chain.sync_chain(scenario.most_work_headers()).unwrap();
            let request = chain.next_cf_header_message();
            let empty_filter_hash = FilterHash::from_raw_hash(sha256d::Hash::hash(&[0]));
            let forged = CFHeaders {
                filter_type: 0,
                stop_hash: request.stop_hash,
                previous_filter_header: scenario.prev_header(),
                filter_hashes: vec![empty_filter_hash; 5],
            };
            for peer_id in peer_ids {
                let result = chain.sync_cf_headers(peer_id.into(), forged.clone());
                assert!(
                    !matches!(result, Ok(CFHeaderChanges::Extended)),
                    "fewer than three distinct peers authenticated forged empty filters"
                );
                assert!(!chain.is_cf_headers_synced());
            }
        }
    }

    #[tokio::test]
    async fn test_fork_includes_old_vals() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 1);
        let chain_scenario = load_scenario();
        let canonical = chain_scenario.most_work;
        let mut canonical_iter = canonical.into_iter();
        let block_1 = canonical_iter.next().unwrap().header.0;
        let block_2 = canonical_iter.next().unwrap().header.0;
        let block_3 = canonical_iter.next().unwrap().header.0;
        let block_4 = chain_scenario
            .stale_chain
            .into_iter()
            .next()
            .unwrap()
            .header
            .0;
        let batch_1 = vec![block_1, block_2, block_3, block_4];
        let new_block_4 = canonical_iter.next().unwrap().header.0;
        let block_5 = canonical_iter.next().unwrap().header.0;
        let batch_2 = vec![block_1, block_2, block_3, new_block_4, block_5];
        let chain_sync = chain.sync_chain(batch_1);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2500);
        let chain_sync = chain.sync_chain(batch_2);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2501);
        let block_iter = chain
            .header_chain
            .iter_headers()
            .map(|header| header.header)
            .collect::<Vec<Header>>();
        assert_eq!(
            block_iter,
            vec![block_5, new_block_4, block_3, block_2, block_1]
        );
    }

    #[tokio::test]
    async fn test_filters_out_of_order() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 1);
        let scenario = load_scenario();
        let header_batch = scenario.most_work_headers();
        let block_5 = scenario.last_block_header();
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2501);
        let filter_hashes = scenario.n_most_work_filter_hashes(5);
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_5.block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes,
        };
        let cf_header_sync_res = chain.sync_cf_headers(0.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        let append_attempt = cf_header_sync_res.unwrap();
        assert_eq!(CFHeaderChanges::Extended, append_attempt);
        assert!(chain.is_cf_headers_synced());
        chain.next_filter_message(0.into()).unwrap();
        let filters = scenario.filters();
        for filter in filters[1..].iter().rev() {
            assert!(matches!(
                chain.sync_filter(0.into(), filter.clone()),
                Err(CFilterSyncError::OutOfOrderFilter)
            ));
        }
        assert!(!chain.is_filters_synced());
        let (last, rest) = filters.split_last().unwrap();
        for filter in rest {
            assert!(
                !chain
                    .sync_filter(0.into(), filter.clone())
                    .unwrap()
                    .was_last_in_batch
            );
        }
        assert!(
            chain
                .sync_filter(0.into(), last.clone())
                .unwrap()
                .was_last_in_batch
        );
        assert!(chain.is_filters_synced());
    }

    #[tokio::test]
    async fn test_bad_filter() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 1);
        let scenario = load_scenario();
        let header_batch = scenario.most_work_headers();
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2501);
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(0.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        let append_attempt = cf_header_sync_res.unwrap();
        assert_eq!(CFHeaderChanges::Extended, append_attempt);
        assert!(chain.is_cf_headers_synced());
        chain.next_filter_message(0.into()).unwrap();
        let mismatch_filter = scenario.filters().first().unwrap().filter.clone();
        let sync_filter_1 = chain.sync_filter(
            0.into(),
            CFilter {
                filter_type: 0x00,
                block_hash: scenario.last_block_hash(),
                filter: mismatch_filter,
            },
        );
        assert!(sync_filter_1.is_err());
        let good_filter = scenario.filters().first().unwrap().clone();
        let sync_filter_1 = chain.sync_filter(0.into(), good_filter);
        assert!(sync_filter_1.is_ok());
    }

    #[tokio::test]
    async fn test_has_conflict() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 2);
        let scenario = load_scenario();
        let header_batch = scenario.most_work_headers();
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2501);
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(0.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::AddedToQueue);
        let mut conflict_hashes = scenario.n_most_work_filter_hashes(4);
        conflict_hashes.push(
            scenario
                .stale_chain
                .first()
                .map(|data| data.filter_hash())
                .unwrap(),
        );
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: conflict_hashes,
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::Conflict);
        assert!(chain.request_state.pending_batch.is_none());
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(2.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::AddedToQueue);
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(3.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::Extended);
        assert!(chain.is_cf_headers_synced());
    }

    #[tokio::test]
    async fn test_uneven_cf_headers() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 2);
        let scenario = load_scenario();
        let header_batch = scenario.most_work_headers();
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2501);
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(0.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::AddedToQueue);
        // Not enough filter hashes
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(4),
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_err());
        // Wrong stop hash
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.most_work_headers()[3].into(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_err());
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::Extended);
    }

    #[tokio::test]
    async fn test_reorg_no_queue() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 2);
        let scenario = load_scenario();
        let mut stale_headers = scenario.n_most_work_headers(3);
        let stale_block_data = scenario.stale_chain.first().unwrap();
        stale_headers.push(stale_block_data.header.0);
        let chain_sync = chain.sync_chain(stale_headers);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2500);
        chain.next_cf_header_message();
        // Reorganize the blocks
        let most_work = scenario.most_work_headers();
        let header_batch = vec![most_work[3], most_work[4]];
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2501);
        chain.next_cf_header_message();
        let mut stale_hashes = scenario.n_most_work_filter_hashes(3);
        stale_hashes.push(stale_block_data.filter_hash());
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: stale_block_data.header.0.block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: stale_hashes,
        };
        let cf_header_sync_res = chain.sync_cf_headers(0.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::AddedToQueue);
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: scenario.last_block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(2.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::Extended);
        chain.next_filter_message(0.into()).unwrap();
        let filters = scenario.filters();
        let sync_filter_1 = chain.sync_filter(0.into(), filters[0].clone());
        assert!(sync_filter_1.is_ok());
        let sync_filter_2 = chain.sync_filter(0.into(), filters[1].clone());
        assert!(sync_filter_2.is_ok());
        let sync_filter_3 = chain.sync_filter(0.into(), filters[2].clone());
        assert!(sync_filter_3.is_ok());
        let sync_filter_4 = chain.sync_filter(0.into(), filters[3].clone());
        assert!(sync_filter_4.is_ok());
    }

    #[tokio::test]
    async fn test_reorg_with_queue() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 2);
        let scenario = load_scenario();
        let mut header_batch = scenario.n_most_work_headers(3);
        let stale = scenario
            .stale_chain
            .first()
            .map(|data| data.header.0)
            .unwrap();
        header_batch.push(stale);
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2500);
        chain.next_cf_header_message();
        let mut stale_hashes = scenario.n_most_work_filter_hashes(3);
        let stale_hash = scenario
            .stale_chain
            .first()
            .map(|data| data.filter_hash())
            .unwrap();
        stale_hashes.push(stale_hash);
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: stale.block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: stale_hashes,
        };
        let cf_header_sync_res = chain.sync_cf_headers(0.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        // Reorganize the blocks
        let new_chain = scenario.most_work_headers();
        let new_block_4 = new_chain[3];
        let block_5 = new_chain[4];
        let header_batch = vec![new_block_4, block_5];
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2501);
        // Request the CF headers again
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_5.block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::AddedToQueue);
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_5.block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(2.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::Extended);
    }

    #[tokio::test]
    #[ignore = "temporarily broken due to hex decoding"]
    async fn reorg_during_filter_sync() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 2);
        let block_1: Header = deserialize(&hex::decode("000000206a7cb0df73f2a05fd8eb63de4c9c0fda70d8848f3581b601338b530088474f4bbe54a272e64276a49cf98359a6e43563b6527cce7c9434c0c2ca21b4710b84593362c266ffff7f2000000000").unwrap()).unwrap();
        let block_2: Header = deserialize(&hex::decode("000000204326468f18d82108c98e5a328192770c8cb8d4e3322a4df708fe3232b3f0797dcd9468dd32ad9d68cfd49048378ec2caae965e4998200e4f83cba92f396f0b373462c266ffff7f2001000000").unwrap()).unwrap();
        let block_3: Header = deserialize(&hex::decode("00000020a860ab5e9320ad1e0318e154ea31cab1e030a1f4e1bcf89c63bfdf3055852d01053e4b600cfa947ce54315cc62b23e706dbfca5566f3156b272bf1f8971d930b3462c266ffff7f2001000000").unwrap()).unwrap();
        let block_4: Header = deserialize(&hex::decode("0000002004a138485264fdcec8abcd044e26a97b501649f941b9eed342ae26c51bfde134f84b9962adfb060e7b251a52d0ad0bc13eb6a69d35900860e9e0e027ff2bb86a3462c266ffff7f2001000000").unwrap()).unwrap();
        let new_block_4: Header = deserialize(&hex::decode("0000002004a138485264fdcec8abcd044e26a97b501649f941b9eed342ae26c51bfde134fdb874f33a34f746f688c148583d90fe9c5512790a2c0891bb99c7595a7891b52f84c366ffff7f2002000000").unwrap()).unwrap();
        let block_5: Header = deserialize(&hex::decode("0000002085e2486fdb11997b8ecec9f765da62ee5b4c457f6b7903103bcaaeb6149ffe5e2e35eae749a0fa88c203757b8df4c797f71d0d4728389694c405d029a9ad96eb2f84c366ffff7f2000000000").unwrap()).unwrap();
        let header_batch = vec![block_1, block_2, block_3, block_4];
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2500);
        let filter_1 = hex::decode("018976c0").unwrap();
        let filter_2 = hex::decode("018b1f28").unwrap();
        let filter_3 = hex::decode("01117310").unwrap();
        let filter_4 = hex::decode("0107dda0").unwrap();
        let new_filter_4 = hex::decode("0189dff0").unwrap();
        let filter_5 = hex::decode("01504fe0").unwrap();
        let filter_hash_1 = sha256d::Hash::hash(&filter_1);
        let filter_hash_2 = sha256d::Hash::hash(&filter_2);
        let filter_hash_3 = sha256d::Hash::hash(&filter_3);
        let filter_hash_4 = sha256d::Hash::hash(&filter_4);
        let new_filter_hash_4 = sha256d::Hash::hash(&new_filter_4);
        let filter_hash_5 = sha256d::Hash::hash(&filter_5);
        let filter_hash_1 = FilterHash::from_raw_hash(filter_hash_1);
        let filter_hash_2 = FilterHash::from_raw_hash(filter_hash_2);
        let filter_hash_3 = FilterHash::from_raw_hash(filter_hash_3);
        let filter_hash_4 = FilterHash::from_raw_hash(filter_hash_4);
        let new_filter_hash_4 = FilterHash::from_raw_hash(new_filter_hash_4);
        let filter_hash_5 = FilterHash::from_raw_hash(filter_hash_5);
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_4.block_hash(),
            previous_filter_header: FilterHeader::from_slice(
                &hex::decode("12c10339861d7ca367696b8c92a4c5acb609e66e5bf2d352376225ead1f78011")
                    .unwrap(),
            )
            .unwrap(),
            filter_hashes: vec![filter_hash_1, filter_hash_2, filter_hash_3, filter_hash_4],
        };
        let cf_header_sync_res = chain.sync_cf_headers(0.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_4.block_hash(),
            previous_filter_header: FilterHeader::from_slice(
                &hex::decode("12c10339861d7ca367696b8c92a4c5acb609e66e5bf2d352376225ead1f78011")
                    .unwrap(),
            )
            .unwrap(),
            filter_hashes: vec![filter_hash_1, filter_hash_2, filter_hash_3, filter_hash_4],
        };
        let cf_header_sync_res = chain.sync_cf_headers(0.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::Extended);
        chain.next_filter_message(0.into()).unwrap();
        let sync_filter_1 = chain.sync_filter(
            0.into(),
            CFilter {
                filter_type: 0x00,
                block_hash: block_1.block_hash(),
                filter: filter_1,
            },
        );
        assert!(sync_filter_1.is_ok());
        // Reorganize the blocks
        let header_batch = vec![new_block_4, block_5];
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        // Request the headers again
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_5.block_hash(),
            previous_filter_header: FilterHeader::from_slice(
                &hex::decode("4818ea31ceccf249909aad97f1da4f8ec2ca5738fb56b2f8b443b80fe8f91387")
                    .unwrap(),
            )
            .unwrap(),
            filter_hashes: vec![new_filter_hash_4, filter_hash_5],
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::AddedToQueue);
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_5.block_hash(),
            previous_filter_header: FilterHeader::from_slice(
                &hex::decode("4818ea31ceccf249909aad97f1da4f8ec2ca5738fb56b2f8b443b80fe8f91387")
                    .unwrap(),
            )
            .unwrap(),
            filter_hashes: vec![new_filter_hash_4, filter_hash_5],
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::Extended);
        let sync_filter_4 = chain.sync_filter(
            0.into(),
            CFilter {
                filter_type: 0x00,
                block_hash: block_4.block_hash(),
                filter: filter_4,
            },
        );
        assert!(sync_filter_4.is_err());
        let sync_filter_4 = chain.sync_filter(
            0.into(),
            CFilter {
                filter_type: 0x00,
                block_hash: new_block_4.block_hash(),
                filter: new_filter_4,
            },
        );
        assert!(sync_filter_4.is_ok());
    }

    #[tokio::test]
    async fn test_inv_no_queue() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 2);
        let scenario = load_scenario();
        let header_batch = scenario.n_most_work_headers(4);
        let block_4 = header_batch
            .last()
            .map(|header| header.block_hash())
            .unwrap();
        let chain_sync = chain.sync_chain(header_batch);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2500);
        chain.next_cf_header_message();
        let block_5 = scenario.last_block_header();
        let chain_sync = chain.sync_chain(vec![block_5]);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2501);
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_4,
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(4),
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_5.block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(2.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_5.block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: scenario.n_most_work_filter_hashes(5),
        };
        let cf_header_sync_res = chain.sync_cf_headers(2.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
    }

    #[tokio::test]
    async fn test_inv_with_queue() {
        let gen = base_block();
        let mut chain = new_regtest(gen, 2);
        let scenario = load_scenario();
        let first_four = scenario.n_most_work_headers(4);
        let block_4 = first_four.last().copied().unwrap();
        let chain_sync = chain.sync_chain(first_four);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2500);
        let first_four_filter_hashes = scenario.n_most_work_filter_hashes(4);
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: block_4.block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: first_four_filter_hashes,
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        let last_header = scenario.last_block_header();
        let all_filter_hashes = scenario.n_most_work_filter_hashes(5);
        let chain_sync = chain.sync_chain(vec![last_header]);
        assert!(chain_sync.is_ok());
        assert_eq!(chain.header_chain.height(), 2501);
        chain.clear_compact_filter_queue();
        chain.next_cf_header_message();
        let cf_headers = CFHeaders {
            filter_type: 0x00,
            stop_hash: last_header.block_hash(),
            previous_filter_header: scenario.prev_header(),
            filter_hashes: all_filter_hashes,
        };
        let cf_header_sync_res = chain.sync_cf_headers(1.into(), cf_headers);
        assert!(cf_header_sync_res.is_ok());
        assert_eq!(cf_header_sync_res.unwrap(), CFHeaderChanges::AddedToQueue);
        assert!(!chain.is_cf_headers_synced());
    }
}

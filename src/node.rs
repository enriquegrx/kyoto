use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use bitcoin::{
    block::Header,
    hashes::Hash,
    p2p::{
        message_blockdata::GetHeadersMessage,
        message_filter::{CFHeaders, CFilter},
        message_network::VersionMessage,
        ServiceFlags,
    },
    Block, BlockHash, Network, Wtxid,
};
use tokio::{
    select,
    sync::mpsc::{self},
};
use tokio::{
    sync::mpsc::{Receiver, UnboundedReceiver},
    time::MissedTickBehavior,
};

use crate::{
    chain::{
        block_queue::{BlockQueue, ProcessBlockResponse},
        cf_ranges::RangeCheck,
        chain::{CfHeaderRequest, Chain},
        checkpoints::HashCheckpoint,
        race::{Outcome, Race},
        CFHeaderChanges, ChainState, FilterCheck, HeaderSyncEffect, IndexedHeader,
    },
    error::FetchBlockError,
    messages::ClientRequest,
    network::{
        peer_map::PeerMap, FilterVoter, LastBlockMonitor, MainThreadMessage, PeerId, PeerMessage,
        PeerThreadMessage,
    },
    Config, IndexedBlock, NodeState, Package,
};

use super::{
    client::{Client, EventReceiver},
    error::NodeError,
    messages::{ClientMessage, Event, Info, SyncUpdate, Warning},
    Dialog,
};

pub(crate) const WTXID_VERSION: u32 = 70016;
const LOOP_TIMEOUT: Duration = Duration::from_millis(10);

type PeerRequirement = usize;

/// A compact block filter node. Nodes download Bitcoin block headers, block filters, and blocks to send relevant events to a client.
#[derive(Debug)]
pub struct Node {
    state: NodeState,
    chain: Chain,
    peer_map: PeerMap,
    required_peers: PeerRequirement,
    diverse_filter_peers: bool,
    dialog: Arc<Dialog>,
    block_queue: BlockQueue,
    client_recv: UnboundedReceiver<ClientMessage>,
    peer_recv: Receiver<PeerThreadMessage>,
    headers_only_sync: bool,
    // Peers that completed the handshake and may be asked for filters.
    filter_peers: HashSet<PeerId>,
    // When each peer was asked for the batch it is downloading.
    batch_started: HashMap<PeerId, (Instant, u32)>,
    // The race between peers for the filters of a long sync.
    race: Race,
}

impl Node {
    pub(crate) fn new(network: Network, config: Config) -> (Self, Client) {
        let Config {
            required_peers,
            filter_header_quorum,
            white_list,
            whitelist_only,
            retry_whitelist,
            chain_state,
            connection_type,
            peer_timeout_config,
            filter_type,
            block_type,
            headers_only_sync,
        } = config;
        // Set up a communication channel between the node and client
        let (info_tx, info_rx) = mpsc::channel::<Info>(32);
        let (warn_tx, warn_rx) = mpsc::channel::<Warning>(512);
        let (event_tx, event_rx) = mpsc::unbounded_channel::<Event>();
        let (ctx, crx) = mpsc::unbounded_channel::<ClientMessage>();
        // A structured way to talk to the client
        let dialog = Arc::new(Dialog::new(info_tx, warn_tx, event_tx));
        let event_rx = EventReceiver::new(event_rx, Arc::clone(&dialog.pending_events));
        let client = Client::new(info_rx, warn_rx, event_rx, ctx);
        // We always assume we are behind
        let state = NodeState::Behind;
        // Configure the peer manager
        let (mtx, mrx) = mpsc::channel::<PeerThreadMessage>(32);
        let peer_map = PeerMap::new(
            mtx,
            network,
            block_type,
            white_list,
            whitelist_only,
            retry_whitelist,
            Arc::clone(&dialog),
            connection_type,
            peer_timeout_config,
        );
        // Build the chain
        let chain_state = chain_state.unwrap_or(ChainState::Checkpoint(
            HashCheckpoint::from_genesis(network),
        ));
        let quorum = filter_header_quorum.unwrap_or(required_peers);
        let chain = Chain::new(
            network,
            chain_state,
            Arc::clone(&dialog),
            quorum,
            filter_type,
        );
        (
            Self {
                state,
                chain,
                peer_map,
                required_peers: required_peers.max(quorum).into(),
                diverse_filter_peers: network != Network::Regtest
                    && filter_header_quorum.is_some_and(|q| q > 1),
                dialog,
                block_queue: BlockQueue::new(peer_timeout_config.response_timeout),
                client_recv: crx,
                peer_recv: mrx,
                headers_only_sync,
                filter_peers: HashSet::new(),
                batch_started: HashMap::new(),
                race: Race::default(),
            },
            client,
        )
    }

    /// Run the node continuously. Typically run on a separate thread than the underlying application.
    ///
    /// # Errors
    ///
    /// If the node has exhausted all options to find connections.
    pub async fn run(mut self) -> Result<(), NodeError> {
        crate::debug!("Starting node");
        crate::debug!(format!(
            "Configured connection requirement: {} peers",
            self.required_peers
        ));
        let mut last_block = LastBlockMonitor::new();
        last_block.reset();
        let mut interval = tokio::time::interval(LOOP_TIMEOUT);
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            // Try to advance the state of the node
            self.advance_state(&mut last_block);
            // Give a batch of filters to every peer that is not downloading one
            self.request_filters();
            // Ask peers for filter checkpoints and ranges of filter headers
            self.request_cf_headers();
            // Connect to more peers if we need them and remove old connections
            self.dispatch().await?;
            // If there are blocks we need in the queue, we should request them of a random peer
            self.get_blocks();
            // Either handle a message from a remote peer or from our client
            select! {
                peer = self.peer_recv.recv() => {
                    match peer {
                        Some(peer_thread) => {
                            match peer_thread.message {
                                PeerMessage::Version(version) => {
                                    self.peer_map.set_services(peer_thread.nonce, version.services);
                                    let response = self.handle_version(peer_thread.nonce, version).await?;
                                    self.peer_map.send_message(peer_thread.nonce, response);
                                    crate::debug!(format!("[{}]: version", peer_thread.nonce));
                                }
                                PeerMessage::Headers(headers) => {
                                    let previous_tip = self.chain.header_chain.tip_hash();
                                    crate::debug!(format!("[{}]: headers", peer_thread.nonce));
                                    let response = self.handle_headers(peer_thread.nonce, headers).await;
                                    if self.chain.header_chain.tip_hash() != previous_tip {
                                        last_block.reset();
                                    }
                                    match response {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::FilterCheckpoints(checkpoints) => {
                                    crate::debug!(format!("[{}]: filter checkpoints", peer_thread.nonce));
                                    if let Some(voter) = self.filter_voter(peer_thread.nonce) {
                                        self.chain.sync_cf_checkpoints(peer_thread.nonce, voter, checkpoints);
                                    }
                                }
                                PeerMessage::FilterHeaders(cf_headers) => {
                                    crate::debug!(format!("[{}]: filter headers", peer_thread.nonce));
                                    match self.handle_cf_headers(peer_thread.nonce, cf_headers).await {
                                        Some(response) => {
                                            self.peer_map.broadcast(response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::Filter(filter) => {
                                    match self.handle_filter(peer_thread.nonce, filter).await {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::Block(block) => match self.handle_block(peer_thread.nonce, block).await {
                                    Some(response) => {
                                        self.peer_map.send_message(peer_thread.nonce, response);
                                    }
                                    None => continue,
                                },
                                PeerMessage::NewBlocks(blocks) => {
                                    crate::debug!(format!("[{}]: inv", peer_thread.nonce));
                                    match self.handle_inventory_blocks(blocks) {
                                        Some(response) => {
                                            self.peer_map.send_message(peer_thread.nonce, response);
                                        }
                                        None => continue,
                                    }
                                }
                                PeerMessage::FeeFilter(feerate) => {
                                    self.peer_map.set_broadcast_min(peer_thread.nonce, feerate);
                                }
                            }
                        },
                        _ => continue,
                    }
                },
                message = self.client_recv.recv() => {
                    if let Some(message) = message {
                        match message {
                            ClientMessage::Shutdown => return Ok(()),
                            ClientMessage::Broadcast(transaction) => {
                                self.broadcast_transaction(transaction).await;
                            },
                            ClientMessage::Rescan(height_opt) => {
                                if let Some(response) = self.rescan(height_opt) {
                                    self.peer_map.broadcast(response);
                                }
                            },
                            ClientMessage::GetBlock(request) => {
                                let (block_hash, _) = request.data();
                                let height_opt = self.chain.header_chain.height_of_hash(block_hash);
                                if height_opt.is_none() {
                                    let (_, oneshot) = request.into_values();
                                    let err_reponse = oneshot.send(Err(FetchBlockError::UnknownHash));
                                    if err_reponse.is_err() {
                                        self.dialog.send_warning(Warning::ChannelDropped);
                                    }
                                } else {
                                    crate::debug!(
                                        format!("Adding block {} to queue", block_hash)
                                    );
                                    self.block_queue.add(request);
                                }
                            },
                            ClientMessage::BestBlock(request) => {
                                let (_, oneshot) = request.into_values();
                                let block_tree = &self.chain.header_chain;
                                let hash = block_tree.tip_hash();
                                let height = block_tree.height();
                                let checkpoint = HashCheckpoint::new(height, hash);
                                let send_result = oneshot.send(checkpoint);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            },
                            ClientMessage::AddPeer(peer) => {
                                self.peer_map.add_trusted_peer(peer);
                            },
                            ClientMessage::GetBroadcastMinFeeRate(request) => {
                                let (_, oneshot) = request.into_values();
                                let fee_rate = self.peer_map.broadcast_min();
                                let send_result = oneshot.send(fee_rate);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::GetPeerInfo(request) => {
                                let (_, oneshot) = request.into_values();
                                let peers = self.peer_map.peer_info();
                                let send_result = oneshot.send(peers);
                                if send_result.is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::GetHeader(request) => {
                                let (height, oneshot) = request.into_values();
                                let header = self
                                    .chain
                                    .header_chain
                                    .header_at_height(height)
                                    .map(|h| IndexedHeader::new(height, h));
                                if oneshot.send(header).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::GetFilterHeader(request) => {
                                let (height, oneshot) = request.into_values();
                                let header = self
                                    .chain
                                    .header_chain
                                    .block_hash_at_height(height)
                                    .and_then(|hash| self.chain.header_chain.filter_commitment(hash))
                                    .map(|commitment| commitment.header);
                                if oneshot.send(header).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::HeightOfHash(request) => {
                                let (hash, oneshot) = request.into_values();
                                let height =
                                    self.chain.header_chain.height_of_hash_canonical_only(hash);
                                if oneshot.send(height).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::SubscribeGossip(request) => {
                                let (req, oneshot) = request.into_values();
                                let recv = self.peer_map.subscribe_to_gossip(req.scripts, req.txins).await;
                                if oneshot.send(recv).is_err() {
                                    self.dialog.send_warning(Warning::ChannelDropped);
                                };
                            }
                            ClientMessage::UnsubscribeGossip => {
                                self.peer_map.unsubscribe_from_gossip();
                            }
                            ClientMessage::NoOp => (),
                        }
                    }
                }
                _ = interval.tick() => (),
            }
        }
    }

    // Connect to a new peer if we are not connected to enough
    async fn dispatch(&mut self) -> Result<(), NodeError> {
        self.peer_map.clean();
        let live = self.peer_map.live();
        let required = self.next_required_peers();
        // Find more peers when lower than the desired threshold.
        if live < required {
            self.dialog.send_warning(Warning::NeedConnections {
                connected: live,
                required,
            });
            match self.peer_map.next_peer().await {
                Some(address) => {
                    if self.can_add_filter_group(&address.network_addr().0)
                        && self.peer_map.dispatch(address).await.is_err()
                    {
                        self.dialog.send_warning(Warning::CouldNotConnect);
                    }
                }
                // Keep the peers we have, or wait to retry the configured ones.
                None if live > 0 || self.peer_map.retries_configured_peers() => (),
                None => return Err(NodeError::NoReachablePeers),
            }
        }
        if self.peer_map.needs_gossip_listener() {
            if let Some(peer) = self.peer_map.next_gossip_peer().await {
                if self.peer_map.dispatch_gossip(peer).await.is_err() {
                    self.dialog.send_warning(Warning::CouldNotConnect);
                }
            }
            return Ok(());
        }
        // The race tries its candidates one at a time, next to the fastest peer. A candidate is
        // optional: without one the node goes on with the peers it has.
        if live >= required && live < self.race_candidate_peers() {
            if let Some(address) = self.peer_map.next_candidate().await {
                if self.can_add_filter_group(&address.network_addr().0)
                    && self.peer_map.dispatch(address).await.is_err()
                {
                    self.dialog.send_warning(Warning::CouldNotConnect);
                }
            }
        }
        Ok(())
    }

    // Reserve quorum connections for distinct network groups even when two offered
    // peers are aliases. Gossip has its own connection and does not supply votes.
    fn can_add_filter_group(&self, addr: &bitcoin::p2p::address::AddrV2) -> bool {
        if !self.diverse_filter_peers {
            return true;
        }
        FilterVoter::group(addr).is_some_and(|group| {
            self.peer_map
                .peer_info()
                .iter()
                .all(|(addr, _)| FilterVoter::group(addr) != Some(group))
        })
    }

    fn filter_voter(&self, peer: PeerId) -> Option<FilterVoter> {
        if !self.filter_peers.contains(&peer) {
            return None;
        }
        let addr = self.peer_map.address_of(peer)?;
        if self.diverse_filter_peers {
            FilterVoter::group(&addr)
        } else {
            Some(FilterVoter::Connection(peer))
        }
    }

    // The connections the node holds while the race wants another candidate.
    fn race_candidate_peers(&self) -> PeerRequirement {
        if self.state != NodeState::Behind && self.race.wants_candidate() {
            self.required_peers.max(2)
        } else {
            self.required_peers
        }
    }

    // If there are blocks in the queue, we should request them of a random peer
    fn get_blocks(&mut self) {
        if let Some(block_request) = self.pop_block_queue() {
            // The fastest peer of the race serves blocks too.
            let principal = self
                .race
                .principal()
                .filter(|peer| self.peer_map.live_ids().contains(peer));
            match principal {
                Some(peer) => self.peer_map.send_message(peer, block_request),
                None => {
                    crate::debug!("Sending block request to random peer");
                    self.peer_map.send_random(block_request);
                }
            }
        }
    }

    // Broadcast transactions according to the configured policy
    async fn broadcast_transaction(&self, broadcast: ClientRequest<Package, Wtxid>) {
        let mut queue = self.peer_map.tx_queue.lock().await;
        let (transaction, oneshot) = broadcast.into_values();
        queue.add_to_queue(transaction, oneshot);
        drop(queue);
        crate::debug!("Sending transaction to a random peer");
        self.peer_map
            .send_random(MainThreadMessage::BroadcastPending);
    }

    // Try to continue with the syncing process
    fn advance_state(&mut self, last_block: &mut LastBlockMonitor) {
        match self.state {
            // This state is updated upon receiving new block headers
            NodeState::Behind => (),
            NodeState::HeadersSynced => {
                if self.headers_only_sync {
                    self.state = NodeState::FiltersSynced;
                    self.headers_only_sync = false;
                    let tip = self.chain.header_chain.height();
                    self.chain.header_chain.assume_checked_to(tip);
                    self.emit_sync_complete();
                } else if self.chain.is_cf_headers_synced() {
                    self.state = NodeState::FilterHeadersSynced;
                }
            }
            NodeState::FilterHeadersSynced => {
                if self.chain.is_filters_synced() {
                    self.state = NodeState::FiltersSynced;
                    self.emit_sync_complete();
                }
            }
            NodeState::FiltersSynced => {
                if last_block.stale() {
                    self.dialog.send_warning(Warning::PotentialStaleTip);
                    crate::debug!("Disconnecting from remote nodes to find new connections");
                    self.peer_map.broadcast(MainThreadMessage::Disconnect);
                    last_block.reset();
                }
            }
        }
    }

    fn emit_sync_complete(&self) {
        let update = SyncUpdate::new(
            HashCheckpoint::new(
                self.chain.header_chain.height(),
                self.chain.header_chain.tip_hash(),
            ),
            self.chain.last_ten(),
        );
        self.dialog.send_event(Event::FiltersSynced(update));
    }

    // When syncing headers we are only interested in one peer to start
    fn next_required_peers(&self) -> PeerRequirement {
        match self.state {
            NodeState::Behind => 1,
            _ => self.required_peers,
        }
    }

    // After we receiving some chain-syncing message, we decide what chain of data needs to be
    // requested next.
    fn next_stateful_message(&mut self, peer: PeerId) -> Option<MainThreadMessage> {
        if self.state == NodeState::Behind {
            let headers = GetHeadersMessage {
                version: WTXID_VERSION,
                locator_hashes: self.chain.header_chain.locators(),
                stop_hash: BlockHash::all_zeros(),
            };
            return Some(MainThreadMessage::GetHeaders(headers));
        }
        if self.headers_only_sync {
            return None;
        }
        if !self.chain.is_cf_headers_synced() {
            // Checkpoints and ranges are requested from the main loop.
            if !self.chain.cf_sequential_running() {
                return None;
            }
            return Some(MainThreadMessage::GetFilterHeaders(
                self.chain.next_cf_header_message(),
            ));
        } else if !self.chain.is_filters_synced() && !self.chain.is_requesting_filters(peer) {
            return self.filters_for(peer);
        }
        None
    }

    // The batch of filters `peer` should request next. Batches are timed for the race between
    // peers, and only the peers the race allows get one.
    fn filters_for(&mut self, peer: PeerId) -> Option<MainThreadMessage> {
        if !self.race.may_request(peer) {
            return None;
        }
        let message = self.chain.next_filter_message(peer)?;
        let filters = self.chain.filter_batch_len(peer).unwrap_or_default();
        let now = Instant::now();
        // A batch still timed here was finished by a peer that helped with it: this peer served
        // none of it.
        if let Some((started, _)) = self.batch_started.insert(peer, (now, filters)) {
            let outcomes = self.race.batch_done(peer, 0, started.elapsed(), now);
            self.apply_race(outcomes);
        }
        if let Some(address) = self.peer_map.address_and_port_of(peer) {
            if self.race.requested(peer, address.clone(), now) {
                // Each peer runs one trial: do not dial it again during the race.
                self.peer_map.exclude(address.0);
            }
        }
        Some(MainThreadMessage::GetFilters(message))
    }

    // Time the batch `peer` just finished. Returns `true` if `peer` was dropped.
    fn batch_finished(&mut self, peer: PeerId) -> bool {
        let Some((started, filters)) = self.batch_started.remove(&peer) else {
            return false;
        };
        let elapsed = started.elapsed();
        if let Some(addr) = self.peer_map.address_of(peer) {
            self.dialog.send_info(Info::PeerSpeed {
                peer: addr,
                filters_per_second: (filters as f64 / elapsed.as_secs_f64().max(0.001)) as u32,
            });
        }
        let outcomes = self.race.batch_done(peer, filters, elapsed, Instant::now());
        let dropped = outcomes
            .iter()
            .any(|outcome| matches!(outcome, Outcome::Drop(m) if m.peer == peer));
        self.apply_race(outcomes);
        dropped
    }

    fn apply_race(&mut self, outcomes: Vec<Outcome>) {
        for outcome in outcomes {
            match outcome {
                Outcome::Drop(measured) => {
                    self.dialog.send_info(Info::SlowPeerDropped {
                        peer: measured.address.0,
                        filters_per_second: measured.filters_per_second as u32,
                    });
                    self.peer_map
                        .send_message(measured.peer, MainThreadMessage::Disconnect);
                }
                Outcome::Settled { principal, backups } => {
                    self.peer_map.clear_exclusions();
                    self.dialog.send_info(Info::RaceSettled {
                        principal: principal.address.0,
                        filters_per_second: principal.filters_per_second as u32,
                        backups: backups
                            .into_iter()
                            .map(|m| (m.address.0, m.filters_per_second as u32))
                            .collect(),
                    });
                }
                Outcome::Principal(measured) => {
                    self.dialog.send_info(Info::PrincipalChanged {
                        peer: measured.address.0,
                        filters_per_second: measured.filters_per_second as u32,
                    });
                }
                Outcome::Reopened(measured) => {
                    self.dialog.send_info(Info::RaceReopened {
                        principal: measured.address.0,
                        filters_per_second: measured.filters_per_second as u32,
                    });
                }
                Outcome::Redial((addr, port)) => self.peer_map.redial(addr, port),
            }
        }
    }

    // While filter headers are missing, every peer is asked for checkpoints once, then for
    // ranges of headers between them. Without agreed checkpoints, the headers are synced one
    // batch at a time by every peer.
    fn request_cf_headers(&mut self) {
        if self.state != NodeState::HeadersSynced || self.headers_only_sync {
            return;
        }
        let now = Instant::now();
        let live = self.peer_map.live_ids();
        let peers: Vec<PeerId> = self
            .filter_peers
            .iter()
            .filter(|peer| live.contains(peer))
            .copied()
            .collect();
        for peer in peers {
            for request in self.chain.cf_header_requests(peer, now) {
                let message = match request {
                    CfHeaderRequest::Checkpoints(get) => {
                        MainThreadMessage::GetFilterCheckpoints(get)
                    }
                    CfHeaderRequest::Headers(get) => MainThreadMessage::GetFilterHeaders(get),
                };
                self.peer_map.send_message(peer, message);
            }
        }
        if self.chain.take_sequential_start() {
            self.peer_map.broadcast(MainThreadMessage::GetFilterHeaders(
                self.chain.next_cf_header_message(),
            ));
        }
    }

    // Every peer the race allows downloads its own batch of filters. Peers that disconnected
    // release theirs.
    fn request_filters(&mut self) {
        let live = self.peer_map.live_ids();
        let gone: Vec<PeerId> = self
            .filter_peers
            .iter()
            .filter(|peer| !live.contains(peer))
            .copied()
            .collect();
        for peer in gone {
            self.filter_peers.remove(&peer);
            self.chain.forget_filter_peer(peer);
            self.chain.forget_cf_peer(peer);
            self.batch_started.remove(&peer);
            let outcomes = self.race.forget(peer);
            self.apply_race(outcomes);
        }
        if self.chain.is_filters_synced() {
            // Only a race in progress keeps tried peers out.
            self.peer_map.clear_exclusions();
        }
        // Filters are requested in any state, up to the last known filter header: a new block
        // waiting for its filter header must not stop the download below it.
        if self.headers_only_sync || self.chain.is_filters_synced() {
            return;
        }
        let outcomes = self.race.tick(Instant::now());
        self.apply_race(outcomes);
        let peers: Vec<PeerId> = self.filter_peers.iter().copied().collect();
        for peer in peers {
            if self.chain.is_requesting_filters(peer) {
                continue;
            }
            if let Some(message) = self.filters_for(peer) {
                self.peer_map.send_message(peer, message);
            }
        }
    }

    // We accepted a handshake with a peer but we may disconnect if they do not support CBF
    async fn handle_version(
        &mut self,
        nonce: PeerId,
        version_message: VersionMessage,
    ) -> Result<MainThreadMessage, NodeError> {
        if version_message.version < WTXID_VERSION {
            return Ok(MainThreadMessage::Disconnect);
        }
        match self.state {
            NodeState::Behind => (),
            _ => {
                if !version_message.services.has(ServiceFlags::COMPACT_FILTERS)
                    || !version_message.services.has(ServiceFlags::NETWORK)
                {
                    self.dialog.send_warning(Warning::NoCompactFilters);
                    return Ok(MainThreadMessage::Disconnect);
                }
            }
        }
        self.peer_map.tried(nonce).await;
        self.filter_peers.insert(nonce);
        // First we signal for ADDRV2 support
        self.peer_map
            .send_message(nonce, MainThreadMessage::SendAddrV2);
        // Then for BIP 339 witness transaction broadcast
        self.peer_map
            .send_message(nonce, MainThreadMessage::WtxidRelay);
        self.peer_map.send_message(nonce, MainThreadMessage::Verack);
        self.peer_map
            .send_message(nonce, MainThreadMessage::SendHeaders);
        // Request peer addresses unless restricted to the whitelist only.
        if !self.peer_map.whitelist_only {
            crate::debug!("Requesting new addresses");
            self.peer_map
                .send_message(nonce, MainThreadMessage::GetAddr);
        }
        // Inform the user we are connected to all required peers
        if self.peer_map.live().eq(&self.required_peers) {
            self.dialog.send_info(Info::ConnectionsMet);
        }
        // Even if we start the node as caught up in terms of height, we need to check for reorgs. So we can send this unconditionally.
        let next_headers = GetHeadersMessage {
            version: WTXID_VERSION,
            locator_hashes: self.chain.header_chain.locators(),
            stop_hash: BlockHash::all_zeros(),
        };
        Ok(MainThreadMessage::GetHeaders(next_headers))
    }

    // We always send headers to our peers, so our next message depends on our state
    async fn handle_headers(
        &mut self,
        peer_id: PeerId,
        headers: Vec<Header>,
    ) -> Option<MainThreadMessage> {
        let chain = &mut self.chain;
        match chain.sync_chain(headers) {
            Ok(effect) => match effect {
                HeaderSyncEffect::Added => {
                    if self.state != NodeState::Behind {
                        self.state = NodeState::Behind;
                    }
                    self.dialog
                        .send_info(Info::NewChainHeight(self.chain.header_chain.height()));
                }
                HeaderSyncEffect::Empty => {
                    if self.state == NodeState::Behind {
                        self.state = NodeState::HeadersSynced;
                    }
                }
                HeaderSyncEffect::Reorg(reorgs) => {
                    if self.state != NodeState::Behind {
                        self.state = NodeState::Behind;
                    }
                    self.dialog
                        .send_info(Info::NewChainHeight(self.chain.header_chain.height()));
                    self.block_queue.remove(&reorgs);
                }
            },
            Err(e) => {
                self.dialog.send_warning(Warning::UnexpectedSyncError {
                    warning: format!("Unexpected header syncing error: {e}"),
                });
                self.peer_map.ban(peer_id).await;
                return Some(MainThreadMessage::Disconnect);
            }
        }
        self.next_stateful_message(peer_id)
    }

    // Compact filter headers may result in a number of outcomes, including the need to audit filters.
    async fn handle_cf_headers(
        &mut self,
        peer_id: PeerId,
        cf_headers: CFHeaders,
    ) -> Option<MainThreadMessage> {
        let voter = self.filter_voter(peer_id)?;
        if self.chain.uses_cf_ranges() {
            return match self.chain.sync_cf_header_range(peer_id, cf_headers) {
                RangeCheck::Accepted | RangeCheck::Unrequested => None,
                RangeCheck::Invalid => {
                    self.dialog.send_warning(Warning::UnexpectedSyncError {
                        warning: "Filter headers do not match the agreed checkpoints".into(),
                    });
                    self.peer_map.ban(peer_id).await;
                    Some(MainThreadMessage::Disconnect)
                }
            };
        }
        match self.chain.sync_cf_headers(voter, cf_headers) {
            Ok(potential_message) => match potential_message {
                CFHeaderChanges::AddedToQueue => None,
                // Filter batches go to each peer separately, see `request_filters`.
                CFHeaderChanges::Extended if self.chain.is_cf_headers_synced() => None,
                CFHeaderChanges::Extended => self.next_stateful_message(peer_id),
                CFHeaderChanges::Conflict => {
                    self.dialog.send_warning(Warning::UnexpectedSyncError {
                        warning: "Found a conflict while peers are sending filter headers".into(),
                    });
                    Some(MainThreadMessage::Disconnect)
                }
            },
            Err(e) => {
                self.dialog.send_warning(Warning::UnexpectedSyncError {
                    warning: format!("Compact filter header syncing encountered an error: {e}"),
                });
                self.peer_map.ban(peer_id).await;
                self.peer_map
                    .send_message(peer_id, MainThreadMessage::Disconnect);
                None
            }
        }
    }

    // Handle a new compact block filter
    async fn handle_filter(
        &mut self,
        peer_id: PeerId,
        filter: CFilter,
    ) -> Option<MainThreadMessage> {
        match self.chain.sync_filter(peer_id, filter) {
            Ok(potential_message) => {
                self.race.filters_received(peer_id, 1);
                let FilterCheck { was_last_in_batch } = potential_message;
                if !was_last_in_batch {
                    return None;
                }
                if self.batch_finished(peer_id) {
                    return None;
                }
                if !self.chain.is_filters_synced() {
                    return self.filters_for(peer_id);
                }
                None
            }
            Err(e) => {
                self.dialog.send_warning(Warning::UnexpectedSyncError {
                    warning: format!("Compact filter syncing encountered an error: {e}"),
                });
                self.peer_map.ban(peer_id).await;
                Some(MainThreadMessage::Disconnect)
            }
        }
    }

    // Scan a block for transactions.
    async fn handle_block(&mut self, peer_id: PeerId, block: Block) -> Option<MainThreadMessage> {
        let block_hash = block.block_hash();
        let height = match self.chain.header_chain.height_of_hash(block_hash) {
            Some(height) => height,
            // The chain can reorganize while a requested block is in transit.
            None if self.block_queue.was_recently_requested(&block_hash) => return None,
            None => {
                self.dialog.send_warning(Warning::UnexpectedSyncError {
                    warning: "A block received does not have a known hash".into(),
                });
                self.peer_map.ban(peer_id).await;
                return Some(MainThreadMessage::Disconnect);
            }
        };
        if !block.check_merkle_root() {
            self.dialog.send_warning(Warning::UnexpectedSyncError {
                warning: "A block received does not have a valid merkle root".into(),
            });
            self.peer_map.ban(peer_id).await;
            return Some(MainThreadMessage::Disconnect);
        }
        let process_block_response = self.block_queue.process_block(&block_hash);
        match process_block_response {
            ProcessBlockResponse::Accepted { block_recipient } => {
                self.dialog
                    .send_info(Info::BlockReceived(block.block_hash()));
                let send_err = block_recipient
                    .send(Ok(IndexedBlock::new(height, block)))
                    .is_err();
                if send_err {
                    self.dialog.send_warning(Warning::ChannelDropped);
                };
            }
            ProcessBlockResponse::LateResponse => {
                crate::debug!(format!(
                    "Peer {} responded late to a request for hash {}",
                    peer_id, block_hash
                ));
            }
            ProcessBlockResponse::UnknownHash => {
                crate::debug!(format!(
                    "Peer {} responded with an irrelevant block",
                    peer_id
                ));
            }
        }
        None
    }

    // The block queue holds all the block hashes we may be interested in
    fn pop_block_queue(&mut self) -> Option<MainThreadMessage> {
        if matches!(
            self.state,
            NodeState::FilterHeadersSynced | NodeState::FiltersSynced
        ) {
            let next_block = self.block_queue.pop();
            return next_block
                .map(|(hash, block_type)| MainThreadMessage::GetBlock(hash, block_type));
        }
        None
    }

    // A peer announced new blocks with an `inv` instead of `headers`. Bitcoin Core
    // falls back to inv-of-tip, even after BIP-130 `sendheaders`, when more than
    // eight blocks connect in a single announcement round or when a block queued
    // for announcement was reorganized away. Probe the announcing peer with
    // `getheaders` and let the response drive any state changes through the usual
    // `handle_headers` path. Deliberately no `NodeState` mutation, no filter queue
    // changes, no tip assumption, and no `LastBlockMonitor` reset on the inv itself.
    fn handle_inventory_blocks(&mut self, blocks: Vec<BlockHash>) -> Option<MainThreadMessage> {
        // A header sync is already in progress.
        if self.state == NodeState::Behind {
            return None;
        }
        if blocks
            .into_iter()
            .all(|block| self.chain.header_chain.contains(block))
        {
            return None;
        }
        let next_headers = GetHeadersMessage {
            version: WTXID_VERSION,
            locator_hashes: self.chain.header_chain.locators(),
            stop_hash: BlockHash::all_zeros(),
        };
        Some(MainThreadMessage::GetHeaders(next_headers))
    }

    // Clear the filter hash cache and redownload the filters.
    fn rescan(&mut self, height_opt: Option<u32>) -> Option<MainThreadMessage> {
        match self.state {
            NodeState::Behind => None,
            NodeState::HeadersSynced => None,
            _ => {
                self.headers_only_sync = false;
                self.chain.clear_filters();
                // The batches being timed are gone.
                self.batch_started.clear();
                if let Some(height) = height_opt {
                    self.chain.header_chain.assume_checked_to(height);
                }
                if !self.chain.is_cf_headers_synced() {
                    // `request_cf_headers` asks for checkpoints and ranges.
                    self.state = NodeState::HeadersSynced;
                    None
                } else {
                    // `request_filters` gives each peer a batch.
                    self.state = NodeState::FilterHeadersSynced;
                    None
                }
            }
        }
    }
}

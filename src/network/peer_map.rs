use std::{
    collections::{HashMap, HashSet},
    fmt::Debug,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

use addrman::Record;
use bitcoin::{
    key::rand,
    p2p::{address::AddrV2, ServiceFlags},
    FeeRate, Network, OutPoint, ScriptBuf, Transaction,
};
use rand::{rngs::StdRng, seq::IteratorRandom, SeedableRng};
use tokio::{
    sync::{
        mpsc::{self, error::TrySendError, Receiver, Sender},
        Mutex,
    },
    task::JoinHandle,
    time::Instant,
};

use crate::{
    broadcaster::BroadcastQueue,
    default_port_from_network,
    network::{
        dns::{bootstrap_dns, resolve_hostname_socks5},
        error::PeerError,
        gossip::GossipMonitor,
        peer::Peer,
        PeerId, PeerTimeoutConfig, RelayPolicy,
    },
    BlockType, Dialog, TrustedPeer, TrustedPeerInner, Warning,
};

use super::{AddressBook, ConnectionType, MainThreadMessage, PeerThreadMessage};

const LOCAL_HOST: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
// Draws from the address book before giving up on finding a peer we are not connected to.
const MAX_SELECT_ATTEMPTS: usize = 32;
// Few addresses announce compact filters, so a race candidate is looked for longer.
const CANDIDATE_SELECT_ATTEMPTS: usize = 512;
// Wait before retrying the configured peers (`retry_whitelist`), doubled after each
// retry that does not end in a connection.
const MIN_RETRY_DELAY: Duration = Duration::from_secs(1);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(64);

fn deliver(
    ptx: &Sender<MainThreadMessage>,
    handle: &JoinHandle<Result<(), PeerError>>,
    message: MainThreadMessage,
) -> bool {
    match ptx.try_send(message) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            handle.abort();
            false
        }
        Err(TrySendError::Closed(_)) => false,
    }
}

// Preferred peers to connect to based on the user configuration
type Whitelist = Vec<TrustedPeer>;

// A peer that is or was connected to the node
#[derive(Debug)]
pub(crate) struct ManagedPeer {
    record: Record,
    broadcast_min: FeeRate,
    ptx: Sender<MainThreadMessage>,
    handle: JoinHandle<Result<(), PeerError>>,
}

/// A peer that is used solely for watching incoming transaction gossip.
#[derive(Debug)]
struct GossipPeer {
    id: PeerId,
    ptx: Sender<MainThreadMessage>,
    handle: JoinHandle<Result<(), PeerError>>,
}

#[derive(Debug, Default)]
enum GossipSubscriptionStatus {
    Subscribed {
        monitor: Arc<Mutex<GossipMonitor>>,
        active_peer: Option<GossipPeer>,
    },
    #[default]
    Unsubscribed,
}

// The `PeerMap` manages connections with peers, adds and bans peers, and manages the peer database
#[derive(Debug)]
pub(crate) struct PeerMap {
    pub(crate) tx_queue: Arc<Mutex<BroadcastQueue>>,
    pub(crate) whitelist_only: bool,
    retry_whitelist: bool,
    current_id: PeerId,
    network: Network,
    block_type: BlockType,
    mtx: Sender<PeerThreadMessage>,
    map: HashMap<PeerId, ManagedPeer>,
    gossip: GossipSubscriptionStatus,
    db: Arc<Mutex<AddressBook>>,
    connector: ConnectionType,
    whitelist: Whitelist,
    // The peers the user configured, kept to reconnect to them with `retry_whitelist`.
    configured: Whitelist,
    // Resolved addresses of a single configured hostname, for its relay connection.
    single_name_addresses: Vec<AddrV2>,
    next_retry: Option<Instant>,
    next_gossip_retry: Option<Instant>,
    retry_delay: Duration,
    dialog: Arc<Dialog>,
    timeout_config: PeerTimeoutConfig,
    // Peers from the address book not to dial again, such as the ones already tried in a race
    // for filters. Configured peers are always dialed.
    excluded: HashSet<AddrV2>,
}

impl PeerMap {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mtx: Sender<PeerThreadMessage>,
        network: Network,
        block_type: BlockType,
        whitelist: Whitelist,
        whitelist_only: bool,
        retry_whitelist: bool,
        dialog: Arc<Dialog>,
        connection_type: ConnectionType,
        timeout_config: PeerTimeoutConfig,
    ) -> Self {
        Self {
            tx_queue: Arc::new(Mutex::new(BroadcastQueue::new())),
            whitelist_only,
            retry_whitelist,
            current_id: PeerId(0),
            network,
            block_type,
            mtx,
            map: HashMap::new(),
            gossip: GossipSubscriptionStatus::Unsubscribed,
            db: Arc::new(Mutex::new(AddressBook::new())),
            connector: connection_type,
            configured: whitelist.clone(),
            single_name_addresses: Vec::new(),
            whitelist,
            next_retry: None,
            next_gossip_retry: None,
            retry_delay: MIN_RETRY_DELAY,
            excluded: HashSet::new(),
            dialog,
            timeout_config,
        }
    }

    // Remove any finished connections
    pub fn clean(&mut self) {
        self.map.retain(|_, peer| !peer.handle.is_finished());
    }

    // The number of peers with live connections
    pub fn live(&self) -> usize {
        self.map
            .values()
            .filter(|peer| !peer.handle.is_finished())
            .count()
    }

    // The ids of the peers with live connections
    pub fn live_ids(&self) -> Vec<PeerId> {
        self.map
            .iter()
            .filter(|(_, peer)| !peer.handle.is_finished())
            .map(|(id, _)| *id)
            .collect()
    }

    // Do not dial `addr` again.
    pub fn exclude(&mut self, addr: AddrV2) {
        self.excluded.insert(addr);
    }

    // Dial excluded peers again.
    pub fn clear_exclusions(&mut self) {
        self.excluded.clear();
    }

    // Dial `addr` next, even if it was excluded.
    pub fn redial(&mut self, addr: AddrV2, port: u16) {
        self.excluded.remove(&addr);
        self.whitelist
            .push(TrustedPeer::new(addr, Some(port), ServiceFlags::NONE));
    }

    // Add a new trusted peer to the whitelist
    pub fn add_trusted_peer(&mut self, peer: TrustedPeer) {
        self.whitelist.push(peer);
    }

    pub async fn dispatch(&mut self, loaded_peer: Record) -> Result<(), PeerError> {
        let (id, peer) = self
            .spawn_peer(loaded_peer, RelayPolicy::BlocksOnly)
            .await?;
        self.map.insert(id, peer);
        Ok(())
    }

    pub async fn dispatch_gossip(&mut self, loaded_peer: Record) -> Result<(), PeerError> {
        match core::mem::take(&mut self.gossip) {
            GossipSubscriptionStatus::Subscribed {
                monitor,
                active_peer: _,
            } => {
                let relay_policy = RelayPolicy::Transactions(Arc::clone(&monitor));
                // Assign first in case the connection fails. The user still wants to be subscribed.
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor: Arc::clone(&monitor),
                    active_peer: None,
                };
                let (id, ManagedPeer { ptx, handle, .. }) =
                    self.spawn_peer(loaded_peer, relay_policy).await?;
                // The connection loop is live. If it fails, it will be overridden by this function
                // again.
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor,
                    active_peer: Some(GossipPeer { id, ptx, handle }),
                };
                Ok(())
            }
            GossipSubscriptionStatus::Unsubscribed => Ok(()),
        }
    }

    // A blocks-only connection never requests transaction inventory. A single
    // trusted node therefore needs a second connection with transaction relay on.
    pub async fn next_gossip_peer(&mut self) -> Option<Record> {
        if self.configured.len() != 1 || (!self.whitelist_only && self.network != Network::Regtest)
        {
            return self.next_peer().await;
        }
        let now = Instant::now();
        if self.next_gossip_retry.is_some_and(|next| now < next) {
            return None;
        }
        let configured = &self.configured[0];
        let port = configured
            .port
            .unwrap_or_else(|| default_port_from_network(&self.network));
        let peer = self.map.values().find(|peer| {
            let (addr, remote_port) = peer.record.network_addr();
            !peer.handle.is_finished()
                && peer.record.service_flags().has(ServiceFlags::NETWORK)
                && remote_port == port
                && match &configured.address {
                    TrustedPeerInner::Addr(expected) => expected == &addr,
                    TrustedPeerInner::Hostname(_) => self.single_name_addresses.contains(&addr),
                }
        })?;
        self.next_gossip_retry = Some(now + MIN_RETRY_DELAY);
        Some(peer.record.clone())
    }

    // Send out a TCP connection to a new peer and begin tracking the task
    async fn spawn_peer(
        &mut self,
        loaded_peer: Record,
        relay_policy: RelayPolicy,
    ) -> Result<(PeerId, ManagedPeer), PeerError> {
        let (ptx, prx) = mpsc::channel::<MainThreadMessage>(32);
        let (addr, port) = loaded_peer.network_addr();
        if !self.connector.can_connect(&addr) {
            let mut db_lock = self.db.lock().await;
            db_lock.failed(&loaded_peer);
            return Err(PeerError::UnreachableSocketAddr);
        }
        crate::debug!(format!("Connecting to {:?}:{}", addr, port));
        self.current_id.increment();
        let mut peer = Peer::new(
            self.current_id,
            loaded_peer.clone(),
            self.network,
            self.block_type,
            relay_policy,
            self.mtx.clone(),
            prx,
            Arc::clone(&self.dialog),
            Arc::clone(&self.db),
            self.timeout_config,
            Arc::clone(&self.tx_queue),
        );
        // Connect inside the peer's task: an unreachable address must not hold up the node,
        // which keeps serving the peers it has while this one connects.
        let connector = self.connector.clone();
        let handshake_timeout = self.timeout_config.handshake_timeout;
        let db = Arc::clone(&self.db);
        let dialog = Arc::clone(&self.dialog);
        let record = loaded_peer.clone();
        let handle = tokio::spawn(async move {
            let connection = match connector.connect(addr, port, handshake_timeout).await {
                Ok(connection) => connection,
                Err(e) => {
                    db.lock().await.failed(&record);
                    dialog.send_warning(Warning::CouldNotConnect);
                    return Err(e);
                }
            };
            peer.run(connection, connector.is_proxy()).await
        });
        Ok((
            self.current_id,
            ManagedPeer {
                record: loaded_peer,
                broadcast_min: FeeRate::BROADCAST_MIN,
                ptx,
                handle,
            },
        ))
    }

    // Set the minimum fee rate this peer will accept
    pub fn set_broadcast_min(&mut self, nonce: PeerId, fee_rate: FeeRate) {
        if let Some(peer) = self.map.get_mut(&nonce) {
            peer.broadcast_min = fee_rate;
        }
    }

    // Set the services of a peer
    pub fn set_services(&mut self, nonce: PeerId, flags: ServiceFlags) {
        if let Some(peer) = self.map.get_mut(&nonce) {
            peer.record.update_service_flags(flags);
        }
    }

    // The minimum fee rate to successfully broadcast a transaction to all peers
    pub fn broadcast_min(&self) -> FeeRate {
        self.map
            .values()
            .map(|peer| peer.broadcast_min)
            .max()
            .unwrap_or(FeeRate::BROADCAST_MIN)
    }

    pub fn address_of(&self, nonce: PeerId) -> Option<AddrV2> {
        self.address_and_port_of(nonce).map(|(addr, _)| addr)
    }

    pub fn address_and_port_of(&self, nonce: PeerId) -> Option<(AddrV2, u16)> {
        self.map.get(&nonce).map(|peer| peer.record.network_addr())
    }

    pub fn peer_info(&self) -> Vec<(AddrV2, ServiceFlags)> {
        self.map
            .values()
            .map(|peer| (peer.record.network_addr().0, peer.record.service_flags()))
            .collect()
    }

    // Send a message to the specified peer
    pub fn send_message(&self, nonce: PeerId, message: MainThreadMessage) {
        if let Some(peer) = self.map.get(&nonce) {
            deliver(&peer.ptx, &peer.handle, message);
            return;
        }
        match &self.gossip {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer,
            } => {
                if let Some(peer) = active_peer {
                    if peer.id == nonce {
                        deliver(&peer.ptx, &peer.handle, message);
                    }
                }
            }
            GossipSubscriptionStatus::Unsubscribed => (),
        }
    }

    // Broadcast to all connected peers, returning if at least one peer received the message.
    pub fn broadcast(&self, message: MainThreadMessage) -> bool {
        let active = self.map.values().filter(|peer| !peer.handle.is_finished());
        let mut sends = Vec::new();
        for peer in active {
            sends.push(deliver(&peer.ptx, &peer.handle, message.clone()));
        }
        sends.into_iter().any(|res| res)
    }

    // Send to a random peer, returning true if the message was sent.
    pub fn send_random(&self, message: MainThreadMessage) -> bool {
        let mut rng = StdRng::from_entropy();
        if let Some((_, peer)) = self.map.iter().choose(&mut rng) {
            return deliver(&peer.ptx, &peer.handle, message);
        }
        false
    }

    // Pull a peer from the configuration if we have one. If not, select a random peer from the database,
    // as long as it is not from the same netgroup. If there are no peers in the database, try DNS.
    // When `whitelist_only` is set, only whitelist peers are used.
    pub async fn next_peer(&mut self) -> Option<Record> {
        if self.retries_configured_peers() && self.whitelist.is_empty() {
            self.retry_configured();
        }
        while let Some(peer) = self.whitelist.pop() {
            let port = peer
                .port
                .unwrap_or(default_port_from_network(&self.network));
            let addr = match peer.address {
                TrustedPeerInner::Addr(addr) => addr,
                TrustedPeerInner::Hostname(host) => {
                    crate::debug!(format!("Resolving hostname {host}:{port}"));
                    let lookup = match &self.connector {
                        ConnectionType::ClearNet => tokio::net::lookup_host((host.as_str(), port))
                            .await
                            .ok()
                            .map(|iter| iter.map(|sa| sa.ip()).collect::<Vec<IpAddr>>()),
                        ConnectionType::Socks5Proxy(proxy) => {
                            resolve_hostname_socks5(proxy.0, &host)
                                .await
                                .map(|ip| vec![ip])
                        }
                    };
                    match lookup {
                        Some(ips) => {
                            let resolved: Vec<AddrV2> = ips
                                .into_iter()
                                .map(|ip| match ip {
                                    IpAddr::V4(ip) => AddrV2::Ipv4(ip),
                                    IpAddr::V6(ip) => AddrV2::Ipv6(ip),
                                })
                                .collect();
                            if resolved.is_empty() {
                                crate::debug!(format!(
                                    "Hostname {host} resolved to no addresses, skipping"
                                ));
                                continue;
                            }
                            if matches!(self.configured.as_slice(), [one] if matches!(&one.address, TrustedPeerInner::Hostname(name) if name == &host))
                            {
                                self.single_name_addresses.clone_from(&resolved);
                            }
                            crate::debug!(format!(
                                "Resolved {host} to {} address(es)",
                                resolved.len()
                            ));
                            // Push every resolved address onto the whitelist so each is tried on
                            // a subsequent call. Reversed so the resolver's preferred order is
                            // preserved under LIFO pop.
                            for resolved_addr in resolved.into_iter().rev() {
                                self.whitelist.push(TrustedPeer {
                                    address: TrustedPeerInner::Addr(resolved_addr),
                                    port: Some(port),
                                    known_services: peer.known_services,
                                });
                            }
                            continue;
                        }
                        None => {
                            crate::debug!(format!("Failed to resolve hostname {host}"));
                            continue;
                        }
                    }
                }
            };
            crate::debug!("Using a configured peer");
            return Some(Record::new(addr, port, peer.known_services, &LOCAL_HOST));
        }
        if self.whitelist_only {
            return None;
        }
        let mut db_lock = self.db.lock().await;
        if db_lock.is_empty() {
            crate::debug!("Bootstrapping peers with DNS");
            let new_peers = bootstrap_dns(self.network, &self.connector)
                .await
                .into_iter()
                .map(|ip| match ip {
                    IpAddr::V4(ip) => AddrV2::Ipv4(ip),
                    IpAddr::V6(ip) => AddrV2::Ipv6(ip),
                })
                .collect::<Vec<AddrV2>>();
            crate::debug!(format!("Adding {} sourced from DNS", new_peers.len()));
            let addr_iter = new_peers
                .into_iter()
                .map(|ip| bitcoin::p2p::address::AddrV2Message {
                    time: 0,
                    services: ServiceFlags::NONE,
                    addr: ip,
                    port: default_port_from_network(&self.network),
                });
            let source = AddrV2::Ipv4(Ipv4Addr::new(1, 1, 1, 1));
            db_lock.add_gossiped(addr_iter, &source);
        }
        // The address book holds the peers we are connected to: picking one of them again
        // would open a second connection to the same node.
        let connected = self.connected();
        for _ in 0..MAX_SELECT_ATTEMPTS {
            let record = db_lock.select()?;
            if !connected.contains(&record.network_addr())
                && !self.excluded.contains(&record.network_addr().0)
            {
                return Some(record);
            }
        }
        crate::debug!("Every address picked is already connected");
        None
    }

    // Whether a node short of peers should keep running to reconnect to its configured peers.
    pub fn retries_configured_peers(&self) -> bool {
        self.retry_whitelist && !self.configured.is_empty()
    }

    // Queue the configured peers we are not connected to, at most once per retry delay.
    fn retry_configured(&mut self) {
        let now = Instant::now();
        if self.next_retry.is_some_and(|at| now < at) {
            return;
        }
        let connected = self.connected();
        let default_port = default_port_from_network(&self.network);
        self.whitelist = self
            .configured
            .iter()
            .filter(|peer| match &peer.address {
                TrustedPeerInner::Addr(addr) => {
                    !connected.contains(&(addr.clone(), peer.port.unwrap_or(default_port)))
                }
                TrustedPeerInner::Hostname(_) => true,
            })
            .cloned()
            .collect();
        self.next_retry = Some(now + self.retry_delay);
        self.retry_delay = (self.retry_delay * 2).min(MAX_RETRY_DELAY);
    }

    // The next peer for the race to try: a configured peer, or else one from the address book
    // that announces compact filters. Never a peer we are already connected to. Most addresses
    // in the book serve no filters, and a candidate that cannot serve them only delays the race.
    pub async fn next_candidate(&mut self) -> Option<Record> {
        if let Some(TrustedPeer {
            address: TrustedPeerInner::Addr(addr),
            port,
            ..
        }) = self.whitelist.last()
        {
            // Leave a configured peer we are connected to in place, for a caller that wants a
            // second connection to it, like the gossip listener.
            let port = port.unwrap_or(default_port_from_network(&self.network));
            if self.connected().contains(&(addr.clone(), port)) {
                return None;
            }
        }
        if !self.whitelist.is_empty() {
            let record = self.next_peer().await?;
            if self.connected().contains(&record.network_addr()) {
                return None;
            }
            return Some(record);
        }
        if self.whitelist_only {
            return None;
        }
        let connected = self.connected();
        let db_lock = self.db.lock().await;
        for _ in 0..CANDIDATE_SELECT_ATTEMPTS {
            let record = db_lock.select()?;
            if record.service_flags().has(ServiceFlags::COMPACT_FILTERS)
                && !connected.contains(&record.network_addr())
                && !self.excluded.contains(&record.network_addr().0)
            {
                return Some(record);
            }
        }
        None
    }

    // Address and port of every live connection.
    fn connected(&self) -> Vec<(AddrV2, u16)> {
        self.map
            .values()
            .filter(|peer| !peer.handle.is_finished())
            .map(|peer| peer.record.network_addr())
            .collect()
    }

    // We tried this peer and successfully connected.
    pub async fn tried(&mut self, nonce: PeerId) {
        self.retry_delay = MIN_RETRY_DELAY;
        if let Some(peer) = self.map.get(&nonce) {
            let mut db = self.db.lock().await;
            db.tried(&peer.record);
        }
    }

    // This peer misbehaved in some way.
    pub async fn ban(&mut self, nonce: PeerId) {
        if let Some(peer) = self.map.get(&nonce) {
            let mut db = self.db.lock().await;
            db.ban(&peer.record);
        }
    }

    pub async fn subscribe_to_gossip(
        &mut self,
        scripts: HashSet<ScriptBuf>,
        txins: HashSet<OutPoint>,
    ) -> Option<Receiver<Transaction>> {
        match core::mem::take(&mut self.gossip) {
            GossipSubscriptionStatus::Unsubscribed => {
                let (tx, rx) = mpsc::channel(64);
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor: Arc::new(Mutex::new(GossipMonitor::new(scripts, txins, tx))),
                    active_peer: None,
                };
                Some(rx)
            }
            GossipSubscriptionStatus::Subscribed {
                monitor,
                active_peer,
            } => {
                monitor.lock().await.extend(scripts, txins);
                self.gossip = GossipSubscriptionStatus::Subscribed {
                    monitor,
                    active_peer,
                };
                None
            }
        }
    }

    pub fn unsubscribe_from_gossip(&mut self) {
        match core::mem::take(&mut self.gossip) {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer,
            } => {
                if let Some(peer) = active_peer {
                    deliver(&peer.ptx, &peer.handle, MainThreadMessage::Disconnect);
                }
                self.gossip = GossipSubscriptionStatus::Unsubscribed;
            }
            GossipSubscriptionStatus::Unsubscribed => (),
        }
    }

    // Should a new connection be established to monitor transaction gossip.
    pub fn needs_gossip_listener(&self) -> bool {
        match &self.gossip {
            GossipSubscriptionStatus::Subscribed {
                monitor: _,
                active_peer,
            } => active_peer
                .as_ref()
                .is_none_or(|peer| peer.handle.is_finished()),
            GossipSubscriptionStatus::Unsubscribed => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bitcoin::p2p::address::AddrV2Message;
    use tokio::sync::mpsc;

    use super::*;

    fn peer_map(whitelist: Whitelist) -> PeerMap {
        peer_map_retrying(whitelist, false)
    }

    fn peer_map_retrying(whitelist: Whitelist, retry_whitelist: bool) -> PeerMap {
        let (mtx, _) = mpsc::channel(1);
        let (info_tx, _) = mpsc::channel(1);
        let (warn_tx, _) = mpsc::channel(1);
        let (event_tx, _) = mpsc::unbounded_channel();
        PeerMap::new(
            mtx,
            Network::Bitcoin,
            BlockType::default(),
            whitelist,
            false,
            retry_whitelist,
            Arc::new(Dialog::new(info_tx, warn_tx, event_tx)),
            ConnectionType::ClearNet,
            PeerTimeoutConfig::default(),
        )
    }

    fn gossiped(last: u8, services: ServiceFlags) -> AddrV2Message {
        AddrV2Message {
            time: 0,
            services,
            addr: AddrV2::Ipv4(Ipv4Addr::new(last, 0, 0, 1)),
            port: 8333,
        }
    }

    fn configured(last: u8) -> TrustedPeer {
        TrustedPeer::from_ip(IpAddr::V4(Ipv4Addr::new(last, 0, 0, 1)))
    }

    // One address in the book, so picking from it never resolves the DNS seeds.
    async fn with_one_gossiped(peers: PeerMap) -> PeerMap {
        peers.db.lock().await.add_gossiped(
            [gossiped(9, ServiceFlags::NETWORK)].into_iter(),
            &AddrV2::Ipv4(Ipv4Addr::new(1, 1, 1, 1)),
        );
        peers
    }

    fn is_configured(record: &Record) -> bool {
        record.network_addr().0 == AddrV2::Ipv4(Ipv4Addr::new(7, 0, 0, 1))
    }

    #[tokio::test]
    async fn configured_peers_are_tried_again_once_all_were_tried() {
        let mut peers = with_one_gossiped(peer_map_retrying(vec![configured(7)], true)).await;
        assert!(is_configured(&peers.next_peer().await.unwrap()));
        assert!(is_configured(&peers.next_peer().await.unwrap()));
        // Retries back off: right after one, the address book is used instead.
        assert!(!is_configured(&peers.next_peer().await.unwrap()));
    }

    #[tokio::test]
    async fn one_configured_sync_peer_can_also_receive_transaction_gossip() {
        for (network, whitelist_only) in [(Network::Regtest, false), (Network::Bitcoin, true)] {
            let target: std::net::SocketAddr = "127.0.0.1:28444".parse().unwrap();
            let mut peers = with_one_gossiped(peer_map_retrying(
                vec![TrustedPeer::from_socket_addr(target)],
                true,
            ))
            .await;
            peers.network = network;
            peers.whitelist_only = whitelist_only;
            assert!(
                peers.next_gossip_peer().await.is_none(),
                "wait until the selected sync peer connects"
            );
            let mut record = peers.next_peer().await.unwrap();
            record.update_service_flags(ServiceFlags::NETWORK);
            let (ptx, _) = mpsc::channel(1);
            peers.map.insert(
                PeerId(1),
                ManagedPeer {
                    record,
                    broadcast_min: FeeRate::BROADCAST_MIN,
                    ptx,
                    handle: tokio::spawn(std::future::pending()),
                },
            );
            let gossip = peers.next_gossip_peer().await.unwrap();
            assert_eq!(
                gossip.network_addr(),
                (AddrV2::Ipv4(Ipv4Addr::LOCALHOST), target.port())
            );
            assert!(
                peers.next_gossip_peer().await.is_none(),
                "throttle a failed relay connection"
            );
        }
    }

    #[tokio::test]
    async fn without_retries_configured_peers_are_tried_once() {
        let mut peers = with_one_gossiped(peer_map(vec![configured(7)])).await;
        assert!(is_configured(&peers.next_peer().await.unwrap()));
        assert!(!is_configured(&peers.next_peer().await.unwrap()));
    }

    #[tokio::test]
    async fn a_race_candidate_announces_compact_filters() {
        let mut peers = peer_map(Vec::new());
        let cbf = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS;
        let source = AddrV2::Ipv4(Ipv4Addr::new(1, 1, 1, 1));
        peers
            .db
            .lock()
            .await
            .add_gossiped([gossiped(99, cbf)].into_iter(), &source);
        assert!(peers
            .next_candidate()
            .await
            .unwrap()
            .service_flags()
            .has(cbf));

        // With a mixed book the limited random sample can legitimately miss the
        // one filter peer. Any candidate actually offered must still serve filters.
        let addrs = (1..=20).map(|i| gossiped(i, ServiceFlags::NETWORK));
        peers.db.lock().await.add_gossiped(addrs, &source);
        for _ in 0..20 {
            if let Some(candidate) = peers.next_candidate().await {
                assert!(candidate.service_flags().has(cbf));
            }
        }
    }

    #[tokio::test]
    async fn without_a_peer_announcing_filters_there_is_no_candidate() {
        let mut peers = peer_map(Vec::new());
        let addrs = (1..=5).map(|i| gossiped(i, ServiceFlags::NETWORK));
        peers
            .db
            .lock()
            .await
            .add_gossiped(addrs, &AddrV2::Ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(peers.next_candidate().await.is_none());
    }
}

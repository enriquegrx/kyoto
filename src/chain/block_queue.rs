use std::{collections::VecDeque, time::Duration};

use bitcoin::BlockHash;
use tokio::{sync::oneshot, time::Instant};

use crate::{error::FetchBlockError, messages::ClientRequest, BlockType, IndexedBlock};

const RETRY_PADDING: Duration = Duration::from_secs(1);
/// Blocks requested at once. Each is retried on its own when it does not arrive in time.
pub(crate) const BLOCKS_IN_FLIGHT: usize = 4;
// Keep enough history for late replies from earlier in-flight windows.
const RECENT_REQUESTS: usize = 256;

#[derive(Debug)]
pub(crate) struct BlockQueue {
    queue: VecDeque<Request>,
    // Requested and not yet received, with the time of the last request.
    in_flight: Vec<(Request, Instant)>,
    max_in_flight: usize,
    spam_limit: Duration,
    recently_finished: VecDeque<BlockHash>,
}

impl BlockQueue {
    pub(crate) fn new(response_timeout: Duration) -> Self {
        Self::with_in_flight(response_timeout, BLOCKS_IN_FLIGHT)
    }

    fn with_in_flight(response_timeout: Duration, max_in_flight: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            in_flight: Vec::new(),
            max_in_flight: max_in_flight.max(1),
            spam_limit: response_timeout + RETRY_PADDING,
            recently_finished: VecDeque::new(),
        }
    }

    pub(crate) fn add(&mut self, request: impl Into<Request>) {
        let request: Request = request.into();
        self.queue.push_front(request)
    }

    /// The next block to request: one that did not arrive in time, or else the oldest
    /// queued one while fewer than `max_in_flight` are requested. A block already
    /// requested waits in the queue until it arrives.
    pub(crate) fn pop(&mut self) -> Option<(BlockHash, Option<BlockType>)> {
        let now = Instant::now();
        if let Some((request, sent)) = self
            .in_flight
            .iter_mut()
            .find(|(_, sent)| now.duration_since(*sent) >= self.spam_limit)
        {
            *sent = now;
            return Some((request.hash, request.block_type));
        }
        if self.in_flight.len() >= self.max_in_flight {
            return None;
        }
        let position = self
            .queue
            .iter()
            .rposition(|queued| !self.in_flight.iter().any(|(r, _)| r.hash == queued.hash))?;
        let request = self.queue.remove(position)?;
        let next = (request.hash, request.block_type);
        self.in_flight.push((request, now));
        Some(next)
    }

    pub(crate) fn process_block(&mut self, block: &BlockHash) -> ProcessBlockResponse {
        if let Some(position) = self.in_flight.iter().position(|(r, _)| r.hash.eq(block)) {
            let (request, _) = self.in_flight.remove(position);
            self.remember(*block);
            return ProcessBlockResponse::Accepted {
                block_recipient: request.recipient,
            };
        }
        if self.was_recently_requested(block) {
            return ProcessBlockResponse::LateResponse;
        }
        ProcessBlockResponse::UnknownHash
    }

    #[allow(unused)]
    pub(crate) fn complete(&self) -> bool {
        self.in_flight.is_empty() && self.queue.is_empty()
    }

    pub(crate) fn remove(&mut self, hashes: &[BlockHash]) {
        self.queue.retain(|request| !hashes.contains(&request.hash));
        for hash in hashes {
            if let Some(index) = self
                .in_flight
                .iter()
                .position(|(request, _)| request.hash == *hash)
            {
                self.in_flight.swap_remove(index);
                self.remember(*hash);
            }
        }
    }

    fn remember(&mut self, hash: BlockHash) {
        if self.recently_finished.len() == RECENT_REQUESTS {
            self.recently_finished.pop_front();
        }
        self.recently_finished.push_back(hash);
    }

    pub(crate) fn was_recently_requested(&self, hash: &BlockHash) -> bool {
        self.recently_finished.contains(hash)
    }

    #[cfg(test)]
    fn in_flight(&self) -> Vec<BlockHash> {
        self.in_flight.iter().map(|(r, _)| r.hash).collect()
    }
}

#[derive(Debug)]
pub(crate) struct Request {
    hash: BlockHash,
    block_type: Option<BlockType>,
    recipient: oneshot::Sender<Result<IndexedBlock, FetchBlockError>>,
}

impl Request {
    fn from_block_request(
        block_request: ClientRequest<
            (BlockHash, Option<BlockType>),
            Result<IndexedBlock, FetchBlockError>,
        >,
    ) -> Self {
        let ((hash, block_type), oneshot) = block_request.into_values();
        Self {
            hash,
            block_type,
            recipient: oneshot,
        }
    }
}

impl From<ClientRequest<(BlockHash, Option<BlockType>), Result<IndexedBlock, FetchBlockError>>>
    for Request
{
    fn from(
        value: ClientRequest<(BlockHash, Option<BlockType>), Result<IndexedBlock, FetchBlockError>>,
    ) -> Self {
        Request::from_block_request(value)
    }
}

#[derive(Debug)]
pub(crate) enum ProcessBlockResponse {
    Accepted {
        block_recipient: oneshot::Sender<Result<IndexedBlock, FetchBlockError>>,
    },
    LateResponse,
    UnknownHash,
}

#[cfg(test)]
mod test {
    use std::str::FromStr;
    use std::time::Duration;

    use super::*;

    fn three_block_hashes() -> [BlockHash; 3] {
        let hash_1 =
            BlockHash::from_str("0000007a93b953158a12aef32eb9cc4366eb1eea5892fb04afbeec421c29319d")
                .unwrap();
        let hash_2 =
            BlockHash::from_str("0000009e41d363546c5126c045bdef80e863324ac87f2bec88927a53662f6c0b")
                .unwrap();
        let hash_3 =
            BlockHash::from_str("000000254633c01d43534d80981c3d1e0f4f3541cce2af68084e7631832d2572")
                .unwrap();
        [hash_1, hash_2, hash_3]
    }

    trait DummyRequestExt {
        fn dummy_request(&self) -> Request;
    }

    impl DummyRequestExt for BlockHash {
        fn dummy_request(&self) -> Request {
            let (tx, _rx) = oneshot::channel();
            let client_request = ClientRequest::new((*self, None), tx);
            Request::from_block_request(client_request)
        }
    }

    #[test]
    fn test_block_queue() {
        let [hash_1, hash_2, hash_3] = three_block_hashes();
        let mut queue = BlockQueue::with_in_flight(Duration::from_secs(5), 1);
        queue.add(hash_1.dummy_request());
        queue.add(hash_2.dummy_request());
        queue.add(hash_3.dummy_request());
        queue.add(hash_1.dummy_request());
        assert_eq!(queue.queue.len(), 4);
        assert_eq!(queue.pop(), Some((hash_1, None)));
        assert_eq!(queue.pop(), None);
        assert_eq!(queue.in_flight(), vec![hash_1]);
        queue.process_block(&hash_1);
        assert!(queue.in_flight().is_empty());
        assert_eq!(queue.pop(), Some((hash_2, None)));
        assert_eq!(queue.in_flight(), vec![hash_2]);
        queue.process_block(&hash_2);
        assert_eq!(queue.pop(), Some((hash_3, None)));
        assert!(!queue.complete());
        assert_eq!(queue.pop(), None);
        assert!(!queue.complete());
        queue.process_block(&hash_2);
        assert!(!queue.complete());
        queue.process_block(&hash_3);
        assert!(!queue.complete());
        assert_eq!(queue.pop(), Some((hash_1, None)));
        queue.process_block(&hash_1);
        assert!(queue.complete());
    }

    #[tokio::test(start_paused = true)]
    async fn test_laggy_peer() {
        let [hash_1, hash_2, hash_3] = three_block_hashes();
        let mut queue = BlockQueue::with_in_flight(Duration::from_secs(5), 1);
        queue.add(hash_1.dummy_request());
        queue.add(hash_2.dummy_request());
        queue.add(hash_3.dummy_request());
        assert_eq!(queue.queue.len(), 3);
        assert_eq!(queue.pop(), Some((hash_1, None)));
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(queue.pop(), Some((hash_1, None)));
        assert_eq!(queue.in_flight(), vec![hash_1]);
        queue.process_block(&hash_1);
        assert!(queue.in_flight().is_empty());
        assert_eq!(queue.pop(), Some((hash_2, None)));
        assert_eq!(queue.in_flight(), vec![hash_2]);
        queue.process_block(&hash_2);
        assert_eq!(queue.pop(), Some((hash_3, None)));
        assert!(!queue.complete());
        assert_eq!(queue.pop(), None);
        assert!(!queue.complete());
        let response = queue.process_block(&hash_2);
        assert!(matches!(response, ProcessBlockResponse::LateResponse));
        assert!(!queue.complete());
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(queue.pop(), Some((hash_3, None)));
        assert!(!queue.complete());
        queue.process_block(&hash_3);
        assert!(queue.complete());
        assert_eq!(queue.pop(), None);
        let response = queue.process_block(&hash_3);
        assert!(matches!(response, ProcessBlockResponse::LateResponse));
    }

    #[test]
    fn test_blocks_removed() {
        let [hash_1, hash_2, hash_3] = three_block_hashes();
        let mut queue = BlockQueue::with_in_flight(Duration::from_secs(5), 1);
        queue.add(hash_1.dummy_request());
        queue.add(hash_2.dummy_request());
        queue.add(hash_3.dummy_request());
        queue.add(hash_1.dummy_request());
        assert_eq!(queue.queue.len(), 4);
        assert_eq!(queue.pop(), Some((hash_1, None)));
        assert_eq!(queue.in_flight(), vec![hash_1]);
        queue.remove(&[hash_1]);
        assert!(queue.in_flight().is_empty());
        queue.remove(&[hash_2]);
        assert_eq!(queue.queue.len(), 1);
        assert_eq!(queue.pop(), Some((hash_3, None)));
    }

    #[tokio::test(start_paused = true)]
    async fn several_blocks_are_requested_at_once_and_retried_one_by_one() {
        let [hash_1, hash_2, hash_3] = three_block_hashes();
        let mut queue = BlockQueue::with_in_flight(Duration::from_secs(5), 2);
        queue.add(hash_1.dummy_request());
        queue.add(hash_2.dummy_request());
        queue.add(hash_3.dummy_request());
        assert_eq!(queue.pop(), Some((hash_1, None)));
        assert_eq!(queue.pop(), Some((hash_2, None)));
        assert_eq!(queue.pop(), None);
        // The second arrives first: the third takes its place.
        assert!(matches!(
            queue.process_block(&hash_2),
            ProcessBlockResponse::Accepted { .. }
        ));
        assert_eq!(queue.pop(), Some((hash_3, None)));
        assert_eq!(queue.pop(), None);
        // The first does not arrive in time and is asked again, alone.
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(queue.pop(), Some((hash_1, None)));
        assert_eq!(queue.pop(), Some((hash_3, None)));
        assert_eq!(queue.pop(), None);
        queue.process_block(&hash_1);
        queue.process_block(&hash_3);
        assert!(queue.complete());
    }

    #[test]
    fn a_block_requested_twice_is_not_in_flight_twice() {
        let [hash_1, hash_2, _] = three_block_hashes();
        let mut queue = BlockQueue::with_in_flight(Duration::from_secs(5), 3);
        queue.add(hash_1.dummy_request());
        queue.add(hash_1.dummy_request());
        queue.add(hash_2.dummy_request());
        assert_eq!(queue.pop(), Some((hash_1, None)));
        assert_eq!(queue.pop(), Some((hash_2, None)));
        assert_eq!(queue.pop(), None);
        queue.process_block(&hash_1);
        assert_eq!(queue.pop(), Some((hash_1, None)));
    }

    #[test]
    fn removed_blocks_leave_the_requests_in_flight() {
        let [hash_1, hash_2, hash_3] = three_block_hashes();
        let mut queue = BlockQueue::with_in_flight(Duration::from_secs(5), 2);
        queue.add(hash_1.dummy_request());
        queue.add(hash_2.dummy_request());
        queue.add(hash_3.dummy_request());
        queue.pop();
        queue.pop();
        queue.remove(&[hash_1]);
        assert_eq!(queue.in_flight(), vec![hash_2]);
        assert!(matches!(
            queue.process_block(&hash_1),
            ProcessBlockResponse::LateResponse
        ));
        assert_eq!(queue.pop(), Some((hash_3, None)));
    }

    #[test]
    fn recent_responses_are_bounded_and_evicted_blocks_can_be_requested_again() {
        use bitcoin::hashes::Hash;
        let mut queue = BlockQueue::new(Duration::from_secs(5));
        let oldest = BlockHash::all_zeros();
        for index in 0..=RECENT_REQUESTS {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&(index as u32).to_le_bytes());
            let hash = BlockHash::from_byte_array(bytes);
            queue.add(hash.dummy_request());
            assert_eq!(queue.pop(), Some((hash, None)));
            assert!(matches!(
                queue.process_block(&hash),
                ProcessBlockResponse::Accepted { .. }
            ));
            assert!(queue.was_recently_requested(&hash));
        }
        assert_eq!(queue.recently_finished.len(), RECENT_REQUESTS);
        assert!(matches!(
            queue.process_block(&oldest),
            ProcessBlockResponse::UnknownHash
        ));
        queue.add(oldest.dummy_request());
        assert_eq!(queue.pop(), Some((oldest, None)));
        assert!(matches!(
            queue.process_block(&oldest),
            ProcessBlockResponse::Accepted { .. }
        ));
    }
}

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::rpcwire::messages::CompleteRpcMessage;

/// `TransactionTracker` tracks the state of transactions to detect retransmissions.
#[derive(Debug)]
pub struct TransactionTracker {
    retention_period: Duration,
    transactions: RwLock<HashMap<String, Arc<Mutex<ClientTransactions>>>>,
    max_active_transactions: u16,
    trim_limit: usize,
}

impl TransactionTracker {
    #[must_use]
    pub fn new(
        retention_period: Duration,
        max_active_transactions: u16,
        trim_limit: usize,
    ) -> Self {
        Self {
            retention_period,
            transactions: RwLock::new(HashMap::new()),
            max_active_transactions,
            trim_limit,
        }
    }

    pub(crate) fn start_transaction(
        &self,
        client_addr: &str,
        xid: u32,
        now: Instant,
        handling: DuplicateHandling,
    ) -> Result<TransactionStart, TransactionError> {
        // First, we check if client is already in the transactions map
        {
            let transactions = self
                .transactions
                .read()
                .expect("unable to unlock transactions mutex");

            if let Some(client_transactions) = transactions.get(client_addr) {
                return self.start_client_transaction(client_transactions, xid, now, handling);
            }
        }

        // If client is not in the transactions map, we need to add it
        // It's possible that another thread added it while we were checking, so we need to
        // check again
        let mut transactions = self.transactions.write().expect("lock is poisoned");

        let val = transactions
            .entry(client_addr.to_owned())
            .or_insert_with(|| self.new_client_transactions(now));

        self.start_client_transaction(val, xid, now, handling)
    }

    fn start_client_transaction(
        &self,
        client: &Arc<Mutex<ClientTransactions>>,
        xid: u32,
        now: Instant,
        handling: DuplicateHandling,
    ) -> Result<TransactionStart, TransactionError> {
        let mut client_lock = client.lock().expect("lock is poisoned");
        match client_lock.add_transaction(xid, now, handling, self.retention_period)? {
            Some(reply) => Ok(TransactionStart::Replay(reply)),
            None => Ok(TransactionStart::Process(TransactionLock::new(
                Arc::clone(client),
                xid,
                self.retention_period,
            ))),
        }
    }

    fn new_client_transactions(&self, now: Instant) -> Arc<Mutex<ClientTransactions>> {
        Arc::new(Mutex::new(ClientTransactions::new(
            now,
            self.max_active_transactions,
            self.trim_limit,
        )))
    }

    pub(crate) fn cleanup(&self, now: Instant) {
        let mut transactions = self.transactions.write().expect("lock is poisoned");

        transactions.retain(|_, client_transactions| {
            let mut client_lock = client_transactions.lock().expect("lock is poisoned");
            if client_lock.is_active(now, self.retention_period) {
                client_lock.remove_old_transactions(now, self.retention_period);
                true
            } else {
                // If the client is not active, we remove it from the map
                false
            }
        });
    }
}

#[derive(Debug)]
pub(crate) enum TransactionStart {
    Process(TransactionLock),
    Replay(CompleteRpcMessage),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DuplicateHandling {
    Suppress,
    RetryStatistics,
    ReplayReply {
        procedure: u32,
        arguments: sha2::digest::Output<sha2::Sha256>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionError {
    AlreadyExists,
    TooManyRequests,
}

impl std::fmt::Display for TransactionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyExists => write!(f, "transaction already exists"),
            Self::TooManyRequests => write!(f, "too many requests"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransactionState {
    InProgress(Option<Instant>),
    Completed(Instant),
}

#[derive(Debug)]
struct Transaction {
    xid: u32,
    state: TransactionState,
    handling: DuplicateHandling,
    reply: Option<CompleteRpcMessage>,
}

impl Transaction {
    const fn in_progress(xid: u32, handling: DuplicateHandling) -> Self {
        Self {
            xid,
            state: TransactionState::InProgress(None),
            handling,
            reply: None,
        }
    }

    fn restart_transaction(&mut self) {
        let TransactionState::Completed(completed_at) = self.state else {
            unreachable!("transaction is still in progress");
        };
        self.state = TransactionState::InProgress(Some(completed_at));
    }

    fn complete(&mut self, now: Instant) {
        let TransactionState::InProgress(first_completion) = self.state else {
            panic!("transaction is already completed");
        };
        // The original completion time keeps retries from delaying cache eviction.
        self.state = TransactionState::Completed(first_completion.unwrap_or(now));
    }

    fn is_stale(&self, now: Instant, max_age: Duration) -> bool {
        match self.state {
            TransactionState::InProgress(_) => false,
            TransactionState::Completed(tx_time) => now - tx_time > max_age,
        }
    }
}

#[derive(Debug)]
struct ClientTransactions {
    // Sorted by the xid of the transaction
    // In general, it's expected that transactions from the same host will be in order
    transactions: VecDeque<Transaction>,
    last_active: Instant,
    active_transactions: u16,
    max_active_transactions: u16,
    trim_limit: usize,
}

impl ClientTransactions {
    /// Creates a new `ClientTransactions` instance with the given parameters.
    /// `max_active_transactions` is the maximum number of transactions that can be active at the
    /// same time.
    /// `trim_limit` is the soft limit for number of transactions that can be kept in memory.
    /// `max_active_transactions` should be less than `trim_limit`.
    fn new(now: Instant, max_active_transactions: u16, trim_limit: usize) -> Self {
        assert!((max_active_transactions as usize) < trim_limit);
        Self {
            transactions: VecDeque::new(),
            last_active: now,
            active_transactions: 0,
            max_active_transactions,
            trim_limit,
        }
    }
    // Finds a transaction by its xid taking into account that the list is sorted
    #[allow(clippy::option_if_let_else)]
    fn find_transaction(&self, xid: u32) -> Result<usize, usize> {
        use std::cmp::Ordering;
        if let Some(last_tx) = self.transactions.back() {
            match last_tx.xid.cmp(&xid) {
                // transaction is the last one, so we can return it directly
                Ordering::Equal => Ok(self.transactions.len() - 1),
                // transaction does not exist, so we return the position where it should be inserted
                Ordering::Less => Err(self.transactions.len()),
                // transaction is not the last one, so we need to do a binary search
                Ordering::Greater => self.transactions.binary_search_by_key(&xid, |t| t.xid),
            }
        } else {
            // transaction list is empty
            Err(0)
        }
    }

    fn add_transaction(
        &mut self,
        xid: u32,
        now: Instant,
        handling: DuplicateHandling,
        retention: Duration,
    ) -> Result<Option<CompleteRpcMessage>, TransactionError> {
        self.last_active = now;
        let mut position = self.find_transaction(xid);
        // A private Unix listener has no periodic cache cleaner.
        if let Ok(index) = position
            && self.transactions[index].is_stale(now, retention)
        {
            self.transactions.remove(index);
            position = Err(index);
        }
        if let Ok(index) = position {
            let existing = &self.transactions[index];
            if existing.handling != handling
                || !matches!(existing.state, TransactionState::Completed(_))
            {
                return Err(TransactionError::AlreadyExists);
            }
            match handling {
                DuplicateHandling::Suppress => return Err(TransactionError::AlreadyExists),
                DuplicateHandling::ReplayReply { .. } => {
                    return existing
                        .reply
                        .clone()
                        .map(Some)
                        .ok_or(TransactionError::AlreadyExists);
                }
                DuplicateHandling::RetryStatistics => {}
            }
        }
        if self.active_transactions >= self.max_active_transactions {
            return Err(TransactionError::TooManyRequests);
        }
        self.active_transactions += 1;
        match position {
            Ok(index) => self.transactions[index].restart_transaction(),
            Err(index) => self
                .transactions
                .insert(index, Transaction::in_progress(xid, handling)),
        }
        self.trim_if_needed();
        Ok(None)
    }

    fn complete_transaction(&mut self, xid: u32, now: Instant, reply: Option<CompleteRpcMessage>) {
        self.last_active = now;
        if let Ok(p) = self.find_transaction(xid) {
            self.transactions[p].complete(now);
            self.transactions[p].reply = reply;
            self.active_transactions -= 1;
        } else {
            // transaction not found, do nothing
        }
    }

    /// Removes transactions older than the specified `max_age`, starting from the beginning of the
    /// list.
    fn remove_old_transactions(&mut self, now: Instant, max_age: Duration) {
        while let Some(tx) = self.transactions.front() {
            if tx.is_stale(now, max_age) {
                self.transactions.pop_front();
            } else {
                break;
            }
        }
    }

    fn is_active(&self, now: Instant, max_age: Duration) -> bool {
        if now - self.last_active < max_age {
            true
        } else {
            self.has_active_transactions(now, max_age)
        }
    }

    fn has_active_transactions(&self, now: Instant, max_age: Duration) -> bool {
        self.transactions
            .iter()
            .any(|tx| !tx.is_stale(now, max_age))
    }

    // Remove the oldest transactions until we are below the trim limit
    #[allow(clippy::unwrap_used)]
    fn trim_if_needed(&mut self) {
        while self.transactions.len() > self.trim_limit {
            if matches!(
                self.transactions.front().unwrap().state,
                TransactionState::InProgress(_)
            ) {
                // If the transaction is still in progress, we can't remove it
                break;
            }
            self.transactions.pop_front();
        }
    }
}

#[derive(Debug)]
pub struct TransactionLock {
    transactions: Arc<Mutex<ClientTransactions>>,
    xid: u32,
    retention_period: Duration,
    reply: Option<CompleteRpcMessage>,
}

impl TransactionLock {
    const fn new(
        transactions: Arc<Mutex<ClientTransactions>>,
        xid: u32,
        retention_period: Duration,
    ) -> Self {
        Self {
            transactions,
            xid,
            retention_period,
            reply: None,
        }
    }

    pub(crate) fn remember_reply(&mut self, reply: &CompleteRpcMessage) {
        self.reply = Some(reply.clone());
    }
}

impl Drop for TransactionLock {
    fn drop(&mut self) {
        let now = Instant::now();
        let mut transactions = self.transactions.lock().expect("lock is poisoned");
        transactions.complete_transaction(self.xid, now, self.reply.take());
        transactions.remove_old_transactions(now, self.retention_period);
    }
}

pub struct Cleaner {
    tracker: Arc<TransactionTracker>,
    interval: Duration,
    stop: Arc<tokio::sync::Notify>,
}

impl Cleaner {
    pub const fn new(
        tracker: Arc<TransactionTracker>,
        interval: Duration,
        stop: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            tracker,
            interval,
            stop,
        }
    }

    pub async fn run(self) {
        tracing::debug!("Transaction tracker cleaner started");
        loop {
            tokio::select! {
                () = self.stop.notified() => break,
                () = tokio::time::sleep(self.interval) => {
                    self.tracker.cleanup(Instant::now());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::significant_drop_tightening)]

    use super::*;

    #[test]
    fn test_transaction() {
        let mut transaction = Transaction::in_progress(1, DuplicateHandling::RetryStatistics);
        assert_eq!(transaction.xid, 1);
        assert_eq!(transaction.state, TransactionState::InProgress(None));

        let now = Instant::now();
        transaction.complete(now);
        assert!(matches!(transaction.state, TransactionState::Completed(_)));

        let max_age = Duration::new(1, 0);
        assert!(!transaction.is_stale(now, max_age));
        assert!(transaction.is_stale(now + max_age + Duration::new(1, 0), max_age));

        transaction.restart_transaction();
        assert!(!transaction.is_stale(now + max_age, max_age));
        let retry_completed_at = now + max_age + Duration::from_secs(1);
        transaction.complete(retry_completed_at);
        assert_eq!(transaction.state, TransactionState::Completed(now));
        assert!(transaction.is_stale(retry_completed_at, max_age));
    }

    #[test]
    fn test_client_transactions() {
        let now = Instant::now();
        let mut client_transactions = ClientTransactions::new(now, 100, 1000);

        assert_eq!(client_transactions.transactions.len(), 0);
        assert!(client_transactions.last_active.elapsed() < Duration::new(1, 0));

        client_transactions
            .add_transaction(1, now, DuplicateHandling::Suppress, Duration::MAX)
            .unwrap();
        assert_eq!(client_transactions.transactions.len(), 1);
        assert_eq!(client_transactions.transactions[0].xid, 1);

        client_transactions.complete_transaction(1, now, None);
        assert_eq!(
            client_transactions.transactions[0].state,
            TransactionState::Completed(now)
        );

        client_transactions.remove_old_transactions(now + Duration::new(2, 0), Duration::new(1, 0));
        assert_eq!(client_transactions.transactions.len(), 0);
    }

    #[test]
    fn out_of_order_transactions() {
        let now = Instant::now();
        let mut client_transactions = ClientTransactions::new(now, 100, 1000);

        client_transactions
            .add_transaction(9, now, DuplicateHandling::Suppress, Duration::MAX)
            .unwrap();
        client_transactions
            .add_transaction(1, now, DuplicateHandling::Suppress, Duration::MAX)
            .unwrap();
        assert_eq!(collect_xids(&client_transactions)[..], [1, 9]);
        client_transactions
            .add_transaction(5, now, DuplicateHandling::Suppress, Duration::MAX)
            .unwrap();
        assert_eq!(collect_xids(&client_transactions)[..], [1, 5, 9]);
        client_transactions
            .add_transaction(2, now, DuplicateHandling::Suppress, Duration::MAX)
            .unwrap();
        assert_eq!(collect_xids(&client_transactions)[..], [1, 2, 5, 9]);
    }

    fn collect_xids(client: &ClientTransactions) -> Vec<u32> {
        client.transactions.iter().map(|t| t.xid).collect()
    }

    #[test]
    fn test_client_transactions_stale() {
        let now = Instant::now();
        let mut client_transactions = ClientTransactions::new(now, 100, 1000);

        client_transactions
            .add_transaction(1, now, DuplicateHandling::Suppress, Duration::MAX)
            .unwrap();
        client_transactions
            .add_transaction(2, now, DuplicateHandling::Suppress, Duration::MAX)
            .unwrap();
        client_transactions.complete_transaction(2, now, None);

        assert_eq!(client_transactions.transactions.len(), 2);
        assert_eq!(client_transactions.transactions[0].xid, 1);
        assert_eq!(client_transactions.transactions[1].xid, 2);
        assert_eq!(
            client_transactions.transactions[0].state,
            TransactionState::InProgress(None)
        );
        assert_eq!(
            client_transactions.transactions[1].state,
            TransactionState::Completed(now)
        );

        client_transactions.remove_old_transactions(now + Duration::new(2, 0), Duration::new(1, 0));
        assert_eq!(client_transactions.transactions.len(), 2);

        client_transactions.complete_transaction(1, now, None);
        assert_eq!(
            client_transactions.transactions[0].state,
            TransactionState::Completed(now)
        );
        assert_eq!(
            client_transactions.transactions[1].state,
            TransactionState::Completed(now)
        );
        client_transactions.remove_old_transactions(now + Duration::new(2, 0), Duration::new(1, 0));

        assert_eq!(client_transactions.transactions.len(), 0);
    }

    #[test]
    fn too_many_transactions() {
        let now = Instant::now();
        let mut client_transactions = ClientTransactions::new(now, 2, 1000);

        assert!(
            client_transactions
                .add_transaction(1, now, DuplicateHandling::Suppress, Duration::MAX)
                .is_ok()
        );
        assert!(
            client_transactions
                .add_transaction(2, now, DuplicateHandling::Suppress, Duration::MAX)
                .is_ok()
        );
        assert_eq!(
            client_transactions
                .add_transaction(3, now, DuplicateHandling::Suppress, Duration::MAX)
                .unwrap_err(),
            TransactionError::TooManyRequests
        );
    }

    #[test]
    fn already_exists() {
        let now = Instant::now();
        let mut client_transactions = ClientTransactions::new(now, 100, 1000);

        assert!(
            client_transactions
                .add_transaction(1, now, DuplicateHandling::Suppress, Duration::MAX)
                .is_ok()
        );
        assert_eq!(
            client_transactions
                .add_transaction(1, now, DuplicateHandling::Suppress, Duration::MAX)
                .unwrap_err(),
            TransactionError::AlreadyExists
        );
    }

    #[test]
    fn trim_limit() {
        let now = Instant::now();
        let mut client_transactions = ClientTransactions::new(now, 1, 2);

        assert!(
            client_transactions
                .add_transaction(1, now, DuplicateHandling::Suppress, Duration::MAX)
                .is_ok()
        );
        client_transactions.complete_transaction(1, now, None);

        assert!(
            client_transactions
                .add_transaction(2, now, DuplicateHandling::Suppress, Duration::MAX)
                .is_ok()
        );
        client_transactions.complete_transaction(2, now, None);
        assert_eq!(collect_xids(&client_transactions)[..], [1, 2]);

        assert!(
            client_transactions
                .add_transaction(3, now, DuplicateHandling::Suppress, Duration::MAX)
                .is_ok()
        );
        assert_eq!(collect_xids(&client_transactions)[..], [2, 3]);
        client_transactions.complete_transaction(3, now, None);

        assert!(
            client_transactions
                .add_transaction(4, now, DuplicateHandling::Suppress, Duration::MAX)
                .is_ok()
        );
        assert_eq!(collect_xids(&client_transactions)[..], [3, 4]);
    }

    #[test]
    fn test_transaction_tracker() {
        let tracker = TransactionTracker::new(Duration::new(1, 0), 100, 1000);
        let now = Instant::now();

        let TransactionStart::Process(transaction) = tracker
            .start_transaction("client1", 1, now, DuplicateHandling::Suppress)
            .unwrap()
        else {
            panic!("new transaction was replayed");
        };
        assert_eq!(
            tracker
                .start_transaction("client1", 1, now, DuplicateHandling::Suppress)
                .unwrap_err(),
            TransactionError::AlreadyExists
        );
        assert_eq!(transaction.xid, 1);

        {
            let tracker_lock = tracker.transactions.read().unwrap();
            assert_eq!(tracker_lock.len(), 1);
            let client = tracker_lock.get("client1").unwrap();
            let client = client.lock().unwrap();
            assert_eq!(client.transactions.len(), 1);
            assert_eq!(client.transactions[0].xid, 1);
            assert_eq!(client.last_active, now);
            assert_eq!(
                client.transactions[0].state,
                TransactionState::InProgress(None)
            );
        }

        drop(transaction);

        {
            let tracker_lock = tracker.transactions.read().unwrap();
            assert_eq!(tracker_lock.len(), 1);
            let client = tracker_lock.get("client1").unwrap();
            let client = client.lock().unwrap();
            assert_eq!(client.transactions.len(), 1);
            assert_eq!(client.transactions[0].xid, 1);
            assert!(client.last_active >= now);
            assert!(matches!(
                client.transactions[0].state,
                TransactionState::Completed(_)
            ));
        }

        let retry_at = Instant::now();
        assert_eq!(
            tracker
                .start_transaction("client1", 1, retry_at, DuplicateHandling::Suppress)
                .unwrap_err(),
            TransactionError::AlreadyExists
        );
        assert_eq!(
            tracker
                .start_transaction("client1", 1, retry_at, DuplicateHandling::RetryStatistics)
                .unwrap_err(),
            TransactionError::AlreadyExists
        );
        let stats = tracker
            .start_transaction("client1", 2, retry_at, DuplicateHandling::RetryStatistics)
            .unwrap();
        drop(stats);
        let retry = tracker
            .start_transaction(
                "client1",
                2,
                Instant::now(),
                DuplicateHandling::RetryStatistics,
            )
            .unwrap();
        assert_eq!(
            tracker
                .start_transaction(
                    "client1",
                    2,
                    Instant::now(),
                    DuplicateHandling::RetryStatistics
                )
                .unwrap_err(),
            TransactionError::AlreadyExists
        );
        drop(retry);

        use nfs3_types::nfs3::NFS_PROGRAM;
        use sha2::{Digest, Sha256};
        let write_policy = DuplicateHandling::ReplayReply {
            procedure: NFS_PROGRAM::NFSPROC3_WRITE as u32,
            arguments: Sha256::digest(b"original"),
        };
        let TransactionStart::Process(mut write) = tracker
            .start_transaction("client1", 3, Instant::now(), write_policy)
            .unwrap()
        else {
            panic!("new write was replayed");
        };
        assert_eq!(
            tracker
                .start_transaction("client1", 3, Instant::now(), write_policy)
                .unwrap_err(),
            TransactionError::AlreadyExists
        );
        write.remember_reply(&CompleteRpcMessage::fixture_reply());
        drop(write);
        let commit_policy = DuplicateHandling::ReplayReply {
            procedure: NFS_PROGRAM::NFSPROC3_COMMIT as u32,
            arguments: Sha256::digest(b"original"),
        };
        assert_eq!(
            tracker
                .start_transaction("client1", 3, Instant::now(), commit_policy)
                .unwrap_err(),
            TransactionError::AlreadyExists
        );
        let other_write = DuplicateHandling::ReplayReply {
            procedure: NFS_PROGRAM::NFSPROC3_WRITE as u32,
            arguments: Sha256::digest(b"different"),
        };
        assert_eq!(
            tracker
                .start_transaction("client1", 3, Instant::now(), other_write)
                .unwrap_err(),
            TransactionError::AlreadyExists
        );
        for _ in 0..2 {
            let TransactionStart::Replay(reply) = tracker
                .start_transaction("client1", 3, Instant::now(), write_policy)
                .unwrap()
            else {
                panic!("completed write was accepted for re-execution");
            };
            assert_eq!(
                reply.into_inner(),
                CompleteRpcMessage::fixture_reply().into_inner()
            );
        }
        assert_eq!(
            tracker
                .start_transaction(
                    "client1",
                    3,
                    Instant::now(),
                    DuplicateHandling::RetryStatistics
                )
                .unwrap_err(),
            TransactionError::AlreadyExists
        );
        let expired = Instant::now() + tracker.retention_period + Duration::from_nanos(1);
        assert!(matches!(
            tracker.start_transaction("client1", 3, expired, write_policy),
            Ok(TransactionStart::Process(_))
        ));
    }

    #[test]
    fn test_cleanup() {
        let tracker = TransactionTracker::new(Duration::new(1, 0), 100, 1000);
        let now = Instant::now();

        let transaction1 = tracker
            .start_transaction("client1", 1, now, DuplicateHandling::Suppress)
            .unwrap();
        let transaction2 = tracker
            .start_transaction("client1", 2, now, DuplicateHandling::Suppress)
            .unwrap();

        tracker.cleanup(now + Duration::new(2, 0));

        {
            let tracker_lock = tracker.transactions.read().unwrap();
            assert_eq!(tracker_lock.len(), 1);
            let client = tracker_lock.get("client1").unwrap();
            let client = client.lock().unwrap();
            assert_eq!(client.transactions.len(), 2);
        }

        tracker.cleanup(now + Duration::new(3, 0));

        {
            let tracker_lock = tracker.transactions.read().unwrap();
            assert_eq!(tracker_lock.len(), 1);
        }

        drop(transaction1);
        let now = Instant::now(); // drop updates the time

        tracker.cleanup(now + Duration::new(4, 0));

        {
            let tracker_lock = tracker.transactions.read().unwrap();
            assert_eq!(tracker_lock.len(), 1);
            let client = tracker_lock.get("client1").unwrap();
            let client = client.lock().unwrap();
            assert_eq!(client.transactions.len(), 1);
        }
        drop(transaction2);
        let now = Instant::now(); // drop updates the time

        tracker.cleanup(now + Duration::new(5, 0));

        {
            let tracker_lock = tracker.transactions.read().unwrap();
            assert_eq!(tracker_lock.len(), 0);
        }
    }
}

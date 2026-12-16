// This file is part of Rundler.
//
// Rundler is free software: you can redistribute it and/or modify it under the
// terms of the GNU Lesser General Public License as published by the Free Software
// Foundation, either version 3 of the License, or (at your option) any later version.
//
// Rundler is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along with Rundler.
// If not, see https://www.gnu.org/licenses/.

//! Records why user operations were dropped from the pool without being mined.
//!
//! Records are best effort. The pool never waits on the store: a recorder task
//! reads pool events and queues writes for a background writer, and reads are
//! bounded by a short timeout.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use async_trait::async_trait;
use metrics::Counter;
use metrics_derive::Metrics;
use parking_lot::Mutex;
use rand::seq::IteratorRandom;
use rundler_types::pool::DroppedOp;

mod memory;
pub use memory::InMemoryDropStore;

mod recorder;
pub(crate) use recorder::{DROP_STORE_WRITE_QUEUE_CAPACITY, DropRecorder};

mod redis;
pub use redis::RedisDropStore;

/// Maximum time a status lookup waits on the drop store
pub const DROP_STORE_READ_TIMEOUT: Duration = Duration::from_millis(100);

/// Maximum number of records kept by the in-memory store
pub(crate) const IN_MEMORY_DROP_STORE_MAX_ENTRIES: usize = 100_000;

/// Longest allowed record TTL (one year)
pub const MAX_DROP_STORE_TTL: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Store of dropped user operation records, keyed by user operation hash
#[async_trait]
pub trait DropStore: Send + Sync + 'static {
    /// Records a dropped operation, replacing any existing record for the hash
    async fn record(&self, hash: B256, op: DroppedOp) -> anyhow::Result<()>;

    /// Gets the record for a hash, if there is one and it has not expired
    async fn get(&self, hash: B256) -> anyhow::Result<Option<DroppedOp>>;

    /// Deletes the record for a hash, if there is one
    async fn delete(&self, hash: B256) -> anyhow::Result<()>;
}

/// Creates the drop store: Redis when `redis_uri` is non-empty, in-memory otherwise.
///
/// Does not connect to Redis; the connection is made on first use, so an
/// unreachable Redis does not stop the pool from starting. Must be called
/// within a Tokio runtime.
pub fn new_drop_store(
    redis_uri: &str,
    redis_cluster: bool,
    chain_id: u64,
    ttl: Duration,
) -> anyhow::Result<Arc<dyn DropStore>> {
    validate_ttl(ttl)?;
    if redis_uri.is_empty() {
        Ok(Arc::new(InMemoryDropStore::new(
            ttl,
            IN_MEMORY_DROP_STORE_MAX_ENTRIES,
        )))
    } else {
        Ok(Arc::new(RedisDropStore::new(
            redis_uri,
            redis_cluster,
            chain_id,
            ttl,
        )?))
    }
}

fn validate_ttl(ttl: Duration) -> anyhow::Result<()> {
    anyhow::ensure!(
        ttl.as_secs() >= 1 && ttl.subsec_nanos() == 0 && ttl <= MAX_DROP_STORE_TTL,
        "drop store TTL must be a whole number of seconds between 1 and {}, got {ttl:?}",
        MAX_DROP_STORE_TTL.as_secs()
    );
    Ok(())
}

/// Maximum number of hashes withheld while their delete is pending
pub(crate) const MAX_WITHHELD: usize = 10_000;

/// How long a hash stays withheld after its delete succeeds, so a read that
/// started before the delete cannot serve the old record. Longer than any read.
const RELEASE_GRACE: Duration = Duration::from_secs(1);

/// A hash withheld from readers until its record is deleted or replaced
#[derive(Debug, Default)]
struct PendingDelete {
    /// deletes enqueued and not yet attempted
    queued: u32,
    /// the last attempted delete failed and needs a retry
    failed: bool,
    /// when the record was deleted or replaced
    released_at: Option<Instant>,
}

impl PendingDelete {
    fn withholds(&self) -> bool {
        self.released_at
            .is_none_or(|released| released.elapsed() < RELEASE_GRACE)
    }

    fn release(&mut self) {
        self.failed = false;
        if self.queued == 0 {
            self.released_at = Some(Instant::now());
        }
    }
}

/// Records that are not served: those made at or before a unix time, set by the
/// recorder when it loses an event or a delete, and those whose delete has not
/// succeeded yet. See [`DropRecorder`].
#[derive(Clone, Debug, Default)]
pub(crate) struct NotBefore(Arc<AtomicU64>, Arc<Mutex<HashMap<B256, PendingDelete>>>);

impl NotBefore {
    pub(crate) fn set(&self, unix_secs: u64) {
        self.0.fetch_max(unix_secs, Ordering::Relaxed);
    }

    /// Withholds `hash` for a delete about to be enqueued. Returns false,
    /// withholding nothing, when [`MAX_WITHHELD`] hashes are already withheld.
    pub(crate) fn withhold(&self, hash: B256) -> bool {
        let mut withheld = self.1.lock();
        if withheld.len() >= MAX_WITHHELD && !withheld.contains_key(&hash) {
            withheld.retain(|_, pending| pending.withholds());
            if withheld.len() >= MAX_WITHHELD {
                return false;
            }
        }
        let pending = withheld.entry(hash).or_default();
        pending.queued += 1;
        pending.released_at = None;
        true
    }

    /// Records the result of an attempted delete, queued or retried
    pub(crate) fn delete_done(&self, hash: B256, queued: bool, ok: bool) {
        let mut withheld = self.1.lock();
        let Some(pending) = withheld.get_mut(&hash) else {
            return;
        };
        if queued {
            pending.queued = pending.queued.saturating_sub(1);
        }
        if ok {
            pending.release();
        } else {
            pending.failed = true;
        }
    }

    /// A new record replaces the one a failed delete was for, unless another
    /// delete for the hash is still queued behind it
    pub(crate) fn record_written(&self, hash: B256) {
        if let Some(pending) = self.1.lock().get_mut(&hash) {
            pending.release();
        }
    }

    pub(crate) fn clear_withheld(&self) {
        self.1.lock().clear();
    }

    /// Up to `max` hashes, chosen at random, whose delete failed and is not queued again
    pub(crate) fn failed_deletes(&self, max: usize) -> Vec<B256> {
        self.1
            .lock()
            .iter()
            .filter(|(_, p)| p.failed && p.queued == 0)
            .map(|(hash, _)| *hash)
            .choose_multiple(&mut rand::thread_rng(), max)
    }

    /// Ends the grace period of every released hash
    #[cfg(test)]
    pub(crate) fn end_grace(&self) {
        for pending in self.1.lock().values_mut() {
            if pending.released_at.is_some() {
                pending.released_at = Some(Instant::now() - RELEASE_GRACE);
            }
        }
    }

    fn allows(&self, hash: B256, op: &DroppedOp) -> bool {
        op.dropped_at > self.0.load(Ordering::Relaxed)
            && !self
                .1
                .lock()
                .get(&hash)
                .is_some_and(PendingDelete::withholds)
    }
}

#[derive(Metrics, Clone)]
#[metrics(scope = "op_pool_drop_store")]
struct DropStoreReadMetrics {
    #[metric(describe = "the number of drop store reads that found a record.")]
    read_hits: Counter,
    #[metric(describe = "the number of drop store reads that found no record.")]
    read_misses: Counter,
    #[metric(describe = "the number of drop store reads that failed or timed out.")]
    read_errors: Counter,
    #[metric(
        describe = "the number of drop store reads that found a record from before an invalidation."
    )]
    read_invalidated: Counter,
}

/// Reads from a drop store with a timeout, treating failures as a miss
#[derive(Clone)]
pub(crate) struct DropStoreReader {
    store: Arc<dyn DropStore>,
    timeout: Duration,
    not_before: NotBefore,
    metrics: DropStoreReadMetrics,
}

impl std::fmt::Debug for DropStoreReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DropStoreReader")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl DropStoreReader {
    pub(crate) fn new(store: Arc<dyn DropStore>, timeout: Duration) -> Self {
        Self {
            store,
            timeout,
            not_before: NotBefore::default(),
            metrics: DropStoreReadMetrics::default(),
        }
    }

    pub(crate) fn not_before(&self) -> &NotBefore {
        &self.not_before
    }

    pub(crate) fn store(&self) -> &Arc<dyn DropStore> {
        &self.store
    }

    /// Returns `None` on a miss, an invalidated record, an error, or a timeout
    pub(crate) async fn get(&self, hash: B256) -> Option<DroppedOp> {
        match tokio::time::timeout(self.timeout, self.store.get(hash)).await {
            Ok(Ok(Some(op))) if !self.not_before.allows(hash, &op) => {
                self.metrics.read_invalidated.increment(1);
                None
            }
            Ok(Ok(Some(op))) => {
                self.metrics.read_hits.increment(1);
                Some(op)
            }
            Ok(Ok(None)) => {
                self.metrics.read_misses.increment(1);
                None
            }
            Ok(Err(error)) => {
                self.metrics.read_errors.increment(1);
                tracing::debug!("drop store read failed for {hash:?}: {error:?}");
                None
            }
            Err(_) => {
                self.metrics.read_errors.increment(1);
                tracing::debug!("drop store read timed out for {hash:?}");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::Address;
    use rundler_types::pool::DropReasonCode;

    use super::*;

    struct SlowStore;

    #[async_trait]
    impl DropStore for SlowStore {
        async fn record(&self, _hash: B256, _op: DroppedOp) -> anyhow::Result<()> {
            Ok(())
        }
        async fn get(&self, _hash: B256) -> anyhow::Result<Option<DroppedOp>> {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(Some(DroppedOp {
                code: DropReasonCode::ExpiredOnChain,
                message: None,
                replaced_by: None,
                expired_at: None,
                entry_point: Address::ZERO,
                dropped_at: 0,
                dropped_at_block: None,
            }))
        }
        async fn delete(&self, _hash: B256) -> anyhow::Result<()> {
            Ok(())
        }
    }

    struct FailingStore;

    #[async_trait]
    impl DropStore for FailingStore {
        async fn record(&self, _hash: B256, _op: DroppedOp) -> anyhow::Result<()> {
            anyhow::bail!("down")
        }
        async fn get(&self, _hash: B256) -> anyhow::Result<Option<DroppedOp>> {
            anyhow::bail!("down")
        }
        async fn delete(&self, _hash: B256) -> anyhow::Result<()> {
            anyhow::bail!("down")
        }
    }

    #[test]
    fn ttl_is_validated() {
        assert!(new_drop_store("", false, 1, Duration::ZERO).is_err());
        assert!(new_drop_store("", false, 1, Duration::from_millis(500)).is_err());
        assert!(new_drop_store("", false, 1, Duration::from_millis(1500)).is_err());
        assert!(new_drop_store("", false, 1, Duration::from_secs(u64::MAX)).is_err());
        assert!(new_drop_store("", false, 1, MAX_DROP_STORE_TTL).is_ok());
    }

    #[tokio::test]
    async fn reader_times_out_as_miss() {
        let reader = DropStoreReader::new(Arc::new(SlowStore), Duration::from_millis(10));
        assert_eq!(reader.get(B256::ZERO).await, None);
    }

    #[tokio::test]
    async fn reader_error_as_miss() {
        let reader = DropStoreReader::new(Arc::new(FailingStore), DROP_STORE_READ_TIMEOUT);
        assert_eq!(reader.get(B256::ZERO).await, None);
    }

    /// Returns a record once `gate` is notified
    struct GatedStore {
        gate: tokio::sync::Notify,
    }

    #[async_trait]
    impl DropStore for GatedStore {
        async fn record(&self, _hash: B256, _op: DroppedOp) -> anyhow::Result<()> {
            Ok(())
        }
        async fn get(&self, _hash: B256) -> anyhow::Result<Option<DroppedOp>> {
            self.gate.notified().await;
            Ok(Some(DroppedOp {
                code: DropReasonCode::Replaced,
                message: None,
                replaced_by: None,
                expired_at: None,
                entry_point: Address::ZERO,
                dropped_at: 1,
                dropped_at_block: None,
            }))
        }
        async fn delete(&self, _hash: B256) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn read_racing_a_delete_is_not_served() {
        let store = Arc::new(GatedStore {
            gate: tokio::sync::Notify::new(),
        });
        let reader = DropStoreReader::new(store.clone(), Duration::from_secs(5));
        let hash = B256::repeat_byte(1);
        reader.not_before().withhold(hash);

        let read = tokio::spawn({
            let reader = reader.clone();
            async move { reader.get(hash).await }
        });
        tokio::task::yield_now().await;
        // the delete completes while the read, which saw the old record, is in flight
        reader.not_before().delete_done(hash, true, true);
        store.gate.notify_one();
        assert_eq!(read.await.unwrap(), None);

        // once the grace period ends, the hash is served again
        reader.not_before().end_grace();
        store.gate.notify_one();
        assert!(reader.get(hash).await.is_some());
    }
}

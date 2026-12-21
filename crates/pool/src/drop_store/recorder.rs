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

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::B256;
use metrics::Counter;
use metrics_derive::Metrics;
use rundler_types::pool::DroppedOp;
use rundler_utils::emit::WithEntryPoint;
use tokio::sync::{broadcast, mpsc};

use super::{DropStore, NotBefore};
use crate::{
    chain::{ChainUpdate, UpdateType},
    emit::{OpPoolEvent, OpRemovalReason},
};

/// Capacity of the queue between the recorder and the store writer
pub(crate) const DROP_STORE_WRITE_QUEUE_CAPACITY: usize = 10_000;

const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// How often the writer retries deletes that failed, and how many per round
const DELETE_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const DELETE_RETRY_BATCH: usize = 100;

/// Enough for the gap between the recorder seeing a block and the pool events that
/// raced with it
const RECENTLY_MINED_CAPACITY: usize = 20_000;

/// After losing chain updates, how long the pool may take to catch up with the blocks
/// the recorder missed. Until then it can still send drop events for operations
/// those blocks mined.
const CHAIN_LAG_QUIET_SECS: u64 = 60;

#[derive(Metrics, Clone)]
#[metrics(scope = "op_pool_drop_store")]
struct DropRecorderMetrics {
    #[metric(describe = "the number of drop records written.")]
    records_written: Counter,
    #[metric(describe = "the number of drop store writes and deletes that failed.")]
    write_errors: Counter,
    #[metric(describe = "the number of drop records discarded because the write queue was full.")]
    records_dropped_queue_full: Counter,
    #[metric(
        describe = "the number of delete commands for re-added ops discarded because the write queue was full."
    )]
    deletes_dropped_queue_full: Counter,
    #[metric(
        describe = "the number of delete commands completed for ops added to the pool, whether or not a record existed."
    )]
    delete_commands: Counter,
    #[metric(describe = "the number of pool events missed because the recorder lagged.")]
    events_lagged: Counter,
    #[metric(
        describe = "the number of drop records skipped because the operation was just mined."
    )]
    records_skipped_mined: Counter,
    #[metric(
        describe = "the number of times all earlier drop records were invalidated because an event or a delete was lost."
    )]
    invalidations: Counter,
}

/// The most recently inserted hashes, at most [`RECENTLY_MINED_CAPACITY`]
struct Recent<V> {
    entries: HashMap<B256, V>,
    order: VecDeque<B256>,
}

impl<V> Default for Recent<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<V> Recent<V> {
    /// Returns whether an older entry was evicted to make room
    fn insert(&mut self, hash: B256, value: V) -> bool {
        if self.entries.insert(hash, value).is_none() {
            self.order.push_back(hash);
        }
        let mut evicted = false;
        while self.order.len() > RECENTLY_MINED_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
                evicted = true;
            }
        }
        evicted
    }

    fn remove(&mut self, hash: &B256) -> Option<V> {
        let value = self.entries.remove(hash)?;
        self.order.retain(|h| h != hash);
        Some(value)
    }

    fn contains(&self, hash: &B256) -> bool {
        self.entries.contains_key(hash)
    }
}

#[derive(Debug, PartialEq)]
enum WriteCmd {
    Record(B256, DroppedOp),
    Delete(B256),
}

/// Records every `RemovedOp` pool event that has a drop reason (see
/// `OpRemovalReason::drop_reason`) in a drop store, and deletes
/// the record when the same hash is added to the pool again (`ReceivedOp`), put
/// back by a reorg (`RestoredOp`), or mined.
///
/// A wrong record is worse than a missing one. An operation can be mined after it
/// was dropped (its bundle was already sent), and the drop event can reach the
/// recorder after the block that mined it, so records for mined hashes are deleted
/// and, for a while, not written. If the recorder loses an event or a delete, it can no longer tell
/// which records are stale, so it stops all earlier records from being served.
///
/// Store writes happen on a separate writer behind a bounded queue, so a slow
/// store never backs up the pool's event channel.
pub(crate) struct DropRecorder {
    store: Arc<dyn DropStore>,
    queue_capacity: usize,
    latest_block: Option<u64>,
    recently_mined: Recent<()>,
    recently_unmined: Recent<()>,
    /// Mined hash to the operation recorded as replaced by it, so the record can be
    /// deleted if a reorg unmines the hash
    replaced_by_mined: Recent<B256>,
    replaced_by_mined_evicted: bool,
    not_before: NotBefore,
    // Latest `dropped_at` given to a record. Never goes back, even if the clock does.
    last_stamp: u64,
    metrics: DropRecorderMetrics,
}

impl DropRecorder {
    pub(crate) fn new(
        store: Arc<dyn DropStore>,
        not_before: NotBefore,
        queue_capacity: usize,
        // the head at startup, for drops recorded before the first chain update
        latest_block: Option<u64>,
    ) -> Self {
        Self {
            store,
            queue_capacity: queue_capacity.max(1),
            latest_block,
            recently_mined: Recent::default(),
            recently_unmined: Recent::default(),
            replaced_by_mined: Recent::default(),
            replaced_by_mined_evicted: false,
            not_before,
            last_stamp: 0,
            metrics: DropRecorderMetrics::default(),
        }
    }

    /// Runs until the pool event channel closes
    pub(crate) async fn run(
        mut self,
        mut events: broadcast::Receiver<WithEntryPoint<OpPoolEvent>>,
        chain_updates: broadcast::Receiver<Arc<ChainUpdate>>,
    ) {
        let (tx, rx) = mpsc::channel(self.queue_capacity);
        let writer = Self::write_loop(
            self.store.clone(),
            rx,
            self.not_before.clone(),
            self.metrics.clone(),
        );

        let listener = async move {
            let mut chain_updates = Some(chain_updates);
            loop {
                tokio::select! {
                    event = events.recv() => match event {
                        Ok(event) => {
                            if let Some(cmd) = self.handle_event(event) {
                                self.enqueue(&tx, cmd);
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(count)) => {
                            tracing::warn!("drop recorder lagged, missed {count} pool events");
                            self.metrics.events_lagged.increment(count);
                            self.invalidate_earlier_records();
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    },
                    update = recv_chain_update(&mut chain_updates) => match update {
                        Ok(update) => {
                            for cmd in self.handle_chain_update(&update) {
                                self.enqueue(&tx, cmd);
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => self.handle_chain_lag(),
                        Err(broadcast::error::RecvError::Closed) => chain_updates = None,
                    },
                }
            }
            // dropping `tx` lets the writer drain and stop
        };

        tokio::join!(listener, writer);
    }

    /// Returns a delete for every operation mined by the update, and for every
    /// operation recorded as replaced by one the update unmined
    fn handle_chain_update(&mut self, update: &ChainUpdate) -> Vec<WriteCmd> {
        if update.update_type == UpdateType::Preconfirmed {
            return vec![];
        }
        self.latest_block = Some(update.latest_block_number);
        let mut cmds = vec![];
        for op in &update.unmined_ops {
            self.recently_mined.remove(&op.hash);
            self.recently_unmined.insert(op.hash, ());
            if let Some(replaced) = self.replaced_by_mined.remove(&op.hash) {
                cmds.push(WriteCmd::Delete(replaced));
            } else if self.replaced_by_mined_evicted {
                self.invalidate_earlier_records();
            }
        }
        for op in &update.mined_ops {
            self.recently_unmined.remove(&op.hash);
            self.recently_mined.insert(op.hash, ());
            cmds.push(WriteCmd::Delete(op.hash));
        }
        cmds
    }

    /// The missed updates may have mined or unmined any operation, and the pool may
    /// not have processed them yet
    fn handle_chain_lag(&mut self) {
        let stamp = self.stamp();
        self.not_before.set(stamp + CHAIN_LAG_QUIET_SECS);
        self.metrics.invalidations.increment(1);
    }

    fn stamp(&mut self) -> u64 {
        self.last_stamp = self.last_stamp.max(unix_now());
        self.last_stamp
    }

    /// Stops every record made so far from being served, including ones still queued
    fn invalidate_earlier_records(&mut self) {
        let stamp = self.stamp();
        self.not_before.set(stamp);
        self.metrics.invalidations.increment(1);
    }

    fn handle_event(&mut self, event: WithEntryPoint<OpPoolEvent>) -> Option<WriteCmd> {
        match event.event {
            OpPoolEvent::RemovedOp { op_hash, reason } => {
                let drop_reason = reason.drop_reason()?;
                if self.recently_mined.contains(&op_hash) {
                    self.metrics.records_skipped_mined.increment(1);
                    return None;
                }
                if let OpRemovalReason::SameNonceMined { mined_hash } = reason {
                    // a reorg the pool has not processed yet already undid it
                    if self.recently_unmined.contains(&mined_hash) {
                        return None;
                    }
                    self.replaced_by_mined_evicted |=
                        self.replaced_by_mined.insert(mined_hash, op_hash);
                }
                Some(WriteCmd::Record(
                    op_hash,
                    DroppedOp {
                        code: drop_reason.code,
                        message: Some(drop_reason.message),
                        replaced_by: drop_reason.replaced_by,
                        expired_at: drop_reason.expired_at,
                        entry_point: event.entry_point,
                        dropped_at: self.stamp(),
                        dropped_at_block: self.latest_block,
                    },
                ))
            }
            OpPoolEvent::ReceivedOp { op_hash, .. } | OpPoolEvent::RestoredOp { op_hash } => {
                Some(WriteCmd::Delete(op_hash))
            }
            _ => None,
        }
    }

    fn enqueue(&mut self, tx: &mpsc::Sender<WriteCmd>, cmd: WriteCmd) {
        // withheld from now, not from when the writer gets to it
        if let WriteCmd::Delete(hash) = cmd
            && !self.not_before.withhold(hash)
        {
            // too many pending deletes: stop serving every earlier record instead
            self.invalidate_earlier_records();
            self.not_before.clear_withheld();
            self.not_before.withhold(hash);
        }
        match tx.try_send(cmd) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(WriteCmd::Record(..))) => {
                self.metrics.records_dropped_queue_full.increment(1);
            }
            Err(mpsc::error::TrySendError::Full(WriteCmd::Delete(hash))) => {
                self.metrics.deletes_dropped_queue_full.increment(1);
                self.invalidate_earlier_records();
                self.not_before.delete_done(hash, true, true);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    /// Writes queued commands one at a time. A hash is withheld from readers
    /// from when its delete is enqueued until a delete succeeds, and failed
    /// deletes are retried in the background between queued commands, so a
    /// record that should have been deleted is never served.
    async fn write_loop(
        store: Arc<dyn DropStore>,
        mut rx: mpsc::Receiver<WriteCmd>,
        not_before: NotBefore,
        metrics: DropRecorderMetrics,
    ) {
        let mut retry = tokio::time::interval(DELETE_RETRY_INTERVAL);
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let cmd = tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(cmd) => cmd,
                    None => break,
                },
                _ = retry.tick() => {
                    Self::retry_failed_deletes(&*store, &not_before, &metrics, || !rx.is_empty()).await;
                    continue;
                }
            };
            match cmd {
                WriteCmd::Record(hash, op) => {
                    match tokio::time::timeout(WRITE_TIMEOUT, store.record(hash, op)).await {
                        Ok(Ok(())) => {
                            metrics.records_written.increment(1);
                            not_before.record_written(hash);
                        }
                        Ok(Err(error)) => Self::write_failed(&metrics, &error),
                        Err(_) => Self::write_failed(&metrics, &"timed out"),
                    }
                }
                WriteCmd::Delete(hash) => {
                    let ok = Self::delete(&*store, hash, &metrics).await;
                    not_before.delete_done(hash, true, ok);
                }
            }
        }
    }

    /// Retries failed deletes until one fails: always one, and more only while
    /// no new writes are queued, so retries neither starve nor hold up new records
    async fn retry_failed_deletes(
        store: &dyn DropStore,
        not_before: &NotBefore,
        metrics: &DropRecorderMetrics,
        writes_queued: impl Fn() -> bool,
    ) {
        for (i, hash) in not_before
            .failed_deletes(DELETE_RETRY_BATCH)
            .into_iter()
            .enumerate()
        {
            if i > 0 && writes_queued() {
                break;
            }
            let ok = Self::delete(store, hash, metrics).await;
            not_before.delete_done(hash, false, ok);
            if !ok {
                break;
            }
        }
    }

    async fn delete(store: &dyn DropStore, hash: B256, metrics: &DropRecorderMetrics) -> bool {
        match tokio::time::timeout(WRITE_TIMEOUT, store.delete(hash)).await {
            Ok(Ok(())) => {
                metrics.delete_commands.increment(1);
                true
            }
            Ok(Err(error)) => {
                Self::write_failed(metrics, &error);
                false
            }
            Err(_) => {
                Self::write_failed(metrics, &"timed out");
                false
            }
        }
    }

    fn write_failed(metrics: &DropRecorderMetrics, error: &dyn std::fmt::Debug) {
        metrics.write_errors.increment(1);
        tracing::debug!("drop store write failed: {error:?}");
    }
}

async fn recv_chain_update(
    rx: &mut Option<broadcast::Receiver<Arc<ChainUpdate>>>,
) -> Result<Arc<ChainUpdate>, broadcast::error::RecvError> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use alloy_primitives::{Address, U256};
    use rundler_types::{Timestamp, pool::DropReasonCode};

    use super::*;
    use crate::{
        chain::MinedOp,
        drop_store::{DropStoreReader, InMemoryDropStore, MAX_WITHHELD},
        emit::{EntitySummary, OpRemovalReason},
        mempool::OperationOrigin,
    };

    const EP: Address = Address::repeat_byte(0xee);

    fn recorder() -> (DropRecorder, Arc<InMemoryDropStore>) {
        let store = Arc::new(InMemoryDropStore::new(Duration::from_secs(60), 100));
        (
            DropRecorder::new(store.clone(), NotBefore::default(), 100, None),
            store,
        )
    }

    fn recorder_and_reader() -> (DropRecorder, DropStoreReader) {
        let store = Arc::new(InMemoryDropStore::new(Duration::from_secs(60), 100));
        let reader = DropStoreReader::new(store.clone(), Duration::from_secs(1));
        (
            DropRecorder::new(store, reader.not_before().clone(), 100, None),
            reader,
        )
    }

    fn mined(hash: B256) -> ChainUpdate {
        ChainUpdate {
            mined_ops: vec![mined_op(hash)],
            ..Default::default()
        }
    }

    fn mined_op(hash: B256) -> MinedOp {
        MinedOp {
            hash,
            entry_point: EP,
            sender: Address::ZERO,
            nonce: U256::ZERO,
            actual_gas_cost: U256::ZERO,
            paymaster: None,
            success: true,
            actual_gas_used: U256::ZERO,
        }
    }

    fn expired(hash: B256) -> WithEntryPoint<OpPoolEvent> {
        removed(
            hash,
            OpRemovalReason::Expired {
                valid_until: Timestamp::new(100),
            },
        )
    }

    async fn write(store: &Arc<dyn DropStore>, cmds: Vec<WriteCmd>) {
        let (tx, rx) = mpsc::channel(cmds.len().max(1));
        for cmd in cmds {
            tx.try_send(cmd).unwrap();
        }
        drop(tx);
        DropRecorder::write_loop(
            store.clone(),
            rx,
            NotBefore::default(),
            DropRecorderMetrics::default(),
        )
        .await;
    }

    fn removed(op_hash: B256, reason: OpRemovalReason) -> WithEntryPoint<OpPoolEvent> {
        WithEntryPoint {
            entry_point: EP,
            event: OpPoolEvent::RemovedOp { op_hash, reason },
        }
    }

    fn received(op_hash: B256) -> WithEntryPoint<OpPoolEvent> {
        WithEntryPoint {
            entry_point: EP,
            event: OpPoolEvent::ReceivedOp {
                op_hash,
                op: rundler_types::v0_6::UserOperationBuilder::new(
                    &Default::default(),
                    Default::default(),
                )
                .build()
                .into(),
                block_number: 0,
                origin: OperationOrigin::Local,
                valid_after: Timestamp::default(),
                valid_until: Timestamp::default(),
                entities: EntitySummary::default(),
            },
        }
    }

    #[test]
    fn mined_is_not_recorded() {
        let (mut recorder, _) = recorder();
        let cmd = recorder.handle_event(removed(
            B256::ZERO,
            OpRemovalReason::Mined {
                block_number: 1,
                block_hash: B256::ZERO,
                tx_hash: B256::ZERO,
            },
        ));
        assert_eq!(cmd, None);
    }

    #[test]
    fn drop_is_recorded_with_message_and_block() {
        let (mut recorder, _) = recorder();
        recorder.handle_chain_update(&ChainUpdate {
            latest_block_number: 42,
            ..Default::default()
        });
        // preconfirmed updates do not move the block
        recorder.handle_chain_update(&ChainUpdate {
            latest_block_number: 43,
            update_type: UpdateType::Preconfirmed,
            ..Default::default()
        });

        let hash = B256::repeat_byte(1);
        let Some(WriteCmd::Record(h, op)) = recorder.handle_event(expired(hash)) else {
            panic!("expected a record");
        };
        assert_eq!(h, hash);
        assert_eq!(op.code, DropReasonCode::ExpiredOnChain);
        assert_eq!(op.message.as_deref(), Some("valid time range ended"));
        assert_eq!(op.expired_at, Some(100));
        assert_eq!(op.entry_point, EP);
        assert_eq!(op.dropped_at_block, Some(42));
    }

    /// A drop before the first chain update still gets a block, or it is never served
    #[test]
    fn drop_before_the_first_chain_update_uses_the_startup_head() {
        let store = Arc::new(InMemoryDropStore::new(Duration::from_secs(60), 100));
        let mut recorder = DropRecorder::new(store, NotBefore::default(), 100, Some(7));
        let Some(WriteCmd::Record(_, op)) = recorder.handle_event(expired(B256::ZERO)) else {
            panic!("expected a record");
        };
        assert_eq!(op.dropped_at_block, Some(7));
    }

    #[test]
    fn replaced_keeps_replaced_by() {
        let (mut recorder, _) = recorder();
        let new_hash = B256::repeat_byte(2);
        let Some(WriteCmd::Record(_, op)) = recorder.handle_event(removed(
            B256::repeat_byte(1),
            OpRemovalReason::Replaced {
                replaced_by: new_hash,
            },
        )) else {
            panic!("expected a record");
        };
        assert_eq!(op.code, DropReasonCode::Replaced);
        assert_eq!(op.replaced_by, Some(new_hash));
        assert_eq!(op.dropped_at_block, None);
    }

    #[tokio::test]
    async fn records_drops_and_deletes_on_re_add() {
        let (recorder, store) = recorder();
        let (events_tx, events_rx) = broadcast::channel(16);
        let (_chain_tx, chain_rx) = broadcast::channel::<Arc<ChainUpdate>>(16);
        let handle = tokio::spawn(recorder.run(events_rx, chain_rx));

        let dropped = B256::repeat_byte(1);
        let re_added = B256::repeat_byte(2);
        let mined = B256::repeat_byte(3);
        events_tx.send(expired(dropped)).unwrap();
        let no_reason = B256::repeat_byte(5);
        events_tx
            .send(removed(no_reason, OpRemovalReason::PoolSizeExceeded))
            .unwrap();
        events_tx.send(expired(re_added)).unwrap();
        events_tx.send(received(re_added)).unwrap();
        let restored = B256::repeat_byte(4);
        events_tx.send(expired(restored)).unwrap();
        events_tx
            .send(WithEntryPoint {
                entry_point: EP,
                event: OpPoolEvent::RestoredOp { op_hash: restored },
            })
            .unwrap();
        events_tx
            .send(removed(
                mined,
                OpRemovalReason::Mined {
                    block_number: 1,
                    block_hash: B256::ZERO,
                    tx_hash: B256::ZERO,
                },
            ))
            .unwrap();
        drop(events_tx);
        handle.await.unwrap();

        let record = store.get(dropped).await.unwrap().unwrap();
        assert_eq!(record.code, DropReasonCode::ExpiredOnChain);
        assert_eq!(store.get(no_reason).await.unwrap(), None);
        assert!(record.dropped_at > 0);
        assert_eq!(store.get(re_added).await.unwrap(), None);
        assert_eq!(store.get(restored).await.unwrap(), None);
        assert_eq!(store.get(mined).await.unwrap(), None);
    }

    #[tokio::test]
    async fn full_queue_discards_instead_of_blocking() {
        let (mut recorder, _) = recorder();
        let (tx, _rx) = mpsc::channel(1);
        recorder.enqueue(&tx, WriteCmd::Delete(B256::ZERO));
        assert_eq!(recorder.not_before.0.load(Ordering::Relaxed), 0);
        // queue is full and nothing drains it; this must return immediately
        recorder.enqueue(&tx, WriteCmd::Delete(B256::ZERO));
        // the lost delete may have been for a record that is now stale
        assert!(recorder.not_before.0.load(Ordering::Relaxed) > 0);
    }

    /// The op's bundle was already sent when the pool dropped it, and then mined
    #[tokio::test]
    async fn dropped_then_mined_has_no_record() {
        let (mut recorder, reader) = recorder_and_reader();
        let hash = B256::repeat_byte(1);

        let cmd = recorder
            .handle_event(removed(
                hash,
                OpRemovalReason::Replaced {
                    replaced_by: B256::repeat_byte(2),
                },
            ))
            .expect("drop is recorded");
        write(reader.store(), vec![cmd]).await;
        assert!(reader.get(hash).await.is_some());

        let cmds = recorder.handle_chain_update(&mined(hash));
        assert_eq!(cmds, vec![WriteCmd::Delete(hash)]);
        write(reader.store(), cmds).await;
        assert_eq!(reader.get(hash).await, None);
    }

    /// The drop event reaches the recorder after the block that mined the op
    #[tokio::test]
    async fn drop_event_after_mined_is_not_recorded() {
        let (mut recorder, reader) = recorder_and_reader();
        let hash = B256::repeat_byte(1);

        let cmds = recorder.handle_chain_update(&mined(hash));
        write(reader.store(), cmds).await;
        assert_eq!(recorder.handle_event(expired(hash)), None);
        assert_eq!(reader.get(hash).await, None);
    }

    #[tokio::test]
    async fn unmined_op_has_no_record_and_can_be_dropped_again() {
        let (mut recorder, reader) = recorder_and_reader();
        let hash = B256::repeat_byte(1);

        let mut cmds = vec![recorder.handle_event(expired(hash)).unwrap()];
        cmds.extend(recorder.handle_chain_update(&mined(hash)));
        cmds.extend(recorder.handle_chain_update(&ChainUpdate {
            unmined_ops: vec![mined_op(hash)],
            ..Default::default()
        }));
        write(reader.store(), cmds).await;
        assert_eq!(reader.get(hash).await, None);

        // no longer mined, so a new drop is a real one
        let cmd = recorder.handle_event(expired(hash)).unwrap();
        write(reader.store(), vec![cmd]).await;
        assert!(reader.get(hash).await.is_some());
    }

    #[test]
    fn preconfirmed_update_deletes_nothing() {
        let (mut recorder, _) = recorder();
        let cmds = recorder.handle_chain_update(&ChainUpdate {
            update_type: UpdateType::Preconfirmed,
            ..mined(B256::ZERO)
        });
        assert_eq!(cmds, vec![]);
        assert!(recorder.handle_event(expired(B256::ZERO)).is_some());
    }

    #[test]
    fn recent_is_bounded() {
        let mut recent = Recent::default();
        for i in 0..RECENTLY_MINED_CAPACITY {
            assert!(!recent.insert(B256::from(U256::from(i)), ()));
        }
        assert!(recent.insert(B256::repeat_byte(0xff), ()));
        assert_eq!(recent.entries.len(), RECENTLY_MINED_CAPACITY);
        assert!(!recent.contains(&B256::ZERO));
    }

    /// A removed hash that is inserted again is as new as any other insert
    #[test]
    fn recent_remove_forgets_the_old_position() {
        let mut recent = Recent::default();
        let hash = B256::repeat_byte(0xff);
        recent.insert(hash, ());
        recent.remove(&hash);
        for i in 0..RECENTLY_MINED_CAPACITY - 1 {
            recent.insert(B256::from(U256::from(i)), ());
        }
        recent.insert(hash, ());
        assert_eq!(recent.order.len(), RECENTLY_MINED_CAPACITY);
        recent.insert(B256::repeat_byte(0xfe), ());
        assert!(recent.contains(&hash));
    }

    fn same_nonce_mined(dropped: B256, mined_hash: B256) -> WithEntryPoint<OpPoolEvent> {
        removed(dropped, OpRemovalReason::SameNonceMined { mined_hash })
    }

    fn unmined(hash: B256) -> ChainUpdate {
        ChainUpdate {
            unmined_ops: vec![mined_op(hash)],
            ..Default::default()
        }
    }

    /// The record says the replacement was mined, which a reorg makes untrue
    #[tokio::test]
    async fn replaced_by_mined_record_is_deleted_when_the_mined_op_is_unmined() {
        let (mut recorder, reader) = recorder_and_reader();
        let dropped = B256::repeat_byte(1);
        let mined_hash = B256::repeat_byte(2);

        let mut cmds = recorder.handle_chain_update(&mined(mined_hash));
        cmds.push(
            recorder
                .handle_event(same_nonce_mined(dropped, mined_hash))
                .unwrap(),
        );
        write(reader.store(), cmds).await;
        assert_eq!(
            reader.get(dropped).await.unwrap().replaced_by,
            Some(mined_hash)
        );

        let cmds = recorder.handle_chain_update(&unmined(mined_hash));
        assert_eq!(cmds, vec![WriteCmd::Delete(dropped)]);
        write(reader.store(), cmds).await;
        assert_eq!(reader.get(dropped).await, None);
    }

    /// The recorder can see the reorg before the pool's event for the block it undid
    #[test]
    fn replaced_by_mined_is_not_recorded_after_the_mined_op_is_unmined() {
        let (mut recorder, _) = recorder();
        let dropped = B256::repeat_byte(1);
        let mined_hash = B256::repeat_byte(2);

        recorder.handle_chain_update(&mined(mined_hash));
        recorder.handle_chain_update(&unmined(mined_hash));
        assert_eq!(
            recorder.handle_event(same_nonce_mined(dropped, mined_hash)),
            None
        );

        // mined again, so the reason holds
        recorder.handle_chain_update(&mined(mined_hash));
        assert!(
            recorder
                .handle_event(same_nonce_mined(dropped, mined_hash))
                .is_some()
        );
    }

    /// Once the index has forgotten a record, an unmined op may be one it named
    #[tokio::test]
    async fn unmine_after_index_eviction_invalidates_earlier_records() {
        let (mut recorder, reader) = recorder_and_reader();
        let dropped = B256::repeat_byte(1);
        let mined_hash = B256::repeat_byte(2);
        let cmd = recorder
            .handle_event(same_nonce_mined(dropped, mined_hash))
            .unwrap();
        write(reader.store(), vec![cmd]).await;

        recorder.replaced_by_mined.remove(&mined_hash);
        recorder.replaced_by_mined_evicted = true;
        assert_eq!(recorder.handle_chain_update(&unmined(mined_hash)), vec![]);
        assert_eq!(reader.get(dropped).await, None);
    }

    /// The pool can still be behind the missed blocks, and send a drop event for an
    /// operation one of them mined
    #[tokio::test]
    async fn drop_event_soon_after_chain_lag_is_not_served() {
        let (mut recorder, reader) = recorder_and_reader();
        let soon = B256::repeat_byte(1);
        let later = B256::repeat_byte(2);

        recorder.handle_chain_lag();
        let soon_cmd = recorder.handle_event(expired(soon)).unwrap();
        recorder.last_stamp += CHAIN_LAG_QUIET_SECS + 1;
        let later_cmd = recorder.handle_event(expired(later)).unwrap();
        write(reader.store(), vec![soon_cmd, later_cmd]).await;

        assert_eq!(reader.get(soon).await, None);
        assert!(reader.get(later).await.is_some());
    }

    #[tokio::test]
    async fn invalidation_hides_earlier_records_only() {
        let (mut recorder, reader) = recorder_and_reader();
        let before = B256::repeat_byte(1);
        let queued = B256::repeat_byte(2);
        let after = B256::repeat_byte(3);

        let cmd = recorder.handle_event(expired(before)).unwrap();
        write(reader.store(), vec![cmd]).await;
        assert!(reader.get(before).await.is_some());

        // handled before the loss, written after it
        let queued_cmd = recorder.handle_event(expired(queued)).unwrap();
        recorder.invalidate_earlier_records();
        // the next second
        recorder.last_stamp += 1;
        let after_cmd = recorder.handle_event(expired(after)).unwrap();
        write(reader.store(), vec![queued_cmd, after_cmd]).await;

        assert_eq!(reader.get(before).await, None);
        assert_eq!(reader.get(queued).await, None);
        assert!(reader.get(after).await.is_some());
    }

    #[tokio::test]
    async fn lagged_events_invalidate_earlier_records() {
        let (mut recorder, reader) = recorder_and_reader();
        let earlier = B256::repeat_byte(1);
        let cmd = recorder.handle_event(expired(earlier)).unwrap();
        write(reader.store(), vec![cmd]).await;

        let (events_tx, events_rx) = broadcast::channel(1);
        let (_chain_tx, chain_rx) = broadcast::channel::<Arc<ChainUpdate>>(16);
        // the first event, which could have been a re-add of `earlier`, is lost
        events_tx.send(received(B256::repeat_byte(2))).unwrap();
        events_tx.send(received(B256::repeat_byte(3))).unwrap();
        drop(events_tx);
        recorder.run(events_rx, chain_rx).await;

        assert_eq!(reader.get(earlier).await, None);
    }

    #[tokio::test]
    async fn lagged_chain_updates_invalidate_earlier_records() {
        let (mut recorder, reader) = recorder_and_reader();
        let earlier = B256::repeat_byte(1);
        let cmd = recorder.handle_event(expired(earlier)).unwrap();
        write(reader.store(), vec![cmd]).await;

        let (events_tx, events_rx) = broadcast::channel(16);
        let (chain_tx, chain_rx) = broadcast::channel(1);
        // the first update, which could have mined `earlier`, is lost
        chain_tx.send(Arc::new(ChainUpdate::default())).unwrap();
        chain_tx.send(Arc::new(ChainUpdate::default())).unwrap();
        let handle = tokio::spawn(recorder.run(events_rx, chain_rx));
        tokio::time::timeout(Duration::from_secs(5), async {
            while reader.get(earlier).await.is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("earlier record should stop being served");
        drop(events_tx);
        handle.await.unwrap();
        drop(chain_tx);
    }

    /// In-memory store whose deletes fail while `fail_deletes` is set
    struct FlakyStore {
        inner: InMemoryDropStore,
        fail_deletes: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl DropStore for FlakyStore {
        async fn record(&self, hash: B256, op: DroppedOp) -> anyhow::Result<()> {
            self.inner.record(hash, op).await
        }
        async fn get(&self, hash: B256) -> anyhow::Result<Option<DroppedOp>> {
            self.inner.get(hash).await
        }
        async fn delete(&self, hash: B256) -> anyhow::Result<()> {
            anyhow::ensure!(!self.fail_deletes.load(Ordering::Relaxed), "down");
            self.inner.delete(hash).await
        }
    }

    /// A recorder and a reader on a store whose deletes are failing, and a sender
    /// for the writer, which runs in the background
    fn flaky_writer() -> (
        DropRecorder,
        DropStoreReader,
        Arc<FlakyStore>,
        mpsc::Sender<WriteCmd>,
    ) {
        let store = Arc::new(FlakyStore {
            inner: InMemoryDropStore::new(Duration::from_secs(600), 100),
            fail_deletes: true.into(),
        });
        let reader = DropStoreReader::new(store.clone(), Duration::from_secs(1));
        let recorder = DropRecorder::new(store.clone(), reader.not_before().clone(), 100, None);
        let (tx, rx) = mpsc::channel(100);
        tokio::spawn(DropRecorder::write_loop(
            store.clone(),
            rx,
            reader.not_before().clone(),
            DropRecorderMetrics::default(),
        ));
        (recorder, reader, store, tx)
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    #[tokio::test]
    async fn failed_delete_withholds_record_until_retry_succeeds() {
        let (mut recorder, reader, store, tx) = flaky_writer();
        let hash = B256::repeat_byte(1);
        {
            let cmd = recorder.handle_event(expired(hash)).unwrap();
            recorder.enqueue(&tx, cmd);
        }
        settle().await;
        assert!(reader.get(hash).await.is_some());

        // re-added, but the delete fails: the old record must not be served
        {
            let cmd = recorder.handle_event(received(hash)).unwrap();
            recorder.enqueue(&tx, cmd);
        }
        settle().await;
        assert!(store.inner.get(hash).await.unwrap().is_some());
        assert_eq!(reader.get(hash).await, None);

        // retried after the store recovers
        store.fail_deletes.store(false, Ordering::Relaxed);
        tokio::time::sleep(DELETE_RETRY_INTERVAL * 2).await;
        assert_eq!(store.inner.get(hash).await.unwrap(), None);
        reader.not_before().end_grace();
        assert!(
            reader
                .not_before()
                .1
                .lock()
                .values()
                .all(|p| !p.withholds())
        );
    }

    #[tokio::test]
    async fn new_record_after_failed_delete_is_served() {
        let (mut recorder, reader, _store, tx) = flaky_writer();
        let hash = B256::repeat_byte(1);
        {
            let cmd = recorder.handle_event(expired(hash)).unwrap();
            recorder.enqueue(&tx, cmd);
        }
        {
            let cmd = recorder.handle_event(received(hash)).unwrap();
            recorder.enqueue(&tx, cmd);
        }
        settle().await;
        assert_eq!(reader.get(hash).await, None);

        // dropped again: the new record replaces the stale one
        tx.send(
            recorder
                .handle_event(removed(
                    hash,
                    OpRemovalReason::Replaced {
                        replaced_by: B256::repeat_byte(9),
                    },
                ))
                .unwrap(),
        )
        .await
        .unwrap();
        settle().await;
        reader.not_before().end_grace();
        assert_eq!(
            reader.get(hash).await.unwrap().code,
            DropReasonCode::Replaced
        );
    }

    #[tokio::test]
    async fn too_many_failed_deletes_invalidate_earlier_records() {
        let (mut recorder, reader, _store, tx) = flaky_writer();
        let earlier = B256::repeat_byte(1);
        {
            let cmd = recorder.handle_event(expired(earlier)).unwrap();
            recorder.enqueue(&tx, cmd);
        }
        settle().await;
        for i in 0..MAX_WITHHELD {
            assert!(
                reader
                    .not_before()
                    .withhold(B256::from(U256::from(i + 1000)))
            );
        }
        assert!(reader.get(earlier).await.is_some());

        recorder.enqueue(&tx, WriteCmd::Delete(B256::repeat_byte(2)));
        settle().await;
        assert_eq!(reader.get(earlier).await, None);
        assert_eq!(reader.not_before().1.lock().len(), 1);
    }

    #[tokio::test]
    async fn delete_is_withheld_while_queued() {
        let (mut recorder, reader) = recorder_and_reader();
        let hash = B256::repeat_byte(1);
        let cmd = recorder.handle_event(expired(hash)).unwrap();
        write(reader.store(), vec![cmd]).await;

        // mined, and the delete waits behind other writes: nothing drains this queue
        let (tx, _rx) = mpsc::channel(10);
        recorder.enqueue(&tx, WriteCmd::Delete(hash));
        assert_eq!(reader.get(hash).await, None);
    }

    #[tokio::test]
    async fn record_does_not_release_a_later_queued_delete() {
        let (mut recorder, reader, store, tx) = flaky_writer();
        let hash = B256::repeat_byte(1);
        // dropped, then re-added before the record is written; the delete fails
        let cmd = recorder.handle_event(expired(hash)).unwrap();
        recorder.enqueue(&tx, cmd);
        let cmd = recorder.handle_event(received(hash)).unwrap();
        recorder.enqueue(&tx, cmd);
        settle().await;
        assert!(store.inner.get(hash).await.unwrap().is_some());
        assert_eq!(reader.get(hash).await, None);
    }

    #[tokio::test]
    async fn failed_deletes_are_retried_under_load() {
        let (mut recorder, reader, store, tx) = flaky_writer();
        let hashes = [B256::repeat_byte(1), B256::repeat_byte(2)];
        for hash in hashes {
            let cmd = recorder.handle_event(expired(hash)).unwrap();
            recorder.enqueue(&tx, cmd);
            recorder.enqueue(&tx, WriteCmd::Delete(hash));
        }
        settle().await;
        store.fail_deletes.store(false, Ordering::Relaxed);

        // new writes are always queued: one retry per round still happens
        let metrics = DropRecorderMetrics::default();
        let store: Arc<dyn DropStore> = store;
        for round in 1..=2 {
            DropRecorder::retry_failed_deletes(&*store, reader.not_before(), &metrics, || true)
                .await;
            assert_eq!(reader.not_before().failed_deletes(10).len(), 2 - round);
        }
    }

    #[tokio::test]
    async fn failed_unmine_delete_withholds_replaced_record() {
        let (mut recorder, reader, store, tx) = flaky_writer();
        let dropped = B256::repeat_byte(1);
        let mined_hash = B256::repeat_byte(2);
        for cmd in recorder.handle_chain_update(&mined(mined_hash)) {
            recorder.enqueue(&tx, cmd);
        }
        {
            let cmd = recorder
                .handle_event(same_nonce_mined(dropped, mined_hash))
                .unwrap();
            recorder.enqueue(&tx, cmd);
        }
        settle().await;
        assert!(reader.get(dropped).await.is_some());

        // the mined op is unmined and the delete of the now untrue record fails
        for cmd in recorder.handle_chain_update(&unmined(mined_hash)) {
            recorder.enqueue(&tx, cmd);
        }
        settle().await;
        assert!(store.inner.get(dropped).await.unwrap().is_some());
        assert_eq!(reader.get(dropped).await, None);
    }
}

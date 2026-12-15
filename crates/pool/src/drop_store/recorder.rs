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
    collections::{HashSet, VecDeque},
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
    emit::OpPoolEvent,
};

/// Capacity of the queue between the recorder and the store writer
pub(crate) const DROP_STORE_WRITE_QUEUE_CAPACITY: usize = 10_000;

const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Enough for the gap between the recorder seeing a block and the pool events that
/// raced with it
const RECENTLY_MINED_CAPACITY: usize = 20_000;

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

/// Hashes of the most recently mined operations
#[derive(Default)]
struct RecentlyMined {
    hashes: HashSet<B256>,
    order: VecDeque<B256>,
}

impl RecentlyMined {
    fn insert(&mut self, hash: B256) {
        if self.hashes.insert(hash) {
            self.order.push_back(hash);
        }
        while self.order.len() > RECENTLY_MINED_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.hashes.remove(&oldest);
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum WriteCmd {
    Record(B256, DroppedOp),
    Delete(B256),
}

/// Records every non-mined `RemovedOp` pool event in a drop store, and deletes
/// the record when the same hash is added to the pool again (`ReceivedOp`), put
/// back by a reorg (`RestoredOp`), or mined.
///
/// A wrong record is worse than a missing one. An operation can be mined after it
/// was dropped (its bundle was already sent), and a builder can reject an operation
/// that was just mined, so records for mined hashes are deleted and, for a while,
/// not written. If the recorder loses an event or a delete, it can no longer tell
/// which records are stale, so it stops all earlier records from being served.
///
/// Store writes happen on a separate writer behind a bounded queue, so a slow
/// store never backs up the pool's event channel.
pub(crate) struct DropRecorder {
    store: Arc<dyn DropStore>,
    queue_capacity: usize,
    latest_block: Option<u64>,
    recently_mined: RecentlyMined,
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
    ) -> Self {
        Self {
            store,
            queue_capacity: queue_capacity.max(1),
            latest_block: None,
            recently_mined: RecentlyMined::default(),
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
        let writer = Self::write_loop(self.store.clone(), rx, self.metrics.clone());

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
                        // may have missed a mined operation
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            self.invalidate_earlier_records();
                        }
                        Err(broadcast::error::RecvError::Closed) => chain_updates = None,
                    },
                }
            }
            // dropping `tx` lets the writer drain and stop
        };

        tokio::join!(listener, writer);
    }

    /// Returns a delete for every operation mined by the update
    fn handle_chain_update(&mut self, update: &ChainUpdate) -> Vec<WriteCmd> {
        if update.update_type == UpdateType::Preconfirmed {
            return vec![];
        }
        self.latest_block = Some(update.latest_block_number);
        for op in &update.unmined_ops {
            self.recently_mined.hashes.remove(&op.hash);
        }
        update
            .mined_ops
            .iter()
            .map(|op| {
                self.recently_mined.insert(op.hash);
                WriteCmd::Delete(op.hash)
            })
            .collect()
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
                if self.recently_mined.hashes.contains(&op_hash) {
                    self.metrics.records_skipped_mined.increment(1);
                    return None;
                }
                Some(WriteCmd::Record(
                    op_hash,
                    DroppedOp {
                        code: drop_reason.code,
                        message: drop_reason.message,
                        replaced_by: drop_reason.replaced_by,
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
        match tx.try_send(cmd) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(WriteCmd::Record(..))) => {
                self.metrics.records_dropped_queue_full.increment(1);
            }
            Err(mpsc::error::TrySendError::Full(WriteCmd::Delete(_))) => {
                self.metrics.deletes_dropped_queue_full.increment(1);
                self.invalidate_earlier_records();
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    async fn write_loop(
        store: Arc<dyn DropStore>,
        mut rx: mpsc::Receiver<WriteCmd>,
        metrics: DropRecorderMetrics,
    ) {
        while let Some(cmd) = rx.recv().await {
            let (result, success_counter) = match cmd {
                WriteCmd::Record(hash, op) => (
                    tokio::time::timeout(WRITE_TIMEOUT, store.record(hash, op)).await,
                    &metrics.records_written,
                ),
                WriteCmd::Delete(hash) => (
                    tokio::time::timeout(WRITE_TIMEOUT, store.delete(hash)).await,
                    &metrics.delete_commands,
                ),
            };
            match result {
                Ok(Ok(())) => success_counter.increment(1),
                Ok(Err(error)) => {
                    metrics.write_errors.increment(1);
                    tracing::debug!("drop store write failed: {error:?}");
                }
                Err(_) => {
                    metrics.write_errors.increment(1);
                    tracing::debug!("drop store write timed out");
                }
            }
        }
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
    use rundler_types::{
        Timestamp,
        pool::{DropReasonCode, OpRejection, OpRejectionKind},
    };

    use super::*;
    use crate::{
        chain::MinedOp,
        drop_store::{DropStoreReader, InMemoryDropStore},
        emit::{EntitySummary, OpRemovalReason},
        mempool::OperationOrigin,
    };

    const EP: Address = Address::repeat_byte(0xee);

    fn recorder() -> (DropRecorder, Arc<InMemoryDropStore>) {
        let store = Arc::new(InMemoryDropStore::new(Duration::from_secs(60), 100));
        (
            DropRecorder::new(store.clone(), NotBefore::default(), 100),
            store,
        )
    }

    fn recorder_and_reader() -> (DropRecorder, DropStoreReader) {
        let store = Arc::new(InMemoryDropStore::new(Duration::from_secs(60), 100));
        let reader = DropStoreReader::new(store.clone(), Duration::from_secs(1));
        (
            DropRecorder::new(store, reader.not_before().clone(), 100),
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

    fn rejected(hash: B256) -> WithEntryPoint<OpPoolEvent> {
        removed(
            hash,
            OpRemovalReason::Rejected {
                rejection: OpRejection::new(
                    OpRejectionKind::FailedInBundle,
                    "AA25 invalid account nonce",
                ),
            },
        )
    }

    async fn write(store: &Arc<dyn DropStore>, cmds: Vec<WriteCmd>) {
        let (tx, rx) = mpsc::channel(cmds.len().max(1));
        for cmd in cmds {
            tx.try_send(cmd).unwrap();
        }
        drop(tx);
        DropRecorder::write_loop(store.clone(), rx, DropRecorderMetrics::default()).await;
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
    fn rejected_is_recorded_with_message_and_block() {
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
        let Some(WriteCmd::Record(h, op)) = recorder.handle_event(removed(
            hash,
            OpRemovalReason::Rejected {
                rejection: OpRejection::new(
                    OpRejectionKind::FailedInBundle,
                    "AA21 didn't pay prefund",
                ),
            },
        )) else {
            panic!("expected a record");
        };
        assert_eq!(h, hash);
        assert_eq!(op.code, DropReasonCode::Rejected);
        assert_eq!(op.message.as_deref(), Some("AA21 didn't pay prefund"));
        assert_eq!(op.entry_point, EP);
        assert_eq!(op.dropped_at_block, Some(42));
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
        events_tx
            .send(removed(dropped, OpRemovalReason::PoolSizeExceeded))
            .unwrap();
        events_tx
            .send(removed(re_added, OpRemovalReason::Cancelled))
            .unwrap();
        events_tx.send(received(re_added)).unwrap();
        let restored = B256::repeat_byte(4);
        events_tx
            .send(removed(restored, OpRemovalReason::Requested))
            .unwrap();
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
        assert_eq!(record.code, DropReasonCode::PoolFull);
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

    /// The builder rejects an op (for example with a used nonce) just after it was mined
    #[tokio::test]
    async fn rejection_after_mined_is_not_recorded() {
        let (mut recorder, reader) = recorder_and_reader();
        let hash = B256::repeat_byte(1);

        let cmds = recorder.handle_chain_update(&mined(hash));
        write(reader.store(), cmds).await;
        assert_eq!(recorder.handle_event(rejected(hash)), None);
        assert_eq!(reader.get(hash).await, None);
    }

    #[tokio::test]
    async fn unmined_op_has_no_record_and_can_be_dropped_again() {
        let (mut recorder, reader) = recorder_and_reader();
        let hash = B256::repeat_byte(1);

        let mut cmds = vec![recorder.handle_event(rejected(hash)).unwrap()];
        cmds.extend(recorder.handle_chain_update(&mined(hash)));
        cmds.extend(recorder.handle_chain_update(&ChainUpdate {
            unmined_ops: vec![mined_op(hash)],
            ..Default::default()
        }));
        write(reader.store(), cmds).await;
        assert_eq!(reader.get(hash).await, None);

        // no longer mined, so a new drop is a real one
        let cmd = recorder.handle_event(rejected(hash)).unwrap();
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
        assert!(recorder.handle_event(rejected(B256::ZERO)).is_some());
    }

    #[test]
    fn recently_mined_is_bounded() {
        let mut recently_mined = RecentlyMined::default();
        for i in 0..RECENTLY_MINED_CAPACITY + 10 {
            recently_mined.insert(B256::from(U256::from(i)));
        }
        assert_eq!(recently_mined.hashes.len(), RECENTLY_MINED_CAPACITY);
        assert!(!recently_mined.hashes.contains(&B256::ZERO));
    }

    #[tokio::test]
    async fn invalidation_hides_earlier_records_only() {
        let (mut recorder, reader) = recorder_and_reader();
        let before = B256::repeat_byte(1);
        let queued = B256::repeat_byte(2);
        let after = B256::repeat_byte(3);

        let cmd = recorder.handle_event(rejected(before)).unwrap();
        write(reader.store(), vec![cmd]).await;
        assert!(reader.get(before).await.is_some());

        // handled before the loss, written after it
        let queued_cmd = recorder.handle_event(rejected(queued)).unwrap();
        recorder.invalidate_earlier_records();
        // the next second
        recorder.last_stamp += 1;
        let after_cmd = recorder.handle_event(rejected(after)).unwrap();
        write(reader.store(), vec![queued_cmd, after_cmd]).await;

        assert_eq!(reader.get(before).await, None);
        assert_eq!(reader.get(queued).await, None);
        assert!(reader.get(after).await.is_some());
    }

    #[tokio::test]
    async fn lagged_events_invalidate_earlier_records() {
        let (mut recorder, reader) = recorder_and_reader();
        let earlier = B256::repeat_byte(1);
        let cmd = recorder.handle_event(rejected(earlier)).unwrap();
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
        let cmd = recorder.handle_event(rejected(earlier)).unwrap();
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
}

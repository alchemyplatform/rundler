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
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use async_trait::async_trait;
use parking_lot::Mutex;
use rundler_types::pool::DroppedOp;

use super::{DropStore, MAX_DROP_STORE_TTL};

/// In-process drop store with a TTL and a maximum number of entries.
///
/// When full, the oldest record is evicted. Records are lost on restart.
#[derive(Debug)]
pub struct InMemoryDropStore {
    ttl: Duration,
    max_entries: usize,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    entries: HashMap<B256, Entry>,
    // Insertion order. Every record has the same TTL, so this is also expiry order.
    // Holds stale items for overwritten or deleted records; `seq` tells them apart.
    order: VecDeque<(B256, u64)>,
    next_seq: u64,
}

#[derive(Debug)]
struct Entry {
    op: DroppedOp,
    expires_at: Instant,
    seq: u64,
}

impl InMemoryDropStore {
    /// Creates a store. `ttl` is capped at `MAX_DROP_STORE_TTL` and `max_entries`
    /// raised to at least 1.
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl: ttl.min(MAX_DROP_STORE_TTL),
            max_entries: max_entries.max(1),
            state: Mutex::new(State::default()),
        }
    }

    fn record_at(&self, hash: B256, op: DroppedOp, now: Instant) {
        let mut state = self.state.lock();
        state.prune_expired(now);
        let seq = state.next_seq;
        state.next_seq += 1;
        state.entries.insert(
            hash,
            Entry {
                op,
                expires_at: now + self.ttl,
                seq,
            },
        );
        state.order.push_back((hash, seq));
        while state.entries.len() > self.max_entries {
            state.pop_oldest();
        }
        // Bound stale items left behind by overwrites and deletes
        if state.order.len() > self.max_entries.saturating_mul(2) {
            state.compact();
        }
    }

    fn get_at(&self, hash: B256, now: Instant) -> Option<DroppedOp> {
        let state = self.state.lock();
        state
            .entries
            .get(&hash)
            .filter(|e| e.expires_at > now)
            .map(|e| e.op.clone())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.state.lock().entries.len()
    }
}

impl State {
    fn is_current(&self, hash: &B256, seq: u64) -> bool {
        self.entries.get(hash).is_some_and(|e| e.seq == seq)
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some((hash, seq)) = self.order.front().copied() {
            match self.entries.get(&hash) {
                Some(e) if e.seq == seq => {
                    if e.expires_at > now {
                        break;
                    }
                    self.entries.remove(&hash);
                }
                _ => {}
            }
            self.order.pop_front();
        }
    }

    fn pop_oldest(&mut self) {
        while let Some((hash, seq)) = self.order.pop_front() {
            if self.is_current(&hash, seq) {
                self.entries.remove(&hash);
                return;
            }
        }
    }

    fn compact(&mut self) {
        let order = std::mem::take(&mut self.order);
        self.order = order
            .into_iter()
            .filter(|(hash, seq)| self.is_current(hash, *seq))
            .collect();
    }
}

#[async_trait]
impl DropStore for InMemoryDropStore {
    async fn record(&self, hash: B256, op: DroppedOp) -> anyhow::Result<()> {
        self.record_at(hash, op, Instant::now());
        Ok(())
    }

    async fn get(&self, hash: B256) -> anyhow::Result<Option<DroppedOp>> {
        Ok(self.get_at(hash, Instant::now()))
    }

    async fn delete(&self, hash: B256) -> anyhow::Result<()> {
        self.state.lock().entries.remove(&hash);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::Address;
    use rundler_types::pool::DropReasonCode;

    use super::*;

    fn dropped(code: DropReasonCode) -> DroppedOp {
        DroppedOp {
            code,
            message: Some("message".to_string()),
            replaced_by: None,
            expired_at: None,
            entry_point: Address::ZERO,
            dropped_at: 1,
            dropped_at_block: Some(2),
        }
    }

    fn hash(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    #[tokio::test]
    async fn record_get_delete() {
        let store = InMemoryDropStore::new(Duration::from_secs(60), 10);
        assert_eq!(store.get(hash(1)).await.unwrap(), None);

        store
            .record(hash(1), dropped(DropReasonCode::Replaced))
            .await
            .unwrap();
        assert_eq!(
            store.get(hash(1)).await.unwrap(),
            Some(dropped(DropReasonCode::Replaced))
        );

        // overwrite
        store
            .record(hash(1), dropped(DropReasonCode::ExpiredOnChain))
            .await
            .unwrap();
        assert_eq!(
            store.get(hash(1)).await.unwrap(),
            Some(dropped(DropReasonCode::ExpiredOnChain))
        );

        store.delete(hash(1)).await.unwrap();
        assert_eq!(store.get(hash(1)).await.unwrap(), None);
    }

    #[test]
    fn ttl_expiry() {
        let ttl = Duration::from_secs(60);
        let store = InMemoryDropStore::new(ttl, 10);
        let start = Instant::now();

        store.record_at(hash(1), dropped(DropReasonCode::ExpiredOnChain), start);
        assert!(
            store
                .get_at(hash(1), start + ttl - Duration::from_secs(1))
                .is_some()
        );
        assert!(store.get_at(hash(1), start + ttl).is_none());

        // expired records are pruned on the next write
        store.record_at(
            hash(2),
            dropped(DropReasonCode::ExpiredOnChain),
            start + ttl,
        );
        assert_eq!(store.len(), 1);
        assert!(store.get_at(hash(2), start + ttl).is_some());
    }

    #[test]
    fn size_bound_evicts_oldest() {
        let store = InMemoryDropStore::new(Duration::from_secs(60), 2);
        let now = Instant::now();

        store.record_at(hash(1), dropped(DropReasonCode::ExpiredOnChain), now);
        store.record_at(hash(2), dropped(DropReasonCode::ExpiredOnChain), now);
        // re-recording hash 1 makes hash 2 the oldest
        store.record_at(hash(1), dropped(DropReasonCode::Replaced), now);
        store.record_at(hash(3), dropped(DropReasonCode::ExpiredOnChain), now);

        assert_eq!(store.len(), 2);
        assert!(store.get_at(hash(2), now).is_none());
        assert_eq!(
            store.get_at(hash(1), now).map(|op| op.code),
            Some(DropReasonCode::Replaced)
        );
        assert!(store.get_at(hash(3), now).is_some());
    }

    #[test]
    fn stale_order_items_are_compacted() {
        let store = InMemoryDropStore::new(Duration::from_secs(60), 2);
        let now = Instant::now();
        for _ in 0..100 {
            store.record_at(hash(1), dropped(DropReasonCode::ExpiredOnChain), now);
        }
        assert_eq!(store.len(), 1);
        assert!(store.state.lock().order.len() <= 4);
    }
}

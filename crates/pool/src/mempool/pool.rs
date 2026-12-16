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
    cmp::Ordering,
    collections::{BTreeSet, HashMap, HashSet, VecDeque, hash_map::Entry},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::{Address, B256, U256};
use anyhow::Context;
use metrics::{Counter, Gauge, Histogram};
use metrics_derive::Metrics;
use parking_lot::RwLock;
use rand::Rng;
use rundler_provider::DAGasOracleSync;
use rundler_types::{
    Entity, EntityType, GasFees, PvgState, Timestamp, UserOperation, UserOperationId,
    UserOperationVariant,
    chain::{ChainSpec, ForkActivation, GasScheduleId},
    da::DAGasBlockData,
    pool::{
        BundleOutcome, MempoolError, PendingBundleInfo, PoolOperation, PoolOperationStatus,
        PreconfInfo,
    },
};
use rundler_utils::{emit::WithEntryPoint, math};
use tokio::sync::broadcast;
use tracing::{info, warn};

use super::{MempoolResult, PoolConfig, entity_tracker::EntityCounter, size::SizeTracker};
use crate::{
    PoolEvent,
    chain::MinedOp,
    emit::{OpRemovalReason, SuspectTrigger},
};

#[derive(Debug, Clone)]
pub(crate) struct PoolInnerConfig {
    chain_spec: ChainSpec,
    entry_point: Address,
    max_size_of_pool_bytes: usize,
    min_replacement_fee_increase_percentage: u32,
    throttled_entity_mempool_count: u64,
    throttled_entity_live_blocks: u64,
    da_gas_tracking_enabled: bool,
    max_time_in_pool: Option<Duration>,
    verification_gas_limit_efficiency_reject_threshold: f64,
    suspect_tracking_enabled: bool,
    rpc_failures_before_suspect: u32,
    max_suspect_rpc_failures: u32,
    suspect_rpc_backoff_initial: Duration,
    suspect_rpc_backoff_max: Duration,
}

impl From<PoolConfig> for PoolInnerConfig {
    fn from(config: PoolConfig) -> Self {
        Self {
            chain_spec: config.chain_spec,
            entry_point: config.entry_point,
            max_size_of_pool_bytes: config.max_size_of_pool_bytes,
            min_replacement_fee_increase_percentage: config.min_replacement_fee_increase_percentage,
            throttled_entity_mempool_count: config.throttled_entity_mempool_count,
            throttled_entity_live_blocks: config.throttled_entity_live_blocks,
            da_gas_tracking_enabled: config.da_gas_tracking_enabled,
            max_time_in_pool: config.max_time_in_pool,
            verification_gas_limit_efficiency_reject_threshold: config
                .verification_gas_limit_efficiency_reject_threshold,
            suspect_tracking_enabled: config.suspect_tracking_enabled,
            rpc_failures_before_suspect: config.rpc_failures_before_suspect,
            max_suspect_rpc_failures: config.max_suspect_rpc_failures,
            suspect_rpc_backoff_initial: config.suspect_rpc_backoff_initial,
            suspect_rpc_backoff_max: config.suspect_rpc_backoff_max,
        }
    }
}

/// Sent hashes remembered after their op leaves the pool. An op still in the pool
/// keeps its own mark however many are sent after it.
const MAX_SENT_IN_BUNDLE_HASHES: usize = 100_000;

/// Pool of user operations
#[derive(Debug)]
pub(crate) struct PoolInner<D> {
    /// Pool settings
    config: PoolInnerConfig,
    /// DA Gas Oracle
    da_gas_oracle: Option<D>,
    /// Operations by hash
    by_hash: HashMap<B256, Arc<OrderedPoolOperation>>,
    /// Operations by operation ID
    by_id: HashMap<UserOperationId, Arc<OrderedPoolOperation>>,
    /// Best operations, sorted by gas price
    best: BTreeSet<Arc<OrderedPoolOperation>>,
    /// Operations that are not eligible for bundling, same ordering as `best`.
    /// Evicted before `best` when the pool is over its size limit.
    ineligible: BTreeSet<Arc<OrderedPoolOperation>>,
    /// Time to mine info
    time_to_mine: HashMap<B256, TimeToMineInfo>,
    /// Removed operations, temporarily kept around in case their blocks are
    /// reorged away. Stored along with the block number at which it was
    /// removed.
    mined_at_block_number_by_hash: HashMap<B256, (Arc<OrderedPoolOperation>, u64)>,
    /// Removed operation hashes sorted by block number, so we can forget them
    /// when enough new blocks have passed.
    mined_hashes_with_block_numbers: BTreeSet<(u64, B256)>,
    /// Preconfirmed UO to bundle transaction mapping.
    preconfirmed_uos_bundle_mapping: HashMap<B256, B256>,
    /// Preconfirmed uos at block number
    preconfirmed_uos_at_block_number: HashMap<u64, Vec<B256>>,
    /// Mapping from UO hash to pending bundle info
    pending_bundles_by_uo: HashMap<B256, PendingBundleInfo>,
    /// Mapping from builder address to (tx_hash, set of UO hashes) in their pending bundle
    pending_bundles_by_builder: HashMap<Address, (B256, HashSet<B256>)>,
    /// Hashes most recently sent in a bundle, kept when the op leaves the pool so an op
    /// that comes back with the same hash is still marked as sent
    sent_in_bundle: HashSet<B256>,
    sent_in_bundle_order: VecDeque<B256>,
    /// Count of operations by entity address
    count_by_address: HashMap<Address, EntityCounter>,
    /// Submission ID counter
    submission_id: u64,
    /// keeps track of the size of the pool in bytes
    pool_size: SizeTracker,
    /// keeps track of the size of the removed cache in bytes
    cache_size: SizeTracker,
    /// The number of the previous block
    prev_block_number: u64,
    /// The gas schedule of the last maintained block
    gas_schedule_id: Option<GasScheduleId>,
    /// The metrics of pool.
    metrics: PoolMetrics,
    /// Event sender
    event_sender: broadcast::Sender<WithEntryPoint<PoolEvent>>,
}

impl<D> PoolInner<D>
where
    D: DAGasOracleSync,
{
    pub(crate) fn new(
        config: PoolInnerConfig,
        da_gas_oracle: Option<D>,
        event_sender: broadcast::Sender<WithEntryPoint<PoolEvent>>,
    ) -> Self {
        let entry_point = config.entry_point.to_string();
        let metrics = PoolMetrics::new_with_labels(&[("entry_point", entry_point)]);
        metrics
            .suspect_tracking_enabled
            .set(if config.suspect_tracking_enabled {
                1.0
            } else {
                0.0
            });
        Self {
            config,
            da_gas_oracle,
            by_hash: HashMap::new(),
            by_id: HashMap::new(),
            best: BTreeSet::new(),
            ineligible: BTreeSet::new(),
            time_to_mine: HashMap::new(),
            mined_at_block_number_by_hash: HashMap::new(),
            mined_hashes_with_block_numbers: BTreeSet::new(),
            preconfirmed_uos_bundle_mapping: HashMap::new(),
            preconfirmed_uos_at_block_number: HashMap::new(),
            pending_bundles_by_uo: HashMap::new(),
            pending_bundles_by_builder: HashMap::new(),
            sent_in_bundle: HashSet::new(),
            sent_in_bundle_order: VecDeque::new(),
            count_by_address: HashMap::new(),
            submission_id: 0,
            pool_size: SizeTracker::default(),
            cache_size: SizeTracker::default(),
            prev_block_number: 0,
            gas_schedule_id: None,
            metrics,
            event_sender,
        }
    }

    fn emit(&self, event: PoolEvent) {
        let _ = self.event_sender.send(WithEntryPoint {
            entry_point: self.config.entry_point,
            event,
        });
    }

    /// Returns hash of operation to replace if operation is a replacement
    pub(crate) fn check_replacement(
        &self,
        op: &UserOperationVariant,
    ) -> MempoolResult<Option<B256>> {
        // Check if operation already known
        if self.by_hash.contains_key(&op.hash()) {
            return Err(MempoolError::OperationAlreadyKnown);
        }

        if let Some(pool_op) = self.by_id.get(&op.id()) {
            let (replacement_priority_fee, replacement_fee) =
                self.get_min_replacement_fees(pool_op.uo());

            if op.max_priority_fee_per_gas() < replacement_priority_fee
                || op.max_fee_per_gas() < replacement_fee
            {
                return Err(MempoolError::ReplacementUnderpriced(
                    pool_op.uo().max_priority_fee_per_gas(),
                    pool_op.uo().max_fee_per_gas(),
                ));
            }

            Ok(Some(pool_op.uo().hash()))
        } else {
            Ok(None)
        }
    }

    #[cfg(test)]
    pub(crate) fn add_operation(
        &mut self,
        op: PoolOperation,
        base_fee: u128,
        required_pvg: u128,
    ) -> MempoolResult<B256> {
        self.add_operation_with_pvg_state(op, base_fee, required_pvg, PvgState::unknown())
    }

    /// Adds an operation whose `required_pvg` was priced with `pvg_state`. The state is kept so
    /// that maintenance re-prices the operation the same way.
    pub(crate) fn add_operation_with_pvg_state(
        &mut self,
        op: PoolOperation,
        base_fee: u128,
        required_pvg: u128,
        pvg_state: PvgState,
    ) -> MempoolResult<B256> {
        // only eligibility criteria is required PVG which is enabled when da_gas_tracking is enabled
        let is_eligible = if self.config.da_gas_tracking_enabled && self.da_gas_oracle.is_some() {
            if op.uo.pre_verification_gas() < required_pvg {
                self.emit(PoolEvent::UpdatedDAData {
                    op_hash: op.uo.hash(),
                    eligible: false,
                    required_pvg,
                    actual_pvg: op.uo.pre_verification_gas(),
                });
                false
            } else {
                true
            }
        } else {
            true
        };

        let is_7702_uo = op.uo.authorization_tuple().is_some();
        // only eligibility requirement is if the op has required pvg
        let pool_op = Arc::new(OrderedPoolOperation::new(
            Arc::new(op),
            self.next_submission_id(),
            is_eligible,
            base_fee,
            self.prev_block_number,
            pvg_state,
        ));

        let is_reservoir = pool_op.po.reservoir_gas.is_some();
        let hash = self.add_operation_internal(pool_op)?;
        self.metrics.num_ops_added.increment(1);
        if is_7702_uo {
            self.metrics.num_7702_ops_added.increment(1);
        }
        if is_reservoir {
            self.metrics.num_reservoir_ops_added.increment(1);
        }
        Ok(hash)
    }

    pub(crate) fn best_operations(&self) -> impl Iterator<Item = Arc<PoolOperation>> + '_ {
        // Master switch: when disabled, no operation is ever treated as a
        // suspect, regardless of `rpc_failures_before_suspect` (a threshold of
        // 0 would otherwise mark every fresh operation suspect and empty this
        // iterator).
        let suspect_tracking_enabled = self.config.suspect_tracking_enabled;
        let suspect_threshold = self.config.rpc_failures_before_suspect;
        self.best
            .iter()
            .filter(move |o| !suspect_tracking_enabled || !o.is_suspect(suspect_threshold))
            .map(|o| o.po.clone())
    }

    /// Returns suspect operations whose isolation retry delay has elapsed,
    /// best first.
    pub(crate) fn due_suspect_operations(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = Arc<PoolOperation>> + '_ {
        let suspect_tracking_enabled = self.config.suspect_tracking_enabled;
        let suspect_threshold = self.config.rpc_failures_before_suspect;
        self.best
            .iter()
            .filter(move |o| {
                suspect_tracking_enabled && o.is_suspect(suspect_threshold) && o.retry_due(now)
            })
            .map(|o| o.po.clone())
    }

    /// Applies the final outcome of a bundle submission attempt to the given
    /// operations, per the failure flow in
    /// `docs/designs/poison-user-operations.md`.
    ///
    /// Operations no longer in the pool are skipped. Returns the operations
    /// that must be removed, with their removal reasons; removal itself is the
    /// caller's responsibility.
    pub(crate) fn apply_bundle_outcome(
        &self,
        ops: &[B256],
        outcome: BundleOutcome,
        provider_event_active: bool,
        now: Instant,
    ) -> Vec<(B256, OpRemovalReason)> {
        // Master switch for poison UO handling: when disabled, no suspect
        // state is tracked, so `MarkSuspect` has nothing to fall back on and
        // reverts to the behavior it replaced — removing every op in an
        // unattributed multi-op revert — so those ops are not left live with
        // no path to eviction. Every other outcome is genuinely new
        // functionality with no pre-existing behavior, so it stays a no-op.
        if !self.config.suspect_tracking_enabled {
            return match outcome {
                BundleOutcome::MarkSuspect => ops
                    .iter()
                    .filter(|hash| self.by_hash.contains_key(*hash))
                    .map(|hash| (*hash, OpRemovalReason::Requested))
                    .collect(),
                _ => Vec::new(),
            };
        }

        let suspect_threshold = self.config.rpc_failures_before_suspect;
        let mut to_remove = Vec::new();

        match outcome {
            BundleOutcome::Success => {
                for hash in ops {
                    if let Some(op) = self.by_hash.get(hash) {
                        let was_suspect = op.is_suspect(suspect_threshold);
                        op.reset_failures();
                        if was_suspect {
                            self.metrics.num_suspects_cleared.increment(1);
                            self.emit(PoolEvent::SuspectCleared { op_hash: *hash });
                        }
                    }
                }
            }
            BundleOutcome::NonTerminalFailure => {
                for hash in ops {
                    let Some(op) = self.by_hash.get(hash) else {
                        continue;
                    };
                    // Removal progress pauses during a provider event so that
                    // provider issues cannot remove operations, but suspect
                    // analysis continues: gating suspicion too would let a
                    // poison herd large enough to trip the event keep riding
                    // in normal bundles for as long as it sustains the event.
                    if provider_event_active && op.is_suspect(suspect_threshold) {
                        op.reschedule_retry(
                            now,
                            suspect_threshold,
                            self.config.suspect_rpc_backoff_initial,
                            self.config.suspect_rpc_backoff_max,
                        );
                        continue;
                    }
                    let was_suspect = op.is_suspect(suspect_threshold);
                    let failures = op.record_failure(
                        now,
                        suspect_threshold,
                        self.config.suspect_rpc_backoff_initial,
                        self.config.suspect_rpc_backoff_max,
                    );
                    if !was_suspect && failures >= suspect_threshold {
                        self.metrics.num_marked_suspect_threshold.increment(1);
                        self.emit(PoolEvent::MarkedSuspect {
                            op_hash: *hash,
                            trigger: SuspectTrigger::Threshold,
                        });
                    }
                    if self.config.max_suspect_rpc_failures > 0
                        && failures
                            >= suspect_threshold
                                .saturating_add(self.config.max_suspect_rpc_failures)
                    {
                        to_remove.push((*hash, OpRemovalReason::RepeatedNonTerminalRpcFailure));
                        self.metrics.num_suspects_removed.increment(1);
                    }
                }
            }
            BundleOutcome::TerminalFailure => {
                if let [hash] = ops {
                    if self.by_hash.contains_key(hash) {
                        to_remove.push((*hash, OpRemovalReason::TerminalRpcError));
                        self.metrics.num_suspects_removed.increment(1);
                    }
                } else {
                    for hash in ops {
                        if let Some(op) = self.by_hash.get(hash) {
                            self.mark_suspect_and_record(*hash, op, suspect_threshold);
                        }
                    }
                }
            }
            BundleOutcome::MarkSuspect => {
                for hash in ops {
                    if let Some(op) = self.by_hash.get(hash) {
                        self.mark_suspect_and_record(*hash, op, suspect_threshold);
                    }
                }
            }
        }

        to_remove
    }

    /// Marks an operation suspect and records the transition (multi-op-failure
    /// counter, `MarkedSuspect` event) unless it was already
    /// a suspect, per the ambiguous multi-UO failure paths in the failure
    /// flow table.
    fn mark_suspect_and_record(
        &self,
        hash: B256,
        op: &OrderedPoolOperation,
        suspect_threshold: u32,
    ) {
        let was_suspect = op.is_suspect(suspect_threshold);
        op.mark_suspect(suspect_threshold);
        if !was_suspect {
            self.metrics
                .num_marked_suspect_multi_op_failure
                .increment(1);
            self.emit(PoolEvent::MarkedSuspect {
                op_hash: hash,
                trigger: SuspectTrigger::MultiOpFailure,
            });
        }
    }

    pub(crate) fn all_operations(&self) -> impl Iterator<Item = Arc<PoolOperation>> + '_ {
        self.by_hash.values().map(|o| o.po.clone())
    }

    #[allow(dead_code)]
    pub(crate) fn preconfirmed_uos(&self) -> impl Iterator<Item = B256> + '_ {
        self.preconfirmed_uos_bundle_mapping.keys().cloned()
    }

    pub(crate) fn preconfirm_txns(&mut self, block_number: u64, txn_to_uos: &[(B256, Vec<B256>)]) {
        for (txn, uos) in txn_to_uos {
            for uo in uos {
                if self.get_operation_by_hash(*uo).is_some() {
                    self.preconfirmed_uos_bundle_mapping.insert(*uo, *txn);
                }
            }
        }

        self.preconfirmed_uos_at_block_number.insert(
            block_number,
            txn_to_uos.iter().flat_map(|(_, uos)| uos.clone()).collect(),
        );
    }

    pub(crate) fn remove_out_of_date_preconfirmed_uos(&mut self, block_number: u64) {
        self.preconfirmed_uos_at_block_number
            .iter()
            .for_each(|(bn, uos)| {
                if *bn <= block_number {
                    for uo in uos {
                        self.preconfirmed_uos_bundle_mapping.remove(uo);
                    }
                }
            });
        self.preconfirmed_uos_at_block_number
            .retain(|bn, _| *bn > block_number);
    }

    pub(crate) fn get_pre_confirmed_uo(&self, uo_hash: B256) -> Option<B256> {
        if let Some(bundle_hash) = self.preconfirmed_uos_bundle_mapping.get(&uo_hash) {
            return Some(*bundle_hash);
        }
        None
    }

    /// Does maintenance on the pool.
    ///
    /// 1) Removes all operations using the given entity, returning the hashes of the removed operations.
    /// 2) Updates time to mine stats for all operations in the pool.
    ///
    /// NOTE: This method is O(n) where n is the number of operations in the pool.
    /// It should be called sparingly (e.g. when a block is mined).
    /// Per-block maintenance: expires ops, refreshes eligibility and ordering,
    /// and recomputes the `num_candidates` and `num_suspect_ops` gauges.
    ///
    /// Both gauges are recomputed from scratch on every pass rather than
    /// tracked as deltas, so they cannot drift from the pool's actual state.
    pub(crate) fn do_maintenance(
        &mut self,
        block_number: u64,
        block_timestamp: Timestamp,
        block_da_data: Option<&DAGasBlockData>,
        uo_fees: GasFees,
        base_fee: u128,
    ) -> MaintenanceCounts {
        let mut expired = Vec::new();
        let mut counts = MaintenanceCounts::default();
        let mut events = vec![];
        let suspect_tracking_enabled = self.config.suspect_tracking_enabled;
        let suspect_threshold = self.config.rpc_failures_before_suspect;

        let timestamp = block_timestamp.seconds_since_epoch();
        let chain_spec = self.config.chain_spec.for_bundle_inclusion_after(timestamp);
        let gas_schedule_id = self.config.chain_spec.gas_schedule_id_at(timestamp);
        let gas_schedule_changed = self
            .gas_schedule_id
            .replace(gas_schedule_id)
            .is_some_and(|prev| prev != gas_schedule_id);
        if gas_schedule_changed {
            info!(
                "Gas schedule changed to {gas_schedule_id} at block {block_number}, rechecking preVerificationGas of pool operations"
            );
            self.metrics.gas_schedule_transitions.increment(1);
        }
        self.metrics.glamsterdam_gas_schedule_active.set(
            if gas_schedule_id == GasScheduleId::Glamsterdam {
                1.0
            } else {
                0.0
            },
        );
        // Without a DA oracle, an op's required preVerificationGas only changes with the gas
        // schedule, which admission already checked. So only chains with a schedule change
        // need a per-block recheck.
        let recheck_pvg_without_da =
            self.config.chain_spec.glamsterdam_activation != ForkActivation::Never;

        // clear best operations to update price and resort
        self.best.clear();
        self.ineligible.clear();

        for (hash, op) in &mut self.by_hash {
            op.update_gas_price(base_fee);

            // check for expiry
            if op.po.valid_time_range.valid_until < block_timestamp {
                events.push(PoolEvent::RemovedOp {
                    op_hash: *hash,
                    reason: OpRemovalReason::Expired {
                        valid_until: op.po.valid_time_range.valid_until,
                    },
                });
                expired.push(*hash);
                continue;
            } else if let Some(max_time_in_pool) = self
                .config
                .max_time_in_pool
                .filter(|m| op.elapsed_time_in_pool() > *m)
            {
                events.push(PoolEvent::RemovedOp {
                    op_hash: *hash,
                    reason: OpRemovalReason::ExceededMaxTimeInPool { max_time_in_pool },
                });
                expired.push(*hash);
                continue;
            } else if op
                .po
                .perms
                .bundler_sponsorship
                .as_ref()
                .is_some_and(|s| Timestamp::from(s.valid_until) < block_timestamp)
            {
                events.push(PoolEvent::RemovedOp {
                    op_hash: *hash,
                    reason: OpRemovalReason::SponsorshipExpired {
                        valid_until: op
                            .po
                            .perms
                            .bundler_sponsorship
                            .as_ref()
                            .unwrap()
                            .valid_until
                            .into(),
                        sent_in_bundle: op.was_sent_in_bundle(),
                    },
                });
                expired.push(*hash);
                continue;
            }

            // Count suspects here, after expiry but before the eligibility
            // check below: an ineligible suspect is still a suspect in the
            // pool. With tracking disabled no op is ever a suspect, whatever
            // its failure count says.
            if suspect_tracking_enabled && op.is_suspect(suspect_threshold) {
                counts.suspects += 1;
            }
            if op.po.reservoir_gas.is_some() {
                counts.reservoir += 1;
            }

            // TODO(bundle): assuming a bundle size of 1
            let bundle_size = 1;
            // `None` skips the eligibility check
            let required_da_gas = match (self.da_gas_oracle.as_ref(), block_da_data) {
                _ if op.po.perms.bundler_sponsorship.is_some() => None,
                (Some(da_gas_oracle), Some(block_da_data)) => Some(da_gas_oracle.calc_da_gas_sync(
                    &op.po.da_gas_data,
                    block_da_data,
                    op.uo().gas_price(base_fee),
                    op.uo().extra_data_len(bundle_size),
                )),
                (None, _) if recheck_pvg_without_da => Some(0),
                _ => None,
            };

            // check for eligibility
            if let Some(required_da_gas) = required_da_gas {
                // A reservoir-mode op keeps its mode and reservoir: its PVG must still cover both.
                // If not, it is ineligible until the requirement falls back, never moved to the
                // metered path.
                let required_pvg = op.po.required_pvg_to_bundle(
                    &chain_spec,
                    bundle_size,
                    required_da_gas,
                    Some(
                        self.config
                            .verification_gas_limit_efficiency_reject_threshold,
                    ),
                    &op.pvg_state,
                );

                let actual_pvg = op.uo().pre_verification_gas();

                if actual_pvg < required_pvg {
                    if op.eligible() {
                        op.set_ineligible();
                        if gas_schedule_changed {
                            self.metrics
                                .num_ineligible_after_gas_schedule_change
                                .increment(1);
                        }
                        events.push(PoolEvent::UpdatedDAData {
                            op_hash: *hash,
                            eligible: false,
                            required_pvg,
                            actual_pvg,
                        });
                    }
                    self.ineligible.insert(op.clone());
                    continue;
                } else if !op.eligible() {
                    op.set_eligible();
                    events.push(PoolEvent::UpdatedDAData {
                        op_hash: *hash,
                        eligible: true,
                        required_pvg,
                        actual_pvg,
                    });
                }
            }
            // UO is eligible, insert into best
            self.best.insert(op.clone());

            // Check candidate status
            let is_candidate = match op.po.perms.bundler_sponsorship.as_ref() {
                // Mirror the assigner's sponsorship budget gate
                // (assigner.rs `op_meets_fee_requirements`): a sponsored op is
                // only bundleable while its budget still covers the required
                // fee. The op's own fees are irrelevant, the bundler pays.
                Some(sponsorship) => {
                    U256::from(op.po.total_gas_limit_with_reservoir())
                        * U256::from(uo_fees.max_fee_per_gas)
                        <= sponsorship.max_cost
                }
                None => {
                    op.uo().max_fee_per_gas() >= uo_fees.max_fee_per_gas
                        && op.uo().max_priority_fee_per_gas() >= uo_fees.max_priority_fee_per_gas
                }
            };

            if !is_candidate {
                // don't mark as ineligible, but also not a candidate
                op.set_underpriced();
                continue;
            }

            counts.candidates += 1;
        }

        for hash in expired {
            self.remove_operation_by_hash(hash);
        }
        for event in events {
            self.emit(event);
        }

        self.metrics.num_candidates.set(counts.candidates as f64);
        self.metrics.num_suspect_ops.set(counts.suspects as f64);
        self.metrics.num_reservoir_ops.set(counts.reservoir as f64);
        self.prev_block_number = block_number;
        self.update_metrics();

        counts
    }

    pub(crate) fn address_count(&self, address: &Address) -> usize {
        if let Some(entity) = self.count_by_address.get(address) {
            return entity.total();
        };

        0
    }

    /// Reservoir-mode operations in the pool, and those of `sender`, not counting `exclude`
    /// (an operation being replaced)
    pub(crate) fn reservoir_op_counts(
        &self,
        sender: Address,
        exclude: Option<B256>,
    ) -> (usize, usize) {
        self.by_hash
            .iter()
            .filter(|(hash, op)| op.po.reservoir_gas.is_some() && Some(**hash) != exclude)
            .fold((0, 0), |(total, by_sender), (_, op)| {
                (
                    total + 1,
                    by_sender + usize::from(op.uo().sender() == sender),
                )
            })
    }

    pub(crate) fn get_operation_by_hash(&self, hash: B256) -> Option<Arc<PoolOperation>> {
        self.by_hash.get(&hash).map(|o| o.po.clone())
    }

    pub(crate) fn get_operation_by_id(&self, id: &UserOperationId) -> Option<Arc<PoolOperation>> {
        self.by_id.get(id).map(|o| o.po.clone())
    }

    pub(crate) fn remove_operation_by_hash(&mut self, hash: B256) -> Option<Arc<PoolOperation>> {
        self.remove_operation_internal(hash, None)
    }

    // STO-040
    pub(crate) fn check_multiple_roles_violation(
        &self,
        uo: &UserOperationVariant,
    ) -> MempoolResult<()> {
        if let Some(ec) = self.count_by_address.get(&uo.sender())
            && ec.includes_non_sender()
        {
            return Err(MempoolError::SenderAddressUsedAsAlternateEntity(
                uo.sender(),
            ));
        }

        for e in uo.entities() {
            match e.kind {
                EntityType::Factory | EntityType::Paymaster | EntityType::Aggregator => {
                    if let Some(ec) = self.count_by_address.get(&e.address)
                        && ec.sender().gt(&0)
                    {
                        return Err(MempoolError::MultipleRolesViolation(e));
                    }
                }
                _ => {}
            }
        }

        Ok(())
    }

    // STO-041
    pub(crate) fn check_associated_storage(
        &self,
        accessed_storage: &HashSet<Address>,
        uo: &UserOperationVariant,
    ) -> MempoolResult<()> {
        for storage_address in accessed_storage {
            if let Some(ec) = self.count_by_address.get(storage_address)
                && ec.sender().gt(&0)
                && storage_address.ne(&uo.sender())
            {
                // Reject UO if the sender is also an entity in another UO in the mempool
                return Err(MempoolError::AssociatedStorageIsAlternateSender);
            }
        }

        Ok(())
    }

    pub(crate) fn mine_operation(
        &mut self,
        mined_op: &MinedOp,
        block_number: u64,
    ) -> Option<Arc<PoolOperation>> {
        let tx_in_pool = self.by_id.get(&mined_op.id())?;

        // TODO(danc): there is a bug here with replacements.
        // UO1 is replaced by UO2, they both have the same ID.
        // UO1 was bundled before UO2 replaced it, and eventually UO1 gets mined.
        // UO2 should be removed from the pool, but since the hashes don't match, it will
        // stay in the pool forever as `remove_operation_internal` is hash based.
        // Time to mine will also fail because UO1's hash was removed from the pool.

        if let Some(time_to_mine) = tx_in_pool.ttm(block_number) {
            self.metrics
                .time_to_mine
                .record(time_to_mine.0.as_secs_f64());
            self.metrics.blocks_to_mine.record(time_to_mine.1 as f64);
        }

        let hash = tx_in_pool.uo().hash();

        self.remove_operation_internal(hash, Some(block_number))
    }

    pub(crate) fn unmine_operation(&mut self, mined_op: &MinedOp) -> Option<Arc<PoolOperation>> {
        let hash = mined_op.hash;
        let (op, block_number) = self.mined_at_block_number_by_hash.remove(&hash)?;
        self.mined_hashes_with_block_numbers
            .remove(&(block_number, hash));

        match self.add_operation_internal(op.clone()) {
            Ok(op_hash) => self.emit(PoolEvent::RestoredOp { op_hash }),
            Err(error) => info!("Could not put back unmined operation: {error}"),
        };
        Some(op.po.clone())
    }

    /// Remove all but THROTTLED_ENTITY_MEMPOOL_COUNT operations that are within THROTTLED_ENTITY_LIVE_BLOCKS of head
    /// using the given entity, returning the hashes of the removed operations.
    pub(crate) fn throttle_entity(
        &mut self,
        entity: Entity,
        current_block_number: u64,
    ) -> Vec<B256> {
        let mut uos_kept = self.config.throttled_entity_mempool_count;
        let to_remove = self
            .best
            .iter()
            .filter(|o| {
                // We want to remove ops that use the throttled entity and are older than THROTTLED_ENTITY_LIVE_BLOCKS behind head, or if we already have kept THROTTLED_ENTITY_MEMPOOL_COUNT ops
                if o.po.contains_entity(&entity) {
                    if o.po.sim_block_number + self.config.throttled_entity_live_blocks
                        < current_block_number
                        || uos_kept == 0
                    {
                        return true;
                    }
                    uos_kept = uos_kept.saturating_sub(1);
                }
                false
            })
            .map(|o| o.po.uo.hash())
            .collect::<Vec<_>>();
        for &hash in &to_remove {
            self.remove_operation_internal(hash, None);
        }
        to_remove
    }

    /// Removes all operations using the given entity, returning the hashes of
    /// the removed operations.
    pub(crate) fn remove_entity(&mut self, entity: Entity) -> Vec<B256> {
        let to_remove = self
            .by_hash
            .iter()
            .filter(|(_, uo)| uo.po.contains_entity(&entity))
            .map(|(hash, _)| *hash)
            .collect::<Vec<_>>();
        for &hash in &to_remove {
            self.remove_operation_internal(hash, None);
        }
        to_remove
    }

    pub(crate) fn forget_mined_operations_before_block(&mut self, block_number: u64) {
        while let Some(&(bn, hash)) = self
            .mined_hashes_with_block_numbers
            .first()
            .filter(|(bn, _)| *bn < block_number)
        {
            if let Some((op, _)) = self.mined_at_block_number_by_hash.remove(&hash) {
                self.cache_size -= op.mem_size();
            }
            self.mined_hashes_with_block_numbers.remove(&(bn, hash));
        }
    }

    pub(crate) fn clear(&mut self) {
        self.by_hash.clear();
        self.by_id.clear();
        self.best.clear();
        self.ineligible.clear();
        self.time_to_mine.clear();
        self.mined_at_block_number_by_hash.clear();
        self.mined_hashes_with_block_numbers.clear();
        self.pending_bundles_by_uo.clear();
        self.pending_bundles_by_builder.clear();
        self.count_by_address.clear();
        self.pool_size = SizeTracker::default();
        self.cache_size = SizeTracker::default();
        self.update_metrics();
    }

    /// Set pending bundle info for user operations.
    /// First clears any existing bundle for the same builder, then sets the new mapping.
    pub(crate) fn set_pending_bundle(
        &mut self,
        tx_hash: B256,
        sent_at_block: u64,
        builder_address: Address,
        uo_hashes: Vec<B256>,
    ) {
        // Clear any existing bundle for this builder first
        self.clear_pending_bundle_for_builder(builder_address);

        let bundle_info = PendingBundleInfo {
            tx_hash,
            sent_at_block,
            builder_address,
        };

        // Only add mappings for UO hashes that exist in the pool
        let mut valid_uo_hashes = HashSet::new();
        for uo_hash in uo_hashes {
            if self.sent_in_bundle.insert(uo_hash) {
                self.sent_in_bundle_order.push_back(uo_hash);
                if self.sent_in_bundle_order.len() > MAX_SENT_IN_BUNDLE_HASHES
                    && let Some(oldest) = self.sent_in_bundle_order.pop_front()
                {
                    self.sent_in_bundle.remove(&oldest);
                }
            }
            if let Some(op) = self.by_hash.get(&uo_hash) {
                op.sent_in_bundle.store(true, AtomicOrdering::Relaxed);
                self.pending_bundles_by_uo
                    .insert(uo_hash, bundle_info.clone());
                valid_uo_hashes.insert(uo_hash);
            }
        }

        if !valid_uo_hashes.is_empty() {
            self.pending_bundles_by_builder
                .insert(builder_address, (tx_hash, valid_uo_hashes));
        }
    }

    /// Clear pending bundle info for a specific builder.
    fn clear_pending_bundle_for_builder(&mut self, builder_address: Address) {
        if let Some((_, uo_hashes)) = self.pending_bundles_by_builder.remove(&builder_address) {
            for uo_hash in uo_hashes {
                self.pending_bundles_by_uo.remove(&uo_hash);
            }
        }
    }

    /// Clear pending bundles for mined transactions.
    /// Called from on_chain_update when transactions are mined.
    pub(crate) fn clear_pending_bundles_for_mined_txs(&mut self, mined_tx_hashes: &[B256]) {
        let mined_set: HashSet<_> = mined_tx_hashes.iter().collect();

        // Find builders whose pending bundle tx was mined
        let builders_to_clear: Vec<Address> = self
            .pending_bundles_by_builder
            .iter()
            .filter(|(_, (tx_hash, _))| mined_set.contains(tx_hash))
            .map(|(builder, _)| *builder)
            .collect();

        // Clear each builder's pending bundle
        for builder in builders_to_clear {
            self.clear_pending_bundle_for_builder(builder);
        }
    }

    /// Get extended status for a user operation.
    pub(crate) fn get_operation_status(&self, hash: B256) -> Option<PoolOperationStatus> {
        let op = self.by_hash.get(&hash)?;
        let pending_bundle = self.pending_bundles_by_uo.get(&hash).cloned();
        let preconf_info = self
            .get_pre_confirmed_uo(hash)
            .map(|bundle_hash| PreconfInfo {
                tx_hash: bundle_hash,
            });

        Some(PoolOperationStatus {
            uo: op.uo().clone(),
            entry_point: op.po.entry_point,
            added_at_block: op.added_at_block,
            valid_time_range: op.po.valid_time_range,
            pending_bundle,
            preconf_info,
        })
    }

    fn enforce_size(&mut self) -> anyhow::Result<Vec<B256>> {
        let mut removed = Vec::new();

        while self.pool_size > self.config.max_size_of_pool_bytes {
            let worst = if let Some(worst) = self.ineligible.pop_last() {
                self.metrics.num_ops_evicted_ineligible.increment(1);
                worst
            } else if let Some(worst) = self.best.pop_last() {
                self.metrics.num_ops_evicted_eligible.increment(1);
                worst
            } else {
                warn!(
                    "Pool is over its size limit with no operations left to evict ({} tracked)",
                    self.by_hash.len()
                );
                break;
            };
            let hash = worst.uo().hash();

            let _ = self
                .remove_operation_internal(hash, None)
                .context("should have removed the worst operation")?;

            removed.push(hash);
        }

        Ok(removed)
    }

    fn add_operation_internal(
        &mut self,
        pool_op: Arc<OrderedPoolOperation>,
    ) -> MempoolResult<B256> {
        // Check if operation already known or replacing an existing operation
        // if replacing, remove the existing operation
        let hash = pool_op.uo().hash();
        let mut replaced = None;
        if let Some(old_hash) = self.check_replacement(pool_op.uo())? {
            let sent_in_bundle = self
                .by_hash
                .get(&old_hash)
                .is_some_and(|op| op.was_sent_in_bundle());
            self.remove_operation_by_hash(old_hash);
            replaced = Some((old_hash, sent_in_bundle));
        }
        if self.sent_in_bundle.contains(&hash) {
            pool_op.sent_in_bundle.store(true, AtomicOrdering::Relaxed);
        }

        // update counts
        for e in pool_op.po.entities() {
            self.count_by_address
                .entry(e.address)
                .or_default()
                .increment_entity_count(&e.kind);
        }

        // create and insert ordered operation
        self.pool_size += pool_op.mem_size();
        self.by_hash.insert(hash, pool_op.clone());
        self.by_id.insert(pool_op.uo().id(), pool_op.clone());

        if pool_op.eligible() {
            self.best.insert(pool_op);
        } else {
            self.ineligible.insert(pool_op);
        }

        let removed = self
            .enforce_size()
            .context("should have succeeded in resizing the pool")?;
        for hash in &removed {
            self.emit(PoolEvent::RemovedOp {
                op_hash: *hash,
                reason: OpRemovalReason::PoolSizeExceeded,
            });
        }
        let discarded = removed.contains(&hash);
        if let Some((old_hash, sent_in_bundle)) = replaced {
            let reason = if discarded {
                OpRemovalReason::ReplacementDiscarded { replaced_by: hash }
            } else {
                OpRemovalReason::Replaced {
                    replaced_by: hash,
                    sent_in_bundle,
                }
            };
            self.emit(PoolEvent::RemovedOp {
                op_hash: old_hash,
                reason,
            });
        }

        if discarded {
            Err(MempoolError::DiscardedOnInsert)?;
        }

        self.update_metrics();
        Ok(hash)
    }

    fn remove_operation_internal(
        &mut self,
        hash: B256,
        block_number: Option<u64>,
    ) -> Option<Arc<PoolOperation>> {
        let op = self.by_hash.remove(&hash)?;
        let id = &op.po.uo.id();
        self.by_id.remove(id);
        self.best.remove(&op);
        self.ineligible.remove(&op);
        self.time_to_mine.remove(&hash);

        if let Some(block_number) = block_number {
            self.cache_size += op.mem_size();
            self.mined_at_block_number_by_hash
                .insert(hash, (op.clone(), block_number));
            self.mined_hashes_with_block_numbers
                .insert((block_number, hash));
        }

        for e in op.po.entities() {
            self.decrement_address_count(e.address, &e.kind);
        }

        self.preconfirmed_uos_bundle_mapping.remove(&hash);
        self.pending_bundles_by_uo.remove(&hash);

        self.pool_size -= op.mem_size();
        self.update_metrics();
        Some(op.po.clone())
    }

    fn decrement_address_count(&mut self, address: Address, entity: &EntityType) {
        if let Entry::Occupied(mut count_entry) = self.count_by_address.entry(address) {
            count_entry.get_mut().decrement_entity_count(entity);
            if count_entry.get().total() == 0 {
                count_entry.remove_entry();
            }
        }
    }

    fn next_submission_id(&mut self) -> u64 {
        let id = self.submission_id;
        self.submission_id += 1;
        id
    }

    fn get_min_replacement_fees(&self, op: &UserOperationVariant) -> (u128, u128) {
        let replacement_priority_fee = math::increase_by_percent(
            op.max_priority_fee_per_gas(),
            self.config.min_replacement_fee_increase_percentage,
        );
        let replacement_fee = math::increase_by_percent(
            op.max_fee_per_gas(),
            self.config.min_replacement_fee_increase_percentage,
        );
        (replacement_priority_fee, replacement_fee)
    }

    fn update_metrics(&self) {
        self.metrics.num_ops_in_pool.set(self.by_hash.len() as f64);
        self.metrics.size_bytes.set(self.pool_size.0 as f64);

        self.metrics
            .num_ops_in_cache
            .set(self.mined_hashes_with_block_numbers.len() as f64);
        self.metrics.cache_size_bytes.set(self.cache_size.0 as f64);
    }
}

/// Submission failure tracking for poison user operation handling.
///
/// A single counter measured against two thresholds: an operation becomes a
/// Gauge values recomputed by `PoolInner::do_maintenance` on every pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MaintenanceCounts {
    /// Ops the assigner would currently hand to a builder given the required fees.
    pub(crate) candidates: usize,
    /// Ops at or above the suspect failure threshold (0 when tracking is disabled).
    pub(crate) suspects: usize,
    /// Reservoir-mode ops (bundled alone above the 2^24 transaction gas cap).
    pub(crate) reservoir: usize,
}

/// suspect at `rpc_failures_before_suspect` failures and is removed
/// `max_suspect_rpc_failures` failures later. Any successful submission resets
/// the counter. See `docs/designs/poison-user-operations.md`.
#[derive(Debug, Default)]
struct SuspectState {
    failures: u32,
    retry_after: Option<Instant>,
}

/// Wrapper around PoolOperation that adds a submission ID to implement
/// a custom ordering for the best operations
#[derive(Debug)]
struct OrderedPoolOperation {
    po: Arc<PoolOperation>,
    submission_id: u64,
    eligible: RwLock<bool>,
    insertion_time: Instant,
    gas_price: RwLock<u128>,
    time_to_mine: RwLock<Option<TimeToMineInfo>>,
    /// The block number at which the operation was added to the pool
    added_at_block: u64,
    suspect_state: RwLock<SuspectState>,
    /// On-chain state the operation's required pre-verification gas was priced with at precheck
    pvg_state: PvgState,
    /// Set once the op has been in a bundle that was sent, and never cleared: a bundle
    /// the builder has since replaced or given up on can still be mined
    sent_in_bundle: AtomicBool,
}

impl OrderedPoolOperation {
    fn new(
        po: Arc<PoolOperation>,
        submission_id: u64,
        eligible: bool,
        base_fee: u128,
        current_block_number: u64,
        pvg_state: PvgState,
    ) -> Self {
        Self {
            gas_price: RwLock::new(po.uo.gas_price(base_fee)),
            po,
            submission_id,
            eligible: RwLock::new(eligible),
            insertion_time: Instant::now(),
            time_to_mine: RwLock::new(Some(TimeToMineInfo::new(current_block_number))),
            added_at_block: current_block_number,
            suspect_state: RwLock::new(SuspectState::default()),
            pvg_state,
            sent_in_bundle: AtomicBool::new(false),
        }
    }

    fn was_sent_in_bundle(&self) -> bool {
        self.sent_in_bundle.load(AtomicOrdering::Relaxed)
    }

    fn uo(&self) -> &UserOperationVariant {
        &self.po.uo
    }

    fn mem_size(&self) -> usize {
        std::mem::size_of::<Self>() + self.po.mem_size()
    }

    fn eligible(&self) -> bool {
        *self.eligible.read()
    }

    fn set_eligible(&self) {
        *self.eligible.write() = true;
    }

    fn set_ineligible(&self) {
        *self.eligible.write() = false;
        self.time_to_mine.write().take();
    }

    fn set_underpriced(&self) {
        self.time_to_mine.write().take();
    }

    fn ttm(&self, block_number: u64) -> Option<(Duration, u64)> {
        self.time_to_mine
            .read()
            .as_ref()
            .map(|ttm| ttm.ttm(block_number))
    }

    fn elapsed_time_in_pool(&self) -> Duration {
        self.insertion_time.elapsed()
    }

    // NOTE: This will not automatically update the `best` sorted set
    // The UO should be removed and reinserted into the set to update the sort order
    fn update_gas_price(&self, base_fee: u128) {
        *self.gas_price.write() = self.po.uo.gas_price(base_fee);
    }

    fn gas_price(&self) -> u128 {
        *self.gas_price.read()
    }

    fn is_suspect(&self, suspect_threshold: u32) -> bool {
        self.suspect_state.read().failures >= suspect_threshold
    }

    /// Records a submission failure, scheduling the next isolation retry with
    /// exponential backoff once the operation is past the suspect threshold.
    /// Returns the new failure count.
    fn record_failure(
        &self,
        now: Instant,
        suspect_threshold: u32,
        backoff_initial: Duration,
        backoff_max: Duration,
    ) -> u32 {
        let mut state = self.suspect_state.write();
        state.failures = state.failures.saturating_add(1);
        if state.failures > suspect_threshold {
            let exponent = state.failures - suspect_threshold - 1;
            state.retry_after =
                Some(now + Self::suspect_backoff(backoff_initial, backoff_max, exponent));
        }
        state.failures
    }

    /// Schedules the next isolation retry without recording a failure, for
    /// suspect failures that are not evidence against the operation (during a
    /// provider event). No-op unless the operation is a suspect.
    fn reschedule_retry(
        &self,
        now: Instant,
        suspect_threshold: u32,
        backoff_initial: Duration,
        backoff_max: Duration,
    ) {
        let mut state = self.suspect_state.write();
        if state.failures >= suspect_threshold {
            let exponent = state.failures - suspect_threshold;
            state.retry_after =
                Some(now + Self::suspect_backoff(backoff_initial, backoff_max, exponent));
        }
    }

    /// Backoff delay doubling from `initial` with ±20% jitter, capped at `max`.
    fn suspect_backoff(initial: Duration, max: Duration, exponent: u32) -> Duration {
        let base = initial
            .saturating_mul(2u32.saturating_pow(exponent))
            .min(max);
        base.mul_f64(rand::thread_rng().gen_range(0.8..=1.2))
            .min(max)
    }

    fn reset_failures(&self) {
        *self.suspect_state.write() = SuspectState::default();
    }

    fn mark_suspect(&self, suspect_threshold: u32) {
        let mut state = self.suspect_state.write();
        state.failures = state.failures.max(suspect_threshold);
    }

    #[cfg(test)]
    fn failures(&self) -> u32 {
        self.suspect_state.read().failures
    }

    fn retry_due(&self, now: Instant) -> bool {
        self.suspect_state
            .read()
            .retry_after
            .is_none_or(|retry_after| retry_after <= now)
    }
}

impl Eq for OrderedPoolOperation {}

impl Ord for OrderedPoolOperation {
    fn cmp(&self, other: &Self) -> Ordering {
        // Sort bundler sponsored operations first, then by gas price descending,
        // then by id ascending
        other
            .po
            .perms
            .bundler_sponsorship
            .is_some()
            .cmp(&self.po.perms.bundler_sponsorship.is_some())
            .then_with(|| other.gas_price().cmp(&self.gas_price()))
            .then_with(|| self.submission_id.cmp(&other.submission_id))
    }
}

impl PartialOrd for OrderedPoolOperation {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for OrderedPoolOperation {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

#[derive(Debug, Clone)]
struct TimeToMineInfo {
    added_at_time: Instant,
    added_at_block: u64,
}

impl TimeToMineInfo {
    fn new(current_block_number: u64) -> Self {
        Self {
            added_at_time: Instant::now(),
            added_at_block: current_block_number,
        }
    }

    fn ttm(&self, block_number: u64) -> (Duration, u64) {
        let time_since_added = Instant::now().duration_since(self.added_at_time);
        let blocks_since_added = block_number.saturating_sub(self.added_at_block);
        (time_since_added, blocks_since_added)
    }
}

#[derive(Metrics)]
#[metrics(scope = "op_pool")]
struct PoolMetrics {
    #[metric(describe = "the number of ops in mempool.")]
    num_ops_in_pool: Gauge,
    #[metric(describe = "the size of mempool in bytes.")]
    size_bytes: Gauge,
    #[metric(describe = "the number of ops in mempool cache (mined but not persistent).")]
    num_ops_in_cache: Gauge,
    #[metric(describe = "the size of mempool cache in bytes.")]
    cache_size_bytes: Gauge,
    #[metric(describe = "the number of candidates.")]
    num_candidates: Gauge,
    #[metric(describe = "the duration distribution of a bundle mined.")]
    time_to_mine: Histogram,
    #[metric(describe = "the duration distribution of a blocked mined.")]
    blocks_to_mine: Histogram,
    #[metric(describe = "the number of ops with 7702 auth added")]
    num_7702_ops_added: Counter,
    #[metric(
        describe = "the number of reservoir-mode ops added (bundled alone above the 2^24 transaction gas cap)."
    )]
    num_reservoir_ops_added: Counter,
    #[metric(
        describe = "the number of reservoir-mode ops currently in the pool, recomputed each block."
    )]
    num_reservoir_ops: Gauge,
    #[metric(describe = "the number of ops added")]
    num_ops_added: Counter,
    #[metric(
        describe = "the number of ineligible ops evicted because the pool was over its size limit."
    )]
    num_ops_evicted_ineligible: Counter,
    #[metric(
        describe = "the number of eligible ops evicted because the pool was over its size limit."
    )]
    num_ops_evicted_eligible: Counter,
    #[metric(describe = "the number of suspect ops currently in the pool, recomputed each block.")]
    num_suspect_ops: Gauge,
    #[metric(describe = "the number of ops marked suspect by an ambiguous multi-op failure.")]
    num_marked_suspect_multi_op_failure: Counter,
    #[metric(
        describe = "the number of ops marked suspect by reaching the non-terminal RPC failure threshold."
    )]
    num_marked_suspect_threshold: Counter,
    #[metric(describe = "the number of suspects cleared by a successful submission.")]
    num_suspects_cleared: Counter,
    #[metric(
        describe = "the number of suspects removed after a terminal RPC error or repeated non-terminal RPC failures."
    )]
    num_suspects_removed: Counter,
    #[metric(
        describe = "whether poison user operation suspect tracking is enabled (1) or disabled (0)."
    )]
    suspect_tracking_enabled: Gauge,
    #[metric(describe = "whether the Glamsterdam gas schedule is active (1) or not (0).")]
    glamsterdam_gas_schedule_active: Gauge,
    #[metric(describe = "the number of gas schedule changes seen by pool maintenance.")]
    gas_schedule_transitions: Counter,
    #[metric(
        describe = "the number of ops made ineligible by insufficient preVerificationGas in the block where the gas schedule changed."
    )]
    num_ineligible_after_gas_schedule_change: Counter,
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Bytes, U256};
    use rundler_provider::MockDAGasOracleSync;
    use rundler_types::{
        BundlerSponsorship, EntityInfo, EntityInfos, GasFees, UserOperation as UserOperationTrait,
        UserOperationPermissions, ValidTimeRange,
        v0_6::{UserOperationBuilder, UserOperationRequiredFields},
    };

    use super::*;

    #[test]
    fn add_single_op() {
        let mut pool = pool();
        let op = create_op(Address::random(), 0, 1);
        let hash = pool.add_operation(op.clone(), 0, 0).unwrap();

        check_map_entry(pool.by_hash.get(&hash), Some(&op));
        check_map_entry(pool.by_id.get(&op.uo.id()), Some(&op));
        check_map_entry(pool.best.iter().next(), Some(&op));
    }

    #[test]
    fn test_get_by_hash() {
        let mut pool = pool();
        let op = create_op(Address::random(), 0, 1);
        let hash = pool.add_operation(op.clone(), 0, 0).unwrap();

        let get_op = pool.get_operation_by_hash(hash).unwrap();
        assert_eq!(op, *get_op);

        assert_eq!(pool.get_operation_by_hash(B256::random()), None);
    }

    #[test]
    fn test_get_by_id() {
        let mut pool = pool();
        let op = create_op(Address::random(), 0, 1);
        pool.add_operation(op.clone(), 0, 0).unwrap();
        let id = op.uo.id();

        let get_op = pool.get_operation_by_id(&id).unwrap();
        assert_eq!(op, *get_op);

        let bad_id = UserOperationId {
            sender: Address::random(),
            nonce: U256::ZERO,
        };

        assert_eq!(pool.get_operation_by_id(&bad_id), None);
    }

    #[test]
    fn add_multiple_ops() {
        let mut pool = pool();
        let ops = vec![
            create_op(Address::random(), 0, 1),
            create_op(Address::random(), 0, 2),
            create_op(Address::random(), 0, 3),
        ];

        let mut hashes = vec![];
        for op in ops.iter() {
            hashes.push(pool.add_operation(op.clone(), 0, 0).unwrap());
        }

        for (hash, op) in hashes.iter().zip(&ops) {
            check_map_entry(pool.by_hash.get(hash), Some(op));
            check_map_entry(pool.by_id.get(&op.uo.id()), Some(op));
        }

        // best should be sorted by gas
        assert_eq!(pool.best.len(), 3);
        check_map_entry(pool.best.iter().next(), Some(&ops[2]));
        check_map_entry(pool.best.iter().nth(1), Some(&ops[1]));
        check_map_entry(pool.best.iter().nth(2), Some(&ops[0]));
    }

    #[test]
    fn add_operations() {
        let mut pool = pool();
        let addr_a = Address::random();
        let addr_b = Address::random();
        let ops = [
            create_op(addr_a, 0, 1),
            create_op(addr_a, 1, 2),
            create_op(addr_b, 0, 3),
        ];

        let mut hashes = HashSet::new();
        for op in ops.iter() {
            hashes.insert(pool.add_operation(op.clone(), 0, 0).unwrap());
        }

        let all = pool
            .all_operations()
            .map(|op| op.uo.hash())
            .collect::<HashSet<_>>();

        assert_eq!(all, hashes);
    }

    #[test]
    fn best_ties() {
        let mut pool = pool();
        let ops = [
            create_op(Address::random(), 0, 1),
            create_op(Address::random(), 0, 1),
            create_op(Address::random(), 0, 1),
        ];

        let mut hashes = vec![];
        for op in ops.iter() {
            hashes.push(pool.add_operation(op.clone(), 0, 0).unwrap());
        }

        // best should be sorted by gas, then by submission id
        assert_eq!(pool.best.len(), 3);
        check_map_entry(pool.best.iter().next(), Some(&ops[0]));
        check_map_entry(pool.best.iter().nth(1), Some(&ops[1]));
        check_map_entry(pool.best.iter().nth(2), Some(&ops[2]));
    }

    #[test]
    fn remove_op() {
        let mut pool = pool();
        let ops = [
            create_op(Address::random(), 0, 3),
            create_op(Address::random(), 0, 2),
            create_op(Address::random(), 0, 1),
        ];

        let mut hashes = vec![];
        for op in ops.iter() {
            hashes.push(pool.add_operation(op.clone(), 0, 0).unwrap());
        }

        assert!(pool.remove_operation_by_hash(hashes[0]).is_some());
        check_map_entry(pool.by_hash.get(&hashes[0]), None);
        check_map_entry(pool.best.iter().next(), Some(&ops[1]));

        assert!(pool.remove_operation_by_hash(hashes[1]).is_some());
        check_map_entry(pool.by_hash.get(&hashes[1]), None);
        check_map_entry(pool.best.iter().next(), Some(&ops[2]));

        assert!(pool.remove_operation_by_hash(hashes[2]).is_some());
        check_map_entry(pool.by_hash.get(&hashes[2]), None);
        check_map_entry(pool.best.iter().next(), None);

        assert!(pool.remove_operation_by_hash(hashes[0]).is_none());
        assert!(pool.remove_operation_by_hash(hashes[1]).is_none());
        assert!(pool.remove_operation_by_hash(hashes[2]).is_none());
    }

    #[test]
    fn remove_account() {
        let mut pool = pool();
        let account = Address::random();
        let ops = vec![
            create_op(account, 0, 3),
            create_op(account, 1, 2),
            create_op(account, 2, 1),
        ];
        for mut op in ops.into_iter() {
            op.aggregator = Some(account);
            pool.add_operation(op.clone(), 0, 0).unwrap();
        }
        assert_eq!(pool.by_hash.len(), 3);

        pool.remove_entity(Entity::account(account));
        assert!(pool.by_hash.is_empty());
        assert!(pool.by_id.is_empty());
        assert!(pool.best.is_empty());
    }

    #[test]
    fn mine_op() {
        let mut pool = pool();
        let sender = Address::random();
        let nonce = 0;

        let op = create_op(sender, nonce, 1);

        let hash = op.uo.hash();

        pool.add_operation(op, 0, 0).unwrap();

        let mined_op = MinedOp {
            paymaster: None,
            actual_gas_cost: U256::ZERO,
            hash,
            entry_point: pool.config.entry_point,
            sender,
            nonce: U256::from(nonce),
            success: true,
            actual_gas_used: U256::ZERO,
        };

        pool.mine_operation(&mined_op, 1);

        assert!(pool.by_hash.is_empty());
        assert!(pool.by_id.is_empty());
        assert!(pool.best.is_empty());

        // A reorg puts it back, and says so, so a drop record for the hash is cleared
        let mut events = pool.event_sender.subscribe();
        assert!(pool.unmine_operation(&mined_op).is_some());
        assert!(pool.get_operation_by_hash(hash).is_some());
        let restored: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
            .filter_map(|e| match e.event {
                PoolEvent::RestoredOp { op_hash } => Some(op_hash),
                _ => None,
            })
            .collect();
        assert_eq!(restored, vec![hash]);
    }

    #[test]
    fn mine_op_with_replacement() {
        let mut pool = pool();
        let sender = Address::random();
        let nonce = 0;

        let op = create_op(sender, nonce, 1);
        let op_2 = create_op_from_required(UserOperationRequiredFields {
            sender,
            nonce: U256::from(nonce),
            max_fee_per_gas: 2,
            max_priority_fee_per_gas: 2,
            ..base_required_fields()
        });

        let hash = op_2.uo.hash();

        pool.add_operation(op, 0, 0).unwrap();
        pool.add_operation(op_2, 0, 0).unwrap();

        let mined_op = MinedOp {
            paymaster: None,
            actual_gas_cost: U256::ZERO,
            hash,
            entry_point: pool.config.entry_point,
            sender,
            nonce: U256::from(nonce),
            success: true,
            actual_gas_used: U256::ZERO,
        };

        pool.mine_operation(&mined_op, 1);

        assert!(pool.by_hash.is_empty());
        assert!(pool.by_id.is_empty());
        assert!(pool.best.is_empty());
    }

    #[test]
    fn remove_aggregator() {
        let mut pool = pool();
        let agg = Address::random();
        let ops = vec![
            create_op(Address::random(), 0, 3),
            create_op(Address::random(), 0, 2),
            create_op(Address::random(), 0, 1),
        ];
        for mut op in ops.into_iter() {
            op.aggregator = Some(agg);
            op.entity_infos.aggregator = Some(EntityInfo {
                entity: Entity::aggregator(agg),
                is_staked: false,
            });
            pool.add_operation(op.clone(), 0, 0).unwrap();
        }
        assert_eq!(pool.by_hash.len(), 3);

        pool.remove_entity(Entity::aggregator(agg));
        assert!(pool.by_hash.is_empty());
        assert!(pool.by_id.is_empty());
        assert!(pool.best.is_empty());
    }

    #[test]
    fn remove_paymaster() {
        let mut pool = pool();
        let paymaster = Address::random();
        let ops = vec![
            create_op_from_required(UserOperationRequiredFields {
                paymaster_and_data: paymaster.to_vec().into(),
                sender: Address::random(),
                max_fee_per_gas: 3,
                ..base_required_fields()
            }),
            create_op_from_required(UserOperationRequiredFields {
                paymaster_and_data: paymaster.to_vec().into(),
                sender: Address::random(),
                max_fee_per_gas: 2,
                ..base_required_fields()
            }),
            create_op_from_required(UserOperationRequiredFields {
                paymaster_and_data: paymaster.to_vec().into(),
                sender: Address::random(),
                max_fee_per_gas: 1,
                ..base_required_fields()
            }),
        ];
        for mut op in ops.into_iter() {
            op.entity_infos.paymaster = Some(EntityInfo {
                entity: Entity::paymaster(paymaster),
                is_staked: false,
            });
            pool.add_operation(op.clone(), 0, 0).unwrap();
        }
        assert_eq!(pool.by_hash.len(), 3);

        pool.remove_entity(Entity::paymaster(paymaster));
        assert!(pool.by_hash.is_empty());
        assert!(pool.by_id.is_empty());
        assert!(pool.best.is_empty());
    }

    #[test]
    fn address_count() {
        let mut pool = pool();
        let sender = Address::random();
        let paymaster = Address::random();
        let factory = Address::random();

        let mut op = create_op_from_required(UserOperationRequiredFields {
            sender,
            paymaster_and_data: paymaster.to_vec().into(),
            init_code: factory.to_vec().into(),
            ..base_required_fields()
        });
        op.entity_infos.paymaster = Some(EntityInfo {
            entity: Entity::paymaster(paymaster),
            is_staked: false,
        });
        op.entity_infos.factory = Some(EntityInfo {
            entity: Entity::factory(factory),
            is_staked: false,
        });

        let count = 5;
        let mut hashes = vec![];
        for i in 0..count {
            let new_uo = UserOperationBuilder::from_uo(op.uo.clone().into(), &ChainSpec::default())
                .nonce(U256::from(i))
                .build();
            let mut new_op = op.clone();
            new_op.uo = new_uo.into();

            hashes.push(pool.add_operation(new_op, 0, 0).unwrap());
        }

        assert_eq!(pool.address_count(&sender), 5);
        assert_eq!(pool.address_count(&paymaster), 5);
        assert_eq!(pool.address_count(&factory), 5);

        for hash in hashes.iter() {
            assert!(pool.remove_operation_by_hash(*hash).is_some());
        }

        assert_eq!(pool.address_count(&sender), 0);
        assert_eq!(pool.address_count(&paymaster), 0);
        assert_eq!(pool.address_count(&factory), 0);
    }

    #[test]
    fn pool_full_new_replaces_worst() {
        let args = conf();
        let mut pool = pool();
        for i in 0..MAX_POOL_SIZE_OPS {
            let op = create_op(Address::random(), i, (i + 1) as u128);
            pool.add_operation(op, 0, 0).unwrap();
        }

        // on greater gas, new op should win
        let op = create_op(Address::random(), args.max_size_of_pool_bytes, 2);
        let result = pool.add_operation(op, 0, 0);
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn pool_full_worst_remains() {
        let mut pool = pool();
        for i in 0..MAX_POOL_SIZE_OPS {
            let op = create_op(Address::random(), i, (i + 1) as u128);
            pool.add_operation(op, 0, 0).unwrap();
        }

        let op = create_op(Address::random(), 4, 1);
        assert!(pool.add_operation(op, 0, 0).is_err());

        // on equal gas, worst should remain because it came first
        let op = create_op(Address::random(), 4, 2);
        let result = pool.add_operation(op, 0, 0);
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn replace_op_underpriced() {
        let mut pool = pool();
        let sender = Address::random();
        let po1 = create_op(sender, 0, 100);
        let _ = pool.add_operation(po1.clone(), 0, 0).unwrap();

        let po2 = create_op(sender, 0, 101);
        let res = pool.add_operation(po2, 0, 0);
        assert!(res.is_err());
        match res.err().unwrap() {
            MempoolError::ReplacementUnderpriced(a, b) => {
                assert_eq!(a, 100);
                assert_eq!(b, 100);
            }
            _ => panic!("wrong error"),
        }

        assert_eq!(pool.address_count(&sender), 1);
        assert_eq!(
            pool.pool_size,
            OrderedPoolOperation::new(Arc::new(po1), 0, true, 0, 0, PvgState::unknown()).mem_size(),
        );
    }

    #[test]
    fn replace_op() {
        let mut pool = pool();
        let sender = Address::random();
        let paymaster1 = Address::random();
        let paymaster2 = Address::random();

        let mut po1 = create_op_from_required(UserOperationRequiredFields {
            paymaster_and_data: paymaster1.to_vec().into(),
            sender,
            max_fee_per_gas: 10,
            ..base_required_fields()
        });
        let mut po2 = create_op_from_required(UserOperationRequiredFields {
            paymaster_and_data: paymaster2.to_vec().into(),
            sender,
            max_fee_per_gas: 11,
            ..base_required_fields()
        });

        po1.entity_infos.paymaster = Some(EntityInfo {
            entity: Entity::paymaster(paymaster1),
            is_staked: false,
        });
        let _ = pool.add_operation(po1, 0, 0).unwrap();
        assert_eq!(pool.address_count(&paymaster1), 1);

        po2.entity_infos.paymaster = Some(EntityInfo {
            entity: Entity::paymaster(paymaster2),
            is_staked: false,
        });
        let _ = pool.add_operation(po2.clone(), 0, 0).unwrap();

        assert_eq!(pool.address_count(&sender), 1);
        assert_eq!(pool.address_count(&paymaster1), 0);
        assert_eq!(pool.address_count(&paymaster2), 1);
        assert_eq!(
            pool.pool_size,
            OrderedPoolOperation::new(Arc::new(po2), 0, true, 0, 0, PvgState::unknown()).mem_size()
        );
    }

    #[test]
    fn test_already_known() {
        let mut pool = pool();
        let sender = Address::random();
        let po1 = create_op(sender, 0, 10);
        let _ = pool.add_operation(po1.clone(), 0, 0).unwrap();

        let res = pool.add_operation(po1, 0, 0);
        assert!(res.is_err());
        match res.err().unwrap() {
            MempoolError::OperationAlreadyKnown => (),
            _ => panic!("wrong error"),
        }
    }

    #[test]
    fn test_expired() {
        let conf = conf();
        let mut pool = pool_with_conf(conf.clone());
        let sender = Address::random();
        let mut po1 = create_op(sender, 0, 10);
        po1.valid_time_range.valid_until = Timestamp::from(1);
        let hash = pool.add_operation(po1.clone(), 0, 0).unwrap();

        pool.do_maintenance(0, Timestamp::from(2), None, GasFees::default(), 0);
        assert_eq!(None, pool.get_operation_by_hash(hash));
    }

    #[test]
    fn test_multiple_expired() {
        let conf = conf();
        let mut pool = pool_with_conf(conf.clone());

        let mut po1 = create_op(Address::random(), 0, 10);
        po1.valid_time_range.valid_until = 5.into();
        let hash1 = pool.add_operation(po1.clone(), 0, 0).unwrap();

        let mut po2 = create_op(Address::random(), 0, 10);
        po2.valid_time_range.valid_until = 10.into();
        let hash2 = pool.add_operation(po2.clone(), 0, 0).unwrap();
        let mut po3 = create_op(Address::random(), 0, 10);
        po3.valid_time_range.valid_until = 9.into();
        let hash3 = pool.add_operation(po3.clone(), 0, 0).unwrap();

        pool.do_maintenance(0, Timestamp::from(10), None, GasFees::default(), 0);

        assert_eq!(None, pool.get_operation_by_hash(hash1));
        assert!(pool.get_operation_by_hash(hash2).is_some());
        assert_eq!(None, pool.get_operation_by_hash(hash3));
    }

    #[test]
    fn test_add_operation_ineligible_initially() {
        let mut conf = conf();
        conf.da_gas_tracking_enabled = true;
        let mut pool = pool_with_conf_oracle(conf.clone(), MockDAGasOracleSync::default());

        let po1 = create_op(Address::random(), 0, 10);

        let hash = pool.add_operation(po1, 0, 50_001).unwrap();

        assert!(pool.get_operation_by_hash(hash).is_some());
        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 0); // UO is ineligible due to pvg
    }

    const GLAMSTERDAM_ACTIVATION: u64 = 1_000;

    fn glamsterdam_conf() -> PoolInnerConfig {
        let mut conf = conf();
        conf.chain_spec.eip7623_enabled = true;
        conf.chain_spec.glamsterdam_activation = ForkActivation::Timestamp(GLAMSTERDAM_ACTIVATION);
        conf
    }

    /// An op whose preVerificationGas covers what `low` requires, but not `high`
    fn create_op_with_pvg_between(
        conf: &PoolInnerConfig,
        call_data: Bytes,
        low: &ChainSpec,
        high: &ChainSpec,
    ) -> PoolOperation {
        let required_pvg = |po: &PoolOperation, spec: &ChainSpec| {
            po.uo.required_pre_verification_gas(
                spec,
                1,
                0,
                Some(conf.verification_gas_limit_efficiency_reject_threshold),
                &PvgState::unknown(),
            )
        };
        let required = UserOperationRequiredFields {
            sender: Address::random(),
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 10,
            call_data,
            ..base_required_fields()
        };
        let probe = create_op_from_required(required.clone());
        let po = create_op_from_required(UserOperationRequiredFields {
            pre_verification_gas: (required_pvg(&probe, low) + required_pvg(&probe, high)) / 2,
            ..required
        });
        assert!(required_pvg(&po, low) <= po.uo.pre_verification_gas());
        assert!(required_pvg(&po, high) > po.uo.pre_verification_gas());
        po
    }

    /// An op priced for the block before the activation, ignoring a possible post-fork inclusion
    fn create_op_priced_for_pre_fork_block(conf: &PoolInnerConfig) -> PoolOperation {
        let cs = &conf.chain_spec;
        create_op_with_pvg_between(
            conf,
            // large calldata so the calldata floor increase dominates
            Bytes::from(vec![1_u8; 2_000]),
            &cs.at_timestamp(GLAMSTERDAM_ACTIVATION - 1),
            &cs.for_bundle_inclusion_after(GLAMSTERDAM_ACTIVATION - 1),
        )
    }

    fn maintain_at(pool: &mut PoolInner<Box<dyn DAGasOracleSync>>, timestamp: u64) {
        pool.do_maintenance(0, timestamp.into(), None, GasFees::default(), 0);
    }

    #[test]
    fn test_pvg_rechecked_against_bundle_inclusion_schedule_before_activation() {
        let conf = glamsterdam_conf();
        let po = create_op_priced_for_pre_fork_block(&conf);
        let mut pool = pool_with_conf(conf);
        pool.add_operation(po, 0, 0).unwrap();

        // the builder would skip it, so it isn't offered
        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION - 1);
        assert_eq!(pool.best_operations().count(), 0);
        // still in the pool, just not bundleable
        assert_eq!(pool.by_hash.len(), 1);
    }

    #[test]
    fn test_pvg_rechecked_when_gas_schedule_changes() {
        let conf = glamsterdam_conf();
        let cs = &conf.chain_spec;
        let po = create_op_with_pvg_between(
            &conf,
            // small calldata so the pre-fork intrinsic gas dominates
            Bytes::new(),
            &cs.at_timestamp(GLAMSTERDAM_ACTIVATION),
            &cs.for_bundle_inclusion_after(GLAMSTERDAM_ACTIVATION - 1),
        );
        let mut pool = pool_with_conf(conf);
        pool.add_operation(po, 0, 0).unwrap();

        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION);
        assert_eq!(pool.best_operations().count(), 1);
        assert!(pool.ineligible.is_empty());

        // a reorg back before the activation raises the requirement
        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION - 1);
        assert_eq!(pool.best_operations().count(), 0);
        assert_eq!(pool.by_hash.len(), 1);
        assert_eq!(pool.ineligible.len(), 1);

        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION);
        assert_eq!(pool.best_operations().count(), 1);
        assert!(pool.ineligible.is_empty());
    }

    #[test]
    fn test_op_with_enough_pvg_stays_eligible_across_gas_schedule_change() {
        let conf = glamsterdam_conf();
        let po = create_op_priced_for_pre_fork_block(&conf);
        let po = create_op_from_required(UserOperationRequiredFields {
            sender: po.uo.sender(),
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 10,
            call_data: po.uo.call_data().clone(),
            pre_verification_gas: 10_000_000,
            ..base_required_fields()
        });
        let mut pool = pool_with_conf(conf);
        pool.add_operation(po, 0, 0).unwrap();

        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION - 1);
        assert_eq!(pool.best_operations().count(), 1);
        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION);
        assert_eq!(pool.best_operations().count(), 1);
    }

    /// The same op with its PVG raised by `reservoir_gas` and that reservoir recorded, as
    /// admission stores a reservoir-mode op.
    fn with_reservoir(po: PoolOperation, reservoir_gas: u128) -> PoolOperation {
        let mut po = create_op_from_required(UserOperationRequiredFields {
            sender: po.uo.sender(),
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 10,
            call_data: po.uo.call_data().clone(),
            pre_verification_gas: po.uo.pre_verification_gas() + reservoir_gas,
            ..base_required_fields()
        });
        po.reservoir_gas = Some(reservoir_gas);
        po
    }

    /// A reservoir-mode op stays eligible only while its PVG covers the metered requirement plus
    /// its reservoir. It is marked ineligible, not dropped or demoted, and recovers.
    #[test]
    fn test_reservoir_mode_op_recheck_includes_reservoir() {
        const RESERVOIR: u128 = 37_784_880;
        let conf = glamsterdam_conf();
        let cs = &conf.chain_spec;
        let po = create_op_with_pvg_between(
            &conf,
            Bytes::new(),
            &cs.at_timestamp(GLAMSTERDAM_ACTIVATION),
            &cs.for_bundle_inclusion_after(GLAMSTERDAM_ACTIVATION - 1),
        );
        let po = with_reservoir(po, RESERVOIR);
        let mut pool = pool_with_conf(conf);
        let hash = pool.add_operation(po, 0, 0).unwrap();

        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION);
        assert_eq!(pool.best_operations().count(), 1);

        // the metered requirement rises above what the PVG leaves after the reservoir
        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION - 1);
        assert_eq!(pool.best_operations().count(), 0);
        let kept = pool.get_operation_by_hash(hash).unwrap();
        assert_eq!(kept.reservoir_gas, Some(RESERVOIR));

        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION);
        assert_eq!(pool.best_operations().count(), 1);
    }

    /// A reservoir its PVG does not cover makes the op ineligible.
    #[test]
    fn test_reservoir_mode_op_ineligible_if_reservoir_not_covered() {
        let conf = glamsterdam_conf();
        let cs = &conf.chain_spec;
        let po = create_op_with_pvg_between(
            &conf,
            Bytes::new(),
            &cs.at_timestamp(GLAMSTERDAM_ACTIVATION),
            &cs.for_bundle_inclusion_after(GLAMSTERDAM_ACTIVATION - 1),
        );
        let mut po = with_reservoir(po, 1_000_000);
        po.reservoir_gas = Some(2_000_000);
        let mut pool = pool_with_conf(conf);
        pool.add_operation(po, 0, 0).unwrap();

        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION);
        assert_eq!(pool.best_operations().count(), 0);
        assert_eq!(pool.by_hash.len(), 1);
    }

    #[test]
    fn test_bundler_sponsored_op_skips_pvg_recheck() {
        let conf = glamsterdam_conf();
        let mut po = create_op_priced_for_pre_fork_block(&conf);
        po.perms.bundler_sponsorship = Some(BundlerSponsorship {
            max_cost: U256::MAX,
            valid_until: u64::MAX,
        });
        let mut pool = pool_with_conf(conf);
        pool.add_operation(po, 0, 0).unwrap();

        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION - 1);
        assert_eq!(pool.best_operations().count(), 1);
    }

    #[test]
    fn test_no_pvg_recheck_without_da_oracle_or_activation() {
        let conf = conf();
        let po = create_op_zero_fees(Address::random(), 0);
        assert_eq!(po.uo.pre_verification_gas(), 0);
        let mut pool = pool_with_conf(conf);
        pool.add_operation(po, 0, 0).unwrap();

        maintain_at(&mut pool, GLAMSTERDAM_ACTIVATION);
        assert_eq!(pool.best_operations().count(), 1);
    }

    #[test]
    fn test_add_operation_ineligible_then_eligible() {
        let mut conf = conf();
        conf.chain_spec.da_pre_verification_gas = true;
        conf.chain_spec.include_da_gas_in_gas_limit = true;
        conf.da_gas_tracking_enabled = true;

        let po1 = create_op(Address::random(), 0, 10);
        let pvg = po1.uo.pre_verification_gas();
        let da_pvg = po1
            .uo
            .pre_verification_da_gas_limit(&conf.chain_spec, Some(1));

        let mut oracle = MockDAGasOracleSync::default();
        oracle
            .expect_calc_da_gas_sync()
            .returning(move |_, _, _, _| da_pvg - 1);

        let mut pool = pool_with_conf_oracle(conf.clone(), oracle);

        let hash = pool.add_operation(po1, 0, pvg + 1).unwrap();

        assert!(pool.get_operation_by_hash(hash).is_some());
        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 0); // UO is ineligible due to pvg

        pool.do_maintenance(
            0,
            0.into(),
            Some(&DAGasBlockData::default()),
            GasFees::default(),
            0,
        );

        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 1); // UO is now eligible
    }

    #[test]
    fn test_add_operation_eligible_then_ineligible() {
        let mut conf = conf();
        conf.chain_spec.da_pre_verification_gas = true;
        conf.chain_spec.include_da_gas_in_gas_limit = true;
        conf.da_gas_tracking_enabled = true;

        let po1 = create_op(Address::random(), 0, 10);
        let pvg = po1.uo.pre_verification_gas();
        let da_pvg = po1
            .uo
            .pre_verification_da_gas_limit(&conf.chain_spec, Some(1));

        let mut oracle = MockDAGasOracleSync::default();
        oracle
            .expect_calc_da_gas_sync()
            .returning(move |_, _, _, _| da_pvg + 1);

        let mut pool = pool_with_conf_oracle(conf.clone(), oracle);

        let hash = pool.add_operation(po1, 0, pvg).unwrap();

        assert!(pool.get_operation_by_hash(hash).is_some());
        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 1);

        pool.do_maintenance(
            0,
            0.into(),
            Some(&DAGasBlockData::default()),
            GasFees::default(),
            0,
        );

        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 0);
    }

    #[test]
    fn test_add_operation_eligible_then_eligible() {
        let mut conf = conf();
        conf.chain_spec.da_pre_verification_gas = true;
        conf.chain_spec.include_da_gas_in_gas_limit = true;
        conf.da_gas_tracking_enabled = true;

        let po1 = create_op(Address::random(), 0, 10);
        let pvg = po1.uo.pre_verification_gas();
        let da_pvg = po1
            .uo
            .pre_verification_da_gas_limit(&conf.chain_spec, Some(1));

        let mut oracle = MockDAGasOracleSync::default();
        oracle
            .expect_calc_da_gas_sync()
            .returning(move |_, _, _, _| da_pvg);

        let mut pool = pool_with_conf_oracle(conf.clone(), oracle);

        let hash = pool.add_operation(po1, 0, pvg).unwrap();

        assert!(pool.get_operation_by_hash(hash).is_some());
        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 1);

        pool.do_maintenance(
            0,
            0.into(),
            Some(&DAGasBlockData::default()),
            GasFees::default(),
            0,
        );

        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 1);
    }

    #[test]
    fn test_add_operation_ineligible_then_ineligible() {
        let mut conf = conf();
        conf.chain_spec.da_pre_verification_gas = true;
        conf.chain_spec.include_da_gas_in_gas_limit = true;
        conf.da_gas_tracking_enabled = true;
        let base_fee = 0;

        let po1 = create_op(Address::random(), 0, 10);
        let po1_gas_price = po1.uo.gas_price(base_fee);
        let pvg = po1.uo.pre_verification_gas();
        let da_pvg = po1
            .uo
            .pre_verification_da_gas_limit(&conf.chain_spec, Some(1));

        let mut oracle = MockDAGasOracleSync::default();
        oracle
            .expect_calc_da_gas_sync()
            .returning(move |_, _, gp, _| {
                assert_eq!(gp, po1_gas_price);
                da_pvg + 1
            });

        let mut pool = pool_with_conf_oracle(conf.clone(), oracle);

        let hash = pool.add_operation(po1, 0, pvg + 1).unwrap();

        assert!(pool.get_operation_by_hash(hash).is_some());
        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 0);

        pool.do_maintenance(
            0,
            0.into(),
            Some(&DAGasBlockData::default()),
            GasFees::default(),
            0,
        );

        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 0);
    }

    const INELIGIBLE_PVG: u128 = 50_001;

    fn da_pool_with_capacity(max_ops: usize) -> PoolInner<MockDAGasOracleSync> {
        let mut conf = conf();
        conf.da_gas_tracking_enabled = true;
        conf.max_size_of_pool_bytes = max_ops * mem_size_of_ordered_pool_op();
        pool_with_conf_oracle(conf, MockDAGasOracleSync::default())
    }

    #[test]
    fn test_enforce_size_evicts_ineligible_when_best_is_empty() {
        let max_ops = 5;
        let mut pool = da_pool_with_capacity(max_ops);

        for i in 0..max_ops * 4 {
            let op = create_op(Address::random(), i, (i + 1) as u128);
            let _ = pool.add_operation(op, 0, INELIGIBLE_PVG);
        }

        assert_eq!(pool.by_hash.len(), max_ops);
        assert_eq!(pool.ineligible.len(), max_ops);
        assert!(pool.best.is_empty());
        assert!(pool.pool_size <= pool.config.max_size_of_pool_bytes);
    }

    #[test]
    fn test_enforce_size_evicts_lowest_priority_ineligible_first() {
        let max_ops = 3;
        let mut pool = da_pool_with_capacity(max_ops);

        let mut hashes = Vec::new();
        for i in 0..max_ops {
            let op = create_op(Address::random(), i, 10 + i as u128);
            hashes.push(pool.add_operation(op, 0, INELIGIBLE_PVG).unwrap());
        }

        let op = create_op(Address::random(), max_ops, 100);
        let new_hash = pool.add_operation(op, 0, INELIGIBLE_PVG).unwrap();

        assert_eq!(pool.by_hash.len(), max_ops);
        assert!(pool.get_operation_by_hash(hashes[0]).is_none());
        assert!(pool.get_operation_by_hash(hashes[1]).is_some());
        assert!(pool.get_operation_by_hash(hashes[2]).is_some());
        assert!(pool.get_operation_by_hash(new_hash).is_some());
    }

    #[test]
    fn test_enforce_size_evicts_ineligible_before_eligible() {
        let max_ops = 4;
        let mut pool = da_pool_with_capacity(max_ops);

        // eligible ops have the lowest priority, ineligible ops must still go first
        let mut eligible_hashes = Vec::new();
        for i in 0..2 {
            let op = create_op(Address::random(), i, 1);
            eligible_hashes.push(pool.add_operation(op, 0, 0).unwrap());
        }
        let mut ineligible_hashes = Vec::new();
        for i in 2..4 {
            let op = create_op(Address::random(), i, 100);
            ineligible_hashes.push(pool.add_operation(op, 0, INELIGIBLE_PVG).unwrap());
        }
        assert_eq!(pool.by_hash.len(), max_ops);

        // one more eligible op pushes the pool over the cap
        let op = create_op(Address::random(), 4, 1);
        let new_hash = pool.add_operation(op, 0, 0).unwrap();

        assert_eq!(pool.by_hash.len(), max_ops);
        assert!(pool.get_operation_by_hash(ineligible_hashes[0]).is_some());
        assert!(pool.get_operation_by_hash(ineligible_hashes[1]).is_none());
        for hash in eligible_hashes.iter().chain([&new_hash]) {
            assert!(pool.get_operation_by_hash(*hash).is_some());
        }

        // evict the remaining ineligible op, then fall back to the eligible ops
        let op = create_op(Address::random(), 5, 2);
        pool.add_operation(op, 0, 0).unwrap();
        assert!(pool.get_operation_by_hash(ineligible_hashes[0]).is_none());
        assert_eq!(pool.best.len(), max_ops);
        assert!(pool.ineligible.is_empty());

        let op = create_op(Address::random(), 6, 3);
        pool.add_operation(op, 0, 0).unwrap();
        assert_eq!(pool.by_hash.len(), max_ops);
        assert_eq!(pool.best.len(), max_ops);
    }

    #[test]
    fn test_enforce_size_discards_new_ineligible_op_when_pool_is_full_of_eligible() {
        let max_ops = 3;
        let mut pool = da_pool_with_capacity(max_ops);

        for i in 0..max_ops {
            let op = create_op(Address::random(), i, 1);
            pool.add_operation(op, 0, 0).unwrap();
        }

        let op = create_op(Address::random(), max_ops, 100);
        let result = pool.add_operation(op, 0, INELIGIBLE_PVG);

        assert!(matches!(result, Err(MempoolError::DiscardedOnInsert)));
        assert_eq!(pool.best.len(), max_ops);
        assert!(pool.ineligible.is_empty());
    }

    #[test]
    fn test_enforce_size_after_maintenance_makes_ops_ineligible() {
        let mut conf = conf();
        conf.chain_spec.da_pre_verification_gas = true;
        conf.chain_spec.include_da_gas_in_gas_limit = true;
        conf.da_gas_tracking_enabled = true;
        let max_ops = 3;
        conf.max_size_of_pool_bytes = max_ops * mem_size_of_ordered_pool_op();

        let pvg = create_op(Address::random(), 0, 10)
            .uo
            .pre_verification_gas();

        // The required PVG varies by a few gas with the random sender bytes, so the DA gas alone
        // must exceed the op's PVG for maintenance to make it ineligible.
        let mut oracle = MockDAGasOracleSync::default();
        oracle
            .expect_calc_da_gas_sync()
            .returning(move |_, _, _, _| pvg + 1);
        let mut pool = pool_with_conf_oracle(conf, oracle);

        for i in 0..max_ops {
            let op = create_op(Address::random(), i, 10 + i as u128);
            pool.add_operation(op, 0, pvg).unwrap();
        }
        assert_eq!(pool.best.len(), max_ops);

        pool.do_maintenance(
            0,
            0.into(),
            Some(&DAGasBlockData::default()),
            GasFees::default(),
            0,
        );
        assert!(pool.best.is_empty());
        assert_eq!(pool.ineligible.len(), max_ops);

        for i in max_ops..max_ops * 3 {
            let op = create_op(Address::random(), i, 10 + i as u128);
            let _ = pool.add_operation(op, 0, pvg + 1);
        }
        assert_eq!(pool.by_hash.len(), max_ops);
        assert_eq!(pool.ineligible.len(), max_ops);
    }

    #[test]
    fn test_remove_and_clear_drop_ineligible_ops() {
        let mut pool = da_pool_with_capacity(5);

        let hash = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, INELIGIBLE_PVG)
            .unwrap();
        pool.add_operation(create_op(Address::random(), 1, 1), 0, INELIGIBLE_PVG)
            .unwrap();
        assert_eq!(pool.ineligible.len(), 2);

        pool.remove_operation_by_hash(hash);
        assert_eq!(pool.ineligible.len(), 1);

        pool.clear();
        assert!(pool.ineligible.is_empty());
    }

    #[tokio::test]
    async fn test_max_time_in_pool() {
        let mut conf = conf();
        conf.max_time_in_pool = Some(Duration::from_secs(1));
        let po = create_op(Address::random(), 0, 10);
        let mut pool = pool_with_conf(conf.clone());

        let hash = pool.add_operation(po.clone(), 0, 0).unwrap();
        assert!(pool.get_operation_by_hash(hash).is_some());
        pool.do_maintenance(
            0,
            0.into(),
            Some(&DAGasBlockData::default()),
            GasFees::default(),
            0,
        );
        assert!(pool.get_operation_by_hash(hash).is_some());

        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut events = pool.event_sender.subscribe();
        pool.do_maintenance(
            0,
            0.into(),
            Some(&DAGasBlockData::default()),
            GasFees::default(),
            0,
        );
        assert!(pool.get_operation_by_hash(hash).is_none());

        let mut removed = vec![];
        while let Ok(event) = events.try_recv() {
            if let PoolEvent::RemovedOp { op_hash, reason } = event.event {
                removed.push((op_hash, reason));
            }
        }
        assert_eq!(
            removed,
            vec![(
                hash,
                OpRemovalReason::ExceededMaxTimeInPool {
                    max_time_in_pool: Duration::from_secs(1)
                }
            )]
        );
    }

    #[test]
    fn test_update_best_price() {
        let mut pool = pool();

        let po1 = create_op_from_required(UserOperationRequiredFields {
            sender: Address::random(),
            nonce: U256::from(0),
            max_fee_per_gas: 20,
            max_priority_fee_per_gas: 10,
            ..base_required_fields()
        });

        let _ = pool.add_operation(po1.clone(), 10, 0).unwrap();

        let po2 = create_op_from_required(UserOperationRequiredFields {
            sender: Address::random(),
            nonce: U256::from(0),
            max_fee_per_gas: 30,
            max_priority_fee_per_gas: 10,
            ..base_required_fields()
        });
        let _ = pool.add_operation(po2.clone(), 10, 0).unwrap();

        let po1 = Arc::new(po1);
        let po2 = Arc::new(po2);

        // initially same price, break tie by submission order
        assert_eq!(
            pool.best_operations().collect::<Vec<_>>(),
            vec![po1.clone(), po2.clone()]
        );

        pool.do_maintenance(
            0,
            0.into(),
            Some(&DAGasBlockData::default()),
            GasFees {
                max_fee_per_gas: 21,
                max_priority_fee_per_gas: 10,
            },
            11,
        );

        // order swaps after base fee update
        assert_eq!(pool.best_operations().collect::<Vec<_>>(), vec![po2, po1]);
    }

    #[test]
    fn test_bundler_sponsorship_expired() {
        let conf = conf();
        let mut pool = pool_with_conf(conf.clone());
        let sender = Address::random();
        let mut po1 = create_op(sender, 0, 10);
        po1.perms.bundler_sponsorship = Some(BundlerSponsorship {
            max_cost: U256::from(100),
            valid_until: 1,
        });
        let hash = pool.add_operation(po1.clone(), 0, 0).unwrap();

        pool.do_maintenance(0, Timestamp::from(2), None, GasFees::default(), 0);
        assert_eq!(None, pool.get_operation_by_hash(hash));
    }

    fn removal_reasons(
        events: &mut broadcast::Receiver<WithEntryPoint<PoolEvent>>,
    ) -> Vec<(B256, OpRemovalReason)> {
        std::iter::from_fn(|| events.try_recv().ok())
            .filter_map(|e| match e.event {
                PoolEvent::RemovedOp { op_hash, reason } => Some((op_hash, reason)),
                _ => None,
            })
            .collect()
    }

    /// Only the bundler enforces these removals, so the event says whether the op was
    /// ever in a sent bundle, which could still be mined
    #[test]
    fn bundler_enforced_removals_say_whether_the_op_was_sent() {
        for sent in [false, true] {
            let mut pool = pool();
            let mut events = pool.event_sender.subscribe();
            let sender = Address::random();
            let builder = Address::random();

            let replaced = create_op_from_required(UserOperationRequiredFields {
                sender,
                max_fee_per_gas: 10,
                ..base_required_fields()
            });
            let replacement = create_op_from_required(UserOperationRequiredFields {
                sender,
                max_fee_per_gas: 11,
                ..base_required_fields()
            });
            let mut sponsored = create_op(Address::random(), 0, 10);
            sponsored.perms.bundler_sponsorship = Some(BundlerSponsorship {
                max_cost: U256::from(100),
                valid_until: 1,
            });
            let other = create_op(Address::random(), 0, 10);

            let replaced_hash = pool.add_operation(replaced, 0, 0).unwrap();
            let sponsored_hash = pool.add_operation(sponsored, 0, 0).unwrap();
            let other_hash = pool.add_operation(other, 0, 0).unwrap();
            if sent {
                pool.set_pending_bundle(
                    B256::random(),
                    1,
                    builder,
                    vec![replaced_hash, sponsored_hash],
                );
                // The builder moves on to a bundle without them. The first one can
                // still be mined, so the ops stay marked.
                pool.set_pending_bundle(B256::random(), 2, builder, vec![other_hash]);
                assert!(!pool.pending_bundles_by_uo.contains_key(&replaced_hash));
            }

            let replacement_hash = pool.add_operation(replacement, 0, 0).unwrap();
            pool.do_maintenance(0, Timestamp::from(2), None, GasFees::default(), 0);

            let mut removed = removal_reasons(&mut events);
            removed.sort_by_key(|(hash, _)| *hash != replaced_hash);
            assert_eq!(
                removed,
                vec![
                    (
                        replaced_hash,
                        OpRemovalReason::Replaced {
                            replaced_by: replacement_hash,
                            sent_in_bundle: sent,
                        }
                    ),
                    (
                        sponsored_hash,
                        OpRemovalReason::SponsorshipExpired {
                            valid_until: Timestamp::from(1),
                            sent_in_bundle: sent,
                        }
                    ),
                ]
            );
        }
    }

    /// The bundle an op was sent in can still be mined after the op left the pool and
    /// came back with the same hash, or if the op was not in the pool at the time
    #[test]
    fn sent_mark_outlives_the_op_in_the_pool() {
        let mut pool = pool();
        let mut events = pool.event_sender.subscribe();
        let mut sponsored = create_op(Address::random(), 0, 10);
        sponsored.perms.bundler_sponsorship = Some(BundlerSponsorship {
            max_cost: U256::from(100),
            valid_until: 1,
        });
        let absent = create_op(Address::random(), 0, 10);
        let absent_hash = absent.uo.hash();

        let sponsored_hash = pool.add_operation(sponsored.clone(), 0, 0).unwrap();
        pool.set_pending_bundle(
            B256::random(),
            1,
            Address::random(),
            vec![sponsored_hash, absent_hash],
        );
        pool.remove_operation_by_hash(sponsored_hash).unwrap();
        pool.add_operation(sponsored, 0, 0).unwrap();
        pool.add_operation(absent, 0, 0).unwrap();
        assert!(pool.by_hash[&absent_hash].was_sent_in_bundle());

        pool.do_maintenance(0, Timestamp::from(2), None, GasFees::default(), 0);
        assert_eq!(
            removal_reasons(&mut events),
            vec![(
                sponsored_hash,
                OpRemovalReason::SponsorshipExpired {
                    valid_until: Timestamp::from(1),
                    sent_in_bundle: true,
                }
            )]
        );
    }

    /// The replaced op must not be reported as replaced by an op nobody has
    #[test]
    fn replacement_discarded_on_insert_is_not_a_replacement() {
        let mut pool = da_pool_with_capacity(2);
        let mut events = pool.event_sender.subscribe();
        let sender = Address::random();
        let replaced = create_op_from_required(UserOperationRequiredFields {
            sender,
            max_fee_per_gas: 10,
            ..base_required_fields()
        });
        let replacement = create_op_from_required(UserOperationRequiredFields {
            sender,
            max_fee_per_gas: 11,
            ..base_required_fields()
        });
        let replacement_hash = replacement.uo.hash();

        let replaced_hash = pool.add_operation(replaced, 0, 0).unwrap();
        pool.add_operation(create_op(Address::random(), 0, 10), 0, 0)
            .unwrap();
        pool.config.max_size_of_pool_bytes = mem_size_of_ordered_pool_op();

        let result = pool.add_operation(replacement, 0, INELIGIBLE_PVG);
        assert!(matches!(result, Err(MempoolError::DiscardedOnInsert)));
        assert_eq!(
            removal_reasons(&mut events),
            vec![
                (replacement_hash, OpRemovalReason::PoolSizeExceeded),
                (
                    replaced_hash,
                    OpRemovalReason::ReplacementDiscarded {
                        replaced_by: replacement_hash
                    }
                ),
            ]
        );
    }

    #[test]
    fn test_bundler_sponsorship_always_eligible() {
        let mut conf = conf();
        conf.chain_spec.da_pre_verification_gas = true;
        conf.chain_spec.include_da_gas_in_gas_limit = true;
        conf.da_gas_tracking_enabled = true;

        let mut pool = pool_with_conf(conf.clone());
        let sender = Address::random();
        let mut po1 = create_op_zero_fees(sender, 0);
        po1.perms.bundler_sponsorship = Some(BundlerSponsorship {
            max_cost: U256::from(100),
            valid_until: u64::MAX,
        });
        let hash = pool.add_operation(po1.clone(), 0, 0).unwrap();

        pool.do_maintenance(0, Timestamp::from(2), None, GasFees::default(), 0);
        assert!(pool.get_operation_by_hash(hash).is_some());
        assert_eq!(pool.best_operations().collect::<Vec<_>>().len(), 1);
    }

    #[test]
    fn test_bundler_sponsorship_ordered_first() {
        let mut pool = pool();

        let po1 = create_op(Address::random(), 0, 10);
        let _ = pool.add_operation(po1.clone(), 0, 0).unwrap();

        let mut po2 = create_op_zero_fees(Address::random(), 0);
        po2.perms.bundler_sponsorship = Some(BundlerSponsorship {
            max_cost: U256::from(100),
            valid_until: u64::MAX,
        });
        let _ = pool.add_operation(po2.clone(), 0, 0).unwrap();

        // sponsored op sorts first despite zero gas price and later submission
        assert_eq!(
            pool.best_operations().collect::<Vec<_>>(),
            vec![Arc::new(po2), Arc::new(po1)]
        );
    }

    /// A bundler-sponsored op with zero fees of its own, a non-zero gas limit,
    /// and a sponsorship budget of `max_cost` wei.
    fn create_sponsored_op(sender: Address, nonce: usize, max_cost: U256) -> PoolOperation {
        let mut op = create_op_from_required(UserOperationRequiredFields {
            sender,
            nonce: U256::from(nonce),
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            call_gas_limit: 100_000,
            ..base_required_fields()
        });
        op.perms.bundler_sponsorship = Some(BundlerSponsorship {
            max_cost,
            valid_until: u64::MAX,
        });
        op
    }

    /// Sponsorship cost the pool computes for `op` at `max_fee_per_gas`,
    /// mirroring the assigner: `total_gas_limit * max_fee_per_gas`.
    fn sponsorship_cost(op: &PoolOperation, max_fee_per_gas: u128) -> U256 {
        U256::from(op.uo.total_gas_limit()) * U256::from(max_fee_per_gas)
    }

    const CANDIDATE_TEST_FEES: GasFees = GasFees {
        max_fee_per_gas: 100,
        max_priority_fee_per_gas: 10,
    };

    #[test]
    fn test_sponsored_op_within_budget_is_candidate() {
        let mut pool = pool();
        let probe = create_sponsored_op(Address::random(), 0, U256::ZERO);
        let cost = sponsorship_cost(&probe, CANDIDATE_TEST_FEES.max_fee_per_gas);
        assert!(cost > U256::ZERO);

        // Budget covers the cost exactly: still a candidate.
        let po = create_sponsored_op(Address::random(), 0, cost);
        let hash = pool.add_operation(po, 0, 0).unwrap();

        let counts = pool.do_maintenance(1, Timestamp::from(1), None, CANDIDATE_TEST_FEES, 0);

        assert_eq!(counts.candidates, 1);
        assert!(pool.by_hash.get(&hash).unwrap().ttm(1).is_some());
    }

    #[test]
    fn test_sponsored_op_over_budget_not_candidate() {
        let mut pool = pool();
        let probe = create_sponsored_op(Address::random(), 0, U256::ZERO);
        let cost = sponsorship_cost(&probe, CANDIDATE_TEST_FEES.max_fee_per_gas);

        // Budget one wei short of the cost.
        let po = create_sponsored_op(Address::random(), 0, cost - U256::from(1));
        let hash = pool.add_operation(po.clone(), 0, 0).unwrap();
        assert!(pool.by_hash.get(&hash).unwrap().ttm(0).is_some());

        let counts = pool.do_maintenance(1, Timestamp::from(1), None, CANDIDATE_TEST_FEES, 0);

        assert_eq!(counts.candidates, 0);
        // Metric-only: the op stays in the pool, stays eligible, and is still
        // returned as a best operation for the assigner to consider.
        assert!(pool.get_operation_by_hash(hash).is_some());
        assert_eq!(
            pool.best_operations().collect::<Vec<_>>(),
            vec![Arc::new(po)]
        );
        // Stranded ops must not accrue time-to-mine, matching non-sponsored
        // underpriced ops.
        assert!(pool.by_hash.get(&hash).unwrap().ttm(1).is_none());
    }

    #[test]
    fn test_sponsored_op_recovers_when_fees_drop() {
        let mut pool = pool();
        let probe = create_sponsored_op(Address::random(), 0, U256::ZERO);
        // Budget covers half the required fee.
        let budget = sponsorship_cost(&probe, CANDIDATE_TEST_FEES.max_fee_per_gas / 2);
        let po = create_sponsored_op(Address::random(), 0, budget);
        pool.add_operation(po, 0, 0).unwrap();

        let blocked = pool.do_maintenance(1, Timestamp::from(1), None, CANDIDATE_TEST_FEES, 0);
        assert_eq!(blocked.candidates, 0);

        // The check is re-evaluated each pass, not latched: once the required
        // fee falls under the budget the op is a candidate again.
        let lower_fees = GasFees {
            max_fee_per_gas: CANDIDATE_TEST_FEES.max_fee_per_gas / 2,
            max_priority_fee_per_gas: CANDIDATE_TEST_FEES.max_priority_fee_per_gas / 2,
        };
        let recovered = pool.do_maintenance(2, Timestamp::from(2), None, lower_fees, 0);
        assert_eq!(recovered.candidates, 1);
    }

    #[test]
    fn test_sponsored_reservoir_counts_toward_budget() {
        let mut pool = pool();
        let probe = create_sponsored_op(Address::random(), 0, U256::ZERO);
        // The budget covers the op's own limits, but not its reservoir.
        let cost = sponsorship_cost(&probe, CANDIDATE_TEST_FEES.max_fee_per_gas);
        let mut po = create_sponsored_op(Address::random(), 0, cost);
        po.reservoir_gas = Some(1_000_000);
        let hash = pool.add_operation(po, 0, 0).unwrap();

        let counts = pool.do_maintenance(1, Timestamp::from(1), None, CANDIDATE_TEST_FEES, 0);

        assert_eq!(counts.candidates, 0);
        // Budget-blocked, not ineligible: it stays in the pool until the fee falls or it expires.
        assert!(pool.get_operation_by_hash(hash).is_some());
        assert_eq!(pool.best_operations().count(), 1);
    }

    #[test]
    fn test_reservoir_adds_to_gas_limit_only_when_sponsored() {
        let mut sponsored = create_sponsored_op(Address::random(), 0, U256::MAX);
        let limits = sponsored.uo.total_gas_limit();
        assert_eq!(sponsored.total_gas_limit_with_reservoir(), limits);
        sponsored.reservoir_gas = Some(1_000_000);
        assert_eq!(
            sponsored.total_gas_limit_with_reservoir(),
            limits + 1_000_000
        );

        // A paying op's PVG already pays for its reservoir.
        let mut paying = create_op(Address::random(), 0, 10);
        paying.reservoir_gas = Some(1_000_000);
        assert_eq!(
            paying.total_gas_limit_with_reservoir(),
            paying.uo.total_gas_limit()
        );
    }

    #[test]
    fn test_non_sponsored_candidate_check_unchanged() {
        let mut pool = pool();
        let priced = create_op(Address::random(), 0, CANDIDATE_TEST_FEES.max_fee_per_gas);
        let underpriced = create_op(
            Address::random(),
            0,
            CANDIDATE_TEST_FEES.max_fee_per_gas - 1,
        );
        pool.add_operation(priced.clone(), 0, 0).unwrap();
        let underpriced_hash = pool.add_operation(underpriced.clone(), 0, 0).unwrap();

        let counts = pool.do_maintenance(1, Timestamp::from(1), None, CANDIDATE_TEST_FEES, 0);

        assert_eq!(counts.candidates, 1);
        // Underpriced op remains eligible and in the pool, just not a candidate.
        assert_eq!(
            pool.best_operations().collect::<Vec<_>>(),
            vec![Arc::new(priced), Arc::new(underpriced)]
        );
        assert!(
            pool.by_hash
                .get(&underpriced_hash)
                .unwrap()
                .ttm(1)
                .is_none()
        );
    }

    /// Number of suspects a delta-free observer would count: every op in the
    /// pool at or above the threshold, or 0 with tracking disabled.
    fn expected_suspects(pool: &PoolInner<Box<dyn DAGasOracleSync>>) -> usize {
        if !pool.config.suspect_tracking_enabled {
            return 0;
        }
        pool.by_hash
            .values()
            .filter(|op| op.is_suspect(pool.config.rpc_failures_before_suspect))
            .count()
    }

    fn maintenance_suspects(pool: &mut PoolInner<Box<dyn DAGasOracleSync>>, block: u64) -> usize {
        pool.do_maintenance(block, Timestamp::from(block), None, GasFees::default(), 0)
            .suspects
    }

    fn drive_to_suspect(pool: &mut PoolInner<Box<dyn DAGasOracleSync>>, hash: B256) {
        for _ in 0..pool.config.rpc_failures_before_suspect {
            pool.apply_bundle_outcome(
                &[hash],
                BundleOutcome::NonTerminalFailure,
                false,
                Instant::now(),
            );
        }
        assert!(pool.by_hash[&hash].is_suspect(pool.config.rpc_failures_before_suspect));
    }

    #[test]
    fn test_suspect_gauge_zero_when_tracking_disabled() {
        // Threshold 0 makes every op look suspect by failure count alone; the
        // master switch must still report 0.
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_tracking_enabled: false,
            rpc_failures_before_suspect: 0,
            ..conf()
        });
        pool.add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        pool.add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();

        assert_eq!(maintenance_suspects(&mut pool, 1), 0);
    }

    #[test]
    fn test_suspect_gauge_tracks_mark_clear_remove_and_expire() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_rpc_backoff_initial: Duration::ZERO,
            ..conf()
        });
        let threshold_marked = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        let multi_op_marked_a = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        let multi_op_marked_b = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        let mut expiring = create_op(Address::random(), 0, 1);
        expiring.valid_time_range.valid_until = Timestamp::from(5);
        let expiring = pool.add_operation(expiring, 0, 0).unwrap();
        let never_suspect = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();

        assert_eq!(maintenance_suspects(&mut pool, 1), 0);

        // Mark via both trigger paths.
        drive_to_suspect(&mut pool, threshold_marked);
        pool.apply_bundle_outcome(
            &[multi_op_marked_a, multi_op_marked_b, expiring],
            BundleOutcome::MarkSuspect,
            false,
            Instant::now(),
        );
        assert_eq!(expected_suspects(&pool), 4);
        assert_eq!(maintenance_suspects(&mut pool, 2), 4);

        // Marking an existing suspect again must not double count.
        pool.apply_bundle_outcome(
            &[threshold_marked, multi_op_marked_a],
            BundleOutcome::MarkSuspect,
            false,
            Instant::now(),
        );
        assert_eq!(maintenance_suspects(&mut pool, 3), 4);

        // Clear one via a successful submission.
        pool.apply_bundle_outcome(
            &[multi_op_marked_a],
            BundleOutcome::Success,
            false,
            Instant::now(),
        );
        assert_eq!(expected_suspects(&pool), 3);
        assert_eq!(maintenance_suspects(&mut pool, 4), 3);

        // Remove one directly.
        pool.remove_operation_by_hash(multi_op_marked_b);
        assert_eq!(expected_suspects(&pool), 2);
        assert_eq!(maintenance_suspects(&mut pool, 5), 2);

        // Expire one during maintenance: expired ops are not counted.
        let counts = pool.do_maintenance(6, Timestamp::from(6), None, GasFees::default(), 0);
        assert!(pool.get_operation_by_hash(expiring).is_none());
        assert_eq!(counts.suspects, 1);
        assert_eq!(expected_suspects(&pool), 1);

        // The never-suspect op contributed nothing throughout.
        assert!(!pool.by_hash[&never_suspect].is_suspect(pool.config.rpc_failures_before_suspect));
    }

    #[test]
    fn test_suspect_gauge_returns_to_zero_when_all_suspects_leave() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_rpc_backoff_initial: Duration::ZERO,
            ..conf()
        });
        let a = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        let b = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        drive_to_suspect(&mut pool, a);
        drive_to_suspect(&mut pool, b);
        assert_eq!(maintenance_suspects(&mut pool, 1), 2);

        pool.apply_bundle_outcome(&[a], BundleOutcome::Success, false, Instant::now());
        pool.remove_operation_by_hash(b);

        assert_eq!(maintenance_suspects(&mut pool, 2), 0);
        assert_eq!(expected_suspects(&pool), 0);
    }

    #[test]
    fn test_suspect_gauge_recovers_after_clear() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_rpc_backoff_initial: Duration::ZERO,
            ..conf()
        });
        let a = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        drive_to_suspect(&mut pool, a);
        assert_eq!(maintenance_suspects(&mut pool, 1), 1);

        pool.clear();
        assert_eq!(maintenance_suspects(&mut pool, 2), 0);

        // A fresh suspect after the clear is counted from zero, not from a
        // stale delta.
        let c = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        drive_to_suspect(&mut pool, c);
        assert_eq!(maintenance_suspects(&mut pool, 3), 1);
    }

    #[test]
    fn test_set_pending_bundle() {
        let mut pool = pool();
        let op1 = create_op(Address::random(), 0, 1);
        let op2 = create_op(Address::random(), 0, 2);

        let hash1 = pool.add_operation(op1.clone(), 0, 0).unwrap();
        let hash2 = pool.add_operation(op2.clone(), 0, 0).unwrap();

        let builder = Address::random();
        let tx_hash = B256::random();
        let sent_at_block = 100;

        pool.set_pending_bundle(tx_hash, sent_at_block, builder, vec![hash1, hash2]);

        // Check pending bundle info is set for both ops
        assert!(pool.pending_bundles_by_uo.contains_key(&hash1));
        assert!(pool.pending_bundles_by_uo.contains_key(&hash2));

        let bundle_info = pool.pending_bundles_by_uo.get(&hash1).unwrap();
        assert_eq!(bundle_info.tx_hash, tx_hash);
        assert_eq!(bundle_info.sent_at_block, sent_at_block);
        assert_eq!(bundle_info.builder_address, builder);

        // Check builder mapping
        let (stored_tx_hash, uo_hashes) = pool.pending_bundles_by_builder.get(&builder).unwrap();
        assert_eq!(*stored_tx_hash, tx_hash);
        assert!(uo_hashes.contains(&hash1));
        assert!(uo_hashes.contains(&hash2));
    }

    #[test]
    fn test_set_pending_bundle_ignores_unknown_ops() {
        let mut pool = pool();
        let op1 = create_op(Address::random(), 0, 1);
        let hash1 = pool.add_operation(op1.clone(), 0, 0).unwrap();
        let unknown_hash = B256::random();

        let builder = Address::random();
        let tx_hash = B256::random();

        pool.set_pending_bundle(tx_hash, 100, builder, vec![hash1, unknown_hash]);

        // Only the known hash should be tracked
        assert!(pool.pending_bundles_by_uo.contains_key(&hash1));
        assert!(!pool.pending_bundles_by_uo.contains_key(&unknown_hash));

        let (_, uo_hashes) = pool.pending_bundles_by_builder.get(&builder).unwrap();
        assert!(uo_hashes.contains(&hash1));
        assert!(!uo_hashes.contains(&unknown_hash));
    }

    #[test]
    fn test_set_pending_bundle_replaces_for_same_builder() {
        let mut pool = pool();
        let op1 = create_op(Address::random(), 0, 1);
        let op2 = create_op(Address::random(), 0, 2);

        let hash1 = pool.add_operation(op1.clone(), 0, 0).unwrap();
        let hash2 = pool.add_operation(op2.clone(), 0, 0).unwrap();

        let builder = Address::random();
        let tx_hash1 = B256::random();
        let tx_hash2 = B256::random();

        // First bundle with op1
        pool.set_pending_bundle(tx_hash1, 100, builder, vec![hash1]);
        assert!(pool.pending_bundles_by_uo.contains_key(&hash1));
        assert_eq!(
            pool.pending_bundles_by_uo.get(&hash1).unwrap().tx_hash,
            tx_hash1
        );

        // Second bundle with op2 (replaces first)
        pool.set_pending_bundle(tx_hash2, 101, builder, vec![hash2]);

        // First bundle should be cleared
        assert!(!pool.pending_bundles_by_uo.contains_key(&hash1));
        // Second bundle should be set
        assert!(pool.pending_bundles_by_uo.contains_key(&hash2));
        assert_eq!(
            pool.pending_bundles_by_uo.get(&hash2).unwrap().tx_hash,
            tx_hash2
        );

        // Only one entry for builder
        assert_eq!(pool.pending_bundles_by_builder.len(), 1);
    }

    #[test]
    fn test_clear_pending_bundles_for_mined_txs() {
        let mut pool = pool();
        let op1 = create_op(Address::random(), 0, 1);
        let op2 = create_op(Address::random(), 0, 2);

        let hash1 = pool.add_operation(op1.clone(), 0, 0).unwrap();
        let hash2 = pool.add_operation(op2.clone(), 0, 0).unwrap();

        let builder1 = Address::random();
        let builder2 = Address::random();
        let tx_hash1 = B256::random();
        let tx_hash2 = B256::random();

        pool.set_pending_bundle(tx_hash1, 100, builder1, vec![hash1]);
        pool.set_pending_bundle(tx_hash2, 100, builder2, vec![hash2]);

        // Clear bundle 1 (tx_hash1 was mined)
        pool.clear_pending_bundles_for_mined_txs(&[tx_hash1]);

        // Bundle 1 should be cleared
        assert!(!pool.pending_bundles_by_uo.contains_key(&hash1));
        assert!(!pool.pending_bundles_by_builder.contains_key(&builder1));

        // Bundle 2 should remain
        assert!(pool.pending_bundles_by_uo.contains_key(&hash2));
        assert!(pool.pending_bundles_by_builder.contains_key(&builder2));
    }

    #[test]
    fn test_get_operation_status() {
        let mut pool = pool();
        let op1 = create_op(Address::random(), 0, 1);
        let hash1 = pool.add_operation(op1.clone(), 0, 0).unwrap();

        // Status without pending bundle
        // added_at_block is set from pool.prev_block_number which defaults to 0
        let status = pool.get_operation_status(hash1).unwrap();
        assert_eq!(status.uo.hash(), hash1);
        assert_eq!(status.added_at_block, 0);
        assert!(status.pending_bundle.is_none());

        // Add pending bundle
        let builder = Address::random();
        let tx_hash = B256::random();
        pool.set_pending_bundle(tx_hash, 101, builder, vec![hash1]);

        // Status with pending bundle
        let status = pool.get_operation_status(hash1).unwrap();
        assert!(status.pending_bundle.is_some());
        let bundle = status.pending_bundle.unwrap();
        assert_eq!(bundle.tx_hash, tx_hash);
        assert_eq!(bundle.sent_at_block, 101);
        assert_eq!(bundle.builder_address, builder);
    }

    #[test]
    fn test_get_operation_status_unknown_hash() {
        let pool = pool();
        let status = pool.get_operation_status(B256::random());
        assert!(status.is_none());
    }

    #[test]
    fn test_remove_operation_clears_pending_bundle() {
        let mut pool = pool();
        let op1 = create_op(Address::random(), 0, 1);
        let hash1 = pool.add_operation(op1.clone(), 0, 0).unwrap();

        let builder = Address::random();
        let tx_hash = B256::random();
        pool.set_pending_bundle(tx_hash, 100, builder, vec![hash1]);

        assert!(pool.pending_bundles_by_uo.contains_key(&hash1));

        // Remove operation
        pool.remove_operation_by_hash(hash1);

        // Pending bundle mapping should be cleared for this op
        assert!(!pool.pending_bundles_by_uo.contains_key(&hash1));
    }

    #[test]
    fn success_resets_failures() {
        let mut pool = pool();
        let hash = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();

        pool.apply_bundle_outcome(
            &[hash],
            BundleOutcome::NonTerminalFailure,
            false,
            Instant::now(),
        );
        pool.apply_bundle_outcome(
            &[hash],
            BundleOutcome::NonTerminalFailure,
            false,
            Instant::now(),
        );
        assert_eq!(pool.by_hash[&hash].failures(), 2);

        pool.apply_bundle_outcome(&[hash], BundleOutcome::Success, false, Instant::now());
        assert_eq!(pool.by_hash[&hash].failures(), 0);
        assert_eq!(pool.best_operations().count(), 1);
    }

    #[test]
    fn non_terminal_failures_promote_to_suspect() {
        let mut pool = pool();
        let hash = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();

        for _ in 0..3 {
            let to_remove = pool.apply_bundle_outcome(
                &[hash],
                BundleOutcome::NonTerminalFailure,
                false,
                Instant::now(),
            );
            assert!(to_remove.is_empty());
        }

        // suspect: hidden from best operations, due for isolation immediately
        assert_eq!(pool.best_operations().count(), 0);
        let due: Vec<_> = pool.due_suspect_operations(Instant::now()).collect();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].uo.hash(), hash);
    }

    #[test]
    fn provider_event_pauses_removal_progress_only() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_rpc_backoff_initial: Duration::from_secs(10),
            ..conf()
        });
        let non_suspect = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        let suspect = pool
            .add_operation(create_op(Address::random(), 0, 2), 0, 0)
            .unwrap();
        pool.by_hash[&suspect].mark_suspect(3);

        let now = Instant::now();
        for _ in 0..10 {
            let to_remove = pool.apply_bundle_outcome(
                &[non_suspect, suspect],
                BundleOutcome::NonTerminalFailure,
                true,
                now,
            );
            // no removal ever fires during a provider event
            assert!(to_remove.is_empty());
        }

        // suspect analysis continues during the event: the non-suspect accrues
        // failures, is promoted at the threshold, and then freezes
        assert_eq!(pool.by_hash[&non_suspect].failures(), 3);
        // an existing suspect makes no removal progress
        assert_eq!(pool.by_hash[&suspect].failures(), 3);
        // but its isolation retries stay spaced: 10s initial with ±20% jitter
        let suspect_op = &pool.by_hash[&suspect];
        assert!(!suspect_op.retry_due(now + Duration::from_millis(7_900)));
        assert!(suspect_op.retry_due(now + Duration::from_millis(12_100)));
    }

    #[test]
    fn provider_event_resumes_removal_progress_after_clearing() {
        // threshold 3, max_suspect_rpc_failures 3: removal at 6 total failures
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_rpc_backoff_initial: Duration::ZERO,
            ..conf()
        });
        let suspect = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        pool.by_hash[&suspect].mark_suspect(3);

        let now = Instant::now();
        for _ in 0..5 {
            let to_remove =
                pool.apply_bundle_outcome(&[suspect], BundleOutcome::NonTerminalFailure, true, now);
            // failures during the event never contribute to a later removal
            assert!(to_remove.is_empty());
        }
        assert_eq!(pool.by_hash[&suspect].failures(), 3);

        // event clears: removal progress resumes from the frozen count, not from 0
        pool.apply_bundle_outcome(&[suspect], BundleOutcome::NonTerminalFailure, false, now);
        assert_eq!(pool.by_hash[&suspect].failures(), 4);
        let to_remove =
            pool.apply_bundle_outcome(&[suspect], BundleOutcome::NonTerminalFailure, false, now);
        assert_eq!(pool.by_hash[&suspect].failures(), 5);
        assert!(to_remove.is_empty());

        let to_remove =
            pool.apply_bundle_outcome(&[suspect], BundleOutcome::NonTerminalFailure, false, now);
        assert_eq!(to_remove.len(), 1);
        assert_eq!(to_remove[0].0, suspect);
        assert!(matches!(
            to_remove[0].1,
            OpRemovalReason::RepeatedNonTerminalRpcFailure
        ));
    }

    #[test]
    fn suspect_failure_schedules_backoff() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_rpc_backoff_initial: Duration::from_secs(10),
            suspect_rpc_backoff_max: Duration::from_secs(600),
            max_suspect_rpc_failures: 0,
            ..conf()
        });
        let hash = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        pool.by_hash[&hash].mark_suspect(3);

        let now = Instant::now();
        pool.apply_bundle_outcome(&[hash], BundleOutcome::NonTerminalFailure, false, now);

        // first delay is 10s with ±20% jitter
        let op = &pool.by_hash[&hash];
        assert!(!op.retry_due(now + Duration::from_millis(7_900)));
        assert!(op.retry_due(now + Duration::from_millis(12_100)));
        assert_eq!(pool.due_suspect_operations(now).count(), 0);

        // second delay doubles to 20s with ±20% jitter
        pool.apply_bundle_outcome(&[hash], BundleOutcome::NonTerminalFailure, false, now);
        let op = &pool.by_hash[&hash];
        assert!(!op.retry_due(now + Duration::from_millis(15_900)));
        assert!(op.retry_due(now + Duration::from_millis(24_100)));
    }

    #[test]
    fn suspect_backoff_caps_at_max() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_rpc_backoff_initial: Duration::from_secs(10),
            suspect_rpc_backoff_max: Duration::from_secs(15),
            max_suspect_rpc_failures: 0,
            ..conf()
        });
        let hash = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        pool.by_hash[&hash].mark_suspect(3);

        let now = Instant::now();
        for _ in 0..8 {
            pool.apply_bundle_outcome(&[hash], BundleOutcome::NonTerminalFailure, false, now);
        }
        assert!(pool.by_hash[&hash].retry_due(now + Duration::from_secs(15)));
    }

    #[test]
    fn repeated_suspect_failures_remove_at_threshold() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_rpc_backoff_initial: Duration::ZERO,
            ..conf()
        });
        let hash = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();

        // suspect threshold 3 + removal allowance 3 = removal at the 6th failure
        for _ in 0..5 {
            let to_remove = pool.apply_bundle_outcome(
                &[hash],
                BundleOutcome::NonTerminalFailure,
                false,
                Instant::now(),
            );
            assert!(to_remove.is_empty());
        }
        let to_remove = pool.apply_bundle_outcome(
            &[hash],
            BundleOutcome::NonTerminalFailure,
            false,
            Instant::now(),
        );
        assert_eq!(to_remove.len(), 1);
        assert_eq!(to_remove[0].0, hash);
        assert!(matches!(
            to_remove[0].1,
            OpRemovalReason::RepeatedNonTerminalRpcFailure
        ));
    }

    #[test]
    fn zero_max_suspect_failures_disables_removal() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            max_suspect_rpc_failures: 0,
            suspect_rpc_backoff_initial: Duration::ZERO,
            ..conf()
        });
        let hash = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();

        for _ in 0..20 {
            let to_remove = pool.apply_bundle_outcome(
                &[hash],
                BundleOutcome::NonTerminalFailure,
                false,
                Instant::now(),
            );
            assert!(to_remove.is_empty());
        }
    }

    #[test]
    fn terminal_failure_single_op_removes() {
        let mut pool = pool();
        let hash = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();

        let to_remove = pool.apply_bundle_outcome(
            &[hash],
            BundleOutcome::TerminalFailure,
            false,
            Instant::now(),
        );
        assert_eq!(to_remove.len(), 1);
        assert_eq!(to_remove[0].0, hash);
        assert!(matches!(to_remove[0].1, OpRemovalReason::TerminalRpcError));
    }

    #[test]
    fn terminal_failure_multi_op_marks_all_suspect() {
        let mut pool = pool();
        let hashes: Vec<B256> = (0..3)
            .map(|i| {
                pool.add_operation(create_op(Address::random(), 0, i + 1), 0, 0)
                    .unwrap()
            })
            .collect();

        let to_remove = pool.apply_bundle_outcome(
            &hashes,
            BundleOutcome::TerminalFailure,
            false,
            Instant::now(),
        );
        assert!(to_remove.is_empty());
        assert_eq!(pool.best_operations().count(), 0);
        assert_eq!(pool.due_suspect_operations(Instant::now()).count(), 3);
    }

    #[test]
    fn mark_suspect_does_not_reset_progress() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_rpc_backoff_initial: Duration::ZERO,
            ..conf()
        });
        let fresh = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();
        let seasoned = pool
            .add_operation(create_op(Address::random(), 0, 2), 0, 0)
            .unwrap();
        for _ in 0..5 {
            pool.apply_bundle_outcome(
                &[seasoned],
                BundleOutcome::NonTerminalFailure,
                false,
                Instant::now(),
            );
        }

        pool.apply_bundle_outcome(
            &[fresh, seasoned],
            BundleOutcome::MarkSuspect,
            false,
            Instant::now(),
        );

        assert_eq!(pool.by_hash[&fresh].failures(), 3);
        assert_eq!(pool.by_hash[&seasoned].failures(), 5);
    }

    #[test]
    fn disabled_suspect_tracking_ignores_zero_threshold() {
        // A threshold of 0 would make every fresh op appear suspect
        // (`failures >= 0`); the master switch must still guarantee that
        // disabling suspect tracking never removes operations from
        // `best_operations`.
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_tracking_enabled: false,
            rpc_failures_before_suspect: 0,
            ..conf()
        });
        pool.add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();

        assert_eq!(pool.best_operations().count(), 1);
        assert_eq!(pool.due_suspect_operations(Instant::now()).count(), 0);
    }

    #[test]
    fn disabled_suspect_tracking_ignores_bundle_outcomes() {
        let mut pool = pool_with_conf(PoolInnerConfig {
            suspect_tracking_enabled: false,
            suspect_rpc_backoff_initial: Duration::ZERO,
            ..conf()
        });
        let hash = pool
            .add_operation(create_op(Address::random(), 0, 1), 0, 0)
            .unwrap();

        for _ in 0..10 {
            let to_remove = pool.apply_bundle_outcome(
                &[hash],
                BundleOutcome::NonTerminalFailure,
                false,
                Instant::now(),
            );
            assert!(to_remove.is_empty());
        }
        let terminal = pool.apply_bundle_outcome(
            &[hash],
            BundleOutcome::TerminalFailure,
            false,
            Instant::now(),
        );
        assert!(terminal.is_empty());

        // MarkSuspect is the one exception: with tracking off there is no
        // suspect state to fall back on, so it reverts to the pre-feature
        // behavior it replaced and removes the op outright, rather than
        // silently leaving an unattributed-revert op live forever.
        let mark_suspect =
            pool.apply_bundle_outcome(&[hash], BundleOutcome::MarkSuspect, false, Instant::now());
        assert_eq!(mark_suspect, vec![(hash, OpRemovalReason::Requested)]);

        assert_eq!(pool.by_hash[&hash].failures(), 0);
        assert_eq!(pool.best_operations().count(), 1);
        assert_eq!(pool.due_suspect_operations(Instant::now()).count(), 0);
    }

    #[test]
    fn bundle_outcome_ignores_unknown_hashes() {
        let pool = pool();
        let to_remove = pool.apply_bundle_outcome(
            &[B256::random()],
            BundleOutcome::TerminalFailure,
            false,
            Instant::now(),
        );
        assert!(to_remove.is_empty());
    }

    const MAX_POOL_SIZE_OPS: usize = 20;

    fn conf() -> PoolInnerConfig {
        PoolInnerConfig {
            chain_spec: ChainSpec::default(),
            entry_point: Address::random(),
            min_replacement_fee_increase_percentage: 10,
            max_size_of_pool_bytes: MAX_POOL_SIZE_OPS * mem_size_of_ordered_pool_op(),
            throttled_entity_mempool_count: 4,
            throttled_entity_live_blocks: 10,
            da_gas_tracking_enabled: false,
            max_time_in_pool: None,
            verification_gas_limit_efficiency_reject_threshold: 0.5,
            suspect_tracking_enabled: true,
            rpc_failures_before_suspect: 3,
            max_suspect_rpc_failures: 3,
            suspect_rpc_backoff_initial: Duration::from_secs(1),
            suspect_rpc_backoff_max: Duration::from_secs(600),
        }
    }

    fn pool() -> PoolInner<Box<dyn DAGasOracleSync>> {
        PoolInner::new(conf(), None, broadcast::channel(100000).0)
    }

    fn pool_with_conf(conf: PoolInnerConfig) -> PoolInner<Box<dyn DAGasOracleSync>> {
        PoolInner::new(conf, None, broadcast::channel(100000).0)
    }

    fn pool_with_conf_oracle(
        conf: PoolInnerConfig,
        oracle: MockDAGasOracleSync,
    ) -> PoolInner<MockDAGasOracleSync> {
        PoolInner::new(conf, Some(oracle), broadcast::channel(100000).0)
    }

    fn mem_size_of_ordered_pool_op() -> usize {
        OrderedPoolOperation::new(
            Arc::new(create_op(Address::random(), 1, 1)),
            1,
            true,
            0,
            0,
            PvgState::unknown(),
        )
        .mem_size()
    }

    fn base_required_fields() -> UserOperationRequiredFields {
        UserOperationRequiredFields {
            pre_verification_gas: 50_000,
            ..Default::default()
        }
    }

    fn create_op(sender: Address, nonce: usize, gas_fee: u128) -> PoolOperation {
        let required = UserOperationRequiredFields {
            sender,
            nonce: U256::from(nonce),
            max_fee_per_gas: gas_fee,
            max_priority_fee_per_gas: gas_fee,
            ..base_required_fields()
        };
        create_op_from_required(required)
    }

    fn create_op_zero_fees(sender: Address, nonce: usize) -> PoolOperation {
        let required = UserOperationRequiredFields {
            sender,
            nonce: U256::from(nonce),
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            pre_verification_gas: 0,
            ..base_required_fields()
        };
        create_op_from_required(required)
    }

    fn create_op_from_required(required: UserOperationRequiredFields) -> PoolOperation {
        let sender = required.sender;
        PoolOperation {
            uo: UserOperationBuilder::new(&ChainSpec::default(), required)
                .build()
                .into(),
            entity_infos: EntityInfos {
                factory: None,
                sender: EntityInfo {
                    entity: Entity::account(sender),
                    is_staked: false,
                },
                paymaster: None,
                aggregator: None,
            },
            entry_point: Address::random(),
            valid_time_range: ValidTimeRange::default(),
            aggregator: None,
            expected_code_hash: B256::random(),
            sim_block_hash: B256::random(),
            sim_block_number: 0,
            account_is_staked: false,
            da_gas_data: Default::default(),
            filter_id: None,
            perms: UserOperationPermissions::default(),
            sender_is_7702: false,
            reservoir_gas: None,
        }
    }

    fn check_map_entry(
        actual: Option<&Arc<OrderedPoolOperation>>,
        expected: Option<&PoolOperation>,
    ) {
        match (actual, expected) {
            (Some(actual), Some(expected)) => assert_eq!(*actual.po, *expected),
            (None, None) => (),
            _ => panic!("Expected {expected:?}, got {actual:?}"),
        }
    }
}

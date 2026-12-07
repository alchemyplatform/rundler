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

use std::{collections::HashSet, sync::Arc, time::Instant};

use alloy_primitives::{Address, B256, Bytes, U256, utils::format_units};
use anyhow::Context;
use futures::TryFutureExt;
use itertools::Itertools;
use metrics::{Counter, Gauge, Histogram};
use metrics_derive::Metrics;
use parking_lot::RwLock;
use rundler_provider::{
    DAGasOracleSync, EvmProvider, FeeEstimator, ProvidersWithEntryPointT, SimulationProvider,
    StateOverride,
};
use rundler_sim::{MempoolConfig, Prechecker, Simulator};
use rundler_types::{
    Entity, EntityUpdate, EntityUpdateType, EntryPointVersion, GasFees, UserOperation,
    UserOperationId, UserOperationPermissions, UserOperationVariant,
    aggregator::SignatureAggregatorError,
    entry_point_metrics::{self, AaErrorStage},
    pool::{
        BundleOutcome, MempoolError, PaymasterMetadata, PoolOperation, PoolOperationStatus,
        Reputation, ReputationStatus, StakeStatus,
    },
};
use rundler_utils::{emit::WithEntryPoint, guard_timer::CustomTimerGuard};
use tokio::sync::broadcast;
use tonic::async_trait;
use tracing::{info, instrument};

use super::{
    Mempool, MempoolResult, OperationOrigin, PoolConfig, gas_metrics, paymaster::PaymasterTracker,
    pool::PoolInner, reputation::AddressReputation,
};
use crate::{
    chain::{ChainUpdate, UpdateType},
    emit::{EntityReputation, EntityStatus, EntitySummary, OpPoolEvent, OpRemovalReason},
};
/// User Operation Mempool
///
/// Wrapper around a pool object that implements thread-safety
/// via a RwLock. Safe to call from multiple threads. Methods
/// block on write locks.
pub(crate) struct UoPool<UP: UoPoolProvidersT, EP: ProvidersWithEntryPointT> {
    config: PoolConfig,
    ep_providers: EP,
    pool_providers: UP,
    state: RwLock<UoPoolState<EP::DAGasOracleSync>>,
    paymaster: PaymasterTracker<EP::EntryPoint>,
    reputation: Arc<AddressReputation>,
    event_sender: broadcast::Sender<WithEntryPoint<OpPoolEvent>>,
    ep_specific_metrics: UoPoolMetricsEPSpecific,
    metrics: UoPoolMetrics,
    mempool_config: MempoolConfig,
}

struct UoPoolState<D> {
    pool: PoolInner<D>,
    throttled_ops: HashSet<B256>,
    block_number: u64,
    block_hash: B256,
    bundle_fees: GasFees,
    uo_fees: GasFees,
    base_fee: u128,
}

impl<UP, EP> UoPool<UP, EP>
where
    EP: ProvidersWithEntryPointT,
    UP: UoPoolProvidersT,
{
    pub(crate) fn new(
        config: PoolConfig,
        ep_providers: EP,
        pool_providers: UP,
        event_sender: broadcast::Sender<WithEntryPoint<OpPoolEvent>>,
        paymaster: PaymasterTracker<EP::EntryPoint>,
        reputation: Arc<AddressReputation>,
        mempool_config: MempoolConfig,
    ) -> Self {
        let ep = config.entry_point.to_string();
        Self {
            state: RwLock::new(UoPoolState {
                pool: PoolInner::new(
                    config.clone().into(),
                    ep_providers.da_gas_oracle_sync().clone(),
                    event_sender.clone(),
                ),
                throttled_ops: HashSet::new(),
                block_number: 0,
                block_hash: B256::ZERO,
                bundle_fees: GasFees::default(),
                uo_fees: GasFees::default(),
                base_fee: 0,
            }),
            reputation,
            paymaster,
            event_sender,
            config,
            ep_specific_metrics: UoPoolMetricsEPSpecific::new_with_labels(&[("entry_point", ep)]),
            metrics: UoPoolMetrics::default(),
            ep_providers,
            pool_providers,
            mempool_config,
        }
    }

    fn emit(&self, event: OpPoolEvent) {
        let _ = self.event_sender.send(WithEntryPoint {
            entry_point: self.config.entry_point,
            event,
        });
    }

    /// Releases the paymaster liability and throttle tracking of every operation the pool
    /// has dropped without mining. Must be called, with the state lock held, after any pool
    /// call that can remove operations.
    fn release_removed_operations(&self, state: &mut UoPoolState<EP::DAGasOracleSync>) {
        for (hash, id) in state.pool.take_removed_operations() {
            state.throttled_ops.remove(&hash);
            // A replacement shares the id of the op it replaced and keeps its own liability.
            if state.pool.get_operation_by_id(&id).is_none() {
                self.paymaster.remove_operation(&id);
            }
        }
    }

    fn remove_operations_with_reason(&self, hashes: &[B256], reason: OpRemovalReason) {
        let mut count: u64 = 0;
        let mut removed_hashes = vec![];
        {
            let mut state = self.state.write();
            for hash in hashes {
                if state.pool.remove_operation_by_hash(*hash).is_some() {
                    count += 1;
                    removed_hashes.push(*hash);
                }
            }
            self.release_removed_operations(&mut state);
        }

        for hash in removed_hashes {
            self.emit(OpPoolEvent::RemovedOp {
                op_hash: hash,
                reason: reason.clone(),
            })
        }
        self.ep_specific_metrics.removed_operations.increment(count);
    }

    fn throttle_entity(&self, entity: Entity) {
        let mut state = self.state.write();
        let block_number = state.block_number;
        let removed_op_hashes = state.pool.throttle_entity(entity, block_number);
        self.release_removed_operations(&mut state);

        let count = removed_op_hashes.len();
        self.emit(OpPoolEvent::ThrottledEntity { entity });

        for op_hash in removed_op_hashes {
            self.emit(OpPoolEvent::RemovedOp {
                op_hash,
                reason: OpRemovalReason::EntityThrottled { entity },
            })
        }
        self.ep_specific_metrics
            .removed_operations
            .increment(count as u64);
        self.ep_specific_metrics.removed_entities.increment(1);
    }

    fn remove_entity(&self, entity: Entity) {
        let removed_op_hashes = {
            let mut state = self.state.write();
            let removed = state.pool.remove_entity(entity);
            self.release_removed_operations(&mut state);
            removed
        };
        let count = removed_op_hashes.len();
        self.emit(OpPoolEvent::RemovedEntity { entity });
        for op_hash in removed_op_hashes {
            self.emit(OpPoolEvent::RemovedOp {
                op_hash,
                reason: OpRemovalReason::EntityRemoved { entity },
            })
        }
        self.ep_specific_metrics
            .removed_operations
            .increment(count as u64);
        self.ep_specific_metrics.removed_entities.increment(1);
    }

    /// Verification gas the efficiency check counts as used on top of what `op` metered: the
    /// state gas of creating a self-paying sender's EntryPoint deposit slot (see
    /// [`UserOperation::verification_efficiency_credit`]).
    ///
    /// It is priced with the schedule gas estimation and the calldata floor use, the bundle
    /// inclusion schedule, so that an op rundler estimated is credited what its estimate added:
    /// before a scheduled fork that already includes the slot. For the same reason it does not
    /// depend on the prefund, as a bundler-sponsored op without fees is estimated like any other.
    fn verification_efficiency_credit(
        &self,
        op: &UserOperationVariant,
        block_timestamp: u64,
    ) -> u128 {
        op.verification_efficiency_credit(
            &self
                .config
                .chain_spec
                .for_bundle_inclusion_after(block_timestamp),
        )
    }

    async fn check_execution_gas_limit_efficiency(
        &self,
        op: UserOperationVariant,
        block_hash: B256,
    ) -> MempoolResult<()> {
        // Check call gas limit efficiency only if needed
        if self.config.execution_gas_limit_efficiency_reject_threshold > 0.0 {
            // Node clients set base_fee to 0 during eth_call.
            // Geth: https://github.com/ethereum/go-ethereum/blob/a5fe7353cff959d6fcfcdd9593de19056edb9bdb/internal/ethapi/api.go#L1202
            // Reth: https://github.com/paradigmxyz/reth/blob/4d3b35dbd24c3a5c6b1a4f7bd86b1451e8efafcc/crates/rpc/rpc-eth-api/src/helpers/call.rs#L1098
            // Arb-geth: https://github.com/OffchainLabs/go-ethereum/blob/54adef6e3fbea263e770c578047fd38842b8e17f/internal/ethapi/api.go#L1126
            let gas_price = op.gas_price(0);

            if gas_price == 0 {
                // Can't calculate efficiency without gas price, fail open.
                return Ok(());
            }

            let execution_gas_limit = match &op {
                // For v0.6 only use the call gas limit as post op gas limit is always set to VGL*2
                // whether or not the UO is using a post op. Can cause the efficiency check to fail.
                UserOperationVariant::V0_6(op) => op.call_gas_limit(),
                UserOperationVariant::V0_7(op) => op.execution_gas_limit(),
            };
            if execution_gas_limit == 0 {
                return Ok(()); // No call gas limit, not useful, but not a failure here.
            }

            let op_hash = op.hash();
            let sim_result = self
                .ep_providers
                .entry_point()
                .simulate_handle_op(
                    op.into(),
                    Address::ZERO,
                    Bytes::new(),
                    block_hash.into(),
                    StateOverride::default(),
                )
                .await;
            match sim_result {
                Err(e) => {
                    tracing::error!(
                        "Failed to simulate handle op for gas limit efficiency check, failing open: {:?}",
                        e
                    );
                }
                Ok(Err(e)) => {
                    tracing::debug!(
                        "Validation error during gas limit efficiency check, failing open: {:?}",
                        e
                    );
                }
                Ok(Ok(execution_res)) => {
                    let total_gas_used: u128 = (execution_res.paid / U256::from(gas_price))
                        .try_into()
                        .context("total gas used should fit in u128")?;

                    let execution_gas_used = total_gas_used - execution_res.pre_op_gas;

                    let execution_gas_efficiency =
                        execution_gas_used as f64 / execution_gas_limit as f64;
                    if execution_gas_efficiency
                        < self.config.execution_gas_limit_efficiency_reject_threshold
                    {
                        let pre_op_gas = execution_res.pre_op_gas;
                        let required = self.config.execution_gas_limit_efficiency_reject_threshold;
                        tracing::debug!(
                            "Execution gas limit efficiency too low. Op hash: {op_hash:?} total gas used: {total_gas_used} pre op gas: {pre_op_gas} execution gas used: {execution_gas_used} execution gas limit: {execution_gas_limit} efficiency: {execution_gas_efficiency} required: {required}"
                        );
                        return Err(MempoolError::ExecutionGasLimitEfficiencyTooLow(
                            self.config.execution_gas_limit_efficiency_reject_threshold,
                            execution_gas_efficiency,
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    fn update_preconfirmed_uos(
        &self,
        txn_to_uos: Vec<(B256, Vec<B256>)>,
        preconfirmed_block_number: Option<u64>,
    ) {
        if let Some(preconfirmed_block_number) = preconfirmed_block_number {
            self.state
                .write()
                .pool
                .preconfirm_txns(preconfirmed_block_number, &txn_to_uos);
        }
    }
    fn remove_out_of_date_preconfirmed_uos(&self, block_number: u64) {
        self.state
            .write()
            .pool
            .remove_out_of_date_preconfirmed_uos(block_number);
    }
}

#[async_trait]
impl<UP, EP> Mempool for UoPool<UP, EP>
where
    EP: ProvidersWithEntryPointT,
    UP: UoPoolProvidersT,
{
    #[instrument(skip_all)]
    async fn on_chain_update(&self, update: &ChainUpdate) {
        let _timer = CustomTimerGuard::new(self.metrics.update_process_time_ms.clone());

        let preconfirmed_txns = update.preconfirmed_txns.clone();
        self.update_preconfirmed_uos(preconfirmed_txns, update.preconfirmed_block_number);
        if update.update_type == UpdateType::Preconfirmed {
            return;
        }

        let latest_block_number = update.latest_block_number;
        self.remove_out_of_date_preconfirmed_uos(latest_block_number);
        let deduped_ops = update.deduped_ops();
        let mined_ops = deduped_ops
            .mined_ops
            .iter()
            .filter(|op| op.entry_point == self.config.entry_point);

        let entity_balance_updates = update.entity_balance_updates.iter().filter_map(|u| {
            if u.entrypoint == self.config.entry_point {
                Some(u.address)
            } else {
                None
            }
        });

        let unmined_entity_balance_updates = update
            .unmined_entity_balance_updates
            .iter()
            .filter_map(|u| {
                if u.entrypoint == self.config.entry_point {
                    Some(u.address)
                } else {
                    None
                }
            });

        let unmined_ops = deduped_ops
            .unmined_ops
            .iter()
            .filter(|op| op.entry_point == self.config.entry_point);
        let mut mined_op_count = 0;
        let mut unmined_op_count = 0;

        for op in mined_ops {
            if op.entry_point != self.config.entry_point {
                continue;
            }
            self.paymaster.update_paymaster_balance_from_mined_op(op);

            // Remove throttled ops that were included in the block
            self.state.write().throttled_ops.remove(&op.hash);

            if let Some(pool_op) = self
                .state
                .write()
                .pool
                .mine_operation(op, update.latest_block_number)
            {
                // Only account for an entity once
                for entity_addr in pool_op.entities().map(|e| e.address).unique() {
                    self.reputation.add_included(entity_addr);
                }
                // The pool copy can be a replacement with different limits, see Pool::mine_operation
                if pool_op.uo.hash() == op.hash {
                    gas_metrics::record_mined_op_gas_efficiency(
                        self.config.entry_point,
                        &pool_op.uo,
                        op.success,
                        op.actual_gas_used,
                    );
                }
                mined_op_count += 1;
            }
        }

        for op in unmined_ops {
            if op.entry_point != self.config.entry_point {
                continue;
            }

            if let Some(paymaster) = op.paymaster {
                self.paymaster
                    .unmine_actual_cost(&paymaster, op.actual_gas_cost);
            }

            let pool_op = {
                let mut state = self.state.write();
                let pool_op = state.pool.unmine_operation(op);
                self.release_removed_operations(&mut state);
                pool_op
            };

            if let Some(po) = pool_op {
                for entity_addr in po.entities().map(|e| e.address).unique() {
                    self.reputation.dec_included(entity_addr);
                }

                unmined_op_count += 1;
                let _ = self.paymaster.add_or_update_balance(&po).await;
            }
        }

        // Update paymaster balances AFTER updating the pool to reset confirmed balances if needed.
        if update.reorg_larger_than_history {
            if let Err(e) = self.reset_confirmed_paymaster_balances().await {
                tracing::error!("Failed to reset confirmed paymaster balances: {:?}", e);
            }
        } else {
            let addresses = entity_balance_updates
                .chain(unmined_entity_balance_updates)
                .unique()
                .collect::<Vec<_>>();
            if !addresses.is_empty()
                && let Err(e) = self
                    .paymaster
                    .reset_confirmed_balances_for(&addresses)
                    .await
            {
                tracing::error!("Failed to reset confirmed paymaster balances: {:?}", e);
            }
        }

        if mined_op_count > 0 {
            info!(
                "{mined_op_count} op(s) mined on entry point {:?} when advancing to block with number {}, hash {:?}.",
                self.config.entry_point, update.latest_block_number, update.latest_block_hash,
            );
        }
        if unmined_op_count > 0 {
            info!(
                "{unmined_op_count} op(s) unmined in reorg on entry point {:?} when advancing to block with number {}, hash {:?}.",
                self.config.entry_point, update.latest_block_number, update.latest_block_hash,
            );
        }
        let ops_seen: f64 = (mined_op_count as isize - unmined_op_count as isize) as f64;
        self.ep_specific_metrics.ops_seen.increment(ops_seen as u64);
        self.ep_specific_metrics
            .unmined_operations
            .increment(unmined_op_count);

        // update required bundle fees and update metrics
        match self
            .ep_providers
            .fee_estimator()
            .required_bundle_fees(update.latest_block_hash, None)
            .await
        {
            Ok((bundle_fees, base_fee)) => {
                let uo_fees = self
                    .ep_providers
                    .fee_estimator()
                    .required_op_fees(bundle_fees);
                let max_fee = match format_units(bundle_fees.max_fee_per_gas, "gwei") {
                    Ok(s) => s.parse::<f64>().unwrap_or_default(),
                    Err(_) => 0.0,
                };
                self.metrics.current_max_fee_gwei.set(max_fee);

                let max_priority_fee =
                    match format_units(bundle_fees.max_priority_fee_per_gas, "gwei") {
                        Ok(s) => s.parse::<f64>().unwrap_or_default(),
                        Err(_) => 0.0,
                    };
                self.metrics
                    .current_max_priority_fee_gwei
                    .set(max_priority_fee);

                let base_fee_f64 = match format_units(base_fee, "gwei") {
                    Ok(s) => s.parse::<f64>().unwrap_or_default(),
                    Err(_) => 0.0,
                };
                self.metrics.current_base_fee.set(base_fee_f64);

                // cache for the next update
                {
                    let mut state = self.state.write();
                    state.block_number = update.latest_block_number;
                    state.block_hash = update.latest_block_hash;
                    state.bundle_fees = bundle_fees;
                    state.uo_fees = uo_fees;
                    state.base_fee = base_fee;
                }
            }
            Err(e) => {
                tracing::error!("Failed to update fees: {:?}", e);
                {
                    let mut state = self.state.write();
                    state.block_number = update.latest_block_number;
                }
            }
        }

        let da_block_data = if self.config.da_gas_tracking_enabled
            && self.ep_providers.da_gas_oracle_sync().is_some()
        {
            let da_gas_oracle = self.ep_providers.da_gas_oracle_sync().as_ref().unwrap();
            match da_gas_oracle
                .da_block_data(update.latest_block_hash.into())
                .await
            {
                Ok(da_block_data) => Some(da_block_data),
                Err(e) => {
                    tracing::error!("Failed to get da block data, skipping da tracking: {:?}", e);
                    None
                }
            }
        } else {
            None
        };
        {
            let mut state = self.state.write();
            state
                .pool
                .forget_mined_operations_before_block(update.earliest_remembered_block_number);

            // Clear pending bundles for mined transactions
            let mined_tx_hashes: Vec<B256> = update
                .address_updates
                .iter()
                .flat_map(|u| u.mined_tx_hashes.iter().copied())
                .collect();
            if !mined_tx_hashes.is_empty() {
                state
                    .pool
                    .clear_pending_bundles_for_mined_txs(&mined_tx_hashes);
            }

            // Remove throttled ops that are too old
            let mut to_remove = HashSet::new();
            for hash in state.throttled_ops.iter() {
                let block_seen = state
                    .pool
                    .get_operation_by_hash(*hash)
                    .map(|po| po.sim_block_number);
                if let Some(block) = block_seen
                    && update.latest_block_number - block > self.config.throttled_entity_live_blocks
                {
                    to_remove.insert((*hash, block));
                }
            }

            for (hash, added_at_block) in to_remove {
                state.pool.remove_operation_by_hash(hash);
                self.emit(OpPoolEvent::RemovedOp {
                    op_hash: hash,
                    reason: OpRemovalReason::ThrottledAndOld {
                        added_at_block_number: added_at_block,
                        current_block_number: update.latest_block_number,
                    },
                })
            }

            // pool maintenance
            let uo_fees = state.uo_fees;
            let base_fee = state.base_fee;
            state.pool.do_maintenance(
                update.latest_block_number,
                update.latest_block_timestamp,
                da_block_data.as_ref(),
                uo_fees,
                base_fee,
            );
            self.release_removed_operations(&mut state);
        }
    }

    fn entry_point_version(&self) -> EntryPointVersion {
        self.config.entry_point_version
    }

    #[instrument(skip_all)]
    async fn add_operation(
        &self,
        origin: OperationOrigin,
        mut op: UserOperationVariant,
        perms: UserOperationPermissions,
    ) -> MempoolResult<B256> {
        // Initial state checks
        let to_replace = {
            let state = self.state.read();

            // Check if op violates the STO-040 spec rule
            state.pool.check_multiple_roles_violation(&op)?;

            // Check if op is already known or replacing another, and if so, ensure its fees are high enough
            // Reuse this guard: acquiring another read lock can deadlock if a writer is queued.
            state
                .pool
                .check_replacement(&op)?
                .and_then(|r| state.pool.get_operation_by_hash(r))
        };

        // Check reputation of entities in involved in the operation
        // If throttled, entity can have THROTTLED_ENTITY_MEMPOOL_COUNT inflight operation at a time, else reject
        // If banned, reject
        let mut entity_summary = EntitySummary::default();
        let mut throttled = false;

        for entity in op.entities() {
            let address = entity.address;
            let reputation = match self.reputation.status(address) {
                ReputationStatus::Ok => EntityReputation::Ok,
                ReputationStatus::Throttled => {
                    if self.state.read().pool.address_count(&address)
                        >= self.config.throttled_entity_mempool_count as usize
                    {
                        return Err(MempoolError::EntityThrottled(entity));
                    } else {
                        throttled = true;
                        EntityReputation::ThrottledButOk
                    }
                }
                ReputationStatus::Banned => {
                    return Err(MempoolError::EntityThrottled(entity));
                }
            };

            entity_summary.set_status(
                entity.kind,
                EntityStatus {
                    address,
                    reputation,
                },
            );
        }

        // NOTE: We get the latest block from the provider here to avoid a race condition
        // where the pool is still processing the previous block, but the user may have been
        // notified of a new block.
        //
        // This doesn't clear all race conditions, as the pool may need to update its state before
        // a UO can be valid, i.e. for replacement.
        let (block_hash, block_number, block_timestamp) = self
            .ep_providers
            .evm()
            .get_latest_block_hash_number_and_timestamp()
            .await
            .map_err(anyhow::Error::from)?;

        // check if paymaster is present and exists in pool
        // this is optimistic and could potentially lead to
        // multiple user operations call this before they are
        // added to the pool and can lead to an overdraft
        self.paymaster.check_operation_cost(&op).await?;

        // If using an aggregator, transform with calculated signature
        if let Some(aggregator) = op.aggregator() {
            let Some(agg) = self.config.chain_spec.get_signature_aggregator(&aggregator) else {
                return Err(MempoolError::AggregatorError(format!(
                    "Unsupported aggregator {:?}",
                    aggregator
                )));
            };

            let signature = match agg.validate_user_op_signature(&op).await {
                Ok(sig) => sig,
                // A provider failure is not a rejection of the operation, and its text can
                // include upstream request details, so it is reported as an internal error.
                Err(e @ SignatureAggregatorError::ProviderError(_)) => {
                    return Err(MempoolError::Other(anyhow::anyhow!(
                        "Error validating signature: {e}"
                    )));
                }
                Err(e) => {
                    return Err(MempoolError::AggregatorError(format!(
                        "Error validating signature: {:?}",
                        e
                    )));
                }
            };

            op = op.transform_for_aggregator(aggregator, agg.costs().clone(), signature);
        }

        let versioned_op: UP::UO = op.clone().into();

        // Prechecks
        let precheck_ret = self
            .pool_providers
            .prechecker()
            .check(&versioned_op, &perms, block_hash, block_timestamp)
            .await?;

        // Only let ops with successful simulations through
        // Run simulation and call gas limit efficiency check in parallel
        let sim_fut = self
            .pool_providers
            .simulator()
            .simulate_validation(versioned_op, perms.trusted, block_hash, None)
            .map_err(|error| {
                if let Some(code) = error.aa_error_code() {
                    entry_point_metrics::record_aa_error(
                        AaErrorStage::PoolAdmission,
                        self.config.entry_point,
                        code,
                    );
                }
                MempoolError::from(error)
            });
        let execution_gas_check_future =
            self.check_execution_gas_limit_efficiency(op.clone(), block_hash);
        let (sim_result, _) = tokio::try_join!(sim_fut, execution_gas_check_future)?;

        // Check if op has more than the maximum allowed expected storage slots
        let expected_slots = sim_result.expected_storage.num_slots();
        if expected_slots > self.config.max_expected_storage_slots {
            return Err(MempoolError::TooManyExpectedStorageSlots(
                self.config.max_expected_storage_slots,
                expected_slots,
            ));
        }

        // Check if op violates the STO-041 spec rule
        self.state
            .read()
            .pool
            .check_associated_storage(&sim_result.associated_addresses, &op)?;

        let deposit_slot_credit = self.verification_efficiency_credit(&op, block_timestamp);
        let verification_gas_efficiency = gas_metrics::verification_gas_efficiency(
            &op,
            sim_result.pre_op_gas,
            deposit_slot_credit,
        );
        if let Some(verification_gas_efficiency) = verification_gas_efficiency {
            gas_metrics::record_admission_verification_gas_efficiency(
                self.config.entry_point,
                &op,
                verification_gas_efficiency,
            );
        }

        // Check pre op gas limit efficiency, an op without a verification gas limit is not checked
        if self
            .config
            .verification_gas_limit_efficiency_reject_threshold
            > 0.0
            && let Some(verification_gas_efficiency) = verification_gas_efficiency
        {
            let effective_verification_gas_limit_efficiency_reject_threshold = op
                .effective_verification_gas_limit_efficiency_reject_threshold(
                    self.config
                        .verification_gas_limit_efficiency_reject_threshold,
                );
            if verification_gas_efficiency
                < effective_verification_gas_limit_efficiency_reject_threshold
            {
                let op_hash = op.hash();
                let pre_op_gas = sim_result.pre_op_gas;
                let pre_verification_gas = op.pre_verification_gas();
                let verification_gas_used = pre_op_gas
                    .saturating_sub(pre_verification_gas)
                    .saturating_add(deposit_slot_credit);
                let total_verification_gas_limit = op.total_verification_gas_limit();
                tracing::debug!(
                    "Verification gas limit efficiency too low. Op hash: {op_hash:?} pre op gas: {pre_op_gas} preVerificationGas: {pre_verification_gas} deposit slot credit: {deposit_slot_credit} verification gas used: {verification_gas_used} total verification gas limit: {total_verification_gas_limit} efficiency: {verification_gas_efficiency} required: {effective_verification_gas_limit_efficiency_reject_threshold}"
                );
                return Err(MempoolError::VerificationGasLimitEfficiencyTooLow(
                    effective_verification_gas_limit_efficiency_reject_threshold,
                    verification_gas_efficiency,
                ));
            }
        }

        let filter_id = self.mempool_config.match_filter(&op);
        let valid_time_range = sim_result.valid_time_range;
        let pool_op = PoolOperation {
            uo: op,
            entry_point: self.config.entry_point,
            aggregator: None,
            valid_time_range,
            expected_code_hash: sim_result.code_hash,
            sim_block_hash: block_hash,
            sim_block_number: block_number,
            account_is_staked: sim_result.account_is_staked,
            entity_infos: sim_result.entity_infos,
            da_gas_data: precheck_ret.da_gas_data,
            filter_id,
            perms,
            sender_is_7702: precheck_ret.sender_is_7702,
            reservoir_gas: precheck_ret.reservoir_gas,
        };

        // Check sender count in mempool. If sender has too many operations, must be staked
        {
            let sender_allowed_count = pool_op
                .perms
                .max_allowed_in_pool_for_sender
                .unwrap_or(self.config.same_sender_mempool_count);

            let state = self.state.read();

            if !pool_op.account_is_staked
                && to_replace.is_none()
                && state.pool.address_count(&pool_op.uo.sender()) >= sender_allowed_count
            {
                return Err(MempoolError::MaxOperationsReached(
                    sender_allowed_count,
                    Entity::account(pool_op.uo.sender()),
                ));
            }

            // Check unstaked non-sender entity counts in the mempool
            for entity in pool_op
                .unstaked_entities()
                .unique()
                .filter(|e| e.address != pool_op.entity_infos.sender.address())
            {
                let mut ops_allowed = self.reputation.get_ops_allowed(entity.address);
                if let Some(to_replace) = &to_replace
                    && to_replace.entities().contains(&entity)
                {
                    ops_allowed += 1;
                }

                if state.pool.address_count(&entity.address) >= ops_allowed as usize {
                    return Err(MempoolError::MaxOperationsReached(
                        ops_allowed as usize,
                        entity,
                    ));
                }
            }
        }

        // Add op to pool
        let hash = {
            let mut state = self.state.write();
            // Reservoir-mode ops each take a whole bundle and reserve 2^24 of a block's
            // execution gas: cap them per sender and in total. Checked under the same lock as
            // the insert, so concurrent submissions cannot both pass a cap.
            if pool_op.reservoir_gas.is_some() {
                let sender = pool_op.uo.sender();
                let (total, by_sender) = state
                    .pool
                    .reservoir_op_counts(sender, to_replace.as_ref().map(|op| op.uo.hash()));
                if by_sender >= self.config.max_reservoir_ops_per_sender {
                    return Err(MempoolError::MaxOperationsReached(
                        self.config.max_reservoir_ops_per_sender,
                        Entity::account(sender),
                    ));
                }
                if total >= self.config.max_reservoir_ops {
                    return Err(MempoolError::DiscardedOnInsert);
                }
            }
            let base_fee = state.base_fee;
            let hash = state.pool.add_operation_with_pvg_state(
                pool_op.clone(),
                base_fee,
                precheck_ret.required_pre_verification_gas,
                precheck_ret.pvg_state,
            );
            self.release_removed_operations(&mut state);
            let hash = hash?;

            if throttled {
                state.throttled_ops.insert(hash);
            }
            hash
        };

        // Add op cost to pending paymaster balance
        // once the operation has been added to the pool
        self.paymaster.add_or_update_balance(&pool_op).await?;

        // The op may have been evicted by another call before its cost was recorded. Hold the
        // lock across the check and the cleanup so a concurrent resubmission can't be released.
        {
            let state = self.state.read();
            if state.pool.get_operation_by_id(&pool_op.uo.id()).is_none() {
                self.paymaster.remove_operation(&pool_op.uo.id());
            }
        }

        // Update reputation, handling replacement if needed
        if let Some(to_replace) = to_replace {
            to_replace.entities().unique().for_each(|e| {
                self.reputation.dec_seen(e.address);
            });
        }
        pool_op.entities().unique().for_each(|e| {
            self.reputation.add_seen(e.address);
            if self.reputation.status(e.address) == ReputationStatus::Throttled {
                self.throttle_entity(e);
            } else if self.reputation.status(e.address) == ReputationStatus::Banned {
                self.remove_entity(e);
            }
        });

        // Emit event
        let op_hash = pool_op.uo.hash();
        self.emit(OpPoolEvent::ReceivedOp {
            op_hash,
            op: pool_op.uo,
            block_number: pool_op.sim_block_number,
            origin,
            valid_after: pool_op.valid_time_range.valid_after,
            valid_until: pool_op.valid_time_range.valid_until,
            entities: entity_summary,
        });

        Ok(hash)
    }

    fn remove_operations(&self, hashes: &[B256]) {
        self.remove_operations_with_reason(hashes, OpRemovalReason::Requested);
    }

    fn get_op_by_id(&self, id: &UserOperationId) -> Option<Arc<PoolOperation>> {
        self.state.read().pool.get_operation_by_id(id)
    }

    fn remove_op_by_id(&self, id: &UserOperationId) -> MempoolResult<Option<B256>> {
        // Check for the operation in the pool and its age
        let po = {
            let state = self.state.read();
            match state.pool.get_operation_by_id(id) {
                Some(po) => {
                    if po.sim_block_number + self.config.drop_min_num_blocks > state.block_number {
                        return Err(MempoolError::OperationDropTooSoon(
                            po.sim_block_number,
                            state.block_number,
                            self.config.drop_min_num_blocks,
                        ));
                    }
                    po
                }
                None => return Ok(None),
            }
        };

        let hash = po.uo.hash();

        // This can return none if the operation was removed by another thread
        {
            let mut state = self.state.write();
            if state.pool.remove_operation_by_hash(hash).is_none() {
                return Ok(None);
            }
            self.release_removed_operations(&mut state);
        }

        self.emit(OpPoolEvent::RemovedOp {
            op_hash: hash,
            reason: OpRemovalReason::Requested,
        });
        Ok(Some(hash))
    }

    fn update_entity(&self, update: EntityUpdate) {
        let entity = update.entity;
        match update.update_type {
            EntityUpdateType::UnstakedInvalidation => {
                self.reputation.handle_urep_030_penalty(entity.address);
            }
            EntityUpdateType::StakedInvalidation => {
                self.reputation.handle_srep_050_penalty(entity.address);
            }
            EntityUpdateType::PaymasterOpsSeenDecrement => {
                assert!(
                    entity.is_paymaster(),
                    "Attempted to add EREP-015 paymaster amendment for non-paymaster entity"
                );
                self.reputation.handle_erep_015_amendment(
                    entity.address,
                    update
                        .value
                        .expect("PaymasterOpsSeenDecrement must carry an explicit decrement value"),
                );
            }
        }

        if self.reputation.status(entity.address) == ReputationStatus::Banned {
            self.remove_entity(entity);
        } else if self.reputation.status(entity.address) == ReputationStatus::Throttled {
            self.throttle_entity(entity);
        }
    }

    fn best_operations(
        &self,
        max: usize,
        filter_id: Option<String>,
    ) -> MempoolResult<Vec<Arc<PoolOperation>>> {
        // get the best operations from the pool
        let state = self.state.read();
        let ordered_ops = state.pool.best_operations();

        Ok(ordered_ops
            .into_iter()
            .filter(|op| filter_id == op.filter_id)
            .take(max)
            .collect())
    }

    fn due_suspect_operations(
        &self,
        max: usize,
        filter_id: Option<String>,
    ) -> MempoolResult<Vec<Arc<PoolOperation>>> {
        let state = self.state.read();

        Ok(state
            .pool
            .due_suspect_operations(Instant::now())
            .filter(|op| filter_id == op.filter_id)
            .take(max)
            .collect())
    }

    fn report_bundle_outcome(
        &self,
        ops: &[B256],
        outcome: BundleOutcome,
        provider_event_active: bool,
    ) {
        let to_remove = {
            let state = self.state.read();
            state
                .pool
                .apply_bundle_outcome(ops, outcome, provider_event_active, Instant::now())
        };

        for (hash, reason) in to_remove {
            self.remove_operations_with_reason(&[hash], reason);
        }
    }

    fn all_operations(&self, max: usize) -> Vec<Arc<PoolOperation>> {
        self.state.read().pool.all_operations().take(max).collect()
    }

    fn get_user_operation_by_hash(&self, hash: B256) -> Option<Arc<PoolOperation>> {
        self.state.read().pool.get_operation_by_hash(hash)
    }

    // DEBUG METHODS

    fn clear_state(&self, clear_mempool: bool, clear_paymaster: bool, clear_reputation: bool) {
        if clear_mempool {
            let mut state = self.state.write();
            for op in state.pool.all_operations() {
                self.paymaster.remove_operation(&op.uo.id());
            }
            state.pool.clear();
            state.throttled_ops.clear();
        }

        if clear_paymaster {
            self.paymaster.clear();
        }

        if clear_reputation {
            self.reputation.clear()
        }
    }

    fn dump_reputation(&self) -> Vec<Reputation> {
        self.reputation.dump_reputation()
    }

    fn dump_paymaster_balances(&self) -> Vec<PaymasterMetadata> {
        self.paymaster.dump_paymaster_metadata()
    }

    fn get_reputation_status(&self, address: Address) -> ReputationStatus {
        self.reputation.status(address)
    }

    fn set_reputation(&self, address: Address, ops_seen: u64, ops_included: u64) {
        self.reputation
            .set_reputation(address, ops_seen, ops_included)
    }

    #[instrument(skip_all)]
    async fn get_stake_status(&self, address: Address) -> MempoolResult<StakeStatus> {
        self.paymaster.get_stake_status(address).await
    }

    #[instrument(skip_all)]
    async fn reset_confirmed_paymaster_balances(&self) -> MempoolResult<()> {
        self.paymaster.reset_confirmed_balances().await
    }

    fn set_tracking(&self, paymaster: bool, reputation: bool) {
        self.paymaster.set_tracking(paymaster);
        self.reputation.set_tracking(reputation);
    }

    fn set_pending_bundle(
        &self,
        tx_hash: B256,
        sent_at_block: u64,
        builder_address: Address,
        uo_hashes: Vec<B256>,
    ) {
        self.state.write().pool.set_pending_bundle(
            tx_hash,
            sent_at_block,
            builder_address,
            uo_hashes,
        );
    }

    fn get_operation_status(&self, hash: B256) -> Option<PoolOperationStatus> {
        self.state.read().pool.get_operation_status(hash)
    }
}

// Type erasure for UoPool providers
pub(crate) trait UoPoolProvidersT: Send + Sync {
    type UO: UserOperation + From<UserOperationVariant>;
    type Prechecker: Prechecker<UO = Self::UO>;
    type Simulator: Simulator<UO = Self::UO>;

    fn prechecker(&self) -> &Self::Prechecker;

    fn simulator(&self) -> &Self::Simulator;
}

pub(crate) struct UoPoolProviders<S, P> {
    simulator: S,
    prechecker: P,
}

impl<S, P> UoPoolProviders<S, P> {
    pub(crate) fn new(simulator: S, prechecker: P) -> Self {
        Self {
            simulator,
            prechecker,
        }
    }
}

impl<S, P> UoPoolProvidersT for UoPoolProviders<S, P>
where
    S: Simulator,
    S::UO: UserOperation + From<UserOperationVariant>,
    P: Prechecker<UO = S::UO>,
{
    type UO = S::UO;
    type Prechecker = P;
    type Simulator = S;

    fn prechecker(&self) -> &Self::Prechecker {
        &self.prechecker
    }

    fn simulator(&self) -> &Self::Simulator {
        &self.simulator
    }
}

#[derive(Metrics)]
#[metrics(scope = "op_pool")]
struct UoPoolMetricsEPSpecific {
    #[metric(describe = "the number of ops seen.")]
    ops_seen: Counter,
    #[metric(describe = "the count of unmined ops.")]
    unmined_operations: Counter,
    #[metric(describe = "the count of removed ops.")]
    removed_operations: Counter,
    #[metric(describe = "the count of removed entities.")]
    removed_entities: Counter,
}

#[derive(Metrics)]
#[metrics(scope = "op_pool")]
struct UoPoolMetrics {
    #[metric(describe = "the maximum fee in Gwei.")]
    current_max_fee_gwei: Gauge,
    #[metric(describe = "the maximum priority fee in Gwei.")]
    current_max_priority_fee_gwei: Gauge,
    #[metric(describe = "the base fee of current block.")]
    current_base_fee: Gauge,
    #[metric(describe = "the time in milliseconds it takes to process a chain update.")]
    update_process_time_ms: Histogram,
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, str::FromStr, time::Duration, vec};

    use alloy_primitives::{Address, Bytes, Log as PrimitiveLog, LogData, address, bytes, uint};
    use alloy_rpc_types_eth::TransactionReceipt as AlloyTransactionReceipt;
    use alloy_serde::WithOtherFields;
    use alloy_sol_types::SolEvent;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};
    use mockall::Sequence;
    use rundler_contracts::v0_6::IEntryPoint::UserOperationEvent as UserOperationEventV06;
    use rundler_provider::{
        AnyReceiptEnvelope, DepositInfo, EntryPoint, ExecutionResult, Log, MockDAGasOracleSync,
        MockEntryPointV0_6, MockEvmProvider, MockFeeEstimator, ProvidersWithEntryPoint,
        ReceiptWithBloom, TransactionReceipt,
    };
    use rundler_sim::{
        MockPrechecker, MockSimulator, PrecheckError, PrecheckReturn, PrecheckSettings,
        SimulationError, SimulationResult, SimulationSettings, ViolationError,
    };
    use rundler_types::{
        EntityInfo, EntityInfos, EntityType, EntryPointVersion, PvgState,
        UserOperation as UserOperationTrait, ValidTimeRange,
        aggregator::{
            AggregatorCosts, MockSignatureAggregator, SignatureAggregator, SignatureAggregatorError,
        },
        chain::{ChainSpec, ContractRegistry, ForkActivation},
        da::DAGasData,
        pool::{PrecheckViolation, SimulationViolation},
        v0_6::{UserOperationBuilder, UserOperationRequiredFields},
    };

    use super::*;
    use crate::{
        chain::{BalanceUpdate, MinedOp},
        mempool::{PaymasterConfig, ReputationParams},
        test_utils::MessageCollector,
    };
    const THROTTLE_SLACK: u64 = 5;
    const BAN_SLACK: u64 = 10;

    #[tokio::test]
    async fn add_single_op() {
        let op = create_op(Address::random(), 0, 0, None);
        let ops = vec![op.clone()];
        let uos = vec![op.op.clone()];
        let pool = create_pool(ops);

        let hash = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();
        check_ops(pool.best_operations(1, None).unwrap(), uos);
        pool.remove_operations(&[hash]);
        assert_eq!(pool.best_operations(1, None).unwrap(), vec![]);
    }

    #[tokio::test]
    async fn add_multiple_ops() {
        let ops = vec![
            create_op(Address::random(), 0, 3, None),
            create_op(Address::random(), 0, 2, None),
            create_op(Address::random(), 0, 1, None),
        ];
        let uos = ops.iter().map(|op| op.op.clone()).collect::<Vec<_>>();
        let pool = create_pool(ops);

        let mut hashes = vec![];
        for op in &uos {
            let hash = pool
                .add_operation(OperationOrigin::Local, op.clone(), default_perms())
                .await
                .unwrap();
            hashes.push(hash);
        }
        check_ops(pool.best_operations(3, None).unwrap(), uos);
        pool.remove_operations(&hashes);
        assert_eq!(pool.best_operations(3, None).unwrap(), vec![]);
    }

    #[tokio::test]
    async fn report_bundle_outcome_removes_after_repeated_failures() {
        let op = create_op(Address::random(), 0, 0, None);
        let pool = create_pool(vec![op.clone()]);
        let hash = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();

        // suspect threshold 3 + removal allowance 3 = removal at the 6th failure
        for _ in 0..5 {
            pool.report_bundle_outcome(&[hash], BundleOutcome::NonTerminalFailure, false);
            assert!(pool.get_user_operation_by_hash(hash).is_some());
        }
        pool.report_bundle_outcome(&[hash], BundleOutcome::NonTerminalFailure, false);
        assert!(pool.get_user_operation_by_hash(hash).is_none());
    }

    #[tokio::test]
    async fn report_bundle_outcome_success_clears_suspect() {
        let op = create_op(Address::random(), 0, 0, None);
        let uos = vec![op.op.clone()];
        let pool = create_pool(vec![op.clone()]);
        let hash = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();

        for _ in 0..3 {
            pool.report_bundle_outcome(&[hash], BundleOutcome::NonTerminalFailure, false);
        }
        assert_eq!(pool.best_operations(1, None).unwrap(), vec![]);
        check_ops(pool.due_suspect_operations(1, None).unwrap(), uos.clone());

        pool.report_bundle_outcome(&[hash], BundleOutcome::Success, false);
        check_ops(pool.best_operations(1, None).unwrap(), uos);
        assert_eq!(pool.due_suspect_operations(1, None).unwrap(), vec![]);
    }

    #[tokio::test]
    async fn report_bundle_outcome_terminal_removes_single() {
        let op = create_op(Address::random(), 0, 0, None);
        let pool = create_pool(vec![op.clone()]);
        let hash = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();

        pool.report_bundle_outcome(&[hash], BundleOutcome::TerminalFailure, false);
        assert!(pool.get_user_operation_by_hash(hash).is_none());
    }

    #[tokio::test]
    async fn report_bundle_outcome_mark_suspect_removes_when_tracking_disabled() {
        // With the master switch off there is no suspect state to mark, so an
        // unattributed multi-op revert (MarkSuspect) must fall back to the
        // pre-feature behavior of removing the op outright, rather than
        // silently leaving it live with no path to eviction.
        let op = create_op(Address::random(), 0, 0, None);
        let config = PoolConfig {
            suspect_tracking_enabled: false,
            ..default_config()
        };
        let pool = create_pool_with_config(config, vec![op.clone()]);
        let hash = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();

        pool.report_bundle_outcome(&[hash], BundleOutcome::MarkSuspect, false);
        assert!(pool.get_user_operation_by_hash(hash).is_none());
    }

    #[tokio::test]
    async fn clear() {
        let ops = vec![
            create_op(Address::random(), 0, 3, None),
            create_op(Address::random(), 0, 2, None),
            create_op(Address::random(), 0, 1, None),
        ];
        let uos = ops.iter().map(|op| op.op.clone()).collect::<Vec<_>>();
        let pool = create_pool(ops);

        for op in &uos {
            let _ = pool
                .add_operation(OperationOrigin::Local, op.clone(), default_perms())
                .await
                .unwrap();
        }
        check_ops(pool.best_operations(3, None).unwrap(), uos);
        pool.clear_state(true, true, true);
        assert_eq!(pool.best_operations(3, None).unwrap(), vec![]);
    }

    #[tokio::test]
    async fn all_operations() {
        let ops = vec![
            create_op(Address::random(), 0, 3, None),
            create_op(Address::random(), 0, 2, None),
            create_op(Address::random(), 0, 1, None),
        ];
        let uos = ops.iter().map(|op| op.op.clone()).collect::<Vec<_>>();
        let pool = create_pool(ops);

        for op in &uos {
            let _ = pool
                .add_operation(OperationOrigin::Local, op.clone(), default_perms())
                .await
                .unwrap();
        }
        check_ops_unordered(&pool.all_operations(16), &uos);
    }

    #[tokio::test]
    async fn chain_update_mine() {
        let paymaster = Address::random();

        let mut entrypoint = MockEntryPointV0_6::new();
        // initial balance
        entrypoint
            .expect_balance_of()
            .returning(|_, _| Ok(U256::from(1000)));
        // after updates
        entrypoint
            .expect_get_balances()
            .returning(|_| Ok(vec![U256::from(1110)]));

        let (pool, uos) = create_pool_with_entrypoint_insert_ops(
            vec![
                create_op(Address::random(), 0, 3, None),
                create_op(Address::random(), 0, 2, None),
                create_op(Address::random(), 0, 1, Some(paymaster)),
            ],
            entrypoint,
        )
        .await;
        check_ops(pool.best_operations(3, None).unwrap(), uos.clone());

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 1,
            latest_block_hash: B256::random(),
            latest_block_timestamp: 0.into(),
            earliest_remembered_block_number: 0,
            reorg_depth: 0,
            mined_ops: vec![MinedOp {
                entry_point: pool.config.entry_point,
                hash: uos[0].hash(),
                sender: uos[0].sender(),
                nonce: uos[0].nonce(),
                actual_gas_cost: U256::ZERO,
                paymaster: None,
                success: true,
                actual_gas_used: U256::ZERO,
            }],
            unmined_ops: vec![],
            preconfirmed_txns: vec![],
            preconfirmed_block_number: None,
            entity_balance_updates: vec![BalanceUpdate {
                address: paymaster,
                amount: U256::from(100),
                entrypoint: pool.config.entry_point,
                is_addition: true,
            }],
            unmined_entity_balance_updates: vec![BalanceUpdate {
                address: paymaster,
                amount: U256::from(10),
                entrypoint: pool.config.entry_point,
                is_addition: false,
            }],
            address_updates: vec![],
            reorg_larger_than_history: false,
            update_type: UpdateType::Confirmed,
        })
        .await;

        check_ops(pool.best_operations(3, None).unwrap(), uos[1..].to_vec());

        let paymaster_balance = pool.paymaster.paymaster_balance(paymaster).await.unwrap();
        assert_eq!(paymaster_balance.confirmed_balance, U256::from(1110));
    }

    #[tokio::test]
    async fn chain_update_mine_unmine() {
        let paymaster = Address::random();
        let paymaster_and_data = paymaster.to_vec().into();

        let base_required = UserOperationRequiredFields {
            max_fee_per_gas: 1,
            call_gas_limit: 10,
            verification_gas_limit: 10,
            pre_verification_gas: 10,
            paymaster_and_data,
            ..Default::default()
        };

        let ops = vec![
            create_op_from_required(UserOperationRequiredFields {
                sender: Address::random(),
                nonce: U256::from(3),
                ..base_required.clone()
            }),
            create_op_from_required(UserOperationRequiredFields {
                sender: Address::random(),
                nonce: U256::from(2),
                ..base_required.clone()
            }),
            create_op_from_required(UserOperationRequiredFields {
                sender: Address::random(),
                nonce: U256::from(1),
                ..base_required.clone()
            }),
        ];

        let mut entrypoint = MockEntryPointV0_6::new();
        // initial balance, pending = 850
        entrypoint
            .expect_balance_of()
            .returning(|_, _| Ok(U256::from(1000)));
        // after updates
        let mut seq = Sequence::new();
        // one UO mined with actual cost of 10, unmine deposit of 10, mine deposit 100
        // confirmed = 1000 - 10 - 10 + 100 = 1080. Pending = 1080 - 50*2 = 980
        entrypoint
            .expect_get_balances()
            .once()
            .in_sequence(&mut seq)
            .returning(|_| Ok(vec![U256::from(1080)]));
        // Unmine UO of 10, unmine deposit of 100
        // confirmed = 1080 + 10 - 100 = 990. Pending = 990 - 50*3 = 840
        entrypoint
            .expect_get_balances()
            .once()
            .in_sequence(&mut seq)
            .returning(|_| Ok(vec![U256::from(990)]));

        let (pool, uos) = create_pool_with_entrypoint_insert_ops(ops, entrypoint).await;
        let metadata = pool.paymaster.paymaster_balance(paymaster).await.unwrap();

        assert_eq!(metadata.pending_balance, U256::from(850));
        check_ops(pool.best_operations(3, None).unwrap(), uos.clone());

        // mine the first op with actual gas cost of 10
        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 1,
            latest_block_hash: B256::random(),
            latest_block_timestamp: 0.into(),
            earliest_remembered_block_number: 0,
            reorg_depth: 0,
            mined_ops: vec![MinedOp {
                entry_point: pool.config.entry_point,
                hash: uos[0].hash(),
                sender: uos[0].sender(),
                nonce: uos[0].nonce(),
                actual_gas_cost: U256::from(10),
                paymaster: Some(paymaster),
                success: true,
                actual_gas_used: U256::ZERO,
            }],
            unmined_ops: vec![],

            preconfirmed_txns: vec![],
            preconfirmed_block_number: None,
            entity_balance_updates: vec![BalanceUpdate {
                address: paymaster,
                amount: U256::from(100),
                entrypoint: pool.config.entry_point,
                is_addition: true,
            }],
            unmined_entity_balance_updates: vec![BalanceUpdate {
                address: paymaster,
                amount: U256::from(10),
                entrypoint: pool.config.entry_point,
                is_addition: false,
            }],
            address_updates: vec![],
            reorg_larger_than_history: false,
            update_type: UpdateType::Confirmed,
        })
        .await;

        check_ops(
            pool.best_operations(3, None).unwrap(),
            uos.clone()[1..].to_vec(),
        );

        let metadata = pool.paymaster.paymaster_balance(paymaster).await.unwrap();
        assert_eq!(metadata.pending_balance, U256::from(980));

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 1,
            latest_block_hash: B256::random(),
            latest_block_timestamp: 0.into(),
            earliest_remembered_block_number: 0,
            reorg_depth: 0,
            mined_ops: vec![],
            unmined_ops: vec![MinedOp {
                entry_point: pool.config.entry_point,
                hash: uos[0].hash(),
                sender: uos[0].sender(),
                nonce: uos[0].nonce(),
                actual_gas_cost: U256::from(10),
                paymaster: None,
                success: true,
                actual_gas_used: U256::ZERO,
            }],
            entity_balance_updates: vec![],
            unmined_entity_balance_updates: vec![BalanceUpdate {
                address: paymaster,
                amount: U256::from(100),
                entrypoint: pool.config.entry_point,
                is_addition: true,
            }],
            preconfirmed_txns: vec![],
            preconfirmed_block_number: None,
            address_updates: vec![],
            reorg_larger_than_history: false,
            update_type: UpdateType::Confirmed,
        })
        .await;

        check_ops(pool.best_operations(3, None).unwrap(), uos);

        let metadata = pool.paymaster.paymaster_balance(paymaster).await.unwrap();
        assert_eq!(metadata.pending_balance, U256::from(840));
    }

    #[tokio::test]
    async fn chain_update_wrong_ep() {
        let (pool, uos) = create_pool_insert_ops(vec![
            create_op(Address::random(), 0, 3, None),
            create_op(Address::random(), 0, 2, None),
            create_op(Address::random(), 0, 1, None),
        ])
        .await;
        check_ops(pool.best_operations(3, None).unwrap(), uos.clone());

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 1,
            latest_block_hash: B256::random(),
            latest_block_timestamp: 0.into(),
            earliest_remembered_block_number: 0,
            reorg_depth: 0,
            mined_ops: vec![MinedOp {
                entry_point: Address::random(),
                hash: uos[0].hash(),
                sender: uos[0].sender(),
                nonce: uos[0].nonce(),
                actual_gas_cost: U256::ZERO,
                paymaster: None,
                success: true,
                actual_gas_used: U256::ZERO,
            }],
            unmined_ops: vec![],
            preconfirmed_txns: vec![],
            preconfirmed_block_number: None,
            entity_balance_updates: vec![],
            unmined_entity_balance_updates: vec![],
            address_updates: vec![],
            reorg_larger_than_history: false,
            update_type: UpdateType::Confirmed,
        })
        .await;

        check_ops(pool.best_operations(3, None).unwrap(), uos);
    }

    #[tokio::test]
    async fn test_account_reputation() {
        let address = Address::random();
        let (pool, uos) = create_pool_insert_ops(vec![
            create_op_with_errors(address, 0, 2, None, None, true), // accept
            create_op_with_errors(address, 1, 2, None, None, true), // accept
            create_op_with_errors(address, 1, 2, None, None, true), // reject
        ])
        .await;
        // staked, so include all ops
        check_ops(pool.best_operations(3, None).unwrap(), uos[0..2].to_vec());

        let rep = pool.dump_reputation();
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].address, address);
        assert_eq!(rep[0].ops_seen, 2); // 2 ops seen, 1 rejected at insert
        assert_eq!(rep[0].ops_included, 0); // No ops included yet

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 1,
            latest_block_hash: B256::random(),
            latest_block_timestamp: 0.into(),
            earliest_remembered_block_number: 0,
            reorg_depth: 0,
            mined_ops: vec![MinedOp {
                entry_point: pool.config.entry_point,
                hash: uos[0].hash(),
                sender: uos[0].sender(),
                nonce: uos[0].nonce(),
                actual_gas_cost: U256::ZERO,
                paymaster: None,
                success: true,
                actual_gas_used: U256::ZERO,
            }],
            unmined_ops: vec![],
            preconfirmed_txns: vec![],
            preconfirmed_block_number: None,
            entity_balance_updates: vec![],
            unmined_entity_balance_updates: vec![],
            address_updates: vec![],
            reorg_larger_than_history: false,
            update_type: UpdateType::Confirmed,
        })
        .await;

        let rep = pool.dump_reputation();
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].address, address);
        assert_eq!(rep[0].ops_seen, 2); // 2 ops seen, 1 rejected at insert
        assert_eq!(rep[0].ops_included, 1); // 1 op included
    }

    #[tokio::test]
    async fn test_mined_op_gas_efficiency() {
        let ops = (0..2)
            .map(|_| {
                create_op_from_required(UserOperationRequiredFields {
                    sender: Address::random(),
                    call_gas_limit: 100_000,
                    verification_gas_limit: 50_000,
                    pre_verification_gas: 50_000,
                    max_fee_per_gas: 1,
                    ..Default::default()
                })
            })
            .collect();
        let (pool, uos) = create_pool_insert_ops(ops).await;
        check_ops_unordered(&pool.best_operations(2, None).unwrap(), &uos);

        let mined_op = |uo: &UserOperationVariant, hash: B256| MinedOp {
            entry_point: pool.config.entry_point,
            hash,
            sender: uo.sender(),
            nonce: uo.nonce(),
            actual_gas_cost: U256::ZERO,
            paymaster: None,
            success: true,
            actual_gas_used: U256::from(160_000),
        };

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 1,
            latest_block_hash: B256::random(),
            latest_block_timestamp: 0.into(),
            earliest_remembered_block_number: 0,
            reorg_depth: 0,
            mined_ops: vec![
                mined_op(&uos[0], uos[0].hash()),
                // same id as the pool op but a different hash, e.g. a replaced op
                mined_op(&uos[1], B256::random()),
            ],
            unmined_ops: vec![],
            preconfirmed_txns: vec![],
            preconfirmed_block_number: None,
            entity_balance_updates: vec![],
            unmined_entity_balance_updates: vec![],
            address_updates: vec![],
            reorg_larger_than_history: false,
            update_type: UpdateType::Confirmed,
        })
        .await;

        // both ops are removed from the pool, only the one with a matching hash is recorded
        assert!(pool.best_operations(2, None).unwrap().is_empty());
        let samples = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .filter(|(key, _, _, _)| key.key().name() == gas_metrics::GAS_EFFICIENCY_HISTOGRAMS[0])
            .map(|(_, _, _, value)| value)
            .collect::<Vec<_>>();
        // 160_000 used of 200_000
        assert_eq!(samples, vec![DebugValue::Histogram(vec![0.8.into()])]);
    }

    #[tokio::test]
    async fn test_throttled_account() {
        let address = Address::random();
        let mut ops = Vec::new();
        for i in 0..5 {
            ops.push(create_op_with_errors(address, i, 2, None, None, true));
        }
        let uos = ops.iter().map(|op| op.op.clone()).collect::<Vec<_>>();
        let pool = create_pool(ops);

        let ops_seen = 100;
        let ops_included = ops_seen / 10 - THROTTLE_SLACK - 1;

        // Past throttle slack
        pool.set_reputation(address, ops_seen, ops_included);

        // Ops 0 through 3 should be included
        for uo in uos.iter().take(4) {
            pool.add_operation(OperationOrigin::Local, uo.clone(), default_perms())
                .await
                .unwrap();
        }

        check_ops(
            pool.best_operations(4, None).unwrap(),
            vec![
                uos[0].clone(),
                uos[1].clone(),
                uos[2].clone(),
                uos[3].clone(),
            ],
        );

        // Second op should be throttled
        let ret = pool
            .add_operation(OperationOrigin::Local, uos[4].clone(), default_perms())
            .await;

        assert!(ret.is_err());
        match ret.unwrap_err() {
            MempoolError::EntityThrottled(entity) => {
                assert_eq!(entity.address, address);
                assert_eq!(entity.kind, EntityType::Account)
            }
            _ => panic!("Expected throttled error"),
        }

        // Mine first op
        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 1,
            latest_block_hash: B256::random(),
            latest_block_timestamp: 0.into(),
            earliest_remembered_block_number: 0,
            reorg_depth: 0,
            mined_ops: vec![MinedOp {
                entry_point: pool.config.entry_point,
                hash: uos[0].hash(),
                sender: uos[0].sender(),
                nonce: uos[0].nonce(),
                actual_gas_cost: U256::ZERO,
                paymaster: None,
                success: true,
                actual_gas_used: U256::ZERO,
            }],
            entity_balance_updates: vec![],
            preconfirmed_txns: vec![],
            preconfirmed_block_number: None,
            unmined_entity_balance_updates: vec![],
            unmined_ops: vec![],
            address_updates: vec![],
            reorg_larger_than_history: false,
            update_type: UpdateType::Confirmed,
        })
        .await;

        // Second op should be included
        pool.add_operation(OperationOrigin::Local, uos[4].clone(), default_perms())
            .await
            .unwrap();
        check_ops(
            pool.best_operations(4, None).unwrap(),
            vec![
                uos[1].clone(),
                uos[2].clone(),
                uos[3].clone(),
                uos[4].clone(),
            ],
        );
    }

    #[tokio::test]
    async fn test_chain_partial_update() {
        let paymaster = Address::random();
        let paymaster_and_data = paymaster.to_vec().into();

        let base_required = UserOperationRequiredFields {
            max_fee_per_gas: 1,
            call_gas_limit: 10,
            verification_gas_limit: 10,
            pre_verification_gas: 10,
            paymaster_and_data,
            ..Default::default()
        };

        let ops_1 = [create_op_from_required(UserOperationRequiredFields {
            sender: Address::random(),
            nonce: U256::from(3),
            ..base_required.clone()
        })];

        let ops_2 = [create_op_from_required(UserOperationRequiredFields {
            sender: Address::random(),
            nonce: U256::from(1),
            ..base_required.clone()
        })];

        let ops_3 = [create_op_from_required(UserOperationRequiredFields {
            sender: Address::random(),
            nonce: U256::from(0),
            ..base_required.clone()
        })];
        let mut entrypoint = MockEntryPointV0_6::new();
        // initial balance
        entrypoint
            .expect_balance_of()
            .returning(|_, _| Ok(U256::from(1000)));

        let (pool, _) = create_pool_with_entrypoint_insert_ops(
            vec![ops_1[0].clone(), ops_2[0].clone(), ops_3[0].clone()],
            entrypoint,
        )
        .await;

        let preconfirmed_txns = vec![
            (ops_1[0].op.hash(), vec![ops_1[0].op.hash()]),
            (ops_2[0].op.hash(), vec![ops_2[0].op.hash()]),
            (ops_3[0].op.hash(), vec![ops_3[0].op.hash()]),
        ];

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 0,
            latest_block_hash: B256::random(),
            latest_block_timestamp: 0.into(),
            earliest_remembered_block_number: 0,
            reorg_depth: 0,
            mined_ops: vec![],
            unmined_ops: vec![],
            preconfirmed_txns: vec![preconfirmed_txns[0].clone()],
            preconfirmed_block_number: Some(1),
            entity_balance_updates: vec![],
            unmined_entity_balance_updates: vec![],
            address_updates: vec![],
            reorg_larger_than_history: false,
            update_type: UpdateType::Preconfirmed,
        })
        .await;
        check_pre_confirm_ops(
            pool.state.read().pool.preconfirmed_uos().collect(),
            ops_1.iter().map(|op| op.op.clone()).collect(),
        );

        // mine the first op with actual gas cost of 10
        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 0,
            latest_block_hash: B256::random(),
            latest_block_timestamp: 0.into(),
            earliest_remembered_block_number: 0,
            reorg_depth: 0,
            mined_ops: vec![],
            unmined_ops: vec![],
            preconfirmed_txns,
            preconfirmed_block_number: Some(2),
            entity_balance_updates: vec![],
            unmined_entity_balance_updates: vec![],
            address_updates: vec![],
            reorg_larger_than_history: false,
            update_type: UpdateType::Preconfirmed,
        })
        .await;

        check_pre_confirm_ops(
            pool.state.read().pool.preconfirmed_uos().collect(),
            ops_1
                .iter()
                .chain(ops_2.iter())
                .chain(ops_3.iter())
                .map(|op| op.op.clone())
                .collect(),
        );
    }

    #[tokio::test]
    async fn test_banned_account() {
        let address = Address::random();

        let op = create_op_with_errors(address, 0, 2, None, None, true);
        let uo = op.op.clone();
        let pool = create_pool(vec![op]);
        // Past ban slack

        let ops_seen = 1000;
        let ops_included = ops_seen / 10 - BAN_SLACK - 1;
        pool.set_reputation(address, ops_seen, ops_included);

        // First op should be banned
        let ret = pool
            .add_operation(OperationOrigin::Local, uo.clone(), default_perms())
            .await;
        assert!(ret.is_err());
        match ret.unwrap_err() {
            MempoolError::EntityThrottled(entity) => {
                assert_eq!(entity.address, address);
                assert_eq!(entity.kind, EntityType::Account)
            }
            _ => panic!("Expected throttled error"),
        }
    }

    #[tokio::test]
    async fn test_paymaster_balance_insufficient() {
        let paymaster = Address::random();
        let op = create_op_from_required(UserOperationRequiredFields {
            sender: Address::random(),
            nonce: U256::from(0),
            max_fee_per_gas: 1,
            call_gas_limit: 1000,
            verification_gas_limit: 1000,
            pre_verification_gas: 1000,
            paymaster_and_data: paymaster.to_vec().into(),
            ..Default::default()
        });

        let mut entrypoint = MockEntryPointV0_6::new();
        entrypoint
            .expect_balance_of()
            .returning(|_, _| Ok(U256::from(1000)));

        let uo = op.op.clone();
        let pool = create_pool_with_entry_point(vec![op], entrypoint);

        let ret = pool
            .add_operation(OperationOrigin::Local, uo.clone(), default_perms())
            .await
            .unwrap_err();

        assert!(matches!(ret, MempoolError::PaymasterBalanceTooLow(_, _)));
    }

    #[tokio::test]
    async fn precheck_error() {
        let sender = Address::random();
        let op = create_op_with_errors(
            sender,
            0,
            0,
            Some(PrecheckViolation::SenderIsNotContractAndNoInitCode(sender)),
            None,
            false,
        );
        let ops = vec![op.clone()];
        let pool = create_pool(ops);

        match pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
        {
            Err(MempoolError::PrecheckViolation(
                PrecheckViolation::SenderIsNotContractAndNoInitCode(_),
            )) => {}
            _ => panic!("Expected SenderIsNotContractAndNoInitCode error"),
        }
        assert_eq!(pool.best_operations(1, None).unwrap(), vec![]);
    }

    #[tokio::test]
    async fn simulation_error() {
        let op = create_op_with_errors(
            Address::random(),
            0,
            0,
            None,
            Some(SimulationViolation::DidNotRevert),
            false,
        );
        let ops = vec![op.clone()];
        let pool = create_pool(ops);

        match pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
        {
            Err(MempoolError::SimulationViolation(SimulationViolation::DidNotRevert)) => {}
            _ => panic!("Expected DidNotRevert error"),
        }
        assert_eq!(pool.best_operations(1, None).unwrap(), vec![]);
    }

    #[tokio::test]
    async fn test_already_known() {
        let op = create_op(Address::random(), 0, 0, None);
        let pool = create_pool(vec![op.clone()]);

        let _ = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();

        let err = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap_err();
        assert!(matches!(err, MempoolError::OperationAlreadyKnown));

        check_ops(pool.best_operations(1, None).unwrap(), vec![op.op]);
    }

    #[tokio::test]
    async fn test_replacement_underpriced() {
        let op = create_op(Address::random(), 0, 100, None);
        let pool = create_pool(vec![op.clone()]);

        let _ = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();

        let new_max_fee = op.op.max_fee_per_gas() + 1;
        let uo = UserOperationBuilder::from_uo(op.op.clone().into(), &ChainSpec::default())
            .max_fee_per_gas(new_max_fee)
            .build();

        let err = pool
            .add_operation(OperationOrigin::Local, uo.into(), default_perms())
            .await
            .unwrap_err();

        assert!(matches!(err, MempoolError::ReplacementUnderpriced(_, _)));

        check_ops(pool.best_operations(1, None).unwrap(), vec![op.op]);
    }

    #[tokio::test]
    async fn test_stake_status_not_staked() {
        let mut entrypoint = MockEntryPointV0_6::new();
        entrypoint.expect_get_deposit_info().returning(|_, _| {
            Ok(DepositInfo {
                deposit: U256::from(1000),
                staked: true,
                stake: U256::from(10000),
                unstake_delay_sec: 100,
                withdraw_time: 10,
            })
        });
        let mut pool = create_pool_with_entry_point(vec![], entrypoint);

        pool.config.sim_settings.min_stake_value = U256::from(10001);
        pool.config.sim_settings.min_unstake_delay = 101;

        let status = pool.get_stake_status(Address::random()).await.unwrap();

        assert!(!status.is_staked);
    }

    #[tokio::test]
    async fn test_replacement() {
        let paymaster = Address::random();

        let mut op = create_op(Address::random(), 0, 5, Some(paymaster));
        let uo = UserOperationBuilder::from_uo(op.op.clone().into(), &ChainSpec::default())
            .call_gas_limit(10)
            .verification_gas_limit(10)
            .pre_verification_gas(10)
            .max_fee_per_gas(1)
            .build();
        op.op = uo.into();

        let mut entrypoint = MockEntryPointV0_6::new();
        entrypoint
            .expect_balance_of()
            .returning(|_, _| Ok(U256::from(1000)));
        let mut pool = create_pool_with_entry_point(vec![op.clone()], entrypoint);
        pool.config.same_sender_mempool_count = 1;

        let _ = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();

        let new_max_fee = op.op.max_fee_per_gas() + 1;
        let replacement: UserOperationVariant =
            UserOperationBuilder::from_uo(op.op.clone().into(), &ChainSpec::default())
                .max_fee_per_gas(new_max_fee)
                .build()
                .into();

        let _ = pool
            .add_operation(OperationOrigin::Local, replacement.clone(), default_perms())
            .await
            .unwrap();

        assert!(pool.get_user_operation_by_hash(op.op.hash()).is_none());
        assert_eq!(
            pool.get_op_by_id(&op.op.id()).unwrap().uo.hash(),
            replacement.hash()
        );
        check_ops(
            pool.best_operations(1, None).unwrap(),
            vec![replacement.clone()],
        );
        check_ops(pool.all_operations(usize::MAX), vec![replacement]);

        let paymaster_balance = pool.paymaster.paymaster_balance(paymaster).await.unwrap();
        assert_eq!(paymaster_balance.pending_balance, U256::from(900));
        let rep = pool.dump_reputation();
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].address, op.op.sender());
        assert_eq!(rep[0].ops_seen, 1);
        assert_eq!(rep[0].ops_included, 0);
    }

    #[tokio::test]
    async fn test_expiry() {
        let mut op = create_op(Address::random(), 0, 0, None);
        op.valid_time_range = ValidTimeRange {
            valid_after: 0.into(),
            valid_until: 10.into(),
        };
        let pool = create_pool(vec![op.clone()]);

        let _ = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();

        check_ops(pool.best_operations(1, None).unwrap(), vec![op.op.clone()]);

        pool.on_chain_update(&ChainUpdate {
            latest_block_timestamp: 11.into(),
            ..ChainUpdate::default()
        })
        .await;

        check_ops(pool.best_operations(1, None).unwrap(), vec![]);
    }

    #[tokio::test]
    async fn test_get_user_op_by_hash() {
        let op = create_op(Address::random(), 0, 0, None);
        let pool = create_pool(vec![op.clone()]);

        let hash = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();

        let pool_op = pool.get_user_operation_by_hash(hash);
        assert_eq!(pool_op.unwrap().uo, op.op);
    }

    #[tokio::test]
    async fn test_remove_by_id_too_soon() {
        let op = create_op(Address::random(), 0, 0, None);
        let pool = create_pool(vec![op.clone()]);

        let _ = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();

        assert!(matches!(
            pool.remove_op_by_id(&op.op.id()),
            Err(MempoolError::OperationDropTooSoon(_, _, _))
        ));
        check_ops(pool.best_operations(1, None).unwrap(), vec![op.op]);
    }

    #[tokio::test]
    async fn test_remove_by_id_not_found() {
        let op = create_op(Address::random(), 0, 0, None);
        let pool = create_pool(vec![op.clone()]);

        let _ = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();

        assert!(matches!(
            pool.remove_op_by_id(&UserOperationId {
                sender: Address::random(),
                nonce: U256::ZERO
            }),
            Ok(None)
        ));
        check_ops(pool.best_operations(1, None).unwrap(), vec![op.op]);
    }

    #[tokio::test]
    async fn test_remove_by_id() {
        let op = create_op(Address::random(), 0, 0, None);
        let pool = create_pool(vec![op.clone()]);

        let _ = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();
        let hash = op.op.hash();

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 11,
            ..Default::default()
        })
        .await;

        assert_eq!(pool.remove_op_by_id(&op.op.id()).unwrap().unwrap(), hash);
        check_ops(pool.best_operations(1, None).unwrap(), vec![]);
    }

    const PAYMASTER_CONFIRMED: u64 = 1_000_000;

    fn create_paymaster_op(
        paymaster: Address,
        sender: Address,
        nonce: usize,
        max_fee_per_gas: u128,
    ) -> OpWithErrors {
        create_op_from_required(UserOperationRequiredFields {
            sender,
            nonce: U256::from(nonce),
            max_fee_per_gas,
            max_priority_fee_per_gas: max_fee_per_gas,
            call_gas_limit: 10,
            verification_gas_limit: 10,
            pre_verification_gas: 10,
            paymaster_and_data: paymaster.to_vec().into(),
            ..Default::default()
        })
    }

    fn paymaster_entry_point() -> MockEntryPointV0_6 {
        let mut entrypoint = MockEntryPointV0_6::new();
        entrypoint
            .expect_balance_of()
            .returning(|_, _| Ok(U256::from(PAYMASTER_CONFIRMED)));
        entrypoint
    }

    /// Marks the op throttled, as `add_operation` does for a throttled entity.
    fn mark_throttled<UP: UoPoolProvidersT, EP: ProvidersWithEntryPointT>(
        pool: &UoPool<UP, EP>,
        hash: B256,
    ) {
        pool.state.write().throttled_ops.insert(hash);
    }

    async fn assert_paymaster_released<UP: UoPoolProvidersT, EP: ProvidersWithEntryPointT>(
        pool: &UoPool<UP, EP>,
        paymaster: Address,
    ) {
        let balance = pool.paymaster.paymaster_balance(paymaster).await.unwrap();
        assert_eq!(balance.confirmed_balance, U256::from(PAYMASTER_CONFIRMED));
        assert_eq!(balance.pending_balance, balance.confirmed_balance);
        assert_eq!(pool.paymaster.tracked_op_count(), 0);
        assert!(pool.state.read().throttled_ops.is_empty());
    }

    #[tokio::test]
    async fn test_remove_by_id_releases_paymaster() {
        let paymaster = Address::random();
        let op = create_paymaster_op(paymaster, Address::random(), 0, 5);
        let pool = create_pool_with_entry_point(vec![op.clone()], paymaster_entry_point());

        let hash = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();
        let held = pool.paymaster.paymaster_balance(paymaster).await.unwrap();
        assert!(held.pending_balance < held.confirmed_balance);

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 11,
            ..Default::default()
        })
        .await;
        mark_throttled(&pool, hash);
        assert_eq!(pool.remove_op_by_id(&op.op.id()).unwrap().unwrap(), hash);

        assert_paymaster_released(&pool, paymaster).await;
    }

    #[tokio::test]
    async fn test_mined_op_settles_cost_after_release() {
        let paymaster = Address::random();
        let op = create_paymaster_op(paymaster, Address::random(), 0, 5);
        let pool = create_pool_with_entry_point(vec![op.clone()], paymaster_entry_point());

        let hash = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();
        // Released while its bundle is in flight, then the bundle is mined.
        pool.remove_operations(&[hash]);
        assert_eq!(pool.paymaster.tracked_op_count(), 0);

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 1,
            mined_ops: vec![MinedOp {
                entry_point: pool.config.entry_point,
                hash,
                sender: op.op.sender(),
                nonce: op.op.nonce(),
                actual_gas_cost: U256::from(10),
                paymaster: Some(paymaster),
                success: true,
                actual_gas_used: U256::ZERO,
            }],
            ..Default::default()
        })
        .await;

        let balance = pool.paymaster.paymaster_balance(paymaster).await.unwrap();
        assert_eq!(
            balance.confirmed_balance,
            U256::from(PAYMASTER_CONFIRMED - 10)
        );
        assert_eq!(balance.pending_balance, balance.confirmed_balance);
    }

    #[tokio::test]
    async fn test_remove_entity_releases_paymaster() {
        let paymaster = Address::random();
        let sender = Address::random();
        let ops = vec![
            create_paymaster_op(paymaster, sender, 0, 5),
            create_paymaster_op(paymaster, sender, 1, 5),
        ];
        let pool = create_pool_with_entry_point(ops.clone(), paymaster_entry_point());

        for op in &ops {
            let hash = pool
                .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
                .await
                .unwrap();
            mark_throttled(&pool, hash);
        }

        pool.remove_entity(Entity::account(sender));

        assert!(pool.all_operations(usize::MAX).is_empty());
        assert_paymaster_released(&pool, paymaster).await;
    }

    #[tokio::test]
    async fn test_throttle_entity_releases_paymaster() {
        let paymaster = Address::random();
        let sender = Address::random();
        let ops = vec![
            create_paymaster_op(paymaster, sender, 0, 5),
            create_paymaster_op(paymaster, sender, 1, 5),
        ];
        let mut config = default_config();
        config.throttled_entity_mempool_count = 0;
        let pool = create_pool_with_entry_point_config(
            config,
            ops.clone(),
            paymaster_entry_point(),
            MempoolConfig::default(),
        );

        for op in &ops {
            let hash = pool
                .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
                .await
                .unwrap();
            mark_throttled(&pool, hash);
        }

        pool.throttle_entity(Entity::account(sender));

        assert!(pool.all_operations(usize::MAX).is_empty());
        assert_paymaster_released(&pool, paymaster).await;
    }

    #[tokio::test]
    async fn test_throttled_and_old_releases_paymaster() {
        let paymaster = Address::random();
        let op = create_paymaster_op(paymaster, Address::random(), 0, 5);
        let pool = create_pool_with_entry_point(vec![op.clone()], paymaster_entry_point());

        let hash = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();
        mark_throttled(&pool, hash);

        pool.on_chain_update(&ChainUpdate {
            latest_block_number: 100,
            ..Default::default()
        })
        .await;

        assert!(pool.all_operations(usize::MAX).is_empty());
        assert_paymaster_released(&pool, paymaster).await;
    }

    #[tokio::test]
    async fn test_expiry_releases_paymaster() {
        let paymaster = Address::random();
        let mut op = create_paymaster_op(paymaster, Address::random(), 0, 5);
        op.valid_time_range = ValidTimeRange {
            valid_after: 0.into(),
            valid_until: 10.into(),
        };
        let pool = create_pool_with_entry_point(vec![op.clone()], paymaster_entry_point());

        let hash = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();
        mark_throttled(&pool, hash);

        pool.on_chain_update(&ChainUpdate {
            latest_block_timestamp: 11.into(),
            ..ChainUpdate::default()
        })
        .await;

        assert!(pool.all_operations(usize::MAX).is_empty());
        assert_paymaster_released(&pool, paymaster).await;
    }

    #[tokio::test]
    async fn test_size_eviction_releases_paymaster() {
        let paymaster = Address::random();
        let ops = (0..100)
            .map(|i| create_paymaster_op(paymaster, Address::random(), 0, i + 1))
            .collect::<Vec<_>>();
        let pool = create_pool_with_entry_point(ops.clone(), paymaster_entry_point());

        for op in &ops {
            pool.add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
                .await
                .unwrap();
        }

        // Ascending fees: each new op evicts the cheapest op once the pool is full
        let in_pool = pool.all_operations(usize::MAX);
        assert!(!in_pool.is_empty() && in_pool.len() < ops.len());
        let expected_pending = in_pool
            .iter()
            .fold(U256::ZERO, |acc, po| acc + po.uo.max_gas_cost());

        let balance = pool.paymaster.paymaster_balance(paymaster).await.unwrap();
        assert_eq!(
            balance.confirmed_balance - balance.pending_balance,
            expected_pending
        );
        assert_eq!(pool.paymaster.tracked_op_count(), in_pool.len());
    }

    #[tokio::test]
    async fn test_size_eviction_of_new_op_releases_paymaster() {
        let paymaster = Address::random();
        let mut config = default_config();
        config.max_size_of_pool_bytes = 0;
        let op = create_paymaster_op(paymaster, Address::random(), 0, 5);
        let pool = create_pool_with_entry_point_config(
            config,
            vec![op.clone()],
            paymaster_entry_point(),
            MempoolConfig::default(),
        );

        let ret = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await;
        assert!(matches!(ret, Err(MempoolError::DiscardedOnInsert)));

        assert_eq!(pool.paymaster.tracked_op_count(), 0);
    }

    #[tokio::test]
    async fn test_replacement_keeps_paymaster_liability() {
        let paymaster = Address::random();
        let sender = Address::random();
        let op = create_paymaster_op(paymaster, sender, 0, 5);
        let replacement = create_paymaster_op(paymaster, sender, 0, 6);
        let pool = create_pool_with_entry_point(
            vec![op.clone(), replacement.clone()],
            paymaster_entry_point(),
        );

        for op in [&op, &replacement] {
            pool.add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
                .await
                .unwrap();
        }

        let balance = pool.paymaster.paymaster_balance(paymaster).await.unwrap();
        assert_eq!(
            balance.confirmed_balance - balance.pending_balance,
            replacement.op.max_gas_cost()
        );
        assert_eq!(pool.paymaster.tracked_op_count(), 1);
    }

    #[tokio::test]
    async fn test_clear_state_releases_paymaster() {
        let paymaster = Address::random();
        let op = create_paymaster_op(paymaster, Address::random(), 0, 5);
        let pool = create_pool_with_entry_point(vec![op.clone()], paymaster_entry_point());

        let hash = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();
        mark_throttled(&pool, hash);

        pool.clear_state(true, false, false);

        assert!(pool.all_operations(usize::MAX).is_empty());
        assert_paymaster_released(&pool, paymaster).await;
    }

    #[tokio::test]
    async fn test_get_user_op_by_hash_not_found() {
        let op = create_op(Address::random(), 0, 0, None);
        let pool = create_pool(vec![op.clone()]);

        let _ = pool
            .add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
            .await
            .unwrap();

        let pool_op = pool.get_user_operation_by_hash(B256::random());
        assert_eq!(pool_op, None);
    }

    #[tokio::test]
    async fn too_many_ops_for_unstaked_sender() {
        let mut ops = vec![];
        let addr = Address::random();
        for i in 0..5 {
            ops.push(create_op(addr, i, 1, None))
        }
        let pool = create_pool(ops.clone());

        for op in ops.iter().take(4) {
            pool.add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
                .await
                .unwrap();
        }
        assert!(
            pool.add_operation(OperationOrigin::Local, ops[4].op.clone(), default_perms())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_replacement_max_ops_for_unstaked_sender() {
        let mut ops = vec![];
        let addr = Address::random();
        for i in 0..4 {
            ops.push(create_op(addr, i, 1, None))
        }
        // replacement op for first op
        ops.push(create_op(addr, 0, 2, None));

        let pool = create_pool(ops.clone());

        for op in ops.iter().take(4) {
            pool.add_operation(OperationOrigin::Local, op.op.clone(), default_perms())
                .await
                .unwrap();
        }

        pool.add_operation(OperationOrigin::Local, ops[4].op.clone(), default_perms())
            .await
            .unwrap();

        let uos = ops.into_iter().skip(1).map(|op| op.op).collect::<Vec<_>>();

        check_ops_unordered(&pool.all_operations(16), &uos);
    }

    #[tokio::test]
    async fn test_best_staked() {
        let address = Address::random();
        let (pool, uos) = create_pool_insert_ops(vec![
            create_op_with_errors(address, 0, 2, None, None, true),
            create_op_with_errors(address, 1, 2, None, None, true),
            create_op_with_errors(address, 2, 2, None, None, true),
        ])
        .await;
        // staked, so include all ops
        check_ops(pool.best_operations(3, None).unwrap(), uos);
    }

    #[tokio::test]
    async fn test_verification_gas_limit_reject() {
        let mut config = default_config();
        config.verification_gas_limit_efficiency_reject_threshold = 0.25;

        let op = create_op_from_op_v0_6(UserOperationRequiredFields {
            call_gas_limit: 10_000,
            verification_gas_limit: 500_000,
            pre_verification_gas: 50_000,
            max_fee_per_gas: 1,
            max_priority_fee_per_gas: 1,
            ..Default::default()
        });

        let mut ep = MockEntryPointV0_6::new();
        ep.expect_simulate_handle_op().returning(|_, _, _, _, _| {
            Ok(Ok(ExecutionResult {
                pre_op_gas: 100_000, // used 50K of 500K verification gas (used 50K PVG)
                paid: uint!(110_000_U256),
                target_success: true,
                ..Default::default()
            }))
        });

        let pool = create_pool_with_entry_point_config(
            config,
            vec![op.clone()],
            ep,
            MempoolConfig::default(),
        );
        let ret = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await;
        let actual_eff = 50_000_f64 / 500_000_f64;

        match ret.err().unwrap() {
            MempoolError::VerificationGasLimitEfficiencyTooLow(eff, actual) => {
                assert_eq!(eff, 0.25);
                assert_eq!(actual, actual_eff);
            }
            _ => panic!("Expected VerificationGasLimitEfficiencyTooLow error"),
        }
    }

    #[tokio::test]
    async fn test_admission_verification_gas_efficiency() {
        // recorded whether or not the efficiency threshold then rejects the op
        for (threshold, accepted) in [(0.0, true), (0.25, false)] {
            let mut config = default_config();
            config.verification_gas_limit_efficiency_reject_threshold = threshold;

            let op = create_op_from_op_v0_6(UserOperationRequiredFields {
                call_gas_limit: 10_000,
                verification_gas_limit: 500_000,
                pre_verification_gas: 50_000,
                max_fee_per_gas: 1,
                max_priority_fee_per_gas: 1,
                ..Default::default()
            });

            let mut ep = MockEntryPointV0_6::new();
            ep.expect_simulate_handle_op().returning(|_, _, _, _, _| {
                Ok(Ok(ExecutionResult {
                    pre_op_gas: 100_000,
                    paid: uint!(110_000_U256),
                    target_success: true,
                    ..Default::default()
                }))
            });

            let pool = create_pool_with_entry_point_config(
                config,
                vec![op.clone()],
                ep,
                MempoolConfig::default(),
            );

            let recorder = DebuggingRecorder::new();
            let snapshotter = recorder.snapshotter();
            let _guard = metrics::set_default_local_recorder(&recorder);

            let ret = pool
                .add_operation(OperationOrigin::Local, op.op, default_perms())
                .await;
            assert_eq!(ret.is_ok(), accepted);

            let samples = snapshotter
                .snapshot()
                .into_vec()
                .into_iter()
                .filter(|(key, _, _, _)| {
                    key.key().name() == gas_metrics::GAS_EFFICIENCY_HISTOGRAMS[1]
                })
                .map(|(_, _, _, value)| value)
                .collect::<Vec<_>>();
            // the simulator reports 100K pre-op gas: 50K PVG + 50K of 500K verification gas
            assert_eq!(samples, vec![DebugValue::Histogram(vec![0.1.into()])]);
        }
    }

    #[tokio::test]
    async fn test_verification_gas_efficiency_debug_log() {
        let mut config = default_config();
        config.verification_gas_limit_efficiency_reject_threshold = 0.25;

        let op = create_op_from_op_v0_6(UserOperationRequiredFields {
            call_gas_limit: 10_000,
            verification_gas_limit: 500_000,
            pre_verification_gas: 50_000,
            max_fee_per_gas: 1,
            max_priority_fee_per_gas: 1,
            ..Default::default()
        });

        let mut ep = MockEntryPointV0_6::new();
        ep.expect_simulate_handle_op().returning(|_, _, _, _, _| {
            Ok(Ok(ExecutionResult {
                pre_op_gas: 100_000,
                paid: uint!(110_000_U256),
                target_success: true,
                ..Default::default()
            }))
        });

        let pool = create_pool_with_entry_point_config(
            config,
            vec![op.clone()],
            ep,
            MempoolConfig::default(),
        );

        let collector = MessageCollector::default();
        let _guard = collector.install();

        let ret = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await;
        assert!(matches!(
            ret,
            Err(MempoolError::VerificationGasLimitEfficiencyTooLow(_, _))
        ));

        // the simulator reports 100K pre-op gas: 50K PVG + 50K of 500K verification gas
        let messages = collector.messages();
        assert!(
            messages.iter().any(|m| m.starts_with(
                "Verification gas limit efficiency too low. Op hash:"
            ) && m.contains(
                "pre op gas: 100000 preVerificationGas: 50000 deposit slot credit: 0 verification gas used: 50000 total verification gas limit: 500000 efficiency: 0.1 required: 0.25"
            )),
            "missing efficiency detail log: {messages:?}"
        );
    }

    #[tokio::test]
    async fn test_verification_gas_efficiency_credits_deposit_slot() {
        // The simulator reports 100K pre-op gas: 50K PVG + 50K verification gas. With the
        // 97,920 deposit slot credit, 200K of verification gas limit scores 0.74 against 0.4.
        let genesis = ForkActivation::Genesis;
        // (case, deposit slot empty, glamsterdam, paymaster, max fee, verification limit, accepted)
        #[rustfmt::skip]
        let cases = [
            ("empty slot", Some(true), genesis, false, 1, 200_000, true),
            // admission cannot tell how the limit was sized, so a funded sender is credited too
            ("funded slot", Some(false), genesis, false, 1, 200_000, true),
            ("deposit unknown", None, genesis, false, 1, 200_000, true),
            // a bundler-sponsored op without fees is estimated with the slot like any other
            ("zero prefund", Some(true), genesis, false, 0, 200_000, true),
            // the pool's block (timestamp 0) is before the fork, but gas estimation already
            // prices the slot for bundle inclusion after it
            ("before a scheduled fork", Some(true), ForkActivation::Timestamp(100), false, 1, 200_000, true),
            // (50K + 97,920) / 400K is below 0.4
            ("limit beyond the credit", Some(true), genesis, false, 1, 400_000, false),
            ("no glamsterdam", Some(true), ForkActivation::Never, false, 1, 200_000, false),
            ("paymaster pays", Some(true), genesis, true, 1, 200_000, false),
        ];
        for (case, deposit_is_zero, activation, paymaster, max_fee, vgl, accepted) in cases {
            let mut config = default_config();
            // v0.6 halves the threshold for a paymaster op; 0.8 keeps it at 0.4
            config.verification_gas_limit_efficiency_reject_threshold =
                if paymaster { 0.8 } else { 0.4 };
            config.chain_spec.glamsterdam_activation = activation;
            config.paymaster_tracking_enabled = false;

            // v0.6 doubles a paymaster op's verification gas limit, so halve it
            let (verification_gas_limit, paymaster_and_data) = if paymaster {
                (vgl / 2, Address::repeat_byte(0x22).to_vec().into())
            } else {
                (vgl, Bytes::new())
            };
            let mut op = create_op_from_op_v0_6(UserOperationRequiredFields {
                verification_gas_limit,
                pre_verification_gas: 50_000,
                max_fee_per_gas: max_fee,
                max_priority_fee_per_gas: max_fee,
                paymaster_and_data,
                ..Default::default()
            });
            op.pvg_state.sender_deposit_is_zero = deposit_is_zero;

            // the paymaster's deposit covers the op
            let mut ep = MockEntryPointV0_6::new();
            ep.expect_balance_of().returning(|_, _| Ok(U256::MAX));
            let pool = create_pool_with_entry_point_config(
                config,
                vec![op.clone()],
                ep,
                MempoolConfig::default(),
            );
            let ret = pool
                .add_operation(OperationOrigin::Local, op.op, default_perms())
                .await;
            if accepted {
                assert!(ret.is_ok(), "{case}: {ret:?}");
            } else {
                assert!(
                    matches!(
                        ret,
                        Err(MempoolError::VerificationGasLimitEfficiencyTooLow(..))
                    ),
                    "{case}: {ret:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_call_gas_limit_reject() {
        let mut config = default_config();
        config.execution_gas_limit_efficiency_reject_threshold = 0.25;

        let op = create_op_from_op_v0_6(UserOperationRequiredFields {
            call_gas_limit: 50_000,
            max_fee_per_gas: 1,
            max_priority_fee_per_gas: 1,
            ..Default::default()
        });

        let mut ep = MockEntryPointV0_6::new();
        ep.expect_simulate_handle_op().returning(|_, _, _, _, _| {
            Ok(Ok(ExecutionResult {
                pre_op_gas: 50_000,
                paid: uint!(60_000_U256), // call gas used is 10K
                target_success: true,
                ..Default::default()
            }))
        });

        let pool = create_pool_with_entry_point_config(
            config,
            vec![op.clone()],
            ep,
            MempoolConfig::default(),
        );
        let ret = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await;
        let actual_eff = 10_000_f64 / 50_000_f64;

        match ret.err().unwrap() {
            MempoolError::ExecutionGasLimitEfficiencyTooLow(eff, actual) => {
                assert_eq!(eff, 0.25);
                assert_eq!(actual, actual_eff);
            }
            _ => panic!("Expected ExecutionGasLimitEfficiencyTooLow error"),
        }
    }

    #[tokio::test]
    async fn test_gas_price_zero_fail_open() {
        let mut config = default_config();
        config.execution_gas_limit_efficiency_reject_threshold = 0.25;

        let op = create_op_from_op_v0_6(UserOperationRequiredFields {
            call_gas_limit: 50_000,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            ..Default::default()
        });

        let pool = create_pool_with_config(config, vec![op.clone()]);
        pool.add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_da_gas_ineligible() {
        let mut config = default_config();
        config.da_gas_tracking_enabled = true;

        let op = create_op_from_op_v0_6(UserOperationRequiredFields {
            call_gas_limit: 50_000,
            max_fee_per_gas: 0,
            max_priority_fee_per_gas: 0,
            pre_verification_gas: 50_000, // below 100K
            ..Default::default()
        });

        let pool = create_pool_with_config(config, vec![op.clone()]);
        pool.add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();

        let best = pool.best_operations(10000, None).unwrap();
        assert_eq!(best.len(), 0);
    }

    #[tokio::test]
    async fn test_unsupported_aggregator() {
        let unsupported = Address::random();
        let op = create_op_with_aggregator(UserOperationRequiredFields::default(), unsupported);

        let ops = vec![op.clone()];
        let pool = create_pool(ops);
        let err = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .err()
            .unwrap();

        assert!(matches!(err, MempoolError::AggregatorError(_)));
    }

    #[tokio::test]
    async fn test_aggregator_transform() {
        let mut config = default_config();
        let agg_address = Address::random();
        let agg_sig = bytes!("deadbeef");
        let org_sig = bytes!("012345");

        let mut agg = MockSignatureAggregator::default();
        let agg_sig_clone = agg_sig.clone();
        agg.expect_address().return_const(agg_address);
        agg.expect_costs().return_const(AggregatorCosts::default());
        agg.expect_validate_user_op_signature()
            .returning(move |_| Ok(agg_sig_clone.clone()));

        let mut registry = ContractRegistry::<Arc<dyn SignatureAggregator>>::default();
        registry.register(agg_address, Arc::new(agg));

        config
            .chain_spec
            .set_signature_aggregators(Arc::new(registry));

        let op = create_op_with_aggregator(
            UserOperationRequiredFields {
                signature: org_sig.clone(),
                ..Default::default()
            },
            agg_address,
        );

        let ops = vec![op.clone()];
        let pool = create_pool_with_config(config, ops);
        let hash = pool
            .add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();

        let pool_op = pool.get_user_operation_by_hash(hash).unwrap();

        if let UserOperationVariant::V0_6(uo) = &pool_op.uo {
            assert_eq!(*uo.signature(), agg_sig);
            assert_eq!(*uo.original_signature(), org_sig);
        } else {
            panic!("Expected V0_6 variant");
        }
    }

    async fn add_op_with_failing_aggregator(
        error: fn() -> SignatureAggregatorError,
    ) -> MempoolError {
        let mut config = default_config();
        let agg_address = Address::random();

        let mut agg = MockSignatureAggregator::default();
        agg.expect_address().return_const(agg_address);
        agg.expect_costs().return_const(AggregatorCosts::default());
        agg.expect_validate_user_op_signature()
            .returning(move |_| Err(error()));

        let mut registry = ContractRegistry::<Arc<dyn SignatureAggregator>>::default();
        registry.register(agg_address, Arc::new(agg));

        config
            .chain_spec
            .set_signature_aggregators(Arc::new(registry));

        let op = create_op_with_aggregator(UserOperationRequiredFields::default(), agg_address);

        let ops = vec![op.clone()];
        let pool = create_pool_with_config(config, ops);
        pool.add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .err()
            .unwrap()
    }

    #[tokio::test]
    async fn test_aggregator_fail() {
        let err = add_op_with_failing_aggregator(|| {
            SignatureAggregatorError::ValidationReverted(bytes!("deadbeef"))
        })
        .await;

        let MempoolError::AggregatorError(reason) = err else {
            panic!("expected aggregator error, got {err:?}");
        };
        assert!(
            reason.contains("ValidationReverted(0xdeadbeef)"),
            "{reason}"
        );
    }

    #[tokio::test]
    async fn test_aggregator_invalid_user_operation() {
        let err = add_op_with_failing_aggregator(|| {
            SignatureAggregatorError::InvalidUserOperation("bad signature length".to_string())
        })
        .await;

        let MempoolError::AggregatorError(reason) = err else {
            panic!("expected aggregator error, got {err:?}");
        };
        assert!(reason.contains("bad signature length"), "{reason}");
    }

    #[tokio::test]
    async fn test_aggregator_provider_error_is_internal() {
        let err = add_op_with_failing_aggregator(|| {
            SignatureAggregatorError::ProviderError(
                "error sending request for url (http://node.example/v2/path)".to_string(),
            )
        })
        .await;

        let MempoolError::Other(e) = err else {
            panic!("expected internal error, got {err:?}");
        };
        assert!(e.to_string().contains("http://node.example/v2/path"));
    }

    #[tokio::test]
    async fn test_filter_id_miss() {
        let mut config = default_config();
        let agg_address = address!("0000000071727De22E5E9d8BAf0edAc6f37da032");

        let mut agg = MockSignatureAggregator::default();
        agg.expect_address().return_const(agg_address);
        agg.expect_costs().return_const(AggregatorCosts::default());
        agg.expect_validate_user_op_signature()
            .returning(move |_| Ok(bytes!("deadbeef")));

        let mut registry = ContractRegistry::<Arc<dyn SignatureAggregator>>::default();
        registry.register(agg_address, Arc::new(agg));

        config
            .chain_spec
            .set_signature_aggregators(Arc::new(registry));

        let mempool_config = r#"{
            "entryPoint": "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789",
            "filters": [
                {
                    "id": "1",
                    "filter": {
                        "aggregator": "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
                    }
                }
            ]
        }"#;

        let mempool_config = serde_json::from_str::<MempoolConfig>(mempool_config).unwrap();

        let op = create_op_with_aggregator(UserOperationRequiredFields::default(), agg_address);

        let pool = create_pool_with_mempool_config(config, vec![op.clone()], mempool_config);
        pool.add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();

        let best = pool.best_operations(10000, None).unwrap();
        assert_eq!(best.len(), 0);
    }

    #[tokio::test]
    async fn test_filter_id_match() {
        let mut config = default_config();
        let agg_address = address!("0000000071727De22E5E9d8BAf0edAc6f37da032");
        let filter_id = "1".to_string();

        let mut agg = MockSignatureAggregator::default();
        agg.expect_address().return_const(agg_address);
        agg.expect_costs().return_const(AggregatorCosts::default());
        agg.expect_validate_user_op_signature()
            .returning(move |_| Ok(bytes!("deadbeef")));

        let mut registry = ContractRegistry::<Arc<dyn SignatureAggregator>>::default();
        registry.register(agg_address, Arc::new(agg));

        config
            .chain_spec
            .set_signature_aggregators(Arc::new(registry));

        let mempool_config = r#"{
            "entryPoint": "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789",
            "filters": [
                {
                    "id": "1",
                    "filter": {
                        "aggregator": "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
                    }
                }
            ]
        }"#;

        let mempool_config = serde_json::from_str::<MempoolConfig>(mempool_config).unwrap();

        let op = create_op_with_aggregator(UserOperationRequiredFields::default(), agg_address);

        let pool = create_pool_with_mempool_config(config, vec![op.clone()], mempool_config);
        pool.add_operation(OperationOrigin::Local, op.op, default_perms())
            .await
            .unwrap();

        let best = pool.best_operations(10000, Some(filter_id)).unwrap();
        assert_eq!(best.len(), 1);
    }

    #[tokio::test]
    async fn test_trusted_uo() {
        let config = default_config();
        let perms = UserOperationPermissions {
            trusted: true,
            ..Default::default()
        };

        let op = create_trusted_op(Address::random(), 0, 0);
        let pool = create_pool_with_config(config, vec![op.clone()]);
        pool.add_operation(OperationOrigin::Local, op.op, perms)
            .await
            .unwrap();
    }

    fn reservoir_op(sender: Address, nonce: usize) -> OpWithErrors {
        OpWithErrors {
            reservoir_gas: Some(37_882_800),
            ..create_op(sender, nonce, 100, None)
        }
    }

    #[tokio::test]
    async fn test_reservoir_ops_per_sender_cap() {
        let sender = Address::random();
        let op1 = reservoir_op(sender, 1);
        let op2 = reservoir_op(sender, 2);
        let pool = create_pool_with_config(default_config(), vec![op1.clone(), op2.clone()]);
        pool.add_operation(OperationOrigin::Local, op1.op, Default::default())
            .await
            .unwrap();
        let err = pool
            .add_operation(OperationOrigin::Local, op2.op, Default::default())
            .await
            .err()
            .unwrap();
        assert!(matches!(err, MempoolError::MaxOperationsReached(1, _)));
    }

    #[tokio::test]
    async fn test_reservoir_ops_pool_cap() {
        let config = PoolConfig {
            max_reservoir_ops: 1,
            ..default_config()
        };
        let op1 = reservoir_op(Address::random(), 1);
        let op2 = reservoir_op(Address::random(), 1);
        let pool = create_pool_with_config(config, vec![op1.clone(), op2.clone()]);
        pool.add_operation(OperationOrigin::Local, op1.op, Default::default())
            .await
            .unwrap();
        let err = pool
            .add_operation(OperationOrigin::Local, op2.op, Default::default())
            .await
            .err()
            .unwrap();
        assert!(matches!(err, MempoolError::DiscardedOnInsert));
    }

    /// Concurrent submissions near the caps: the cap checks and the insert share one lock, so
    /// no interleaving lets two ops past a cap.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_reservoir_caps_hold_under_concurrency() {
        let config = PoolConfig {
            max_reservoir_ops: 2,
            ..default_config()
        };
        let shared_sender = Address::random();
        let ops = (0..8)
            .map(|i| {
                if i < 4 {
                    reservoir_op(shared_sender, i + 1)
                } else {
                    reservoir_op(Address::random(), 1)
                }
            })
            .collect::<Vec<_>>();
        let pool = Arc::new(create_pool_with_config(config, ops.clone()));
        let tasks = ops
            .into_iter()
            .map(|op| {
                let pool = pool.clone();
                tokio::spawn(async move {
                    pool.add_operation(OperationOrigin::Local, op.op, Default::default())
                        .await
                })
            })
            .collect::<Vec<_>>();
        for task in tasks {
            let _ = task.await.unwrap();
        }

        let state = pool.state.read();
        let (total, by_sender) = state.pool.reservoir_op_counts(shared_sender, None);
        assert_eq!(total, 2);
        assert!(by_sender <= 1);
    }

    #[tokio::test]
    async fn test_max_allowed_in_pool_for_sender() {
        let config = default_config();
        let perms = UserOperationPermissions {
            max_allowed_in_pool_for_sender: Some(2),
            ..Default::default()
        };
        let sender = Address::random();

        let op1 = create_op(sender, 1, 100, None);
        let op2 = create_op(sender, 2, 100, None);
        let op3 = create_op(sender, 3, 100, None);

        let pool = create_pool_with_config(config, vec![op1.clone(), op2.clone(), op3.clone()]);
        pool.add_operation(OperationOrigin::Local, op1.op, perms.clone())
            .await
            .unwrap();
        pool.add_operation(OperationOrigin::Local, op2.op, perms.clone())
            .await
            .unwrap();
        let err = pool
            .add_operation(OperationOrigin::Local, op3.op, perms)
            .await
            .err()
            .unwrap();

        assert!(matches!(err, MempoolError::MaxOperationsReached(2, _)));
    }

    #[derive(Clone, Debug)]
    struct OpWithErrors {
        op: UserOperationVariant,
        valid_time_range: ValidTimeRange,
        precheck_error: Option<PrecheckViolation>,
        simulation_error: Option<SimulationViolation>,
        staked: bool,
        trusted: bool,
        reservoir_gas: Option<u128>,
        pvg_state: PvgState,
    }

    fn default_config() -> PoolConfig {
        PoolConfig {
            chain_spec: ChainSpec::default(),
            entry_point: Address::random(),
            entry_point_version: EntryPointVersion::V0_6,
            min_replacement_fee_increase_percentage: 10,
            max_size_of_pool_bytes: 10000,
            blocklist: None,
            allowlist: None,
            precheck_settings: PrecheckSettings::default(),
            reservoir_estimation_settings: None,
            sim_settings: SimulationSettings::default(),
            mempool_channel_configs: HashMap::new(),
            same_sender_mempool_count: 4,
            max_reservoir_ops: 8,
            max_reservoir_ops_per_sender: 1,
            throttled_entity_mempool_count: 4,
            throttled_entity_live_blocks: 10,
            paymaster_tracking_enabled: true,
            da_gas_tracking_enabled: false,
            paymaster_cache_length: 100,
            reputation_tracking_enabled: true,
            drop_min_num_blocks: 10,
            execution_gas_limit_efficiency_reject_threshold: 0.0,
            verification_gas_limit_efficiency_reject_threshold: 0.0,
            max_time_in_pool: None,
            max_expected_storage_slots: usize::MAX,
            suspect_tracking_enabled: true,
            rpc_failures_before_suspect: 3,
            max_suspect_rpc_failures: 3,
            suspect_rpc_backoff_initial: Duration::from_secs(1),
            suspect_rpc_backoff_max: Duration::from_secs(600),
        }
    }

    fn create_pool(
        ops: Vec<OpWithErrors>,
    ) -> UoPool<impl UoPoolProvidersT, impl ProvidersWithEntryPointT> {
        create_pool_with_entry_point(ops, MockEntryPointV0_6::new())
    }

    fn create_pool_with_config(
        args: PoolConfig,
        ops: Vec<OpWithErrors>,
    ) -> UoPool<impl UoPoolProvidersT, impl ProvidersWithEntryPointT> {
        create_pool_with_entry_point_config(
            args,
            ops,
            MockEntryPointV0_6::new(),
            MempoolConfig::default(),
        )
    }

    fn create_pool_with_entry_point(
        ops: Vec<OpWithErrors>,
        entrypoint: MockEntryPointV0_6,
    ) -> UoPool<impl UoPoolProvidersT, impl ProvidersWithEntryPointT> {
        let config = default_config();
        create_pool_with_entry_point_config(config, ops, entrypoint, MempoolConfig::default())
    }

    fn create_pool_with_mempool_config(
        args: PoolConfig,
        ops: Vec<OpWithErrors>,
        mempool_config: MempoolConfig,
    ) -> UoPool<impl UoPoolProvidersT, impl ProvidersWithEntryPointT> {
        create_pool_with_entry_point_config(args, ops, MockEntryPointV0_6::new(), mempool_config)
    }

    fn create_pool_with_entry_point_config(
        args: PoolConfig,
        ops: Vec<OpWithErrors>,
        mut entrypoint: MockEntryPointV0_6,
        mempool_config: MempoolConfig,
    ) -> UoPool<impl UoPoolProvidersT, impl ProvidersWithEntryPointT> {
        entrypoint
            .expect_address()
            .return_const(Address::from_str("0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789").unwrap());

        entrypoint
            .expect_version()
            .return_const(EntryPointVersion::V0_6);

        let mut evm = MockEvmProvider::new();
        evm.expect_get_latest_block_hash_number_and_timestamp()
            .returning(|| Ok((B256::ZERO, 0, 0)));

        let mut simulator = MockSimulator::new();
        let mut prechecker = MockPrechecker::new();
        let mut fee_estimator = MockFeeEstimator::new();

        let entry_point = Arc::new(entrypoint);
        let entrypoint_address = *entry_point.address();
        evm.expect_get_transaction_receipt()
            .returning(move |txn_hash| {
                let random = B256::random();

                Ok(Some(given_receipt(
                    entrypoint_address,
                    vec![
                        given_user_op_log(entrypoint_address, txn_hash),
                        given_user_op_log(entrypoint_address, random),
                    ],
                )))
            });
        let paymaster = PaymasterTracker::new(
            entry_point.clone(),
            PaymasterConfig::new(
                args.sim_settings.min_stake_value,
                args.sim_settings.min_unstake_delay,
                args.paymaster_tracking_enabled,
                args.paymaster_cache_length,
            ),
        );

        let reputation = Arc::new(AddressReputation::new(
            ReputationParams::test_parameters(BAN_SLACK, THROTTLE_SLACK),
            args.blocklist.clone().unwrap_or_default(),
            args.allowlist.clone().unwrap_or_default(),
        ));

        fee_estimator
            .expect_required_bundle_fees()
            .returning(move |_, _| Ok((GasFees::default(), 0)));
        fee_estimator
            .expect_required_op_fees()
            .returning(move |fees| GasFees {
                max_fee_per_gas: fees.max_fee_per_gas,
                max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
            });

        for op in ops {
            prechecker.expect_check().returning(move |_, _, _, _| {
                if let Some(error) = &op.precheck_error {
                    Err(PrecheckError::Violations(vec![error.clone()]))
                } else {
                    Ok(PrecheckReturn {
                        da_gas_data: DAGasData::Empty,
                        required_pre_verification_gas: 100_000,
                        pvg_state: op.pvg_state,
                        sender_is_7702: false,
                        reservoir_gas: op.reservoir_gas,
                    })
                }
            });
            let is_trusted = op.trusted;
            simulator
                .expect_simulate_validation()
                .withf(move |_, &trusted, _, _| is_trusted == trusted)
                .returning(move |_, _, _, _| {
                    if let Some(error) = &op.simulation_error {
                        Err(SimulationError {
                            violation_error: ViolationError::Violations(vec![error.clone()]),
                            entity_infos: None,
                        })
                    } else {
                        Ok(SimulationResult {
                            account_is_staked: op.staked,
                            valid_time_range: op.valid_time_range,
                            entity_infos: EntityInfos {
                                sender: EntityInfo {
                                    entity: Entity::account(op.op.sender()),
                                    is_staked: false,
                                },
                                ..EntityInfos::default()
                            },
                            pre_op_gas: 100_000,
                            ..SimulationResult::default()
                        })
                    }
                });
        }

        let (event_sender, _) = broadcast::channel(4);
        let da_oracle = Arc::new(MockDAGasOracleSync::new());

        UoPool::new(
            args,
            ProvidersWithEntryPoint::new(
                Arc::new(evm),
                entry_point,
                Some(da_oracle),
                Arc::new(fee_estimator),
            ),
            UoPoolProviders::new(simulator, prechecker),
            event_sender,
            paymaster,
            reputation,
            mempool_config,
        )
    }

    async fn create_pool_with_entrypoint_insert_ops(
        ops: Vec<OpWithErrors>,
        entrypoint: MockEntryPointV0_6,
    ) -> (
        UoPool<impl UoPoolProvidersT, impl ProvidersWithEntryPointT>,
        Vec<UserOperationVariant>,
    ) {
        let uos = ops.iter().map(|op| op.op.clone()).collect::<Vec<_>>();
        let pool = create_pool_with_entry_point(ops, entrypoint);
        for op in &uos {
            let _ = pool
                .add_operation(OperationOrigin::Local, op.clone(), default_perms())
                .await;
        }
        (pool, uos)
    }

    async fn create_pool_insert_ops(
        ops: Vec<OpWithErrors>,
    ) -> (
        UoPool<impl UoPoolProvidersT, impl ProvidersWithEntryPointT>,
        Vec<UserOperationVariant>,
    ) {
        let uos = ops.iter().map(|op| op.op.clone()).collect::<Vec<_>>();
        let pool = create_pool(ops);
        for op in &uos {
            let _ = pool
                .add_operation(OperationOrigin::Local, op.clone(), default_perms())
                .await;
        }
        (pool, uos)
    }

    fn create_op(
        sender: Address,
        nonce: usize,
        max_fee_per_gas: u128,
        paymaster: Option<Address>,
    ) -> OpWithErrors {
        let mut paymaster_and_data = Bytes::new();

        if let Some(paymaster) = paymaster {
            paymaster_and_data = paymaster.to_vec().into();
        }

        let required = UserOperationRequiredFields {
            sender,
            nonce: U256::from(nonce),
            max_fee_per_gas,
            paymaster_and_data,
            ..Default::default()
        };

        create_op_from_required(required)
    }

    fn create_op_from_required(required: UserOperationRequiredFields) -> OpWithErrors {
        OpWithErrors {
            op: UserOperationBuilder::new(&ChainSpec::default(), required)
                .build()
                .into(),
            valid_time_range: ValidTimeRange::default(),
            precheck_error: None,
            simulation_error: None,
            staked: false,
            trusted: false,
            reservoir_gas: None,
            pvg_state: PvgState::unknown(),
        }
    }

    fn create_op_with_errors(
        sender: Address,
        nonce: usize,
        max_fee_per_gas: u128,
        precheck_error: Option<PrecheckViolation>,
        simulation_error: Option<SimulationViolation>,
        staked: bool,
    ) -> OpWithErrors {
        OpWithErrors {
            op: UserOperationBuilder::new(
                &ChainSpec::default(),
                UserOperationRequiredFields {
                    sender,
                    nonce: U256::from(nonce),
                    max_fee_per_gas,
                    ..Default::default()
                },
            )
            .build()
            .into(),
            valid_time_range: ValidTimeRange::default(),
            precheck_error,
            simulation_error,
            staked,
            trusted: false,
            reservoir_gas: None,
            pvg_state: PvgState::unknown(),
        }
    }

    fn create_op_with_aggregator(
        op: UserOperationRequiredFields,
        aggregator: Address,
    ) -> OpWithErrors {
        let op = UserOperationBuilder::new(&ChainSpec::default(), op)
            .aggregator(aggregator)
            .build()
            .into();
        OpWithErrors {
            op,
            valid_time_range: ValidTimeRange::default(),
            precheck_error: None,
            simulation_error: None,
            staked: false,
            trusted: false,
            reservoir_gas: None,
            pvg_state: PvgState::unknown(),
        }
    }

    fn create_op_from_op_v0_6(op: UserOperationRequiredFields) -> OpWithErrors {
        OpWithErrors {
            op: UserOperationBuilder::new(&ChainSpec::default(), op)
                .build()
                .into(),
            valid_time_range: ValidTimeRange::default(),
            precheck_error: None,
            simulation_error: None,
            staked: false,
            trusted: false,
            reservoir_gas: None,
            pvg_state: PvgState::unknown(),
        }
    }

    fn create_trusted_op(sender: Address, nonce: usize, max_fee_per_gas: u128) -> OpWithErrors {
        let mut op = create_op_with_errors(sender, nonce, max_fee_per_gas, None, None, false);
        op.trusted = true;
        op
    }

    fn check_ops(ops: Vec<Arc<PoolOperation>>, expected: Vec<UserOperationVariant>) {
        assert_eq!(ops.len(), expected.len());
        for (actual, expected) in ops.into_iter().zip(expected) {
            assert_eq!(actual.uo, expected);
        }
    }

    fn check_pre_confirm_ops(ops: Vec<B256>, expected: Vec<UserOperationVariant>) {
        assert_eq!(ops.len(), expected.len());
        for expected_op in expected {
            assert!(
                ops.contains(&expected_op.hash()),
                "expected op {} not found",
                expected_op.hash()
            );
        }
    }

    fn check_ops_unordered(actual: &[Arc<PoolOperation>], expected: &[UserOperationVariant]) {
        let actual_hashes = actual.iter().map(|op| op.uo.hash()).collect::<HashSet<_>>();
        let expected_hashes = expected.iter().map(|op| op.hash()).collect::<HashSet<_>>();
        assert_eq!(actual_hashes, expected_hashes);
    }

    fn default_perms() -> UserOperationPermissions {
        UserOperationPermissions::default()
    }

    fn given_user_op_log(entry_point: Address, uo_hash: B256) -> Log {
        let mut log_data = LogData::default();
        log_data.set_topics_unchecked(vec![UserOperationEventV06::SIGNATURE_HASH, uo_hash]);

        Log {
            inner: PrimitiveLog {
                address: entry_point, // 使用入口点地址，不是 Address::ZERO
                data: log_data,
            },
            ..Default::default()
        }
    }
    fn given_receipt(entrypoint: Address, logs: Vec<Log>) -> TransactionReceipt {
        let receipt = alloy_consensus::Receipt {
            logs,
            ..Default::default()
        };

        WithOtherFields::new(AlloyTransactionReceipt {
            inner: AnyReceiptEnvelope {
                inner: ReceiptWithBloom {
                    receipt,
                    ..Default::default()
                },
                r#type: 0,
            },
            transaction_hash: B256::ZERO,
            transaction_index: None,
            block_hash: None,
            block_number: None,
            gas_used: 0,
            effective_gas_price: 0,
            blob_gas_used: None,
            blob_gas_price: None,
            from: Address::ZERO,
            to: Some(entrypoint),
            contract_address: None,
        })
    }
}

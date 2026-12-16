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
    collections::{BTreeMap, HashMap, HashSet},
    future::Future,
    mem,
    pin::Pin,
    sync::Arc,
    time::Instant,
};

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolEvent;
use anyhow::Context;
use async_trait::async_trait;
use futures::future;
use linked_hash_map::LinkedHashMap;
use metrics::{Counter, Histogram};
use metrics_derive::Metrics;
use rundler_contracts::v0_7::IEntryPoint::UserOperationEvent;
use rundler_provider::{
    BundleHandler, DAGasOracleSync, DAGasProvider, EntryPoint, EvmProvider,
    GethDebugBuiltInTracerType, GethDebugTracerCallConfig, GethDebugTracerType,
    GethDebugTracingOptions, HandleOpsOut, ProvidersWithEntryPointT, SimulatedFees, StateOverride,
    TransactionRequest, decode_v0_6_handle_ops_revert, decode_v0_6_ops_from_calldata,
    decode_v0_7_handle_ops_revert, decode_v0_7_ops_from_calldata, get_auth_list_from_transaction,
    simulate_call_after_reservoir_probe,
};
use rundler_sim::{SimulationError, SimulationResult, Simulator, ViolationError, gas};
use rundler_types::{
    AaErrorCode, BUNDLE_BYTE_OVERHEAD, BundleExpectedStorage, Entity, EntityInfos, EntityType,
    EntityUpdate, EntityUpdateType, EntryPointAbiVersion, EntryPointVersion, ExpectedStorage,
    GasFees, PvgState, TIME_RANGE_BUFFER, TX_MAX_GAS_LIMIT, Timestamp, UserOperation,
    UserOperationVariant, UserOpsPerAggregator, ValidTimeRange, ValidationRevert,
    aggregator::SignatureAggregatorResult,
    authorization::Eip7702Auth,
    chain::{ChainSpec, ForkActivation},
    da::{DAGasBlockData, DAGasData},
    entry_point_metrics::{self, AaErrorStage},
    pool::{PoolOperation, SimulationViolation},
    proxy::SubmissionProxy,
};
use rundler_utils::{
    authorization_utils, emit::WithEntryPoint, eth, guard_timer::CustomTimerGuard, math,
};
use tokio::sync::broadcast;
use tracing::{debug, error, info, warn};

use crate::emit::{BuilderEvent, ConditionNotMetReason, OpRejectionReason, SkipReason};

/// Extra buffer percent to add on the bundle transaction gas estimate to be sure it will be enough
pub const BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT: u32 = 5;

#[derive(Debug)]
pub(crate) struct Bundle<UO: UserOperation> {
    pub(crate) ops_per_aggregator: Vec<UserOpsPerAggregator<UO>>,
    pub(crate) gas_estimate: u64,
    pub(crate) gas_fees: GasFees,
    pub(crate) expected_storage: ExpectedStorage,
    pub(crate) rejected_ops: Vec<UO>,
    pub(crate) suspect_ops: Vec<UO>,
    pub(crate) entity_updates: Vec<EntityUpdate>,
}

impl<UO: UserOperation> Default for Bundle<UO> {
    fn default() -> Self {
        Self {
            ops_per_aggregator: Vec::new(),
            gas_estimate: 0,
            gas_fees: GasFees::default(),
            expected_storage: ExpectedStorage::default(),
            rejected_ops: Vec::new(),
            suspect_ops: Vec::new(),
            entity_updates: Vec::new(),
        }
    }
}

impl<UO: UserOperation> Bundle<UO> {
    pub(crate) fn is_empty(&self) -> bool {
        self.ops_per_aggregator.is_empty()
    }

    pub(crate) fn iter_ops(&self) -> impl Iterator<Item = &UO> + '_ {
        self.ops_per_aggregator.iter().flat_map(|ops| &ops.user_ops)
    }
}

pub(crate) type BundleProposerResult<T> = std::result::Result<T, BundleProposerError>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum BundleProposerError {
    #[error("No operations after fee filtering")]
    NoOperationsAfterFeeFilter,
    /// The node rejected the bundle validation call because the bundle's fee caps
    /// were below the base fee it validates against.
    #[error("Bundle validation call underpriced")]
    SimulationUnderpriced,
    /// The node rejected the bundle's simulation because the sender cannot pay for its gas at
    /// its fee cap (a reservoir-mode bundle's simulation pays the bundle's fees).
    #[error("Bundle sender has insufficient funds")]
    InsufficientFunds,
    #[error(transparent)]
    ProviderError(#[from] rundler_provider::ProviderError),
    /// All other errors
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// A boxed future resolving to the bundle indices a post-op-revert check wants removed.
type PostOpRevertCheck<'a> =
    Pin<Box<dyn Future<Output = BundleProposerResult<Vec<usize>>> + Send + 'a>>;

/// Version-agnostic bundle data for transaction submission.
/// This is the type-erased result of bundle proposal.
#[derive(Debug)]
pub(crate) struct BundleData {
    /// The transaction to send
    pub(crate) tx: rundler_provider::TransactionRequest,
    /// Expected storage for conditional submission
    pub(crate) expected_storage: ExpectedStorage,
    /// Gas fees used for this bundle
    pub(crate) gas_fees: GasFees,
    /// Hashes of operations in the bundle (sender, hash) pairs
    pub(crate) ops: Vec<(Address, B256)>,
    /// Hashes of rejected operations to remove from pool
    pub(crate) rejected_op_hashes: Vec<B256>,
    /// Hashes of operations to mark suspect in the pool (ambiguous multi-op
    /// revert - avoids evicting ops that may be innocent)
    pub(crate) suspect_op_hashes: Vec<B256>,
    /// Entity updates to apply to pool
    pub(crate) entity_updates: Vec<EntityUpdate>,
}

impl BundleData {
    /// Returns true if the bundle has no operations
    pub(crate) fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

/// Result of processing a reverted bundle transaction, per the failure flow in
/// `docs/designs/poison-user-operations.md`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RevertOutcome {
    /// Op hashes to remove from the pool.
    pub(crate) to_remove: Vec<B256>,
    /// Op hashes to mark suspect in the pool.
    pub(crate) to_mark_suspect: Vec<B256>,
}

impl RevertOutcome {
    /// Outcome that removes the given operations.
    fn remove(to_remove: Vec<B256>) -> Self {
        Self {
            to_remove,
            ..Self::default()
        }
    }

    /// Outcome for a revert attributable to no single operation: a sole
    /// operation is removed, while every operation of a larger bundle is
    /// marked suspect.
    fn unattributed(hashes: Vec<B256>) -> Self {
        if hashes.len() > 1 {
            Self {
                to_mark_suspect: hashes,
                ..Self::default()
            }
        } else {
            Self::remove(hashes)
        }
    }
}

/// Request parameters for building a bundle.
#[derive(Debug)]
pub(crate) struct BundleProposalRequest {
    /// Operations to include in the bundle
    pub(crate) ops: Vec<PoolOperation>,
    /// The sender EOA address for the bundle transaction
    pub(crate) sender_eoa: Address,
    /// The nonce for the bundle transaction
    pub(crate) nonce: u64,
    /// The block hash to build against
    pub(crate) block_hash: B256,
    /// The timestamp of `block_hash`, which selects the gas schedule
    pub(crate) block_timestamp: u64,
    /// The maximum fee the bundle can spend (signer balance)
    pub(crate) max_bundle_fee: U256,
    /// Gas fees for the bundle transaction
    pub(crate) bundle_fees: GasFees,
    /// The current base fee
    pub(crate) base_fee: u128,
    /// Required minimum fees for operations
    pub(crate) required_op_fees: GasFees,
    /// Whether to re-check conditions for operations
    pub(crate) condition_not_met: bool,
}

/// Type-erased bundle proposer trait.
/// Allows workers to build bundles without knowing the specific entrypoint version.
#[async_trait]
#[cfg_attr(test, mockall::automock)]
pub(crate) trait BundleProposerT: Send + Sync {
    /// Constructs the next bundle and returns a transaction-ready result.
    ///
    /// If `condition_not_met` is true, the proposer will re-check all conditions
    /// for operations in the bundle, rejecting any whose conditions are no longer met.
    async fn make_bundle(&self, request: BundleProposalRequest)
    -> BundleProposerResult<BundleData>;

    /// Process a reverted bundle transaction and return op hashes to remove from
    /// pool or mark suspect.
    /// Fetches the trace and transaction internally, then decodes and processes the revert.
    async fn process_revert(&self, tx_hash: B256) -> anyhow::Result<RevertOutcome>;
}

pub(crate) struct BundleProposerImpl<EP, BP> {
    builder_tag: String,
    settings: Settings,
    ep_providers: EP,
    bundle_providers: BP,
    event_sender: broadcast::Sender<WithEntryPoint<BuilderEvent>>,
    metrics: BuilderProposerMetrics,
}

#[derive(Debug)]
pub(crate) struct Settings {
    pub(crate) chain_spec: ChainSpec,
    pub(crate) target_bundle_gas: u128,
    pub(crate) max_bundle_gas: u128,
    pub(crate) da_gas_tracking_enabled: bool,
    pub(crate) max_expected_storage_slots: usize,
    pub(crate) verification_gas_limit_efficiency_reject_threshold: f64,
    pub(crate) submission_proxy: Option<Arc<dyn SubmissionProxy>>,
}

impl<EP, BP> BundleProposerImpl<EP, BP>
where
    EP: ProvidersWithEntryPointT,
    BP: BundleProposerProvidersT,
{
    #[allow(clippy::too_many_arguments)]
    async fn propose_typed_bundle(
        &self,
        request: BundleProposalRequest,
    ) -> BundleProposerResult<Bundle<EP::UO>> {
        let BundleProposalRequest {
            ops,
            sender_eoa,
            nonce: _,
            block_hash,
            block_timestamp,
            max_bundle_fee,
            bundle_fees,
            base_fee,
            required_op_fees,
            condition_not_met,
        } = request;
        let timer = Instant::now();
        let chain_spec = self
            .settings
            .chain_spec
            .for_bundle_inclusion_after(block_timestamp);
        let all_paymaster_addresses = ops
            .iter()
            .filter_map(|op| op.uo.paymaster())
            .collect::<Vec<Address>>();

        let da_block_data = if self.settings.da_gas_tracking_enabled
            && self.ep_providers.da_gas_oracle_sync().is_some()
        {
            let da_gas_oracle = self.ep_providers.da_gas_oracle_sync().as_ref().unwrap();

            // should typically be a cache hit and fast
            match da_gas_oracle.da_block_data(block_hash.into()).await {
                Ok(block_data) => Some(block_data),
                Err(e) => {
                    error!(
                        "Failed to get block data for block hash {block_hash:?}, falling back to async da gas calculations: {e:?}"
                    );
                    None
                }
            }
        } else {
            None
        };
        // (1) Filter out ops that don't pay enough to be included
        let pvg_states = self.load_pvg_states(&ops, block_hash).await;
        let fee_futs = ops
            .into_iter()
            .zip(pvg_states)
            .map(|(op, pvg_state)| {
                self.check_fees(
                    op,
                    block_hash,
                    &chain_spec,
                    da_block_data.as_ref(),
                    base_fee,
                    required_op_fees,
                    bundle_fees,
                    pvg_state,
                )
            })
            .collect::<Vec<_>>();
        // if using a sync da oracle, this doesn't make any remote calls
        let ops = future::join_all(fee_futs)
            .await
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();

        tracing::debug!("Bundle proposal after fee limit had {} ops", ops.len());
        if ops.is_empty() {
            return Err(BundleProposerError::NoOperationsAfterFeeFilter);
        }

        // (2) Limit the amount of operations for simulation
        let (ops, gas_limit) = self.limit_user_operations_for_simulation(ops, &chain_spec);

        debug!(
            "Bundle proposal after gas limit had {} ops and {:?} gas limit",
            ops.len(),
            gas_limit
        );

        // (3) simulate ops
        let eip7702_senders = ops
            .iter()
            .filter(|op| op.op.uo.authorization_tuple().is_some())
            .map(|op| op.op.uo.sender())
            .collect::<HashSet<Address>>();

        let simulation_futures = ops
            .into_iter()
            .map(|op| self.simulate_op(op, block_hash))
            .collect::<Vec<_>>();

        let ops_with_simulations_future = future::join_all(simulation_futures);
        let balances_by_paymaster_future =
            self.get_balances_by_paymaster(all_paymaster_addresses, block_hash);
        let eip7702_sender_states_future = self.get_eip7702_sender_states(eip7702_senders);

        let (ops_with_simulations, balances_by_paymaster, eip7702_sender_states) = tokio::join!(
            ops_with_simulations_future,
            balances_by_paymaster_future,
            eip7702_sender_states_future
        );

        let balances_by_paymaster = balances_by_paymaster?;
        let eip7702_sender_states = eip7702_sender_states?;
        let ops_with_simulations = ops_with_simulations
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        let mut context = self
            .assemble_context(
                sender_eoa,
                max_bundle_fee,
                bundle_fees.max_fee_per_gas,
                ops_with_simulations,
                balances_by_paymaster,
                eip7702_sender_states,
                &chain_spec,
                block_timestamp,
            )
            .await;
        while !context.is_empty() {
            let gas_estimate = self
                .estimate_gas_rejecting_failed_ops(&mut context, &chain_spec, bundle_fees, base_fee)
                .await?;
            if let Some(gas_estimate) = gas_estimate {
                tracing::debug!(
                    "Bundle proposal succeeded with {} ops and {:?} gas limit",
                    context.iter_ops().count(),
                    gas_estimate
                );

                // If a previous bundle condition was not met, check each of
                // the conditions again to ensure they are met, rejecting OPs if they are not.
                if condition_not_met {
                    self.check_conditions_met(&mut context).await;
                    if context.is_empty() {
                        break;
                    }
                }

                // bundle built, record time
                self.metrics
                    .bundle_build_ms
                    .record(timer.elapsed().as_millis() as f64);
                return Ok(Bundle {
                    ops_per_aggregator: context.to_ops_per_aggregator(),
                    gas_estimate,
                    gas_fees: bundle_fees,
                    expected_storage: context.bundle_expected_storage.inner,
                    rejected_ops: context.rejected_ops.iter().map(|po| po.0.clone()).collect(),
                    suspect_ops: context.suspect_ops.iter().map(|po| po.0.clone()).collect(),
                    entity_updates: context.entity_updates.into_values().collect(),
                });
            }

            self.metrics.bundle_simulation_failures.increment(1);
            info!("Bundle gas estimation failed. Retrying after removing rejected op(s).");
        }

        Ok(Bundle {
            rejected_ops: context.rejected_ops.iter().map(|po| po.0.clone()).collect(),
            suspect_ops: context.suspect_ops.iter().map(|po| po.0.clone()).collect(),
            entity_updates: context.entity_updates.into_values().collect(),
            gas_fees: bundle_fees,
            ..Default::default()
        })
    }
}

#[async_trait]
impl<EP, BP> BundleProposerT for BundleProposerImpl<EP, BP>
where
    EP: ProvidersWithEntryPointT,
    BP: BundleProposerProvidersT,
{
    async fn make_bundle(
        &self,
        request: BundleProposalRequest,
    ) -> BundleProposerResult<BundleData> {
        let nonce = request.nonce;
        let sender_eoa = request.sender_eoa;

        // Build typed bundle, then erase types into BundleData
        let bundle = self.propose_typed_bundle(request).await?;

        // Collect op info before building transaction
        let ops: Vec<_> = bundle
            .iter_ops()
            .map(|op| (op.sender(), op.hash()))
            .collect();
        let rejected_op_hashes: Vec<_> = bundle.rejected_ops.iter().map(|op| op.hash()).collect();
        let suspect_op_hashes: Vec<_> = bundle.suspect_ops.iter().map(|op| op.hash()).collect();

        // Build the transaction if bundle is not empty
        let tx = if bundle.is_empty() {
            TransactionRequest::default()
        } else {
            let mut tx = self.ep_providers.entry_point().get_send_bundle_transaction(
                bundle.ops_per_aggregator,
                sender_eoa,
                bundle.gas_estimate,
                bundle.gas_fees,
                self.settings.submission_proxy.as_ref().map(|p| p.address()),
            );
            tx = tx.nonce(nonce);
            tx
        };

        Ok(BundleData {
            tx,
            expected_storage: bundle.expected_storage,
            gas_fees: bundle.gas_fees,
            ops,
            rejected_op_hashes,
            suspect_op_hashes,
            entity_updates: bundle.entity_updates,
        })
    }

    async fn process_revert(&self, tx_hash: B256) -> anyhow::Result<RevertOutcome> {
        let address = *self.ep_providers.entry_point().address();
        let chain_spec = &self.settings.chain_spec;

        // Fetch trace and transaction from provider
        let trace_options = GethDebugTracingOptions::new_tracer(
            GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer),
        )
        .with_call_config(GethDebugTracerCallConfig::default().only_top_call());

        let evm = self.ep_providers.evm();
        let trace_fut = evm.debug_trace_transaction_call(tx_hash, trace_options);
        let get_fut = evm.get_transaction_by_hash(tx_hash);
        let (frame, tx) = tokio::try_join!(trace_fut, get_fut)
            .context("should have fetched trace and tx from provider")?;

        let auth_list: Vec<Eip7702Auth> = if let Some(tx) = tx {
            get_auth_list_from_transaction(&tx)
        } else {
            warn!(
                "Transaction {tx_hash:?} not found during revert processing, using empty auth list"
            );
            vec![]
        };

        let calldata = &frame.input;
        let revert_message = frame.error.as_ref().map_or("", |e| e);
        let revert_data = &frame.output;

        // Decode ops from calldata using version-specific decoding
        let ops: Vec<UserOpsPerAggregator<UserOperationVariant>> =
            match self.ep_providers.entry_point().version().abi_version() {
                EntryPointAbiVersion::V0_6 => {
                    decode_v0_6_ops_from_calldata(chain_spec, address, calldata)
                        .into_iter()
                        .map(|ops| ops.into_uo_variants())
                        .collect()
                }
                EntryPointAbiVersion::V0_7 => {
                    decode_v0_7_ops_from_calldata(chain_spec, address, calldata, &auth_list)
                        .into_iter()
                        .map(|ops| ops.into_uo_variants())
                        .collect()
                }
            };

        let all_op_hashes: Vec<B256> = ops
            .iter()
            .flat_map(|ops| ops.user_ops.iter().map(|op| op.hash()))
            .collect();

        let Some(revert_data) = revert_data else {
            // No revert data attributes the revert to no single op
            warn!("no revert data for reverted bundle, treating as unattributed");
            return Ok(RevertOutcome::unattributed(all_op_hashes));
        };

        // Decode the revert using version-specific decoding
        let handle_ops_out = match self.ep_providers.entry_point().version().abi_version() {
            EntryPointAbiVersion::V0_6 => {
                decode_v0_6_handle_ops_revert(revert_message, &Some(revert_data.clone()))
            }
            EntryPointAbiVersion::V0_7 => {
                decode_v0_7_handle_ops_revert(revert_message, &Some(revert_data.clone()))
            }
        };
        // Recorded before the submission proxy, which can attribute the revert itself
        if let Some(HandleOpsOut::FailedOp(_, message)) = &handle_ops_out {
            entry_point_metrics::record_aa_error(
                AaErrorStage::Onchain,
                address,
                AaErrorCode::from_message(message),
            );
        }

        // If we have a submission proxy, use it to process the revert first
        if let Some(proxy) = &self.settings.submission_proxy {
            let to_remove = proxy.process_revert(revert_data, &ops).await;
            if !to_remove.is_empty() {
                return Ok(RevertOutcome::remove(to_remove));
            }
        }

        warn!("Onchain revert data for {tx_hash:?}: {revert_data:?}");
        warn!("decoded handle ops out: {handle_ops_out:?}");

        match handle_ops_out {
            Some(HandleOpsOut::Success) => {
                anyhow::bail!("handle ops returned success");
            }
            Some(HandleOpsOut::FailedOp(index, _)) => {
                warn!("removing op from pool for reverted bundle op index {index:?}");
                Ok(RevertOutcome::remove(
                    ops.iter()
                        .flat_map(|ops| ops.user_ops.iter())
                        .nth(index)
                        .map(|op| vec![op.hash()])
                        .unwrap_or_default(),
                ))
            }
            Some(HandleOpsOut::SignatureValidationFailed(aggregator)) => {
                warn!(
                    "removing all ops from pool for reverted bundle for aggregator {aggregator:?}"
                );
                Ok(RevertOutcome::remove(
                    ops.iter()
                        .find(|op| op.aggregator == aggregator)
                        .map(|ops| ops.user_ops.iter().map(|op| op.hash()).collect())
                        .unwrap_or_default(),
                ))
            }
            // `Underpriced` is a pre-execution rejection from an `eth_call` and is
            // never produced by decoding an onchain revert, but it is unattributable
            // if it ever shows up here.
            None
            | Some(HandleOpsOut::Revert(_))
            | Some(HandleOpsOut::PostOpRevert)
            | Some(HandleOpsOut::Underpriced) => {
                warn!(
                    "unattributed revert for bundle of {} ops",
                    all_op_hashes.len()
                );
                Ok(RevertOutcome::unattributed(all_op_hashes))
            }
        }
    }
}

#[derive(Metrics)]
#[metrics(scope = "builder_proposer")]
struct BuilderProposerMetrics {
    #[metric(describe = "the distribution of end to end bundle build time.")]
    bundle_build_ms: Histogram,
    #[metric(describe = "the distribution of op simulation time during bundle build.")]
    op_simulation_ms: Histogram,
    #[metric(describe = "the number of bundle simulation failures.")]
    bundle_simulation_failures: Counter,
    #[metric(describe = "the number of ops rejected due to a stale EIP-7702 authorization.")]
    stale_eip7702_auth_rejections: Counter,
    #[metric(describe = "the distribution of bundle simulation time.")]
    bundle_simulation_ms: Histogram,
    #[metric(
        describe = "the count of reservoir-mode bundle simulations that failed because the node's eth_simulateV1 gives calls no state-gas reservoir."
    )]
    reservoir_simulation_without_reservoir: Counter,
}

impl<EP, BP> BundleProposerImpl<EP, BP>
where
    EP: ProvidersWithEntryPointT,
    BP: BundleProposerProvidersT,
{
    pub(crate) fn new(
        builder_tag: String,
        ep_providers: EP,
        bundle_providers: BP,
        settings: Settings,
        event_sender: broadcast::Sender<WithEntryPoint<BuilderEvent>>,
    ) -> Self {
        Self {
            builder_tag,
            ep_providers,
            bundle_providers,
            settings,
            event_sender,
            metrics: BuilderProposerMetrics::default(),
        }
    }

    // Check fees for a single user op. Returns None if the op should be skipped.
    //
    // Filters on:
    // - Insufficient gas fees
    // - Insufficient pre-verification gas. The initial PVG check is done when the block is updated in the mempool. However,
    //   that check uses the initial gas fee estimate, whereas this check uses the gas fees specifically from this bundle.
    #[allow(clippy::too_many_arguments)]
    async fn check_fees(
        &self,
        op: PoolOperation,
        block_hash: B256,
        chain_spec: &ChainSpec,
        da_block_data: Option<&DAGasBlockData>,
        base_fee: u128,
        required_op_fees: GasFees,
        bundle_fees: GasFees,
        pvg_state: PvgState,
    ) -> Option<PoolOperationWithSponsoredDAGas> {
        let op_hash = op.uo.hash();
        let state_gas = op.uo.state_pre_verification_gas(chain_spec, &pvg_state);

        let mut required_max_fee_per_gas = required_op_fees.max_fee_per_gas;
        let mut required_max_priority_fee_per_gas = required_op_fees.max_priority_fee_per_gas;

        if let Some(pct) = op.perms.underpriced_bundle_pct {
            required_max_fee_per_gas = math::percent_ceil(required_max_fee_per_gas, pct);
            required_max_priority_fee_per_gas =
                math::percent_ceil(required_max_priority_fee_per_gas, pct);
        }

        // filter by fees
        if (op.uo.max_fee_per_gas() < required_max_fee_per_gas
            || op.uo.max_priority_fee_per_gas() < required_max_priority_fee_per_gas)
            && op.perms.bundler_sponsorship.is_none()
        // skip if bundler sponsored
        {
            self.emit(BuilderEvent::skipped_op(
                self.builder_tag.clone(),
                op_hash,
                SkipReason::InsufficientFees {
                    required_fees: required_op_fees,
                    actual_fees: GasFees {
                        max_fee_per_gas: op.uo.max_fee_per_gas(),
                        max_priority_fee_per_gas: op.uo.max_priority_fee_per_gas(),
                    },
                },
            ));
            return None;
        }

        if !chain_spec.da_pre_verification_gas
            && op.perms.bundler_sponsorship.is_none()
            && !matches!(
                self.settings.chain_spec.glamsterdam_activation,
                ForkActivation::Timestamp(_)
            )
            && !chain_spec.pvg_may_depend_on_state()
            && op.reservoir_gas.is_none()
        {
            // Admission already checked PVG. With a timestamp fork, a reorg across the activation
            // can raise the required PVG after admission, so check it against this schedule. State
            // gas depends on state at the bundle block (e.g. a sender deposit withdrawn since
            // entry), so it is always re-checked when it applies.
            return Some(PoolOperationWithSponsoredDAGas {
                op,
                sponsored_da_gas: 0,
                state_gas,
            });
        }

        // TODO(bundle): assuming a bundle size of 1
        let bundle_size = 1;

        let gas_price = if op.perms.bundler_sponsorship.is_some() {
            // Sponsorship covers the transaction we send, including replacement
            // fees and a base fee increase up to its cap.
            bundle_fees.max_fee_per_gas
        } else {
            op.uo.gas_price(base_fee)
        };

        let required_da_gas = if !chain_spec.da_pre_verification_gas {
            0
        } else if self.settings.da_gas_tracking_enabled
            && op.da_gas_data != DAGasData::Empty
            && let Some(da_block_data) = da_block_data
            && let Some(da_gas_oracle) = self.ep_providers.da_gas_oracle_sync().as_ref()
        {
            let extra_data_len = op.uo.extra_data_len(bundle_size);

            da_gas_oracle.calc_da_gas_sync(
                &op.da_gas_data,
                da_block_data,
                gas_price,
                extra_data_len,
            )
        } else {
            match self
                .ep_providers
                .entry_point()
                .calc_da_gas(
                    op.uo.clone().into(),
                    block_hash.into(),
                    gas_price,
                    bundle_size,
                )
                .await
            {
                Ok((required_da_gas, _, _)) => required_da_gas,
                Err(e) => {
                    error!(
                        "Failed to calculate required pre-verification gas for op: {e:?}, skipping"
                    );
                    self.emit(BuilderEvent::skipped_op(
                        self.builder_tag.clone(),
                        op_hash,
                        SkipReason::Other {
                            reason: Arc::new(format!(
                                "Failed to calculate required pre-verification gas for op: {e:?}, skipping"
                            )),
                        },
                    ));
                    return None;
                }
            }
        };

        // A reservoir-mode op's PVG must still pay for its reservoir as well.
        let required_pvg = op.required_pvg_to_bundle(
            chain_spec,
            bundle_size,
            required_da_gas,
            Some(
                self.settings
                    .verification_gas_limit_efficiency_reject_threshold,
            ),
            &pvg_state,
        );

        if op.uo.pre_verification_gas() < required_pvg && op.perms.bundler_sponsorship.is_none() {
            self.emit(BuilderEvent::skipped_op(
                self.builder_tag.clone(),
                op_hash,
                SkipReason::InsufficientPreVerificationGas {
                    base_fee,
                    op_fees: GasFees {
                        max_fee_per_gas: op.uo.max_fee_per_gas(),
                        max_priority_fee_per_gas: op.uo.max_priority_fee_per_gas(),
                    },
                    required_pvg,
                    actual_pvg: op.uo.pre_verification_gas(),
                },
            ));
            return None;
        }

        // Check total gas cost and time for bundler sponsorship
        let mut sponsored_da_gas = 0;
        if let Some(bundler_sponsorship) = &op.perms.bundler_sponsorship {
            // Sizing the bundle gas limit panics on an unsupported aggregator.
            if let Some(agg) = op.uo.aggregator()
                && chain_spec.get_signature_aggregator(&agg).is_none()
            {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op_hash,
                    SkipReason::UnsupportedAggregator(agg),
                ));
                return None;
            }

            // Underpriced-op permissions do not discount what the sponsor pays.
            // Reserve the gas limit, including the EIP-7623 calldata floor and
            // headroom, of a bundle transaction containing only this op.
            let mut single_op_bundle = ProposalContext::new(Address::ZERO);
            single_op_bundle
                .groups_by_aggregator
                .entry(op.uo.aggregator().unwrap_or(Address::ZERO))
                .or_default()
                .ops_with_simulations
                .push(OpWithSimulation {
                    op: op.uo.clone(),
                    // Not simulated yet, so assume the paymaster post-op runs.
                    simulation: SimulationResult {
                        requires_post_op: true,
                        ..Default::default()
                    },
                    sponsored_da_gas: required_da_gas,
                    state_gas,
                    reservoir_gas: op.reservoir_gas,
                    sponsorship_max_cost: Some(bundler_sponsorship.max_cost),
                });
            let gas_limit = single_op_bundle.get_bundle_gas_limit_inner(chain_spec, true);
            let buffered_gas_limit = math::uint_increase_by_percent_ceil(
                U256::from(gas_limit),
                BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT,
            );
            // A reservoir-mode op's PVG also pays for its reservoir, which its bundle carries
            // without the overhead multiplier.
            let buffered_gas_limit =
                buffered_gas_limit.saturating_add(U256::from(op.reservoir_gas.unwrap_or(0)));
            let total_gas_cost = buffered_gas_limit.saturating_mul(U256::from(gas_price));
            if total_gas_cost > bundler_sponsorship.max_cost {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op_hash,
                    SkipReason::OverSponsorshipMaxCost {
                        max_cost: bundler_sponsorship.max_cost,
                        actual_cost: total_gas_cost,
                    },
                ));
                return None;
            }

            sponsored_da_gas = required_da_gas;
        }

        Some(PoolOperationWithSponsoredDAGas {
            op,
            sponsored_da_gas,
            state_gas,
        })
    }

    /// Reads, at the bundle block, the state each op's state-dependent pre-verification gas
    /// depends on. Makes no calls when the chain has no state gas. An op whose state cannot be
    /// read is priced as the worst case.
    async fn load_pvg_states(&self, ops: &[PoolOperation], block_hash: B256) -> Vec<PvgState> {
        let futs = ops.iter().map(|op| async move {
            gas::load_pvg_state(
                &self.settings.chain_spec,
                self.ep_providers.evm(),
                self.ep_providers.entry_point(),
                &op.uo,
                Some(block_hash.into()),
            )
            .await
            .unwrap_or_else(|e| {
                let op_hash = op.uo.hash();
                warn!("PVG state read failed for {op_hash:?}, pricing worst case: {e:?}");
                PvgState::unknown()
            })
        });
        future::join_all(futs).await
    }

    // Simulate a single op. Returns None if the op should be skipped.
    //
    // Filters on any errors
    async fn simulate_op(
        &self,
        op: PoolOperationWithSponsoredDAGas,
        block_hash: B256,
    ) -> Option<(
        PoolOperationWithSponsoredDAGas,
        Result<SimulationResult, SimulationError>,
    )> {
        let _timer_guard = CustomTimerGuard::new(self.metrics.op_simulation_ms.clone());
        let op_hash = op.op.uo.hash();

        // Simulate
        let result = self
            .bundle_providers
            .simulator()
            .simulate_validation(
                op.op.uo.clone().into(),
                op.op.perms.trusted,
                block_hash,
                Some(op.op.expected_code_hash),
            )
            .await;
        let result = match result {
            Ok(success) => (op, Ok(success)),
            Err(error) => match error {
                SimulationError {
                    violation_error: ViolationError::Violations(_),
                    entity_infos: _,
                } => (op, Err(error)),
                SimulationError {
                    violation_error: ViolationError::Other(error),
                    entity_infos: _,
                } => {
                    self.emit(BuilderEvent::skipped_op(
                        self.builder_tag.clone(),
                        op_hash,
                        SkipReason::Other {
                            reason: Arc::new(format!("Failed to simulate op: {error:?}, skipping")),
                        },
                    ));
                    return None;
                }
            },
        };

        Some(result)
    }

    #[allow(clippy::too_many_arguments)]
    async fn assemble_context(
        &self,
        sender_eoa: Address,
        max_bundle_fee: U256,
        gas_price: u128,
        ops_with_simulations: Vec<(
            PoolOperationWithSponsoredDAGas,
            Result<SimulationResult, SimulationError>,
        )>,
        mut balances_by_paymaster: HashMap<Address, U256>,
        eip7702_sender_states: HashMap<Address, Eip7702SenderState>,
        chain_spec: &ChainSpec,
        block_timestamp: u64,
    ) -> ProposalContext<EP::UO> {
        if max_bundle_fee == U256::ZERO {
            warn!("Max bundle fee is zero, skipping bundle");
            return ProposalContext::<EP::UO>::new(sender_eoa);
        }
        let buffered_max_bundle_fee = max_bundle_fee
            * U256::from(100 - BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT * 2) // slight over-buffer to account for miscalculations
            / U256::from(100);

        let all_sender_addresses: HashSet<Address> = ops_with_simulations
            .iter()
            .map(|(op, _)| op.op.uo.sender())
            .collect();
        let mut context = ProposalContext::<EP::UO>::new(sender_eoa);
        let starting_balances_by_paymaster = balances_by_paymaster.clone();
        let mut passed_target = false;
        let block_timestamp = Timestamp::new(block_timestamp);
        // EntryPoint v0.8 and later reject an op while `block.timestamp <= validAfter`, earlier
        // versions only while `block.timestamp < validAfter`.
        let valid_after_is_exclusive = match self.ep_providers.entry_point().version() {
            EntryPointVersion::V0_6 | EntryPointVersion::V0_7 => false,
            EntryPointVersion::V0_8 | EntryPointVersion::V0_9 => true,
        };

        for (po, simulation) in ops_with_simulations {
            // first process any possible rejections
            let op = po.op.clone().uo;
            let simulation = match simulation {
                Ok(simulation) => simulation,
                Err(error) => {
                    if let Some(code) = error.aa_error_code() {
                        entry_point_metrics::record_aa_error(
                            AaErrorStage::BundleRevalidation,
                            *self.ep_providers.entry_point().address(),
                            code,
                        );
                    }
                    self.emit(BuilderEvent::rejected_op(
                        self.builder_tag.clone(),
                        op.hash(),
                        OpRejectionReason::FailedRevalidation {
                            error: error.clone(),
                        },
                    ));
                    // A deposit too low is a funding condition that pool admission rejects
                    // without a penalty, so don't attribute it to a staked factory or sender
                    // either
                    if let ViolationError::Violations(violations) = &error.violation_error
                        && let [violation] = violations.as_slice()
                        && violation.aa_error_code() == Some(AaErrorCode::Code("AA31"))
                        && let Some(paymaster) = op.paymaster()
                        && starting_balances_by_paymaster
                            .get(&paymaster)
                            .is_some_and(|&deposit| deposit < op.max_gas_cost())
                    {
                        context.rejected_ops.push((op.into(), po.op.entity_infos));
                        continue;
                    }
                    if let SimulationError {
                        violation_error: ViolationError::Violations(violations),
                        entity_infos,
                    } = error
                    {
                        // try to use EntityInfos from the latest simulation, but if it doesn't exist use the EntityInfos from the previous simulation
                        let infos = entity_infos.map_or(po.op.entity_infos, |e| e);
                        context.process_simulation_violations(op.into(), violations, infos);
                    }
                    continue;
                }
            };

            // filter time range
            if !simulation
                .valid_time_range
                .contains(Timestamp::now(), TIME_RANGE_BUFFER)
            {
                self.emit(BuilderEvent::rejected_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    OpRejectionReason::InvalidTimeRange {
                        valid_range: simulation.valid_time_range,
                    },
                ));
                context.rejected_ops.push((op.into(), po.op.entity_infos));
                continue;
            } else if let Some(bundler_sponsorship) = &po.op.perms.bundler_sponsorship {
                let valid_time_range =
                    ValidTimeRange::from_genesis(bundler_sponsorship.valid_until.into());
                if !valid_time_range.contains(Timestamp::now(), TIME_RANGE_BUFFER) {
                    self.emit(BuilderEvent::rejected_op(
                        self.builder_tag.clone(),
                        op.hash(),
                        OpRejectionReason::InvalidTimeRange {
                            valid_range: valid_time_range,
                        },
                    ));
                    context.rejected_ops.push((op.into(), po.op.entity_infos));
                    continue;
                }
            }

            // The bundle check (`call_handle_ops`) runs on the latest block, so the EntryPoint
            // compares `validAfter` with that block's timestamp, which can be behind the current
            // time used above. Skip an op that isn't valid yet at this proposal's block instead of
            // letting it fail there with AA22 or AA32 and be removed from the pool.
            let valid_after = simulation.valid_time_range.valid_after;
            if valid_after > block_timestamp
                || (valid_after_is_exclusive && valid_after == block_timestamp)
            {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    SkipReason::NotValidAtBlockTimestamp {
                        valid_after,
                        block_timestamp,
                    },
                ));
                continue;
            }

            // Re-validate the op's EIP-7702 authorization against current chain
            // state. A tuple whose nonce went stale in the pool is silently
            // skipped by the node, so unless the sender is already delegated to
            // the tuple's address the op can never validate on chain — reject it.
            if let Some(auth) = op.authorization_tuple()
                && let Some(state) = eip7702_sender_states.get(&op.sender())
                && auth.nonce != state.transaction_count
                && state.delegate != Some(auth.address)
            {
                self.emit(BuilderEvent::rejected_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    OpRejectionReason::StaleEip7702Auth {
                        chain_nonce: state.transaction_count,
                        auth_nonce: auth.nonce,
                    },
                ));
                self.metrics.stale_eip7702_auth_rejections.increment(1);
                context.rejected_ops.push((op.into(), po.op.entity_infos));
                continue;
            }

            // Admission rejected a reservoir-mode op whose paymaster returns a postOp context
            // where its entry point version does not support one (see
            // `gas::reservoir_mode_supports_post_op`), but the paymaster may return one now.
            if po.op.reservoir_gas.is_some()
                && simulation.requires_post_op
                && !gas::reservoir_mode_supports_post_op(op.entry_point_version())
            {
                self.emit(BuilderEvent::rejected_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    OpRejectionReason::ReservoirModePostOp,
                ));
                context.rejected_ops.push((op.into(), po.op.entity_infos));
                continue;
            }

            // Reject an op the paymaster's deposit doesn't cover, as pool admission does. A
            // top-up in the op's own validation never shows in this opening balance, so
            // skipping the op instead could leave it queued indefinitely.
            if let Some(paymaster) = op.paymaster()
                && let Some(&deposit) = starting_balances_by_paymaster.get(&paymaster)
                && deposit < op.max_gas_cost()
            {
                self.emit(BuilderEvent::rejected_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    OpRejectionReason::PaymasterDepositTooLow {
                        paymaster,
                        deposit,
                        max_cost: op.max_gas_cost(),
                    },
                ));
                context.rejected_ops.push((op.into(), po.op.entity_infos));
                continue;
            }

            // if the bundle is at or past target, skip op and continue to finish processing any rejections
            if passed_target {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    SkipReason::TargetGasLimit,
                ));
                continue;
            }

            // Add op to candidate context
            let mut context_with_op = context.clone();
            context_with_op
                .groups_by_aggregator
                .entry(op.aggregator().unwrap_or(Address::ZERO))
                .or_default()
                .ops_with_simulations
                .push(OpWithSimulation::new(
                    op.clone().into(),
                    simulation.clone(),
                    &po,
                ));

            // Limit by max bundle computation gas (excluding DA gas). An op bundled alone may go
            // over it by its state gas.
            let bundle_computation_gas_limit =
                context_with_op.get_bundle_computation_gas_limit(chain_spec);
            if bundle_computation_gas_limit
                .saturating_sub(context_with_op.state_gas_allowed_over_cap())
                > self.settings.max_bundle_gas
            {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    SkipReason::MaxGasLimit,
                ));
                continue;
            }

            // Limit by max bundle fee
            let total_gas_cost = context_with_op.get_bundle_cost(chain_spec, gas_price);
            if total_gas_cost > buffered_max_bundle_fee {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    SkipReason::OverMaxBundleFee,
                ));
                continue;
            }

            // Limit by transaction size
            let bundle_transaction_size = context_with_op.get_bundle_transaction_size(chain_spec);
            if bundle_transaction_size >= chain_spec.max_transaction_size_bytes as u128 {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    SkipReason::TransactionSizeLimit,
                ));
                continue;
            }

            if let Some(&other_sender) = simulation
                .accessed_addresses
                .iter()
                .find(|&address| *address != op.sender() && all_sender_addresses.contains(address))
            {
                // Exclude ops that access the sender of another op in the
                // batch, but don't reject them (remove them from pool).
                info!(
                    "Excluding op from {:?} because it accessed the address of another sender in the bundle.",
                    op.sender()
                );
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    SkipReason::AccessedOtherSender { other_sender },
                ));
                continue;
            }

            // If the ops already in the bundle leave too little of the paymaster's deposit, skip
            // the op so it can go in a later bundle.
            let paymaster_deposit = if let Some(paymaster) = op.paymaster() {
                let Some(balance) = balances_by_paymaster.get_mut(&paymaster) else {
                    error!(
                        "Op had paymaster with unknown balance, but balances should have been loaded for all paymasters in bundle."
                    );
                    continue;
                };
                let max_cost = op.max_gas_cost();
                if *balance < max_cost {
                    self.emit(BuilderEvent::skipped_op(
                        self.builder_tag.clone(),
                        op.hash(),
                        SkipReason::InsufficientPaymasterDeposit {
                            paymaster,
                            remaining_deposit: *balance,
                            max_cost,
                        },
                    ));
                    continue;
                }
                Some((balance, max_cost))
            } else {
                None
            };

            // Merge the expected storage and skip if there is a conflict or if the storage is over
            // max. This is the last check, so a skipped op's storage is never left in the bundle.
            if let Err(e) = context
                .bundle_expected_storage
                .add(&simulation.expected_storage)
            {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    SkipReason::ExpectedStorageConflict(e.to_string()),
                ));
                continue;
            } else if context.bundle_expected_storage.inner.num_slots()
                > self.settings.max_expected_storage_slots
            {
                context
                    .bundle_expected_storage
                    .remove(&simulation.expected_storage);
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.hash(),
                    SkipReason::ExpectedStorageLimit,
                ));
                continue;
            }

            if let Some((balance, max_cost)) = paymaster_deposit {
                *balance -= max_cost;
            }

            // check if we've passed the computation target
            if bundle_computation_gas_limit >= self.settings.target_bundle_gas {
                passed_target = true;
            }

            // add the op to the context
            context
                .groups_by_aggregator
                .entry(op.aggregator().unwrap_or(Address::ZERO))
                .or_default()
                .ops_with_simulations
                .push(OpWithSimulation::new(op.into(), simulation, &po));
        }

        self.compute_all_aggregator_signatures(&mut context).await;

        context
    }

    async fn check_conditions_met(&self, context: &mut ProposalContext<EP::UO>) {
        let futs = context
            .iter_ops_with_simulations()
            .map(|op| async move {
                self.check_op_conditions_met(&op.simulation.expected_storage)
                    .await
                    .map(|reason| (op.op.hash(), reason))
            })
            .collect::<Vec<_>>();

        let to_reject = future::join_all(futs).await.into_iter().flatten();

        // Rejecting an op shifts the indices of the ops after it, so look each
        // op up by hash at the time it is rejected.
        for (hash, reason) in to_reject {
            if self.reject_hash(context, hash).await {
                self.emit(BuilderEvent::rejected_op(
                    self.builder_tag.clone(),
                    hash,
                    OpRejectionReason::ConditionNotMet(reason),
                ));
            }
        }
    }

    async fn check_op_conditions_met(
        &self,
        expected_storage: &ExpectedStorage,
    ) -> Option<ConditionNotMetReason> {
        let futs = expected_storage
            .0
            .iter()
            .map(|(address, slots)| async move {
                let storage = match self
                    .ep_providers
                    .evm()
                    .batch_get_storage_at(*address, slots.keys().copied().collect())
                    .await
                {
                    Ok(storage) => storage,
                    Err(e) => {
                        error!("Error getting storage for address {address:?} failing open: {e:?}");
                        return None;
                    }
                };

                for ((slot, expected), actual) in slots.iter().zip(storage) {
                    if *expected != actual {
                        return Some(ConditionNotMetReason {
                            address: *address,
                            slot: *slot,
                            expected: *expected,
                            actual,
                        });
                    }
                }
                None
            });

        let results = future::join_all(futs).await;
        for result in results {
            if result.is_some() {
                return result;
            }
        }
        None
    }

    // If there's a single op in the bundle, an unattributed revert leaves no
    // ambiguity about who's responsible - reject and remove it directly. With
    // multiple ops, removing all of them would permanently evict innocent
    // ops that happened to share the bundle; mark them all suspect instead,
    // mirroring RevertOutcome::unattributed's split for the post-submission
    // on-chain revert path.
    async fn reject_or_mark_suspect_bundle(&self, context: &mut ProposalContext<EP::UO>) {
        if context.iter_ops().count() > 1 {
            context.mark_all_suspect();
        } else {
            context.reject_all();
        }
    }

    async fn reject_hash(&self, context: &mut ProposalContext<EP::UO>, hash: B256) -> bool {
        let Some(index) = context.get_op_index(hash) else {
            return false;
        };

        self.reject_index(context, index, false).await;
        true
    }

    async fn reject_index(
        &self,
        context: &mut ProposalContext<EP::UO>,
        i: usize,
        paymaster_amendment: bool,
    ) {
        let changed_aggregator = context.reject_index(i, paymaster_amendment);
        self.compute_aggregator_signatures(context, &changed_aggregator)
            .await;
    }

    async fn reject_entity(
        &self,
        context: &mut ProposalContext<EP::UO>,
        entity: Entity,
        is_staked: bool,
    ) {
        let changed_aggregators = context.reject_entity(entity, is_staked);
        self.compute_aggregator_signatures(context, &changed_aggregators)
            .await;
    }

    async fn compute_all_aggregator_signatures(&self, context: &mut ProposalContext<EP::UO>) {
        let aggregators: Vec<_> = context.groups_by_aggregator.keys().copied().collect();
        self.compute_aggregator_signatures(context, &aggregators)
            .await;
    }

    async fn compute_aggregator_signatures<'a>(
        &self,
        context: &mut ProposalContext<EP::UO>,
        aggregators: impl IntoIterator<Item = &'a Address>,
    ) {
        let signature_futures = aggregators.into_iter().filter_map(|&aggregator| {
            if aggregator.is_zero() {
                return None;
            }

            context
                .groups_by_aggregator
                .get(&aggregator)
                .map(|group| self.aggregate_signatures(aggregator, group))
        });
        let signatures = future::join_all(signature_futures).await;
        for (aggregator, result) in signatures {
            context.apply_aggregation_signature_result(aggregator, result);
        }
    }

    /// Estimates the gas needed to send this bundle. If successful, returns the
    /// amount of gas, but if not then mutates the context to remove whichever
    /// op(s) caused the failure.
    async fn estimate_gas_rejecting_failed_ops(
        &self,
        context: &mut ProposalContext<EP::UO>,
        chain_spec: &ChainSpec,
        bundle_fees: GasFees,
        base_fee: u128,
    ) -> BundleProposerResult<Option<u64>> {
        let (gas_limit, handle_ops_out) = if let Some(gas_limit) = context.reservoir_tx_gas() {
            // A reservoir-mode op alone: `tx.gas = 2^24 + R` exactly, so the transaction's
            // state-gas reservoir is exactly what the op's PVG pays for. No overhead multiplier
            // (it would enlarge the reservoir). The op's computation gas, with its state gas,
            // must fit in the 2^24 execution budget, which startup ensures: see
            // `state_gas_allowed_over_cap`.
            let computation = context.get_bundle_computation_gas_limit(chain_spec);
            if computation > u128::from(TX_MAX_GAS_LIMIT) {
                warn!(
                    "Reservoir-mode op's computation gas {computation} exceeds the {TX_MAX_GAS_LIMIT} execution budget, rejecting it"
                );
                self.reject_index(context, 0, false).await;
                return Ok(None);
            }
            let gas_limit: u64 = gas_limit
                .try_into()
                .context("reservoir-mode bundle gas limit is larger than u64::MAX")?;
            let start = Instant::now();
            let handle_ops_out = self
                .simulate_reservoir_bundle(context, gas_limit, bundle_fees, base_fee)
                .await?;
            self.metrics
                .bundle_simulation_ms
                .record(start.elapsed().as_millis() as f64);
            (gas_limit, handle_ops_out)
        } else {
            // sum up the gas needed for all the ops in the bundle
            // and apply an overhead multiplier
            let gas = math::increase_by_percent(
                context.get_bundle_gas_limit(chain_spec),
                BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT,
            );

            let gas_limit: u64 = gas
                .try_into()
                .context("estimated bundle gas limit is larger than u64::MAX")?;

            // validate the bundle to filter any rejected ops before sending. This runs for a
            // bundle of a single v0.7+ op too: its simulation leaves the entry point's final
            // checks of the validation data to rundler, so an op can pass simulation and still
            // fail here.
            let start = Instant::now();
            // if not using a proxy, and using v0.7+, we can only run validation and skip execution
            let validation_only = self.settings.submission_proxy.is_none()
                && self.ep_providers.entry_point().version() != EntryPointVersion::V0_6;

            let handle_ops_out = self
                .ep_providers
                .entry_point()
                .call_handle_ops(
                    context.to_ops_per_aggregator(),
                    context.sender_eoa,
                    gas_limit,
                    bundle_fees,
                    self.settings.submission_proxy.as_ref().map(|p| p.address()),
                    validation_only,
                )
                .await
                .context("should call handle ops with candidate bundle")?;
            self.metrics
                .bundle_simulation_ms
                .record(start.elapsed().as_millis() as f64);
            (gas_limit, handle_ops_out)
        };

        match handle_ops_out {
            HandleOpsOut::Success => Ok(Some(gas_limit)),
            HandleOpsOut::Underpriced => {
                // The node rejected the call before executing it, so there is nothing
                // to attribute to an op. Bail out without touching the bundle so the
                // sender can escalate fees instead of retrying an identical bundle.
                warn!(
                    "Bundle validation call rejected as underpriced by the node, will retry with higher fees."
                );
                Err(BundleProposerError::SimulationUnderpriced)
            }
            HandleOpsOut::FailedOp(index, message) => {
                entry_point_metrics::record_aa_error(
                    AaErrorStage::BundleHandleOps,
                    *self.ep_providers.entry_point().address(),
                    AaErrorCode::from_message(&message),
                );
                self.emit(BuilderEvent::rejected_op(
                    self.builder_tag.clone(),
                    context.get_op_at(index)?.op.hash(),
                    OpRejectionReason::FailedInBundle {
                        message: Arc::new(message.clone()),
                    },
                ));
                self.process_failed_op(context, index, message).await?;
                Ok(None)
            }
            HandleOpsOut::SignatureValidationFailed(aggregator) => {
                info!(
                    "Rejected aggregator {aggregator:?} because its signature validation failed during gas estimation."
                );
                self.reject_entity(context, Entity::aggregator(aggregator), true)
                    .await;
                Ok(None)
            }
            HandleOpsOut::PostOpRevert => {
                warn!(
                    "PostOpShortRevert error during gas estimation due to bug in the 0.6 entry point contract. Removing the offending op from the bundle."
                );
                self.process_post_op_revert(context, gas_limit, bundle_fees)
                    .await?;
                Ok(None)
            }
            HandleOpsOut::Revert(revert_data) => {
                // Process the revert.
                // If we can't identify the offending op, reject the full bundle to avoid infinite failure loops.

                if let Some(proxy) = self.settings.submission_proxy.as_ref() {
                    let ops = context
                        .to_ops_per_aggregator()
                        .into_iter()
                        .map(|uo| uo.into_uo_variants())
                        .collect::<Vec<_>>();
                    let to_remove = proxy.process_revert(&revert_data, &ops).await;
                    let mut removed = false;
                    for hash in to_remove {
                        removed |= self.reject_hash(context, hash).await;
                    }

                    if !removed {
                        warn!(
                            "HandleOps reverted during gas estimation, proxy {proxy:?} returned no hashes to remove. Rejecting/marking suspect the full bundle. revert data: {revert_data:?}"
                        );
                        self.reject_or_mark_suspect_bundle(context).await;
                    }
                } else {
                    warn!(
                        "HandleOps reverted during gas estimation. Rejecting/marking suspect the full bundle. revert data: {revert_data:?}"
                    );
                    self.reject_or_mark_suspect_bundle(context).await;
                }

                Ok(None)
            }
        }
    }

    /// Simulates a bundle of one reservoir-mode op as it will be sent, with `eth_simulateV1`,
    /// which gives it the transaction's state-gas reservoir. A `ReservoirProbe` call in the same
    /// request (so on the same node) checks that it does: if the node gives calls no reservoir,
    /// the op would run out of gas for a reason it will not have onchain, so this returns an
    /// error, without judging the op, and the bundle is retried.
    ///
    /// Besides `handleOps` reverting, the op is rejected if the bundler would pay for it:
    ///
    /// - A paying op is rejected if the gas it is charged does not cover the transaction's gas
    ///   used: the state the reservoir pays is not metered by the entry point, so PVG must pay for
    ///   it. An op whose own execution fails is still sent, as in a normal bundle: it is charged
    ///   in full.
    /// - A bundler-sponsored op is charged nothing, so the bundler pays the whole transaction. It
    ///   is rejected if its execution fails, or if the transaction's gas used at the bundle's gas
    ///   price exceeds the sponsorship's max cost. Its reservoir was found at admission and is
    ///   not recomputed, so a change in state since can make it fail here.
    ///
    /// The simulation pays the bundle's fees at the base fee the node computes for the next
    /// block, as the transaction will: the op's execution sees the gas price and base fee it will
    /// see onchain, and may branch on them (its validation may not). Admission and estimation
    /// simulate at a gas price of 0, so this is the only check at the real fees. A fee cap below
    /// that base fee fails the request before the bundle runs, which is handled as for a normal
    /// bundle's validation call ([`HandleOpsOut::Underpriced`]: retried, no op judged), and so
    /// does a sender that cannot pay for the bundle's gas at its fee cap, which is handled as the
    /// transaction's submission would be ([`BundleProposerError::InsufficientFunds`]). A chain
    /// with `bundle_simulation_omit_gas_fees` simulates at a gas price of 0 instead, as for that
    /// call.
    async fn simulate_reservoir_bundle(
        &self,
        context: &ProposalContext<EP::UO>,
        gas_limit: u64,
        bundle_fees: GasFees,
        base_fee: u128,
    ) -> BundleProposerResult<HandleOpsOut> {
        let entry_point = self.ep_providers.entry_point();
        let sponsorship_max_cost = context.get_op_at(0)?.sponsorship_max_cost;
        let tx = entry_point.get_send_bundle_transaction(
            context.to_ops_per_aggregator(),
            context.sender_eoa,
            gas_limit,
            bundle_fees,
            self.settings.submission_proxy.as_ref().map(|p| p.address()),
        );
        let fees = if self.settings.chain_spec.bundle_simulation_omit_gas_fees {
            SimulatedFees::Zero
        } else {
            SimulatedFees::AsSent
        };
        let probed = match simulate_call_after_reservoir_probe(
            self.ep_providers.evm(),
            tx,
            None,
            StateOverride::default(),
            fees,
        )
        .await
        {
            Ok(probed) => probed,
            // The node rejected the bundle before running it, as it would the transaction
            Err(error) if error.is_base_fee_too_low() => return Ok(HandleOpsOut::Underpriced),
            Err(error) if error.is_insufficient_funds() => {
                return Err(BundleProposerError::InsufficientFunds);
            }
            Err(error) => {
                return Err(anyhow::Error::from(error)
                    .context("should simulate the reservoir-mode bundle")
                    .into());
            }
        };
        if !probed.found_reservoir {
            self.metrics
                .reservoir_simulation_without_reservoir
                .increment(1);
            return Err(anyhow::anyhow!(
                "the node's eth_simulateV1 gives calls no state-gas reservoir, can't simulate the reservoir-mode bundle"
            )
            .into());
        }
        let result = probed.call;
        if !result.success {
            let revert_data = Some(result.return_data.clone());
            let decoded = match entry_point.version().abi_version() {
                EntryPointAbiVersion::V0_6 => {
                    decode_v0_6_handle_ops_revert("execution reverted", &revert_data)
                }
                EntryPointAbiVersion::V0_7 => {
                    decode_v0_7_handle_ops_revert("execution reverted", &revert_data)
                }
            };
            return Ok(decoded.unwrap_or(HandleOpsOut::Revert(result.return_data)));
        }
        let address = *entry_point.address();
        let Some(event) = result
            .logs
            .iter()
            .filter(|log| log.address == address)
            .find_map(|log| {
                UserOperationEvent::decode_raw_log(log.topics.iter().copied(), &log.data).ok()
            })
        else {
            return Ok(HandleOpsOut::FailedOp(
                0,
                "reservoir-mode bundle simulation emitted no UserOperationEvent".to_string(),
            ));
        };
        debug!(
            "Reservoir-mode bundle simulation: op success {}, charged {}, gas used {}",
            event.success, event.actualGasUsed, result.gas_used
        );
        if let Some(max_cost) = sponsorship_max_cost {
            if !event.success {
                return Ok(HandleOpsOut::FailedOp(
                    0,
                    "bundler-sponsored reservoir-mode op fails in the bundle simulation"
                        .to_string(),
                ));
            }
            let cost = U256::from(result.gas_used) * U256::from(bundle_fees.gas_price(base_fee));
            if cost > max_cost {
                return Ok(HandleOpsOut::FailedOp(
                    0,
                    format!(
                        "bundler-sponsored reservoir-mode op costs {cost} ({} gas), above its max cost {max_cost}",
                        result.gas_used
                    ),
                ));
            }
            return Ok(HandleOpsOut::Success);
        }
        if !event.success {
            warn!(
                "Reservoir-mode op {:?} fails in the bundle simulation; sending it, as it is charged in full",
                event.userOpHash
            );
        }
        if event.actualGasUsed < U256::from(result.gas_used) {
            return Ok(HandleOpsOut::FailedOp(
                0,
                format!(
                    "reservoir-mode op is charged {} gas, below the bundle's gas used {}",
                    event.actualGasUsed, result.gas_used
                ),
            ));
        }
        Ok(HandleOpsOut::Success)
    }

    // Fetch the current transaction count and delegation status of each EIP-7702
    // sender. Authorization tuple nonces are only checked against chain state at
    // pool entry, and simulation overrides the sender's code unconditionally, so
    // this is the builder's only chance to catch a tuple that went stale while
    // the op sat in the pool.
    async fn get_eip7702_sender_states(
        &self,
        senders: impl IntoIterator<Item = Address>,
    ) -> BundleProposerResult<HashMap<Address, Eip7702SenderState>> {
        let futures = senders.into_iter().map(|sender| async move {
            let (transaction_count, code) = tokio::try_join!(
                self.ep_providers.evm().get_transaction_count(sender, None),
                self.ep_providers.evm().get_code(sender, None)
            )?;
            Ok::<_, anyhow::Error>((
                sender,
                Eip7702SenderState {
                    transaction_count,
                    delegate: authorization_utils::eip7702_delegate_from_code(&code),
                },
            ))
        });
        let sender_states = future::try_join_all(futures)
            .await
            .context("should fetch transaction counts and code for EIP-7702 senders")?;
        Ok(HashMap::from_iter(sender_states))
    }

    async fn get_balances_by_paymaster(
        &self,
        addresses: impl IntoIterator<Item = Address>,
        block_hash: B256,
    ) -> BundleProposerResult<HashMap<Address, U256>> {
        let futures = addresses.into_iter().map(|address| async move {
            let deposit = self
                .ep_providers
                .entry_point()
                .balance_of(address, Some(block_hash.into()))
                .await?;
            Ok::<_, anyhow::Error>((address, deposit))
        });
        let addresses_and_deposits = future::try_join_all(futures)
            .await
            .context("entry point should return deposits for paymasters")?;
        Ok(HashMap::from_iter(addresses_and_deposits))
    }

    async fn aggregate_signatures(
        &self,
        aggregator: Address,
        group: &AggregatorGroup<EP::UO>,
    ) -> (Address, SignatureAggregatorResult<Bytes>) {
        let Some(agg) = self
            .settings
            .chain_spec
            .get_signature_aggregator(&aggregator)
        else {
            // this should be checked prior to calling this function
            panic!("BUG: aggregator {aggregator:?} not found in chain spec");
        };

        let uos = group
            .ops_with_simulations
            .iter()
            // Mempool ops are transformed during insertion - use the original signature to aggregate
            .map(|op| op.op.clone().with_original_signature().into())
            .collect::<Vec<_>>();

        let aggregated = match agg.aggregate_signatures(uos).await {
            Ok(aggregated) => aggregated,
            Err(e) => {
                return (aggregator, Err(e));
            }
        };

        (aggregator, Ok(aggregated))
    }

    async fn process_failed_op(
        &self,
        context: &mut ProposalContext<EP::UO>,
        index: usize,
        message: String,
    ) -> anyhow::Result<()> {
        match message.get(..4).unwrap_or_default() {
            // Entrypoint error codes that we want to reject the factory for.
            // AA10 is an internal error and is ignored
            "AA13" | "AA14" | "AA15" => {
                let op_with_sim = context.get_op_at(index)?;
                let factory = op_with_sim.op.factory().context("op failed during gas estimation with factory error, but did not include a factory")?;
                info!(
                    "Rejected op because it failed during gas estimation with factory {factory:?} error {message}."
                );
                self.reject_entity(
                    context,
                    Entity::factory(factory),
                    op_with_sim
                        .simulation
                        .entity_infos
                        .factory
                        .is_some_and(|f| f.is_staked),
                )
                .await;
            }
            // In v0.6 the paymaster validates with the verification gas the account left. A
            // paymaster starved of gas can still revert with a reason, and its custom errors and
            // panics are reported the same as running out of gas, so AA33 doesn't show whether
            // the op or the paymaster is at fault. Reject only the op, with no paymaster
            // amendment or penalty.
            "AA33" if self.ep_providers.entry_point().version() == EntryPointVersion::V0_6 => {
                info!(
                    "Rejected op because it failed during gas estimation with message {message}."
                );
                self.reject_index(context, index, false).await;
                return Ok(());
            }
            // Entrypoint error codes that we want to reject the paymaster for.
            // Note: AA32 is not included as this is a time expiry error.
            "AA30" | "AA31" | "AA33" | "AA34" => {
                let op_with_sim = context.get_op_at(index)?;
                let paymaster = op_with_sim.op.paymaster().context(
                    "op failed during gas estimation with {message}, but had no paymaster",
                )?;
                info!(
                    "Rejected op because it failed during gas estimation with a paymaster {paymaster:?} error {message}."
                );
                self.reject_entity(
                    context,
                    Entity::paymaster(paymaster),
                    op_with_sim
                        .simulation
                        .entity_infos
                        .paymaster
                        .is_some_and(|p| p.is_staked),
                )
                .await;
            }
            _ => {
                info!(
                    "Rejected op because it failed during gas estimation with message {message}."
                );
                self.reject_index(context, index, true).await;
                return Ok(());
            }
        };

        Ok(())
    }

    // This function is called when a postOpRevert error is encountered during gas estimation.
    // This is due to a bug in the 0.6 entry point and needs to be handled else the bundle transaction will revert on chain.
    //
    // This function attempts to remove any offending user ops. If it can't identify the offending user ops, it will remove all user ops
    // from the bundle and from the pool.
    async fn process_post_op_revert(
        &self,
        context: &mut ProposalContext<EP::UO>,
        gas_limit: u64,
        bundle_fees: GasFees,
    ) -> BundleProposerResult<()> {
        let agg_groups = context.to_ops_per_aggregator();
        let mut op_index = 0;
        let mut futures: Vec<PostOpRevertCheck<'_>> = vec![];

        for agg_group in agg_groups {
            // For non-aggregated ops, re-simulate each op individually
            if agg_group.aggregator.is_zero() {
                for op in agg_group.user_ops {
                    futures.push(Box::pin(self.check_for_post_op_revert_single_op(
                        context.sender_eoa,
                        op,
                        op_index,
                        gas_limit,
                        bundle_fees,
                    )));
                    op_index += 1;
                }
            } else {
                // For aggregated ops, re-simulate the group
                let len = agg_group.user_ops.len();
                futures.push(Box::pin(self.check_for_post_op_revert_agg_ops(
                    context.sender_eoa,
                    agg_group,
                    op_index,
                    gas_limit,
                    bundle_fees,
                )));
                op_index += len;
            }
        }

        let results = future::join_all(futures).await;
        // A re-simulation rejected on fees alone is inconclusive: it tells us nothing
        // about which op reverted. Bail out before rejecting anything so the sender can
        // retry at a higher fee, rather than falling through to the catch-all below and
        // evicting the whole bundle.
        let mut to_remove = Vec::new();
        for result in results {
            to_remove.extend(result?);
        }
        if to_remove.is_empty() {
            // if we can't identify the offending user ops, remove all user ops from the bundle and from the pool
            error!(
                "Failed to identify offending user ops, removing all user ops from bundle and pool"
            );
            to_remove.extend(0..op_index);
        }

        // iterate in reverse so that we can remove ops without affecting the index of the next op to remove
        for index in to_remove.into_iter().rev() {
            self.emit(BuilderEvent::rejected_op(
                self.builder_tag.clone(),
                context.get_op_at(index)?.op.hash(),
                OpRejectionReason::FailedInBundle {
                    message: Arc::new("post op reverted leading to entry point revert".to_owned()),
                },
            ));
            self.reject_index(context, index, true).await;
        }

        Ok(())
    }

    async fn check_for_post_op_revert_single_op(
        &self,
        sender_eoa: Address,
        op: EP::UO,
        op_index: usize,
        gas_limit: u64,
        bundle_fees: GasFees,
    ) -> BundleProposerResult<Vec<usize>> {
        let op_hash = op.hash();
        let bundle = vec![UserOpsPerAggregator {
            aggregator: Address::ZERO,
            signature: Bytes::new(),
            user_ops: vec![op],
        }];
        let ret = self
            .ep_providers
            .entry_point()
            .call_handle_ops(
                bundle,
                sender_eoa,
                gas_limit,
                bundle_fees,
                self.settings.submission_proxy.as_ref().map(|p| p.address()),
                false,
            )
            .await;
        match ret {
            // Rejected on fees alone, so this tells us nothing about whether the op
            // reverted. Abort rather than blame an op we haven't actually tested.
            Ok(HandleOpsOut::Underpriced) => Err(BundleProposerError::SimulationUnderpriced),
            Ok(out) => {
                if let HandleOpsOut::PostOpRevert = out {
                    warn!(
                        "PostOpRevert error found, removing {:?} from bundle",
                        op_hash
                    );
                    Ok(vec![op_index])
                } else {
                    Ok(vec![])
                }
            }
            Err(e) => {
                // If we get an error here, we can't be sure if the op is the offending op or not, so we remove it to be safe
                error!("Failed to call handle ops: {e} during postOpRevert handling, removing op");
                Ok(vec![op_index])
            }
        }
    }

    async fn check_for_post_op_revert_agg_ops(
        &self,
        sender_eoa: Address,
        group: UserOpsPerAggregator<EP::UO>,
        start_index: usize,
        gas_limit: u64,
        bundle_fees: GasFees,
    ) -> BundleProposerResult<Vec<usize>> {
        let len = group.user_ops.len();
        let agg = group.aggregator;
        let bundle = vec![group];
        let ret = self
            .ep_providers
            .entry_point()
            .call_handle_ops(
                bundle,
                sender_eoa,
                gas_limit,
                bundle_fees,
                self.settings.submission_proxy.as_ref().map(|p| p.address()),
                false,
            )
            .await;
        match ret {
            // Rejected on fees alone, so this tells us nothing about whether the group
            // reverted. Abort rather than blame ops we haven't actually tested.
            Ok(HandleOpsOut::Underpriced) => Err(BundleProposerError::SimulationUnderpriced),
            Ok(out) => {
                if let HandleOpsOut::PostOpRevert = out {
                    warn!(
                        "PostOpRevert error found, removing all ops with aggregator {:?}",
                        agg
                    );
                    Ok((start_index..start_index + len).collect())
                } else {
                    Ok(vec![])
                }
            }
            Err(e) => {
                // If we get an error here, we can't be sure if the op is the offending op or not, so we remove it to be safe
                error!(
                    "Failed to call handle ops: {e} during postOpRevert handling, removing all ops from aggregator {:?}",
                    agg
                );
                Ok((start_index..start_index + len).collect())
            }
        }
    }

    fn limit_user_operations_for_simulation(
        &self,
        ops: Vec<PoolOperationWithSponsoredDAGas>,
        chain_spec: &ChainSpec,
    ) -> (Vec<PoolOperationWithSponsoredDAGas>, u128) {
        let mut gas_left = self.settings.max_bundle_gas;
        let mut ops_in_bundle = Vec::new();
        let single_op = ops.len() == 1;
        for op in ops {
            // A reservoir-mode op is bundled alone with `tx.gas = 2^24 + R`; in a bundle with
            // other ops its state would be charged inside its execution-only limits and it
            // would run out of gas onchain. The assigner gives it a single-op assignment; skip
            // it if it ever arrives with others.
            if op.op.reservoir_gas.is_some() && !single_op {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.op.uo.hash(),
                    SkipReason::ReservoirMode,
                ));
                continue;
            }

            // if the op has an aggregator, check if the aggregator is supported, if not skip
            if let Some(agg) = op.op.uo.aggregator()
                && self
                    .settings
                    .chain_spec
                    .get_signature_aggregator(&agg)
                    .is_none()
            {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.op.uo.hash(),
                    SkipReason::UnsupportedAggregator(agg),
                ));
                continue;
            }

            // Here we use optimistic gas limits for the UOs by assuming none of the paymaster UOs use postOp calls.
            // This way after simulation once we have determined if each UO actually uses a postOp call or not we can still pack a full bundle
            let gas = op
                .op
                .uo
                .bundle_computation_gas_limit_with_post_op(chain_spec, None, false);
            if gas_left < gas {
                self.emit(BuilderEvent::skipped_op(
                    self.builder_tag.clone(),
                    op.op.uo.hash(),
                    SkipReason::SimulationGasLimit,
                ));
                continue;
            }
            gas_left -= gas;
            ops_in_bundle.push(op);
        }
        (
            ops_in_bundle,
            self.settings.max_bundle_gas.saturating_sub(gas_left),
        )
    }

    fn emit(&self, event: BuilderEvent) {
        let _ = self.event_sender.send(WithEntryPoint {
            entry_point: *self.ep_providers.entry_point().address(),
            event,
        });
    }
}

// Type erasure for the bundle proposer providers
pub(crate) trait BundleProposerProvidersT: Send + Sync {
    type UO: UserOperation + From<UserOperationVariant>;
    type Simulator: Simulator<UO = Self::UO>;

    fn simulator(&self) -> &Self::Simulator;
}

pub(crate) struct BundleProposerProviders<S> {
    simulator: S,
}

impl<S> BundleProposerProviders<S> {
    pub(crate) fn new(simulator: S) -> Self {
        Self { simulator }
    }
}

impl<S> BundleProposerProvidersT for BundleProposerProviders<S>
where
    S: Simulator,
    S::UO: UserOperation + From<UserOperationVariant>,
{
    type UO = S::UO;
    type Simulator = S;

    fn simulator(&self) -> &Self::Simulator {
        &self.simulator
    }
}

#[derive(Debug)]
struct PoolOperationWithSponsoredDAGas {
    op: PoolOperation,
    sponsored_da_gas: u128,
    /// State-dependent pre-verification gas at the bundle block (0 without state gas)
    state_gas: u128,
}

/// Chain state of an EIP-7702 sender at bundle proposal time, used to
/// re-validate authorization tuples that were only checked at pool entry.
#[derive(Debug)]
struct Eip7702SenderState {
    transaction_count: u64,
    delegate: Option<Address>,
}

#[derive(Debug, Clone)]
struct OpWithSimulation<UO> {
    op: UO,
    simulation: SimulationResult,
    sponsored_da_gas: u128,
    /// State-dependent gas the bundle spends for this op (0 without state gas)
    state_gas: u128,
    /// The op's state-gas reservoir if it is in reservoir mode
    reservoir_gas: Option<u128>,
    /// The bundler sponsorship's max cost, if the op is bundler-sponsored
    sponsorship_max_cost: Option<U256>,
}

impl<UO> OpWithSimulation<UO> {
    /// `op` with its `simulation`, and the gas and sponsorship data of its pool op `po`.
    fn new(op: UO, simulation: SimulationResult, po: &PoolOperationWithSponsoredDAGas) -> Self {
        Self {
            op,
            simulation,
            sponsored_da_gas: po.sponsored_da_gas,
            state_gas: po.state_gas,
            reservoir_gas: po.op.reservoir_gas,
            sponsorship_max_cost: po
                .op
                .perms
                .bundler_sponsorship
                .as_ref()
                .map(|sponsorship| sponsorship.max_cost),
        }
    }
}

/// A struct used internally to represent the current state of a proposed bundle
/// as it goes through iterations. Contains similar data to the
/// `Vec<UserOpsPerAggregator>` that will eventually be passed to the entry
/// point, but contains extra context needed for the computation.
#[derive(Debug, Clone)]
struct ProposalContext<UO> {
    sender_eoa: Address,
    groups_by_aggregator: LinkedHashMap<Address, AggregatorGroup<UO>>,
    rejected_ops: Vec<(UO, EntityInfos)>,
    suspect_ops: Vec<(UO, EntityInfos)>,
    // This is a BTreeMap so that the conversion to a Vec<EntityUpdate> is deterministic, mainly for tests
    entity_updates: BTreeMap<Address, EntityUpdate>,
    bundle_expected_storage: BundleExpectedStorage,
}

#[derive(Debug, Clone)]
struct AggregatorGroup<UO> {
    ops_with_simulations: Vec<OpWithSimulation<UO>>,
    signature: Bytes,
}

impl<UO> Default for AggregatorGroup<UO> {
    fn default() -> Self {
        Self {
            ops_with_simulations: Vec::new(),
            signature: Bytes::new(),
        }
    }
}

impl<UO: UserOperation> ProposalContext<UO> {
    fn new(sender_eoa: Address) -> Self {
        Self {
            sender_eoa,
            groups_by_aggregator: LinkedHashMap::<Address, AggregatorGroup<UO>>::new(),
            rejected_ops: Vec::<(UO, EntityInfos)>::new(),
            suspect_ops: Vec::<(UO, EntityInfos)>::new(),
            entity_updates: BTreeMap::new(),
            bundle_expected_storage: BundleExpectedStorage::default(),
        }
    }

    fn is_empty(&self) -> bool {
        self.groups_by_aggregator.is_empty()
    }

    fn apply_aggregation_signature_result(
        &mut self,
        aggregator: Address,
        result: SignatureAggregatorResult<Bytes>,
    ) {
        match result {
            Ok(sig) => self.groups_by_aggregator[&aggregator].signature = sig,
            Err(error) => {
                error!(
                    "Failed to compute aggregator signature, rejecting aggregator {aggregator:?}: {error}"
                );
                self.reject_aggregator(aggregator);
            }
        }
    }

    fn get_op_at(&self, index: usize) -> anyhow::Result<&OpWithSimulation<UO>> {
        let mut remaining_i = index;
        for group in self.groups_by_aggregator.values() {
            if remaining_i < group.ops_with_simulations.len() {
                return Ok(&group.ops_with_simulations[remaining_i]);
            }
            remaining_i -= group.ops_with_simulations.len();
        }
        anyhow::bail!("op at {index} out of bounds")
    }

    fn get_op_index(&self, hash: B256) -> Option<usize> {
        self.iter_ops_with_simulations()
            .position(|op| op.op.hash() == *hash)
    }

    fn reject_all(&mut self) {
        for _ in 0..self.iter_ops_with_simulations().count() {
            let _ = self.reject_index(0, true);
        }
    }

    fn mark_all_suspect(&mut self) {
        for _ in 0..self.iter_ops_with_simulations().count() {
            let _ = self.mark_suspect_index(0);
        }
    }

    /// Returns the address of the op's aggregator if the aggregator's signature
    /// may need to be recomputed.
    #[must_use = "rejected op but did not update aggregator signatures"]
    fn reject_index(&mut self, i: usize, paymaster_amendment: bool) -> Option<Address> {
        let mut remaining_i = i;
        let mut found_aggregator: Option<Address> = None;
        for (&aggregator, group) in &mut self.groups_by_aggregator {
            if remaining_i < group.ops_with_simulations.len() {
                let rejected = group.ops_with_simulations.remove(remaining_i);
                self.reject_op(rejected, paymaster_amendment);
                found_aggregator = Some(aggregator);
                break;
            }
            remaining_i -= group.ops_with_simulations.len();
        }
        let Some(found_aggregator) = found_aggregator else {
            error!(
                "The entry point indicated a failed op at index {i}, but the bundle size is only {}",
                i - remaining_i
            );
            return None;
        };
        // If we just removed the last op from a group, delete that group.
        // Otherwise, the signature is invalidated and we need to recompute it.
        if self.groups_by_aggregator[&found_aggregator]
            .ops_with_simulations
            .is_empty()
        {
            self.groups_by_aggregator.remove(&found_aggregator);
            None
        } else {
            Some(found_aggregator)
        }
    }

    /// Same as `reject_index`, but marks the op suspect instead of rejecting
    /// it outright.
    #[must_use = "marked op suspect but did not update aggregator signatures"]
    fn mark_suspect_index(&mut self, i: usize) -> Option<Address> {
        let mut remaining_i = i;
        let mut found_aggregator: Option<Address> = None;
        for (&aggregator, group) in &mut self.groups_by_aggregator {
            if remaining_i < group.ops_with_simulations.len() {
                let suspect = group.ops_with_simulations.remove(remaining_i);
                self.mark_op_suspect(suspect);
                found_aggregator = Some(aggregator);
                break;
            }
            remaining_i -= group.ops_with_simulations.len();
        }
        let Some(found_aggregator) = found_aggregator else {
            error!(
                "The entry point indicated a failed op at index {i}, but the bundle size is only {}",
                i - remaining_i
            );
            return None;
        };
        if self.groups_by_aggregator[&found_aggregator]
            .ops_with_simulations
            .is_empty()
        {
            self.groups_by_aggregator.remove(&found_aggregator);
            None
        } else {
            Some(found_aggregator)
        }
    }

    /// Returns the addresses of any aggregators whose signature may need to be recomputed.
    #[must_use = "rejected entity but did not update aggregator signatures"]
    fn reject_entity(&mut self, entity: Entity, is_staked: bool) -> Vec<Address> {
        let ret = match entity.kind {
            EntityType::Paymaster => self.reject_paymaster(entity.address),
            EntityType::Factory => self.reject_factory(entity.address),
            EntityType::Account => self.reject_sender(entity.address),
            EntityType::Aggregator => self.reject_aggregator(entity.address),
        };
        self.entity_updates.insert(
            entity.address,
            EntityUpdate {
                entity,
                update_type: if is_staked {
                    EntityUpdateType::StakedInvalidation
                } else {
                    EntityUpdateType::UnstakedInvalidation
                },
                ..Default::default()
            },
        );
        ret
    }

    fn reject_paymaster(&mut self, address: Address) -> Vec<Address> {
        self.filter_reject(false, |op| op.paymaster() == Some(address))
    }

    // In accordance with [EREP-015]/[EREP-020]/[EREP-030], responsibility for failures lies with the factory or account.
    // Paymasters should not be held accountable, so the paymaster's `opsSeen` count should be decremented accordingly.
    // Paymaster amendment is required for all other entities rejections.
    fn reject_factory(&mut self, address: Address) -> Vec<Address> {
        self.filter_reject(true, |op| op.factory() == Some(address))
    }

    fn reject_sender(&mut self, address: Address) -> Vec<Address> {
        self.filter_reject(true, |op| op.sender() == address)
    }

    fn reject_aggregator(&mut self, address: Address) -> Vec<Address> {
        self.filter_reject(true, |op| op.aggregator() == Some(address))
    }

    /// Reject all ops that match the filter, and return the addresses of any aggregators
    /// whose signature may need to be recomputed.
    fn filter_reject(
        &mut self,
        paymaster_amendment: bool,
        filter: impl Fn(&UO) -> bool,
    ) -> Vec<Address> {
        let mut changed_aggregators: Vec<Address> = vec![];
        let mut aggregators_to_remove: Vec<Address> = vec![];
        let mut new_groups = LinkedHashMap::new();
        let old_groups = mem::take(&mut self.groups_by_aggregator);

        for (aggregator, group) in old_groups {
            let group_uses_rejected_entity =
                group.ops_with_simulations.iter().any(|op| filter(&op.op));

            if group_uses_rejected_entity {
                let mut new_group = AggregatorGroup::default();
                for op in group.ops_with_simulations {
                    if !filter(&op.op) {
                        new_group.ops_with_simulations.push(op);
                    } else {
                        self.reject_op(op, paymaster_amendment);
                    }
                }
                if new_group.ops_with_simulations.is_empty() {
                    aggregators_to_remove.push(aggregator);
                } else {
                    new_groups.insert(aggregator, new_group);

                    if aggregator.is_zero() {
                        changed_aggregators.push(aggregator);
                    }
                }
            } else {
                new_groups.insert(aggregator, group);
            }
        }
        for aggregator in aggregators_to_remove {
            self.groups_by_aggregator.remove(&aggregator);
        }
        self.groups_by_aggregator = new_groups;
        changed_aggregators
    }

    fn reject_op(&mut self, rejected: OpWithSimulation<UO>, paymaster_amendment: bool) {
        if paymaster_amendment && let Some(paymaster) = rejected.op.paymaster() {
            self.add_erep_015_paymaster_amendment(paymaster, 1);
        }
        self.rejected_ops
            .push((rejected.op, rejected.simulation.entity_infos));

        // remove associated storage slots
        self.bundle_expected_storage
            .remove(&rejected.simulation.expected_storage);
    }

    fn mark_op_suspect(&mut self, suspect: OpWithSimulation<UO>) {
        self.suspect_ops
            .push((suspect.op, suspect.simulation.entity_infos));

        // remove associated storage slots
        self.bundle_expected_storage
            .remove(&suspect.simulation.expected_storage);
    }

    fn to_ops_per_aggregator(&self) -> Vec<UserOpsPerAggregator<UO>> {
        self.groups_by_aggregator
            .iter()
            .map(|(&aggregator, group)| UserOpsPerAggregator {
                user_ops: group
                    .ops_with_simulations
                    .iter()
                    .map(|op| op.op.clone())
                    .collect(),
                aggregator,
                signature: group.signature.clone(),
            })
            .collect()
    }

    fn get_bundle_transaction_size(&self, chain_spec: &ChainSpec) -> u128 {
        let bundle_overhead = self.bundle_overhead_bytes(chain_spec);
        let (ops_data_size, auth_list_count) = self
            .iter_ops_with_simulations()
            .map(|sim_op| {
                (
                    sim_op.op.abi_encoded_size() as u128,
                    sim_op.op.authorization_tuple().map_or(0, |_| 1),
                )
            })
            .fold((0u128, 0), |(acc_size, acc_count), (size, count)| {
                (acc_size + size, acc_count + count)
            });

        let bundle_data_size = (bundle_overhead + ops_data_size) as usize;
        eth::calculate_transaction_size(bundle_data_size, auth_list_count) as u128
    }

    // Get the computation gas limit in the bundle
    fn get_bundle_computation_gas_limit(&self, chain_spec: &ChainSpec) -> u128 {
        self.get_bundle_gas_limit_inner(chain_spec, false)
    }

    /// How far this bundle's computation gas may go over `max_bundle_gas`: the op's state gas
    /// when the bundle has one op, else 0.
    ///
    /// Admission and gas estimation cap an op's computation gas without its state gas, which
    /// depends on state at bundle time (the refund write that re-creates an empty deposit slot,
    /// `UserOperation::state_pre_verification_gas`). So an op bundled alone may go over the cap
    /// by its state gas, or an op they admit could be skipped by every bundle until it expires.
    /// Startup checks that the cap, plus the most state gas an op can have, fits the transaction
    /// gas limit and 2^24 with the transaction gas overhead. In a bundle of several ops, all
    /// their state gas counts.
    fn state_gas_allowed_over_cap(&self) -> u128 {
        let mut ops = self.iter_ops_with_simulations();
        match (ops.next(), ops.next()) {
            (Some(op), None) => op.state_gas,
            _ => 0,
        }
    }

    /// `tx.gas` of a reservoir-mode bundle (`2^24 + R`), if this context is exactly one
    /// reservoir-mode op
    fn reservoir_tx_gas(&self) -> Option<u128> {
        let mut ops = self.iter_ops_with_simulations();
        let op = ops.next()?;
        if ops.next().is_some() {
            return None;
        }
        op.reservoir_gas
            .map(|reservoir_gas| u128::from(TX_MAX_GAS_LIMIT) + reservoir_gas)
    }

    // Get the total gas in the bundle
    fn get_bundle_cost(&self, chain_spec: &ChainSpec, gas_price: u128) -> U256 {
        let gas = self
            .reservoir_tx_gas()
            .unwrap_or_else(|| self.get_bundle_gas_limit_inner(chain_spec, true));
        U256::from(gas) * U256::from(gas_price)
    }

    // Get the bundle gas limit
    fn get_bundle_gas_limit(&self, chain_spec: &ChainSpec) -> u128 {
        self.get_bundle_gas_limit_inner(chain_spec, chain_spec.include_da_gas_in_gas_limit)
    }

    fn bundle_overhead_bytes(&self, chain_spec: &ChainSpec) -> u128 {
        let mut bundle_overhead_bytes = BUNDLE_BYTE_OVERHEAD as u128;

        if self.groups_by_aggregator.len() == 1
            && self.groups_by_aggregator.keys().next().unwrap().is_zero()
        {
            // handleOps case
            bundle_overhead_bytes += 32
                * self
                    .groups_by_aggregator
                    .values()
                    .next()
                    .unwrap()
                    .ops_with_simulations
                    .len() as u128;
        } else {
            // handleAggregatedOps case
            for (agg, group) in &self.groups_by_aggregator {
                // Size of `UserOpsPerAggregator` (without op data and signature) is 96 bytes + 32 bytes per op
                bundle_overhead_bytes += 96 + 32 * group.ops_with_simulations.len() as u128;

                if agg.is_zero() {
                    continue;
                }
                let Some(agg) = chain_spec.get_signature_aggregator(agg) else {
                    // this should be checked prior to calling this function
                    panic!("BUG: aggregator {agg:?} not found in chain spec");
                };
                bundle_overhead_bytes += agg.costs().sig_fixed_length
                    + agg.costs().sig_variable_length * group.ops_with_simulations.len() as u128;
            }
        }

        bundle_overhead_bytes
    }

    fn get_bundle_gas_limit_inner(&self, chain_spec: &ChainSpec, include_da_gas: bool) -> u128 {
        let mut authorization_gas = 0_u128;
        let mut state_gas = 0_u128;
        let mut standard_gas_limit = 0_u128;
        let mut calldata_floor_gas_limit = 0_u128;
        let mut da_gas_limit = 0_u128;

        // Per aggregator fixed gas
        for agg in self.groups_by_aggregator.keys() {
            if agg.is_zero() {
                continue;
            }
            let Some(agg) = chain_spec.get_signature_aggregator(agg) else {
                // this should be checked prior to calling this function
                panic!("BUG: aggregator {agg:?} not found in chain spec");
            };
            standard_gas_limit = standard_gas_limit.saturating_add(agg.costs().execution_fixed_gas);

            // NOTE: this assumes that the DA cost for the aggregated signature is covered by the gas limits
            // from the UOs (on chains that have DA gas in gas limit). This is enforced during fee check phase.
        }

        for sim_op in self.iter_ops_with_simulations() {
            let op_authorization_gas = sim_op.op.authorization_gas_limit(chain_spec);
            authorization_gas = authorization_gas.saturating_add(op_authorization_gas);
            // Like authorization gas, kept outside the calldata floor comparison.
            state_gas = state_gas.saturating_add(sim_op.state_gas);

            // EIP-7623 calculations require this to be done without the EIP-7702 intrinsic gas. Its added later in the final calculation.
            standard_gas_limit = standard_gas_limit.saturating_add(
                sim_op.op.bundle_computation_gas_limit_with_post_op(
                    chain_spec,
                    None,
                    sim_op.simulation.requires_post_op,
                ) - op_authorization_gas,
            );

            calldata_floor_gas_limit = calldata_floor_gas_limit
                .saturating_add(sim_op.op.calldata_floor_gas_limit(chain_spec));

            if include_da_gas {
                // The DA part is the PVG left over after execution gas, which also pays for the
                // state gas; that is already counted above, so leave it out here.
                da_gas_limit = da_gas_limit.saturating_add(
                    sim_op
                        .op
                        .pre_verification_da_gas_limit(chain_spec, None)
                        .saturating_sub(sim_op.state_gas)
                        + sim_op.sponsored_da_gas,
                );
            }
        }

        calldata_floor_gas_limit = calldata_floor_gas_limit.saturating_add(
            self.bundle_overhead_bytes(chain_spec)
                .saturating_mul(chain_spec.calldata_floor_non_zero_byte_gas()),
        );

        // EIP-7623 maximum between standard and calldata floor
        let execution_gas_limit = standard_gas_limit.max(calldata_floor_gas_limit);

        chain_spec
            .transaction_intrinsic_gas()
            .saturating_add(authorization_gas)
            .saturating_add(state_gas)
            .saturating_add(da_gas_limit)
            .saturating_add(execution_gas_limit)
    }

    fn iter_ops_with_simulations(&self) -> impl Iterator<Item = &OpWithSimulation<UO>> + '_ {
        self.groups_by_aggregator
            .values()
            .flat_map(|group| &group.ops_with_simulations)
    }

    fn iter_ops(&self) -> impl Iterator<Item = &UO> + '_ {
        self.iter_ops_with_simulations().map(|op| &op.op)
    }

    // Go through the simulation violations for a given op and add all entity updates to pass to the mempool in entity_updates
    fn process_simulation_violations(
        &mut self,
        op: UO,
        violations: Vec<SimulationViolation>,
        entity_infos: EntityInfos,
    ) {
        self.rejected_ops.push((op, entity_infos));

        // If a staked factory or sender is present, we attribute errors to them directly.

        // In accordance with [EREP-015]/[EREP-020]/[EREP-030], responsibility for failures lies with the staked factory or account.
        // Paymasters should not be held accountable, so the paymaster's `opsSeen` count should be decremented accordingly.
        let is_staked_factory = entity_infos.factory.is_some_and(|f| f.is_staked);
        let is_staked_sender = entity_infos.sender.is_staked;
        if (is_staked_factory || is_staked_sender)
            && let Some(paymaster) = entity_infos.paymaster
        {
            self.add_erep_015_paymaster_amendment(paymaster.address(), 1)
        }

        // [EREP-020] When there is a staked factory any error in validation is attributed to it.
        if is_staked_factory {
            let factory = entity_infos.factory.unwrap();
            self.entity_updates.insert(
                factory.address(),
                EntityUpdate {
                    entity: factory.entity,
                    update_type: EntityUpdateType::StakedInvalidation,
                    value: None,
                },
            );
            return;
        }

        // [EREP-030] When there is a staked sender (without a staked factory) any error in validation is attributed to it.
        if is_staked_sender {
            self.entity_updates.insert(
                entity_infos.sender.address(),
                EntityUpdate {
                    entity: entity_infos.sender.entity,
                    update_type: EntityUpdateType::StakedInvalidation,
                    value: None,
                },
            );
            return;
        }

        // If not a staked factory or sender, attribute errors to each entity directly.
        // For a given op, there can only be a single update per entity so we don't double count the [UREP-030] throttle penalty.
        let mut paymaster_amendment_required = false;
        for violation in violations {
            match violation {
                SimulationViolation::UsedForbiddenOpcode(entity, _, _) => {
                    self.add_entity_update(entity, entity_infos)
                }
                SimulationViolation::UsedForbiddenPrecompile(entity, _, _) => {
                    self.add_entity_update(entity, entity_infos)
                }
                SimulationViolation::AccessedUndeployedContract(entity, _) => {
                    self.add_entity_update(entity, entity_infos)
                }
                SimulationViolation::InvalidStorageAccess(entity, _) => {
                    self.add_entity_update(entity, entity_infos)
                }
                SimulationViolation::CalledBannedEntryPointMethod(entity) => {
                    self.add_entity_update(entity, entity_infos)
                }
                SimulationViolation::CallHadValue(entity) => {
                    self.add_entity_update(entity, entity_infos)
                }
                SimulationViolation::NotStaked(stake_data) => {
                    self.add_entity_update(stake_data.needs_stake, entity_infos)
                }
                SimulationViolation::UnintendedRevertWithMessage(entity_type, message, address) => {
                    match (entity_type, message.get(..4).unwrap_or_default()) {
                        // do not penalize an entity for invalid account nonces or already deployed senders,
                        // which can occur without malicious intent from the sender or factory
                        (_, "AA10" | "AA25") => {}
                        // v0.6 AA33 doesn't show whether the op or the paymaster is at fault
                        // (see `process_failed_op`)
                        (EntityType::Paymaster, "AA33") => {}
                        _ => {
                            if let Some(entity_address) = address {
                                self.add_entity_update(
                                    Entity {
                                        kind: entity_type,
                                        address: entity_address,
                                    },
                                    entity_infos,
                                );
                            }
                        }
                    }
                }
                SimulationViolation::UnintendedRevert(entity_type, address) => {
                    if let Some(entity_address) = address {
                        self.add_entity_update(
                            Entity {
                                kind: entity_type,
                                address: entity_address,
                            },
                            entity_infos,
                        );
                    }
                }
                SimulationViolation::ValidationRevert(ValidationRevert::Operation {
                    entry_point_reason,
                    ..
                }) => {
                    // [EREP-015] If user operations error derived from factory or account, paymaster opsSeen amendment is required.
                    paymaster_amendment_required |=
                        matches!(entry_point_reason.get(..3), Some("AA1" | "AA2"));
                }
                SimulationViolation::OutOfGas(entity) => {
                    self.add_entity_update(entity, entity_infos)
                }
                _ => continue,
            }
        }

        if paymaster_amendment_required && let Some(paymaster) = entity_infos.paymaster {
            self.add_erep_015_paymaster_amendment(paymaster.address(), 1)
        }
    }

    // Add an entity update for the entity
    fn add_entity_update(&mut self, entity: Entity, entity_infos: EntityInfos) {
        let entity_update = EntityUpdate {
            entity,
            update_type: ProposalContext::<UO>::get_entity_update_type(entity.kind, entity_infos),
            value: None,
        };
        self.entity_updates.insert(entity.address, entity_update);
    }

    // For a given entity that has caused a revert during simulation, determine if the entity was staked or not.
    // If it is staked, we push a StakedInvalidation entity update to enforce [SREP-050]
    // If it is not staked, we push an UnstakedInvalidation entity update to enforce [UREP-030]
    fn get_entity_update_type(
        entity_type: EntityType,
        entity_infos: EntityInfos,
    ) -> EntityUpdateType {
        match entity_type {
            EntityType::Account => {
                if entity_infos.sender.is_staked {
                    EntityUpdateType::StakedInvalidation
                } else {
                    EntityUpdateType::UnstakedInvalidation
                }
            }
            EntityType::Paymaster => {
                if let Some(paymaster) = entity_infos.paymaster {
                    if paymaster.is_staked {
                        EntityUpdateType::StakedInvalidation
                    } else {
                        EntityUpdateType::UnstakedInvalidation
                    }
                } else {
                    EntityUpdateType::StakedInvalidation
                }
            }
            EntityType::Factory => {
                if let Some(factory) = entity_infos.factory {
                    if factory.is_staked {
                        EntityUpdateType::StakedInvalidation
                    } else {
                        EntityUpdateType::UnstakedInvalidation
                    }
                } else {
                    EntityUpdateType::StakedInvalidation
                }
            }
            EntityType::Aggregator => {
                if let Some(aggregator) = entity_infos.aggregator {
                    if aggregator.is_staked {
                        EntityUpdateType::StakedInvalidation
                    } else {
                        EntityUpdateType::UnstakedInvalidation
                    }
                } else {
                    EntityUpdateType::StakedInvalidation
                }
            }
        }
    }

    fn add_erep_015_paymaster_amendment(&mut self, address: Address, to_add: u64) {
        // Insert to entity_updates if entry is vacant, otherwise increment the value (precisely EntityUpdate.value)
        self.entity_updates
            .entry(address)
            .and_modify(|e| {
                if let Some(value) = &mut e.value {
                    *value += to_add;
                }
            })
            .or_insert_with(|| EntityUpdate {
                entity: Entity {
                    kind: EntityType::Paymaster,
                    address,
                },
                update_type: EntityUpdateType::PaymasterOpsSeenDecrement,
                value: Some(1),
            });
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use alloy_primitives::{Address, B256, utils::parse_units};
    use alloy_sol_types::{SolError, SolValue};
    use anyhow::anyhow;
    use rundler_provider::{
        BlockId, DepositInfo, MockDAGasOracleSync, MockEntryPointV0_6, MockEvmProvider,
        MockFeeEstimator, ProvidersWithEntryPoint,
    };
    use rundler_sim::MockSimulator;
    use rundler_types::{
        AuthorityState, BundlerSponsorship, EntityInfo, UserOperation as UserOperationTrait,
        UserOperationPermissions, ValidTimeRange,
        aggregator::{
            AggregatorCosts, MockSignatureAggregator, SignatureAggregator, SignatureAggregatorError,
        },
        chain::{ContractRegistry, ForkActivation},
        da::BedrockDAGasBlockData,
        pool::SimulationViolation,
        proxy::MockSubmissionProxy,
        v0_6::{UserOperation, UserOperationBuilder, UserOperationRequiredFields},
        v0_7::{
            UserOperationBuilder as UserOperationBuilderV0_7,
            UserOperationRequiredFields as UserOperationRequiredFieldsV0_7,
        },
    };

    use super::*;
    use crate::emit::BuilderEventKind;

    #[tokio::test]
    async fn test_singleton_valid_bundle() {
        let op = op_from_required(UserOperationRequiredFields {
            pre_verification_gas: DEFAULT_PVG,
            verification_gas_limit: 10000,
            call_gas_limit: 100000,
            ..Default::default()
        });

        let bundle = simple_make_bundle(vec![MockOp {
            op: op.clone(),
            simulation_result: Box::new(|| Ok(SimulationResult::default())),
            perms: UserOperationPermissions::default(),
            reservoir_gas: None,
        }])
        .await;

        let cs = ChainSpec::default();

        let expected_gas: u64 = math::increase_by_percent(
            op.bundle_gas_limit(&cs, Some(1)),
            BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT,
        )
        .try_into()
        .unwrap();

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op],
                ..Default::default()
            }]
        );

        assert_eq!(bundle.gas_estimate, expected_gas);
    }

    #[tokio::test]
    async fn test_transaction_size_limit_enforcement() {
        let large_call_data = vec![0u8; 200000];
        let op = op_from_required(UserOperationRequiredFields {
            call_data: large_call_data.into(),
            pre_verification_gas: DEFAULT_PVG,
            verification_gas_limit: 10000,
            call_gas_limit: 100000,
            ..Default::default()
        });

        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            Some(1000), // Set max transaction size to 1000 bytes
        )
        .await;

        // The operation should be skipped due to transaction size limit
        assert!(bundle.ops_per_aggregator.is_empty());
        assert!(bundle.rejected_ops.is_empty());
    }

    #[tokio::test]
    async fn test_rejects_on_violation() {
        let op = default_op();
        let bundle = simple_make_bundle(vec![MockOp {
            op: op.clone(),
            simulation_result: Box::new(|| {
                Err(SimulationError {
                    violation_error: ViolationError::Violations(vec![]),
                    entity_infos: None,
                })
            }),
            perms: UserOperationPermissions::default(),
            reservoir_gas: None,
        }])
        .await;
        assert!(bundle.ops_per_aggregator.is_empty());
        assert_eq!(bundle.rejected_ops, vec![op]);
    }

    #[tokio::test]
    async fn test_drops_but_not_rejects_on_simulation_failure() {
        let op = default_op();
        let bundle = simple_make_bundle(vec![MockOp {
            op: op.clone(),
            simulation_result: Box::new(|| {
                Err(SimulationError {
                    violation_error: ViolationError::Other(anyhow!("simulation failed")),
                    entity_infos: None,
                })
            }),
            perms: UserOperationPermissions::default(),
            reservoir_gas: None,
        }])
        .await;
        assert!(bundle.ops_per_aggregator.is_empty());
        assert!(bundle.rejected_ops.is_empty());
    }

    #[tokio::test]
    async fn test_rejects_on_signature_failure() {
        let op = default_op();
        let bundle = simple_make_bundle(vec![MockOp {
            op: op.clone(),
            simulation_result: Box::new(|| {
                Err(SimulationError {
                    violation_error: ViolationError::Violations(vec![
                        SimulationViolation::InvalidSignature,
                    ]),
                    entity_infos: None,
                })
            }),
            perms: UserOperationPermissions::default(),
            reservoir_gas: None,
        }])
        .await;
        assert!(bundle.ops_per_aggregator.is_empty());
        assert_eq!(bundle.rejected_ops, vec![op]);
    }

    #[tokio::test]
    async fn test_rejects_on_invalid_time_range() {
        let invalid_time_ranges = [
            ValidTimeRange::new(Timestamp::now() + Duration::from_secs(3600), Timestamp::MAX),
            ValidTimeRange::new(Timestamp::MIN, Timestamp::now() + Duration::from_secs(5)),
        ];
        for time_range in invalid_time_ranges {
            let op = default_op();
            let bundle = simple_make_bundle(vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(move || {
                    Ok(SimulationResult {
                        valid_time_range: time_range,
                        ..Default::default()
                    })
                }),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }])
            .await;
            assert!(bundle.ops_per_aggregator.is_empty());
            assert_eq!(bundle.rejected_ops, vec![op]);
        }
    }

    #[tokio::test]
    async fn test_skips_but_not_rejects_op_not_yet_valid_at_block_timestamp() {
        let block_timestamp = Timestamp::now() - Duration::from_secs(10);
        let before = block_timestamp - Duration::from_secs(1);
        let after = block_timestamp + Duration::from_secs(5);
        // v0.8 and later reject an op whose `validAfter` equals the block timestamp.
        for (entry_point_version, valid_after, included) in [
            (EntryPointVersion::V0_6, after, false),
            (EntryPointVersion::V0_6, block_timestamp, true),
            (EntryPointVersion::V0_7, block_timestamp, true),
            (EntryPointVersion::V0_8, after, false),
            (EntryPointVersion::V0_8, block_timestamp, false),
            (EntryPointVersion::V0_8, before, true),
            (EntryPointVersion::V0_9, block_timestamp, false),
            (EntryPointVersion::V0_9, before, true),
        ] {
            let op = default_op();
            let bundle = mock_make_bundle_at(
                vec![MockOp {
                    op: op.clone(),
                    simulation_result: Box::new(move || {
                        Ok(SimulationResult {
                            valid_time_range: ValidTimeRange::new(valid_after, Timestamp::MAX),
                            ..Default::default()
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                }],
                vec![],
                vec![HandleOpsOut::Success],
                vec![],
                0,
                0,
                false,
                ExpectedStorage::default(),
                false,
                vec![],
                None,
                U256::MAX,
                None,
                vec![],
                entry_point_version,
                ForkActivation::Never,
                block_timestamp.seconds_since_epoch(),
                None,
                vec![],
            )
            .await
            .expect("should make a bundle");
            assert!(
                bundle.rejected_ops.is_empty(),
                "{entry_point_version:?} rejected an op"
            );
            if included {
                assert_eq!(
                    bundle.ops_per_aggregator,
                    vec![UserOpsPerAggregator {
                        user_ops: vec![op],
                        ..Default::default()
                    }],
                    "{entry_point_version:?} should bundle the op"
                );
            } else {
                assert!(
                    bundle.ops_per_aggregator.is_empty(),
                    "{entry_point_version:?} should skip the op"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_skips_but_not_rejects_op_accessing_another_sender() {
        let op1 = op_with_sender(address(1));
        let op2 = op_with_sender(address(2));
        let mut op1_storage = ExpectedStorage::default();
        op1_storage.insert(address(10), U256::ZERO, U256::from(1));
        let bundle = simple_make_bundle(vec![
            MockOp {
                op: op1,
                simulation_result: Box::new(move || {
                    Ok(SimulationResult {
                        accessed_addresses: [address(1), address(2)].into(),
                        expected_storage: op1_storage.clone(),
                        ..Default::default()
                    })
                }),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            },
            MockOp {
                op: op2.clone(),
                simulation_result: Box::new(|| {
                    Ok(SimulationResult {
                        accessed_addresses: [address(2)].into(),
                        ..Default::default()
                    })
                }),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            },
        ])
        .await;
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op2],
                ..Default::default()
            }]
        );
        assert!(bundle.rejected_ops.is_empty());
        assert_eq!(bundle.expected_storage.num_slots(), 0);
    }

    /// A reservoir-mode op offered alongside other ops is skipped (and kept in the pool), never
    /// put in a metered bundle where it would run out of gas onchain.
    #[tokio::test]
    async fn test_skips_reservoir_mode_op() {
        let op1 = op_with_sender_and_fees(address(1), 2050, 50, DEFAULT_PVG);
        let op2 = op_with_sender_and_fees(address(2), 2050, 50, DEFAULT_PVG);
        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: Some(37_882_800),
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            1000,
            50,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op2],
                ..Default::default()
            }],
        );
        assert!(bundle.rejected_ops.is_empty());
    }

    /// The `eth_simulateV1` result a reservoir-mode bundle's pre-submit simulation gets
    struct ReservoirSimulation {
        /// The bundle's `tx.gas` the simulation must be asked for
        tx_gas: u128,
        /// `handleOps` reverts with this data, if set
        revert_data: Option<Bytes>,
        gas_used: u64,
        op_success: bool,
        /// The op's `actualGasUsed`
        charged: u128,
        /// The gas price the op is charged at (`actualGasCost = actualGasUsed × this`): zero
        /// for a bundler-sponsored op
        cost_per_gas: u128,
        /// Whether the `ReservoirProbe` call in the same request finds a reservoir
        reservoir_found: bool,
        /// The probe's gas used, which the node takes from its `rpc.gascap` before the bundle
        probe_gas_used: u64,
        /// Whether the chain spec sets `bundle_simulation_omit_gas_fees`, so the simulation is at
        /// a gas price of 0
        omit_gas_fees: bool,
        /// An error the node returns for the request instead of running it, if set
        rpc_error: Option<(i64, &'static str)>,
    }

    impl ReservoirSimulation {
        fn passing(tx_gas: u128) -> Self {
            Self {
                tx_gas,
                revert_data: None,
                gas_used: 37_889_187,
                op_success: true,
                charged: 37_984_630,
                cost_per_gas: 50,
                reservoir_found: true,
                probe_gas_used: 28_301,
                omit_gas_fees: false,
                rpc_error: None,
            }
        }

        fn response(&self, entry_point: Address) -> serde_json::Value {
            let call = match &self.revert_data {
                Some(revert_data) => serde_json::json!({
                    "status": "0x0",
                    "returnData": revert_data,
                    "gasUsed": format!("{:#x}", self.gas_used),
                }),
                None => serde_json::json!({
                    "status": "0x1",
                    "returnData": "0x",
                    "gasUsed": format!("{:#x}", self.gas_used),
                    "logs": [{
                        "address": entry_point,
                        "topics": [UserOperationEvent::SIGNATURE_HASH, B256::ZERO, B256::ZERO, B256::ZERO],
                        "data": Bytes::from(
                            (
                                U256::ZERO,
                                self.op_success,
                                U256::from(self.charged * self.cost_per_gas),
                                U256::from(self.charged),
                            )
                                .abi_encode_params(),
                        ),
                    }],
                }),
            };
            let probe = serde_json::json!({
                "status": "0x1",
                "returnData": Bytes::from(<rundler_contracts::v0_7::ReservoirProbe::probeCall
                    as alloy_sol_types::SolCall>::abi_encode_returns(
                    &self.reservoir_found
                )),
                "gasUsed": format!("{:#x}", self.probe_gas_used),
            });
            serde_json::json!([{ "calls": [probe, call] }])
        }
    }

    async fn make_reservoir_bundle(
        op: UserOperation,
        reservoir_gas: u128,
        simulation: ReservoirSimulation,
    ) -> Bundle<UserOperation> {
        make_reservoir_bundle_with_perms(
            op,
            reservoir_gas,
            simulation,
            UserOperationPermissions::default(),
        )
        .await
    }

    async fn make_reservoir_bundle_with_perms(
        op: UserOperation,
        reservoir_gas: u128,
        simulation: ReservoirSimulation,
        perms: UserOperationPermissions,
    ) -> Bundle<UserOperation> {
        try_make_reservoir_bundle(op, reservoir_gas, simulation, perms)
            .await
            .unwrap()
    }

    async fn try_make_reservoir_bundle(
        op: UserOperation,
        reservoir_gas: u128,
        simulation: ReservoirSimulation,
        perms: UserOperationPermissions,
    ) -> BundleProposerResult<Bundle<UserOperation>> {
        mock_make_bundle_at(
            vec![MockOp {
                op,
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms,
                reservoir_gas: Some(reservoir_gas),
            }],
            vec![],
            vec![],
            vec![],
            1000,
            50,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            EntryPointVersion::V0_6,
            ForkActivation::Never,
            0,
            Some(simulation),
            vec![],
        )
        .await
    }

    const RESERVOIR: u128 = 37_882_800;

    fn reservoir_op() -> UserOperation {
        op_with_sender_and_fees(address(1), 2050, 50, DEFAULT_PVG + RESERVOIR)
    }

    fn reservoir_tx_gas() -> u128 {
        u128::from(TX_MAX_GAS_LIMIT) + RESERVOIR
    }

    /// A reservoir-mode op alone gets `tx.gas = 2^24 + R` exactly (no overhead multiplier), and
    /// is simulated at that gas with `eth_simulateV1`.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_gas_limit() {
        let op = reservoir_op();
        let bundle = make_reservoir_bundle(
            op.clone(),
            RESERVOIR,
            ReservoirSimulation::passing(reservoir_tx_gas()),
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op],
                ..Default::default()
            }],
        );
        assert_eq!(u128::from(bundle.gas_estimate), reservoir_tx_gas());
    }

    /// A v0.6 reservoir-mode op whose paymaster returns a postOp context when revalidated is
    /// rejected: v0.6 does not support one in reservoir mode.
    #[tokio::test]
    async fn test_reservoir_mode_post_op_rejected() {
        let op = reservoir_op();
        let bundle = mock_make_bundle_at(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| {
                    Ok(SimulationResult {
                        requires_post_op: true,
                        ..Default::default()
                    })
                }),
                perms: UserOperationPermissions::default(),
                reservoir_gas: Some(RESERVOIR),
            }],
            vec![],
            vec![],
            vec![],
            1000,
            50,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            EntryPointVersion::V0_6,
            ForkActivation::Never,
            0,
            // rejected before a bundle is simulated
            None,
            vec![],
        )
        .await
        .unwrap();

        assert!(bundle.ops_per_aggregator.is_empty());
        assert_eq!(bundle.rejected_ops, vec![op]);
    }

    /// The node gives the simulation no reservoir (the probe finds none): the op would run out
    /// of gas for a reason it will not have onchain, so the bundle fails without judging it,
    /// and is retried.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_without_simulation_reservoir() {
        let result = try_make_reservoir_bundle(
            reservoir_op(),
            RESERVOIR,
            ReservoirSimulation {
                reservoir_found: false,
                // what the op would get without a reservoir: out of gas, charged less than used
                op_success: false,
                charged: 37_000_000,
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
            UserOperationPermissions::default(),
        )
        .await;

        let error = result.expect_err("no reservoir should fail the bundle");
        assert!(
            error.to_string().contains("no state-gas reservoir")
                || format!("{error:#}").contains("no state-gas reservoir"),
            "unexpected error: {error:#}"
        );
    }

    /// The probe used more than its headroom, so the bundle may have been simulated with less gas
    /// than it will have: the bundle attempt fails, and the op is not judged.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_probe_over_headroom() {
        let result = try_make_reservoir_bundle(
            reservoir_op(),
            RESERVOIR,
            ReservoirSimulation {
                probe_gas_used: rundler_provider::RESERVOIR_PROBE_GAS_HEADROOM + 1,
                // what the op might get with its gas lowered: out of gas, charged less than used
                op_success: false,
                charged: 37_000_000,
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
            UserOperationPermissions::default(),
        )
        .await;

        let error = result.expect_err("a probe over its headroom should fail the bundle");
        assert!(
            format!("{error:#}").contains("above its headroom"),
            "unexpected error: {error:#}"
        );
    }

    /// The node rejects the simulation before running it, as the bundle's fee cap is below its
    /// base fee for the next block: as for a normal bundle's validation call, the bundle fails
    /// with `SimulationUnderpriced`, so it is retried, and the op is not judged.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_underpriced_simulation() {
        let result = try_make_reservoir_bundle(
            reservoir_op(),
            RESERVOIR,
            ReservoirSimulation {
                rpc_error: Some((-38012, "max fee per gas less than block base fee")),
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
            UserOperationPermissions::default(),
        )
        .await;

        assert!(
            matches!(result, Err(BundleProposerError::SimulationUnderpriced)),
            "expected SimulationUnderpriced, got {result:?}"
        );
    }

    /// The node rejects the simulation before running it, as the sender cannot pay for the
    /// bundle's gas at its fee cap: handled as the transaction's submission would be, and the op
    /// is not judged.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_simulation_insufficient_funds() {
        let result = try_make_reservoir_bundle(
            reservoir_op(),
            RESERVOIR,
            ReservoirSimulation {
                rpc_error: Some((
                    -38014,
                    "insufficient funds for gas * price + value: have 0 want 1",
                )),
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
            UserOperationPermissions::default(),
        )
        .await;

        assert!(
            matches!(result, Err(BundleProposerError::InsufficientFunds)),
            "expected InsufficientFunds, got {result:?}"
        );
    }

    /// Any other error from the node fails the bundle attempt, which is retried, without
    /// judging the op.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_simulation_error() {
        let result = try_make_reservoir_bundle(
            reservoir_op(),
            RESERVOIR,
            ReservoirSimulation {
                rpc_error: Some((-32000, "header not found")),
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
            UserOperationPermissions::default(),
        )
        .await;

        let error = result.expect_err("a node error should fail the bundle attempt");
        assert!(
            matches!(error, BundleProposerError::Other(_)),
            "unexpected error: {error:?}"
        );
        assert!(
            format!("{error:#}").contains("should simulate the reservoir-mode bundle"),
            "unexpected error: {error:#}"
        );
    }

    /// On a chain with `bundle_simulation_omit_gas_fees`, the simulation is at a gas price of 0,
    /// as the normal bundle's validation call is (the mock checks the request).
    #[tokio::test]
    async fn test_reservoir_mode_bundle_simulation_omits_gas_fees() {
        let op = reservoir_op();
        let bundle = make_reservoir_bundle(
            op.clone(),
            RESERVOIR,
            ReservoirSimulation {
                omit_gas_fees: true,
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
        )
        .await;

        assert_eq!(bundle.ops_per_aggregator[0].user_ops, vec![op]);
        assert!(bundle.rejected_ops.is_empty());
    }

    /// `handleOps` reverts in the simulation with a `FailedOp`: the op is rejected.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_simulation_failed_op() {
        let op = reservoir_op();
        let revert_data = rundler_contracts::v0_6::IEntryPoint::FailedOp {
            opIndex: U256::ZERO,
            reason: "AA23 reverted".to_string(),
        }
        .abi_encode();
        let bundle = make_reservoir_bundle(
            op.clone(),
            RESERVOIR,
            ReservoirSimulation {
                revert_data: Some(revert_data.into()),
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
        )
        .await;

        assert!(bundle.ops_per_aggregator.is_empty());
        assert_eq!(bundle.rejected_ops, vec![op]);
    }

    /// The op would be charged less than the bundle's gas used (the bundler's loss): rejected.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_charge_below_gas_used() {
        let op = reservoir_op();
        let bundle = make_reservoir_bundle(
            op.clone(),
            RESERVOIR,
            ReservoirSimulation {
                charged: 37_000_000,
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
        )
        .await;

        assert!(bundle.ops_per_aggregator.is_empty());
        assert_eq!(bundle.rejected_ops, vec![op]);
    }

    fn sponsored_perms(max_cost: U256) -> UserOperationPermissions {
        UserOperationPermissions {
            bundler_sponsorship: Some(BundlerSponsorship {
                max_cost,
                valid_until: u64::MAX,
            }),
            ..Default::default()
        }
    }

    /// The bundle's gas price in `make_reservoir_bundle` (base fee 1000, priority fee 50)
    const RESERVOIR_BUNDLE_GAS_PRICE: u128 = 1050;

    /// A bundler-sponsored reservoir-mode op is charged nothing, so its charge is always below
    /// the bundle's gas used: still sent, as the bundler pays within the sponsorship's max cost.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_sponsored_op_not_held_to_charge() {
        let op = op_with_sender_and_fees(address(1), 0, 0, 0);
        let bundle = make_reservoir_bundle_with_perms(
            op.clone(),
            RESERVOIR,
            ReservoirSimulation {
                charged: 37_000_000,
                cost_per_gas: 0,
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
            sponsored_perms(U256::MAX),
        )
        .await;

        assert_eq!(bundle.ops_per_aggregator[0].user_ops, vec![op]);
        assert!(bundle.rejected_ops.is_empty());
    }

    /// A sponsored op whose execution fails is rejected, unlike a paying op: the bundler would
    /// pay for the failed transaction.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_rejects_failing_sponsored_op() {
        let op = op_with_sender_and_fees(address(1), 0, 0, 0);
        let bundle = make_reservoir_bundle_with_perms(
            op.clone(),
            RESERVOIR,
            ReservoirSimulation {
                op_success: false,
                cost_per_gas: 0,
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
            sponsored_perms(U256::MAX),
        )
        .await;

        assert!(bundle.ops_per_aggregator.is_empty());
        assert_eq!(bundle.rejected_ops, vec![op]);
    }

    /// A sponsored op is held to its max cost at the gas the simulation used and the bundle's
    /// gas price, which here is more than its limits plus its reservoir.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_sponsored_op_held_to_max_cost() {
        let gas_used = 40_000_000;
        let cost = U256::from(gas_used) * U256::from(RESERVOIR_BUNDLE_GAS_PRICE);
        for (max_cost, sent) in [(cost, true), (cost - U256::from(1), false)] {
            let op = op_with_sender_and_fees(address(1), 0, 0, 0);
            let bundle = make_reservoir_bundle_with_perms(
                op.clone(),
                RESERVOIR,
                ReservoirSimulation {
                    gas_used,
                    cost_per_gas: 0,
                    ..ReservoirSimulation::passing(reservoir_tx_gas())
                },
                sponsored_perms(max_cost),
            )
            .await;

            if sent {
                assert_eq!(bundle.ops_per_aggregator[0].user_ops, vec![op]);
                assert!(bundle.rejected_ops.is_empty());
            } else {
                assert!(bundle.ops_per_aggregator.is_empty());
                assert_eq!(bundle.rejected_ops, vec![op]);
            }
        }
    }

    /// A paying op charged nothing (a zero priority fee, on a chain whose simulation omits fees
    /// at a base fee of 0) is still held to its charge: the exemption is for sponsorship, not for
    /// a zero cost.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_zero_cost_paying_op_held_to_charge() {
        let op = reservoir_op();
        let bundle = make_reservoir_bundle(
            op.clone(),
            RESERVOIR,
            ReservoirSimulation {
                charged: 37_000_000,
                cost_per_gas: 0,
                omit_gas_fees: true,
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
        )
        .await;

        assert!(bundle.ops_per_aggregator.is_empty());
        assert_eq!(bundle.rejected_ops, vec![op]);
    }

    /// The op's execution fails in the simulation, but it is charged in full: still sent, as in a
    /// normal bundle.
    #[tokio::test]
    async fn test_reservoir_mode_bundle_sends_op_whose_execution_fails() {
        let op = reservoir_op();
        let bundle = make_reservoir_bundle(
            op.clone(),
            RESERVOIR,
            ReservoirSimulation {
                op_success: false,
                ..ReservoirSimulation::passing(reservoir_tx_gas())
            },
        )
        .await;

        assert_eq!(bundle.ops_per_aggregator[0].user_ops, vec![op]);
        assert!(bundle.rejected_ops.is_empty());
    }

    /// A reservoir-mode op whose PVG no longer covers its reservoir is skipped, not bundled.
    #[tokio::test]
    async fn test_reservoir_mode_op_skipped_if_pvg_does_not_cover_reservoir() {
        // the PVG covers the reservoir but not the metered requirement on top of it
        let op = op_with_sender_and_fees(address(1), 2050, 50, RESERVOIR);
        let result = mock_make_bundle_allow_error(
            vec![MockOp {
                op,
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: Some(RESERVOIR),
            }],
            vec![],
            vec![],
            vec![],
            1000,
            50,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            EntryPointVersion::V0_6,
        )
        .await;
        assert!(matches!(
            result,
            Err(BundleProposerError::NoOperationsAfterFeeFilter)
        ));
    }

    #[tokio::test]
    async fn test_skips_but_not_rejects_op_with_too_low_max_priority_fee() {
        // With 10% required overhead on priority fee, op1 should be excluded
        // but op2 accepted.
        let base_fee = 1000;
        let max_priority_fee_per_gas = 50;
        let op1 = op_with_sender_and_fees(address(1), 2049, 49, DEFAULT_PVG);
        let op2 = op_with_sender_and_fees(address(2), 2050, 50, DEFAULT_PVG);
        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            base_fee,
            max_priority_fee_per_gas,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op2],
                ..Default::default()
            }],
        );
        assert!(bundle.rejected_ops.is_empty());
    }

    #[tokio::test]
    async fn test_skips_but_not_rejects_op_with_too_low_max_fee_per_gas() {
        let base_fee = 1000;
        let max_priority_fee_per_gas = 50;
        let op1 = op_with_sender_and_fees(address(1), 1049, 49, DEFAULT_PVG);
        let op2 = op_with_sender_and_fees(address(2), 1050, 50, DEFAULT_PVG);
        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            base_fee,
            max_priority_fee_per_gas,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;
        assert_eq!(
            bundle.gas_fees,
            GasFees {
                max_fee_per_gas: 1050,
                max_priority_fee_per_gas: 50,
            }
        );
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op2],
                ..Default::default()
            }],
        );
        assert!(bundle.rejected_ops.is_empty());
    }

    #[tokio::test]
    async fn test_skips_but_not_rejects_op_with_too_low_pvg() {
        let base_fee = 1000;
        let max_priority_fee_per_gas = 50;
        // Should be skipped but not rejected
        let op1 = op_with_sender_and_fees(address(1), 1054, 55, 0);
        // Should be included
        let op2 = op_with_sender_and_fees(address(2), 1055, 55, DEFAULT_PVG);

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            base_fee,
            max_priority_fee_per_gas,
            false,
            ExpectedStorage::default(),
            true,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;
        assert_eq!(
            bundle.gas_fees,
            GasFees {
                max_fee_per_gas: 1050,
                max_priority_fee_per_gas: 50,
            }
        );
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op2],
                ..Default::default()
            }],
        );
        assert!(bundle.rejected_ops.is_empty());
    }

    #[tokio::test]
    async fn test_aggregators() {
        // One op with no aggregator, two from aggregator A, and one from
        // aggregator B.
        let aggregator_a_address = address(10);
        let aggregator_b_address = address(11);
        let unaggregated_op = op_with_sender(address(1));
        let aggregated_op_a1 =
            op_with_sender_aggregator(address(2), aggregator_a_address, Bytes::new());
        let aggregated_op_a2 =
            op_with_sender_aggregator(address(3), aggregator_a_address, Bytes::new());
        let aggregated_op_b =
            op_with_sender_aggregator(address(4), aggregator_b_address, Bytes::new());
        let aggregator_a_signature = 101;
        let aggregator_b_signature = 102;

        let agg_a = mock_signature_aggregator(aggregator_a_address, bytes(aggregator_a_signature));
        let agg_b = mock_signature_aggregator(aggregator_b_address, bytes(aggregator_b_signature));

        let mut bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: unaggregated_op.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: aggregated_op_a1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: aggregated_op_a2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: aggregated_op_b.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![
                MockAggregator {
                    address: aggregator_a_address,
                    signature: Box::new(move || Ok(Some(bytes(aggregator_a_signature)))),
                },
                MockAggregator {
                    address: aggregator_b_address,
                    signature: Box::new(move || Ok(Some(bytes(aggregator_b_signature)))),
                },
            ],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![agg_a, agg_b],
            None,
            U256::MAX,
            None,
        )
        .await;
        // Ops should be grouped by aggregator. Further, the `signature` field
        // of each op with an aggregator should be empty.

        bundle
            .ops_per_aggregator
            .sort_by(|a, b| a.aggregator.cmp(&b.aggregator));

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![
                UserOpsPerAggregator {
                    user_ops: vec![unaggregated_op],
                    ..Default::default()
                },
                UserOpsPerAggregator {
                    user_ops: vec![aggregated_op_a1, aggregated_op_a2,],
                    aggregator: aggregator_a_address,
                    signature: bytes(aggregator_a_signature)
                },
                UserOpsPerAggregator {
                    user_ops: vec![aggregated_op_b],
                    aggregator: aggregator_b_address,
                    signature: bytes(aggregator_b_signature)
                },
            ],
        );
    }

    #[tokio::test]
    async fn test_reject_aggregator() {
        // One op with no aggregator, two from aggregator A, and one from
        // aggregator B.
        let aggregator_a_address = address(10);
        let aggregator_b_address = address(11);
        let unaggregated_op = op_with_sender(address(1));
        let aggregated_op_a1 =
            op_with_sender_aggregator(address(2), aggregator_a_address, Bytes::new());
        let aggregated_op_a2 =
            op_with_sender_aggregator(address(3), aggregator_a_address, Bytes::new());
        let aggregated_op_b =
            op_with_sender_aggregator(address(4), aggregator_b_address, Bytes::new());

        let aggregator_a_signature = 101;
        let aggregator_b_signature = 102;

        let agg_a = mock_signature_aggregator(aggregator_a_address, bytes(aggregator_a_signature));

        // Aggregator B fails validation and should be rejected with its ops
        let mut agg_b = MockSignatureAggregator::default();
        agg_b.expect_address().return_const(aggregator_b_address);
        agg_b
            .expect_costs()
            .return_const(AggregatorCosts::default());
        agg_b
            .expect_aggregate_signatures()
            .returning(move |_| Err(SignatureAggregatorError::ValidationReverted(Bytes::new())));

        let mut bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: unaggregated_op.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: aggregated_op_a1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: aggregated_op_a2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: aggregated_op_b.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![
                MockAggregator {
                    address: aggregator_a_address,
                    signature: Box::new(move || Ok(Some(bytes(aggregator_a_signature)))),
                },
                MockAggregator {
                    address: aggregator_b_address,
                    signature: Box::new(move || Ok(Some(bytes(aggregator_b_signature)))),
                },
            ],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![agg_a, agg_b],
            None,
            U256::MAX,
            None,
        )
        .await;

        bundle
            .ops_per_aggregator
            .sort_by(|a, b| a.aggregator.cmp(&b.aggregator));

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![
                UserOpsPerAggregator {
                    user_ops: vec![unaggregated_op],
                    ..Default::default()
                },
                UserOpsPerAggregator {
                    user_ops: vec![aggregated_op_a1, aggregated_op_a2,],
                    aggregator: aggregator_a_address,
                    signature: bytes(aggregator_a_signature)
                },
            ],
        );

        assert_eq!(bundle.rejected_ops, vec![aggregated_op_b]);
    }

    #[tokio::test]
    async fn test_reject_entities() {
        let op1 = op_with_sender_paymaster(address(1), address(1));
        let op2 = op_with_sender_paymaster(address(2), address(1));
        let op3 = op_with_sender_paymaster(address(3), address(2));
        let op4 = op_with_sender_factory(address(4), address(3));
        let op5 = op_with_sender_factory(address(5), address(3));
        let op6 = op_with_sender_factory(address(6), address(4));
        let deposit = parse_units("1", "ether").unwrap().into();

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op3.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op4.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op5.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op6.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![
                HandleOpsOut::FailedOp(0, "AA30: reject paymaster".to_string()),
                HandleOpsOut::FailedOp(1, "AA13: reject factory".to_string()),
                HandleOpsOut::Success,
            ],
            vec![deposit, deposit, deposit],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.entity_updates,
            vec![
                EntityUpdate {
                    entity: Entity::paymaster(address(1)),
                    update_type: EntityUpdateType::UnstakedInvalidation,
                    ..Default::default()
                },
                EntityUpdate {
                    entity: Entity::factory(address(3)),
                    update_type: EntityUpdateType::UnstakedInvalidation,
                    ..Default::default()
                },
            ]
        );
        assert_eq!(bundle.rejected_ops, vec![op1, op2, op4, op5]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op3, op6],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_v0_6_aa33_rejects_only_the_failing_op() {
        for message in ["AA33 reverted (or OOG)", "AA33 reverted: not sponsored"] {
            let paymaster = address(9);
            let op1 = op_with_sender_paymaster(address(1), paymaster);
            let op2 = op_with_sender_paymaster(address(2), paymaster);
            let deposit = parse_units("1", "ether").unwrap().into();

            let bundle = mock_make_bundle(
                vec![
                    MockOp {
                        op: op1.clone(),
                        simulation_result: Box::new(|| Ok(SimulationResult::default())),
                        perms: UserOperationPermissions::default(),
                        reservoir_gas: None,
                    },
                    MockOp {
                        op: op2.clone(),
                        simulation_result: Box::new(|| Ok(SimulationResult::default())),
                        perms: UserOperationPermissions::default(),
                        reservoir_gas: None,
                    },
                ],
                vec![],
                vec![
                    HandleOpsOut::FailedOp(0, message.to_string()),
                    HandleOpsOut::Success,
                ],
                vec![deposit, deposit],
                0,
                0,
                false,
                ExpectedStorage::default(),
                false,
                vec![],
                None,
                U256::MAX,
                None,
            )
            .await;

            assert_eq!(bundle.rejected_ops, vec![op1], "{message}");
            assert_eq!(
                bundle.ops_per_aggregator,
                vec![UserOpsPerAggregator {
                    user_ops: vec![op2],
                    ..Default::default()
                }],
                "{message}"
            );
            assert!(bundle.entity_updates.is_empty(), "{message}");
        }
    }

    #[tokio::test]
    async fn test_repeated_v0_6_aa33_rejects_one_op_per_bundle_check() {
        let paymaster = address(9);
        let op1 = op_with_sender_paymaster(address(1), paymaster);
        let op2 = op_with_sender_paymaster(address(2), paymaster);
        let op3 = op_with_sender_paymaster(address(3), paymaster);
        let op4 = op_with_sender(address(4));
        let deposit = parse_units("1", "ether").unwrap().into();
        let (hash1, hash2, hash3, hash4) = (op1.hash(), op2.hash(), op3.hash(), op4.hash());

        let bundle = mock_make_bundle_at(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op3.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op4.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            // op1 passed validation in the bundle, so each check fails at the next op of the
            // same paymaster
            vec![
                HandleOpsOut::FailedOp(1, "AA33 reverted: paused".to_string()),
                HandleOpsOut::FailedOp(1, "AA33 reverted (or OOG)".to_string()),
                HandleOpsOut::Success,
            ],
            vec![deposit; 3],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            EntryPointVersion::V0_6,
            ForkActivation::Never,
            0,
            None,
            vec![
                vec![hash1, hash2, hash3, hash4],
                vec![hash1, hash3, hash4],
                vec![hash1, hash4],
            ],
        )
        .await
        .expect("should make a bundle");

        assert_eq!(bundle.rejected_ops, vec![op2, op3]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op1, op4],
                ..Default::default()
            }]
        );
        assert!(bundle.entity_updates.is_empty());
    }

    #[tokio::test]
    async fn test_v0_7_aa33_rejects_the_paymaster() {
        let paymaster = address(9);
        let op1 = op_with_sender_paymaster(address(1), paymaster);
        let op2 = op_with_sender_paymaster(address(2), paymaster);
        let deposit = parse_units("1", "ether").unwrap().into();

        let bundle = mock_make_bundle_allow_error(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::FailedOp(0, "AA33 reverted".to_string())],
            vec![deposit, deposit],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            // The mock is a v0.6 entry point; only the version it reports matters here
            EntryPointVersion::V0_7,
        )
        .await
        .expect("should make a bundle");

        assert_eq!(bundle.rejected_ops, vec![op1, op2]);
        assert_eq!(bundle.ops_per_aggregator, vec![]);
        assert_eq!(
            bundle.entity_updates,
            vec![EntityUpdate {
                entity: Entity::paymaster(paymaster),
                update_type: EntityUpdateType::UnstakedInvalidation,
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_skips_only_ops_over_remaining_paymaster_deposit() {
        let paymaster = address(9);
        let op1 = op_with_sender_paymaster_and_max_fee(address(1), paymaster, 1);
        let op2 = op_with_sender_paymaster_and_max_fee(address(2), paymaster, 1);
        let op3 = op_with_sender_paymaster_and_max_fee(address(3), paymaster, 1);
        // Covers the first two ops
        let deposit = op1.max_gas_cost() + op2.max_gas_cost();
        let mut op3_storage = ExpectedStorage::default();
        op3_storage.insert(address(10), U256::ZERO, U256::from(1));

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op3.clone(),
                    simulation_result: Box::new(move || {
                        Ok(SimulationResult {
                            expected_storage: op3_storage.clone(),
                            ..Default::default()
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![deposit; 3],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op1, op2],
                ..Default::default()
            }]
        );
        assert!(bundle.rejected_ops.is_empty());
        assert!(bundle.entity_updates.is_empty());
        assert_eq!(bundle.expected_storage.num_slots(), 0);
    }

    #[tokio::test]
    async fn test_rejects_only_op_over_starting_paymaster_deposit() {
        let paymaster = address(9);
        let op1 = op_with_sender_paymaster_and_max_fee(address(1), paymaster, 1);
        let op2 = op_with_sender_paymaster_and_max_fee(address(2), paymaster, 10);
        // Covers op1 but not op2, even in an empty bundle
        let deposit = op1.max_gas_cost() * U256::from(2);

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![deposit; 2],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op1],
                ..Default::default()
            }]
        );
        assert_eq!(bundle.rejected_ops, vec![op2]);
        assert!(bundle.entity_updates.is_empty());
    }

    #[tokio::test]
    async fn test_rejects_op_over_starting_paymaster_deposit_after_target() {
        // Target is 10M, so op1 alone reaches it
        let op1 = op_with_sender_call_gas_limit(address(1), 10_000_000);
        let op2 = op_with_sender_paymaster_and_max_fee(address(2), address(9), 1);

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![U256::ZERO],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op1],
                ..Default::default()
            }]
        );
        assert_eq!(bundle.rejected_ops, vec![op2]);
    }

    #[tokio::test]
    async fn test_short_or_multibyte_revert_reason_rejects_only_the_failing_op() {
        for message in ["x", "abcé"] {
            let op1 = op_with_sender(address(1));
            let op2 = op_with_sender(address(2));

            let bundle = mock_make_bundle(
                vec![
                    MockOp {
                        op: op1.clone(),
                        simulation_result: Box::new(|| Ok(SimulationResult::default())),
                        perms: UserOperationPermissions::default(),
                        reservoir_gas: None,
                    },
                    MockOp {
                        op: op2.clone(),
                        simulation_result: Box::new(|| Ok(SimulationResult::default())),
                        perms: UserOperationPermissions::default(),
                        reservoir_gas: None,
                    },
                ],
                vec![],
                vec![
                    HandleOpsOut::FailedOp(0, message.to_string()),
                    HandleOpsOut::Success,
                ],
                vec![],
                0,
                0,
                false,
                ExpectedStorage::default(),
                false,
                vec![],
                None,
                U256::MAX,
                None,
            )
            .await;

            assert_eq!(bundle.rejected_ops, vec![op1]);
            assert_eq!(
                bundle.ops_per_aggregator,
                vec![UserOpsPerAggregator {
                    user_ops: vec![op2],
                    ..Default::default()
                }]
            );
        }
    }

    // Two ops share a staked factory and a paymaster whose deposit covers op1 but not op2
    fn ops_sharing_staked_factory_and_paymaster() -> (UserOperation, UserOperation, EntityInfos) {
        let factory = address(8);
        let paymaster = address(9);
        let op1 = op_with_sender_factory_paymaster_and_max_fee(address(1), factory, paymaster, 1);
        let op2 = op_with_sender_factory_paymaster_and_max_fee(address(2), factory, paymaster, 10);
        let entity_infos = EntityInfos {
            sender: EntityInfo::new(Entity::account(address(2)), false),
            factory: Some(EntityInfo::new(Entity::factory(factory), true)),
            paymaster: Some(EntityInfo::new(Entity::paymaster(paymaster), false)),
            aggregator: None,
        };
        (op1, op2, entity_infos)
    }

    #[tokio::test]
    async fn test_revalidation_aa31_rejects_only_the_underfunded_op() {
        let (op1, op2, entity_infos) = ops_sharing_staked_factory_and_paymaster();
        let deposit = op1.max_gas_cost() * U256::from(2);
        let reason = "AA31 paymaster deposit too low".to_string();

        // As v0.6 and later entry points report it
        for violation in [
            SimulationViolation::UnintendedRevertWithMessage(
                EntityType::Paymaster,
                reason.clone(),
                Some(address(9)),
            ),
            SimulationViolation::ValidationRevert(ValidationRevert::EntryPoint(reason.clone())),
        ] {
            let bundle = make_bundle_with_failed_revalidation(
                op1.clone(),
                op2.clone(),
                vec![violation],
                entity_infos,
                deposit,
            )
            .await;

            assert_eq!(
                bundle.ops_per_aggregator,
                vec![UserOpsPerAggregator {
                    user_ops: vec![op1.clone()],
                    ..Default::default()
                }]
            );
            assert_eq!(bundle.rejected_ops, vec![op2.clone()]);
            assert!(bundle.entity_updates.is_empty());
        }
    }

    #[tokio::test]
    async fn test_revalidation_aa31_without_a_confirmed_shortfall_is_attributed() {
        let (op1, op2, entity_infos) = ops_sharing_staked_factory_and_paymaster();
        let aa31 = SimulationViolation::UnintendedRevertWithMessage(
            EntityType::Paymaster,
            "AA31 paymaster deposit too low".to_string(),
            Some(address(9)),
        );

        // The deposit read shows no shortfall, or AA31 isn't the only violation
        for (deposit, violations) in [
            (op2.max_gas_cost(), vec![aa31.clone()]),
            (
                op1.max_gas_cost() * U256::from(2),
                vec![
                    aa31.clone(),
                    SimulationViolation::OutOfGas(Entity::account(address(2))),
                ],
            ),
        ] {
            let bundle = make_bundle_with_failed_revalidation(
                op1.clone(),
                op2.clone(),
                violations,
                entity_infos,
                deposit,
            )
            .await;

            assert_eq!(
                bundle.ops_per_aggregator,
                vec![UserOpsPerAggregator {
                    user_ops: vec![op1.clone()],
                    ..Default::default()
                }]
            );
            assert_eq!(bundle.rejected_ops, vec![op2.clone()]);
            let mut entity_updates = bundle.entity_updates;
            entity_updates.sort_by_key(|update| update.entity.address);
            assert_eq!(
                entity_updates,
                vec![
                    EntityUpdate {
                        entity: Entity::factory(address(8)),
                        update_type: EntityUpdateType::StakedInvalidation,
                        ..Default::default()
                    },
                    EntityUpdate {
                        entity: Entity::paymaster(address(9)),
                        update_type: EntityUpdateType::PaymasterOpsSeenDecrement,
                        value: Some(1),
                    },
                ]
            );
        }
    }

    #[tokio::test]
    async fn test_v0_6_revalidation_aa33_does_not_invalidate_the_paymaster() {
        let paymaster = address(9);
        let op1 = op_with_sender_paymaster(address(1), paymaster);
        let op2 = op_with_sender_paymaster(address(2), paymaster);
        let deposit = parse_units("1", "ether").unwrap().into();

        for sender_is_staked in [false, true] {
            let entity_infos = EntityInfos {
                sender: EntityInfo::new(Entity::account(address(2)), sender_is_staked),
                factory: None,
                paymaster: Some(EntityInfo::new(Entity::paymaster(paymaster), false)),
                aggregator: None,
            };

            let bundle = make_bundle_with_failed_revalidation(
                op1.clone(),
                op2.clone(),
                vec![SimulationViolation::UnintendedRevertWithMessage(
                    EntityType::Paymaster,
                    "AA33 reverted (or OOG)".to_string(),
                    Some(paymaster),
                )],
                entity_infos,
                deposit,
            )
            .await;

            assert_eq!(
                bundle.ops_per_aggregator,
                vec![UserOpsPerAggregator {
                    user_ops: vec![op1.clone()],
                    ..Default::default()
                }]
            );
            assert_eq!(bundle.rejected_ops, vec![op2.clone()]);
            let mut entity_updates = bundle.entity_updates;
            entity_updates.sort_by_key(|update| update.entity.address);
            // [EREP-030] still attributes the failure to a staked sender
            let expected = if sender_is_staked {
                vec![
                    EntityUpdate {
                        entity: Entity::account(address(2)),
                        update_type: EntityUpdateType::StakedInvalidation,
                        ..Default::default()
                    },
                    EntityUpdate {
                        entity: Entity::paymaster(paymaster),
                        update_type: EntityUpdateType::PaymasterOpsSeenDecrement,
                        value: Some(1),
                    },
                ]
            } else {
                vec![]
            };
            assert_eq!(entity_updates, expected);
        }
    }

    #[tokio::test]
    async fn test_short_or_multibyte_revalidation_reason_keeps_its_attribution() {
        let paymaster = address(9);
        let op1 = op_with_sender_paymaster(address(1), paymaster);
        let op2 = op_with_sender_paymaster(address(2), paymaster);
        let deposit = parse_units("1", "ether").unwrap().into();
        let entity_infos = EntityInfos {
            sender: EntityInfo::new(Entity::account(address(2)), false),
            factory: None,
            paymaster: Some(EntityInfo::new(Entity::paymaster(paymaster), false)),
            aggregator: None,
        };

        for message in ["x", "AA€"] {
            // An unrecognized revert still invalidates the entity it came from
            let bundle = make_bundle_with_failed_revalidation(
                op1.clone(),
                op2.clone(),
                vec![SimulationViolation::UnintendedRevertWithMessage(
                    EntityType::Paymaster,
                    message.to_string(),
                    Some(paymaster),
                )],
                entity_infos,
                deposit,
            )
            .await;
            assert_eq!(bundle.rejected_ops, vec![op2.clone()], "{message}");
            assert_eq!(
                bundle.entity_updates,
                vec![EntityUpdate {
                    entity: Entity::paymaster(paymaster),
                    update_type: EntityUpdateType::UnstakedInvalidation,
                    ..Default::default()
                }],
                "{message}"
            );

            // and an operation revert without an AA1 or AA2 code earns no paymaster amendment
            let bundle = make_bundle_with_failed_revalidation(
                op1.clone(),
                op2.clone(),
                vec![SimulationViolation::ValidationRevert(
                    ValidationRevert::Operation {
                        entry_point_reason: message.to_string(),
                        inner_revert_data: Bytes::new(),
                        inner_revert_reason: None,
                    },
                )],
                entity_infos,
                deposit,
            )
            .await;
            assert_eq!(bundle.rejected_ops, vec![op2.clone()], "{message}");
            assert!(bundle.entity_updates.is_empty(), "{message}");
        }
    }

    #[tokio::test]
    async fn test_skipped_op_uses_no_paymaster_deposit_or_expected_storage() {
        let paymaster = address(9);
        let op1 = op_with_sender_paymaster_and_max_fee(address(1), paymaster, 1);
        let op2 = op_with_sender_paymaster_and_max_fee(address(2), paymaster, 1);
        let op3 = op_with_sender_paymaster_and_max_fee(address(3), paymaster, 1);
        // Covers op1 and op3, so op3 only fits if skipping op2 left the deposit unchanged
        let deposit = op1.max_gas_cost() + op3.max_gas_cost();
        let mut op1_storage = ExpectedStorage::default();
        op1_storage.insert(address(10), U256::ZERO, U256::from(1));
        for slot in 1..MAX_EXPECTED_STORAGE_SLOTS {
            op1_storage.insert(address(11), U256::from(slot), U256::ZERO);
        }
        // Shares a slot with op1 and adds one, going over the slot limit
        let mut op2_storage = ExpectedStorage::default();
        op2_storage.insert(address(10), U256::ZERO, U256::from(1));
        op2_storage.insert(address(12), U256::ZERO, U256::ZERO);
        let expected_storage = op1_storage.0.clone();

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(move || {
                        Ok(SimulationResult {
                            expected_storage: op1_storage.clone(),
                            ..Default::default()
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(move || {
                        Ok(SimulationResult {
                            expected_storage: op2_storage.clone(),
                            ..Default::default()
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op3.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![deposit; 3],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op1, op3],
                ..Default::default()
            }]
        );
        assert!(bundle.rejected_ops.is_empty());
        assert_eq!(bundle.expected_storage.0, expected_storage);
    }

    #[tokio::test]
    async fn test_single_op_v0_7_bundle_runs_handle_ops() {
        // A bundle of one v0.7+ op is checked with handleOps before it is sent, like any other.
        // The op's simulation leaves the entry point's final checks of its validation data to
        // rundler, so the op can pass it and still fail handleOps: here with AA34, which rejects
        // its paymaster and leaves nothing to send.
        let op = op_with_sender_paymaster(address(1), address(2));
        let deposit = parse_units("1", "ether").unwrap().into();

        let bundle = mock_make_bundle_allow_error(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::FailedOp(
                0,
                "AA34 signature error".to_string(),
            )],
            vec![deposit],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            // The mock is a v0.6 entry point; only the version it reports matters here
            EntryPointVersion::V0_7,
        )
        .await
        .expect("should make a bundle");

        assert_eq!(bundle.ops_per_aggregator, vec![]);
        assert_eq!(bundle.rejected_ops, vec![op]);
        assert_eq!(
            bundle.entity_updates,
            vec![EntityUpdate {
                entity: Entity::paymaster(address(2)),
                update_type: EntityUpdateType::UnstakedInvalidation,
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_paymaster_amended_by_staked_factory_revert() {
        let sender = address(1);
        let staked_factory = address(2);
        let paymaster = address(3);

        let deposit = parse_units("1", "ether").unwrap().into();

        let entity_infos = EntityInfos {
            sender: EntityInfo::new(Entity::account(sender), false),
            factory: Some(EntityInfo::new(Entity::factory(staked_factory), true)),
            paymaster: Some(EntityInfo::new(Entity::paymaster(paymaster), false)),
            aggregator: None,
        };

        // EREP-015: If a staked factory or sender is present, we attribute errors to them directly.
        // Expect EntityUpdateType::PaymasterOpsSeenDecrement to be recorded.
        let op = op_with_sender_factory_paymaster(sender, staked_factory, paymaster);
        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(move || {
                    Err(SimulationError {
                        violation_error: ViolationError::Violations(vec![]),
                        entity_infos: Some(entity_infos),
                    })
                }),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![],
            vec![deposit],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        let mut actual_entity_updates = bundle.entity_updates;
        let mut expected_entity_updates = vec![
            EntityUpdate {
                entity: Entity::factory(staked_factory),
                update_type: EntityUpdateType::StakedInvalidation,
                ..Default::default()
            },
            EntityUpdate {
                entity: Entity::paymaster(paymaster),
                update_type: EntityUpdateType::PaymasterOpsSeenDecrement,
                value: Some(1),
            },
        ];

        // we want to check that the entity updates are the same regardless of order
        actual_entity_updates.sort_by(|a, b| a.entity.address.cmp(&b.entity.address));
        expected_entity_updates.sort_by(|a, b| a.entity.address.cmp(&b.entity.address));

        assert_eq!(actual_entity_updates, expected_entity_updates);
    }

    #[tokio::test]
    async fn test_paymaster_amended_by_staked_sender_revert() {
        let sender = address(1);
        let paymaster = address(2);

        let deposit = parse_units("1", "ether").unwrap().into();

        let entity_infos = EntityInfos {
            sender: EntityInfo::new(Entity::account(sender), true),
            factory: None,
            paymaster: Some(EntityInfo::new(Entity::paymaster(paymaster), false)),
            aggregator: None,
        };

        // EREP-015: If not a staked factory or sender, attribute errors to each entity directly.
        // Expect EntityUpdateType::PaymasterOpsSeenDecrement to be recorded.
        let op = op_with_sender_paymaster(sender, paymaster);
        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(move || {
                    Err(SimulationError {
                        violation_error: ViolationError::Violations(vec![]),
                        entity_infos: Some(entity_infos),
                    })
                }),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![],
            vec![deposit],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        let mut actual_entity_updates = bundle.entity_updates;
        let mut expected_entity_updates = vec![
            EntityUpdate {
                entity: Entity::account(sender),
                update_type: EntityUpdateType::StakedInvalidation,
                ..Default::default()
            },
            EntityUpdate {
                entity: Entity::paymaster(paymaster),
                update_type: EntityUpdateType::PaymasterOpsSeenDecrement,
                value: Some(1),
            },
        ];

        // we want to check that the entity updates are the same regardless of order
        actual_entity_updates.sort_by(|a, b| a.entity.address.cmp(&b.entity.address));
        expected_entity_updates.sort_by(|a, b| a.entity.address.cmp(&b.entity.address));

        assert_eq!(actual_entity_updates, expected_entity_updates);
    }

    #[tokio::test]
    async fn test_paymaster_amended_by_factory_or_sender_revert() {
        let sender_1 = address(1);
        let sender_2 = address(2);
        let factory = address(3);
        let paymaster = address(4);

        let deposit = parse_units("1", "ether").unwrap().into();

        let entity_infos_1 = EntityInfos {
            sender: EntityInfo::new(Entity::account(sender_1), false),
            factory: Some(EntityInfo::new(Entity::factory(factory), false)),
            paymaster: Some(EntityInfo::new(Entity::paymaster(paymaster), false)),
            aggregator: None,
        };

        let entity_infos_2 = EntityInfos {
            sender: EntityInfo::new(Entity::account(sender_2), false),
            factory: Some(EntityInfo::new(Entity::factory(factory), false)),
            paymaster: Some(EntityInfo::new(Entity::paymaster(paymaster), false)),
            aggregator: None,
        };

        // EREP-015: If a staked factory or sender is present, we attribute errors to them directly.
        // Expect EntityUpdateType::PaymasterOpsSeenDecrement to be recorded.
        let op_1 = op_with_sender_factory_paymaster(sender_1, factory, paymaster);
        let op_2 = op_with_sender_factory_paymaster(sender_2, factory, paymaster);
        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op_1.clone(),
                    simulation_result: Box::new(move || {
                        Err(SimulationError {
                            violation_error: ViolationError::Violations(vec![
                                SimulationViolation::ValidationRevert(
                                    ValidationRevert::Operation {
                                        entry_point_reason: "AA1x: factory related errors"
                                            .to_string(),
                                        inner_revert_reason: None,
                                        inner_revert_data: Bytes::new(),
                                    },
                                ),
                            ]),
                            entity_infos: Some(entity_infos_1),
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op_2.clone(),
                    simulation_result: Box::new(move || {
                        Err(SimulationError {
                            violation_error: ViolationError::Violations(vec![
                                SimulationViolation::ValidationRevert(
                                    ValidationRevert::Operation {
                                        entry_point_reason: "AA2x: sender related errors"
                                            .to_string(),
                                        inner_revert_reason: None,
                                        inner_revert_data: Bytes::new(),
                                    },
                                ),
                            ]),
                            entity_infos: Some(entity_infos_2),
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![],
            vec![deposit, deposit],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        let actual_entity_updates = bundle.entity_updates;
        let expected_entity_updates = vec![EntityUpdate {
            entity: Entity::paymaster(paymaster),
            update_type: EntityUpdateType::PaymasterOpsSeenDecrement,
            value: Some(2),
        }];

        assert_eq!(actual_entity_updates, expected_entity_updates);
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_max() {
        // Target is 10M, max is 25M
        // Each OP has 1M pre_verification_gas, 0 verification_gas_limit, call_gas_limit is passed in
        let op1 = op_with_sender_call_gas_limit(address(1), 4_000_000);
        let op2 = op_with_sender_call_gas_limit(address(2), 3_000_000);
        // these two shouldn't be included in the bundle as they put us over the max
        let op3 = op_with_sender_call_gas_limit(address(3), 20_000_000);
        let op4 = op_with_sender_call_gas_limit(address(4), 20_000_000);
        let deposit = parse_units("1", "ether").unwrap().into();

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op3.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op4.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![deposit, deposit, deposit],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        let cs = ChainSpec::default();
        let expected_gas_limit: u64 = (op1.bundle_gas_limit(&cs, None)
            + op2.bundle_gas_limit(&cs, None)
            + rundler_types::bundle_shared_gas(&cs))
        .try_into()
        .unwrap();

        assert_eq!(bundle.entity_updates, vec![]);
        assert_eq!(bundle.rejected_ops, vec![]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op1, op2],
                ..Default::default()
            }]
        );
        assert_eq!(
            bundle.gas_estimate,
            math::increase_by_percent(expected_gas_limit, BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT)
        );
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_target() {
        // Target is 10M, max is 25M
        // Each OP has 1M pre_verification_gas, 0 verification_gas_limit, call_gas_limit is passed in
        let op1 = op_with_sender_call_gas_limit(address(1), 4_000_000);
        let op2 = op_with_sender_call_gas_limit(address(2), 6_000_000);
        // this op should be included in the bundle as we're already at the target
        let op3 = op_with_sender_call_gas_limit(address(3), 1_000_000);
        let deposit = parse_units("1", "ether").unwrap().into();

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op3.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![deposit, deposit, deposit],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        let cs = ChainSpec::default();
        let expected_gas_limit: u64 = (op1.bundle_gas_limit(&cs, None)
            + op2.bundle_gas_limit(&cs, None)
            + rundler_types::bundle_shared_gas(&cs))
        .try_into()
        .unwrap();

        assert_eq!(bundle.entity_updates, vec![]);
        assert_eq!(bundle.rejected_ops, vec![]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op1, op2],
                ..Default::default()
            }]
        );
        assert_eq!(
            bundle.gas_estimate,
            math::increase_by_percent(expected_gas_limit, BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT)
        );
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_da_gas() {
        let cs = ChainSpec {
            include_da_gas_in_gas_limit: false,
            ..Default::default()
        };
        let op1 = op_with_gas(100_000, 100_000, 1_000_000, false);
        let op2 = op_with_gas(100_000, 100_000, 200_000, false);
        let mut groups_by_aggregator = LinkedHashMap::new();
        groups_by_aggregator.insert(
            Address::ZERO,
            AggregatorGroup {
                ops_with_simulations: vec![
                    OpWithSimulation {
                        op: op1.clone(),
                        simulation: SimulationResult {
                            requires_post_op: false,
                            ..Default::default()
                        },
                        sponsored_da_gas: 100_000,
                        state_gas: 0,
                        reservoir_gas: None,
                        sponsorship_max_cost: None,
                    },
                    OpWithSimulation {
                        op: op2.clone(),
                        simulation: SimulationResult {
                            requires_post_op: false,
                            ..Default::default()
                        },
                        sponsored_da_gas: 0,
                        state_gas: 0,
                        reservoir_gas: None,
                        sponsorship_max_cost: None,
                    },
                ],
                signature: Default::default(),
            },
        );
        let context = ProposalContext {
            sender_eoa: Address::ZERO,
            groups_by_aggregator,
            rejected_ops: vec![],
            suspect_ops: vec![],
            entity_updates: BTreeMap::new(),
            bundle_expected_storage: BundleExpectedStorage::default(),
        };

        // DA gas is not included in the gas limit
        let expected_gas_limit = op1.bundle_gas_limit(&cs, None)
            + op2.bundle_gas_limit(&cs, None)
            + rundler_types::bundle_shared_gas(&cs);
        assert_eq!(context.get_bundle_gas_limit(&cs), expected_gas_limit);

        // DA gas is included in the gas cost (gas price is 1)
        let expected_gas_cost = U256::from(expected_gas_limit) + U256::from(100_000);
        assert_eq!(context.get_bundle_cost(&cs, 1), expected_gas_cost);
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_with_paymaster_op() {
        let cs = ChainSpec::default();
        let op1 = op_with_gas(100_000, 100_000, 1_000_000, true); // has paymaster
        let op2 = op_with_gas(100_000, 100_000, 200_000, false);
        let mut groups_by_aggregator = LinkedHashMap::new();
        groups_by_aggregator.insert(
            Address::ZERO,
            AggregatorGroup {
                ops_with_simulations: vec![
                    OpWithSimulation {
                        op: op1.clone(),
                        simulation: SimulationResult {
                            requires_post_op: true, // uses postOp
                            ..Default::default()
                        },
                        sponsored_da_gas: 0,
                        state_gas: 0,
                        reservoir_gas: None,
                        sponsorship_max_cost: None,
                    },
                    OpWithSimulation {
                        op: op2.clone(),
                        simulation: SimulationResult {
                            requires_post_op: false,
                            ..Default::default()
                        },
                        sponsored_da_gas: 0,
                        state_gas: 0,
                        reservoir_gas: None,
                        sponsorship_max_cost: None,
                    },
                ],
                signature: Default::default(),
            },
        );
        let context = ProposalContext {
            sender_eoa: Address::ZERO,
            groups_by_aggregator,
            rejected_ops: vec![],
            suspect_ops: vec![],
            entity_updates: BTreeMap::new(),
            bundle_expected_storage: BundleExpectedStorage::default(),
        };
        let gas_limit = context.get_bundle_gas_limit(&cs);

        let expected_gas_limit = op1.bundle_gas_limit(&cs, None)
            + op2.bundle_gas_limit(&cs, None)
            + rundler_types::bundle_shared_gas(&cs);

        assert_eq!(gas_limit, expected_gas_limit);
    }

    fn v06_gas_limit_context(ops: Vec<(UserOperation, bool)>) -> ProposalContext<UserOperation> {
        let mut groups_by_aggregator = LinkedHashMap::new();
        groups_by_aggregator.insert(
            Address::ZERO,
            AggregatorGroup {
                ops_with_simulations: ops
                    .into_iter()
                    .map(|(op, requires_post_op)| OpWithSimulation {
                        op,
                        simulation: SimulationResult {
                            requires_post_op,
                            ..Default::default()
                        },
                        sponsored_da_gas: 0,
                        state_gas: 0,
                        reservoir_gas: None,
                        sponsorship_max_cost: None,
                    })
                    .collect(),
                signature: Default::default(),
            },
        );
        ProposalContext {
            sender_eoa: Address::ZERO,
            groups_by_aggregator,
            rejected_ops: vec![],
            suspect_ops: vec![],
            entity_updates: BTreeMap::new(),
            bundle_expected_storage: BundleExpectedStorage::default(),
        }
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_v06_from_simulation_disabled() {
        let cs = ChainSpec::default();
        let pm_op = op_with_gas(100_000, 100_000, 200_000, true);
        let pm_post_op = op_with_gas(100_000, 100_000, 300_000, true);
        let no_pm_op = op_with_gas(100_000, 100_000, 200_000, false);
        let context = v06_gas_limit_context(vec![
            (pm_op.clone(), false),
            (pm_post_op.clone(), true),
            (no_pm_op.clone(), false),
        ]);

        // Flag off: same as the static upper bound regardless of simulation
        let expected_gas_limit = pm_op.bundle_gas_limit(&cs, None)
            + pm_post_op.bundle_gas_limit(&cs, None)
            + no_pm_op.bundle_gas_limit(&cs, None)
            + rundler_types::bundle_shared_gas(&cs);
        assert_eq!(context.get_bundle_gas_limit(&cs), expected_gas_limit);
        assert_eq!(
            context.get_bundle_computation_gas_limit(&cs),
            expected_gas_limit
        );
        assert_eq!(
            context.get_bundle_cost(&cs, 1),
            U256::from(expected_gas_limit)
        );
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_v06_from_simulation_enabled() {
        let cs = ChainSpec {
            v06_bundle_gas_limit_from_simulation: true,
            ..Default::default()
        };
        let vgl = 82_572;
        let cgl = 10_095;
        let pm_op = op_with_gas(100_000, cgl, vgl, true);
        let pm_post_op = op_with_gas(100_000, cgl, vgl, true);
        let no_pm_op = op_with_gas(100_000, cgl, vgl, false);
        let context = v06_gas_limit_context(vec![
            (pm_op.clone(), false),
            (pm_post_op.clone(), true),
            (no_pm_op.clone(), false),
        ]);

        // validation + AA95 inner requirement with the 63/64 margin for the account call and
        // post-op + 63/64 forwarding margin + entry point overhead
        // (+ post-op retry with its 63/64 margin and bookkeeping)
        let inner_required = cgl + vgl + (cgl + vgl).div_ceil(63) + 5_000;
        let pm_op_gas = pm_op.pre_verification_execution_gas_limit(&cs, None)
            + vgl
            + inner_required
            + inner_required.div_ceil(63)
            + 5_000;
        let pm_post_op_gas = pm_op_gas + vgl + vgl.div_ceil(63) + 5_000;
        // No paymaster: unchanged
        let no_pm_op_gas = no_pm_op.bundle_gas_limit(&cs, None);

        let expected_gas_limit =
            pm_op_gas + pm_post_op_gas + no_pm_op_gas + rundler_types::bundle_shared_gas(&cs);
        assert_eq!(context.get_bundle_gas_limit(&cs), expected_gas_limit);
        assert_eq!(
            context.get_bundle_computation_gas_limit(&cs),
            expected_gas_limit
        );
        assert_eq!(
            context.get_bundle_cost(&cs, 1),
            U256::from(expected_gas_limit)
        );

        // Tighter than the static upper bound
        assert!(pm_op_gas < pm_op.bundle_gas_limit(&cs, None));
        assert!(pm_post_op_gas < pm_post_op.bundle_gas_limit(&cs, None));
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_calldata_floor_with_authorization() {
        // Enable EIP-7623 so the calldata floor is non-zero
        let cs = ChainSpec {
            eip7623_enabled: true,
            ..Default::default()
        };

        // Create an op with an authorization tuple
        let op = UserOperationBuilder::new(
            &cs,
            UserOperationRequiredFields {
                // Use small gas limits so the calldata floor wins over execution gas
                pre_verification_gas: 1_000,
                call_gas_limit: 1_000,
                verification_gas_limit: 1_000,
                // Large calldata to ensure the calldata floor exceeds execution gas
                call_data: Bytes::from(vec![1u8; 4096]),
                ..Default::default()
            },
        )
        .authorization_tuple(rundler_types::authorization::Eip7702Auth::new_dummy(
            cs.id,
            address(1),
        ))
        .build();

        let auth_gas = op.authorization_gas_limit(&cs);
        assert!(auth_gas > 0, "op must have authorization gas");

        let mut groups_by_aggregator = LinkedHashMap::new();
        groups_by_aggregator.insert(
            Address::ZERO,
            AggregatorGroup {
                ops_with_simulations: vec![OpWithSimulation {
                    op: op.clone(),
                    simulation: SimulationResult {
                        requires_post_op: false,
                        ..Default::default()
                    },
                    sponsored_da_gas: 0,
                    state_gas: 0,
                    reservoir_gas: None,
                    sponsorship_max_cost: None,
                }],
                signature: Default::default(),
            },
        );
        let context = ProposalContext {
            sender_eoa: Address::ZERO,
            groups_by_aggregator,
            rejected_ops: vec![],
            suspect_ops: vec![],
            entity_updates: BTreeMap::new(),
            bundle_expected_storage: BundleExpectedStorage::default(),
        };

        let gas_limit = context.get_bundle_gas_limit(&cs);

        // Verify the calldata floor path is being taken by checking that
        // the gas limit is higher than what execution gas alone would give
        let execution_gas = op.bundle_gas_limit(&cs, None) + rundler_types::bundle_shared_gas(&cs);
        let calldata_floor = context.bundle_overhead_bytes(&cs)
            * cs.calldata_floor_non_zero_byte_gas()
            + op.calldata_floor_gas_limit(&cs);
        assert!(
            calldata_floor > execution_gas,
            "calldata floor ({calldata_floor}) must exceed execution gas ({execution_gas}) for this test to be valid"
        );

        // The gas limit must include transaction intrinsic and authorization gas
        // even when calldata floor wins.
        assert_eq!(
            gas_limit,
            cs.transaction_intrinsic_gas() + calldata_floor + auth_gas
        );
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_covers_pending_fork() {
        const ACTIVATION: u64 = 1_000;
        let op = UserOperationBuilder::new(
            &ChainSpec::default(),
            UserOperationRequiredFields {
                pre_verification_gas: DEFAULT_PVG,
                verification_gas_limit: 10_000,
                // Large calldata so the calldata floor sets the bundle gas limit
                call_data: Bytes::from(vec![1_u8; 4_096]),
                ..Default::default()
            },
        )
        .build();

        let gas_estimate_at = |activation: ForkActivation, block_timestamp: u64| {
            let op = op.clone();
            async move {
                mock_make_bundle_at(
                    vec![MockOp {
                        op,
                        simulation_result: Box::new(|| Ok(SimulationResult::default())),
                        perms: UserOperationPermissions::default(),
                        reservoir_gas: None,
                    }],
                    vec![],
                    vec![HandleOpsOut::Success],
                    vec![],
                    0,
                    0,
                    false,
                    ExpectedStorage::default(),
                    false,
                    vec![],
                    None,
                    U256::MAX,
                    None,
                    vec![],
                    EntryPointVersion::V0_6,
                    activation,
                    block_timestamp,
                    None,
                    vec![],
                )
                .await
                .unwrap()
                .gas_estimate
            }
        };

        let activation = ForkActivation::Timestamp(ACTIVATION);
        let never = gas_estimate_at(ForkActivation::Never, ACTIVATION - 1).await;
        let pre = gas_estimate_at(activation, ACTIVATION - 1).await;
        let post = gas_estimate_at(activation, ACTIVATION).await;
        let genesis = gas_estimate_at(ForkActivation::Genesis, 0).await;

        assert!(
            pre > never,
            "pre-fork gas {pre} should cover the possible post-fork cost, not {never}"
        );
        assert!(pre >= post);
        assert_eq!(post, genesis);
    }

    #[tokio::test]
    async fn test_pre_fork_bundle_checks_pvg_for_possible_post_fork_inclusion() {
        const ACTIVATION: u64 = 1_000;
        let chain_spec = ChainSpec {
            eip7623_enabled: true,
            glamsterdam_activation: ForkActivation::Timestamp(ACTIVATION),
            ..Default::default()
        };
        let required = UserOperationRequiredFields {
            pre_verification_gas: DEFAULT_PVG,
            call_data: Bytes::from(vec![1_u8; 4_096]),
            ..Default::default()
        };
        let probe = UserOperationBuilder::new(&chain_spec, required.clone()).build();
        let required_pvg = |op: &UserOperation, spec: &ChainSpec| {
            op.required_pre_verification_gas(spec, 1, 0, Some(0.5), &PvgState::unknown())
        };
        let pre = required_pvg(&probe, &chain_spec.at_timestamp(ACTIVATION - 1));
        let inclusion = required_pvg(
            &probe,
            &chain_spec.for_bundle_inclusion_after(ACTIVATION - 1),
        );
        assert!(inclusion > pre);

        let op = UserOperationBuilder::new(
            &chain_spec,
            UserOperationRequiredFields {
                pre_verification_gas: (pre + inclusion) / 2,
                ..required
            },
        )
        .build();
        assert!(op.pre_verification_gas() >= required_pvg(&op, &chain_spec));
        assert!(
            op.pre_verification_gas()
                < required_pvg(&op, &chain_spec.for_bundle_inclusion_after(ACTIVATION - 1))
        );

        let make_bundle = |op: UserOperation, activation| async move {
            mock_make_bundle_at(
                vec![MockOp {
                    op,
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                }],
                vec![],
                vec![HandleOpsOut::Success],
                vec![],
                0,
                0,
                false,
                ExpectedStorage::default(),
                false,
                vec![],
                None,
                U256::MAX,
                None,
                vec![],
                EntryPointVersion::V0_6,
                activation,
                ACTIVATION - 1,
                None,
                vec![],
            )
            .await
        };

        assert!(make_bundle(op.clone(), ForkActivation::Never).await.is_ok());
        assert!(matches!(
            make_bundle(op, ForkActivation::Timestamp(ACTIVATION)).await,
            Err(BundleProposerError::NoOperationsAfterFeeFilter)
        ));
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_authorization_delta_is_empty_account_cost() {
        let cs = ChainSpec::default();
        let required = UserOperationRequiredFields {
            pre_verification_gas: 100_000,
            call_gas_limit: 100_000,
            verification_gas_limit: 100_000,
            ..Default::default()
        };

        let op_without_authorization = UserOperationBuilder::new(&cs, required.clone()).build();
        let op_with_authorization = UserOperationBuilder::new(&cs, required)
            .authorization_tuple(rundler_types::authorization::Eip7702Auth::new_dummy(
                cs.id,
                address(1),
            ))
            .build();

        assert_eq!(op_without_authorization.authorization_gas_limit(&cs), 0);
        assert_eq!(op_with_authorization.authorization_gas_limit(&cs), 25_000);

        let mut groups_without_authorization = LinkedHashMap::new();
        groups_without_authorization.insert(
            Address::ZERO,
            AggregatorGroup {
                ops_with_simulations: vec![OpWithSimulation {
                    op: op_without_authorization,
                    simulation: SimulationResult::default(),
                    sponsored_da_gas: 0,
                    state_gas: 0,
                    reservoir_gas: None,
                    sponsorship_max_cost: None,
                }],
                signature: Default::default(),
            },
        );
        let context_without_authorization = ProposalContext {
            sender_eoa: Address::ZERO,
            groups_by_aggregator: groups_without_authorization,
            rejected_ops: vec![],
            suspect_ops: vec![],
            entity_updates: BTreeMap::new(),
            bundle_expected_storage: BundleExpectedStorage::default(),
        };

        let mut groups_with_authorization = LinkedHashMap::new();
        groups_with_authorization.insert(
            Address::ZERO,
            AggregatorGroup {
                ops_with_simulations: vec![OpWithSimulation {
                    op: op_with_authorization,
                    simulation: SimulationResult::default(),
                    sponsored_da_gas: 0,
                    state_gas: 0,
                    reservoir_gas: None,
                    sponsorship_max_cost: None,
                }],
                signature: Default::default(),
            },
        );
        let context_with_authorization = ProposalContext {
            sender_eoa: Address::ZERO,
            groups_by_aggregator: groups_with_authorization,
            rejected_ops: vec![],
            suspect_ops: vec![],
            entity_updates: BTreeMap::new(),
            bundle_expected_storage: BundleExpectedStorage::default(),
        };

        let gas_without_authorization = context_without_authorization.get_bundle_gas_limit(&cs);
        let gas_with_authorization = context_with_authorization.get_bundle_gas_limit(&cs);

        assert_eq!(
            gas_with_authorization - gas_without_authorization,
            25_000,
            "authorization should add only EIP-7702 empty account intrinsic gas"
        );
    }

    fn single_op_context(op: UserOperation, state_gas: u128) -> ProposalContext<UserOperation> {
        single_op_context_with(op, state_gas, false)
    }

    fn single_op_context_with<UO: UserOperationTrait>(
        op: UO,
        state_gas: u128,
        requires_post_op: bool,
    ) -> ProposalContext<UO> {
        let mut groups = LinkedHashMap::new();
        groups.insert(
            Address::ZERO,
            AggregatorGroup {
                ops_with_simulations: vec![OpWithSimulation {
                    op,
                    simulation: SimulationResult {
                        requires_post_op,
                        ..Default::default()
                    },
                    sponsored_da_gas: 0,
                    state_gas,
                    reservoir_gas: None,
                    sponsorship_max_cost: None,
                }],
                signature: Default::default(),
            },
        );
        ProposalContext {
            sender_eoa: Address::ZERO,
            groups_by_aggregator: groups,
            rejected_ops: vec![],
            suspect_ops: vec![],
            entity_updates: BTreeMap::new(),
            bundle_expected_storage: BundleExpectedStorage::default(),
        }
    }

    fn glamsterdam_spec() -> ChainSpec {
        ChainSpec {
            glamsterdam_activation: ForkActivation::Genesis,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_includes_glamsterdam_state_gas() {
        let cs = glamsterdam_spec().at_timestamp(0).into_owned();
        let required = UserOperationRequiredFields {
            pre_verification_gas: 100_000,
            call_gas_limit: 100_000,
            verification_gas_limit: 100_000,
            ..Default::default()
        };
        let op = UserOperationBuilder::new(&cs, required)
            .authorization_tuple(rundler_types::authorization::Eip7702Auth::new_dummy(
                cs.id,
                address(1),
            ))
            .build();
        // Self-paying sender with a zero deposit, authority that does not exist yet.
        let state = PvgState {
            sender_deposit_is_zero: Some(true),
            authority: Some(AuthorityState::Missing),
        };
        let state_gas = op.state_pre_verification_gas(&cs, &state);
        assert_eq!(state_gas, 97_920);
        // The authorization stays priced as the worst case in the op's own gas limit.
        assert_eq!(op.authorization_gas_limit(&cs), 235_606);

        let without_state = single_op_context(op.clone(), 0).get_bundle_gas_limit(&cs);
        let with_state = single_op_context(op, state_gas).get_bundle_gas_limit(&cs);
        assert_eq!(with_state - without_state, state_gas);
    }

    #[test]
    fn test_state_gas_allowed_over_cap_is_that_of_one_op() {
        let state_gas = 97_920;
        let one = single_op_context(
            op_with_sender_call_gas_limit(address(1), 100_000),
            state_gas,
        );
        assert_eq!(one.state_gas_allowed_over_cap(), state_gas);

        // In a bundle of several ops, all their state gas counts
        let mut two = one.clone();
        two.groups_by_aggregator
            .get_mut(&Address::ZERO)
            .unwrap()
            .ops_with_simulations
            .push(OpWithSimulation {
                op: op_with_sender_call_gas_limit(address(2), 100_000),
                simulation: SimulationResult::default(),
                sponsored_da_gas: 0,
                state_gas,
                reservoir_gas: None,
                sponsorship_max_cost: None,
            });
        assert_eq!(two.state_gas_allowed_over_cap(), 0);
    }

    /// Admission caps an op's computation gas without its state gas
    /// (`bundle_computation_gas_limit_with_post_op` in a bundle of one, with a post-op). For an
    /// op bundled alone, the builder counts no more than that against `max_bundle_gas`, whatever
    /// its state gas and whether simulation finds a paymaster post-op, so every op admission
    /// accepts fits a bundle of its own.
    #[test]
    fn test_admission_cap_covers_gas_counted_for_one_op_bundle() {
        fn check<UO: UserOperationTrait>(case: &str, op: UO, cs: &ChainSpec, state: &PvgState) {
            let admission_cap = op.bundle_computation_gas_limit_with_post_op(cs, Some(1), true);
            let state_gas = op.state_pre_verification_gas(cs, state);
            for requires_post_op in [false, true] {
                let context = single_op_context_with(op.clone(), state_gas, requires_post_op);
                let counted = context.get_bundle_computation_gas_limit(cs)
                    - context.state_gas_allowed_over_cap();
                assert!(
                    counted <= admission_cap,
                    "{case} (post-op {requires_post_op}): the builder counts {counted}, \
                     admission caps {admission_cap}"
                );
            }
        }

        let zero_deposit = PvgState {
            sender_deposit_is_zero: Some(true),
            ..PvgState::unknown()
        };
        let funded = PvgState {
            sender_deposit_is_zero: Some(false),
            ..PvgState::unknown()
        };
        let missing_authority = PvgState {
            sender_deposit_is_zero: Some(true),
            authority: Some(AuthorityState::Missing),
        };
        let paymaster = Address::repeat_byte(0x01);

        // v0.6 paymaster ops are sized from simulation with this flag, statically without it
        for v06_bundle_gas_limit_from_simulation in [false, true] {
            let cs = ChainSpec {
                v06_bundle_gas_limit_from_simulation,
                ..glamsterdam_spec()
            }
            .at_timestamp(0)
            .into_owned();
            assert!(
                cs.zero_deposit_refund_gas() > 0,
                "the refund write is priced"
            );

            let v06 = |paymaster_and_data: Bytes| {
                UserOperationBuilder::new(
                    &cs,
                    UserOperationRequiredFields {
                        pre_verification_gas: 100_000,
                        call_gas_limit: 14_000_000,
                        verification_gas_limit: 200_000,
                        paymaster_and_data,
                        ..Default::default()
                    },
                )
                .build()
            };
            check("v0.6 self-paying", v06(Bytes::new()), &cs, &zero_deposit);
            check("v0.6 self-paying, funded", v06(Bytes::new()), &cs, &funded);
            check(
                "v0.6 paymaster",
                v06(paymaster.to_vec().into()),
                &cs,
                &zero_deposit,
            );

            let v07 = || {
                UserOperationBuilderV0_7::new(
                    &cs,
                    EntryPointVersion::V0_7,
                    UserOperationRequiredFieldsV0_7 {
                        sender: address(1),
                        nonce: U256::ZERO,
                        call_data: Bytes::new(),
                        signature: Bytes::new(),
                        call_gas_limit: 14_000_000,
                        verification_gas_limit: 200_000,
                        pre_verification_gas: 100_000,
                        max_priority_fee_per_gas: 0,
                        max_fee_per_gas: 0,
                    },
                )
            };
            check("v0.7 self-paying", v07().build(), &cs, &zero_deposit);
            check("v0.7 self-paying, funded", v07().build(), &cs, &funded);
            check(
                "v0.7 paymaster with post-op",
                v07()
                    .paymaster(paymaster, 100_000, 300_000, Bytes::new())
                    .build(),
                &cs,
                &zero_deposit,
            );
            check(
                "v0.7 7702 authorization",
                v07()
                    .authorization_tuple(Eip7702Auth::new_dummy(cs.id, address(2)))
                    .build(),
                &cs,
                &missing_authority,
            );
        }
    }

    /// An op bundled alone may go over `max_bundle_gas` by its state gas, here the refund write
    /// of a self-paying sender whose deposit is empty, since admission caps its computation gas
    /// without it. An op over the cap without its state gas is still skipped, and so is an op
    /// that fits only without its state gas in a bundle with another op.
    #[tokio::test]
    async fn test_op_bundled_alone_may_go_over_max_bundle_gas_by_its_state_gas() {
        // `mock_make_bundle_at`'s
        const TARGET_BUNDLE_GAS: u128 = 10_000_000;
        const MAX_BUNDLE_GAS: u128 = 25_000_000;
        let cs = ChainSpec {
            eip7623_enabled: true,
            glamsterdam_activation: ForkActivation::Genesis,
            ..Default::default()
        }
        .at_timestamp(0)
        .into_owned();
        let state_gas = cs.zero_deposit_refund_gas();
        assert!(state_gas > 0, "the refund write is priced");

        let op = |sender: Address, call_gas_limit: u128| {
            UserOperationBuilder::new(
                &cs,
                UserOperationRequiredFields {
                    sender,
                    call_gas_limit,
                    pre_verification_gas: DEFAULT_PVG,
                    ..Default::default()
                },
            )
            .build()
        };
        // The computation gas of a bundle of `ops`, without their state gas
        let bundle_computation = |ops: &[UserOperation]| {
            let mut context = single_op_context(ops[0].clone(), 0);
            for op in &ops[1..] {
                context
                    .groups_by_aggregator
                    .get_mut(&Address::ZERO)
                    .unwrap()
                    .ops_with_simulations
                    .push(OpWithSimulation {
                        op: op.clone(),
                        simulation: SimulationResult::default(),
                        sponsored_da_gas: 0,
                        state_gas: 0,
                        reservoir_gas: None,
                        sponsorship_max_cost: None,
                    });
            }
            context.get_bundle_computation_gas_limit(&cs) as i128
        };
        // An op from `sender` that, after the ops `before`, brings the bundle's computation gas
        // without state gas to about `MAX_BUNDLE_GAS - under`
        let op_under_cap_by = |before: &[UserOperation], sender: Address, under: i128| {
            let computation = |op: &UserOperation| {
                let mut ops = before.to_vec();
                ops.push(op.clone());
                bundle_computation(&ops)
            };
            // Not quite linear in the call gas limit, so step towards the target
            let target = MAX_BUNDLE_GAS as i128 - under;
            let mut call_gas_limit = 0;
            for _ in 0..10 {
                call_gas_limit = (call_gas_limit as i128 + target
                    - computation(&op(sender, call_gas_limit)))
                    as u128;
            }
            let op = op(sender, call_gas_limit);
            (computation(&op), op)
        };
        let bundle_of = |ops: Vec<UserOperation>| async move {
            mock_make_bundle_at(
                ops.into_iter()
                    .map(|op| MockOp {
                        op,
                        simulation_result: Box::new(|| Ok(SimulationResult::default())),
                        perms: UserOperationPermissions::default(),
                        reservoir_gas: None,
                    })
                    .collect(),
                vec![],
                vec![HandleOpsOut::Success],
                vec![],
                0,
                0,
                false,
                ExpectedStorage::default(),
                false,
                vec![],
                None,
                U256::MAX,
                None,
                vec![],
                EntryPointVersion::V0_6,
                ForkActivation::Genesis,
                0,
                None,
                vec![],
            )
            .await
            .unwrap()
        };

        // Fits the cap without its state gas, not with it: bundled, with its state gas
        let (computation, fits) =
            op_under_cap_by(&[], EMPTY_DEPOSIT_SENDERS[0], (state_gas / 2) as i128);
        assert!(computation <= MAX_BUNDLE_GAS as i128);
        assert!(computation + state_gas as i128 > MAX_BUNDLE_GAS as i128);
        let bundle = bundle_of(vec![fits.clone()]).await;
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![fits.clone()],
                ..Default::default()
            }]
        );
        let gas_limit = single_op_context(fits, state_gas).get_bundle_gas_limit(&cs);
        assert!(gas_limit > MAX_BUNDLE_GAS);
        assert_eq!(
            bundle.gas_estimate,
            math::increase_by_percent(gas_limit as u64, BUNDLE_TRANSACTION_GAS_OVERHEAD_PERCENT)
        );

        // Over the cap without its state gas: skipped
        let (computation, over) = op_under_cap_by(&[], EMPTY_DEPOSIT_SENDERS[1], -1_000);
        assert!(computation > MAX_BUNDLE_GAS as i128);
        let bundle = bundle_of(vec![over]).await;
        assert!(bundle.ops_per_aggregator.is_empty(), "{bundle:?}");

        // In a bundle with another op, its state gas counts. After a small funded op, below the
        // target so that the next op is checked against the cap, an op that fits only without
        // its state gas is skipped
        let first = op(address(1), 100_000);
        let before = std::slice::from_ref(&first);
        assert!(bundle_computation(before) < TARGET_BUNDLE_GAS as i128);
        let (computation, second) =
            op_under_cap_by(before, EMPTY_DEPOSIT_SENDERS[0], (state_gas / 2) as i128);
        assert!(computation <= MAX_BUNDLE_GAS as i128);
        assert!(computation + state_gas as i128 > MAX_BUNDLE_GAS as i128);
        let bundle = bundle_of(vec![first.clone(), second]).await;
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![first],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_counts_state_gas_once_with_da_gas_in_gas_limit() {
        let cs = ChainSpec {
            da_pre_verification_gas: true,
            include_da_gas_in_gas_limit: true,
            ..glamsterdam_spec()
        }
        .at_timestamp(0)
        .into_owned();
        let required = UserOperationRequiredFields {
            pre_verification_gas: 500_000,
            call_gas_limit: 100_000,
            verification_gas_limit: 100_000,
            ..Default::default()
        };
        let op = UserOperationBuilder::new(&cs, required).build();
        let state_gas = 97_920;
        // The op's PVG already pays for the state gas, so the bundle gas limit doesn't change.
        assert_eq!(
            single_op_context(op.clone(), state_gas).get_bundle_gas_limit(&cs),
            single_op_context(op, 0).get_bundle_gas_limit(&cs)
        );
    }

    #[tokio::test]
    async fn test_bundle_gas_limit_uses_glamsterdam_intrinsic_gas() {
        let required = UserOperationRequiredFields {
            pre_verification_gas: 100_000,
            call_gas_limit: 100_000,
            verification_gas_limit: 100_000,
            ..Default::default()
        };
        let before = ChainSpec::default();
        let glamsterdam = glamsterdam_spec().at_timestamp(0).into_owned();
        let op = UserOperationBuilder::new(&before, required).build();
        let context = single_op_context(op, 0);
        // Shared intrinsic gas drops by 6,000; the v0.6 op's per-op overhead rises by 3,800.
        let delta =
            context.get_bundle_gas_limit(&before) - context.get_bundle_gas_limit(&glamsterdam);
        assert_eq!(delta, (21_000 - 15_000) - (22_100 - 18_300));
    }

    type TestProposer = BundleProposerImpl<
        ProvidersWithEntryPoint<
            UserOperation,
            Arc<MockEvmProvider>,
            Arc<MockEntryPointV0_6>,
            Arc<MockDAGasOracleSync>,
            Arc<MockFeeEstimator>,
        >,
        BundleProposerProviders<MockSimulator>,
    >;

    fn glamsterdam_proposer(mut entry_point: MockEntryPointV0_6) -> TestProposer {
        entry_point.expect_address().return_const(Address::ZERO);
        let (event_sender, _) = broadcast::channel(16);
        BundleProposerImpl::new(
            "test".to_string(),
            ProvidersWithEntryPoint::new(
                Arc::new(MockEvmProvider::new()),
                Arc::new(entry_point),
                None,
                Arc::new(MockFeeEstimator::new()),
            ),
            BundleProposerProviders::new(MockSimulator::new()),
            Settings {
                chain_spec: glamsterdam_spec(),
                target_bundle_gas: 10_000_000,
                max_bundle_gas: 25_000_000,
                da_gas_tracking_enabled: false,
                max_expected_storage_slots: MAX_EXPECTED_STORAGE_SLOTS,
                verification_gas_limit_efficiency_reject_threshold: 0.5,
                submission_proxy: None,
            },
            event_sender,
        )
    }

    fn pool_op(op: UserOperation) -> PoolOperation {
        PoolOperation {
            uo: op.into(),
            expected_code_hash: hash(126),
            entry_point: ChainSpec::default().entry_point_address_v0_6,
            sim_block_hash: hash(125),
            sim_block_number: 0,
            account_is_staked: false,
            valid_time_range: ValidTimeRange::default(),
            entity_infos: EntityInfos::default(),
            aggregator: None,
            da_gas_data: Default::default(),
            filter_id: None,
            perms: UserOperationPermissions::default(),
            sender_is_7702: false,
            reservoir_gas: None,
        }
    }

    #[tokio::test]
    async fn test_check_fees_rechecks_glamsterdam_state_gas_on_l1() {
        let mut entry_point = MockEntryPointV0_6::new();
        entry_point
            .expect_get_deposit_info()
            .returning(|_, _| Ok(DepositInfo::default()));
        let proposer = glamsterdam_proposer(entry_point);
        let cs = proposer.settings.chain_spec.at_timestamp(0).into_owned();
        let fees = GasFees {
            max_fee_per_gas: 10_000,
            max_priority_fee_per_gas: 0,
        };

        // A self-paying op priced as if its deposit were not zero, then with the refund write.
        let probe = op_with_sender_and_fees(address(1), 10_000, 0, 0);
        let funded = PvgState {
            sender_deposit_is_zero: Some(false),
            authority: None,
        };
        let without_state = probe.required_pre_verification_gas(&cs, 1, 0, Some(0.5), &funded);
        let underpaid = pool_op(op_with_sender_and_fees(
            address(1),
            10_000,
            0,
            without_state,
        ));
        // Headroom: the PVG value is part of the packed op, so its own bytes add calldata gas.
        let paid = pool_op(op_with_sender_and_fees(
            address(1),
            10_000,
            0,
            without_state + 97_920 + 1_000,
        ));

        let states = proposer
            .load_pvg_states(&[underpaid.clone(), paid.clone()], hash(125))
            .await;
        assert_eq!(states[0].sender_deposit_is_zero, Some(true));

        // On a non-DA chain the PVG check still runs when state gas applies.
        let skipped = proposer
            .check_fees(
                underpaid,
                hash(125),
                &cs,
                None,
                1_000,
                fees,
                fees,
                states[0],
            )
            .await;
        assert!(skipped.is_none());
        let kept = proposer
            .check_fees(paid, hash(125), &cs, None, 1_000, fees, fees, states[1])
            .await
            .expect("op paying the state gas is kept");
        assert_eq!(kept.state_gas, 97_920);
    }

    #[tokio::test]
    async fn test_load_pvg_states_prices_worst_case_when_state_read_fails() {
        let mut entry_point = MockEntryPointV0_6::new();
        entry_point
            .expect_get_deposit_info()
            .returning(|_, _| Err(anyhow::anyhow!("rpc down").into()));
        let proposer = glamsterdam_proposer(entry_point);
        let op = pool_op(op_with_sender_and_fees(address(1), 10_000, 0, 0));
        let states = proposer.load_pvg_states(&[op], hash(125)).await;
        assert_eq!(states, vec![PvgState::unknown()]);
    }

    #[tokio::test]
    async fn test_post_op_revert() {
        let op1 = op_with_sender(address(1));
        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op1.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::PostOpRevert, HandleOpsOut::PostOpRevert],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(bundle.rejected_ops, vec![op1]);
        assert!(bundle.ops_per_aggregator.is_empty());
    }

    #[tokio::test]
    async fn test_post_op_revert_underpriced_recheck_rejects_no_ops() {
        let op1 = op_with_sender(address(1));

        // The bundle call reports a postOp revert, but the per-op recheck is rejected on
        // fees before executing. That recheck proved nothing, so the op must not be
        // evicted -- and we must not fall through to "couldn't identify the offender,
        // remove everything" either.
        let res = mock_make_bundle_allow_error(
            vec![MockOp {
                op: op1.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::PostOpRevert, HandleOpsOut::Underpriced],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            EntryPointVersion::V0_6,
        )
        .await;

        assert!(
            matches!(res, Err(BundleProposerError::SimulationUnderpriced)),
            "expected SimulationUnderpriced, got {res:?}"
        );
    }

    #[tokio::test]
    async fn test_post_op_revert_two() {
        let op1 = op_with_sender(address(1));
        let op2 = op_with_sender(address(2));
        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![
                HandleOpsOut::PostOpRevert,
                HandleOpsOut::PostOpRevert,
                HandleOpsOut::Success,
                HandleOpsOut::Success,
            ],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(bundle.rejected_ops, vec![op1]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op2],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_post_op_revert_agg() {
        let aggregator_a_address = address(10);
        let unaggregated_op = op_with_sender(address(1));
        let aggregated_op_a1 =
            op_with_sender_aggregator(address(2), aggregator_a_address, Bytes::new());
        let aggregated_op_a2 =
            op_with_sender_aggregator(address(3), aggregator_a_address, Bytes::new());

        let aggregator_a_signature = 101;

        let agg_a = mock_signature_aggregator(aggregator_a_address, bytes(aggregator_a_signature));

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: unaggregated_op.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: aggregated_op_a1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: aggregated_op_a2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![MockAggregator {
                address: aggregator_a_address,
                signature: Box::new(move || Ok(Some(bytes(aggregator_a_signature)))),
            }],
            vec![
                HandleOpsOut::PostOpRevert, // bundle
                HandleOpsOut::Success,      // unaggregated check
                HandleOpsOut::PostOpRevert, // aggregated check
                HandleOpsOut::Success,      // after remove
            ],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![agg_a],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.rejected_ops,
            vec![aggregated_op_a2, aggregated_op_a1]
        );
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![unaggregated_op],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_condition_not_met_match() {
        let op = default_op();

        let mut expected_storage = ExpectedStorage::default();
        expected_storage.insert(address(1), U256::ZERO, U256::ZERO);
        let actual_storage = expected_storage.clone();

        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(move || {
                    Ok(SimulationResult {
                        expected_storage: expected_storage.clone(),
                        ..Default::default()
                    })
                }),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            true,
            actual_storage,
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_condition_not_met_mismatch() {
        let op = default_op();

        let mut expected_storage = ExpectedStorage::default();
        expected_storage.insert(address(1), U256::ZERO, U256::ZERO);
        let mut actual_storage = ExpectedStorage::default();
        actual_storage.insert(address(1), U256::ZERO, U256::from(1));

        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(move || {
                    Ok(SimulationResult {
                        expected_storage: expected_storage.clone(),
                        ..Default::default()
                    })
                }),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            true,
            actual_storage,
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert!(bundle.ops_per_aggregator.is_empty());
        assert_eq!(bundle.rejected_ops, vec![op]);
    }

    #[tokio::test]
    async fn test_condition_not_met_rejects_only_failing_ops() {
        let ops = (1..=4)
            .map(|n| op_with_sender(address(n)))
            .collect::<Vec<_>>();
        let passes = [false, true, false, true];

        let mut provider = MockEvmProvider::new();
        let mut context = ProposalContext::new(address(124));
        for (i, (op, passes)) in ops.iter().zip(passes).enumerate() {
            let storage_address = address(100 + i as u8);
            let mut expected_storage = ExpectedStorage::default();
            expected_storage.insert(storage_address, U256::ZERO, U256::ZERO);
            let actual = if passes {
                B256::ZERO
            } else {
                B256::with_last_byte(1)
            };
            provider
                .expect_batch_get_storage_at()
                .withf(move |a, _| *a == storage_address)
                .returning(move |_, _| Ok(vec![actual]));

            context
                .bundle_expected_storage
                .add(&expected_storage)
                .unwrap();
            context
                .groups_by_aggregator
                .entry(Address::ZERO)
                .or_default()
                .ops_with_simulations
                .push(OpWithSimulation {
                    op: op.clone(),
                    simulation: SimulationResult {
                        expected_storage,
                        ..Default::default()
                    },
                    sponsored_da_gas: 0,
                    state_gas: 0,
                    reservoir_gas: None,
                    sponsorship_max_cost: None,
                });
        }

        let chain_spec = ChainSpec::default();
        let mut entry_point = MockEntryPointV0_6::new();
        entry_point
            .expect_address()
            .return_const(chain_spec.entry_point_address_v0_6);
        let (event_sender, mut event_receiver) = broadcast::channel(16);
        let proposer = BundleProposerImpl::new(
            "test".to_string(),
            ProvidersWithEntryPoint::new(
                Arc::new(provider),
                Arc::new(entry_point),
                None::<Arc<MockDAGasOracleSync>>,
                Arc::new(MockFeeEstimator::new()),
            ),
            BundleProposerProviders::new(MockSimulator::new()),
            Settings {
                chain_spec,
                target_bundle_gas: 10_000_000,
                max_bundle_gas: 25_000_000,
                da_gas_tracking_enabled: false,
                max_expected_storage_slots: MAX_EXPECTED_STORAGE_SLOTS,
                verification_gas_limit_efficiency_reject_threshold: 0.5,
                submission_proxy: None,
            },
            event_sender,
        );

        proposer.check_conditions_met(&mut context).await;

        let expected_rejected = vec![ops[0].clone(), ops[2].clone()];
        assert_eq!(
            context.iter_ops().cloned().collect::<Vec<_>>(),
            vec![ops[1].clone(), ops[3].clone()]
        );
        assert_eq!(
            context
                .rejected_ops
                .iter()
                .map(|(op, _)| op.clone())
                .collect::<Vec<_>>(),
            expected_rejected
        );
        assert_eq!(
            context
                .bundle_expected_storage
                .inner
                .0
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![address(101), address(103)]
        );

        let mut rejected_hashes = vec![];
        while let Ok(event) = event_receiver.try_recv() {
            if let BuilderEventKind::RejectedOp {
                op_hash,
                reason: OpRejectionReason::ConditionNotMet(_),
            } = event.event.kind
            {
                rejected_hashes.push(op_hash);
            }
        }
        assert_eq!(
            rejected_hashes,
            expected_rejected
                .iter()
                .map(|op| op.hash())
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn test_single_uo_max_expected_storage_slots() {
        let op = default_op();
        let mut expected_storage = ExpectedStorage::default();
        for _ in 0..=MAX_EXPECTED_STORAGE_SLOTS {
            expected_storage.insert(Address::random(), U256::ZERO, U256::ZERO);
        }

        let bundle = mock_make_bundle(
            vec![MockOp {
                op,
                simulation_result: Box::new(move || {
                    Ok(SimulationResult {
                        expected_storage: expected_storage.clone(),
                        ..Default::default()
                    })
                }),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert!(bundle.is_empty())
    }

    #[tokio::test]
    async fn test_skip_max_expected_storage_slots() {
        let op0 = op_with_sender(address(1));
        let op1 = op_with_sender(address(2));
        let mut expected_storage0 = ExpectedStorage::default();
        for _ in 0..MAX_EXPECTED_STORAGE_SLOTS {
            expected_storage0.insert(Address::random(), U256::ZERO, U256::ZERO);
        }
        let mut expected_storage1 = ExpectedStorage::default();
        expected_storage1.insert(Address::random(), U256::ZERO, U256::ZERO);

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op0.clone(),
                    simulation_result: Box::new(move || {
                        Ok(SimulationResult {
                            expected_storage: expected_storage0.clone(),
                            ..Default::default()
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(move || {
                        Ok(SimulationResult {
                            expected_storage: expected_storage1.clone(),
                            ..Default::default()
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op0],
                ..Default::default()
            }]
        );
        assert_eq!(
            bundle.expected_storage.num_slots(),
            MAX_EXPECTED_STORAGE_SLOTS
        );
    }

    #[tokio::test]
    async fn test_submitter_proxy() {
        let op = default_op();
        let proxy_address = address(1);

        let mut proxy = MockSubmissionProxy::new();
        proxy.expect_address().returning(move || proxy_address);

        // will throw if proxy doesn't match
        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            Some(proxy),
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_submitter_proxy_revert() {
        let op = default_op();
        let op_hash = op.hash();
        let proxy_address = address(1);
        let bytes = bytes(1);
        let cloned_bytes = bytes.clone();

        let mut proxy = MockSubmissionProxy::new();
        proxy.expect_address().returning(move || proxy_address);
        proxy
            .expect_process_revert()
            .withf(move |b, _| *b == cloned_bytes)
            .returning(move |_, _| vec![op_hash]);

        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Revert(bytes)],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            Some(proxy),
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(bundle.ops_per_aggregator, vec![]);
    }

    #[tokio::test]
    async fn test_underpriced_validation_call_rejects_no_ops() {
        let op = default_op();

        // The node rejects the validation call on fees alone, before executing it.
        // The bundle must fail with `SimulationUnderpriced` so the sender escalates
        // fees, and no op may be blamed for it.
        let res = mock_make_bundle_allow_error(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Underpriced],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            EntryPointVersion::V0_6,
        )
        .await;

        assert!(
            matches!(res, Err(BundleProposerError::SimulationUnderpriced)),
            "expected SimulationUnderpriced, got {res:?}"
        );
    }

    #[tokio::test]
    async fn test_ambiguous_revert_single_op_removed() {
        let op = op_with_sender(address(1));

        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Revert(bytes(1))],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(bundle.ops_per_aggregator, vec![]);
        assert_eq!(bundle.rejected_ops, vec![op]);
        assert_eq!(bundle.suspect_ops, vec![]);
    }

    #[tokio::test]
    async fn test_ambiguous_revert_multi_op_marks_suspect() {
        let op0 = op_with_sender(address(1));
        let op1 = op_with_sender(address(2));

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op0.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Revert(bytes(1))],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(bundle.ops_per_aggregator, vec![]);
        assert_eq!(bundle.rejected_ops, vec![]);
        assert_eq!(bundle.suspect_ops.len(), 2);
        assert!(bundle.suspect_ops.contains(&op0));
        assert!(bundle.suspect_ops.contains(&op1));
    }

    #[tokio::test]
    async fn test_bundle_expected_storage_remove() {
        let op0 = op_with_sender(address(1));
        let op1 = op_with_sender(address(2));

        let address0 = Address::random();
        let mut expected_storage0 = ExpectedStorage::default();
        expected_storage0.insert(address0, U256::ZERO, U256::ZERO);
        expected_storage0.insert(address0, U256::from(1), U256::ZERO);
        let mut expected_storage1 = ExpectedStorage::default();
        expected_storage1.insert(address0, U256::ZERO, U256::ZERO);
        expected_storage1.insert(address0, U256::from(2), U256::ZERO);
        let expected_storage1_clone = expected_storage1.clone();

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op0.clone(),
                    simulation_result: Box::new(move || {
                        Ok(SimulationResult {
                            expected_storage: expected_storage0.clone(),
                            ..Default::default()
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(move || {
                        Ok(SimulationResult {
                            expected_storage: expected_storage1.clone(),
                            ..Default::default()
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![
                HandleOpsOut::FailedOp(0, "AA25: invalid nonce".to_string()),
                HandleOpsOut::Success,
            ],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(bundle.rejected_ops, vec![op0]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op1],
                ..Default::default()
            }]
        );
        assert_eq!(bundle.expected_storage.0, expected_storage1_clone.0);
    }

    #[tokio::test]
    async fn test_trusted_op() {
        let op = default_op();
        let bundle = mock_make_bundle(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions {
                    trusted: true,
                    ..Default::default()
                },
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_trusted_untrusted_ops() {
        let op0 = op_with_sender(address(1));
        let op1 = op_with_sender(address(2));
        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op0.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions {
                        trusted: true,
                        ..Default::default()
                    },
                    reservoir_gas: None,
                },
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op0, op1],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_underpriced_op_perms() {
        let op0 = op_with_sender_and_fees(address(1), 7500, 0, DEFAULT_PVG); // accept
        let op1 = op_with_sender_and_fees(address(2), 7499, 0, DEFAULT_PVG); // reject w/o remove
        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op0.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions {
                        underpriced_bundle_pct: Some(75),
                        ..Default::default()
                    },
                    reservoir_gas: None,
                },
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions {
                        underpriced_bundle_pct: Some(75),
                        ..Default::default()
                    },
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            10000,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op0],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_underpriced_op_perms_pvg() {
        let cs = ChainSpec {
            da_pre_verification_gas: true,
            ..Default::default()
        };
        let mock_op0 = op_with_sender_and_fees(address(1), 10000, 0, DEFAULT_PVG);
        let required_pvg = mock_op0.required_pre_verification_gas(
            &cs,
            1,
            DEFAULT_DA_PVG,
            Some(0.5),
            &PvgState::unknown(),
        );

        let op0 = op_with_sender_and_fees(address(1), 10000, 0, math::percent(required_pvg, 75)); // accept
        let op1 =
            op_with_sender_and_fees(address(2), 10000, 0, math::percent(required_pvg, 75 - 1)); // reject w/o remove
        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op0.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions {
                        underpriced_bundle_pct: Some(75),
                        ..Default::default()
                    },
                    reservoir_gas: None,
                },
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions {
                        underpriced_bundle_pct: Some(75),
                        ..Default::default()
                    },
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            10000,
            0,
            false,
            ExpectedStorage::default(),
            true, // da_gas_tracking_enabled == dynamic PVG
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op0],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_sponsorship_budget_includes_da_fee_cap_and_headroom() {
        let op = op_with_gas(0, 10_000, 10_000, false);
        let unbuffered_cost = op.bundle_gas_limit(&ChainSpec::default(), Some(1));
        let buffered_cost = (unbuffered_cost * 105).div_ceil(100);

        // The same zero-fee op is affordable until DA or the actual transaction
        // fee cap increases. Underpriced permissions must not bypass its budget.
        for (da_gas, fee_cap, discount, max_cost, accepted) in [
            (Some(0), 1, None, 1_000_000, true),
            (Some(2_000_000), 1, None, 1_000_000, false),
            (Some(2_000_000), 1, Some(0), 1_000_000, false),
            (Some(0), 100, None, 1_000_000, false),
            (None, 100, None, 1_000_000, false),
            (Some(0), 1, None, unbuffered_cost, false),
            (Some(0), 1, None, buffered_cost - 1, false),
            (Some(0), 1, None, buffered_cost, true),
        ] {
            let chain_spec = ChainSpec {
                da_pre_verification_gas: da_gas.is_some(),
                ..Default::default()
            };
            assert_eq!(
                check_sponsored_op_fees(
                    chain_spec,
                    op.clone(),
                    da_gas,
                    fee_cap,
                    discount,
                    max_cost
                )
                .await,
                accepted,
                "DA {da_gas:?}, fee cap {fee_cap}, discount {discount:?}, budget {max_cost}"
            );
        }
    }

    #[tokio::test]
    async fn test_sponsorship_budget_includes_calldata_floor() {
        let chain_spec = ChainSpec {
            eip7623_enabled: true,
            ..Default::default()
        };
        let op = UserOperationBuilder::new(
            &chain_spec,
            UserOperationRequiredFields {
                call_gas_limit: 1_000,
                verification_gas_limit: 1_000,
                call_data: Bytes::from(vec![1u8; 4096]),
                ..Default::default()
            },
        )
        .build();
        let standard_cost = (op.bundle_gas_limit(&chain_spec, Some(1)) * 105).div_ceil(100);
        let floor_cost = chain_spec.transaction_intrinsic_gas()
            + (BUNDLE_BYTE_OVERHEAD as u128 + 32) * chain_spec.calldata_floor_non_zero_byte_gas()
            + op.calldata_floor_gas_limit(&chain_spec);
        let buffered_floor_cost = (floor_cost * 105).div_ceil(100);
        assert!(
            floor_cost > standard_cost,
            "calldata floor ({floor_cost}) must exceed buffered standard gas ({standard_cost})"
        );

        for (max_cost, accepted) in [
            (standard_cost, false),
            (buffered_floor_cost - 1, false),
            (buffered_floor_cost, true),
        ] {
            assert_eq!(
                check_sponsored_op_fees(chain_spec.clone(), op.clone(), None, 1, None, max_cost)
                    .await,
                accepted,
                "budget {max_cost}"
            );
        }
    }

    #[tokio::test]
    async fn test_sponsorship_budget_skips_unsupported_aggregator() {
        let chain_spec = ChainSpec::default();
        let op = op_with_gas(0, 10_000, 10_000, false).transform_for_aggregator(
            address(1),
            AggregatorCosts::default(),
            Bytes::new(),
        );
        assert!(!check_sponsored_op_fees(chain_spec, op, None, 1, None, u128::MAX).await);
    }

    async fn check_sponsored_op_fees(
        chain_spec: ChainSpec,
        op: UserOperation,
        da_gas: Option<u128>,
        fee_cap: u128,
        discount: Option<u32>,
        max_cost: u128,
    ) -> bool {
        let block_hash = hash(125);
        let mut entry_point = MockEntryPointV0_6::new();
        entry_point
            .expect_address()
            .return_const(chain_spec.entry_point_address_v0_6);
        if let Some(da_gas) = da_gas {
            entry_point
                .expect_calc_da_gas()
                .times(1)
                .withf(move |_, block, price, size| {
                    *block == block_hash.into() && *price == fee_cap && *size == 1
                })
                .returning(move |_, _, _, _| Ok((da_gas, DAGasData::Empty, DAGasBlockData::Empty)));
        }
        // No EVM RPC expectations: checking the budget adds no network calls.
        let proposer = BundleProposerImpl::new(
            "test".to_string(),
            ProvidersWithEntryPoint::new(
                Arc::new(MockEvmProvider::new()),
                Arc::new(entry_point),
                None::<Arc<MockDAGasOracleSync>>,
                Arc::new(MockFeeEstimator::new()),
            ),
            BundleProposerProviders::new(MockSimulator::new()),
            Settings {
                chain_spec: chain_spec.clone(),
                target_bundle_gas: 10_000_000,
                max_bundle_gas: 25_000_000,
                da_gas_tracking_enabled: true,
                max_expected_storage_slots: MAX_EXPECTED_STORAGE_SLOTS,
                verification_gas_limit_efficiency_reject_threshold: 0.5,
                submission_proxy: None,
            },
            broadcast::channel(16).0,
        );
        let pool_op = PoolOperation {
            uo: op.into(),
            entry_point: chain_spec.entry_point_address_v0_6,
            aggregator: None,
            valid_time_range: ValidTimeRange::default(),
            expected_code_hash: B256::ZERO,
            sim_block_hash: block_hash,
            sim_block_number: 0,
            account_is_staked: false,
            entity_infos: EntityInfos::default(),
            da_gas_data: DAGasData::Empty,
            filter_id: None,
            perms: UserOperationPermissions {
                bundler_sponsorship: Some(BundlerSponsorship {
                    max_cost: U256::from(max_cost),
                    valid_until: u64::MAX,
                }),
                underpriced_bundle_pct: discount,
                ..Default::default()
            },
            sender_is_7702: false,
            reservoir_gas: None,
        };
        proposer
            .check_fees(
                pool_op,
                block_hash,
                &chain_spec,
                None,
                1,
                GasFees {
                    max_fee_per_gas: 1,
                    max_priority_fee_per_gas: 0,
                },
                GasFees {
                    max_fee_per_gas: fee_cap,
                    max_priority_fee_per_gas: 0,
                },
                PvgState::unknown(),
            )
            .await
            .is_some()
    }

    #[tokio::test]
    async fn test_bundle_does_not_pool_sponsorship_budgets() {
        let expensive_op = op_with_sender_and_fees(address(1), 0, 0, 0);
        let affordable_op = op_with_sender_and_fees(address(2), 0, 0, 0);
        let mock_ops = [
            (expensive_op, U256::from(1)),
            (affordable_op.clone(), U256::MAX),
        ]
        .into_iter()
        .map(|(op, max_cost)| MockOp {
            op,
            simulation_result: Box::new(|| Ok(SimulationResult::default())),
            perms: UserOperationPermissions {
                bundler_sponsorship: Some(BundlerSponsorship {
                    max_cost,
                    valid_until: u64::MAX,
                }),
                ..Default::default()
            },
            reservoir_gas: None,
        })
        .collect();
        let bundle = mock_make_bundle(
            mock_ops,
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            100,
            10,
            false,
            ExpectedStorage::default(),
            true,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;
        assert_eq!(bundle.iter_ops().collect::<Vec<_>>(), vec![&affordable_op]);
        assert!(bundle.rejected_ops.is_empty());
    }

    #[tokio::test]
    async fn test_bundler_sponsorship_skip_fee_check() {
        let mock_op = op_with_sender_and_fees(address(1), 0, 0, 0); // Zero fees
        let perms = UserOperationPermissions {
            bundler_sponsorship: Some(BundlerSponsorship {
                max_cost: U256::from(1000000000000_u64), // High enough max cost
                valid_until: u64::MAX,                   // Never expires
            }),
            ..Default::default()
        };

        let bundle = mock_make_bundle(
            vec![MockOp {
                op: mock_op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms,
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            100,
            10,
            false,
            ExpectedStorage::default(),
            true,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await;

        // Operation should be included despite having zero fees
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![mock_op],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_bundler_sponsorship_expired() {
        let mock_op = op_with_sender_and_fees(address(1), 0, 0, 0); // Zero fees
        let perms = UserOperationPermissions {
            bundler_sponsorship: Some(BundlerSponsorship {
                max_cost: U256::from(1000), // High enough max cost
                valid_until: u64::MAX,      // Never expires
            }),
            ..Default::default()
        };
        let error = mock_make_bundle_allow_error(
            vec![MockOp {
                op: mock_op.clone(),
                simulation_result: Box::new(|| {
                    Ok(SimulationResult {
                        valid_time_range: ValidTimeRange::from_genesis(200.into()), // Current time > valid_until
                        ..Default::default()
                    })
                }),
                perms,
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            10000,
            1000,
            false,
            ExpectedStorage::default(),
            true,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            EntryPointVersion::V0_6,
        )
        .await
        .expect_err("should fail to bundle");

        assert!(matches!(
            error,
            BundleProposerError::NoOperationsAfterFeeFilter
        ));
    }

    #[tokio::test]
    async fn test_bundler_sponsorship_over_max_cost() {
        let mock_op = op_with_gas(0, 100_000, 100_000, false); // High gas limits
        let perms = UserOperationPermissions {
            bundler_sponsorship: Some(BundlerSponsorship {
                max_cost: U256::from(1_000_000), // Max cost too low for gas price * gas limit
                valid_until: u64::MAX,
            }),
            ..Default::default()
        };

        let error = mock_make_bundle_allow_error(
            vec![MockOp {
                op: mock_op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms,
                reservoir_gas: None,
            }],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            10_000, // High base fee
            1_000,  // High priority fee
            false,
            ExpectedStorage::default(),
            true,
            vec![],
            None,
            U256::MAX,
            None,
            vec![],
            EntryPointVersion::V0_6,
        )
        .await
        .expect_err("should fail to bundle");

        assert!(matches!(
            error,
            BundleProposerError::NoOperationsAfterFeeFilter
        ));
    }

    #[tokio::test]
    async fn test_max_bundle_fee() {
        let gas_price = 1_000_000_000;
        // Create operations with different gas limits
        let op1 =
            op_with_sender_call_gas_limit_and_fees(address(1), 1_000_000, gas_price, gas_price);
        let op2 =
            op_with_sender_call_gas_limit_and_fees(address(2), 2_000_000, gas_price, gas_price);
        let op3 =
            op_with_sender_call_gas_limit_and_fees(address(3), 3_000_000, gas_price, gas_price);

        let cs = ChainSpec::default();
        let total_gas_cost = U256::from(
            op1.bundle_gas_limit(&cs, None)
                + op2.bundle_gas_limit(&cs, None)
                + op3.bundle_gas_limit(&cs, None),
        ) * U256::from(gas_price);

        // set max bundle fee to 1 gwei less than the total gas cost, op3 will be skipped
        let max_bundle_fee = total_gas_cost - U256::from(1_000_000_000);

        let bundle = mock_make_bundle(
            vec![
                MockOp {
                    op: op1.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op3.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            gas_price,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            max_bundle_fee,
            None,
        )
        .await;

        assert_eq!(bundle.entity_updates, vec![]);
        assert_eq!(bundle.rejected_ops, vec![]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op1, op2],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_7702_stale_auth_codeless_sender_rejected() {
        // Auth tuple nonce (0) is stale (chain nonce 1) and the sender has no
        // code: the op can never validate on chain, reject it. The innocent op
        // in the same bundle proceeds.
        let auth = Eip7702Auth::new_dummy(ChainSpec::default().id, address(7));
        let poison_op = op_with_sender_and_auth(address(1), auth);
        let innocent_op = op_with_sender(address(2));

        let bundle = make_bundle_with_7702_states(
            vec![
                MockOp {
                    op: poison_op.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: innocent_op.clone(),
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![(address(1), 1, Bytes::new())],
        )
        .await;

        assert_eq!(bundle.rejected_ops, vec![poison_op]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![innocent_op],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_7702_stale_auth_wrong_delegate_rejected() {
        // Stale tuple and the sender is delegated to a different address than
        // the tuple's: simulation (which overrode code with the tuple's
        // delegate) no longer reflects chain state, reject.
        let auth = Eip7702Auth::new_dummy(ChainSpec::default().id, address(7));
        let op = op_with_sender_and_auth(address(1), auth);

        let bundle = make_bundle_with_7702_states(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![(address(1), 1, eip7702_delegated_code(address(8)))],
        )
        .await;

        assert_eq!(bundle.rejected_ops, vec![op]);
        assert!(bundle.ops_per_aggregator.is_empty());
    }

    #[tokio::test]
    async fn test_7702_stale_auth_already_delegated_kept() {
        // Stale tuple but the delegation already landed on chain: the op
        // validates against the sender's real code, keep it.
        let delegate = address(7);
        let auth = Eip7702Auth::new_dummy(ChainSpec::default().id, delegate);
        let op = op_with_sender_and_auth(address(1), auth);

        let bundle = make_bundle_with_7702_states(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![(address(1), 1, eip7702_delegated_code(delegate))],
        )
        .await;

        assert_eq!(bundle.rejected_ops, vec![]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op],
                ..Default::default()
            }]
        );
    }

    #[tokio::test]
    async fn test_7702_valid_auth_kept() {
        // Tuple nonce matches the sender's current transaction count: the
        // tuple is still valid, keep the op.
        let auth = Eip7702Auth::new_dummy(ChainSpec::default().id, address(7));
        let op = op_with_sender_and_auth(address(1), auth);

        let bundle = make_bundle_with_7702_states(
            vec![MockOp {
                op: op.clone(),
                simulation_result: Box::new(|| Ok(SimulationResult::default())),
                perms: UserOperationPermissions::default(),
                reservoir_gas: None,
            }],
            vec![(address(1), 0, Bytes::new())],
        )
        .await;

        assert_eq!(bundle.rejected_ops, vec![]);
        assert_eq!(
            bundle.ops_per_aggregator,
            vec![UserOpsPerAggregator {
                user_ops: vec![op],
                ..Default::default()
            }]
        );
    }

    struct MockOp {
        op: UserOperation,
        simulation_result: Box<dyn Fn() -> Result<SimulationResult, SimulationError> + Send + Sync>,
        perms: UserOperationPermissions,
        reservoir_gas: Option<u128>,
    }

    struct MockAggregator {
        address: Address,
        signature: Box<dyn Fn() -> anyhow::Result<Option<Bytes>> + Send + Sync>,
    }

    async fn simple_make_bundle(mock_ops: Vec<MockOp>) -> Bundle<UserOperation> {
        mock_make_bundle(
            mock_ops,
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await
    }

    const MAX_EXPECTED_STORAGE_SLOTS: usize = 100;

    #[allow(clippy::too_many_arguments)]
    async fn mock_make_bundle(
        mock_ops: Vec<MockOp>,
        mock_aggregators: Vec<MockAggregator>,
        mock_handle_ops_call_results: Vec<HandleOpsOut>,
        mock_paymaster_deposits: Vec<U256>,
        base_fee: u128,
        max_priority_fee_per_gas: u128,
        notify_condition_not_met: bool,
        actual_storage: ExpectedStorage,
        da_gas_tracking_enabled: bool,
        aggregators: Vec<MockSignatureAggregator>,
        proxy: Option<MockSubmissionProxy>,
        max_bundle_fee: U256,
        max_transaction_size_bytes: Option<usize>,
    ) -> Bundle<UserOperation> {
        mock_make_bundle_allow_error(
            mock_ops,
            mock_aggregators,
            mock_handle_ops_call_results,
            mock_paymaster_deposits,
            base_fee,
            max_priority_fee_per_gas,
            notify_condition_not_met,
            actual_storage,
            da_gas_tracking_enabled,
            aggregators,
            proxy,
            max_bundle_fee,
            max_transaction_size_bytes,
            vec![],
            EntryPointVersion::V0_6,
        )
        .await
        .expect("should make a bundle")
    }

    // Make a bundle with default settings and the given EIP-7702 sender states
    // (sender, transaction count, code).
    async fn make_bundle_with_7702_states(
        mock_ops: Vec<MockOp>,
        mock_7702_sender_states: Vec<(Address, u64, Bytes)>,
    ) -> Bundle<UserOperation> {
        mock_make_bundle_allow_error(
            mock_ops,
            vec![],
            vec![HandleOpsOut::Success],
            vec![],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
            mock_7702_sender_states,
            EntryPointVersion::V0_6,
        )
        .await
        .expect("should make a bundle")
    }

    // Make a bundle of `op1`, which passes revalidation, and `op2`, which fails it with
    // `violations`. Each op's paymaster deposit read returns `deposit`.
    async fn make_bundle_with_failed_revalidation(
        op1: UserOperation,
        op2: UserOperation,
        violations: Vec<SimulationViolation>,
        entity_infos: EntityInfos,
        deposit: U256,
    ) -> Bundle<UserOperation> {
        mock_make_bundle(
            vec![
                MockOp {
                    op: op1,
                    simulation_result: Box::new(|| Ok(SimulationResult::default())),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
                MockOp {
                    op: op2,
                    simulation_result: Box::new(move || {
                        Err(SimulationError {
                            violation_error: ViolationError::Violations(violations.clone()),
                            entity_infos: Some(entity_infos),
                        })
                    }),
                    perms: UserOperationPermissions::default(),
                    reservoir_gas: None,
                },
            ],
            vec![],
            vec![HandleOpsOut::Success],
            vec![deposit; 2],
            0,
            0,
            false,
            ExpectedStorage::default(),
            false,
            vec![],
            None,
            U256::MAX,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn mock_make_bundle_allow_error(
        mock_ops: Vec<MockOp>,
        mock_aggregators: Vec<MockAggregator>,
        mock_handle_ops_call_results: Vec<HandleOpsOut>,
        mock_paymaster_deposits: Vec<U256>,
        base_fee: u128,
        max_priority_fee_per_gas: u128,
        notify_condition_not_met: bool,
        actual_storage: ExpectedStorage,
        da_gas_tracking_enabled: bool,
        aggregators: Vec<MockSignatureAggregator>,
        proxy: Option<MockSubmissionProxy>,
        max_bundle_fee: U256,
        max_transaction_size_bytes: Option<usize>,
        mock_7702_sender_states: Vec<(Address, u64, Bytes)>,
        entry_point_version: EntryPointVersion,
    ) -> BundleProposerResult<Bundle<UserOperation>> {
        mock_make_bundle_at(
            mock_ops,
            mock_aggregators,
            mock_handle_ops_call_results,
            mock_paymaster_deposits,
            base_fee,
            max_priority_fee_per_gas,
            notify_condition_not_met,
            actual_storage,
            da_gas_tracking_enabled,
            aggregators,
            proxy,
            max_bundle_fee,
            max_transaction_size_bytes,
            mock_7702_sender_states,
            entry_point_version,
            ForkActivation::Never,
            0,
            None,
            vec![],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn mock_make_bundle_at(
        mock_ops: Vec<MockOp>,
        mock_aggregators: Vec<MockAggregator>,
        mock_handle_ops_call_results: Vec<HandleOpsOut>,
        mock_paymaster_deposits: Vec<U256>,
        base_fee: u128,
        max_priority_fee_per_gas: u128,
        notify_condition_not_met: bool,
        actual_storage: ExpectedStorage,
        da_gas_tracking_enabled: bool,
        aggregators: Vec<MockSignatureAggregator>,
        proxy: Option<MockSubmissionProxy>,
        max_bundle_fee: U256,
        max_transaction_size_bytes: Option<usize>,
        mock_7702_sender_states: Vec<(Address, u64, Bytes)>,
        entry_point_version: EntryPointVersion,
        glamsterdam_activation: ForkActivation,
        block_timestamp: u64,
        reservoir_simulation: Option<ReservoirSimulation>,
        // The hashes of the ops each bundle check should send, if given. Each result in
        // `mock_handle_ops_call_results` is then used exactly once.
        expected_handle_ops_bundles: Vec<Vec<B256>>,
    ) -> BundleProposerResult<Bundle<UserOperation>> {
        let mut chain_spec = ChainSpec {
            da_pre_verification_gas: da_gas_tracking_enabled,
            max_transaction_size_bytes: max_transaction_size_bytes.unwrap_or(usize::MAX),
            eip7623_enabled: glamsterdam_activation != ForkActivation::Never,
            glamsterdam_activation,
            bundle_simulation_omit_gas_fees: reservoir_simulation
                .as_ref()
                .is_some_and(|simulation| simulation.omit_gas_fees),
            ..Default::default()
        };
        let sender_eoa = address(124);
        let current_block_hash = hash(125);
        let expected_code_hash = hash(126);
        let proxy_address = proxy.as_ref().map(|p| p.address());
        let ops: Vec<_> = mock_ops
            .iter()
            .map(
                |MockOp {
                     op,
                     perms,
                     reservoir_gas,
                     ..
                 }| PoolOperation {
                    uo: op.clone().into(),
                    expected_code_hash,
                    entry_point: chain_spec.entry_point_address_v0_6,
                    sim_block_hash: current_block_hash,
                    sim_block_number: 0,
                    account_is_staked: false,
                    valid_time_range: ValidTimeRange::default(),
                    entity_infos: EntityInfos::default(),
                    aggregator: None,
                    da_gas_data: Default::default(),
                    filter_id: None,
                    perms: perms.clone(),
                    sender_is_7702: false,
                    reservoir_gas: *reservoir_gas,
                },
            )
            .collect();

        let simulations_by_op: Arc<HashMap<B256, MockOp>> = Arc::from(
            mock_ops
                .into_iter()
                .map(|op| (op.op.hash(), op))
                .collect::<HashMap<_, _>>(),
        );
        let simulations_by_op_cloned: Arc<HashMap<_, _>> = Arc::clone(&simulations_by_op);

        let mut simulator = MockSimulator::new();
        simulator
            .expect_simulate_validation()
            .withf(move |op, &trusted, &block_hash, &code_hash| {
                block_hash == current_block_hash
                    && code_hash == Some(expected_code_hash)
                    && simulations_by_op_cloned[&op.hash()].perms.trusted == trusted
            })
            .returning(move |op, _, _, _| {
                simulations_by_op[&op.hash()].simulation_result.as_ref()()
            });
        let mut entry_point = MockEntryPointV0_6::new();
        entry_point
            .expect_version()
            .returning(move || entry_point_version);
        entry_point
            .expect_address()
            .return_const(chain_spec.entry_point_address_v0_6);
        if expected_handle_ops_bundles.is_empty() {
            for call_res in mock_handle_ops_call_results {
                entry_point
                    .expect_call_handle_ops()
                    .times(..=1)
                    .withf(move |_, &b, _, _, &p, _| b == sender_eoa && p == proxy_address)
                    .return_once(|_, _, _, _, _, _| Ok(call_res));
            }
        } else {
            assert_eq!(
                expected_handle_ops_bundles.len(),
                mock_handle_ops_call_results.len()
            );
            for (call_res, expected) in mock_handle_ops_call_results
                .into_iter()
                .zip(expected_handle_ops_bundles)
            {
                entry_point
                    .expect_call_handle_ops()
                    .times(1)
                    .withf(move |ops, &b, _, _, &p, _| {
                        b == sender_eoa
                            && p == proxy_address
                            && ops
                                .iter()
                                .flat_map(|group| &group.user_ops)
                                .map(|op| op.hash())
                                .eq(expected.iter().copied())
                    })
                    .return_once(|_, _, _, _, _, _| Ok(call_res));
            }
        }
        for deposit in mock_paymaster_deposits {
            entry_point
                .expect_balance_of()
                .times(..=1)
                .return_once(move |_, _| Ok(deposit));
        }
        // Self-paying senders are read for the Glamsterdam zero-deposit term (v0.6 reads the whole
        // deposit info); give them a deposit so the tests price only the gas schedule, except
        // `EMPTY_DEPOSIT_SENDERS`.
        let self_paying_senders: HashSet<Address> = ops
            .iter()
            .filter(|op| op.uo.paymaster().is_none())
            .map(|op| op.uo.sender())
            .collect();
        entry_point
            .expect_get_deposit_info()
            .withf(move |address, _| self_paying_senders.contains(address))
            .returning(|address, _| {
                Ok(DepositInfo {
                    deposit: if EMPTY_DEPOSIT_SENDERS.contains(&address) {
                        U256::ZERO
                    } else {
                        U256::from(1_000_000_000_000_000_000_u128)
                    },
                    ..Default::default()
                })
            });

        let signatures_by_aggregator: HashMap<_, _> = mock_aggregators
            .into_iter()
            .map(|agg| (agg.address, agg.signature))
            .collect();

        let mut provider = MockEvmProvider::new();
        provider
            .expect_get_latest_block_hash_number_and_timestamp()
            .returning(move || Ok((current_block_hash, 0, 0)));
        if let Some(simulation) = reservoir_simulation {
            let entry_point_address = chain_spec.entry_point_address_v0_6;
            entry_point.expect_get_send_bundle_transaction().returning(
                move |_, sender, gas_limit, fees, _| {
                    TransactionRequest::default()
                        .from(sender)
                        .to(entry_point_address)
                        .gas_limit(gas_limit)
                        .max_fee_per_gas(fees.max_fee_per_gas)
                        .max_priority_fee_per_gas(fees.max_priority_fee_per_gas)
                },
            );
            provider
                .expect_request::<(serde_json::Value, BlockId), serde_json::Value>()
                .times(1)
                .returning(move |method, (payload, _)| {
                    assert_eq!(method, "eth_simulateV1");
                    // Validation mode, which gives calls a reservoir
                    assert_eq!(payload["validation"], true);
                    let block = &payload["blockStateCalls"][0];
                    let calls = block["calls"].as_array().unwrap();
                    assert_eq!(calls.len(), 2, "the probe, then the bundle");
                    let probe_gas: U256 = serde_json::from_value(calls[0]["gas"].clone()).unwrap();
                    assert!(
                        probe_gas > U256::from(TX_MAX_GAS_LIMIT),
                        "probe has a reservoir"
                    );
                    let call = &calls[1];
                    let gas: U256 = serde_json::from_value(call["gas"].clone()).unwrap();
                    assert_eq!(gas, U256::from(simulation.tx_gas), "simulated tx.gas");
                    // Room for the bundle after the probe, and no more: a node rejects an
                    // override above its block gas limit and its `rpc.gascap`
                    let block_gas_limit: U256 =
                        serde_json::from_value(block["blockOverrides"]["gasLimit"].clone())
                            .unwrap();
                    assert_eq!(
                        block_gas_limit,
                        probe_gas.max(gas)
                            + U256::from(rundler_provider::RESERVOIR_PROBE_GAS_HEADROOM),
                        "block gas limit"
                    );
                    let txs: Vec<TransactionRequest> =
                        serde_json::from_value(block["calls"].clone()).unwrap();
                    let (probe, bundle) = (&txs[0], &txs[1]);
                    assert_eq!(bundle.from, Some(sender_eoa));
                    assert_eq!(bundle.nonce, None, "the sender's next nonce");
                    if simulation.omit_gas_fees {
                        // At a gas price of 0, as the normal bundle's validation call on such a
                        // chain
                        assert_eq!(block["blockOverrides"]["baseFeePerGas"], "0x0");
                        for tx in [probe, bundle] {
                            assert_eq!(tx.max_fee_per_gas, None);
                            assert_eq!(tx.max_priority_fee_per_gas, None);
                        }
                    } else {
                        // The bundle's fees at the node's base fee for the next block, as it
                        // will be sent, and the probe pays them from a sender of its own, funded
                        // for its gas at the fee cap
                        assert!(
                            block["blockOverrides"].get("baseFeePerGas").is_none(),
                            "base fee override"
                        );
                        for tx in [probe, bundle] {
                            assert_eq!(
                                tx.max_fee_per_gas,
                                Some(base_fee + max_priority_fee_per_gas)
                            );
                            assert_eq!(tx.max_priority_fee_per_gas, Some(max_priority_fee_per_gas));
                        }
                        let state_override: StateOverride =
                            serde_json::from_value(block["stateOverrides"].clone()).unwrap();
                        let probe_sender = probe.from.unwrap();
                        assert_ne!(probe_sender, sender_eoa);
                        let probe_balance = state_override[&probe_sender].balance.unwrap();
                        assert!(
                            probe_balance
                                >= probe_gas * U256::from(base_fee + max_priority_fee_per_gas)
                        );
                    }
                    if let Some((code, message)) = simulation.rpc_error {
                        return Err(rundler_provider::ProviderError::RPC(
                            alloy_json_rpc::RpcError::ErrorResp(alloy_json_rpc::ErrorPayload {
                                code,
                                message: message.into(),
                                data: None,
                            }),
                        ));
                    }
                    Ok(simulation.response(entry_point_address))
                });
        }

        for (sender, transaction_count, code) in mock_7702_sender_states {
            provider
                .expect_get_transaction_count()
                .withf(move |&a, _| a == sender)
                .returning(move |_, _| Ok(transaction_count));
            provider
                .expect_get_code()
                .withf(move |&a, _| a == sender)
                .returning(move |_, _| Ok(code.clone()));
        }

        let bundle_fees = GasFees {
            max_fee_per_gas: base_fee + max_priority_fee_per_gas,
            max_priority_fee_per_gas,
        };
        let required_op_fees = bundle_fees;

        let fee_estimator = MockFeeEstimator::new();

        if notify_condition_not_met {
            for (addr, slots) in actual_storage.0.into_iter() {
                let values = slots.values().cloned().collect::<Vec<_>>();
                provider
                    .expect_batch_get_storage_at()
                    .withf(move |a, s| *a == addr && s.iter().all(|slot| slots.contains_key(slot)))
                    .returning(move |_, _| Ok(values.clone()));
            }
        }

        entry_point
            .expect_aggregate_signatures()
            .returning(move |address, _| Ok(signatures_by_aggregator[&address]().unwrap()));

        // Mock calc_da_gas for when da_gas_data is Empty (used by bundler sponsorship tests)
        entry_point
            .expect_calc_da_gas()
            .returning(move |_, _, _, _| {
                Ok((DEFAULT_DA_PVG, DAGasData::Empty, DAGasBlockData::Empty))
            });

        let (event_sender, _) = broadcast::channel(16);

        let mut da_oracle = MockDAGasOracleSync::new();
        let block_data = DAGasBlockData::Bedrock(BedrockDAGasBlockData {
            base_fee_scalar: 1,
            l1_base_fee: 1,
            blob_base_fee: 1,
            blob_base_fee_scalar: 1,
        });
        let bd_cloned = block_data.clone();
        da_oracle
            .expect_da_block_data()
            .returning(move |_| Ok(bd_cloned.clone()));
        da_oracle
            .expect_calc_da_gas_sync()
            .returning(move |_, bd, _, _| {
                assert_eq!(*bd, block_data);
                DEFAULT_DA_PVG
            });

        let mut registry = ContractRegistry::<Arc<dyn SignatureAggregator>>::default();
        for agg in aggregators {
            registry.register(agg.address(), Arc::new(agg));
        }
        chain_spec.set_signature_aggregators(Arc::new(registry));

        let submission_proxy: Option<Arc<dyn SubmissionProxy>> =
            proxy.map(|p| Arc::new(p) as Arc<dyn SubmissionProxy>);

        let proposer = BundleProposerImpl::new(
            "test".to_string(),
            ProvidersWithEntryPoint::new(
                Arc::new(provider),
                Arc::new(entry_point),
                Some(Arc::new(da_oracle)),
                Arc::new(fee_estimator),
            ),
            BundleProposerProviders::new(simulator),
            Settings {
                chain_spec,
                target_bundle_gas: 10_000_000,
                max_bundle_gas: 25_000_000,
                da_gas_tracking_enabled,
                max_expected_storage_slots: MAX_EXPECTED_STORAGE_SLOTS,
                verification_gas_limit_efficiency_reject_threshold: 0.5,
                submission_proxy,
            },
            event_sender,
        );

        proposer
            .propose_typed_bundle(BundleProposalRequest {
                ops,
                sender_eoa,
                nonce: 0,
                block_hash: current_block_hash,
                block_timestamp,
                max_bundle_fee,
                bundle_fees,
                base_fee,
                required_op_fees,
                condition_not_met: notify_condition_not_met,
            })
            .await
    }

    fn address(n: u8) -> Address {
        let mut bytes = [0_u8; 20];
        bytes[0] = n;
        Address::from_slice(&bytes)
    }

    fn hash(n: u8) -> B256 {
        let mut bytes = [0_u8; 32];
        bytes[0] = n;
        B256::from_slice(&bytes)
    }

    fn bytes(n: u8) -> Bytes {
        Bytes::from([n])
    }

    // UOs require PVG to pass the PVG check even when fees are 0
    const DEFAULT_PVG: u128 = 1_000_000;

    /// Self-paying senders whose EntryPoint deposit is empty in `mock_make_bundle_at`
    const EMPTY_DEPOSIT_SENDERS: [Address; 2] =
        [Address::repeat_byte(0xD1), Address::repeat_byte(0xD2)];
    const DEFAULT_DA_PVG: u128 = 100_000;

    fn op_with_sender(sender: Address) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            sender,
            pre_verification_gas: DEFAULT_PVG,
            ..Default::default()
        })
    }

    fn op_with_sender_paymaster(sender: Address, paymaster: Address) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            sender,
            paymaster_and_data: paymaster.to_vec().into(),
            pre_verification_gas: DEFAULT_PVG,
            ..Default::default()
        })
    }

    fn op_with_sender_paymaster_and_max_fee(
        sender: Address,
        paymaster: Address,
        max_fee_per_gas: u128,
    ) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            sender,
            paymaster_and_data: paymaster.to_vec().into(),
            pre_verification_gas: DEFAULT_PVG,
            max_fee_per_gas,
            ..Default::default()
        })
    }

    fn op_with_sender_factory(sender: Address, factory: Address) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            sender,
            init_code: factory.to_vec().into(),
            pre_verification_gas: DEFAULT_PVG,
            ..Default::default()
        })
    }

    fn op_with_sender_aggregator(
        sender: Address,
        aggregator: Address,
        new_signature: Bytes,
    ) -> UserOperation {
        let mut op = op_from_required(UserOperationRequiredFields {
            sender,
            pre_verification_gas: DEFAULT_PVG,
            ..Default::default()
        });
        op = op.transform_for_aggregator(aggregator, AggregatorCosts::default(), new_signature);
        op
    }

    fn op_with_sender_factory_paymaster(
        sender: Address,
        factory: Address,
        paymaster: Address,
    ) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            sender,
            init_code: factory.to_vec().into(),
            paymaster_and_data: paymaster.to_vec().into(),
            pre_verification_gas: DEFAULT_PVG,
            ..Default::default()
        })
    }

    fn op_with_sender_factory_paymaster_and_max_fee(
        sender: Address,
        factory: Address,
        paymaster: Address,
        max_fee_per_gas: u128,
    ) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            sender,
            init_code: factory.to_vec().into(),
            paymaster_and_data: paymaster.to_vec().into(),
            pre_verification_gas: DEFAULT_PVG,
            max_fee_per_gas,
            ..Default::default()
        })
    }

    fn op_with_sender_and_fees(
        sender: Address,
        max_fee_per_gas: u128,
        max_priority_fee_per_gas: u128,
        pre_verification_gas: u128,
    ) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            sender,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            pre_verification_gas,
            ..Default::default()
        })
    }

    fn default_op() -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            pre_verification_gas: DEFAULT_PVG,
            ..Default::default()
        })
    }

    fn op_with_sender_call_gas_limit(sender: Address, call_gas_limit: u128) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            sender,
            call_gas_limit,
            pre_verification_gas: DEFAULT_PVG,
            ..Default::default()
        })
    }

    fn op_with_sender_call_gas_limit_and_fees(
        sender: Address,
        call_gas_limit: u128,
        max_fee_per_gas: u128,
        max_priority_fee_per_gas: u128,
    ) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            sender,
            call_gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            pre_verification_gas: DEFAULT_PVG,
            ..Default::default()
        })
    }

    fn op_with_gas(
        pre_verification_gas: u128,
        call_gas_limit: u128,
        verification_gas_limit: u128,
        with_paymaster: bool,
    ) -> UserOperation {
        op_from_required(UserOperationRequiredFields {
            pre_verification_gas,
            call_gas_limit,
            verification_gas_limit,
            paymaster_and_data: if with_paymaster {
                Bytes::from(vec![0; 20])
            } else {
                Default::default()
            },
            ..Default::default()
        })
    }

    fn op_from_required(required: UserOperationRequiredFields) -> UserOperation {
        UserOperationBuilder::new(&ChainSpec::default(), required).build()
    }

    fn op_with_sender_and_auth(sender: Address, auth: Eip7702Auth) -> UserOperation {
        UserOperationBuilder::new(
            &ChainSpec::default(),
            UserOperationRequiredFields {
                sender,
                pre_verification_gas: DEFAULT_PVG,
                ..Default::default()
            },
        )
        .authorization_tuple(auth)
        .build()
    }

    fn eip7702_delegated_code(delegate: Address) -> Bytes {
        [&[0xef, 0x01, 0x00][..], delegate.as_slice()]
            .concat()
            .into()
    }

    fn mock_signature_aggregator(address: Address, signature: Bytes) -> MockSignatureAggregator {
        let mut agg = MockSignatureAggregator::default();
        agg.expect_address().return_const(address);
        agg.expect_costs().return_const(AggregatorCosts::default());
        agg.expect_aggregate_signatures()
            .returning(move |_| Ok(signature.clone()));
        agg
    }

    #[test]
    fn test_unattributed_revert_of_sole_op_removes() {
        let hash = B256::repeat_byte(1);
        assert_eq!(
            RevertOutcome::unattributed(vec![hash]),
            RevertOutcome {
                to_remove: vec![hash],
                to_mark_suspect: vec![],
            }
        );
    }

    #[test]
    fn test_unattributed_revert_of_multiple_ops_marks_suspect() {
        let hashes = vec![B256::repeat_byte(1), B256::repeat_byte(2)];
        assert_eq!(
            RevertOutcome::unattributed(hashes.clone()),
            RevertOutcome {
                to_remove: vec![],
                to_mark_suspect: hashes,
            }
        );
    }

    #[test]
    fn test_unattributed_revert_of_no_ops_is_empty() {
        assert_eq!(
            RevertOutcome::unattributed(vec![]),
            RevertOutcome::default()
        );
    }
}

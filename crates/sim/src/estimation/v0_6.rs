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

use std::{cmp, ops::Add, time::Instant};

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::{SolCall, SolInterface};
use rundler_contracts::v0_6::{
    CALL_GAS_ESTIMATION_PROXY_V0_6_DEPLOYED_BYTECODE,
    CallGasEstimationProxy::{
        CallGasEstimationProxyCalls, EstimateCallGasArgs, estimateCallGasCall, testCallGasCall,
    },
    ENTRY_POINT_V0_6_DEPLOYED_BYTECODE, VERIFICATION_GAS_ESTIMATION_HELPER_V0_6_DEPLOYED_BYTECODE,
    VerificationGasEstimationHelper::{
        EstimateGasArgs as ContractEstimateGasArgs, estimateVerificationGasCall,
    },
};
use rundler_provider::{
    AccountOverride, DAGasProvider, EntryPoint, EvmProvider, FeeEstimator, SimulationProvider,
    StateOverride,
};
use rundler_types::{
    self, GasEstimate, PvgState, UserOperation as _,
    chain::ChainSpec,
    v0_6::{UserOperation, UserOperationBuilder, UserOperationOptionalGas},
};
use rundler_utils::{guard_timer::CustomTimerGuard, math};
use tokio::join;
use tracing::instrument;

use super::{
    CallGasEstimator, CallGasEstimatorImpl, CallGasEstimatorSpecialization, GasEstimationError,
    Metrics, Settings, VerificationGasEstimator, VerificationGasLimit,
    estimate_verification_gas::VerificationGasEstimatorSpecialization,
    reservoir::{
        GasFields, ReservoirArgs, ReservoirEstimator, ReservoirUserOperation, may_need_reservoir,
    },
};
use crate::{
    GasEstimator as GasEstimatorTrait, VerificationGasEstimatorImpl,
    estimation::estimate_verification_gas::EstimateGasArgs, gas, precheck::MIN_CALL_GAS_LIMIT,
    simulation,
};

/// Gas estimator implementation
pub struct GasEstimator<P, E, VGE, CGE, F> {
    chain_spec: ChainSpec,
    provider: P,
    entry_point: E,
    settings: Settings,
    fee_estimator: F,
    verification_gas_estimator: VGE,
    call_gas_estimator: CGE,
    metrics: Metrics,
    reservoir: ReservoirEstimator<P, E>,
}

#[async_trait::async_trait]
impl<P, E, VGE, CGE, F> GasEstimatorTrait for GasEstimator<P, E, VGE, CGE, F>
where
    P: EvmProvider,
    E: EntryPoint + SimulationProvider<UO = UserOperation> + DAGasProvider<UO = UserOperation>,
    VGE: VerificationGasEstimator<UO = UserOperation>,
    CGE: CallGasEstimator<UO = UserOperation>,
    F: FeeEstimator,
{
    type UserOperationOptionalGas = UserOperationOptionalGas;

    #[instrument(skip_all)]
    async fn estimate_op_gas(
        &self,
        op: UserOperationOptionalGas,
        state_override: StateOverride,
    ) -> Result<GasEstimate, GasEstimationError> {
        let _timer = CustomTimerGuard::new(self.metrics.total_gas_estimate_ms.clone());
        self.check_provided_limits(&op)?;

        let agg = op
            .aggregator
            .map(|agg| {
                self.chain_spec
                    .get_signature_aggregator(&agg)
                    .ok_or(GasEstimationError::UnsupportedAggregator(agg))
            })
            .transpose()?;

        let (block_hash, _, block_timestamp) = self
            .provider
            .get_latest_block_hash_number_and_timestamp()
            .await
            .map_err(anyhow::Error::from)?;
        let chain_spec = self.chain_spec.for_bundle_inclusion_after(block_timestamp);

        let mut full_op = op
            .clone()
            .into_user_operation_builder(
                &chain_spec,
                self.settings.max_bundle_execution_gas,
                self.settings.max_verification_gas,
            )
            .pre_verification_gas(0)
            .build();
        if let Some(agg) = agg {
            full_op = full_op.transform_for_aggregator(
                agg.address(),
                agg.costs().clone(),
                agg.dummy_uo_signature().clone(),
            );
        }

        let random_op = op.random_fill(&chain_spec);
        let da_gas_future = gas::estimate_da_gas_with_fees(
            &chain_spec,
            &self.entry_point,
            &self.fee_estimator,
            &random_op,
            op.max_fee_per_gas,
            op.max_priority_fee_per_gas,
            block_hash.into(),
            self.metrics.pvg_estimate_ms.clone(),
        );

        let verification_future =
            self.estimate_verification_gas(&op, &full_op, block_hash, state_override.clone());
        let call_future =
            self.estimate_call_gas(&op, full_op.clone(), block_hash, state_override.clone());
        let pvg_state_future = gas::load_pvg_state(
            &chain_spec,
            &self.provider,
            &self.entry_point,
            &full_op,
            Some(block_hash.into()),
        );

        // Not try_join! because then the output is nondeterministic if both
        // verification and call estimation fail.
        let (da_gas_result, verification_gas_limit_result, call_gas_limit_result, pvg_state_result) = join!(
            da_gas_future,
            verification_future,
            call_future,
            pvg_state_future
        );
        let da_gas = da_gas_result?;
        let pvg_state = pvg_state_result.map_err(anyhow::Error::from)?;
        let verification_gas_limit = self.finalize_verification_gas_limit(
            verification_gas_limit_result?,
            &full_op,
            &chain_spec,
            &pvg_state,
        );

        // An op whose execution plus state gas does not fit under the 2^24 cap fails the
        // metered estimate; it may still fit in reservoir mode.
        let reservoir = self
            .reservoir_mode_possible(&op, &chain_spec, block_timestamp)
            .then(|| ReservoirArgs {
                op: &op,
                full_op: &full_op,
                chain_spec: &chain_spec,
                block_hash,
                state_override: &state_override,
                da_gas,
                pvg_state,
                verification_gas_limit,
                paymaster_verification_gas_limit: 0,
            });
        let call_gas_limit = match call_gas_limit_result {
            Ok(call_gas_limit) => call_gas_limit,
            Err(error) => {
                return match reservoir {
                    Some(args) if may_need_reservoir(&error) => {
                        self.reservoir_fallback(args, error).await
                    }
                    _ => Err(error),
                };
            }
        };

        // Calculate the final PVG now that we have all gas limits
        let pre_verification_gas = if op.pre_verification_gas.is_some_and(|pvg| pvg != 0) {
            op.pre_verification_gas.unwrap()
        } else {
            // TODO(bundle): assuming a bundle size of 1
            let bundle_size = 1;
            let base_op = op.max_fill(&chain_spec);
            if chain_spec.charge_gas_limit_via_pvg {
                let op_with_limits = UserOperationBuilder::from_uo(base_op, &chain_spec)
                    .verification_gas_limit(verification_gas_limit)
                    .call_gas_limit(call_gas_limit)
                    .build();
                op_with_limits.required_pre_verification_gas(
                    &chain_spec,
                    bundle_size,
                    da_gas,
                    None,
                    &pvg_state,
                )
            } else {
                // Use original op baseline to match validation behavior
                base_op.required_pre_verification_gas(
                    &chain_spec,
                    bundle_size,
                    da_gas,
                    None,
                    &pvg_state,
                )
            }
        };

        // Verify total gas limit
        let op_with_gas = UserOperationBuilder::from_uo(full_op.clone(), &chain_spec)
            .verification_gas_limit(verification_gas_limit)
            .call_gas_limit(call_gas_limit)
            .pre_verification_gas(pre_verification_gas)
            .build();

        // require that this can fit in a bundle of size 1, assuming the paymaster requires a post-op
        // to match the largest gas limit the builder can size it with
        let gas_limit =
            op_with_gas.bundle_computation_gas_limit_with_post_op(&chain_spec, Some(1), true);
        if gas_limit > self.settings.max_bundle_execution_gas {
            let error = GasEstimationError::GasTotalTooLarge(
                gas_limit,
                self.settings.max_bundle_execution_gas,
            );
            return match reservoir {
                Some(args) => self.reservoir_fallback(args, error).await,
                None => Err(error),
            };
        } else if op_with_gas.calldata_floor_gas_limit(&chain_spec)
            > self.settings.max_bundle_execution_gas
        {
            return Err(GasEstimationError::GasTotalTooLarge(
                op_with_gas.calldata_floor_gas_limit(&chain_spec),
                self.settings.max_bundle_execution_gas,
            ));
        }

        // if pvg was originally provided, use it, otherwise calculate it using the gas limits from above
        let pre_verification_gas = if op.pre_verification_gas.is_some_and(|pvg| pvg != 0) {
            pre_verification_gas
        } else {
            rundler_types::increase_required_pvg_with_calldata_floor_gas(
                &op_with_gas,
                pre_verification_gas - da_gas,
                da_gas,
                op.max_fill(&chain_spec)
                    .calldata_floor_gas_limit(&chain_spec),
                self.settings
                    .verification_gas_limit_efficiency_reject_threshold,
                op_with_gas.verification_efficiency_credit(&chain_spec),
            )
        };

        Ok(GasEstimate {
            pre_verification_gas,
            verification_gas_limit,
            call_gas_limit,
            paymaster_verification_gas_limit: None,
        })
    }
}

impl<P, E, F>
    GasEstimator<
        P,
        E,
        VerificationGasEstimatorImpl<VerificationGasEstimatorSpecializationV06<E>, P>,
        CallGasEstimatorImpl<E, CallGasEstimatorSpecializationV06>,
        F,
    >
where
    P: EvmProvider + Clone,
    E: EntryPoint
        + SimulationProvider<UO = UserOperation>
        + DAGasProvider<UO = UserOperation>
        + Clone,
    F: FeeEstimator,
{
    /// Create a new gas estimator
    pub fn new(
        chain_spec: ChainSpec,
        provider: P,
        entry_point: E,
        settings: Settings,
        fee_estimator: F,
    ) -> Self {
        if let Some(err) = settings.validate() {
            panic!("Invalid gas estimator settings: {}", err);
        }

        let verification_gas_estimator = VerificationGasEstimatorImpl::new(
            settings,
            provider.clone(),
            VerificationGasEstimatorSpecializationV06 {
                entry_point: entry_point.clone(),
            },
        );
        let call_gas_estimator = CallGasEstimatorImpl::new(
            entry_point.clone(),
            settings,
            CallGasEstimatorSpecializationV06 {
                chain_spec: chain_spec.clone(),
                entry_point_bytecode: ENTRY_POINT_V0_6_DEPLOYED_BYTECODE.clone(),
                keep_paymaster: false,
            },
        );
        let reservoir = ReservoirEstimator::new(provider.clone(), entry_point.clone(), settings);
        Self {
            chain_spec,
            provider,
            entry_point,
            settings,
            fee_estimator,
            verification_gas_estimator,
            call_gas_estimator,
            metrics: Metrics::default(),
            reservoir,
        }
    }
}

impl<P, E, VGE, CGE, F> GasEstimator<P, E, VGE, CGE, F>
where
    P: EvmProvider,
    E: EntryPoint + SimulationProvider<UO = UserOperation> + DAGasProvider<UO = UserOperation>,
    VGE: VerificationGasEstimator<UO = UserOperation>,
    CGE: CallGasEstimator<UO = UserOperation>,
    F: FeeEstimator,
{
    /// True if a failed metered estimate of `op` may be retried in reservoir mode: Glamsterdam
    /// is active, and rundler estimates the call gas limit and PVG itself.
    fn reservoir_mode_possible(
        &self,
        op: &UserOperationOptionalGas,
        chain_spec: &ChainSpec,
        block_timestamp: u64,
    ) -> bool {
        chain_spec.reservoir_mode_enabled_at(block_timestamp)
            && self.settings.max_reservoir_gas > 0
            && op.call_gas_limit.is_none_or(|limit| limit == 0)
            && op.pre_verification_gas.is_none_or(|pvg| pvg == 0)
            && op.aggregator.is_none()
    }

    /// Reservoir mode for an op whose metered estimate failed with `error`. An op whose paymaster
    /// returns a postOp context gets `error` instead: v0.6 does not support it in reservoir mode
    /// (see [`gas::reservoir_mode_supports_post_op`]). The check runs under the reservoir-mode
    /// permit and deadline.
    async fn reservoir_fallback(
        &self,
        args: ReservoirArgs<'_, UserOperation>,
        error: GasEstimationError,
    ) -> Result<GasEstimate, GasEstimationError> {
        self.reservoir
            .estimate_reservoir_mode(args, error, async |args| {
                gas::reservoir_mode_supports_post_op(args.full_op.entry_point_version())
                    || !<UserOperation as ReservoirUserOperation>::has_paymaster(args.op)
                    || self.paymaster_skips_post_op(args).await
            })
            .await
    }

    /// Whether the op's paymaster returns no postOp context, from `simulateValidation` at fees of
    /// 0, which need no prefund. It runs on chain state without the caller's state override, as
    /// admission will. False if that cannot be told.
    async fn paymaster_skips_post_op(&self, args: &ReservoirArgs<'_, UserOperation>) -> bool {
        let op = UserOperationBuilder::from_uo(args.full_op.clone(), args.chain_spec)
            .verification_gas_limit(args.verification_gas_limit)
            .max_fee_per_gas(0)
            .max_priority_fee_per_gas(0)
            .build();
        match self
            .entry_point
            .simulate_validation(op, Some(args.block_hash.into()))
            .await
        {
            Ok(Ok(output)) if output.return_info.paymaster_context.is_empty() => true,
            Ok(Ok(_)) => {
                tracing::debug!("reservoir mode not used: the paymaster returns a postOp context");
                false
            }
            Ok(Err(revert)) => {
                tracing::debug!(
                    "reservoir mode not used: validation reverted when checking for a postOp context: {revert}"
                );
                false
            }
            Err(error) => {
                tracing::warn!(
                    "reservoir mode not used: could not check for a postOp context: {error:#}"
                );
                false
            }
        }
    }

    fn check_provided_limits(
        &self,
        optional_op: &UserOperationOptionalGas,
    ) -> Result<(), GasEstimationError> {
        if let Some(vl) = optional_op.verification_gas_limit
            && vl > self.settings.max_verification_gas
        {
            return Err(GasEstimationError::GasFieldTooLarge(
                "verificationGasLimit",
                self.settings.max_verification_gas,
            ));
        }
        if let Some(cl) = optional_op.call_gas_limit
            && cl > self.settings.max_bundle_execution_gas
        {
            return Err(GasEstimationError::GasFieldTooLarge(
                "callGasLimit",
                self.settings.max_bundle_execution_gas,
            ));
        }

        Ok(())
    }

    #[instrument(skip_all)]
    async fn estimate_verification_gas(
        &self,
        optional_op: &UserOperationOptionalGas,
        full_op: &UserOperation,
        block_hash: B256,
        state_override: StateOverride,
    ) -> Result<VerificationGasLimit, GasEstimationError> {
        // if set and non-zero, don't estimate
        if let Some(vl) = optional_op.verification_gas_limit
            && vl != 0
        {
            // No need to do an extra simulation here, if the user provides a value that is
            // insufficient it will cause a revert during call gas estimation (or simulation).
            return Ok(VerificationGasLimit::Provided(vl));
        }

        let _timer = CustomTimerGuard::new(self.metrics.vgl_estimate_ms.clone());
        let now = Instant::now();

        let verification_gas_limit: u128 = self
            .verification_gas_estimator
            .estimate_verification_gas(full_op, block_hash, state_override)
            .await?;

        tracing::debug!(
            "searched verification_gas_limit: {verification_gas_limit} took {:?}ms",
            now.elapsed().as_millis()
        );

        Ok(VerificationGasLimit::Searched(verification_gas_limit))
    }

    /// The verification gas limit to return: the caller's as is, or the searched gas plus what
    /// the search does not see (see [`super::unsearched_verification_gas`]) and a buffer of 10%
    /// or 2000 gas, whichever is larger, capped at the max verification gas
    fn finalize_verification_gas_limit(
        &self,
        verification_gas_limit: VerificationGasLimit,
        full_op: &UserOperation,
        chain_spec: &ChainSpec,
        pvg_state: &PvgState,
    ) -> u128 {
        let verification_gas_limit = match verification_gas_limit {
            VerificationGasLimit::Provided(vl) => return vl,
            VerificationGasLimit::Searched(vl) => {
                vl + super::unsearched_verification_gas(full_op, chain_spec, pvg_state)
            }
        };

        let buffered_verification_gas_limit = cmp::max(
            math::increase_by_percent(
                verification_gas_limit,
                super::VERIFICATION_GAS_BUFFER_PERCENT,
            ),
            verification_gas_limit + simulation::v0_6::REQUIRED_VERIFICATION_GAS_LIMIT_BUFFER,
        );
        super::record_clamped_estimate(
            *self.entry_point.address(),
            "verification",
            buffered_verification_gas_limit,
            self.settings.max_verification_gas,
        );
        let verification_gas_limit =
            buffered_verification_gas_limit.min(self.settings.max_verification_gas);
        tracing::debug!("verification_gas_limit: {verification_gas_limit}");
        verification_gas_limit
    }

    #[instrument(skip_all)]
    async fn estimate_call_gas(
        &self,
        optional_op: &UserOperationOptionalGas,
        full_op: UserOperation,
        block_hash: B256,
        state_override: StateOverride,
    ) -> Result<u128, GasEstimationError> {
        let _timer = CustomTimerGuard::new(self.metrics.cgl_estimate_ms.clone());
        // if set and non-zero, don't estimate
        if let Some(cl) = optional_op.call_gas_limit
            && cl != 0
        {
            // The user provided a non-zero value, simulate once
            self.call_gas_estimator
                .simulate_handle_op_with_result(full_op, block_hash, state_override)
                .await?;
            return Ok(cl);
        }

        let call_gas_limit = self
            .call_gas_estimator
            .estimate_call_gas(full_op, block_hash, state_override)
            .await?;

        // Add a buffer to the call gas limit and clamp
        let buffered_call_gas_limit = call_gas_limit.add(super::CALL_GAS_BUFFER_VALUE);
        super::record_clamped_estimate(
            *self.entry_point.address(),
            "call",
            buffered_call_gas_limit,
            self.settings.max_bundle_execution_gas,
        );
        let call_gas_limit = buffered_call_gas_limit
            .clamp(MIN_CALL_GAS_LIMIT, self.settings.max_bundle_execution_gas);

        Ok(call_gas_limit)
    }
}

/// Implementation of functions that specialize the call gas estimator to the
/// v0.6 entry point.
#[derive(Debug, Clone)]
pub struct CallGasEstimatorSpecializationV06 {
    chain_spec: ChainSpec,
    /// The entry point code behind the proxy: the real entry point's for the metered estimate,
    /// `EntryPointSimulations` for reservoir mode's simulations
    entry_point_bytecode: Bytes,
    /// Whether the op keeps its paymaster. Reservoir mode's simulations skip postOp, so the
    /// paymaster's validation draws on the reservoir before the call, as onchain. The real entry
    /// point would run postOp after the call, so the metered search drops the paymaster.
    keep_paymaster: bool,
}

impl CallGasEstimatorSpecialization for CallGasEstimatorSpecializationV06 {
    type UO = UserOperation;

    fn add_proxy_to_overrides(&self, ep_to_override: Address, state_override: &mut StateOverride) {
        // For an explanation of what's going on here, see the comment at the
        // top of `CallGasEstimationProxy.sol`.
        // Use a random address for the moved entry point so that users can't
        // intentionally get bad estimates by interacting with the hardcoded
        // address.
        let moved_entry_point_address = Address::random();
        state_override.insert(
            moved_entry_point_address,
            AccountOverride {
                code: Some(self.entry_point_bytecode.clone()),
                ..Default::default()
            },
        );
        state_override.insert(
            ep_to_override,
            AccountOverride {
                code: Some(estimation_proxy_bytecode_with_target(
                    moved_entry_point_address,
                )),
                ..Default::default()
            },
        );
    }

    fn get_op_with_no_call_gas(&self, op: Self::UO) -> Self::UO {
        let mut builder = UserOperationBuilder::from_uo(op, &self.chain_spec);
        if !self.keep_paymaster {
            builder = builder.clear_paymaster();
        }
        builder.call_gas_limit(0).max_fee_per_gas(0).build()
    }

    fn get_estimate_call_gas_calldata(
        &self,
        callless_op: Self::UO,
        min_gas: u128,
        max_gas: u128,
        allowed_error_pct: u128,
        is_continuation: bool,
    ) -> Bytes {
        let op = callless_op.into_unstructured();
        let call = CallGasEstimationProxyCalls::estimateCallGas(estimateCallGasCall {
            args: EstimateCallGasArgs {
                callData: op.call_data,
                sender: op.sender,
                minGas: U256::from(min_gas),
                maxGas: U256::from(max_gas),
                allowedErrorPct: U256::from(allowed_error_pct),
                isContinuation: is_continuation,
            },
        });

        call.abi_encode().into()
    }

    fn get_test_call_gas_calldata(&self, callless_op: Self::UO, call_gas_limit: u128) -> Bytes {
        let op = callless_op.into_unstructured();
        let call = CallGasEstimationProxyCalls::testCallGas(testCallGasCall {
            sender: op.sender,
            callData: op.call_data,
            callGasLimit: U256::from(call_gas_limit),
        });

        call.abi_encode().into()
    }
}

impl ReservoirUserOperation for UserOperation {
    type CallGasSpecialization = CallGasEstimatorSpecializationV06;

    /// 15,781 measured on Sepolia for a deployed sender (19,136 with a paymaster). An op with
    /// initCode uses about 2,500 less: the entry point's prelude then skips the sender, whose
    /// first (cold) access falls in validation, which it meters.
    const SIMULATION_UNMETERED_GAS: u128 = 13_000;

    fn call_gas_specialization(
        chain_spec: &ChainSpec,
        simulations_bytecode: Bytes,
    ) -> CallGasEstimatorSpecializationV06 {
        CallGasEstimatorSpecializationV06 {
            chain_spec: chain_spec.clone(),
            entry_point_bytecode: simulations_bytecode,
            keep_paymaster: true,
        }
    }

    fn max_fill(op: &UserOperationOptionalGas, chain_spec: &ChainSpec) -> Self {
        op.max_fill(chain_spec)
    }

    fn has_paymaster(op: &UserOperationOptionalGas) -> bool {
        op.paymaster_and_data.len() >= 20
    }

    fn given_post_op_gas_limit(_op: &UserOperationOptionalGas) -> u128 {
        0
    }

    fn estimated_paymaster_verification_gas_limit(
        _op: &UserOperationOptionalGas,
        _paymaster_verification_gas_limit: u128,
    ) -> Option<u128> {
        None
    }

    fn optional_gas(&self) -> UserOperationOptionalGas {
        UserOperationOptionalGas::from(self)
    }

    fn reservoir_paymaster_verification_gas_limit(&self) -> u128 {
        0
    }

    /// Validation's verification gas limit, and the one `innerHandleOp` requires to be left
    /// before the call for every op (`gasleft() >= callGasLimit + verificationGasLimit + 5000`)
    fn simulation_verification_gas(
        verification_gas_limit: u128,
        _paymaster_verification_gas_limit: u128,
    ) -> u128 {
        2 * verification_gas_limit
    }

    fn with_gas(self, chain_spec: &ChainSpec, gas: GasFields) -> Self {
        let mut builder = UserOperationBuilder::from_uo(self, chain_spec);
        if let Some(pre_verification_gas) = gas.pre_verification_gas {
            builder = builder.pre_verification_gas(pre_verification_gas);
        }
        if let Some(verification_gas_limit) = gas.verification_gas_limit {
            builder = builder.verification_gas_limit(verification_gas_limit);
        }
        if let Some(call_gas_limit) = gas.call_gas_limit {
            builder = builder.call_gas_limit(call_gas_limit);
        }
        if let Some(fee_per_gas) = gas.fee_per_gas {
            builder = builder
                .max_fee_per_gas(fee_per_gas)
                .max_priority_fee_per_gas(fee_per_gas);
        }
        builder.build()
    }

    /// v0.6 charges no penalty on unused gas: `actualGasUsed` is what it metered
    fn metered_gas(actual_gas_used: u128, _pre_op_gas: u128, _execution_gas_limit: u128) -> u128 {
        actual_gas_used
    }
}

/// Offset at which the proxy target address appears in the proxy bytecode. Must
/// be updated whenever `CallGasEstimationProxy.sol` changes.
///
/// The easiest way to get the updated value is to run this module's tests. The
/// failure will tell you the new value.
const PROXY_TARGET_OFFSET: usize = 180;

// Replaces the address of the proxy target where it appears in the proxy
// bytecode so we don't need the same fixed address every time.
fn estimation_proxy_bytecode_with_target(target: Address) -> Bytes {
    let mut vec = CALL_GAS_ESTIMATION_PROXY_V0_6_DEPLOYED_BYTECODE.to_vec();
    let bytes: [u8; 20] = target.into();
    vec[PROXY_TARGET_OFFSET..PROXY_TARGET_OFFSET + 20].copy_from_slice(&bytes);
    vec.into()
}

#[derive(Clone)]
pub struct VerificationGasEstimatorSpecializationV06<EP> {
    entry_point: EP,
}

impl<EP> VerificationGasEstimatorSpecialization for VerificationGasEstimatorSpecializationV06<EP>
where
    EP: EntryPoint + SimulationProvider,
{
    type UO = UserOperation;

    fn add_proxy_to_overrides(&self, to_override: Address, state_override: &mut StateOverride) {
        state_override.insert(
            to_override,
            AccountOverride {
                code: Some(VERIFICATION_GAS_ESTIMATION_HELPER_V0_6_DEPLOYED_BYTECODE.clone()),
                ..Default::default()
            },
        );
    }

    fn get_call(&self, op: Self::UO, args: &EstimateGasArgs) -> Bytes {
        estimateVerificationGasCall {
            args: ContractEstimateGasArgs {
                entryPoint: *self.entry_point.address(),
                userOp: op.into(),
                minGas: U256::from(args.min_gas),
                maxGas: U256::from(args.max_gas),
                allowedErrorPct: U256::from(args.allowed_error_pct),
                isContinuation: args.is_continuation,
                constantFee: U256::from(args.constant_fee),
            },
        }
        .abi_encode()
        .into()
    }

    fn decode_revert(&self, revert_data: &Bytes) -> GasEstimationError {
        match EP::decode_simulate_handle_ops_revert(revert_data) {
            Ok(Ok(res)) => GasEstimationError::Other(anyhow::anyhow!(
                "unexpected result from simulate_handle_ops: {:?}",
                res
            )),
            Ok(Err(e)) => GasEstimationError::RevertInValidation(e),
            Err(e) => GasEstimationError::ProviderError(e),
        }
    }

    fn entry_point(&self) -> Address {
        *self.entry_point.address()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };

    use alloy_primitives::{hex, uint};
    use alloy_sol_types::{Revert, SolError, SolValue};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
    use rundler_contracts::{
        common::EstimationTypes::*,
        v0_6::{
            ENTRY_POINT_SIMULATIONS_V0_6_DEPLOYED_BYTECODE,
            IEntryPointSimulations::{SimulationResult, simulateHandleOpNoRevertCall},
            UserOperation as ContractUserOperation,
        },
    };
    use rundler_provider::{
        DepositInfo, ExecutionResult, GasUsedResult, MockEntryPointV0_6, MockEvmProvider,
        MockFeeEstimator, ProviderError,
    };
    use rundler_types::{
        GasFees, PvgState, StakeInfo, TX_MAX_GAS_LIMIT, ValidationOutput, ValidationReturnInfo,
        ValidationRevert,
        da::DAGasOracleType,
        v0_6::{UserOperation, UserOperationOptionalGas, UserOperationRequiredFields},
    };
    use serde_json::value::RawValue;

    use super::*;
    use crate::{
        VerificationGasEstimatorImpl,
        estimation::{
            CALL_GAS_BUFFER_VALUE, ESTIMATION_ETH_CALL_HISTOGRAMS, SponsoredReservoir,
            VERIFICATION_GAS_BUFFER_PERCENT,
            estimate_call_gas::PROXY_IMPLEMENTATION_ADDRESS_MARKER,
            reservoir::test_utils::{
                self, DEPLOY_24KB_EXECUTION_GAS, DEPLOY_24KB_STATE_GAS, OpModel, ProxyCall,
                buffered, deploy_24kb, reservoir_chain_spec, reservoir_settings,
            },
        },
        simulation::v0_6::REQUIRED_VERIFICATION_GAS_LIMIT_BUFFER,
    };

    // Gas overhead defaults
    const FIXED: u32 = 21000;
    const PER_USER_OP: u32 = 18300;
    const PER_USER_OP_WORD: u32 = 4;
    const BUNDLE_SIZE: u32 = 1;

    // Alises for complex types (which also satisfy Clippy)
    type VerificationGasEstimatorWithMocks = VerificationGasEstimatorImpl<
        VerificationGasEstimatorSpecializationV06<Arc<MockEntryPointV0_6>>,
        Arc<MockEvmProvider>,
    >;
    type CallGasEstimatorWithMocks =
        CallGasEstimatorImpl<Arc<MockEntryPointV0_6>, CallGasEstimatorSpecializationV06>;
    type GasEstimatorWithMocks = GasEstimator<
        Arc<MockEvmProvider>,
        Arc<MockEntryPointV0_6>,
        VerificationGasEstimatorWithMocks,
        CallGasEstimatorWithMocks,
        MockFeeEstimator,
    >;

    fn create_base_config() -> (MockEntryPointV0_6, MockEvmProvider) {
        let mut entry = MockEntryPointV0_6::new();
        let provider = MockEvmProvider::new();

        // Fill in concrete implementations of call data and
        // `simulation_should_revert`
        entry.expect_simulation_should_revert().return_const(true);

        entry.expect_address().return_const(Address::ZERO);

        (entry, provider)
    }

    fn add_verification_gas_result<S: SolInterface + Send + Sync + 'static>(
        provider: &mut MockEvmProvider,
        result: S,
    ) {
        provider.expect_call().returning(move |_a, _b, _c| {
            Err(ProviderError::RPC(
                alloy_transport::TransportError::ErrorResp(alloy_json_rpc::ErrorPayload {
                    code: 0,
                    message: "revert".to_string().into(),
                    data: Some(
                        RawValue::from_string(
                            serde_json::to_string(&serde_json::json!({ "data": format!(
                                "0x{}",
                                hex::encode(result.abi_encode())
                            )}))
                            .unwrap(),
                        )
                        .unwrap(),
                    ),
                }),
            ))
        });
    }

    fn create_custom_estimator(
        chain_spec: ChainSpec,
        provider: MockEvmProvider,
        fee_estimator: MockFeeEstimator,
        entry: MockEntryPointV0_6,
        settings: Settings,
    ) -> GasEstimatorWithMocks {
        let provider = Arc::new(provider);
        GasEstimator::new(
            chain_spec.clone(),
            Arc::clone(&provider),
            Arc::new(entry),
            settings,
            fee_estimator,
        )
    }

    const TEST_MAX_GAS_LIMITS: u128 = 10000000000;
    const TEST_FEE: u128 = 1000;

    fn create_estimator(
        entry: MockEntryPointV0_6,
        provider: MockEvmProvider,
    ) -> (GasEstimatorWithMocks, Settings) {
        let settings = Settings {
            max_verification_gas: TEST_MAX_GAS_LIMITS,
            max_bundle_execution_gas: TEST_MAX_GAS_LIMITS,
            max_gas_estimation_gas: TEST_MAX_GAS_LIMITS.try_into().unwrap(),
            max_paymaster_verification_gas: TEST_MAX_GAS_LIMITS,
            max_paymaster_post_op_gas: TEST_MAX_GAS_LIMITS,
            verification_estimation_gas_fee: 1_000_000_000_000,
            verification_gas_limit_efficiency_reject_threshold: 0.5,
            verification_gas_allowed_error_pct: 15,
            call_gas_allowed_error_pct: 15,
            max_gas_estimation_rounds: 3,
            max_reservoir_gas: 60_000_000,
            reservoir_simulation_timeout: std::time::Duration::from_secs(10),
            max_concurrent_reservoir_estimations: 4,
            max_concurrent_sponsored_reservoir_searches: 4,
        };
        let estimator = create_custom_estimator(
            ChainSpec::default(),
            provider,
            MockFeeEstimator::new(),
            entry,
            settings,
        );
        (estimator, settings)
    }

    fn demo_user_op_optional_gas(pvg: Option<u128>) -> UserOperationOptionalGas {
        UserOperationOptionalGas {
            sender: Address::ZERO,
            nonce: U256::ZERO,
            init_code: Bytes::new(),
            call_data: Bytes::new(),
            call_gas_limit: None,
            verification_gas_limit: None,
            pre_verification_gas: pvg,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
            paymaster_and_data: Bytes::new(),
            signature: Bytes::new(),
            eip7702_auth_address: None,
            aggregator: None,
        }
    }

    fn demo_user_op() -> UserOperation {
        UserOperationBuilder::new(
            &ChainSpec::default(),
            UserOperationRequiredFields {
                sender: Address::ZERO,
                nonce: U256::ZERO,
                init_code: Bytes::new(),
                call_data: Bytes::new(),
                call_gas_limit: 100,
                verification_gas_limit: 1000,
                pre_verification_gas: 1000,
                max_fee_per_gas: 1000,
                max_priority_fee_per_gas: 1000,
                paymaster_and_data: Bytes::new(),
                signature: Bytes::new(),
            },
        )
        .build()
    }

    #[tokio::test]
    async fn test_calc_pre_verification_input() {
        let (_entry, mut provider) = create_base_config();
        provider
            .expect_get_pending_base_fee()
            .returning(|| Ok(TEST_FEE));
        provider
            .expect_get_max_priority_fee()
            .returning(|| Ok(TEST_FEE));

        let user_op = demo_user_op_optional_gas(None);
        let full_op = user_op.max_fill(&ChainSpec::default());

        // Test the PVG calculation directly using the UO method
        let bundle_size = 1;
        let da_gas = 0; // Default chain spec doesn't use DA gas
        let estimation = full_op.required_pre_verification_gas(
            &ChainSpec::default(),
            bundle_size,
            da_gas,
            None,
            &PvgState::unknown(),
        );

        let uo = user_op.max_fill(&ChainSpec::default());

        let cuo_bytes = ContractUserOperation::from(uo).abi_encode();
        let length_in_words = cuo_bytes.len().div_ceil(32);
        let mut call_data_cost = 0;
        for b in cuo_bytes.iter() {
            if *b != 0 {
                call_data_cost += 16;
            } else {
                call_data_cost += 4;
            }
        }

        let result = FIXED / BUNDLE_SIZE
            + call_data_cost
            + PER_USER_OP
            + PER_USER_OP_WORD * (length_in_words as u32);

        assert_eq!(result as u128, estimation);
    }

    #[tokio::test]
    async fn test_calc_pre_verification_input_arbitrum() {
        let (mut entry, _provider) = create_base_config();
        entry
            .expect_calc_da_gas()
            .returning(|_a, _b, _c, _d| Ok((TEST_FEE, Default::default(), Default::default())));

        // Chose arbitrum
        let cs = ChainSpec {
            id: 42161,
            da_pre_verification_gas: true,
            da_gas_oracle_type: DAGasOracleType::ArbitrumNitro,
            ..Default::default()
        };

        let mut fee_estimator = MockFeeEstimator::new();
        fee_estimator
            .expect_required_bundle_fees()
            .returning(|_, _| {
                Ok((
                    GasFees {
                        max_fee_per_gas: TEST_FEE,
                        max_priority_fee_per_gas: TEST_FEE,
                    },
                    TEST_FEE,
                ))
            });

        let user_op = demo_user_op_optional_gas(None);
        let full_op = user_op.max_fill(&cs);

        // Test the PVG calculation directly using the UO method
        let bundle_size = 1;
        let da_gas = TEST_FEE; // Mock returns TEST_FEE for DA gas
        let estimation = full_op.required_pre_verification_gas(
            &cs,
            bundle_size,
            da_gas,
            None,
            &PvgState::unknown(),
        );

        let uo = user_op.max_fill(&ChainSpec::default());

        let cuo_bytes = ContractUserOperation::from(uo).abi_encode();
        let length_in_words = cuo_bytes.len().div_ceil(32);
        let mut call_data_cost = 0;
        for b in cuo_bytes.iter() {
            if *b != 0 {
                call_data_cost += 16;
            } else {
                call_data_cost += 4;
            }
        }

        let result = FIXED / BUNDLE_SIZE
            + call_data_cost
            + PER_USER_OP
            + PER_USER_OP_WORD * (length_in_words as u32);

        //Arbitrum DA gas
        let da_gas: u128 = 1000;

        assert_eq!(result as u128 + da_gas, estimation);
    }

    #[tokio::test]
    async fn test_calc_pre_verification_input_op() {
        let (mut entry, _provider) = create_base_config();

        entry
            .expect_calc_da_gas()
            .returning(|_a, _b, _c, _d| Ok((TEST_FEE, Default::default(), Default::default())));

        // Chose OP
        let cs = ChainSpec {
            id: 10,
            da_pre_verification_gas: true,
            da_gas_oracle_type: DAGasOracleType::OptimismBedrock,
            ..Default::default()
        };
        let mut fee_estimator = MockFeeEstimator::new();
        fee_estimator
            .expect_required_bundle_fees()
            .returning(|_, _| {
                Ok((
                    GasFees {
                        max_fee_per_gas: TEST_FEE,
                        max_priority_fee_per_gas: TEST_FEE,
                    },
                    TEST_FEE,
                ))
            });

        let user_op = demo_user_op_optional_gas(None);
        let full_op = user_op.max_fill(&cs);

        // Test the PVG calculation directly using the UO method
        let bundle_size = 1;
        let da_gas = TEST_FEE; // Mock returns TEST_FEE for DA gas
        let estimation = full_op.required_pre_verification_gas(
            &cs,
            bundle_size,
            da_gas,
            None,
            &PvgState::unknown(),
        );

        let uo = user_op.max_fill(&ChainSpec::default());

        let cuo_bytes = ContractUserOperation::from(uo).abi_encode();
        let length_in_words = cuo_bytes.len().div_ceil(32);
        let mut call_data_cost = 0;
        for b in cuo_bytes.iter() {
            if *b != 0 {
                call_data_cost += 16;
            } else {
                call_data_cost += 4;
            }
        }

        let result = FIXED / BUNDLE_SIZE
            + call_data_cost
            + PER_USER_OP
            + PER_USER_OP_WORD * (length_in_words as u32);

        //OP DA gas
        let da_gas = 1000;

        assert_eq!(result + da_gas, estimation as u32);
    }

    #[tokio::test]
    async fn test_binary_search_verification_gas() {
        let (entry, mut provider) = create_base_config();
        let gas_usage = 10_000;

        add_verification_gas_result(
            &mut provider,
            EstimationTypesErrors::EstimateGasResult(EstimateGasResult {
                gas: U256::from(gas_usage),
                numRounds: U256::from(10),
            }),
        );

        let (estimator, _) = create_estimator(entry, provider);
        let optional_op = demo_user_op_optional_gas(Some(10000));
        let user_op = demo_user_op();
        let searched = estimator
            .estimate_verification_gas(&optional_op, &user_op, B256::ZERO, StateOverride::default())
            .await
            .unwrap();
        assert_eq!(searched, VerificationGasLimit::Searched(gas_usage));
        let estimation = estimator.finalize_verification_gas_limit(
            searched,
            &user_op,
            &ChainSpec::default(),
            &PvgState::unknown(),
        );

        // the estimation should be the same as the gas usage plus the buffer
        let expected = gas_usage + ChainSpec::default().deposit_transfer_overhead();
        let expected_with_buffer =
            math::increase_by_percent(expected, VERIFICATION_GAS_BUFFER_PERCENT);

        assert_eq!(expected_with_buffer, estimation);
    }

    #[test]
    fn test_verification_gas_limit_adds_zero_deposit_slot_state_gas() {
        let (entry, provider) = create_base_config();
        let (estimator, _) = create_estimator(entry, provider);
        let glamsterdam = ChainSpec {
            glamsterdam_activation: rundler_types::chain::ForkActivation::Genesis,
            ..Default::default()
        }
        .at_timestamp(0)
        .into_owned();
        let self_paying = demo_user_op();
        let sponsored = UserOperationBuilder::from_uo(self_paying.clone(), &glamsterdam)
            .paymaster_and_data(Address::repeat_byte(0x22).to_vec().into())
            .build();
        let searched = 10_000;
        let finalize = |op: &UserOperation, spec: &ChainSpec, deposit_is_zero: Option<bool>| {
            let state = PvgState {
                sender_deposit_is_zero: deposit_is_zero,
                authority: None,
            };
            estimator.finalize_verification_gas_limit(
                VerificationGasLimit::Searched(searched),
                op,
                spec,
                &state,
            )
        };
        // 10% or 2000 gas, whichever is larger
        let buffered = |gas: u128| {
            cmp::max(
                math::increase_by_percent(gas, VERIFICATION_GAS_BUFFER_PERCENT),
                gas + REQUIRED_VERIFICATION_GAS_LIMIT_BUFFER,
            )
        };
        let overhead = glamsterdam.deposit_transfer_overhead();

        // A self-paying sender whose deposit slot is empty, or unknown, creates the slot
        // in validation
        for deposit_is_zero in [Some(true), None] {
            assert_eq!(
                finalize(&self_paying, &glamsterdam, deposit_is_zero),
                buffered(searched + overhead + 97_920)
            );
        }
        // A funded (or v0.6 staked) sender's slot is already set
        assert_eq!(
            finalize(&self_paying, &glamsterdam, Some(false)),
            buffered(searched + overhead)
        );
        // A paymaster pays: no deposit transfer and no sender deposit slot
        assert_eq!(
            finalize(&sponsored, &glamsterdam, Some(true)),
            buffered(searched)
        );
        // No state gas before Glamsterdam
        assert_eq!(
            finalize(&self_paying, &ChainSpec::default(), Some(true)),
            buffered(searched + ChainSpec::default().deposit_transfer_overhead())
        );
        // A caller-supplied limit is used as is
        assert_eq!(
            estimator.finalize_verification_gas_limit(
                VerificationGasLimit::Provided(50_000),
                &self_paying,
                &glamsterdam,
                &PvgState::unknown(),
            ),
            50_000
        );
    }

    /// Returns `"name{sorted labels}" => value` for the gas estimator search and estimate metrics.
    fn estimator_metrics(snapshotter: &Snapshotter) -> Vec<(String, DebugValue)> {
        let mut metrics = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .filter_map(|(key, _, _, value)| {
                let key = key.key();
                if !(key.name().ends_with("eth_calls") || key.name().ends_with("clamped_estimates"))
                {
                    return None;
                }
                let mut labels = key
                    .labels()
                    .map(|label| format!("{}={}", label.key(), label.value()))
                    .collect::<Vec<_>>();
                labels.sort();
                Some((format!("{}{{{}}}", key.name(), labels.join(",")), value))
            })
            .collect::<Vec<_>>();
        metrics.sort_by(|a, b| a.0.cmp(&b.0));
        metrics
    }

    #[tokio::test]
    async fn test_binary_search_verification_gas_clamped() {
        let (entry, mut provider) = create_base_config();
        let gas_usage = 100_000;

        add_verification_gas_result(
            &mut provider,
            EstimationTypesErrors::EstimateGasResult(EstimateGasResult {
                gas: U256::from(gas_usage),
                numRounds: U256::from(10),
            }),
        );

        let (_, mut settings) = create_estimator(create_base_config().0, MockEvmProvider::new());
        // below the buffered estimate, so the cap sets the returned limit
        settings.max_verification_gas = 140_000;
        let estimator = create_custom_estimator(
            ChainSpec::default(),
            provider,
            MockFeeEstimator::new(),
            entry,
            settings,
        );

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let optional_op = demo_user_op_optional_gas(Some(10000));
        let user_op = demo_user_op();
        let searched = estimator
            .estimate_verification_gas(&optional_op, &user_op, B256::ZERO, StateOverride::default())
            .await
            .unwrap();
        let estimation = estimator.finalize_verification_gas_limit(
            searched,
            &user_op,
            &ChainSpec::default(),
            &PvgState::unknown(),
        );

        assert_eq!(estimation, 140_000);
        assert_eq!(
            estimator_metrics(&snapshotter),
            vec![
                (
                    format!(
                        "gas_estimator.clamped_estimates{{entry_point={},field=verification}}",
                        Address::ZERO
                    ),
                    DebugValue::Counter(1)
                ),
                (
                    format!(
                        "gas_estimator.eth_calls{{entry_point={},field=verification,outcome=success}}",
                        Address::ZERO
                    ),
                    DebugValue::Histogram(vec![1.0.into()])
                ),
            ]
        );
    }

    #[tokio::test]
    async fn test_binary_search_verification_gas_should_not_overflow() {
        let (entry, mut provider) = create_base_config();

        // this gas used number is larger than a u128 max number so we need to
        // check for this overflow
        add_verification_gas_result(
            &mut provider,
            EstimationTypesErrors::EstimateGasResult(EstimateGasResult {
                gas: uint!(1000000000000000000000000000000000000000_U256),
                numRounds: U256::from(10),
            }),
        );

        let (estimator, _) = create_estimator(entry, provider);
        let optional_op = demo_user_op_optional_gas(Some(10000));
        let user_op = demo_user_op();
        let estimation = estimator
            .estimate_verification_gas(&optional_op, &user_op, B256::ZERO, StateOverride::default())
            .await
            .err();

        assert!(matches!(
            estimation,
            Some(GasEstimationError::GasUsedTooLarge)
        ));
    }

    #[tokio::test]
    async fn test_binary_search_verification_gas_success_field() {
        let (entry, mut provider) = create_base_config();

        // this should always revert instead of return success
        provider
            .expect_call()
            .returning(move |_a, _b, _c| Ok(Bytes::new()));

        let (estimator, _) = create_estimator(entry, provider);
        let optional_op = demo_user_op_optional_gas(Some(10000));
        let user_op = demo_user_op();
        let estimation = estimator
            .estimate_verification_gas(&optional_op, &user_op, B256::ZERO, StateOverride::default())
            .await;

        assert!(estimation.is_err());
    }

    #[tokio::test]
    async fn test_estimate_call_gas() {
        let (mut entry, mut provider) = create_base_config();

        let gas_estimate = 100_000;
        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(move |_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: EstimateGasResult {
                        gas: U256::from(gas_estimate),
                        numRounds: U256::from(10),
                    }
                    .abi_encode()
                    .into(),
                    target_success: true,
                    ..Default::default()
                }))
            });

        provider
            .expect_get_code()
            .returning(|_a, _b| Ok(Bytes::new()));

        let (estimator, _) = create_estimator(entry, provider);
        let optional_op = demo_user_op_optional_gas(None);
        let user_op = demo_user_op();
        let estimation = estimator
            .estimate_call_gas(&optional_op, user_op, B256::ZERO, StateOverride::default())
            .await
            .unwrap();

        // result is derived from the spoofed gas_estimate field
        let expected = gas_estimate + CALL_GAS_BUFFER_VALUE;
        assert_eq!(estimation, expected);
    }

    #[tokio::test]
    async fn test_estimate_call_gas_error() {
        let (mut entry, mut provider) = create_base_config();

        // return an invalid response for the ExecutionResult
        // for a successful gas estimation
        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(|_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: EstimateGasRevertAtMax {
                        revertData: Bytes::new(),
                    }
                    .abi_encode()
                    .into(),
                    target_success: false,
                    ..Default::default()
                }))
            });

        provider
            .expect_get_code()
            .returning(|_a, _b| Ok(Bytes::new()));

        let (estimator, _) = create_estimator(entry, provider);
        let user_op = demo_user_op();
        let estimation = estimator
            .call_gas_estimator
            .estimate_call_gas(user_op, B256::ZERO, StateOverride::default())
            .await
            .err()
            .unwrap();

        assert!(matches!(
            estimation,
            GasEstimationError::RevertInCallWithBytes(_)
        ));
    }

    #[tokio::test]
    async fn test_estimate_call_gas_continuation() {
        let (mut entry, mut provider) = create_base_config();

        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(|_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: EstimateGasContinuation {
                        minGas: U256::from(100),
                        maxGas: U256::from(100000),
                        numRounds: U256::from(10),
                    }
                    .abi_encode()
                    .into(),
                    target_success: false,
                    ..Default::default()
                }))
            })
            .times(1);
        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(|_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: EstimateGasResult {
                        gas: U256::from(200),
                        numRounds: U256::from(10),
                    }
                    .abi_encode()
                    .into(),
                    target_success: true,
                    ..Default::default()
                }))
            })
            .times(1);

        provider
            .expect_get_code()
            .returning(|_a, _b| Ok(Bytes::new()));

        let (estimator, _) = create_estimator(entry, provider);
        let user_op = demo_user_op();
        let estimation = estimator
            .call_gas_estimator
            .estimate_call_gas(user_op, B256::ZERO, StateOverride::default())
            .await
            .unwrap();

        // on the second loop of the estimate gas continuation
        // I update the spoofed value to 200

        assert_eq!(estimation, 200);
    }

    #[tokio::test]
    async fn test_estimate_call_gas_continuation_records_eth_calls() {
        let (mut entry, mut provider) = create_base_config();

        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(|_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: EstimateGasContinuation {
                        minGas: U256::from(100),
                        maxGas: U256::from(100000),
                        numRounds: U256::from(10),
                    }
                    .abi_encode()
                    .into(),
                    target_success: false,
                    ..Default::default()
                }))
            })
            .times(1);
        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(|_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: EstimateGasResult {
                        gas: U256::from(200),
                        numRounds: U256::from(10),
                    }
                    .abi_encode()
                    .into(),
                    target_success: true,
                    ..Default::default()
                }))
            })
            .times(1);

        provider
            .expect_get_code()
            .returning(|_a, _b| Ok(Bytes::new()));

        let (estimator, _) = create_estimator(entry, provider);

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let estimation = estimator
            .call_gas_estimator
            .estimate_call_gas(demo_user_op(), B256::ZERO, StateOverride::default())
            .await
            .unwrap();

        assert_eq!(estimation, 200);
        assert_eq!(
            estimator_metrics(&snapshotter),
            vec![(
                format!(
                    "{}{{entry_point={},field=call,outcome=success}}",
                    ESTIMATION_ETH_CALL_HISTOGRAMS[0],
                    Address::ZERO
                ),
                DebugValue::Histogram(vec![2.0.into()])
            )]
        );
    }

    #[tokio::test]
    async fn test_estimate_call_gas_not_converged() {
        let (mut entry, mut provider) = create_base_config();

        // always asks for another round while making progress, so the search runs out of rounds
        let calls = Arc::new(AtomicU64::new(0));
        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(move |_a, _b, _c, _d, _e| {
                let call = calls.fetch_add(1, Ordering::Relaxed) + 1;
                Ok(Ok(ExecutionResult {
                    target_result: EstimateGasContinuation {
                        minGas: U256::from(100 * call),
                        maxGas: U256::from(100000),
                        numRounds: U256::from(10),
                    }
                    .abi_encode()
                    .into(),
                    target_success: false,
                    ..Default::default()
                }))
            });

        provider
            .expect_get_code()
            .returning(|_a, _b| Ok(Bytes::new()));

        let (estimator, settings) = create_estimator(entry, provider);

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let error = estimator
            .call_gas_estimator
            .estimate_call_gas(demo_user_op(), B256::ZERO, StateOverride::default())
            .await
            .unwrap_err();

        assert!(error.to_string().contains("failed to converge"));
        assert_eq!(
            estimator_metrics(&snapshotter),
            vec![(
                format!(
                    "gas_estimator.eth_calls{{entry_point={},field=call,outcome=not_converged}}",
                    Address::ZERO
                ),
                DebugValue::Histogram(vec![f64::from(settings.max_gas_estimation_rounds).into()])
            )]
        );
    }

    #[tokio::test]
    async fn test_estimation_optional_gas_used() {
        let (mut entry, mut provider) = create_base_config();
        let gas_usage = 10_000;

        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(move |_op, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: EstimateGasResult {
                        gas: U256::from(10000),
                        numRounds: U256::from(10),
                    }
                    .abi_encode()
                    .into(),
                    target_success: true,
                    ..Default::default()
                }))
            });

        add_verification_gas_result(
            &mut provider,
            EstimationTypesErrors::EstimateGasResult(EstimateGasResult {
                gas: U256::from(gas_usage),
                numRounds: U256::from(10),
            }),
        );

        provider
            .expect_get_code()
            .returning(|_a, _b| Ok(Bytes::new()));
        provider
            .expect_get_latest_block_hash_number_and_timestamp()
            .returning(|| Ok((B256::ZERO, 0, 0)));
        provider.expect_get_gas_used().returning(move |_a| {
            Ok(GasUsedResult {
                gasUsed: U256::from(gas_usage),
                success: false,
                result: Bytes::new(),
            })
        });

        provider
            .expect_get_pending_base_fee()
            .returning(|| Ok(TEST_FEE));
        provider
            .expect_get_max_priority_fee()
            .returning(|| Ok(TEST_FEE));

        let (estimator, _) = create_estimator(entry, provider);

        let optional_op = demo_user_op_optional_gas(Some(10000));

        let estimation = estimator
            .estimate_op_gas(optional_op, StateOverride::default())
            .await
            .unwrap();

        // this should be a pass through
        assert_eq!(estimation.pre_verification_gas, 10000);

        // gas used increased by 10%
        let expected = gas_usage + ChainSpec::default().deposit_transfer_overhead as u128;
        assert_eq!(
            estimation.verification_gas_limit,
            cmp::max(
                math::increase_by_percent(expected, 10),
                expected + REQUIRED_VERIFICATION_GAS_LIMIT_BUFFER
            )
        );

        // input gas limit clamped with the set limit in settings and constant MIN
        assert_eq!(estimation.call_gas_limit, 10000 + CALL_GAS_BUFFER_VALUE);
    }

    #[test]
    #[should_panic]
    fn test_estimation_optional_gas_invalid_settings() {
        let (entry, provider) = create_base_config();

        //max_call_gas is less than MIN_CALL_GAS_LIMIT

        let settings = Settings {
            max_verification_gas: 10,
            max_bundle_execution_gas: 10,
            max_gas_estimation_gas: 10,
            max_paymaster_post_op_gas: 10,
            max_paymaster_verification_gas: 10,
            verification_estimation_gas_fee: 1_000_000_000_000,
            verification_gas_limit_efficiency_reject_threshold: 0.5,
            verification_gas_allowed_error_pct: 15,
            call_gas_allowed_error_pct: 15,
            max_gas_estimation_rounds: 3,
            max_reservoir_gas: 60_000_000,
            reservoir_simulation_timeout: std::time::Duration::from_secs(10),
            max_concurrent_reservoir_estimations: 4,
            max_concurrent_sponsored_reservoir_searches: 4,
        };

        create_custom_estimator(
            ChainSpec::default(),
            provider,
            MockFeeEstimator::new(),
            entry,
            settings,
        );
    }

    #[tokio::test]
    async fn test_vgl_over_max() {
        let (entry, provider) = create_base_config();
        let (estimator, _) = create_estimator(entry, provider);

        let mut optional_op = demo_user_op_optional_gas(Some(10000));
        optional_op.verification_gas_limit = Some(TEST_MAX_GAS_LIMITS + 1);

        let estimation = estimator
            .estimate_op_gas(optional_op, StateOverride::default())
            .await
            .err()
            .unwrap();

        assert!(matches!(
            estimation,
            GasEstimationError::GasFieldTooLarge("verificationGasLimit", TEST_MAX_GAS_LIMITS)
        ));
    }

    #[tokio::test]
    async fn test_cgl_over_max() {
        let (entry, provider) = create_base_config();
        let (estimator, _) = create_estimator(entry, provider);

        let mut optional_op = demo_user_op_optional_gas(Some(10000));
        optional_op.call_gas_limit = Some(TEST_MAX_GAS_LIMITS + 1);

        let estimation = estimator
            .estimate_op_gas(optional_op, StateOverride::default())
            .await
            .err()
            .unwrap();

        assert!(matches!(
            estimation,
            GasEstimationError::GasFieldTooLarge("callGasLimit", TEST_MAX_GAS_LIMITS)
        ));
    }

    /// Gas estimation with Glamsterdam pricing and a mocked sender deposit: the gas limits are
    /// provided, PVG is left to the estimator.
    async fn glamsterdam_estimated_pvg(
        sender_deposit: U256,
        charge_gas_limit_via_pvg: bool,
    ) -> u128 {
        let mut optional_op = demo_user_op_optional_gas(None);
        optional_op.call_gas_limit = Some(10000);
        optional_op.verification_gas_limit = Some(10000);
        glamsterdam_estimate(sender_deposit, charge_gas_limit_via_pvg, optional_op)
            .await
            .0
            .pre_verification_gas
    }

    /// Estimates `optional_op` on Glamsterdam with a sender deposit of `sender_deposit`, and
    /// returns the estimate with the chain spec it was made under
    async fn glamsterdam_estimate(
        sender_deposit: U256,
        charge_gas_limit_via_pvg: bool,
        optional_op: UserOperationOptionalGas,
    ) -> (GasEstimate, ChainSpec) {
        let (mut entry, mut provider) = create_base_config();
        provider
            .expect_get_latest_block_hash_number_and_timestamp()
            .returning(|| Ok((B256::ZERO, 0, 0)));
        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(move |_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: TestCallGasResult {
                        success: true,
                        gasUsed: U256::ZERO,
                        revertData: Bytes::new(),
                    }
                    .abi_encode()
                    .into(),
                    target_success: true,
                    ..Default::default()
                }))
            });
        entry.expect_get_deposit_info().returning(move |_, _| {
            Ok(DepositInfo {
                deposit: sender_deposit,
                ..Default::default()
            })
        });

        let (base_entry, base_provider) = create_base_config();
        let (_, settings) = create_estimator(base_entry, base_provider);
        let chain_spec = ChainSpec {
            glamsterdam_activation: rundler_types::chain::ForkActivation::Genesis,
            charge_gas_limit_via_pvg,
            ..ChainSpec::default()
        };
        let estimator = create_custom_estimator(
            chain_spec.clone(),
            provider,
            MockFeeEstimator::new(),
            entry,
            settings,
        );

        let estimate = estimator
            .estimate_op_gas(optional_op, StateOverride::default())
            .await
            .unwrap();
        (estimate, chain_spec)
    }

    #[tokio::test]
    async fn test_glamsterdam_floor_pvg_covers_precheck() {
        // A calldata-heavy self-paying op: the calldata floor sets its PVG, which has to assume
        // the efficiency check's deposit slot credit as precheck's required PVG does
        let mut optional_op = demo_user_op_optional_gas(None);
        optional_op.call_data = vec![1; 10_000].into();
        optional_op.call_gas_limit = Some(10_000);
        optional_op.verification_gas_limit = Some(400_000);
        let (estimate, chain_spec) =
            glamsterdam_estimate(U256::ZERO, false, optional_op.clone()).await;

        // The op as sent with the estimate, priced as precheck prices it
        let (_, settings) = create_estimator(create_base_config().0, MockEvmProvider::new());
        let spec = chain_spec.for_bundle_inclusion_after(0);
        let op = optional_op
            .into_user_operation_builder(
                &spec,
                settings.max_bundle_execution_gas,
                settings.max_verification_gas,
            )
            .pre_verification_gas(estimate.pre_verification_gas)
            .build();
        let state = PvgState {
            sender_deposit_is_zero: Some(true),
            authority: None,
        };
        let threshold = settings.verification_gas_limit_efficiency_reject_threshold;
        let required = op.required_pre_verification_gas(&spec, 1, 0, Some(threshold), &state);
        assert!(
            required > op.required_pre_verification_gas(&spec, 1, 0, None, &state),
            "the floor must bind"
        );
        assert!(
            estimate.pre_verification_gas >= required,
            "estimated {} below precheck's {required}",
            estimate.pre_verification_gas
        );
    }

    #[tokio::test]
    async fn test_glamsterdam_pvg_prices_zero_sender_deposit() {
        let funded_deposit = U256::from(1_000_000_000_000_000_000_u128);
        // Also when the gas limits are charged through PVG.
        for charge_gas_limit_via_pvg in [false, true] {
            let zero = glamsterdam_estimated_pvg(U256::ZERO, charge_gas_limit_via_pvg).await;
            let funded = glamsterdam_estimated_pvg(funded_deposit, charge_gas_limit_via_pvg).await;
            assert_eq!(zero - funded, 97_920);
        }
    }

    #[tokio::test]
    async fn test_return_provided_limits() {
        let (mut entry, mut provider) = create_base_config();

        provider
            .expect_get_latest_block_hash_number_and_timestamp()
            .returning(|| Ok((B256::ZERO, 0, 0)));

        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(move |_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: TestCallGasResult {
                        success: true,
                        gasUsed: U256::ZERO,
                        revertData: Bytes::new(),
                    }
                    .abi_encode()
                    .into(),
                    target_success: true,
                    ..Default::default()
                }))
            });

        let (estimator, _) = create_estimator(entry, provider);

        let mut optional_op = demo_user_op_optional_gas(Some(10000));
        optional_op.call_gas_limit = Some(10000);
        optional_op.verification_gas_limit = Some(10000);

        let estimation = estimator
            .estimate_op_gas(optional_op.clone(), StateOverride::default())
            .await
            .unwrap();

        assert_eq!(
            estimation.pre_verification_gas,
            optional_op.pre_verification_gas.unwrap()
        );
        assert_eq!(
            estimation.verification_gas_limit,
            optional_op.verification_gas_limit.unwrap()
        );
        assert_eq!(
            estimation.call_gas_limit,
            optional_op.call_gas_limit.unwrap()
        );
    }

    #[tokio::test]
    async fn test_provided_reverts() {
        let (mut entry, mut provider) = create_base_config();

        provider
            .expect_get_latest_block_hash_number_and_timestamp()
            .returning(|| Ok((B256::ZERO, 0, 0)));

        let revert_msg = "test revert".to_string();
        let err = Revert {
            reason: revert_msg.clone(),
        };

        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(move |_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: TestCallGasResult {
                        success: false,
                        gasUsed: U256::ZERO,
                        revertData: err.clone().abi_encode().into(),
                    }
                    .abi_encode()
                    .into(),
                    target_success: true,
                    ..Default::default()
                }))
            });

        let (estimator, _) = create_estimator(entry, provider);

        let mut optional_op = demo_user_op_optional_gas(Some(10000));
        optional_op.call_gas_limit = Some(10000);
        optional_op.verification_gas_limit = Some(10000);

        let estimation_error = estimator
            .estimate_op_gas(optional_op.clone(), StateOverride::default())
            .await
            .err()
            .unwrap();

        assert!(matches!(
            estimation_error,
            GasEstimationError::RevertInCallWithMessage(msg) if msg == revert_msg
        ));
    }

    #[tokio::test]
    async fn test_total_limit() {
        let (mut entry, mut provider) = create_base_config();

        provider
            .expect_get_latest_block_hash_number_and_timestamp()
            .returning(|| Ok((B256::ZERO, 0, 0)));

        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(move |_a, _b, _c, _d, _e| {
                Ok(Ok(ExecutionResult {
                    target_result: TestCallGasResult {
                        success: true,
                        gasUsed: U256::ZERO,
                        revertData: Bytes::new(),
                    }
                    .abi_encode()
                    .into(),
                    target_success: true,
                    ..Default::default()
                }))
            });

        let (estimator, _) = create_estimator(entry, provider);

        let mut optional_op = demo_user_op_optional_gas(Some(10000));
        optional_op.call_gas_limit = Some(TEST_MAX_GAS_LIMITS);
        optional_op.verification_gas_limit = Some(TEST_MAX_GAS_LIMITS);

        let err = estimator
            .estimate_op_gas(optional_op.clone(), StateOverride::default())
            .await
            .err()
            .unwrap();

        assert!(matches!(
            err,
            GasEstimationError::GasTotalTooLarge(_, TEST_MAX_GAS_LIMITS)
        ))
    }

    #[tokio::test]
    async fn test_total_limit_v06_from_simulation() {
        // Returns the total gas limit estimation reports for a paymaster op that doesn't fit
        async fn total_gas_limit(chain_spec: ChainSpec, call_gas_limit: u128, vgl: u128) -> u128 {
            let (mut entry, mut provider) = create_base_config();
            provider
                .expect_get_latest_block_hash_number_and_timestamp()
                .returning(|| Ok((B256::ZERO, 0, 0)));
            entry
                .expect_simulate_handle_op_estimate_gas()
                .returning(move |_a, _b, _c, _d, _e| {
                    Ok(Ok(ExecutionResult {
                        target_result: TestCallGasResult {
                            success: true,
                            gasUsed: U256::ZERO,
                            revertData: Bytes::new(),
                        }
                        .abi_encode()
                        .into(),
                        target_success: true,
                        ..Default::default()
                    }))
                });

            // Smaller than any total gas limit for the op
            let max_bundle_execution_gas = call_gas_limit + 1;
            let (_, settings) = create_estimator(MockEntryPointV0_6::new(), MockEvmProvider::new());
            let estimator = create_custom_estimator(
                chain_spec,
                provider,
                MockFeeEstimator::new(),
                entry,
                Settings {
                    max_bundle_execution_gas,
                    ..settings
                },
            );

            let mut optional_op = demo_user_op_optional_gas(Some(10000));
            optional_op.call_gas_limit = Some(call_gas_limit);
            optional_op.verification_gas_limit = Some(vgl);
            optional_op.paymaster_and_data = Bytes::from(vec![1; 20]);

            let err = estimator
                .estimate_op_gas(optional_op, StateOverride::default())
                .await
                .err()
                .unwrap();
            let GasEstimationError::GasTotalTooLarge(gas_limit, max) = err else {
                panic!("expected GasTotalTooLarge, got {err:?}");
            };
            assert_eq!(max, max_bundle_execution_gas);
            gas_limit
        }

        let sim_cs = ChainSpec {
            v06_bundle_gas_limit_from_simulation: true,
            ..Default::default()
        };

        // Large CGL: the simulated limit (63/64 cut, overhead, post-op retry) is above the static limit
        let static_limit = total_gas_limit(ChainSpec::default(), 9_000_000, 50_000).await;
        let sim_limit = total_gas_limit(sim_cs.clone(), 9_000_000, 50_000).await;
        assert!(sim_limit > static_limit);

        // Typical op: the simulated limit is below the static 5x VGL limit
        let static_limit = total_gas_limit(ChainSpec::default(), 100_000, 100_000).await;
        let sim_limit = total_gas_limit(sim_cs, 100_000, 100_000).await;
        assert!(sim_limit < static_limit);
    }

    #[tokio::test]
    async fn test_unsupported_aggregator() {
        let (entry, provider) = create_base_config();
        let (estimator, _) = create_estimator(entry, provider);
        let mut op = demo_user_op_optional_gas(None);
        let unsupported = Address::random();
        op.aggregator = Some(unsupported);

        let err = estimator
            .estimate_op_gas(op, StateOverride::default())
            .await
            .err()
            .unwrap();

        assert!(matches!(
            err,
            GasEstimationError::UnsupportedAggregator(x) if x == unsupported,
        ));
    }

    #[test]
    fn test_proxy_target_offset() {
        let proxy_target_bytes = hex::decode(PROXY_IMPLEMENTATION_ADDRESS_MARKER).unwrap();
        let mut offsets = Vec::<usize>::new();
        for i in 0..CALL_GAS_ESTIMATION_PROXY_V0_6_DEPLOYED_BYTECODE.len() - 20 {
            if CALL_GAS_ESTIMATION_PROXY_V0_6_DEPLOYED_BYTECODE[i..i + 20] == proxy_target_bytes {
                offsets.push(i);
            }
        }
        assert_eq!(vec![PROXY_TARGET_OFFSET], offsets);
    }

    // ---- reservoir mode ----

    const RESERVOIR_SENDER: Address = Address::with_last_byte(0x5e);
    const RESERVOIR_PAYMASTER: Address = Address::with_last_byte(0xaa);

    /// Mocks for one reservoir-mode fallback: the `eth_simulateV1` calls from `model`. Returns
    /// how many simulations ran.
    fn reservoir_mocks(
        model: OpModel,
    ) -> (
        MockEntryPointV0_6,
        MockEvmProvider,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (mut entry, mut provider) = create_base_config();
        entry
            .expect_get_simulations_bytecode()
            .return_const(ENTRY_POINT_SIMULATIONS_V0_6_DEPLOYED_BYTECODE.clone());
        entry
            .expect_get_state_gas_simulate_handle_op_call()
            .returning(
                |op, skip_post_op, target, target_call_data, gas, state_override| {
                    test_utils::state_gas_call(
                        skip_post_op,
                        target,
                        target_call_data,
                        gas,
                        state_override,
                        op.call_gas_limit(),
                        // postOp runs within the verification gas limit
                        0,
                        // validation, and the verification gas limit `innerHandleOp` requires
                        // before the call
                        2 * op.verification_gas_limit(),
                    )
                },
            );
        let simulations =
            test_utils::mock_simulations::<UserOperation>(&mut provider, model, decode_proxy_call);
        (entry, provider, simulations)
    }

    fn decode_proxy_call(input: &Bytes) -> ProxyCall {
        match CallGasEstimationProxyCalls::abi_decode(input).unwrap() {
            CallGasEstimationProxyCalls::estimateCallGas(call) => ProxyCall::EstimateCallGas {
                max_gas: call.args.maxGas.to(),
            },
            CallGasEstimationProxyCalls::testCallGas(call) => ProxyCall::TestCallGas {
                call_gas_limit: call.callGasLimit.to(),
            },
        }
    }

    fn reservoir_op() -> UserOperationOptionalGas {
        UserOperationOptionalGas {
            sender: RESERVOIR_SENDER,
            ..demo_user_op_optional_gas(None)
        }
    }

    async fn run_reservoir(
        entry: MockEntryPointV0_6,
        provider: MockEvmProvider,
        op: UserOperationOptionalGas,
        verification_gas_limit: u128,
    ) -> Result<GasEstimate, GasEstimationError> {
        run_reservoir_with_settings(
            entry,
            provider,
            op,
            verification_gas_limit,
            reservoir_settings(),
        )
        .await
    }

    /// The reservoir-mode fallback of `op`, after a metered estimate that failed with
    /// `CallGasLimitTooLow(1)`
    async fn run_reservoir_with_settings(
        entry: MockEntryPointV0_6,
        provider: MockEvmProvider,
        op: UserOperationOptionalGas,
        verification_gas_limit: u128,
        settings: Settings,
    ) -> Result<GasEstimate, GasEstimationError> {
        let chain_spec = reservoir_chain_spec();
        let estimator = create_custom_estimator(
            chain_spec.clone(),
            provider,
            MockFeeEstimator::new(),
            entry,
            settings,
        );
        let full_op = op
            .clone()
            .into_user_operation_builder(
                &chain_spec,
                settings.max_bundle_execution_gas,
                settings.max_verification_gas,
            )
            .pre_verification_gas(0)
            .build();
        let args = ReservoirArgs {
            op: &op,
            full_op: &full_op,
            chain_spec: &chain_spec,
            block_hash: B256::ZERO,
            state_override: &StateOverride::default(),
            da_gas: 0,
            pvg_state: PvgState {
                sender_deposit_is_zero: Some(false),
                authority: None,
            },
            verification_gas_limit,
            paymaster_verification_gas_limit: 0,
        };
        estimator
            .reservoir_fallback(args, GasEstimationError::CallGasLimitTooLow(1))
            .await
    }

    /// `simulateValidation` (run without a prefund) shows the paymaster returning
    /// `paymaster_context`
    fn expect_paymaster_context(entry: &mut MockEntryPointV0_6, paymaster_context: Bytes) {
        entry.expect_simulate_validation().returning(move |op, _| {
            assert_eq!(op.max_fee_per_gas(), 0, "checked without a prefund");
            Ok(Ok(ValidationOutput {
                return_info: ValidationReturnInfo {
                    paymaster_context: paymaster_context.clone(),
                    ..Default::default()
                },
                sender_info: StakeInfo::default(),
                factory_info: StakeInfo::default(),
                paymaster_info: StakeInfo::default(),
                aggregator_info: None,
            }))
        });
    }

    fn paymaster_op() -> UserOperationOptionalGas {
        UserOperationOptionalGas {
            paymaster_and_data: Bytes::copy_from_slice(RESERVOIR_PAYMASTER.as_slice()),
            ..reservoir_op()
        }
    }

    #[tokio::test]
    async fn test_reservoir_mode_estimate() {
        let (entry, provider, simulations) = reservoir_mocks(deploy_24kb());

        let estimate = run_reservoir(entry, provider, reservoir_op(), 100_000)
            .await
            .unwrap();

        // CGL covers execution only; VGL is the metered estimate; PVG carries S.
        assert_eq!(estimate.call_gas_limit, buffered(DEPLOY_24KB_EXECUTION_GAS));
        assert_eq!(estimate.verification_gas_limit, 100_000);
        assert!(estimate.pre_verification_gas > u128::from(DEPLOY_24KB_STATE_GAS));
        assert!(
            estimate.pre_verification_gas < u128::from(DEPLOY_24KB_STATE_GAS) + 200_000,
            "PVG should be base + S, got {}",
            estimate.pre_verification_gas
        );
        assert_eq!(estimate.paymaster_verification_gas_limit, None);
        // S, the call gas search at R = S, and the check with postOp
        assert_eq!(simulations.load(Ordering::Relaxed), 3);
    }

    /// A paymaster op's estimate has no paymaster limits on v0.6, whose paymaster shares the
    /// verification gas limit.
    #[tokio::test]
    async fn test_reservoir_mode_estimate_with_paymaster() {
        let (mut entry, provider, _) = reservoir_mocks(deploy_24kb());
        expect_paymaster_context(&mut entry, Bytes::new());

        let estimate = run_reservoir(entry, provider, paymaster_op(), 1_300_000)
            .await
            .unwrap();

        assert_eq!(estimate.call_gas_limit, buffered(DEPLOY_24KB_EXECUTION_GAS));
        assert_eq!(estimate.verification_gas_limit, 1_300_000);
        assert!(estimate.pre_verification_gas > u128::from(DEPLOY_24KB_STATE_GAS));
        assert_eq!(estimate.paymaster_verification_gas_limit, None);
    }

    /// A paymaster that returns a postOp context keeps a v0.6 op out of reservoir mode (see
    /// `gas::reservoir_mode_supports_post_op`): the metered error is returned, and no reservoir
    /// simulation runs.
    #[tokio::test]
    async fn test_reservoir_mode_not_for_paymaster_with_post_op() {
        let (mut entry, provider, simulations) = reservoir_mocks(deploy_24kb());
        expect_paymaster_context(&mut entry, Bytes::from_static(&[1]));

        let error = run_reservoir(entry, provider, paymaster_op(), 1_300_000)
            .await
            .unwrap_err();

        assert!(matches!(error, GasEstimationError::CallGasLimitTooLow(1)));
        assert_eq!(simulations.load(Ordering::Relaxed), 0);
    }

    /// Validation reverts when checking for a postOp context: it cannot be told, so the op keeps
    /// the metered error.
    #[tokio::test]
    async fn test_reservoir_mode_not_for_paymaster_failing_validation() {
        let (mut entry, provider, simulations) = reservoir_mocks(deploy_24kb());
        entry.expect_simulate_validation().returning(|_, _| {
            Ok(Err(ValidationRevert::EntryPoint(
                "AA33 reverted (or OOG)".to_string(),
            )))
        });

        let error = run_reservoir(entry, provider, paymaster_op(), 1_300_000)
            .await
            .unwrap_err();

        assert!(matches!(error, GasEstimationError::CallGasLimitTooLow(1)));
        assert_eq!(simulations.load(Ordering::Relaxed), 0);
    }

    /// The postOp context check is part of the fallback, so it needs a reservoir-mode permit as
    /// the simulations do: with none free, `simulateValidation` does not run, and the op keeps
    /// the metered error.
    #[tokio::test]
    async fn test_reservoir_mode_post_op_check_needs_a_permit() {
        let (mut entry, provider, simulations) = reservoir_mocks(deploy_24kb());
        entry.expect_simulate_validation().never();
        let settings = Settings {
            max_concurrent_reservoir_estimations: 0,
            ..reservoir_settings()
        };

        let error =
            run_reservoir_with_settings(entry, provider, paymaster_op(), 1_300_000, settings)
                .await
                .unwrap_err();

        assert!(matches!(error, GasEstimationError::CallGasLimitTooLow(1)));
        assert_eq!(simulations.load(Ordering::Relaxed), 0);
    }

    /// With `max_bundle_execution_gas` at 2^24, the most call gas is bounded by what a simulation
    /// can give the sender, after holding back two verification gas limits: validation's, and the
    /// one `innerHandleOp` requires to be left before the call. Holding back one, the measurement
    /// at the most call gas would revert with AA95 (the mock asserts it would not).
    #[tokio::test]
    async fn test_reservoir_mode_holds_back_two_verification_gas_limits() {
        let (entry, provider, simulations) = reservoir_mocks(deploy_24kb());
        let settings = Settings {
            max_bundle_execution_gas: u128::from(TX_MAX_GAS_LIMIT),
            ..reservoir_settings()
        };

        let estimate =
            run_reservoir_with_settings(entry, provider, reservoir_op(), 2_000_000, settings)
                .await
                .unwrap();

        assert_eq!(estimate.call_gas_limit, buffered(DEPLOY_24KB_EXECUTION_GAS));
        assert_eq!(simulations.load(Ordering::Relaxed), 3);
    }

    /// `estimate_op_gas` of an op whose metered call gas search ends in `result`, for the
    /// reservoir-mode fallback
    async fn estimate_op_gas_after_call_gas_search(
        result: Bytes,
    ) -> (
        Result<GasEstimate, GasEstimationError>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (mut entry, mut provider, simulations) = reservoir_mocks(deploy_24kb());
        provider
            .expect_get_latest_block_hash_number_and_timestamp()
            .returning(|| Ok((B256::ZERO, 0, 0)));
        // the PVG state's read of the sender's deposit
        entry.expect_get_deposit_info().returning(|_, _| {
            Ok(DepositInfo {
                deposit: U256::from(1),
                staked: false,
                stake: U256::ZERO,
                unstake_delay_sec: 0,
                withdraw_time: 0,
            })
        });
        entry
            .expect_simulate_handle_op_estimate_gas()
            .returning(move |_, _, _, _, _| {
                Ok(Ok(ExecutionResult {
                    target_result: result.clone(),
                    ..Default::default()
                }))
            });
        let estimator = create_custom_estimator(
            reservoir_chain_spec(),
            provider,
            MockFeeEstimator::new(),
            entry,
            reservoir_settings(),
        );
        let op = UserOperationOptionalGas {
            verification_gas_limit: Some(100_000),
            ..reservoir_op()
        };

        let estimate = estimator
            .estimate_op_gas(op, StateOverride::default())
            .await;
        (estimate, simulations)
    }

    /// The metered call gas search reverts at the most call gas, as a large deploy's does under
    /// Glamsterdam: `estimate_op_gas` falls back to reservoir mode.
    #[tokio::test]
    async fn test_estimate_op_gas_falls_back_when_call_gas_search_reverts() {
        let (estimate, simulations) = estimate_op_gas_after_call_gas_search(
            EstimateGasRevertAtMax {
                revertData: Bytes::new(),
            }
            .abi_encode()
            .into(),
        )
        .await;

        let estimate = estimate.unwrap();
        assert_eq!(estimate.call_gas_limit, buffered(DEPLOY_24KB_EXECUTION_GAS));
        assert_eq!(estimate.verification_gas_limit, 100_000);
        assert!(estimate.pre_verification_gas > u128::from(DEPLOY_24KB_STATE_GAS));
        assert_eq!(simulations.load(Ordering::Relaxed), 3);
    }

    /// The metered estimate's limits do not fit `max_bundle_execution_gas`: `estimate_op_gas`
    /// falls back to reservoir mode.
    #[tokio::test]
    async fn test_estimate_op_gas_falls_back_when_total_too_large() {
        let (estimate, simulations) = estimate_op_gas_after_call_gas_search(
            EstimateGasResult {
                gas: U256::from(reservoir_settings().max_bundle_execution_gas),
                numRounds: U256::from(1),
            }
            .abi_encode()
            .into(),
        )
        .await;

        let estimate = estimate.unwrap();
        assert_eq!(estimate.call_gas_limit, buffered(DEPLOY_24KB_EXECUTION_GAS));
        assert!(estimate.pre_verification_gas > u128::from(DEPLOY_24KB_STATE_GAS));
        assert_eq!(simulations.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn test_sponsored_reservoir_found_at_signed_call_gas() {
        let (mut entry, provider, simulations) = reservoir_mocks(deploy_24kb());
        // v0.6 keeps the deposit in a slot it shares with the stake
        entry.expect_get_deposit_info().returning(|_, _| {
            Ok(DepositInfo {
                deposit: U256::from(1),
                staked: false,
                stake: U256::ZERO,
                unstake_delay_sec: 0,
                withdraw_time: 0,
            })
        });
        let chain_spec = reservoir_chain_spec();
        let settings = reservoir_settings();
        let estimator = create_custom_estimator(
            chain_spec.clone(),
            provider,
            MockFeeEstimator::new(),
            entry,
            settings,
        );
        let op = UserOperationBuilder::from_uo(demo_user_op(), &chain_spec)
            .call_gas_limit(buffered(DEPLOY_24KB_EXECUTION_GAS))
            .verification_gas_limit(100_000)
            .max_fee_per_gas(0)
            .max_priority_fee_per_gas(0)
            .pre_verification_gas(0)
            .build();

        let reservoir = estimator
            .reservoir
            .sponsored_reservoir_gas(&op, &chain_spec, B256::ZERO)
            .await
            .unwrap();

        // The call gas limit covers execution only, so the reservoir carries the state: the
        // measured state gas passes, without a search.
        assert_eq!(
            reservoir,
            SponsoredReservoir::Reservoir(u128::from(DEPLOY_24KB_STATE_GAS))
        );
        // the run without a reservoir, the measurement, and the run at it
        assert_eq!(simulations.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn test_reservoir_mode_possible() {
        let (entry, provider) = create_base_config();
        let estimator = create_custom_estimator(
            ChainSpec::default(),
            provider,
            MockFeeEstimator::new(),
            entry,
            reservoir_settings(),
        );
        let glamsterdam = reservoir_chain_spec();
        let op = demo_user_op_optional_gas(None);

        assert!(estimator.reservoir_mode_possible(&op, &glamsterdam, 0));
        assert!(!estimator.reservoir_mode_possible(&op, &ChainSpec::default(), 0));

        let mut with_call_gas = op.clone();
        with_call_gas.call_gas_limit = Some(100_000);
        assert!(!estimator.reservoir_mode_possible(&with_call_gas, &glamsterdam, 0));

        let mut with_pvg = op.clone();
        with_pvg.pre_verification_gas = Some(100_000);
        assert!(!estimator.reservoir_mode_possible(&with_pvg, &glamsterdam, 0));
    }

    /// Reservoir mode decodes v0.6 `EntryPointSimulations` results as v0.7 `ExecutionResult`s.
    #[test]
    fn test_simulation_result_decodes_as_v0_7_execution_result() {
        let result = SimulationResult {
            preOpGas: U256::from(1),
            paid: U256::from(2),
            accountValidationData: U256::from(3),
            paymasterValidationData: U256::from(4),
            targetSuccess: true,
            targetResult: Bytes::from_static(&[5, 6]),
        };
        let encoded = simulateHandleOpNoRevertCall::abi_encode_returns(&result);
        let decoded = rundler_contracts::v0_7::IEntryPointSimulations::simulateHandleOpCall::abi_decode_returns(&encoded).unwrap();
        assert_eq!(decoded.preOpGas, result.preOpGas);
        assert_eq!(decoded.paid, result.paid);
        assert_eq!(decoded.accountValidationData, result.accountValidationData);
        assert_eq!(
            decoded.paymasterValidationData,
            result.paymasterValidationData
        );
        assert_eq!(decoded.targetSuccess, result.targetSuccess);
        assert_eq!(decoded.targetResult, result.targetResult);
    }

    /// Reservoir mode's call gas searches keep the op's paymaster, whose validation draws on the
    /// reservoir as onchain; the metered search drops it.
    #[test]
    fn test_reservoir_call_gas_search_keeps_paymaster() {
        let chain_spec = ChainSpec::default();
        let op = UserOperationBuilder::from_uo(demo_user_op(), &chain_spec)
            .paymaster_and_data(Bytes::copy_from_slice(RESERVOIR_PAYMASTER.as_slice()))
            .build();
        let reservoir = UserOperation::call_gas_specialization(
            &chain_spec,
            ENTRY_POINT_SIMULATIONS_V0_6_DEPLOYED_BYTECODE.clone(),
        );
        let callless = reservoir.get_op_with_no_call_gas(op.clone());
        assert_eq!(callless.paymaster(), Some(RESERVOIR_PAYMASTER));
        assert_eq!(callless.call_gas_limit(), 0);
        assert_eq!(callless.max_fee_per_gas(), 0);

        let metered = CallGasEstimatorSpecializationV06 {
            chain_spec: chain_spec.clone(),
            entry_point_bytecode: ENTRY_POINT_V0_6_DEPLOYED_BYTECODE.clone(),
            keep_paymaster: false,
        };
        assert_eq!(metered.get_op_with_no_call_gas(op).paymaster(), None);
    }

    /// Reservoir mode's call gas search runs `EntryPointSimulations` behind the call gas proxy.
    #[test]
    fn test_reservoir_call_gas_proxy_runs_entry_point_simulations() {
        let specialization = UserOperation::call_gas_specialization(
            &ChainSpec::default(),
            ENTRY_POINT_SIMULATIONS_V0_6_DEPLOYED_BYTECODE.clone(),
        );
        let mut state_override = StateOverride::default();
        specialization.add_proxy_to_overrides(Address::ZERO, &mut state_override);
        let moved_code = state_override
            .iter()
            .find(|(address, _)| !address.is_zero())
            .and_then(|(_, account)| account.code.clone());
        assert_eq!(
            moved_code,
            Some(ENTRY_POINT_SIMULATIONS_V0_6_DEPLOYED_BYTECODE.clone())
        );
    }
}

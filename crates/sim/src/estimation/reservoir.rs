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

//! Reservoir-mode gas: the state-gas reservoir an op needs, found by simulations that give the op a
//! reservoir as its bundle transaction gets. Used by gas estimation, and by admission for
//! bundler-sponsored ops, whose zero PVG cannot carry a reservoir. What differs between entry point
//! versions is behind [`ReservoirUserOperation`].

use std::{future::Future, pin::Pin, sync::Arc};

use alloy_primitives::{Address, B256, Bytes};
use alloy_sol_types::{SolCall, SolError};
use anyhow::Context;
// Every version's state-gas simulation returns v0.7's `ExecutionResult` layout (see
// `SimulationProvider::get_state_gas_simulate_handle_op_call`), so these decode them all.
use rundler_contracts::{
    common::EstimationTypes,
    v0_7::IEntryPointSimulations::{simulateHandleOpCall, simulateHandleOpNoPostOpCall},
};
use rundler_provider::{
    EntryPoint, EvmProvider, SimulatedCall, SimulatedFees, SimulationProvider, StateOverride,
    simulate_call, simulate_call_after_reservoir_probe,
};
use rundler_types::{GasEstimate, PvgState, TX_MAX_GAS_LIMIT, UserOperation, chain::ChainSpec};
use rundler_utils::guard_timer::CustomTimerGuard;
use tokio::sync::Semaphore;
use tracing::instrument;

use super::{
    BinarySearchResult, CALL_GAS_BUFFER_VALUE, GasEstimationError, Metrics, Settings,
    state_gas::{
        MIN_RESERVOIR_STATE_GAS, least_passing, padded_reservoir, user_operation_event,
        user_operation_event_success,
    },
    v0_7::decode_validation_revert,
};
use crate::{CallGasEstimatorSpecialization, MIN_CALL_GAS_LIMIT, gas};

/// Gas below `TX_MAX_GAS_LIMIT` a reservoir-mode simulation keeps for the entry point's own work
/// outside the op's limits
const RESERVOIR_SIMULATION_GAS_OVERHEAD: u128 = 1_000_000;

/// A transaction's intrinsic gas for calldata `input`
pub(super) fn transaction_intrinsic_gas(chain_spec: &ChainSpec, input: &[u8]) -> u128 {
    let non_zero_bytes = input.iter().filter(|&&byte| byte != 0).count() as u128;
    let zero_bytes = input.len() as u128 - non_zero_bytes;
    chain_spec.transaction_intrinsic_gas()
        + zero_bytes * chain_spec.calldata_zero_byte_gas()
        + non_zero_bytes * chain_spec.calldata_non_zero_byte_gas()
}

/// True if a metered estimate failed in a way that more gas could fix. A revert with room for
/// the op's state (`None` from `simulate_state_gas`) is still returned as this error.
pub(super) fn may_need_reservoir(error: &GasEstimationError) -> bool {
    matches!(
        error,
        GasEstimationError::RevertInCallWithMessage(_)
            | GasEstimationError::RevertInCallWithBytes(_)
            | GasEstimationError::CallGasLimitTooLow(_)
            | GasEstimationError::GasTotalTooLarge(_, _)
    )
}

/// Gas fields to set on a copy of an op. `None` keeps the op's own value; fields an entry point
/// version does not have (v0.6's paymaster limits) are ignored.
#[derive(Clone, Copy, Debug, Default)]
pub struct GasFields {
    /// Pre-verification gas
    pub pre_verification_gas: Option<u128>,
    /// Verification gas limit
    pub verification_gas_limit: Option<u128>,
    /// Paymaster verification gas limit (v0.7+)
    pub paymaster_verification_gas_limit: Option<u128>,
    /// Call gas limit
    pub call_gas_limit: Option<u128>,
    /// Paymaster postOp gas limit (v0.7+)
    pub paymaster_post_op_gas_limit: Option<u128>,
    /// Both the max fee and the max priority fee per gas
    pub fee_per_gas: Option<u128>,
}

/// What reservoir mode needs from an entry point version's user operation type. `OptionalGas` is
/// the op as estimation receives it, with optional gas fields.
pub trait ReservoirUserOperation: UserOperation<OptionalGas: Send + Sync> {
    /// The call gas search's specialization for this version
    type CallGasSpecialization: CallGasEstimatorSpecialization<UO = Self>;

    /// Gas `simulateHandleOp` uses outside what the entry point meters for the op and the
    /// transaction's intrinsic gas, a little less than measured, so the state gas measured stays
    /// at or above the op's
    const SIMULATION_UNMETERED_GAS: u128;

    /// The call gas search's specialization for reservoir mode, with the entry point's state-gas
    /// simulations contract (`simulations_bytecode`) behind the call gas proxy
    fn call_gas_specialization(
        chain_spec: &ChainSpec,
        simulations_bytecode: Bytes,
    ) -> Self::CallGasSpecialization;

    /// `op` filled with the worst-case calldata (`max_fill`)
    fn max_fill(op: &Self::OptionalGas, chain_spec: &ChainSpec) -> Self;

    /// Whether `op` has a paymaster
    fn has_paymaster(op: &Self::OptionalGas) -> bool;

    /// The postOp gas limit given with `op`, or 0. Always 0 on v0.6, whose postOp runs within
    /// the verification gas limit.
    fn given_post_op_gas_limit(op: &Self::OptionalGas) -> u128;

    /// The paymaster verification gas limit an estimate returns for `op`: `None` on v0.6, whose
    /// paymaster validation shares the verification gas limit
    fn estimated_paymaster_verification_gas_limit(
        op: &Self::OptionalGas,
        paymaster_verification_gas_limit: u128,
    ) -> Option<u128>;

    /// This sent op as estimation would receive it, with every gas field provided
    fn optional_gas(&self) -> Self::OptionalGas;

    /// The op's own paymaster verification gas limit: 0 on v0.6
    fn reservoir_paymaster_verification_gas_limit(&self) -> u128;

    /// The gas the entry point holds back from an op's call in a simulation besides its call gas
    /// limit, given its verification limits: what validation may use, and on v0.6 the verification
    /// gas limit `innerHandleOp` requires to be left before the call (AA95)
    fn simulation_verification_gas(
        verification_gas_limit: u128,
        paymaster_verification_gas_limit: u128,
    ) -> u128;

    /// A copy of the op with `gas`'s fields set
    fn with_gas(self, chain_spec: &ChainSpec, gas: GasFields) -> Self;

    /// The gas the entry point metered for an op, from the `actualGasUsed` it reported, given the
    /// op's `preOpGas` and its call gas and postOp limits: v0.7+ takes out its penalty on unused
    /// execution gas
    fn metered_gas(actual_gas_used: u128, pre_op_gas: u128, execution_gas_limit: u128) -> u128;
}

/// What a reservoir-mode fallback needs from the metered estimate it follows
pub(crate) struct ReservoirArgs<'a, UO: ReservoirUserOperation> {
    pub(crate) op: &'a UO::OptionalGas,
    pub(crate) full_op: &'a UO,
    pub(crate) chain_spec: &'a ChainSpec,
    pub(crate) block_hash: B256,
    pub(crate) state_override: &'a StateOverride,
    pub(crate) da_gas: u128,
    pub(crate) pvg_state: PvgState,
    pub(crate) verification_gas_limit: u128,
    pub(crate) paymaster_verification_gas_limit: u128,
}

/// The state-gas reservoir a bundler-sponsored op needs, as admission finds it
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SponsoredReservoir {
    /// The op runs metered, within its own limits
    Metered,
    /// The op runs only with a reservoir of this much gas. It may exceed `max_reservoir_gas`, for
    /// admission to reject.
    Reservoir(u128),
    /// The op fails even with the most reservoir: admitted metered, as any sponsored op whose
    /// execution fails (its sponsor pays for the failure, within its max cost)
    Fails,
}

/// Why admission could not find a bundler-sponsored op's reservoir
#[derive(Debug, thiserror::Error)]
pub enum SponsoredReservoirError {
    /// The most reservoir searches are already running: retryable
    #[error("too many reservoir searches are running")]
    Busy,
    /// The run without a reservoir, or the search, ran past `reservoir_simulation_timeout`: retryable
    #[error("the reservoir search timed out")]
    TimedOut,
    /// The node's `eth_simulateV1` gives calls no state-gas reservoir, so a reservoir cannot be
    /// sized for an op that fails without one
    #[error(transparent)]
    NoSimulationReservoir(#[from] NoSimulationReservoir),
    /// Any other error
    #[error(transparent)]
    Other(anyhow::Error),
}

impl From<anyhow::Error> for SponsoredReservoirError {
    fn from(error: anyhow::Error) -> Self {
        match error.downcast::<NoSimulationReservoir>() {
            Ok(error) => Self::NoSimulationReservoir(error),
            Err(error) => Self::Other(error),
        }
    }
}

/// The node's `eth_simulateV1` gives calls no state-gas reservoir, even in validation mode (as
/// reth v2.10 and later do for a transaction), which all of the reservoir-mode simulations rely on
#[derive(Debug, thiserror::Error)]
#[error("the node's eth_simulateV1 gives calls no state-gas reservoir")]
pub struct NoSimulationReservoir;

/// Finds the state-gas reservoir an op needs, with `eth_simulateV1`
pub struct ReservoirEstimator<P, E> {
    provider: P,
    entry_point: E,
    settings: Settings,
    metrics: Metrics,
    /// Bounds the reservoir searches running at once (each simulates at up to the node's gas cap)
    reservoir_permits: Arc<Semaphore>,
    /// Bounds admission's reservoir searches for bundler-sponsored ops running at once
    sponsored_permits: Arc<Semaphore>,
}

impl<P, E> ReservoirEstimator<P, E> {
    /// Create a new reservoir estimator
    pub fn new(provider: P, entry_point: E, settings: Settings) -> Self {
        Self {
            provider,
            entry_point,
            settings,
            metrics: Metrics::default(),
            reservoir_permits: Arc::new(Semaphore::new(
                settings.max_concurrent_reservoir_estimations,
            )),
            sponsored_permits: Arc::new(Semaphore::new(
                settings.max_concurrent_sponsored_reservoir_searches,
            )),
        }
    }
}

/// Required PVG for an op with these limits, before the calldata floor top-up
#[allow(clippy::too_many_arguments)]
pub(super) fn base_pre_verification_gas<UO: ReservoirUserOperation>(
    op: &UO::OptionalGas,
    chain_spec: &ChainSpec,
    da_gas: u128,
    pvg_state: &PvgState,
    verification_gas_limit: u128,
    paymaster_verification_gas_limit: u128,
    call_gas_limit: u128,
) -> u128 {
    // TODO(bundle): assuming a bundle size of 1
    let bundle_size = 1;
    let base_op = UO::max_fill(op, chain_spec);
    if chain_spec.charge_gas_limit_via_pvg {
        let op_with_limits = base_op.with_gas(
            chain_spec,
            GasFields {
                verification_gas_limit: Some(verification_gas_limit),
                paymaster_verification_gas_limit: Some(paymaster_verification_gas_limit),
                call_gas_limit: Some(call_gas_limit),
                paymaster_post_op_gas_limit: Some(UO::given_post_op_gas_limit(op)),
                ..Default::default()
            },
        );
        op_with_limits.required_pre_verification_gas(
            chain_spec,
            bundle_size,
            da_gas,
            None,
            pvg_state,
        )
    } else {
        base_op.required_pre_verification_gas(chain_spec, bundle_size, da_gas, None, pvg_state)
    }
}

impl<P, E> ReservoirEstimator<P, E>
where
    P: EvmProvider,
    E: EntryPoint + SimulationProvider,
    E::UO: ReservoirUserOperation,
{
    /// Estimates `args.op` in reservoir mode after its metered estimate failed with
    /// `metered_error`, which is returned if the op does not need (or cannot be estimated in)
    /// reservoir mode.
    ///
    /// The op's net state gas `S`, the reservoir `R` and the call gas limit come from
    /// `eth_simulateV1`, which gives a call above `TX_MAX_GAS_LIMIT` a reservoir as the bundle
    /// transaction gets, checked by a
    /// `ReservoirProbe`: the call gas search at `R = S`, with any state
    /// the op peaks at above `S` spilling into its call gas, or if that spill does not fit, the
    /// least `R` the op runs with at the most call gas, and the search at that `R`. VGL stays
    /// the metered estimate, and PVG pays for all of `R`, as the bundle's reservoir is the PVG
    /// surplus: state the reservoir pays is not metered by the entry point. See
    /// `docs/architecture/glamsterdam_pvg.md`.
    ///
    /// `allowed` says whether the op may use reservoir mode at all, as an entry point version
    /// may rule out some ops. It runs under the same permit and deadline as the simulations; if
    /// it says no, or does not finish in time, `metered_error` is returned.
    #[instrument(skip_all)]
    pub(super) async fn estimate_reservoir_mode(
        &self,
        args: ReservoirArgs<'_, E::UO>,
        metered_error: GasEstimationError,
        allowed: impl AsyncFnOnce(&ReservoirArgs<'_, E::UO>) -> bool,
    ) -> Result<GasEstimate, GasEstimationError> {
        self.metrics.reservoir_fallbacks.increment(1);
        let Ok(_permit) = self.reservoir_permits.try_acquire() else {
            self.metrics.reservoir_fallbacks_busy.increment(1);
            return Err(metered_error);
        };

        let _timer = CustomTimerGuard::new(self.metrics.reservoir_estimation_ms.clone());
        let deadline = tokio::time::Instant::now() + self.settings.reservoir_simulation_timeout;
        match tokio::time::timeout_at(deadline, allowed(&args)).await {
            Ok(true) => {}
            Ok(false) => return Err(metered_error),
            Err(_) => {
                tracing::warn!("reservoir-mode eligibility check timed out");
                return Err(metered_error);
            }
        }
        let measured = tokio::time::timeout_at(deadline, self.simulate_state_gas(&args)).await;
        let state_gas = match measured {
            Ok(Ok(Some(state_gas))) => state_gas,
            // The op fails even with the most reservoir and call gas: a genuine failure.
            Ok(Ok(None)) => return Err(metered_error),
            Ok(Err(error)) => {
                self.count_no_simulation_reservoir(&error);
                tracing::warn!("reservoir-mode state-gas simulation failed: {error:#}");
                return Err(metered_error);
            }
            Err(_) => {
                tracing::warn!("reservoir-mode state-gas simulation timed out");
                return Err(metered_error);
            }
        };
        let ReservoirArgs {
            op,
            full_op,
            chain_spec,
            da_gas,
            pvg_state,
            verification_gas_limit,
            paymaster_verification_gas_limit,
            ..
        } = args;
        let max_bundle_execution_gas = self.settings.max_bundle_execution_gas;
        let max_reservoir_gas = u128::from(self.settings.max_reservoir_gas);
        if state_gas > max_reservoir_gas {
            return Err(GasEstimationError::StateGasTooLarge(
                state_gas,
                max_reservoir_gas,
            ));
        }
        let found =
            tokio::time::timeout_at(deadline, self.reservoir_and_call_gas(&args, state_gas)).await;
        let (op_reservoir_gas, call_gas_limit) = match found {
            Ok(Ok(Some(found))) => found,
            Ok(Ok(None)) => return Err(metered_error),
            Ok(Err(error)) => {
                self.count_no_simulation_reservoir(&error);
                tracing::warn!("reservoir-mode simulation failed: {error:#}");
                return Err(metered_error);
            }
            Err(_) => {
                tracing::warn!("reservoir-mode simulations timed out");
                return Err(metered_error);
            }
        };

        // Price the zero-deposit refund write whatever the deposit is now: it may be zero by
        // admission, and the reservoir is sized from the PVG surplus over the metered
        // requirement.
        let pvg_state = PvgState {
            sender_deposit_is_zero: if !E::UO::has_paymaster(op) {
                Some(true)
            } else {
                pvg_state.sender_deposit_is_zero
            },
            ..pvg_state
        };
        let base_pvg = base_pre_verification_gas::<E::UO>(
            op,
            chain_spec,
            da_gas,
            &pvg_state,
            verification_gas_limit,
            paymaster_verification_gas_limit,
            call_gas_limit,
        );
        let op_with_gas = full_op.clone().with_gas(
            chain_spec,
            GasFields {
                pre_verification_gas: Some(base_pvg),
                call_gas_limit: Some(call_gas_limit),
                verification_gas_limit: Some(verification_gas_limit),
                paymaster_verification_gas_limit: Some(paymaster_verification_gas_limit),
                ..Default::default()
            },
        );
        let gas_limit = self.reservoir_computation_gas(&args, call_gas_limit);
        if gas_limit > max_bundle_execution_gas {
            return Err(GasEstimationError::GasTotalTooLarge(
                gas_limit,
                max_bundle_execution_gas,
            ));
        }
        // The metered estimate failed, yet the state may still fit under the cap next to the
        // op's computation gas: the metered call gas limit needs more than the state itself
        // (the binary search's error tolerance, and the 1/64 withheld at each nested call). Such
        // an op fits neither mode, so its PVG pays for a reservoir above the threshold, and
        // admission classifies it as reservoir mode. The unused part of that reservoir is
        // refunded to the bundler.
        let threshold =
            gas::reservoir_threshold(&op_with_gas, chain_spec, max_bundle_execution_gas);
        let base_pvg = rundler_types::increase_required_pvg_with_calldata_floor_gas(
            &op_with_gas,
            base_pvg - da_gas,
            da_gas,
            E::UO::max_fill(op, chain_spec).calldata_floor_gas_limit(chain_spec),
            self.settings
                .verification_gas_limit_efficiency_reject_threshold,
            op_with_gas.verification_efficiency_credit(chain_spec),
        );
        // State charged to the reservoir before the op runs, which the simulations cannot see:
        // a new EIP-7702 authority is applied by state override, not by processing the
        // authorization.
        let needed_reservoir_gas =
            op_reservoir_gas + op_with_gas.authorization_state_gas(chain_spec, &pvg_state);
        let mut reservoir_gas = padded_reservoir(needed_reservoir_gas, threshold);
        // Classify the op as admission will, against its own threshold with the final PVG. A
        // larger PVG only raises the op's computation gas, which lowers the threshold, so one
        // adjustment suffices.
        let final_threshold = gas::reservoir_threshold(
            &op_with_gas.clone().with_gas(
                chain_spec,
                GasFields {
                    pre_verification_gas: Some(base_pvg + reservoir_gas),
                    ..Default::default()
                },
            ),
            chain_spec,
            max_bundle_execution_gas,
        );
        reservoir_gas = reservoir_gas.max(padded_reservoir(0, final_threshold));
        if reservoir_gas > needed_reservoir_gas {
            tracing::debug!(
                "reservoir mode: needs a reservoir of {needed_reservoir_gas}, threshold {final_threshold}, reservoir padded to {reservoir_gas}"
            );
        }
        if reservoir_gas > max_reservoir_gas {
            return Err(GasEstimationError::StateGasTooLarge(
                reservoir_gas,
                max_reservoir_gas,
            ));
        }

        self.metrics.reservoir_estimates.increment(1);
        self.metrics.reservoir_state_gas.record(state_gas as f64);
        tracing::debug!(
            "reservoir-mode estimate: net state gas {state_gas}, reservoir {reservoir_gas}, call gas limit {call_gas_limit}"
        );

        Ok(GasEstimate {
            pre_verification_gas: base_pvg + reservoir_gas,
            call_gas_limit,
            verification_gas_limit,
            paymaster_verification_gas_limit: E::UO::estimated_paymaster_verification_gas_limit(
                op,
                paymaster_verification_gas_limit,
            ),
        })
    }

    /// The reservoir the op needs and its call gas limit, from simulations with a reservoir, given
    /// its net state gas. The least reservoir is the cheapest for the op: PVG pays for all of it,
    /// while state that spills into the call gas limit at a peak is refilled once cleared, and
    /// costs at most the unused-gas penalty. `None` if the op fails even with the most reservoir
    /// and call gas, or at the limits found, or if it has no net state and runs without a
    /// reservoir.
    async fn reservoir_and_call_gas(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
        state_gas: u128,
    ) -> anyhow::Result<Option<(u128, u128)>> {
        let max_call_gas = self.reservoir_max_call_gas(args);
        let max_reservoir_gas = u128::from(self.settings.max_reservoir_gas);
        // With the net state alone, any peak above it spills into the call gas limit.
        let (reservoir_gas, call_gas) = match self
            .reservoir_call_gas_search(args, state_gas, max_call_gas)
            .await?
        {
            // Without net state, an op that runs at R = S has no use for a reservoir: its metered
            // estimate failed for another reason. One that clears all the state it allocates
            // still needs a reservoir for its peak, which the search below finds.
            Some(_) if state_gas < MIN_RESERVOIR_STATE_GAS => {
                tracing::debug!("reservoir mode not needed: no state gas");
                return Ok(None);
            }
            Some(call_gas) => (state_gas, call_gas),
            None => {
                // The spill does not fit: the least reservoir the op runs with at the most call
                // gas.
                let passes =
                    |reservoir_gas| self.reservoir_runs_at(args, reservoir_gas, max_call_gas);
                if state_gas >= max_reservoir_gas || !passes(max_reservoir_gas).await? {
                    tracing::debug!("reservoir-mode op fails with the most reservoir and call gas");
                    return Ok(None);
                }
                self.metrics.reservoir_peak_searches.increment(1);
                let reservoir_gas = least_passing(state_gas, max_reservoir_gas, passes).await?;
                let Some(call_gas) = self
                    .reservoir_call_gas_search(args, reservoir_gas, max_call_gas)
                    .await?
                else {
                    tracing::debug!(
                        "reservoir-mode call gas search fails at a reservoir of {reservoir_gas}"
                    );
                    return Ok(None);
                };
                tracing::debug!(
                    "reservoir-mode state peaks: needs a reservoir of {reservoir_gas}, S {state_gas}"
                );
                (reservoir_gas, call_gas)
            }
        };
        let call_gas_limit = (call_gas + CALL_GAS_BUFFER_VALUE).max(MIN_CALL_GAS_LIMIT);
        // The searches leave postOp out: check the op as it will run.
        if !self
            .reservoir_op_succeeds(args, reservoir_gas, call_gas_limit)
            .await?
        {
            tracing::debug!(
                "reservoir-mode op fails with postOp at a reservoir of {reservoir_gas}, call gas limit {call_gas_limit}"
            );
            return Ok(None);
        }
        Ok(Some((reservoir_gas, call_gas_limit)))
    }

    /// The most call gas a reservoir-mode op's call gas search may find: what fits under
    /// `max_bundle_execution_gas` next to its other limits with the buffer added to the result,
    /// and what a simulation of it can give the sender out of the gas below `TX_MAX_GAS_LIMIT`,
    /// after the verification limits and the entry point's work, and the 1/64 kept at each of
    /// the three calls on the way (the simulation's target, the call gas proxy's guess, and its
    /// call into the sender).
    pub(super) fn reservoir_max_call_gas(&self, args: &ReservoirArgs<'_, E::UO>) -> u128 {
        let max_bundle_execution_gas = self.settings.max_bundle_execution_gas;
        let computation_gas = |call_gas_limit| self.reservoir_computation_gas(args, call_gas_limit);
        // The entry point needs 64/63 of the call gas limit before execution (see
        // `required_pre_execution_buffer`), so the computation gas grows a little faster than it.
        let mut in_bundle = max_bundle_execution_gas.saturating_sub(computation_gas(0)) * 63 / 64;
        in_bundle -= computation_gas(in_bundle)
            .saturating_sub(max_bundle_execution_gas)
            .min(in_bundle);
        let verification_gas = E::UO::simulation_verification_gas(
            args.verification_gas_limit,
            args.paymaster_verification_gas_limit,
        );
        let in_simulation = u128::from(TX_MAX_GAS_LIMIT)
            .saturating_sub(verification_gas)
            .saturating_sub(RESERVOIR_SIMULATION_GAS_OVERHEAD)
            * 63
            * 63
            * 63
            / (64 * 64 * 64);
        in_bundle
            .saturating_sub(CALL_GAS_BUFFER_VALUE)
            .min(in_simulation)
    }

    /// The op's computation gas (`bundle_computation_gas_limit`) at its limits and
    /// `call_gas_limit`, as admission will compute it for the op as sent. Its call gas limit is at
    /// the most that fits, so there is no headroom: priced with the worst-case calldata
    /// (`max_fill`), since the signature, paymaster data and PVG sent are not the estimate's.
    fn reservoir_computation_gas(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
        call_gas_limit: u128,
    ) -> u128 {
        E::UO::max_fill(args.op, args.chain_spec)
            .with_gas(
                args.chain_spec,
                GasFields {
                    verification_gas_limit: Some(args.verification_gas_limit),
                    paymaster_verification_gas_limit: Some(args.paymaster_verification_gas_limit),
                    paymaster_post_op_gas_limit: Some(E::UO::given_post_op_gas_limit(args.op)),
                    call_gas_limit: Some(call_gas_limit),
                    ..Default::default()
                },
            )
            .bundle_computation_gas_limit(args.chain_spec, Some(1))
    }

    /// The least call gas the op runs with at a reservoir of `reservoir_gas`, by the call gas
    /// search in `eth_simulateV1`, within its error tolerance. `None` if it fails at
    /// `max_call_gas`.
    async fn reservoir_call_gas_search(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
        reservoir_gas: u128,
        max_call_gas: u128,
    ) -> anyhow::Result<Option<u128>> {
        let (specialization, callless_op, state_override) = self.reservoir_call_gas_setup(args);
        let entry_point = *self.entry_point.address();
        let round_fn = |min_gas: u128, max_gas: u128, is_continuation: bool| {
            let target_call_data = specialization.get_estimate_call_gas_calldata(
                callless_op.clone(),
                min_gas,
                max_gas,
                self.settings.call_gas_allowed_error_pct,
                is_continuation,
            );
            Box::pin(self.simulate_reservoir_target(
                args,
                callless_op.clone(),
                target_call_data,
                state_override.clone(),
                reservoir_gas,
            ))
                as Pin<Box<dyn Future<Output = Result<Bytes, GasEstimationError>> + Send + '_>>
        };
        let result = super::run_binary_search(
            round_fn,
            max_call_gas,
            self.settings.max_gas_estimation_rounds,
            entry_point,
            "reservoir_call",
        )
        .await?;
        Ok(match result {
            BinarySearchResult::Success(call_gas, _) => Some(call_gas),
            BinarySearchResult::Revert(revert_data) => {
                tracing::debug!(
                    "reservoir-mode call fails at a reservoir of {reservoir_gas} with the most call gas: {revert_data}"
                );
                None
            }
        })
    }

    /// Whether the op's call succeeds with `call_gas` at a reservoir of `reservoir_gas`, in
    /// `eth_simulateV1`.
    async fn reservoir_runs_at(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
        reservoir_gas: u128,
        call_gas: u128,
    ) -> anyhow::Result<bool> {
        let (specialization, callless_op, state_override) = self.reservoir_call_gas_setup(args);
        let target_call_data =
            specialization.get_test_call_gas_calldata(callless_op.clone(), call_gas);
        let target_result = self
            .simulate_reservoir_target(
                args,
                callless_op,
                target_call_data,
                state_override,
                reservoir_gas,
            )
            .await?;
        let result = EstimationTypes::TestCallGasResult::abi_decode(&target_result)
            .context("should decode revert data as TestCallGasResult")?;
        Ok(result.success)
    }

    /// The call gas proxy, the op without call gas, and the overrides for a call gas search
    /// (see `CallGasEstimationProxy.sol`).
    fn reservoir_call_gas_setup(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
    ) -> (
        <E::UO as ReservoirUserOperation>::CallGasSpecialization,
        E::UO,
        StateOverride,
    ) {
        let specialization = E::UO::call_gas_specialization(
            args.chain_spec,
            self.entry_point.get_simulations_bytecode().clone(),
        );
        let mut state_override = args.state_override.clone();
        specialization.add_proxy_to_overrides(*self.entry_point.address(), &mut state_override);
        let post_op_gas = E::UO::given_post_op_gas_limit(args.op);
        let callless_op =
            specialization.get_op_with_no_call_gas(self.reservoir_copy(args, 0, post_op_gas));
        (specialization, callless_op, state_override)
    }

    /// The result of the target of `simulateHandleOpNoPostOp` of `op`, with the call gas proxy
    /// as its target, in `eth_simulateV1` at `TX_MAX_GAS_LIMIT + reservoir_gas`.
    async fn simulate_reservoir_target(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
        op: E::UO,
        target_call_data: Bytes,
        state_override: StateOverride,
        reservoir_gas: u128,
    ) -> Result<Bytes, GasEstimationError> {
        let result = self
            .simulate_reservoir_copy(
                args,
                op,
                true,
                *self.entry_point.address(),
                target_call_data,
                state_override,
                reservoir_gas,
            )
            .await?;
        if !result.success {
            return Err(decode_validation_revert::<E>(&result.return_data));
        }
        let execution_result =
            simulateHandleOpNoPostOpCall::abi_decode_returns(&result.return_data)
                .context("should decode simulateHandleOpNoPostOp result")?;
        Ok(execution_result.targetResult)
    }

    /// The op's net state gas `S`, from `eth_simulateV1` of the op with the most reservoir and call
    /// gas: the transaction's gas used, less the gas the entry point metered (without its penalty
    /// on unused execution gas), the transaction's intrinsic gas and the simulation's own
    /// unmetered work.
    ///
    /// Approximate, and only a starting point for the searches, which run the op at the reservoir
    /// and limits it gets: refunds (e.g. for cleared slots) lower the gas used, so `S` errs low
    /// for an op that clears state. On Sepolia it is within about 5,000 above the exact `S`
    /// otherwise. `None` if the op fails even with the most reservoir and call gas.
    async fn simulate_state_gas(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
    ) -> anyhow::Result<Option<u128>> {
        let call_gas_limit = self.reservoir_max_call_gas(args);
        let post_op_gas_limit = E::UO::given_post_op_gas_limit(args.op);
        let op = self.reservoir_copy(args, call_gas_limit, post_op_gas_limit);
        let (result, intrinsic_gas) = self
            .simulate_op_with_probe(args, op, u128::from(self.settings.max_reservoir_gas))
            .await?;
        let entry_point = *self.entry_point.address();
        let event = user_operation_event(&result.logs, entry_point);
        let succeeded = event.as_ref().map(|event| event.success);
        let Some(event) = event.filter(|event| result.success && event.success) else {
            tracing::debug!(
                "reservoir-mode op fails with the most reservoir and call gas: success {}, event {succeeded:?}",
                result.success,
            );
            return Ok(None);
        };
        let pre_op_gas: u128 = simulateHandleOpCall::abi_decode_returns(&result.return_data)
            .context("should decode simulateHandleOp result")?
            .preOpGas
            .saturating_to();
        let metered = E::UO::metered_gas(
            event.actualGasUsed.saturating_to(),
            pre_op_gas,
            call_gas_limit + post_op_gas_limit,
        );
        Ok(Some(
            u128::from(result.gas_used)
                .saturating_sub(metered)
                .saturating_sub(intrinsic_gas)
                .saturating_sub(E::UO::SIMULATION_UNMETERED_GAS),
        ))
    }

    /// Whether the op succeeds at a reservoir of `reservoir_gas` and its estimated limits, with
    /// postOp, in `eth_simulateV1`.
    async fn reservoir_op_succeeds(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
        reservoir_gas: u128,
        call_gas_limit: u128,
    ) -> anyhow::Result<bool> {
        let post_op_gas = E::UO::given_post_op_gas_limit(args.op);
        let op = self.reservoir_copy(args, call_gas_limit, post_op_gas);
        let (result, _) = self.simulate_op_with_probe(args, op, reservoir_gas).await?;
        let entry_point = *self.entry_point.address();
        Ok(result.success && user_operation_event_success(&result.logs, entry_point) == Some(true))
    }

    /// Simulates `simulateHandleOp` of `op` with postOp at a reservoir of `reservoir_gas` in
    /// `eth_simulateV1`, and returns its result and the transaction's intrinsic gas. A
    /// `ReservoirProbe` call in the same request checks that the node's `eth_simulateV1` gives
    /// calls a state-gas reservoir, which all of the reservoir-mode simulations rely on: a
    /// [`NoSimulationReservoir`] error if it does not. The probe is its own call, not
    /// `simulateHandleOp`'s target, which would see what the op left of the reservoir. At a
    /// reservoir of 0 the op uses none, so the probe is not run, and the op runs on any node.
    async fn simulate_op_with_probe(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
        op: E::UO,
        reservoir_gas: u128,
    ) -> anyhow::Result<(SimulatedCall, u128)> {
        let gas = (u128::from(TX_MAX_GAS_LIMIT) + reservoir_gas)
            .try_into()
            .unwrap_or(u64::MAX);
        let (tx, state_override) = self.entry_point.get_state_gas_simulate_handle_op_call(
            op,
            false,
            Address::ZERO,
            Bytes::new(),
            gas,
            args.state_override.clone(),
        )?;
        let intrinsic_gas = transaction_intrinsic_gas(
            args.chain_spec,
            tx.input.input().map(|input| &input[..]).unwrap_or_default(),
        );
        if reservoir_gas == 0 {
            let result = simulate_call(
                &self.provider,
                tx,
                Some(args.block_hash.into()),
                state_override,
                SimulatedFees::Zero,
            )
            .await?;
            return Ok((result, intrinsic_gas));
        }
        let probed = simulate_call_after_reservoir_probe(
            &self.provider,
            tx,
            Some(args.block_hash.into()),
            state_override,
            SimulatedFees::Zero,
        )
        .await?;
        if !probed.found_reservoir {
            return Err(NoSimulationReservoir.into());
        }
        Ok((probed.call, intrinsic_gas))
    }

    /// Counts an estimation simulation that failed because the node gives calls no reservoir
    fn count_no_simulation_reservoir(&self, error: &anyhow::Error) {
        if error.is::<NoSimulationReservoir>() {
            self.metrics
                .reservoir_simulation_without_reservoir
                .increment(1);
        }
    }

    /// Simulates `simulateHandleOp` of `op` (without postOp if `skip_post_op`) with
    /// `eth_simulateV1`, which gives the call a reservoir of `reservoir_gas` as the bundle
    /// transaction gets.
    #[allow(clippy::too_many_arguments)]
    async fn simulate_reservoir_copy(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
        op: E::UO,
        skip_post_op: bool,
        target: Address,
        target_call_data: Bytes,
        state_override: StateOverride,
        reservoir_gas: u128,
    ) -> anyhow::Result<SimulatedCall> {
        let gas = (u128::from(TX_MAX_GAS_LIMIT) + reservoir_gas)
            .try_into()
            .unwrap_or(u64::MAX);
        let (tx, state_override) = self.entry_point.get_state_gas_simulate_handle_op_call(
            op,
            skip_post_op,
            target,
            target_call_data,
            gas,
            state_override,
        )?;
        Ok(simulate_call(
            &self.provider,
            tx,
            Some(args.block_hash.into()),
            state_override,
            SimulatedFees::Zero,
        )
        .await?)
    }

    /// A copy of the op to simulate, with the metered verification limits and the given call and
    /// postOp limits.
    fn reservoir_copy(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
        call_gas_limit: u128,
        post_op_gas_limit: u128,
    ) -> E::UO {
        // Fee 0 skips the deposit debit, which the metered VGL estimate already covers for
        // self-paying ops (`unsearched_verification_gas`). A paymaster's debit is measured at
        // 1 wei, which stays well within any deposit despite the large limits (AA31 otherwise).
        let fee = u128::from(args.full_op.paymaster().is_some());
        // VGL is not raised: the metered estimate already covers validation state, including a
        // deposit slot that a self-paying op creates and clears.
        args.full_op.clone().with_gas(
            args.chain_spec,
            GasFields {
                verification_gas_limit: Some(args.verification_gas_limit),
                paymaster_verification_gas_limit: Some(args.paymaster_verification_gas_limit),
                call_gas_limit: Some(call_gas_limit),
                paymaster_post_op_gas_limit: Some(post_op_gas_limit),
                fee_per_gas: Some(fee),
                pre_verification_gas: Some(0),
            },
        )
    }

    /// The least reservoir a bundler-sponsored op runs with at its own limits. A sponsored op's
    /// PVG is zero, so it cannot carry its reservoir as a paying op does; admission finds it with
    /// the simulations estimation runs. The op is first run without a reservoir, and only if it
    /// fails is one searched for, from its net state gas up to `max_reservoir_gas`, at the call
    /// gas limit the op was signed with. Both the run without a reservoir and the search are
    /// bounded by `reservoir_simulation_timeout`, but only the search takes a permit, so an op that
    /// runs metered is not turned away as busy.
    ///
    /// Unlike a paying op's, the reservoir is not padded up to the reservoir threshold: that
    /// padding lets admission classify a paying op by its PVG surplus, while a sponsored op's
    /// mode is decided here.
    #[instrument(skip_all)]
    pub async fn sponsored_reservoir_gas(
        &self,
        op: &E::UO,
        chain_spec: &ChainSpec,
        block_hash: B256,
    ) -> Result<SponsoredReservoir, SponsoredReservoirError> {
        if self.settings.max_reservoir_gas == 0 {
            return Ok(SponsoredReservoir::Metered);
        }
        let optional_op = op.optional_gas();
        let state_override = StateOverride::default();
        let args = ReservoirArgs {
            op: &optional_op,
            full_op: op,
            chain_spec,
            block_hash,
            state_override: &state_override,
            da_gas: 0,
            // Only a new EIP-7702 authority's state depends on it, which is loaded once a
            // reservoir is found
            pvg_state: PvgState::unknown(),
            verification_gas_limit: op.verification_gas_limit(),
            paymaster_verification_gas_limit: op.reservoir_paymaster_verification_gas_limit(),
        };
        // Bounded like the search, so a slow node can't hold a simulation at the transaction gas
        // cap for every sponsored op, but without a permit: an op that runs metered is not turned
        // away as busy.
        let metered = tokio::time::timeout(
            self.settings.reservoir_simulation_timeout,
            self.reservoir_op_succeeds(&args, 0, op.call_gas_limit()),
        )
        .await
        .map_err(|_| {
            self.metrics.sponsored_reservoir_timeouts.increment(1);
            SponsoredReservoirError::TimedOut
        })??;
        if metered {
            return Ok(SponsoredReservoir::Metered);
        }

        self.metrics.sponsored_reservoir_searches.increment(1);
        let Ok(_permit) = self.sponsored_permits.try_acquire() else {
            self.metrics.sponsored_reservoir_busy.increment(1);
            return Err(SponsoredReservoirError::Busy);
        };
        let _timer = CustomTimerGuard::new(self.metrics.sponsored_reservoir_search_ms.clone());
        let deadline = tokio::time::Instant::now() + self.settings.reservoir_simulation_timeout;
        let searched = tokio::time::timeout_at(deadline, self.search_sponsored_reservoir(&args))
            .await
            .map_err(|_| {
                self.metrics.sponsored_reservoir_timeouts.increment(1);
                SponsoredReservoirError::TimedOut
            })?;
        let reservoir = searched.map_err(|error| {
            let error = SponsoredReservoirError::from(error);
            if matches!(error, SponsoredReservoirError::NoSimulationReservoir(_)) {
                self.metrics
                    .sponsored_reservoir_without_simulation_reservoir
                    .increment(1);
            }
            error
        })?;
        if let SponsoredReservoir::Reservoir(reservoir_gas) = reservoir {
            self.metrics.sponsored_reservoirs.increment(1);
            tracing::debug!("sponsored op needs a reservoir of {reservoir_gas}");
        }
        Ok(reservoir)
    }

    /// The search for a sponsored op that fails without a reservoir
    async fn search_sponsored_reservoir(
        &self,
        args: &ReservoirArgs<'_, E::UO>,
    ) -> anyhow::Result<SponsoredReservoir> {
        let call_gas_limit = args.full_op.call_gas_limit();
        let Some(state_gas) = self.simulate_state_gas(args).await? else {
            tracing::debug!("sponsored op fails with the most reservoir and call gas");
            return Ok(SponsoredReservoir::Fails);
        };
        let max_reservoir_gas = u128::from(self.settings.max_reservoir_gas);
        if state_gas > max_reservoir_gas {
            return Ok(SponsoredReservoir::Reservoir(state_gas));
        }
        let passes =
            |reservoir_gas| self.reservoir_op_succeeds(args, reservoir_gas, call_gas_limit);
        // `least_passing` needs a lower bound that fails, and the measured state gas can read a
        // little above the op's: if the op runs with it, it is the reservoir.
        let reservoir_gas = if state_gas > 0 && passes(state_gas).await? {
            state_gas
        } else {
            if !passes(max_reservoir_gas).await? {
                tracing::debug!(
                    "sponsored op fails at its call gas limit {call_gas_limit} with the most reservoir"
                );
                return Ok(SponsoredReservoir::Fails);
            }
            least_passing(state_gas, max_reservoir_gas, passes).await?
        };
        // State charged to the reservoir before the op runs, which the simulations cannot see: a
        // new EIP-7702 authority is applied by state override, not by processing the
        // authorization.
        let pvg_state = gas::load_pvg_state(
            args.chain_spec,
            &self.provider,
            &self.entry_point,
            args.full_op,
            Some(args.block_hash.into()),
        )
        .await?;
        Ok(SponsoredReservoir::Reservoir(
            reservoir_gas
                + args
                    .full_op
                    .authorization_state_gas(args.chain_spec, &pvg_state),
        ))
    }
}

#[async_trait::async_trait]
impl<P, E> crate::precheck::SponsoredReservoirEstimator<E::UO> for ReservoirEstimator<P, E>
where
    P: EvmProvider,
    E: EntryPoint + SimulationProvider,
    E::UO: ReservoirUserOperation,
{
    async fn sponsored_reservoir_gas(
        &self,
        op: &E::UO,
        chain_spec: &ChainSpec,
        block_hash: B256,
    ) -> Result<SponsoredReservoir, SponsoredReservoirError> {
        ReservoirEstimator::sponsored_reservoir_gas(self, op, chain_spec, block_hash).await
    }
}

/// A mocked `eth_simulateV1` for reservoir-mode tests, shared by the entry point versions
#[cfg(test)]
pub(super) mod test_utils {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use alloy_primitives::U256;
    use alloy_sol_types::{SolEvent, SolValue};
    use rundler_contracts::{
        common::EstimationTypes::{EstimateGasResult, EstimateGasRevertAtMax, TestCallGasResult},
        v0_7::{
            IEntryPoint::UserOperationEvent, IEntryPointSimulations::ExecutionResult,
            ReservoirProbe::probeCall,
        },
    };
    use rundler_provider::{BlockId, MockEvmProvider, ProviderResult, TransactionRequest};
    use rundler_types::chain::ForkActivation;

    use super::*;

    /// What a reservoir-mode op does in the mocked `eth_simulateV1` calls: its call runs if its
    /// call gas covers its execution, plus the state it peaks at beyond the reservoir (which
    /// spills into its gas).
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct OpModel {
        pub(crate) execution_gas: u128,
        /// The state gas the op nets at the end
        pub(crate) net_state_gas: u128,
        pub(crate) peak_state_gas: u128,
        /// Whether the op, with postOp, succeeds when its call does
        pub(crate) post_op_succeeds: bool,
        /// Whether the node's `eth_simulateV1` gives calls a reservoir
        pub(crate) reservoir_in_simulation: bool,
    }

    impl OpModel {
        /// An op whose state peaks at its net amount
        pub(crate) fn new(execution_gas: u128, state_gas: u128) -> Self {
            Self {
                execution_gas,
                net_state_gas: state_gas,
                peak_state_gas: state_gas,
                post_op_succeeds: true,
                reservoir_in_simulation: true,
            }
        }

        pub(crate) fn call_gas_need(&self, reservoir_gas: u128) -> u128 {
            self.execution_gas + self.peak_state_gas.saturating_sub(reservoir_gas)
        }
    }

    /// A call to the call gas proxy, decoded from a version's proxy ABI
    pub(crate) enum ProxyCall {
        EstimateCallGas { max_gas: u128 },
        TestCallGas { call_gas_limit: u128 },
    }

    /// Phase 0's 24 kB deploy: S = 37,784,880, with 25,908 of execution gas.
    pub(crate) const DEPLOY_24KB_STATE_GAS: u64 = 37_784_880;
    pub(crate) const DEPLOY_24KB_EXECUTION_GAS: u128 = 25_908;

    pub(crate) fn deploy_24kb() -> OpModel {
        OpModel::new(DEPLOY_24KB_EXECUTION_GAS, u128::from(DEPLOY_24KB_STATE_GAS))
    }

    /// The call gas limit for a call gas search result
    pub(crate) fn buffered(call_gas: u128) -> u128 {
        (call_gas + CALL_GAS_BUFFER_VALUE).max(MIN_CALL_GAS_LIMIT)
    }

    pub(crate) fn reservoir_settings() -> Settings {
        Settings {
            max_verification_gas: 5_000_000,
            max_bundle_execution_gas: 15_099_494,
            max_gas_estimation_gas: 550_000_000,
            max_paymaster_verification_gas: 5_000_000,
            max_paymaster_post_op_gas: 15_099_494,
            verification_estimation_gas_fee: 1_000_000_000_000,
            verification_gas_limit_efficiency_reject_threshold: 0.5,
            verification_gas_allowed_error_pct: 15,
            call_gas_allowed_error_pct: 15,
            max_gas_estimation_rounds: 3,
            max_reservoir_gas: 60_000_000,
            reservoir_simulation_timeout: std::time::Duration::from_secs(10),
            max_concurrent_reservoir_estimations: 4,
            max_concurrent_sponsored_reservoir_searches: 4,
        }
    }

    pub(crate) fn reservoir_chain_spec() -> ChainSpec {
        ChainSpec {
            glamsterdam_activation: ForkActivation::Genesis,
            ..Default::default()
        }
        .at_timestamp(0)
        .into_owned()
    }

    /// The `eth_simulateV1` result of `simulateHandleOp(NoPostOp)` of a call that returns
    /// `target_result` from its target.
    pub(crate) fn simulated_call(target_result: Bytes) -> serde_json::Value {
        let return_data = Bytes::from(simulateHandleOpNoPostOpCall::abi_encode_returns(
            &ExecutionResult {
                targetResult: target_result,
                ..Default::default()
            },
        ));
        serde_json::json!({ "status": "0x1", "returnData": return_data, "gasUsed": "0x0" })
    }

    /// The `eth_simulateV1` result of `simulateHandleOp` of the op itself. If it succeeds, the
    /// entry point charges it all of its execution limits (so no penalty), and the transaction's
    /// gas used adds its net state, its intrinsic gas and the simulation's unmetered work.
    pub(crate) fn simulated_op<UO: ReservoirUserOperation>(
        success: bool,
        execution_gas_limit: u128,
        net_state_gas: u128,
    ) -> serde_json::Value {
        let return_data = Bytes::from(simulateHandleOpCall::abi_encode_returns(
            &ExecutionResult::default(),
        ));
        let gas_used = transaction_intrinsic_gas(&reservoir_chain_spec(), &[])
            + execution_gas_limit
            + net_state_gas
            + UO::SIMULATION_UNMETERED_GAS;
        serde_json::json!({
            "status": "0x1",
            "returnData": return_data,
            "gasUsed": format!("{gas_used:#x}"),
            "logs": [{
                "address": Address::ZERO,
                "topics": [UserOperationEvent::SIGNATURE_HASH, B256::ZERO, B256::ZERO, B256::ZERO],
                "data": Bytes::from(
                    (U256::ZERO, success, U256::ZERO, U256::from(execution_gas_limit))
                        .abi_encode_params()
                ),
            }],
        })
    }

    /// The mocked `get_state_gas_simulate_handle_op_call`: the call's arguments in a transaction
    /// for [`mock_simulations`]. `held_back_gas` is the gas the entry point holds back from the
    /// call besides its call gas limit, which must fit next to it after 1/64 is kept at the
    /// entry point's call into `innerHandleOp` (AA95 otherwise).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn state_gas_call(
        skip_post_op: bool,
        target: Address,
        target_call_data: Bytes,
        gas: u64,
        state_override: StateOverride,
        call_gas_limit: u128,
        post_op_gas_limit: u128,
        held_back_gas: u128,
    ) -> ProviderResult<(TransactionRequest, StateOverride)> {
        // The entry point's AA95 check, on the gas it sees: `gasleft()` leaves out the reservoir
        let visible_gas = u128::from(gas.min(TX_MAX_GAS_LIMIT));
        assert!(
            visible_gas * 63 * 63 / (64 * 64) > held_back_gas + call_gas_limit,
            "gas {gas}: the entry point would revert with AA95"
        );
        assert!(
            target.is_zero() || target_call_data != (probeCall {}).abi_encode(),
            "the probe is not simulateHandleOp's target"
        );
        let tx = TransactionRequest::default()
            .to(Address::with_last_byte(u8::from(skip_post_op)))
            .gas_limit(gas)
            .input(target_call_data.into())
            .value(U256::from(call_gas_limit))
            // (not a sender: the postOp limit, for the provider mock; simulations drop nonces
            // and fees)
            .from(Address::from_word(U256::from(post_op_gas_limit).into()));
        Ok((tx, state_override))
    }

    /// Mocks the `eth_simulateV1` calls of one reservoir-mode fallback from `model`, with calls
    /// made by [`state_gas_call`]. Returns how many simulations ran.
    pub(crate) fn mock_simulations<UO: ReservoirUserOperation>(
        provider: &mut MockEvmProvider,
        model: OpModel,
        decode_proxy_call: fn(&Bytes) -> ProxyCall,
    ) -> Arc<AtomicUsize> {
        let simulations = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&simulations);
        provider
            .expect_request::<(serde_json::Value, BlockId), serde_json::Value>()
            .returning(move |method, (payload, _)| {
                assert_eq!(method, "eth_simulateV1");
                counter.fetch_add(1, Ordering::Relaxed);
                // Validation mode (which gives calls a reservoir) at a base fee of 0
                assert_eq!(payload["validation"], true);
                let block = &payload["blockStateCalls"][0];
                assert_eq!(block["blockOverrides"]["baseFeePerGas"], "0x0");
                let calls = block["calls"].as_array().unwrap();
                // a `ReservoirProbe` call first, with the op itself
                let probe = (calls.len() == 2).then(|| {
                    let probe: TransactionRequest =
                        serde_json::from_value(calls[0].clone()).unwrap();
                    let to = *probe.to.unwrap().to().unwrap();
                    assert!(
                        block["stateOverrides"]
                            .as_object()
                            .unwrap()
                            .keys()
                            .any(|key| key.parse::<Address>().ok() == Some(to)),
                        "probe has no code"
                    );
                    assert_eq!(
                        probe.input.into_input().unwrap(),
                        Bytes::from((probeCall {}).abi_encode())
                    );
                    serde_json::json!({
                        "status": "0x1",
                        "returnData": Bytes::from(model.reservoir_in_simulation.abi_encode()),
                        "gasUsed": "0x0",
                    })
                });
                let tx: TransactionRequest =
                    serde_json::from_value(calls[calls.len() - 1].clone()).unwrap();
                let gas = tx.gas.unwrap();
                let block_gas_limit: U256 =
                    serde_json::from_value(block["blockOverrides"]["gasLimit"].clone()).unwrap();
                // The call's gas, plus the probe's headroom after a probe: no more, since a
                // node rejects an override above its block gas limit and its `rpc.gascap`
                let expected_block_gas_limit = if calls.len() == 2 {
                    let probe_gas: U256 = serde_json::from_value(calls[0]["gas"].clone()).unwrap();
                    probe_gas.max(U256::from(gas))
                        + U256::from(rundler_provider::RESERVOIR_PROBE_GAS_HEADROOM)
                } else {
                    U256::from(gas)
                };
                assert_eq!(block_gas_limit, expected_block_gas_limit, "block gas limit");
                let reservoir_gas = u128::from(gas.saturating_sub(TX_MAX_GAS_LIMIT));
                let need = model.call_gas_need(reservoir_gas);
                let skip_post_op = tx.to.unwrap().to().unwrap().0[19] == 1;
                let input = tx.input.into_input().unwrap_or_default();
                if input.is_empty() {
                    // the op itself, with postOp, and the probe
                    assert!(!skip_post_op);
                    let call_gas_limit: u128 = tx.value.unwrap().to();
                    let post_op_gas_limit: u128 =
                        U256::from_be_slice(tx.from.unwrap().as_slice()).to();
                    let success = call_gas_limit >= need && model.post_op_succeeds;
                    let op = simulated_op::<UO>(
                        success,
                        call_gas_limit + post_op_gas_limit,
                        model.net_state_gas,
                    );
                    if reservoir_gas == 0 {
                        assert!(probe.is_none(), "no probe without a reservoir");
                        return Ok(serde_json::json!([{ "calls": [op] }]));
                    }
                    let probe =
                        probe.expect("a simulation of the op with a reservoir runs the probe");
                    return Ok(serde_json::json!([{ "calls": [probe, op] }]));
                }
                assert!(
                    probe.is_none(),
                    "only a simulation of the op runs the probe"
                );
                assert!(skip_post_op, "a call gas search skips postOp");
                let target_result = match decode_proxy_call(&input) {
                    ProxyCall::EstimateCallGas { max_gas } => {
                        if need <= max_gas {
                            EstimateGasResult {
                                gas: U256::from(need),
                                numRounds: U256::from(1),
                            }
                            .abi_encode()
                        } else {
                            EstimateGasRevertAtMax {
                                revertData: Bytes::new(),
                            }
                            .abi_encode()
                        }
                    }
                    ProxyCall::TestCallGas { call_gas_limit } => TestCallGasResult {
                        success: call_gas_limit >= need,
                        gasUsed: U256::ZERO,
                        revertData: Bytes::new(),
                    }
                    .abi_encode(),
                };
                Ok(serde_json::json!([{ "calls": [simulated_call(target_result.into())] }]))
            });
        simulations
    }
}
